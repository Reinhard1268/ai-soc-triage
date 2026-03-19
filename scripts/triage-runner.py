#scripts/triage-runner.py
import os
import sys
import json
import time
import asyncio
import logging
from datetime import datetime
from collections import deque

import requests
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from dotenv import load_dotenv

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
load_dotenv()

logger = logging.getLogger(__name__)
console = Console()

API_URL = f"http://{os.getenv('API_HOST','127.0.0.1')}:{os.getenv('API_PORT','8000')}"
API_KEY = os.getenv("API_KEY", "")
TRIAGE_WORKERS = int(os.getenv("TRIAGE_WORKERS", "3"))

stats = {
    "processed": 0,
    "escalated": 0,
    "auto_closed": 0,
    "errors": 0,
    "avg_time": 0.0,
}
recent_times: deque = deque(maxlen=50)
alert_queue: asyncio.Queue = asyncio.Queue(maxsize=200)


def get_jwt() -> str:
    resp = requests.post(f"{API_URL}/auth/token?api_key={API_KEY}", timeout=5)
    return resp.json()["access_token"]


def build_dashboard() -> Panel:
    t = Table(show_header=False, expand=True)
    t.add_column("Metric", style="bold cyan")
    t.add_column("Value", style="green")
    t.add_row("Processed", str(stats["processed"]))
    t.add_row("Escalated", str(stats["escalated"]))
    t.add_row("Auto-Closed", str(stats["auto_closed"]))
    t.add_row("Errors", str(stats["errors"]))
    t.add_row("Avg Triage Time", f"{stats['avg_time']:.2f}s")
    t.add_row("Queue Depth", str(alert_queue.qsize()))
    t.add_row("Workers", str(TRIAGE_WORKERS))
    t.add_row("Timestamp", datetime.utcnow().strftime("%H:%M:%S UTC"))
    return Panel(t, title="[bold]AI SOC Triage Runner[/bold]", border_style="blue")


async def triage_worker(worker_id: int, headers: dict):
    """Single triage worker. Consumes from queue and sends to API."""
    logger.info(f"Worker {worker_id} started")
    while True:
        alert = await alert_queue.get()
        start = time.time()
        alert_id = alert.get("id", "unknown")
        try:
            resp = requests.post(
                f"{API_URL}/api/triage",
                json=alert,
                headers=headers,
                timeout=60,
            )
            resp.raise_for_status()
            result = resp.json()
            elapsed = round(time.time() - start, 2)
            recent_times.append(elapsed)
            stats["avg_time"] = round(sum(recent_times) / len(recent_times), 2)
            stats["processed"] += 1
            verdict = result.get("final_verdict", "UNKNOWN")
            if verdict == "ESCALATE":
                stats["escalated"] += 1
            elif verdict == "AUTO-CLOSE":
                stats["auto_closed"] += 1
            logger.info(
                f"[W{worker_id}] Alert {alert_id}: {verdict} in {elapsed}s"
            )
        except Exception as e:
            stats["errors"] += 1
            logger.error(f"[W{worker_id}] Triage failed for {alert_id}: {e}")
        finally:
            alert_queue.task_done()

        # Auto-scale: if queue is backing up, log warning
        if alert_queue.qsize() > 20:
            logger.warning(f"Queue depth {alert_queue.qsize()} — consider adding workers")


async def poll_pending_alerts(headers: dict):
    """Poll the API for pending (untriaged) alerts and queue them."""
    while True:
        try:
            resp = requests.get(
                f"{API_URL}/api/alerts?status=pending&limit=50",
                headers=headers,
                timeout=10,
            )
            resp.raise_for_status()
            data = resp.json()
            for a in data.get("alerts", []):
                if not alert_queue.full():
                    triage_data = a.get("triage_result")
                    if triage_data is None:
                        await alert_queue.put(a)
        except Exception as e:
            logger.error(f"Poll error: {e}")
        await asyncio.sleep(15)


async def main():
    token = get_jwt()
    headers = {"Authorization": f"Bearer {token}"}
    workers = [asyncio.create_task(triage_worker(i, headers)) for i in range(TRIAGE_WORKERS)]
    asyncio.create_task(poll_pending_alerts(headers))

    with Live(build_dashboard(), refresh_per_second=2, console=console):
        while True:
            await asyncio.sleep(1)

    await asyncio.gather(*workers)


if __name__ == "__main__":
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    asyncio.run(main())
