#scripts/ingestor.py
import os
import sys
import json
import time
import asyncio
import logging
import argparse
from datetime import datetime, timedelta

import requests
from rich.console import Console
from rich.live import Live
from rich.table import Table
from elasticsearch import Elasticsearch
from dotenv import load_dotenv

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
load_dotenv()

logger = logging.getLogger(__name__)
console = Console()

ELASTIC_URL = os.getenv("ELASTIC_URL", "http://localhost:9200")
ELASTIC_USER = os.getenv("ELASTIC_USER", "elastic")
ELASTIC_PASS = os.getenv("ELASTIC_PASSWORD", "changeme")
MIN_LEVEL = int(os.getenv("MIN_ALERT_LEVEL", "7"))
POLL_INTERVAL = int(os.getenv("ALERT_POLL_INTERVAL", "30"))
API_URL = f"http://{os.getenv('API_HOST','127.0.0.1')}:{os.getenv('API_PORT','8000')}"
API_KEY = os.getenv("API_KEY", "")
MAX_QUEUE = int(os.getenv("MAX_QUEUE_SIZE", "100"))

alert_queue: asyncio.Queue = asyncio.Queue(maxsize=MAX_QUEUE)
seen_ids: set = set()

stats = {"ingested": 0, "queued": 0, "dropped_dup": 0, "dropped_level": 0, "dropped_queue_full": 0}


def get_jwt_token() -> str:
    resp = requests.post(f"{API_URL}/auth/token?api_key={API_KEY}", timeout=5)
    return resp.json()["access_token"]


def build_status_table() -> Table:
    t = Table(title="AI SOC Triage — Ingestor Status", show_header=True)
    t.add_column("Metric")
    t.add_column("Value")
    for k, v in stats.items():
        t.add_row(k.replace("_", " ").title(), str(v))
    t.add_row("Queue Depth", str(alert_queue.qsize()))
    t.add_row("Time", datetime.utcnow().strftime("%H:%M:%S UTC"))
    return t


async def enqueue_alert(alert: dict):
    alert_id = alert.get("_id") or alert.get("id", "")
    if alert_id in seen_ids:
        stats["dropped_dup"] += 1
        return
    level = int(alert.get("rule", {}).get("level", 0))
    if level < MIN_LEVEL:
        stats["dropped_level"] += 1
        return
    seen_ids.add(alert_id)
    if alert_queue.full():
        stats["dropped_queue_full"] += 1
        logger.warning("Alert queue full — dropping alert")
        return
    await alert_queue.put(alert)
    stats["ingested"] += 1
    stats["queued"] = alert_queue.qsize()
    logger.info(f"Queued alert {alert_id} (level {level})")


async def sender_worker(token: str):
    """Worker that sends queued alerts to the triage API."""
    headers = {"Authorization": f"Bearer {token}"}
    while True:
        alert = await alert_queue.get()
        try:
            resp = requests.post(
                f"{API_URL}/api/triage",
                json=alert,
                headers=headers,
                timeout=60,
            )
            if resp.status_code == 401:
                token = get_jwt_token()
                headers["Authorization"] = f"Bearer {token}"
                resp = requests.post(f"{API_URL}/api/triage", json=alert, headers=headers, timeout=60)
            resp.raise_for_status()
            logger.info(f"Alert {alert.get('id','?')} triaged: {resp.json().get('final_verdict','?')}")
        except Exception as e:
            logger.error(f"Failed to triage alert {alert.get('id','?')}: {e}")
        finally:
            alert_queue.task_done()
            stats["queued"] = alert_queue.qsize()


# ── Poll Mode ──────────────────────────────────────────────────────────────

async def poll_elasticsearch():
    es = Elasticsearch(
        hosts=[ELASTIC_URL],
        basic_auth=(ELASTIC_USER, ELASTIC_PASS),
        verify_certs=False,
    )
    last_checked = datetime.utcnow() - timedelta(seconds=POLL_INTERVAL)
    console.print(f"[green]Polling Elasticsearch every {POLL_INTERVAL}s for level >= {MIN_LEVEL} alerts[/green]")

    with Live(build_status_table(), refresh_per_second=1, console=console) as live:
        while True:
            since = last_checked.isoformat()
            try:
                resp = es.search(
                    index="wazuh-alerts-*",
                    body={
                        "query": {
                            "bool": {
                                "must": [{"range": {"rule.level": {"gte": MIN_LEVEL}}}],
                                "filter": [{"range": {"@timestamp": {"gte": since}}}],
                            }
                        },
                        "sort": [{"@timestamp": {"order": "asc"}}],
                        "size": 50,
                    },
                )
                hits = resp["hits"]["hits"]
                last_checked = datetime.utcnow()
                for hit in hits:
                    src = hit["_source"]
                    src["id"] = hit["_id"]
                    await enqueue_alert(src)
                if hits:
                    console.log(f"[cyan]Polled {len(hits)} new alerts[/cyan]")
            except Exception as e:
                logger.error(f"Elasticsearch poll error: {e}")

            live.update(build_status_table())
            await asyncio.sleep(POLL_INTERVAL)


# ── Webhook Mode ───────────────────────────────────────────────────────────

async def webhook_mode():
    from fastapi import FastAPI, Request
    import uvicorn
    webhook_app = FastAPI()

    @webhook_app.post("/wazuh-webhook")
    async def receive_webhook(request: Request):
        alert = await request.json()
        await enqueue_alert(alert)
        return {"status": "queued"}

    console.print("[green]Webhook server listening on :9001/wazuh-webhook[/green]")
    config = uvicorn.Config(webhook_app, host="0.0.0.0", port=9001, log_level="warning")
    server = uvicorn.Server(config)
    await server.serve()


# ── Entry Point ─────────────────────────────────────────────────────────────

async def main(mode: str):
    token = get_jwt_token()
    asyncio.create_task(sender_worker(token))
    if mode == "poll":
        await poll_elasticsearch()
    else:
        await webhook_mode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI SOC Triage Alert Ingestor")
    parser.add_argument("--mode", choices=["poll", "webhook"], default="poll")
    args = parser.parse_args()
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    asyncio.run(main(args.mode))
