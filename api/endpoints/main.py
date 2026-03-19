#api/endpoints/main.py
import os
import time
import json
import logging
import asyncio
import sqlite3
from contextlib import asynccontextmanager
from typing import List, Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from api.schemas import (
    WazuhAlert, TriageResult, FeedbackRequest,
    AlertListResponse, StatsResponse, HealthResponse,
)
from api.auth.auth import verify_token, get_token_for_api_key
from api.middleware.logging_middleware import LoggingMiddleware
from api.middleware.rate_limiter import RateLimiterMiddleware
from langchain.agents.soc_agent import SOCAgent
from dotenv import load_dotenv
import requests

load_dotenv()
logger = logging.getLogger(__name__)
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

DB_PATH = os.getenv("DATABASE_PATH", "data/triage.db")
START_TIME = time.time()

# ── Database Setup ──────────────────────────────────────────────────────────

def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            timestamp TEXT,
            status TEXT DEFAULT 'pending',
            rule_level INTEGER,
            rule_description TEXT,
            agent_name TEXT,
            triage_result TEXT,
            final_verdict TEXT,
            thehive_case_id TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT,
            correct INTEGER,
            actual_severity TEXT,
            actual_mitre TEXT,
            notes TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)
    conn.commit()
    conn.close()
    logger.info("Database initialized")


# ── Global Agent + WebSocket Manager ───────────────────────────────────────

agent: Optional[SOCAgent] = None
ws_clients: List[WebSocket] = []


async def broadcast(message: dict):
    dead = []
    for ws in ws_clients:
        try:
            await ws.send_json(message)
        except Exception:
            dead.append(ws)
    for d in dead:
        ws_clients.remove(d)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global agent
    init_db()
    agent = SOCAgent()
    logger.info("SOCAgent ready. API is live.")
    yield
    logger.info("Shutting down.")


# ── FastAPI App ─────────────────────────────────────────────────────────────

app = FastAPI(
    title="AI SOC Triage Assistant",
    description="Project 10 — AI-powered alert triage using local Ollama LLM. "
                "Integrates with all 9 previous portfolio projects.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.add_middleware(LoggingMiddleware)
app.add_middleware(RateLimiterMiddleware)


# ── Auth ────────────────────────────────────────────────────────────────────

@app.post("/auth/token")
def issue_token(api_key: str):
    """Exchange API key for JWT Bearer token."""
    return get_token_for_api_key(api_key)


# ── Triage Endpoints ────────────────────────────────────────────────────────

@app.post("/api/triage", response_model=dict, dependencies=[Depends(verify_token)])
async def triage_alert(alert: WazuhAlert):
    """Triage a single Wazuh alert through the full AI pipeline."""
    alert_dict = alert.model_dump(by_alias=True)
    loop = asyncio.get_event_loop()

    await broadcast({"event": "alert_received", "alert_id": alert.id})

    result = await loop.run_in_executor(None, agent.run, alert_dict)

    # Persist to DB
    conn = get_db()
    conn.execute(
        "INSERT OR REPLACE INTO alerts "
        "(id, timestamp, status, rule_level, rule_description, agent_name, "
        "triage_result, final_verdict, thehive_case_id) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            alert.id,
            alert_dict.get("@timestamp", ""),
            "triaged",
            alert_dict.get("rule", {}).get("level", 0),
            alert_dict.get("rule", {}).get("description", ""),
            alert_dict.get("agent", {}).get("name", ""),
            json.dumps(result),
            result.get("final_verdict"),
            result.get("thehive_case_id"),
        ),
    )
    conn.commit()
    conn.close()

    await broadcast({"event": "triage_complete", "alert_id": alert.id, "result": result})
    return result


@app.post("/api/triage/batch", dependencies=[Depends(verify_token)])
async def triage_batch(alerts: List[WazuhAlert]):
    """Triage up to 50 alerts concurrently."""
    if len(alerts) > 50:
        raise HTTPException(status_code=400, detail="Max 50 alerts per batch.")
    loop = asyncio.get_event_loop()
    tasks = [loop.run_in_executor(None, agent.run, a.model_dump(by_alias=True)) for a in alerts]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return {"results": [r if not isinstance(r, Exception) else {"error": str(r)} for r in results]}


# ── Alert Management ────────────────────────────────────────────────────────

@app.get("/api/alerts", dependencies=[Depends(verify_token)])
def list_alerts(
    status: Optional[str] = Query(None),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    conn = get_db()
    if status:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE status=? ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (status, limit, offset),
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM alerts WHERE status=?", (status,)).fetchone()[0]
    else:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    conn.close()
    alerts = [dict(r) for r in rows]
    return AlertListResponse(total=total, alerts=alerts, limit=limit, offset=offset)


@app.get("/api/alerts/{alert_id}", dependencies=[Depends(verify_token)])
def get_alert(alert_id: str):
    conn = get_db()
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
    result = dict(row)
    if result.get("triage_result"):
        result["triage_result"] = json.loads(result["triage_result"])
    return result


@app.post("/api/alerts/{alert_id}/feedback", dependencies=[Depends(verify_token)])
def submit_feedback(alert_id: str, feedback: FeedbackRequest):
    conn = get_db()
    conn.execute(
        "INSERT INTO feedback (alert_id, correct, actual_severity, actual_mitre, notes) "
        "VALUES (?,?,?,?,?)",
        (
            alert_id,
            int(feedback.correct),
            feedback.actual_severity,
            feedback.actual_mitre,
            feedback.notes,
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "feedback recorded", "alert_id": alert_id}


# ── Stats + Health ──────────────────────────────────────────────────────────

@app.get("/api/stats", dependencies=[Depends(verify_token)])
def get_stats():
    conn = get_db()
    today = "date('now')"
    alerts_today = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE date(created_at)={today}").fetchone()[0]
    triaged = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE status='triaged' AND date(created_at)={today}").fetchone()[0]
    escalated = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE final_verdict='ESCALATE' AND date(created_at)={today}").fetchone()[0]
    total_feedback = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
    correct_feedback = conn.execute("SELECT COUNT(*) FROM feedback WHERE correct=1").fetchone()[0]
    conn.close()
    metrics = agent.get_metrics()
    accuracy = round(correct_feedback / total_feedback, 3) if total_feedback > 0 else None
    return StatsResponse(
        alerts_today=alerts_today,
        triaged_today=triaged,
        escalated_today=escalated,
        avg_triage_time_seconds=metrics["avg_pipeline_time_seconds"],
        accuracy_rate=accuracy,
        false_positive_rate=None,
        queue_depth=0,
        model_name=os.getenv("OLLAMA_MODEL", "security-analyst"),
    )


@app.get("/api/health")
def health_check():
    uptime = round(time.time() - START_TIME, 1)
    ollama_status = "ok"
    elastic_status = "ok"
    thehive_status = "ok"
    wazuh_status = "ok"

    try:
        requests.get(f"{os.getenv('OLLAMA_URL','http://localhost:11434')}/api/tags", timeout=3)
    except Exception:
        ollama_status = "unreachable"

    try:
        requests.get(os.getenv("ELASTIC_URL", "http://localhost:9200"), timeout=3)
    except Exception:
        elastic_status = "unreachable"

    try:
        requests.get(os.getenv("THEHIVE_URL", "http://localhost:9000"), timeout=3)
    except Exception:
        thehive_status = "unreachable"

    try:
        requests.get(os.getenv("WAZUH_URL", "http://localhost:55000"), timeout=3, verify=False)
    except Exception:
        wazuh_status = "unreachable"

    overall = "ok" if all(
        s == "ok" for s in [ollama_status, elastic_status]
    ) else "degraded"

    return HealthResponse(
        status=overall,
        ollama=ollama_status,
        elasticsearch=elastic_status,
        thehive=thehive_status,
        wazuh=wazuh_status,
        uptime_seconds=uptime,
        alerts_processed=agent.get_metrics()["alerts_processed"] if agent else 0,
    )


# ── WebSocket ───────────────────────────────────────────────────────────────

@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await websocket.accept()
    ws_clients.append(websocket)
    logger.info(f"WebSocket client connected: {websocket.client}")
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_clients.remove(websocket)
        logger.info("WebSocket client disconnected")
