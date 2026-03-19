#scripts/feedback-collector.py
import os
import sys
import json
import logging
from datetime import datetime, date
from collections import defaultdict

import requests
from rich.console import Console
from rich.table import Table
from dotenv import load_dotenv

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
load_dotenv()

logger = logging.getLogger(__name__)
console = Console()

API_URL = f"http://{os.getenv('API_HOST','127.0.0.1')}:{os.getenv('API_PORT','8000')}"
API_KEY = os.getenv("API_KEY", "")
LABELED_DIR = "training-data/labeled-outputs"
REPORT_DIR = "demos/sample-outputs"


def get_jwt() -> str:
    resp = requests.post(f"{API_URL}/auth/token?api_key={API_KEY}", timeout=5)
    return resp.json()["access_token"]


def fetch_all_alerts(headers: dict) -> list:
    """Fetch all triaged alerts from the API."""
    alerts = []
    offset = 0
    while True:
        resp = requests.get(
            f"{API_URL}/api/alerts?status=triaged&limit=100&offset={offset}",
            headers=headers,
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        batch = data.get("alerts", [])
        alerts.extend(batch)
        if len(batch) < 100:
            break
        offset += 100
    return alerts


def fetch_feedback(headers: dict) -> list:
    """Fetch all analyst feedback from the database via stats endpoint."""
    # Feedback is stored via /api/alerts/{id}/feedback, read from DB directly
    feedback_path = os.getenv("DATABASE_PATH", "data/triage.db")
    import sqlite3
    conn = sqlite3.connect(feedback_path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM feedback").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def compute_metrics(alerts: list, feedback_rows: list) -> dict:
    """Compute accuracy metrics from feedback."""
    feedback_by_alert = {f["alert_id"]: f for f in feedback_rows}
    total_feedback = len(feedback_rows)
    correct = sum(1 for f in feedback_rows if f["correct"])
    overall_accuracy = round(correct / total_feedback, 3) if total_feedback > 0 else None

    # Accuracy by severity
    by_severity = defaultdict(lambda: {"total": 0, "correct": 0})
    by_rule = defaultdict(lambda: {"total": 0, "correct": 0})
    misclassified = []

    for alert in alerts:
        alert_id = alert["id"]
        fb = feedback_by_alert.get(alert_id)
        if not fb:
            continue
        triage = alert.get("triage_result") or {}
        if isinstance(triage, str):
            triage = json.loads(triage)
        severity = triage.get("severity", "UNKNOWN")
        rule_desc = alert.get("rule_description", "unknown")

        by_severity[severity]["total"] += 1
        by_rule[rule_desc]["total"] += 1
        if fb["correct"]:
            by_severity[severity]["correct"] += 1
            by_rule[rule_desc]["correct"] += 1
        else:
            misclassified.append({
                "alert_id": alert_id,
                "ai_severity": severity,
                "actual_severity": fb.get("actual_severity"),
                "rule": rule_desc,
                "notes": fb.get("notes"),
            })

    # Common misclassifications
    mc_patterns = defaultdict(int)
    for mc in misclassified:
        pattern = f"{mc['ai_severity']} → {mc.get('actual_severity','?')}"
        mc_patterns[pattern] += 1

    return {
        "overall_accuracy": overall_accuracy,
        "total_with_feedback": total_feedback,
        "correct": correct,
        "incorrect": total_feedback - correct,
        "accuracy_by_severity": {
            sev: {
                "accuracy": round(v["correct"] / v["total"], 3) if v["total"] > 0 else None,
                **v,
            }
            for sev, v in by_severity.items()
        },
        "misclassification_patterns": dict(mc_patterns),
        "sample_misclassifications": misclassified[:10],
    }


def generate_report(metrics: dict) -> str:
    """Generate weekly feedback report as markdown."""
    today = date.today().isoformat()
    lines = [
        f"# AI SOC Triage — Weekly Feedback Report",
        f"**Generated:** {today}  ",
        f"**Model:** {os.getenv('OLLAMA_MODEL','security-analyst')}  ",
        "",
        "## Overall Accuracy",
        f"- Total alerts with feedback: {metrics['total_with_feedback']}",
        f"- Correct: {metrics['correct']}",
        f"- Incorrect: {metrics['incorrect']}",
        f"- Accuracy: {metrics['overall_accuracy']:.1%}" if metrics['overall_accuracy'] else "- Accuracy: N/A",
        "",
        "## Accuracy by Severity",
    ]
    for sev, data in metrics["accuracy_by_severity"].items():
        acc = f"{data['accuracy']:.1%}" if data["accuracy"] is not None else "N/A"
        lines.append(f"- **{sev}**: {acc} ({data['correct']}/{data['total']})")

    lines += [
        "",
        "## Common Misclassification Patterns",
    ]
    for pattern, count in sorted(metrics["misclassification_patterns"].items(), key=lambda x: -x[1]):
        lines.append(f"- `{pattern}`: {count} occurrences")

    lines += [
        "",
        "## Recommendations",
        "Based on misclassification patterns, consider:",
        "- Adjusting system prompt for severity that shows lowest accuracy",
        "- Adding few-shot examples for commonly misclassified rule types",
        "- Reviewing Wazuh rules that frequently mislead the model",
        "",
        "---",
        "*Report generated by scripts/feedback-collector.py — Project 10: AI SOC Triage*",
    ]
    return "\n".join(lines)


def save_labeled_output(alerts: list, feedback_rows: list):
    """Save feedback-annotated alerts as new labeled output files."""
    os.makedirs(LABELED_DIR, exist_ok=True)
    fb_map = {f["alert_id"]: f for f in feedback_rows}
    labeled = []
    for alert in alerts:
        fb = fb_map.get(alert["id"])
        if fb and not fb["correct"]:
            triage = alert.get("triage_result") or {}
            if isinstance(triage, str):
                triage = json.loads(triage)
            labeled.append({
                "alert_id": alert["id"],
                "correct_severity": fb.get("actual_severity") or triage.get("severity"),
                "correct_mitre": fb.get("actual_mitre") or triage.get("mitre_technique"),
                "analyst_notes": fb.get("notes", ""),
                "ai_was_wrong": True,
            })
    if labeled:
        filename = f"{LABELED_DIR}/feedback-corrections-{date.today().isoformat()}.json"
        with open(filename, "w") as f:
            json.dump(labeled, f, indent=2)
        console.print(f"[green]Saved {len(labeled)} corrections to {filename}[/green]")


def main():
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    console.print("[bold cyan]AI SOC Triage — Feedback Collector[/bold cyan]")

    token = get_jwt()
    headers = {"Authorization": f"Bearer {token}"}

    console.print("Fetching alerts and feedback...")
    alerts = fetch_all_alerts(headers)
    feedback_rows = fetch_feedback(headers)
    console.print(f"Found {len(alerts)} triaged alerts, {len(feedback_rows)} feedback entries")

    metrics = compute_metrics(alerts, feedback_rows)

    # Print summary table
    t = Table(title="Feedback Summary")
    t.add_column("Metric")
    t.add_column("Value")
    t.add_row("Total Feedback", str(metrics["total_with_feedback"]))
    t.add_row("Correct", str(metrics["correct"]))
    t.add_row("Incorrect", str(metrics["incorrect"]))
    acc = metrics["overall_accuracy"]
    t.add_row("Overall Accuracy", f"{acc:.1%}" if acc else "N/A")
    console.print(t)

    # Save report
    os.makedirs(REPORT_DIR, exist_ok=True)
    report = generate_report(metrics)
    report_path = f"{REPORT_DIR}/feedback-report-{date.today().isoformat()}.md"
    with open(report_path, "w") as f:
        f.write(report)
    console.print(f"[green]Report saved to {report_path}[/green]")

    save_labeled_output(alerts, feedback_rows)
    console.print("[bold green]Feedback collection complete.[/bold green]")


if __name__ == "__main__":
    main()
