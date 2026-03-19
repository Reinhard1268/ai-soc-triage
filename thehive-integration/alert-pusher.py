#thehive-integration/alert-pusher.py
import logging
import time
from thehive_integration.connector import TheHiveConnector

logger = logging.getLogger(__name__)


class AlertPusher:
    """Decides whether to create a TheHive case or alert based on triage severity.
    Routing logic:
    - CRITICAL / HIGH  → create full case with tasks
    - MEDIUM           → create alert only
    - LOW              → log only, no TheHive entry
    """

    def __init__(self):
        self.connector = TheHiveConnector()
        self._cases_created = 0
        self._alerts_created = 0
        self._push_times: list = []

    def push_triage_result(self, triage_result: dict) -> dict:
        """Push a single triage result to TheHive based on severity routing."""
        start = time.time()
        severity = triage_result.get("severity", "MEDIUM")
        alert_id = triage_result.get("alert_id", "unknown")

        # Check for existing case to avoid duplicates
        existing = self.connector.search_existing_case(alert_id)
        if existing:
            logger.info(f"Case already exists for alert {alert_id}: {existing}")
            return {"case_id": existing, "action": "existing_case"}

        if severity in ("CRITICAL", "HIGH"):
            try:
                case_info = self.connector.create_case_from_triage(triage_result)
                self.connector.add_ai_analysis(case_info["case_id"], triage_result)
                self._cases_created += 1
                elapsed = round(time.time() - start, 2)
                self._push_times.append(elapsed)
                logger.info(f"CASE created for {alert_id}: {case_info['case_id']} ({elapsed}s)")
                return {**case_info, "action": "case_created"}
            except Exception as e:
                logger.error(f"Failed to create case for alert {alert_id}: {e}")
                return {"error": str(e), "action": "failed"}

        elif severity == "MEDIUM":
            try:
                # TheHive 5 alert (lighter than a full case)
                from thehive_integration.connector import THEHIVE_URL, THEHIVE_API_KEY
                import requests
                payload = {
                    "title": f"[MEDIUM] {triage_result.get('classification','Alert')} — {alert_id}",
                    "description": triage_result.get("summary", ""),
                    "severity": 2,
                    "tags": ["ai-triage", "medium"],
                    "source": "AI-SOC-Triage",
                    "sourceRef": alert_id,
                }
                resp = requests.post(
                    f"{THEHIVE_URL}/api/v1/alert",
                    headers={"Authorization": f"Bearer {THEHIVE_API_KEY}", "Content-Type": "application/json"},
                    json=payload,
                    timeout=10,
                )
                self._alerts_created += 1
                elapsed = round(time.time() - start, 2)
                self._push_times.append(elapsed)
                logger.info(f"ALERT created for {alert_id} in TheHive ({elapsed}s)")
                return {"alert_id": resp.json().get("_id"), "action": "alert_created"}
            except Exception as e:
                logger.error(f"Failed to create TheHive alert for {alert_id}: {e}")
                return {"error": str(e), "action": "failed"}

        else:  # LOW / INFORMATIONAL
            logger.info(f"Alert {alert_id} severity={severity}: logged only, no TheHive entry.")
            return {"action": "logged_only", "severity": severity}

    def batch_push(self, triage_results: list) -> list:
        """Push multiple triage results to TheHive."""
        results = []
        for tr in triage_results:
            results.append(self.push_triage_result(tr))
            time.sleep(0.2)  # Rate limiting for TheHive API
        return results

    def get_push_stats(self) -> dict:
        avg_push_time = (
            round(sum(self._push_times) / len(self._push_times), 2)
            if self._push_times else 0.0
        )
        return {
            "cases_created": self._cases_created,
            "alerts_created": self._alerts_created,
            "total_pushes": self._cases_created + self._alerts_created,
            "avg_push_time_seconds": avg_push_time,
        }
