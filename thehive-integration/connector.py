#connector.py
import os
import json
import logging
import requests
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

THEHIVE_URL = os.getenv("THEHIVE_URL", "http://localhost:9000")
THEHIVE_API_KEY = os.getenv("THEHIVE_API_KEY", "")

SEVERITY_MAP = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 2,
    "LOW": 1,
    "INFORMATIONAL": 1,
}


class TheHiveConnector:
    """TheHive 5 connector for the AI SOC Triage project.
    Creates cases with AI-generated summaries, MITRE tags, and task lists
    from the recommended_actions produced by the SOCAgent.
    Integrates with the TheHive instance deployed in Project 1 (HomeSOC-Enterprise).
    """

    def __init__(self):
        self.base_url = THEHIVE_URL
        self.headers = {
            "Authorization": f"Bearer {THEHIVE_API_KEY}",
            "Content-Type": "application/json",
        }

    def _post(self, path: str, payload: dict) -> dict:
        try:
            resp = requests.post(
                f"{self.base_url}/api{path}",
                headers=self.headers,
                json=payload,
                timeout=15,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.HTTPError as e:
            logger.error(f"TheHive POST {path} failed: {e.response.status_code} {e.response.text}")
            raise
        except Exception as e:
            logger.error(f"TheHive POST {path} error: {e}")
            raise

    def _get(self, path: str) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api{path}",
                headers=self.headers,
                timeout=10,
            )
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            logger.error(f"TheHive GET {path} error: {e}")
            return {}

    def create_case_from_triage(self, triage_result: dict) -> dict:
        """Create a TheHive case from AI triage output."""
        severity = SEVERITY_MAP.get(triage_result.get("severity", "MEDIUM"), 2)
        alert_id = triage_result.get("alert_id", "unknown")
        mitre = triage_result.get("mitre_technique", "")
        classification = triage_result.get("classification", "Unknown")
        summary = triage_result.get("summary", "AI triage completed. See analysis below.")

        tags = [
            "ai-triage",
            f"severity:{triage_result.get('severity','?').lower()}",
            f"verdict:{triage_result.get('final_verdict','?').lower()}",
        ]
        if mitre:
            tags.append(f"mitre:{mitre}")

        description = (
            f"## AI SOC Triage Result\n\n"
            f"**Alert ID:** {alert_id}  \n"
            f"**Classification:** {classification}  \n"
            f"**MITRE Technique:** [{mitre}](https://attack.mitre.org/techniques/{mitre.replace('.','/')})  \n"
            f"**Confidence:** {triage_result.get('confidence', 0):.0%}  \n"
            f"**AI Summary:**  \n{summary}\n\n"
            f"---\n"
            f"*Automatically triaged by Project 10: AI SOC Triage Assistant*\n"
            f"*Using local Ollama LLM — no data left the environment.*"
        )

        case_payload = {
            "title": f"[AI-TRIAGE] {classification} — {alert_id}",
            "description": description,
            "severity": severity,
            "tags": tags,
            "flag": triage_result.get("escalate_to_human", False),
            "tlp": 2,
            "pap": 2,
        }

        case = self._post("/v1/case", case_payload)
        case_id = case.get("_id")
        logger.info(f"TheHive case created: {case_id} for alert {alert_id}")

        for i, action in enumerate(triage_result.get("recommended_actions", []), 1):
            try:
                self._post(
                    f"/v1/case/{case_id}/task",
                    {
                        "title": f"Action {i}: {action[:80]}",
                        "description": action,
                        "status": "Waiting",
                        "order": i,
                    },
                )
            except Exception as e:
                logger.warning(f"Failed to add task {i} to case {case_id}: {e}")

        return {"case_id": case_id, "case_url": f"{self.base_url}/cases/{case_id}/details"}

    def add_ai_analysis(self, case_id: str, triage_result: dict) -> bool:
        """Add full AI triage JSON as a case note."""
        try:
            self._post(
                f"/v1/case/{case_id}/log",
                {
                    "message": f"Full AI Triage JSON:\n```json\n{json.dumps(triage_result, indent=2)}\n```",
                    "startDate": None,
                },
            )
            return True
        except Exception as e:
            logger.error(f"Failed to add AI analysis note to case {case_id}: {e}")
            return False

    def update_case_with_feedback(self, case_id: str, feedback: dict) -> bool:
        """Update case with analyst feedback on AI accuracy."""
        correct = feedback.get("correct", False)
        notes = feedback.get("notes", "")
        try:
            self._post(
                f"/v1/case/{case_id}/log",
                {
                    "message": (
                        f"**Analyst Feedback:** {'✓ AI was CORRECT' if correct else '✗ AI was WRONG'}  \n"
                        f"**Notes:** {notes}"
                    )
                },
            )
            return True
        except Exception as e:
            logger.error(f"Failed to update case {case_id} with feedback: {e}")
            return False

    def search_existing_case(self, alert_id: str) -> str:
        """Check if a case already exists for this alert ID."""
        try:
            results = self._post(
                "/v1/case/_search",
                {"query": {"_like": {"_field": "title", "_value": alert_id}}},
            )
            if results and len(results) > 0:
                return results[0].get("_id", "")
        except Exception:
            pass
        return ""
