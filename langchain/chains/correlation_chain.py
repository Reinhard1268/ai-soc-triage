#langchain/chains/correlation_chain.py
import os
import json
import logging
from typing import List
from langchain_ollama import OllamaLLM
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "security-analyst")
PROMPT_PATH = os.path.join(
    os.path.dirname(__file__), "../../ollama/prompts/correlation-prompt.txt"
)


def _load_prompt() -> str:
    try:
        with open(PROMPT_PATH) as f:
            return f.read()
    except FileNotFoundError:
        return "You are a SOC analyst. Correlate these alerts and return JSON."


def _group_alerts(alerts: List[dict]) -> dict:
    """Group alerts by shared attributes for correlation context."""
    by_ip: dict = {}
    by_user: dict = {}
    by_host: dict = {}
    for a in alerts:
        ip = a.get("data", {}).get("srcip", "")
        user = a.get("data", {}).get("dstuser", "") or a.get("data", {}).get("srcuser", "")
        host = a.get("agent", {}).get("name", "")
        if ip:
            by_ip.setdefault(ip, []).append(a.get("id", "?"))
        if user:
            by_user.setdefault(user, []).append(a.get("id", "?"))
        if host:
            by_host.setdefault(host, []).append(a.get("id", "?"))
    return {"by_src_ip": by_ip, "by_user": by_user, "by_host": by_host}


class CorrelationChain:
    """Multi-alert correlation chain.
    Groups alerts and determines if they form an attack chain.
    Correlates alerts from all 9 previous projects in the portfolio.
    """

    def __init__(self):
        self.llm = OllamaLLM(
            model=OLLAMA_MODEL,
            base_url=OLLAMA_URL,
            temperature=0.1,
        )
        self.system_prompt = _load_prompt()
        logger.info("CorrelationChain initialized")

    def run(self, alerts: List[dict], triage_results: List[dict] = None) -> dict:
        """Correlate multiple alerts. Returns attack narrative and unified response."""
        if len(alerts) < 2:
            return {
                "is_correlated": False,
                "correlation_confidence": 0.0,
                "attack_narrative": "Only one alert provided — correlation requires 2+.",
                "kill_chain_stages": [],
                "combined_severity": triage_results[0].get("severity", "UNKNOWN") if triage_results else "UNKNOWN",
                "unified_recommended_actions": [],
                "escalate_immediately": False,
            }

        grouping = _group_alerts(alerts)
        alerts_summary = json.dumps(
            [
                {
                    "id": a.get("id"),
                    "rule": a.get("rule", {}),
                    "agent": a.get("agent", {}),
                    "data": a.get("data", {}),
                    "timestamp": a.get("@timestamp", ""),
                }
                for a in alerts
            ],
            indent=2,
        )
        triage_summary = json.dumps(triage_results or [], indent=2)

        prompt = (
            f"{self.system_prompt}\n\n"
            f"ALERTS TO CORRELATE:\n{alerts_summary}\n\n"
            f"INDIVIDUAL TRIAGE RESULTS:\n{triage_summary}\n\n"
            f"GROUPING ANALYSIS:\n{json.dumps(grouping, indent=2)}\n\n"
            f"Return only the correlation JSON:"
        )

        try:
            raw = self.llm.invoke(prompt)
            start = raw.find("{")
            end = raw.rfind("}")
            if start != -1 and end > start:
                result = json.loads(raw[start : end + 1])
                logger.info(
                    f"Correlation complete: {len(alerts)} alerts, "
                    f"correlated={result.get('is_correlated','?')}, "
                    f"stage={result.get('current_stage','?')}"
                )
                return result
        except Exception as e:
            logger.error(f"Correlation chain failed: {e}")

        return {
            "is_correlated": False,
            "correlation_confidence": 0.0,
            "attack_narrative": f"Correlation analysis failed: {e}",
            "kill_chain_stages": [],
            "combined_severity": "HIGH",
            "unified_recommended_actions": ["Manually review all related alerts."],
            "escalate_immediately": True,
            "error": str(e),
        }
