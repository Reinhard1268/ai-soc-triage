#langchain/chains/triage_chain.py
import os
import json
import time
import logging
from typing import Optional
from pydantic import BaseModel, Field
from langchain_ollama import OllamaLLM
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "security-analyst")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "30"))

PROMPT_PATH = os.path.join(
    os.path.dirname(__file__), "../../ollama/prompts/triage-system-prompt.txt"
)


def _load_system_prompt() -> str:
    try:
        with open(PROMPT_PATH, "r") as f:
            return f.read()
    except FileNotFoundError:
        logger.warning("triage-system-prompt.txt not found, using inline fallback.")
        return (
            "You are a Senior SOC Analyst. Analyze the SIEM alert and return "
            "a valid JSON triage result with fields: severity, confidence, "
            "classification, mitre_technique, summary, recommended_actions, "
            "escalate_to_human, is_false_positive, fp_probability."
        )


def _extract_json(text: str) -> Optional[dict]:
    """Reliably extract JSON from model response even with surrounding text."""
    text = text.strip()
    # Try direct parse first
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # Find first { and last }
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            pass
    return None


class AlertInput(BaseModel):
    id: str = Field(default="unknown")
    rule: dict = Field(default_factory=dict)
    agent: dict = Field(default_factory=dict)
    data: dict = Field(default_factory=dict)
    full_log: str = Field(default="", alias="full.log")

    class Config:
        populate_by_name = True


class TriageChain:
    """LangChain chain for AI-powered alert triage.
    Uses local Ollama LLM (Project 10) to triage alerts from Wazuh (Project 1),
    Sigma rules (Project 2), Zeek NSM (Project 5), Cloud SOC (Project 6),
    Malware Pipeline (Project 7), and Phishing Sim (Project 8).
    """

    def __init__(self):
        self.llm = OllamaLLM(
            model=OLLAMA_MODEL,
            base_url=OLLAMA_URL,
            temperature=0.1,
            timeout=OLLAMA_TIMEOUT,
        )
        self.system_prompt = _load_system_prompt()
        logger.info(f"TriageChain initialized with model: {OLLAMA_MODEL}")

    def run(self, alert: dict, context: str = "") -> dict:
        """Run triage on a single alert. Returns structured triage result dict."""
        start = time.time()
        alert_str = json.dumps(alert, indent=2)
        prompt = (
            f"{self.system_prompt}\n\n"
            f"ALERT TO TRIAGE:\n{alert_str}\n\n"
        )
        if context:
            prompt += f"ADDITIONAL CONTEXT:\n{context}\n\n"
        prompt += "Return only the JSON triage result:"

        result = None
        attempts = 0
        last_error = ""

        while attempts < 3 and result is None:
            attempts += 1
            try:
                logger.debug(f"Triage attempt {attempts} for alert {alert.get('id','?')}")
                raw = self.llm.invoke(prompt)
                result = _extract_json(raw)
                if result is None:
                    last_error = f"JSON parse failed on attempt {attempts}"
                    logger.warning(last_error)
                    # Correction prompt for retry
                    prompt = (
                        f"Your previous response was not valid JSON. "
                        f"Return ONLY a valid JSON object with no other text.\n"
                        f"Alert: {alert_str}\nJSON only:"
                    )
            except Exception as e:
                last_error = str(e)
                logger.error(f"LLM invoke error on attempt {attempts}: {e}")

        elapsed = round(time.time() - start, 2)

        if result is None:
            logger.error(f"All triage attempts failed for alert {alert.get('id','?')}: {last_error}")
            return {
                "severity": "UNKNOWN",
                "confidence": 0.0,
                "classification": "TRIAGE_ERROR",
                "mitre_technique": "N/A",
                "mitre_technique_name": "N/A",
                "summary": f"AI triage failed after 3 attempts. Last error: {last_error}",
                "recommended_actions": ["Manually review this alert immediately."],
                "evidence_summary": {},
                "enrichment_needed": [],
                "escalate_to_human": True,
                "is_false_positive": False,
                "fp_probability": 0.0,
                "triage_time_seconds": elapsed,
                "error": last_error,
            }

        result["triage_time_seconds"] = elapsed
        result["alert_id"] = alert.get("id", "unknown")
        logger.info(
            f"Triage complete: alert={alert.get('id','?')} "
            f"severity={result.get('severity','?')} "
            f"time={elapsed}s attempts={attempts}"
        )
        return result
