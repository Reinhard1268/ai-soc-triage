#langchain/chains/fp_analysis_chain.py
import os
import json
import logging
from langchain_ollama import OllamaLLM
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "security-analyst")
FP_THRESHOLD = float(os.getenv("FP_AUTO_CLOSE_THRESHOLD", "0.85"))
PROMPT_PATH = os.path.join(
    os.path.dirname(__file__), "../../ollama/prompts/false-positive-prompt.txt"
)


def _load_prompt() -> str:
    try:
        with open(PROMPT_PATH) as f:
            return f.read()
    except FileNotFoundError:
        return "You are a SOC analyst. Assess if this alert is a false positive. Return JSON."


class FPAnalysisChain:
    """False positive analysis chain.
    Assesses FP probability and generates tuning recommendations for Wazuh rules
    developed in Project 2 (Detection Engineering).
    Auto-suppresses high-confidence FPs above the configured threshold.
    """

    def __init__(self):
        self.llm = OllamaLLM(
            model=OLLAMA_MODEL,
            base_url=OLLAMA_URL,
            temperature=0.1,
        )
        self.system_prompt = _load_prompt()
        self.fp_threshold = FP_THRESHOLD
        self._suppressed_log: list = []
        logger.info(f"FPAnalysisChain initialized (auto-suppress threshold: {self.fp_threshold})")

    def run(self, alert: dict, context: str = "") -> dict:
        """Assess FP probability for an alert. Returns fp_assessment dict."""
        prompt = (
            f"{self.system_prompt}\n\n"
            f"ALERT:\n{json.dumps(alert, indent=2)}\n\n"
        )
        if context:
            prompt += f"CONTEXT:\n{context}\n\n"
        prompt += "Return only the FP assessment JSON:"

        try:
            raw = self.llm.invoke(prompt)
            start = raw.find("{")
            end = raw.rfind("}")
            if start != -1 and end > start:
                result = json.loads(raw[start : end + 1])
                fp_prob = float(result.get("fp_probability", 0.0))
                result["auto_suppressed"] = False

                if fp_prob >= self.fp_threshold:
                    result["auto_suppressed"] = True
                    result["auto_suppressed_reason"] = (
                        f"FP probability {fp_prob:.2f} >= threshold {self.fp_threshold}"
                    )
                    self._suppressed_log.append(
                        {
                            "alert_id": alert.get("id", "unknown"),
                            "rule_id": alert.get("rule", {}).get("id", ""),
                            "fp_probability": fp_prob,
                            "tuning": result.get("tuning_recommendation", {}),
                        }
                    )
                    logger.info(
                        f"Alert {alert.get('id','?')} auto-suppressed as FP "
                        f"(probability: {fp_prob:.2f})"
                    )
                else:
                    logger.info(
                        f"FP analysis for alert {alert.get('id','?')}: "
                        f"fp_prob={fp_prob:.2f} (below threshold, escalating)"
                    )
                return result
        except Exception as e:
            logger.error(f"FP analysis chain failed: {e}")

        return {
            "is_false_positive": False,
            "fp_probability": 0.0,
            "fp_reasoning": f"FP analysis failed: {e}",
            "tp_indicators": [],
            "fp_indicators": [],
            "tuning_recommendation": {"action": "NO_ACTION", "details": ""},
            "confidence": 0.0,
            "auto_suppressed": False,
            "error": str(e),
        }

    def get_suppression_log(self) -> list:
        """Return list of auto-suppressed alerts for tuning review."""
        return self._suppressed_log
