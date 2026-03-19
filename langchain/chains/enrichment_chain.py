#langchain/chains/enrichment_chain.py
import os
import json
import logging
from langchain_ollama import OllamaLLM
from langchain.tools.elastic_tool import ElasticSearchTool
from langchain.tools.enrichment_tool import EnrichmentTool
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "security-analyst")
PROMPT_PATH = os.path.join(
    os.path.dirname(__file__), "../../ollama/prompts/enrichment-prompt.txt"
)


def _load_prompt() -> str:
    try:
        with open(PROMPT_PATH) as f:
            return f.read()
    except FileNotFoundError:
        return "You are a SOC analyst. Identify enrichment needed for this alert and return JSON."


class EnrichmentChain:
    """Enrichment chain: fetches external context and feeds it back to the LLM
    for an updated triage decision.
    Integrates with: Elasticsearch (Project 1), AbuseIPDB, VirusTotal (Project 7).
    """

    def __init__(self):
        self.llm = OllamaLLM(
            model=OLLAMA_MODEL,
            base_url=OLLAMA_URL,
            temperature=0.1,
        )
        self.elastic = ElasticSearchTool()
        self.enricher = EnrichmentTool()
        self.system_prompt = _load_prompt()
        logger.info("EnrichmentChain initialized")

    def run(self, alert: dict, triage_result: dict) -> dict:
        """Run enrichment on alert + initial triage. Returns enriched triage dict."""
        enrichment_context = []

        # GeoIP for source IP
        src_ip = alert.get("data", {}).get("srcip") or alert.get("data", {}).get("src_ip")
        if src_ip:
            geo = self.enricher.geoip_lookup(src_ip)
            rep = self.enricher.reputation_check(src_ip)
            related = self.elastic.get_related_alerts(src_ip)
            enrichment_context += [geo, rep, related]
            logger.debug(f"IP enrichment for {src_ip} done")

        # File hash check
        file_hash = alert.get("data", {}).get("sha256") or alert.get("syscheck", {}).get("sha256_after")
        if file_hash:
            vt = self.enricher.vt_hash_lookup(file_hash)
            enrichment_context.append(vt)
            logger.debug(f"VT hash lookup for {file_hash} done")

        # User history
        username = alert.get("data", {}).get("dstuser") or alert.get("data", {}).get("srcuser")
        if username:
            hist = self.elastic.get_user_history(username)
            enrichment_context.append(hist)

        # Endpoint history
        agent_name = alert.get("agent", {}).get("name")
        if agent_name:
            ep_hist = self.elastic.get_endpoint_history(agent_name)
            enrichment_context.append(ep_hist)

        context_str = "\n".join(enrichment_context)
        prompt = (
            f"{self.system_prompt}\n\n"
            f"ORIGINAL ALERT:\n{json.dumps(alert, indent=2)}\n\n"
            f"INITIAL TRIAGE:\n{json.dumps(triage_result, indent=2)}\n\n"
            f"ENRICHMENT DATA COLLECTED:\n{context_str}\n\n"
            f"Based on this enrichment, return an updated JSON triage result. "
            f"Update severity or confidence if the enrichment changes your assessment. "
            f"Add an 'enrichment_applied' field listing what was found. "
            f"Return only JSON:"
        )

        try:
            raw = self.llm.invoke(prompt)
            start = raw.find("{")
            end = raw.rfind("}")
            if start != -1 and end > start:
                updated = json.loads(raw[start : end + 1])
                updated["enrichment_context"] = enrichment_context
                logger.info(
                    f"Enrichment complete for alert {alert.get('id','?')}: "
                    f"confidence {triage_result.get('confidence','?')} → "
                    f"{updated.get('confidence','?')}"
                )
                return updated
        except Exception as e:
            logger.error(f"Enrichment chain failed: {e}")

        # If enrichment LLM call fails, return original with context appended
        triage_result["enrichment_context"] = enrichment_context
        triage_result["enrichment_error"] = "LLM update failed; raw context appended"
        return triage_result
