#langchain/agents/soc_agent.py
import os
import time
import logging
from typing import Optional
from dotenv import load_dotenv

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../.."))

from langchain.chains.triage_chain import TriageChain
from langchain.chains.enrichment_chain import EnrichmentChain
from langchain.chains.correlation_chain import CorrelationChain
from langchain.chains.fp_analysis_chain import FPAnalysisChain
from langchain.tools.elastic_tool import ElasticSearchTool
from thehive_integration.alert_pusher import AlertPusher

load_dotenv()
logger = logging.getLogger(__name__)

AUTO_ESCALATE_LEVEL = int(os.getenv("AUTO_ESCALATE_LEVEL", "12"))


class SOCAgent:
    """Main orchestrator agent for AI-assisted SOC alert triage.

    This is the crown jewel of the 10-project cybersecurity portfolio.
    It integrates ALL previous projects:
    - Project 1 (HomeSOC): Wazuh alerts via Elasticsearch
    - Project 2 (Detection Engineering): Sigma-rule triggered alerts
    - Project 3 (SOAR): Triggers Shuffle playbooks on escalation
    - Project 4 (Threat Hunting): Uses KQL queries for context
    - Project 5 (Zeek NSM): Processes network anomaly alerts
    - Project 6 (Cloud SOC): Handles AWS/Azure cloud alerts
    - Project 7 (Malware Analysis): Enriches with VirusTotal/YARA data
    - Project 8 (Phishing Simulation): Classifies phishing alerts
    - Project 9 (Vuln Management): Cross-references vulnerability data

    Decision flow:
    1. Receive alert
    2. Run TriageChain → initial triage
    3. If enrichment_needed → run EnrichmentChain
    4. Check for related alerts → run CorrelationChain
    5. Run FPAnalysisChain → FP assessment
    6. Make final decision: ESCALATE / AUTO-CLOSE / INVESTIGATE
    7. Push to TheHive if ESCALATE or INVESTIGATE
    8. Log full decision trail
    """

    def __init__(self):
        self.triage = TriageChain()
        self.enrichment = EnrichmentChain()
        self.correlation = CorrelationChain()
        self.fp_analysis = FPAnalysisChain()
        self.elastic = ElasticSearchTool()
        self.hive = AlertPusher()

        # Metrics
        self._processed = 0
        self._escalated = 0
        self._auto_closed = 0
        self._errors = 0
        self._total_time = 0.0

        logger.info("SOCAgent initialized — all chains and tools loaded")

    def run(self, alert: dict) -> dict:
        """Run full triage pipeline on a single alert. Returns final_decision dict."""
        start = time.time()
        alert_id = alert.get("id", "unknown")
        rule_level = int(alert.get("rule", {}).get("level", 0))

        logger.info(f"SOCAgent processing alert {alert_id} (rule level {rule_level})")

        decision = {
            "alert_id": alert_id,
            "pipeline_stages": [],
            "final_verdict": None,
            "thehive_case_id": None,
        }

        # ── STAGE 1: Initial Triage ─────────────────────────────────────────
        triage_result = self.triage.run(alert)
        decision["triage_result"] = triage_result
        decision["pipeline_stages"].append("triage")
        logger.info(f"[{alert_id}] Stage 1 triage: {triage_result.get('severity','?')}")

        # ── STAGE 2: Enrichment ────────────────────────────────────────────
        enrichment_result = triage_result
        if triage_result.get("enrichment_needed"):
            enrichment_result = self.enrichment.run(alert, triage_result)
            decision["enrichment_result"] = enrichment_result
            decision["pipeline_stages"].append("enrichment")
            logger.info(f"[{alert_id}] Stage 2 enrichment complete")

        # ── STAGE 3: Correlation ───────────────────────────────────────────
        src_ip = alert.get("data", {}).get("srcip", "")
        correlation_result = None
        if src_ip:
            related_str = self.elastic.get_related_alerts(src_ip, timeframe_minutes=30)
            if "No other alerts" not in related_str:
                correlation_result = self.correlation.run([alert], [enrichment_result])
                decision["correlation_result"] = correlation_result
                decision["pipeline_stages"].append("correlation")
                logger.info(
                    f"[{alert_id}] Stage 3 correlation: "
                    f"is_correlated={correlation_result.get('is_correlated','?')}"
                )

        # ── STAGE 4: FP Analysis ───────────────────────────────────────────
        fp_result = self.fp_analysis.run(alert)
        decision["fp_result"] = fp_result
        decision["pipeline_stages"].append("fp_analysis")
        logger.info(
            f"[{alert_id}] Stage 4 FP: "
            f"fp_probability={fp_result.get('fp_probability',0):.2f}"
        )

        # ── STAGE 5: Final Verdict ─────────────────────────────────────────
        severity = enrichment_result.get("severity", triage_result.get("severity", "UNKNOWN"))
        fp_prob = fp_result.get("fp_probability", 0.0)
        auto_suppressed = fp_result.get("auto_suppressed", False)
        escalate = enrichment_result.get("escalate_to_human", False)

        if auto_suppressed or fp_prob >= 0.85:
            verdict = "AUTO-CLOSE"
            self._auto_closed += 1
        elif severity in ("CRITICAL", "HIGH") or rule_level >= AUTO_ESCALATE_LEVEL or escalate:
            verdict = "ESCALATE"
            self._escalated += 1
        else:
            verdict = "INVESTIGATE"

        decision["final_verdict"] = verdict
        decision["severity"] = severity
        decision["fp_probability"] = fp_prob
        logger.info(f"[{alert_id}] Final verdict: {verdict} (severity={severity})")

        # ── STAGE 6: TheHive Push ──────────────────────────────────────────
        if verdict in ("ESCALATE", "INVESTIGATE"):
            try:
                push_result = self.hive.push_triage_result(
                    {**enrichment_result, "alert_id": alert_id, "final_verdict": verdict}
                )
                decision["thehive_case_id"] = push_result.get("case_id")
                decision["pipeline_stages"].append("thehive_push")
                logger.info(
                    f"[{alert_id}] TheHive push: case_id={decision['thehive_case_id']}"
                )
            except Exception as e:
                logger.error(f"[{alert_id}] TheHive push failed: {e}")
                decision["thehive_error"] = str(e)

        elapsed = round(time.time() - start, 2)
        decision["total_pipeline_time_seconds"] = elapsed
        self._processed += 1
        self._total_time += elapsed
        logger.info(f"[{alert_id}] Pipeline complete in {elapsed}s")
        return decision

    def get_metrics(self) -> dict:
        """Return agent performance metrics."""
        avg_time = round(self._total_time / self._processed, 2) if self._processed > 0 else 0.0
        return {
            "alerts_processed": self._processed,
            "escalated": self._escalated,
            "auto_closed": self._auto_closed,
            "errors": self._errors,
            "avg_pipeline_time_seconds": avg_time,
            "escalation_rate": round(self._escalated / self._processed, 3) if self._processed else 0,
        }
