#langchain/tools/elastic_tool.py
import os
import logging
from datetime import datetime, timedelta
from typing import Optional
from elasticsearch import Elasticsearch
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)


class ElasticSearchTool:
    """LangChain tool wrapping Elasticsearch for SOC context queries.
    Used by Project 10 to pull historical context from the Elastic Stack
    deployed in Project 1 (HomeSOC-Enterprise).
    """

    def __init__(self):
        self.es = Elasticsearch(
            hosts=[os.getenv("ELASTIC_URL", "http://localhost:9200")],
            basic_auth=(
                os.getenv("ELASTIC_USER", "elastic"),
                os.getenv("ELASTIC_PASSWORD", "changeme"),
            ),
            verify_certs=False,
        )
        self.index = "wazuh-alerts-*"

    def _run_query(self, query: dict) -> list:
        try:
            resp = self.es.search(index=self.index, body=query, size=50)
            return resp["hits"]["hits"]
        except Exception as e:
            logger.error(f"Elasticsearch query failed: {e}")
            return []

    def search_alerts(self, query_string: str, timeframe_hours: int = 24) -> str:
        """Search alerts by keyword within a timeframe."""
        since = (datetime.utcnow() - timedelta(hours=timeframe_hours)).isoformat()
        body = {
            "query": {
                "bool": {
                    "must": [{"query_string": {"query": query_string}}],
                    "filter": [{"range": {"@timestamp": {"gte": since}}}],
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        hits = self._run_query(body)
        if not hits:
            return f"No alerts found for query '{query_string}' in past {timeframe_hours}h."
        results = []
        for h in hits[:10]:
            src = h["_source"]
            results.append(
                f"[{src.get('@timestamp','')}] Rule {src.get('rule',{}).get('id','')} "
                f"Level {src.get('rule',{}).get('level','')} — "
                f"{src.get('rule',{}).get('description','')}"
            )
        return "\n".join(results)

    def get_user_history(self, username: str, days: int = 7) -> str:
        """Get recent alert history for a specific user."""
        since = (datetime.utcnow() - timedelta(days=days)).isoformat()
        body = {
            "query": {
                "bool": {
                    "should": [
                        {"match": {"data.dstuser": username}},
                        {"match": {"data.srcuser": username}},
                        {"match": {"syscheck.uname_after": username}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [{"range": {"@timestamp": {"gte": since}}}],
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        hits = self._run_query(body)
        if not hits:
            return f"No history found for user '{username}' in past {days} days. First-time activity."
        count = len(hits)
        levels = [h["_source"].get("rule", {}).get("level", 0) for h in hits]
        max_level = max(levels) if levels else 0
        return (
            f"User '{username}': {count} alerts in past {days}d. "
            f"Max severity level: {max_level}. "
            f"Latest: {hits[0]['_source'].get('rule',{}).get('description','')}"
        )

    def get_endpoint_history(self, hostname: str, hours: int = 24) -> str:
        """Get recent alert history for a specific endpoint."""
        since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
        body = {
            "query": {
                "bool": {
                    "should": [
                        {"match": {"agent.name": hostname}},
                        {"match": {"data.hostname": hostname}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [{"range": {"@timestamp": {"gte": since}}}],
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        hits = self._run_query(body)
        if not hits:
            return f"No alerts for endpoint '{hostname}' in past {hours}h."
        count = len(hits)
        rule_ids = list({h["_source"].get("rule", {}).get("id", "") for h in hits})
        return (
            f"Endpoint '{hostname}': {count} alerts in past {hours}h. "
            f"Triggered rule IDs: {', '.join(rule_ids[:5])}."
        )

    def get_related_alerts(self, src_ip: str, timeframe_minutes: int = 60) -> str:
        """Find other alerts from the same source IP within a timeframe."""
        since = (datetime.utcnow() - timedelta(minutes=timeframe_minutes)).isoformat()
        body = {
            "query": {
                "bool": {
                    "should": [
                        {"match": {"data.srcip": src_ip}},
                        {"match": {"data.src_ip": src_ip}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [{"range": {"@timestamp": {"gte": since}}}],
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        hits = self._run_query(body)
        if not hits:
            return f"No other alerts from {src_ip} in past {timeframe_minutes} minutes."
        count = len(hits)
        descs = [h["_source"].get("rule", {}).get("description", "") for h in hits[:5]]
        return (
            f"Source IP {src_ip}: {count} alerts in past {timeframe_minutes}m. "
            f"Rules triggered: {'; '.join(descs)}"
        )

    def count_events(self, rule_id: str, timeframe_hours: int = 1) -> str:
        """Count how many times a specific rule fired recently."""
        since = (datetime.utcnow() - timedelta(hours=timeframe_hours)).isoformat()
        body = {
            "query": {
                "bool": {
                    "must": [{"match": {"rule.id": rule_id}}],
                    "filter": [{"range": {"@timestamp": {"gte": since}}}],
                }
            }
        }
        try:
            resp = self.es.count(index=self.index, body=body)
            count = resp["count"]
            return f"Rule {rule_id} fired {count} times in past {timeframe_hours}h."
        except Exception as e:
            logger.error(f"Count query failed: {e}")
            return f"Could not count events for rule {rule_id}: {e}"
