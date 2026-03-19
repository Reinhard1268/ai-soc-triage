#langchain/tools/wazuh_tool.py
import os
import logging
import requests
from requests.auth import HTTPBasicAuth
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

WAZUH_URL = os.getenv("WAZUH_URL", "http://localhost:55000")
WAZUH_USER = os.getenv("WAZUH_USER", "wazuh-wui")
WAZUH_PASS = os.getenv("WAZUH_PASSWORD", "wazuh-wui")


class WazuhTool:
    """LangChain tool wrapping Wazuh Manager API.
    Connects to the Wazuh instance deployed in Project 1 (HomeSOC-Enterprise).
    """

    def __init__(self):
        self._token: str = ""
        self._authenticate()

    def _authenticate(self):
        try:
            resp = requests.post(
                f"{WAZUH_URL}/security/user/authenticate",
                auth=HTTPBasicAuth(WAZUH_USER, WAZUH_PASS),
                verify=False,
                timeout=10,
            )
            resp.raise_for_status()
            self._token = resp.json()["data"]["token"]
            logger.info("Wazuh authentication successful")
        except Exception as e:
            logger.error(f"Wazuh authentication failed: {e}")
            self._token = ""

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token}"}

    def _get(self, path: str, params: dict = None) -> dict:
        try:
            resp = requests.get(
                f"{WAZUH_URL}{path}",
                headers=self._headers(),
                params=params or {},
                verify=False,
                timeout=10,
            )
            if resp.status_code == 401:
                self._authenticate()
                resp = requests.get(
                    f"{WAZUH_URL}{path}",
                    headers=self._headers(),
                    params=params or {},
                    verify=False,
                    timeout=10,
                )
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            logger.error(f"Wazuh GET {path} failed: {e}")
            return {}

    def get_agent_info(self, agent_id: str) -> str:
        """Get agent details: OS, IP, last keep-alive, status."""
        data = self._get(f"/agents/{agent_id}")
        agent = data.get("data", {}).get("affected_items", [{}])[0]
        if not agent:
            return f"Agent {agent_id} not found in Wazuh."
        name = agent.get("name", "unknown")
        ip = agent.get("ip", "unknown")
        os_info = agent.get("os", {}).get("name", "unknown")
        status = agent.get("status", "unknown")
        last_seen = agent.get("lastKeepAlive", "unknown")
        return (
            f"Agent {agent_id}: name={name}, ip={ip}, os={os_info}, "
            f"status={status}, last_seen={last_seen}"
        )

    def get_recent_alerts(self, agent_id: str, hours: int = 24) -> str:
        """Get recent alerts for a specific agent."""
        data = self._get(
            "/alerts",
            params={
                "agents_list": agent_id,
                "limit": 20,
                "sort": "-timestamp",
            },
        )
        items = data.get("data", {}).get("affected_items", [])
        if not items:
            return f"No recent alerts for agent {agent_id} in past {hours}h."
        results = []
        for item in items[:10]:
            results.append(
                f"[{item.get('timestamp','')}] Rule {item.get('rule',{}).get('id','')} "
                f"Level {item.get('rule',{}).get('level','')} — "
                f"{item.get('rule',{}).get('description','')}"
            )
        return f"Agent {agent_id} recent alerts:\n" + "\n".join(results)

    def get_fim_events(self, agent_id: str, hours: int = 24) -> str:
        """Get File Integrity Monitoring events for an agent."""
        data = self._get(
            "/syscheck/" + agent_id,
            params={"limit": 10, "sort": "-date"},
        )
        items = data.get("data", {}).get("affected_items", [])
        if not items:
            return f"No FIM events for agent {agent_id} in past {hours}h."
        results = []
        for item in items[:10]:
            results.append(
                f"{item.get('type','?').upper()} {item.get('file','')} "
                f"[{item.get('date','')}]"
            )
        return f"FIM events on agent {agent_id}:\n" + "\n".join(results)

    def trigger_active_response(self, agent_id: str, command: str) -> str:
        """Trigger a Wazuh active response on an agent."""
        try:
            resp = requests.put(
                f"{WAZUH_URL}/active-response",
                headers=self._headers(),
                json={"command": command, "agents_list": [agent_id]},
                verify=False,
                timeout=15,
            )
            resp.raise_for_status()
            return f"Active response '{command}' triggered on agent {agent_id} successfully."
        except Exception as e:
            return f"Failed to trigger active response on agent {agent_id}: {e}"
