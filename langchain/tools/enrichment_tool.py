#langchain/tools/enrichment_tool.py
import os
import time
import logging
import requests
from functools import lru_cache
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")


class EnrichmentTool:
    """External enrichment tool: GeoIP, reputation, VirusTotal, WHOIS.
    All results are cached to avoid redundant API calls during batch triage.
    """

    def __init__(self):
        self._cache: dict = {}
        self._last_vt_call = 0.0

    def _cache_get(self, key: str):
        return self._cache.get(key)

    def _cache_set(self, key: str, value):
        self._cache[key] = value

    def geoip_lookup(self, ip: str) -> str:
        """Resolve IP to geographic location using ip-api.com (free, no key)."""
        cache_key = f"geoip:{ip}"
        cached = self._cache_get(cache_key)
        if cached:
            return cached
        try:
            resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
            data = resp.json()
            if data.get("status") == "success":
                result = (
                    f"IP {ip} → {data.get('city','?')}, {data.get('regionName','?')}, "
                    f"{data.get('country','?')} | ISP: {data.get('isp','?')} | "
                    f"ASN: {data.get('as','?')}"
                )
            else:
                result = f"GeoIP lookup failed for {ip}: {data.get('message','unknown error')}"
        except Exception as e:
            result = f"GeoIP lookup error for {ip}: {e}"
        self._cache_set(cache_key, result)
        return result

    def reputation_check(self, ip: str) -> str:
        """Check IP reputation via AbuseIPDB."""
        cache_key = f"reputation:{ip}"
        cached = self._cache_get(cache_key)
        if cached:
            return cached
        if not ABUSEIPDB_KEY:
            return f"AbuseIPDB key not configured. Cannot check reputation for {ip}."
        try:
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=10,
            )
            data = resp.json().get("data", {})
            score = data.get("abuseConfidenceScore", 0)
            total = data.get("totalReports", 0)
            isp = data.get("isp", "unknown")
            result = (
                f"IP {ip} | Abuse score: {score}/100 | "
                f"Total reports: {total} | ISP: {isp}"
            )
            if score > 75:
                result += " | ⚠️ HIGH RISK IP"
        except Exception as e:
            result = f"Reputation check error for {ip}: {e}"
        self._cache_set(cache_key, result)
        return result

    def vt_hash_lookup(self, file_hash: str) -> str:
        """Check file hash on VirusTotal. Rate-limited to 4 req/min (free tier)."""
        cache_key = f"vt:{file_hash}"
        cached = self._cache_get(cache_key)
        if cached:
            return cached
        if not VT_KEY:
            return f"VirusTotal API key not configured. Cannot check hash {file_hash}."
        # Rate limit: 4 requests per minute
        now = time.time()
        wait = 15.0 - (now - self._last_vt_call)
        if wait > 0:
            time.sleep(wait)
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers={"x-apikey": VT_KEY},
                timeout=15,
            )
            self._last_vt_call = time.time()
            if resp.status_code == 404:
                result = f"Hash {file_hash}: Not found in VirusTotal database."
            else:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values())
                name = data.get("meaningful_name", "unknown")
                result = (
                    f"Hash {file_hash} ({name}): "
                    f"{malicious}/{total} engines detect as malicious."
                )
                if malicious > 5:
                    result += " | ⚠️ MALWARE CONFIRMED"
        except Exception as e:
            result = f"VirusTotal lookup error for {file_hash}: {e}"
        self._cache_set(cache_key, result)
        return result

    def whois_lookup(self, domain: str) -> str:
        """Get domain registration info via WHOIS API."""
        cache_key = f"whois:{domain}"
        cached = self._cache_get(cache_key)
        if cached:
            return cached
        try:
            resp = requests.get(
                f"https://api.whoisfreaks.com/v1.0/whois?whois=live&domainName={domain}",
                timeout=10,
            )
            if resp.status_code == 200:
                data = resp.json()
                created = data.get("create_date", "unknown")
                registrar = data.get("registrar", "unknown")
                result = f"Domain {domain}: Created {created} | Registrar: {registrar}"
            else:
                result = f"WHOIS lookup failed for {domain} (status {resp.status_code})"
        except Exception as e:
            result = f"WHOIS error for {domain}: {e}"
        self._cache_set(cache_key, result)
        return result
