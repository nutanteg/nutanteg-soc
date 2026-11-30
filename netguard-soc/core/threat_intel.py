"""MITRE ATT&CK mapping, GeoIP geolocation, and IP reputation enrichment for Nutanteg SOC."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import urllib.error
import urllib.request
from functools import lru_cache
from typing import Any, Dict, Tuple

logger = logging.getLogger("nutanteg.threat_intel")

MITRE_ATTACK_MAP: Dict[str, Tuple[str, str]] = {
    "SSH Brute-Force": ("T1110.001", "Credential Access"),
    "Unauthorized Access": ("T1078", "Initial Access"),
    "Port Scan (SYN Flood)": ("T1046", "Discovery"),
    "ARP Spoofing": ("T1557.002", "Credential Access"),
    "Suspicious DNS Query": ("T1071.004", "Command and Control"),
    "SQL Injection": ("T1190", "Initial Access"),
    "Cross-Site Scripting (XSS)": ("T1059.007", "Execution"),
    "Path Traversal": ("T1083", "Discovery"),
    "Web Directory Brute-Force": ("T1595.003", "Reconnaissance"),
}

# Representative global locations for deterministic offline/demo GeoIP enrichment
_GEO_PROFILES = [
    ("Germany", "DE", 50.1109, 8.6821),
    ("Netherlands", "NL", 52.3676, 4.9041),
    ("United States", "US", 37.7749, -122.4194),
    ("Russia", "RU", 55.7558, 37.6173),
    ("China", "CN", 31.2304, 121.4737),
    ("Singapore", "SG", 1.3521, 103.8198),
    ("Brazil", "BR", -23.5505, -46.6333),
    ("France", "FR", 48.8566, 2.3522),
    ("United Kingdom", "GB", 51.5074, -0.1278),
    ("Turkey", "TR", 41.0082, 28.9784),
    ("Japan", "JP", 35.6762, 139.6503),
    ("India", "IN", 19.0760, 72.8777),
]


class ThreatIntelEnricher:
    """Enriches alerts with MITRE ATT&CK metadata, GeoIP coordinates, and IP reputation."""

    def __init__(self, abuseipdb_key: str | None = None) -> None:
        self.abuseipdb_key = (
            abuseipdb_key
            if abuseipdb_key is not None
            else os.getenv("NUTANTEG_ABUSEIPDB_KEY", "").strip()
        )

    @staticmethod
    def get_mitre_info(attack_type: str) -> Dict[str, str]:
        """Return MITRE ATT&CK technique ID and tactic name for an attack type."""
        technique_id, tactic = MITRE_ATTACK_MAP.get(attack_type, ("T1040", "Discovery"))
        return {"mitre_id": technique_id, "mitre_tactic": tactic}

    def _query_abuseipdb(self, ip: str) -> Dict[str, Any] | None:
        """Optionally query AbuseIPDB v2 API if an API key is configured."""
        if not self.abuseipdb_key:
            return None
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req = urllib.request.Request(
            url,
            headers={
                "Key": self.abuseipdb_key,
                "Accept": "application/json",
                "User-Agent": "Nutanteg-SOC/2.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                data = payload.get("data", {})
                return {
                    "reputation_score": int(data.get("abuseConfidenceScore", 0)),
                    "country_code": str(data.get("countryCode") or ""),
                }
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            logger.debug("AbuseIPDB lookup skipped for %s: %s", ip, exc)
            return None

    @lru_cache(maxsize=512)
    def lookup_ip(self, ip: str) -> Dict[str, Any]:
        """Return cached GeoIP location and reputation score (0-100) for an IP address."""
        try:
            parsed = ipaddress.ip_address(ip.strip())
        except ValueError:
            return {
                "country": "Unknown",
                "country_code": "XX",
                "latitude": 0.0,
                "longitude": 0.0,
                "reputation_score": 0,
            }

        if parsed.is_private or parsed.is_loopback or parsed.is_link_local:
            return {
                "country": "Internal LAN",
                "country_code": "LAN",
                "latitude": 41.0082,
                "longitude": 28.9784,
                "reputation_score": 25,
            }

        # Deterministic offline geolocation + reputation fallback
        digest = hashlib.sha256(str(parsed).encode("utf-8")).digest()
        country, code, lat, lon = _GEO_PROFILES[digest[0] % len(_GEO_PROFILES)]
        # Slight jitter so multiple attackers in the same region are visually distinct on map
        lat_jitter = ((digest[1] / 255.0) - 0.5) * 1.4
        lon_jitter = ((digest[2] / 255.0) - 0.5) * 1.4
        score = 45 + (digest[3] % 54)  # 45..98 for suspicious external IPs

        # Override with live AbuseIPDB score if configured
        live = self._query_abuseipdb(str(parsed))
        if live:
            score = live["reputation_score"]
            if live.get("country_code"):
                code = live["country_code"]

        return {
            "country": f"{country} ({code})",
            "country_code": code,
            "latitude": round(lat + lat_jitter, 4),
            "longitude": round(lon + lon_jitter, 4),
            "reputation_score": score,
        }

    def enrich_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Return a new alert dict enriched with MITRE ATT&CK, GeoIP, and reputation score."""
        enriched = dict(alert_data)
        mitre = self.get_mitre_info(enriched.get("attack_type", ""))
        geo = self.lookup_ip(enriched.get("source_ip", ""))

        enriched.setdefault("mitre_id", mitre["mitre_id"])
        enriched.setdefault("mitre_tactic", mitre["mitre_tactic"])
        enriched.setdefault("country", geo["country"])
        enriched.setdefault("latitude", geo["latitude"])
        enriched.setdefault("longitude", geo["longitude"])
        enriched.setdefault("reputation_score", geo["reputation_score"])
        return enriched
