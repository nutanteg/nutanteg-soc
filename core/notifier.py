"""Discord Webhook SOAR notifier for Critical security alerts."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Dict

logger = logging.getLogger("nutanteg.notifier")


class DiscordNotifier:
    """Sends rich Discord embed notifications for Critical SOC alerts."""

    SEVERITY_COLORS = {
        "CRITICAL": 0xF43F5E,
        "HIGH": 0xF97316,
        "MEDIUM": 0xEAB308,
        "LOW": 0x0EA5E9,
    }

    def __init__(self, webhook_url: str | None = None) -> None:
        self.webhook_url: str = (
            webhook_url
            if webhook_url is not None
            else os.getenv("NUTANTEG_DISCORD_WEBHOOK_URL", "").strip()
        )

    @property
    def is_configured(self) -> bool:
        return bool(self.webhook_url and self.webhook_url.startswith("https://"))

    def set_webhook_url(self, url: str) -> None:
        clean = url.strip()
        if clean and not clean.startswith("https://"):
            raise ValueError("Discord webhook URL must start with https://")
        self.webhook_url = clean

    def _post_sync(self, payload: Dict[str, Any]) -> tuple[bool, str]:
        if not self.is_configured:
            return False, "Discord webhook URL is not configured."

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Nutanteg-SOC/2.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                if 200 <= resp.status < 300:
                    return True, "Notification sent to Discord."
                return False, f"Discord returned HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            logger.warning("Discord webhook HTTP error %s: %s", exc.code, exc.reason)
            return False, f"Discord HTTP {exc.code}: {exc.reason}"
        except (urllib.error.URLError, TimeoutError) as exc:
            logger.warning("Discord webhook request failed: %s", exc)
            return False, f"Network error: {exc}"

    async def notify_critical_alert(self, alert: Dict[str, Any]) -> bool:
        """Send a Discord embed when a CRITICAL alert is triggered."""
        if not self.is_configured:
            return False
        if str(alert.get("severity", "")).upper() != "CRITICAL":
            return False

        payload = {
            "username": "Nutanteg SOC",
            "embeds": [
                {
                    "title": f"🚨 CRITICAL Alert: {alert.get('attack_type', 'Unknown Threat')}",
                    "description": alert.get("details") or "Critical threat detected by Nutanteg SOC.",
                    "color": self.SEVERITY_COLORS["CRITICAL"],
                    "fields": [
                        {"name": "Source IP", "value": f"`{alert.get('source_ip', 'N/A')}`", "inline": True},
                        {"name": "Target", "value": f"`{alert.get('target', 'N/A')}`", "inline": True},
                        {
                            "name": "MITRE ATT&CK",
                            "value": f"`{alert.get('mitre_id', 'N/A')}` ({alert.get('mitre_tactic', '')})",
                            "inline": True,
                        },
                        {"name": "GeoIP / Origin", "value": str(alert.get("country", "Unknown")), "inline": True},
                        {
                            "name": "Threat Score",
                            "value": f"{alert.get('reputation_score', 0)}/100",
                            "inline": True,
                        },
                        {"name": "Module", "value": str(alert.get("source_module", "core")), "inline": True},
                    ],
                    "footer": {"text": f"Nutanteg SOC • {alert.get('timestamp', '')}"},
                }
            ],
        }
        ok, _ = await asyncio.to_thread(self._post_sync, payload)
        return ok

    async def send_test_message(self) -> tuple[bool, str]:
        """Send a verification embed to confirm the Discord webhook works."""
        payload = {
            "username": "Nutanteg SOC",
            "embeds": [
                {
                    "title": "✅ Nutanteg SOC — Discord Integration Connected",
                    "description": "Critical security alerts will be streamed to this channel in real time.",
                    "color": 0x10B981,
                }
            ],
        }
        return await asyncio.to_thread(self._post_sync, payload)
