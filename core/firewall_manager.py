"""Cross-platform firewall IP blocking manager with Dry-Run, Whitelist, and TTL Ban support."""

from __future__ import annotations

import ipaddress
import logging
import platform
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from database.db import DatabaseManager

logger = logging.getLogger("nutanteg.firewall")


class FirewallManager:
    """Manages IP blocking/unblocking across Linux (iptables/ufw) and Windows (netsh).

    Supports:
      - Safe DRY_RUN = True default
      - Whitelist protection (refuses to block trusted IPs)
      - Temporary TTL bans (auto-expiring rules)
    """

    DRY_RUN: bool = True

    def __init__(self, db: DatabaseManager, dry_run: bool = True) -> None:
        self.db = db
        self.dry_run = dry_run
        self.os_name = platform.system()

    @staticmethod
    def validate_ip(ip: str, allow_loopback: bool = False) -> str:
        """Validate IP address format and reject unsafe loopback/unspecified addresses."""
        try:
            parsed = ipaddress.ip_address(ip.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {ip!r}") from exc

        if not allow_loopback and (parsed.is_loopback or parsed.is_unspecified):
            raise ValueError(f"Refusing to block protected address: {parsed}")
        return str(parsed)

    def _build_block_command(self, ip: str) -> List[str]:
        if self.os_name == "Windows":
            return [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name=Nutanteg_Block_{ip}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
            ]
        if self.os_name == "Linux":
            if shutil.which("ufw"):
                return ["ufw", "deny", "from", ip, "to", "any"]
            return ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
        return ["pfctl", "-t", "nutanteg_blocked", "-T", "add", ip]

    def _build_unblock_command(self, ip: str) -> List[str]:
        if self.os_name == "Windows":
            return [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name=Nutanteg_Block_{ip}",
            ]
        if self.os_name == "Linux":
            if shutil.which("ufw"):
                return ["ufw", "delete", "deny", "from", ip, "to", "any"]
            return ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
        return ["pfctl", "-t", "nutanteg_blocked", "-T", "delete", ip]

    def _execute_command(self, command: List[str]) -> tuple[bool, str]:
        cmd_str = " ".join(command)
        if self.dry_run:
            logger.info("[DRY-RUN] Simulated firewall command: %s", cmd_str)
            return True, f"[DRY-RUN] {cmd_str}"

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if result.returncode == 0:
                logger.info("Executed firewall command successfully: %s", cmd_str)
                return True, cmd_str
            err = (result.stderr or result.stdout or "Unknown firewall error").strip()
            logger.warning("Firewall command failed (%s): %s", result.returncode, err)
            return False, f"Command failed: {err}"
        except FileNotFoundError:
            logger.warning("Firewall binary not found for command: %s", cmd_str)
            return False, f"Firewall binary not found: {command[0]}"
        except subprocess.SubprocessError as exc:
            logger.error("Firewall execution error: %s", exc)
            return False, f"Execution error: {exc}"

    def block_ip(
        self,
        ip: str,
        reason: str = "Manual SOC block",
        auto_blocked: bool = False,
        ttl_minutes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Block an IP address unless it is whitelisted, with optional TTL expiration."""
        clean_ip = self.validate_ip(ip)

        if self.db.is_ip_whitelisted(clean_ip):
            raise ValueError(f"IP {clean_ip} is protected by the Whitelist and cannot be blocked.")

        if self.db.is_ip_blocked(clean_ip):
            existing = next(
                (item for item in self.db.get_blocked_ips() if item["ip"] == clean_ip),
                None,
            )
            return {
                "success": True,
                "already_blocked": True,
                "dry_run": self.dry_run,
                "record": existing,
                "message": f"IP {clean_ip} is already blocked.",
            }

        expires_at: Optional[str] = None
        if ttl_minutes is not None and ttl_minutes > 0:
            expires_at = (
                datetime.now(timezone.utc) + timedelta(minutes=int(ttl_minutes))
            ).strftime("%Y-%m-%dT%H:%M:%SZ")

        command = self._build_block_command(clean_ip)
        ok, cmd_output = self._execute_command(command)
        if not ok:
            return {
                "success": False,
                "already_blocked": False,
                "dry_run": self.dry_run,
                "record": None,
                "message": cmd_output,
            }

        record = self.db.add_blocked_ip(
            ip=clean_ip,
            reason=reason,
            auto_blocked=auto_blocked,
            command_executed=cmd_output,
            expires_at=expires_at,
        )
        ttl_note = f" (TTL {ttl_minutes}m)" if ttl_minutes else ""
        return {
            "success": True,
            "already_blocked": False,
            "dry_run": self.dry_run,
            "record": record,
            "message": f"Blocked {clean_ip}{ttl_note}" + (" [DRY-RUN]" if self.dry_run else ""),
        }

    def unblock_ip(self, ip: str) -> Dict[str, Any]:
        """Unblock a previously blocked IP address."""
        clean_ip = self.validate_ip(ip)
        command = self._build_unblock_command(clean_ip)
        ok, cmd_output = self._execute_command(command)
        removed = self.db.remove_blocked_ip(clean_ip)

        if not ok and not removed:
            return {
                "success": False,
                "dry_run": self.dry_run,
                "ip": clean_ip,
                "message": cmd_output,
            }

        return {
            "success": True,
            "dry_run": self.dry_run,
            "ip": clean_ip,
            "command": cmd_output,
            "message": f"Unblocked {clean_ip}" + (" [DRY-RUN]" if self.dry_run else ""),
        }

    def cleanup_expired_blocks(self) -> List[str]:
        """Unblock all IP addresses whose TTL expiration timestamp has passed."""
        expired = self.db.get_expired_blocked_ips()
        unblocked: List[str] = []
        for ip in expired:
            try:
                res = self.unblock_ip(ip)
                if res.get("success"):
                    unblocked.append(ip)
            except Exception as exc:
                logger.warning("Failed to expire ban for %s: %s", ip, exc)
        return unblocked
