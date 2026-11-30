"""Real-time authentication log analyzer for SSH Brute-Force and unauthorized access."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional

logger = logging.getLogger("nutanteg.log_analyzer")

AlertCallback = Callable[[Dict[str, Any]], Awaitable[None]]
MetricCallback = Callable[[str, int], None]


class LogAnalyzer:
    """Monitors authentication logs and detects brute-force and unauthorized access anomalies."""

    # Patterns matching common OpenSSH / Linux PAM auth.log entries
    FAILED_LOGIN_PATTERNS = [
        re.compile(
            r"Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
            re.IGNORECASE,
        ),
        re.compile(
            r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
            re.IGNORECASE,
        ),
        re.compile(
            r"authentication\s+failure.*rhost=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:.*user=(?P<user>\S+))?",
            re.IGNORECASE,
        ),
    ]

    UNAUTHORIZED_ACCESS_PATTERNS = [
        re.compile(
            r"POSSIBLE\s+BREAK-IN\s+ATTEMPT.*\[(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\]",
            re.IGNORECASE,
        ),
        re.compile(
            r"Failed\s+su\s+for\s+root\s+by\s+(?P<user>\S+)",
            re.IGNORECASE,
        ),
        re.compile(
            r"sudo:.*(?P<user>\S+)\s+:\s+user\s+NOT\s+in\s+sudoers",
            re.IGNORECASE,
        ),
        re.compile(
            r"Accepted\s+password\s+for\s+root\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
            re.IGNORECASE,
        ),
    ]

    def __init__(
        self,
        log_path: Optional[str | Path] = None,
        brute_force_threshold: int = 5,
        window_seconds: int = 60,
        alert_cooldown_seconds: int = 30,
        on_alert: Optional[AlertCallback] = None,
        on_metric: Optional[MetricCallback] = None,
    ) -> None:
        self.log_path = self._resolve_log_path(log_path)
        self.brute_force_threshold = brute_force_threshold
        self.window_seconds = window_seconds
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self.on_alert = on_alert
        self.on_metric = on_metric

        self._failed_attempts: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_alert_time: Dict[str, float] = {}
        self._running = False

    @staticmethod
    def _resolve_log_path(log_path: Optional[str | Path]) -> Path:
        """Use /var/log/auth.log if accessible; otherwise create a local project log file."""
        if log_path:
            path = Path(log_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.touch()
            return path

        default_linux_log = Path("/var/log/auth.log")
        if default_linux_log.exists() and os.access(default_linux_log, os.R_OK):
            return default_linux_log

        fallback = Path("data/auth.log")
        fallback.parent.mkdir(parents=True, exist_ok=True)
        if not fallback.exists():
            fallback.write_text(
                "# Nutanteg SOC monitored authentication log\n",
                encoding="utf-8",
            )
        return fallback

    def analyze_line(
        self,
        line: str,
        now: Optional[float] = None,
        source_module: str = "log_analyzer",
    ) -> List[Dict[str, Any]]:
        """Inspect a single log line and return any generated security alerts."""
        alerts: List[Dict[str, Any]] = []
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            return alerts

        current_time = now if now is not None else time.monotonic()

        # 1. Check failed SSH / PAM authentication patterns
        for pattern in self.FAILED_LOGIN_PATTERNS:
            match = pattern.search(stripped)
            if match:
                ip = match.group("ip")
                user = match.groupdict().get("user") or "unknown"
                port = match.groupdict().get("port") or "22"

                attempts = self._failed_attempts[ip]
                attempts.append(current_time)
                cutoff = current_time - self.window_seconds
                while attempts and attempts[0] < cutoff:
                    attempts.popleft()

                if len(attempts) >= self.brute_force_threshold:
                    last_alert = self._last_alert_time.get(ip, 0.0)
                    if current_time - last_alert >= self.alert_cooldown_seconds:
                        self._last_alert_time[ip] = current_time
                        alerts.append(
                            {
                                "attack_type": "SSH Brute-Force",
                                "source_ip": ip,
                                "target": f"SSH/{port} (user: {user})",
                                "severity": "HIGH",
                                "source_module": source_module,
                                "details": (
                                    f"Detected {len(attempts)} failed authentication attempts "
                                    f"within {self.window_seconds}s from {ip}."
                                ),
                            }
                        )
                break

        # 2. Check unauthorized privilege escalation or suspicious root access
        for pattern in self.UNAUTHORIZED_ACCESS_PATTERNS:
            match = pattern.search(stripped)
            if match:
                groups = match.groupdict()
                ip = groups.get("ip") or "127.0.0.1"
                user = groups.get("user") or "root"
                port = groups.get("port") or "auth"
                alerts.append(
                    {
                        "attack_type": "Unauthorized Access",
                        "source_ip": ip,
                        "target": f"System/{port} (user: {user})",
                        "severity": "CRITICAL",
                        "source_module": source_module,
                        "details": f"Suspicious authentication event: {stripped[:180]}",
                    }
                )
                break

        return alerts

    async def start(self) -> None:
        """Tail the configured log file asynchronously until stopped."""
        self._running = True
        logger.info("LogAnalyzer monitoring file: %s", self.log_path)

        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if not self.log_path.exists():
                self.log_path.touch()

            file_obj = self.log_path.open("r", encoding="utf-8", errors="replace")
            file_obj.seek(0, os.SEEK_END)
            last_size = self.log_path.stat().st_size

            try:
                while self._running:
                    line = file_obj.readline()
                    if line:
                        if self.on_metric:
                            self.on_metric("total_logs_analyzed", 1)
                        detected = self.analyze_line(line)
                        for alert in detected:
                            if self.on_alert:
                                await self.on_alert(alert)
                    else:
                        # Handle log rotation or truncation gracefully
                        try:
                            current_size = self.log_path.stat().st_size
                            if current_size < last_size:
                                file_obj.close()
                                file_obj = self.log_path.open(
                                    "r", encoding="utf-8", errors="replace"
                                )
                            last_size = current_size
                        except OSError:
                            pass
                        await asyncio.sleep(0.4)
            finally:
                file_obj.close()
        except asyncio.CancelledError:
            self._running = False
            logger.info("LogAnalyzer task cancelled.")
        except Exception as exc:
            self._running = False
            logger.exception("LogAnalyzer encountered an unexpected error: %s", exc)

    def stop(self) -> None:
        """Signal the log tailing loop to stop."""
        self._running = False
