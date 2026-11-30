"""Nginx/Apache web access log analyzer for SQLi, XSS, Path Traversal, and Dir Brute-Force."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional
from urllib.parse import unquote

logger = logging.getLogger("nutanteg.web_log_analyzer")

AlertCallback = Callable[[Dict[str, Any]], Awaitable[None]]
MetricCallback = Callable[[str, int], None]


class WebLogAnalyzer:
    """Monitors Nginx/Apache access logs and detects OWASP Top 10 web attack patterns."""

    ACCESS_LOG_REGEX = re.compile(
        r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[[^\]]+\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]+?)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})'
    )

    SQLI_PATTERNS = [
        re.compile(r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|\binformation_schema\b)", re.IGNORECASE),
        re.compile(r"('|\")?\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.IGNORECASE),
        re.compile(r"(\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bdrop\s+table\b)", re.IGNORECASE),
    ]

    XSS_PATTERNS = [
        re.compile(r"<\s*script\b|</\s*script\s*>", re.IGNORECASE),
        re.compile(r"(javascript:|on(?:error|load|click|mouseover)\s*=|document\.cookie|alert\s*\()", re.IGNORECASE),
    ]

    TRAVERSAL_PATTERNS = [
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self/environ)", re.IGNORECASE),
    ]

    def __init__(
        self,
        log_path: Optional[str | Path] = None,
        dir_bruteforce_threshold: int = 10,
        window_seconds: int = 30,
        alert_cooldown_seconds: int = 20,
        on_alert: Optional[AlertCallback] = None,
        on_metric: Optional[MetricCallback] = None,
    ) -> None:
        self.log_path = self._resolve_log_path(log_path)
        self.dir_bruteforce_threshold = dir_bruteforce_threshold
        self.window_seconds = window_seconds
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self.on_alert = on_alert
        self.on_metric = on_metric

        self._not_found_tracker: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_alert_time: Dict[tuple[str, str], float] = {}
        self._running = False

    @staticmethod
    def _resolve_log_path(log_path: Optional[str | Path]) -> Path:
        if log_path:
            path = Path(log_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.touch()
            return path

        for candidate in (Path("/var/log/nginx/access.log"), Path("/var/log/apache2/access.log")):
            if candidate.exists() and os.access(candidate, os.R_OK):
                return candidate

        fallback = Path("data/access.log")
        fallback.parent.mkdir(parents=True, exist_ok=True)
        if not fallback.exists():
            fallback.write_text("# Nutanteg SOC monitored web access log\n", encoding="utf-8")
        return fallback

    def _should_emit(self, key: tuple[str, str], now: float) -> bool:
        last = self._last_alert_time.get(key, 0.0)
        if now - last >= self.alert_cooldown_seconds:
            self._last_alert_time[key] = now
            return True
        return False

    def analyze_line(
        self,
        line: str,
        now: Optional[float] = None,
        source_module: str = "web_log_analyzer",
    ) -> List[Dict[str, Any]]:
        """Inspect a single Nginx/Apache access log line and return detected web threats."""
        alerts: List[Dict[str, Any]] = []
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            return alerts

        match = self.ACCESS_LOG_REGEX.match(stripped)
        if not match:
            return alerts

        ip = match.group("ip")
        method = match.group("method")
        raw_path = match.group("path")
        status = int(match.group("status"))
        decoded_path = unquote(unquote(raw_path))
        current_time = now if now is not None else time.monotonic()

        # 1. SQL Injection
        if any(p.search(decoded_path) for p in self.SQLI_PATTERNS):
            alerts.append(
                {
                    "attack_type": "SQL Injection",
                    "source_ip": ip,
                    "target": f"HTTP/{method} {decoded_path[:60]}",
                    "severity": "CRITICAL",
                    "source_module": source_module,
                    "details": f"SQLi payload detected in web request ({status}): {decoded_path[:180]}",
                }
            )

        # 2. Cross-Site Scripting (XSS)
        if any(p.search(decoded_path) for p in self.XSS_PATTERNS):
            alerts.append(
                {
                    "attack_type": "Cross-Site Scripting (XSS)",
                    "source_ip": ip,
                    "target": f"HTTP/{method} {decoded_path[:60]}",
                    "severity": "HIGH",
                    "source_module": source_module,
                    "details": f"XSS payload detected in web request ({status}): {decoded_path[:180]}",
                }
            )

        # 3. Path Traversal / LFI
        if any(p.search(decoded_path) for p in self.TRAVERSAL_PATTERNS):
            alerts.append(
                {
                    "attack_type": "Path Traversal",
                    "source_ip": ip,
                    "target": f"HTTP/{method} {decoded_path[:60]}",
                    "severity": "HIGH",
                    "source_module": source_module,
                    "details": f"Directory traversal attempt ({status}): {decoded_path[:180]}",
                }
            )

        # 4. Web Directory Brute-Force (404 / 403 flood)
        if status in (403, 404):
            bucket = self._not_found_tracker[ip]
            bucket.append(current_time)
            cutoff = current_time - self.window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            if len(bucket) >= self.dir_bruteforce_threshold:
                if self._should_emit(("dir_brute", ip), current_time):
                    alerts.append(
                        {
                            "attack_type": "Web Directory Brute-Force",
                            "source_ip": ip,
                            "target": f"HTTP/80 ({len(bucket)} x {status})",
                            "severity": "MEDIUM",
                            "source_module": source_module,
                            "details": (
                                f"Detected {len(bucket)} HTTP 403/404 responses from {ip} "
                                f"within {self.window_seconds}s (last: {decoded_path[:80]})."
                            ),
                        }
                    )

        return alerts

    async def start(self) -> None:
        """Tail the configured web access log asynchronously until stopped."""
        self._running = True
        logger.info("WebLogAnalyzer monitoring file: %s", self.log_path)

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
                        for alert in self.analyze_line(line):
                            if self.on_alert:
                                await self.on_alert(alert)
                    else:
                        try:
                            current_size = self.log_path.stat().st_size
                            if current_size < last_size:
                                file_obj.close()
                                file_obj = self.log_path.open("r", encoding="utf-8", errors="replace")
                            last_size = current_size
                        except OSError:
                            pass
                        await asyncio.sleep(0.4)
            finally:
                file_obj.close()
        except asyncio.CancelledError:
            self._running = False
        except Exception as exc:
            self._running = False
            logger.exception("WebLogAnalyzer error: %s", exc)

    def stop(self) -> None:
        self._running = False
