"""Offline analyzer for uploaded .log (auth + Nginx/Apache web logs) and .pcap/.pcapng files."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from core.log_analyzer import LogAnalyzer
from core.packet_sniffer import SCAPY_AVAILABLE, PacketSniffer
from core.web_log_analyzer import WebLogAnalyzer

logger = logging.getLogger("nutanteg.file_analyzer")

if SCAPY_AVAILABLE:
    from scapy.utils import rdpcap  # type: ignore


class FileAnalyzer:
    """Parses uploaded auth/web log and packet capture files to uncover historical threats."""

    SUPPORTED_LOG_EXTENSIONS = {".log", ".txt"}
    SUPPORTED_PCAP_EXTENSIONS = {".pcap", ".pcapng", ".cap"}

    def analyze_bytes(self, content: bytes, filename: str) -> Dict[str, Any]:
        suffix = Path(filename).suffix.lower()
        if suffix in self.SUPPORTED_LOG_EXTENSIONS:
            return self.analyze_log_bytes(content, filename)
        if suffix in self.SUPPORTED_PCAP_EXTENSIONS:
            return self.analyze_pcap_bytes(content, filename)
        raise ValueError(
            f"Unsupported file format '{suffix}'. Please upload a .log, .txt, .pcap, or .pcapng file."
        )

    def analyze_log_bytes(self, content: bytes, filename: str) -> Dict[str, Any]:
        """Analyze raw log bytes against both SSH/PAM auth rules and Nginx/Apache web attack rules."""
        text = content.decode("utf-8", errors="replace")
        lines = text.splitlines()

        auth_analyzer = LogAnalyzer(
            log_path=Path(tempfile.gettempdir()) / "nutanteg_offline_auth_dummy.log",
            brute_force_threshold=5,
            window_seconds=60,
            alert_cooldown_seconds=5,
        )
        web_analyzer = WebLogAnalyzer(
            log_path=Path(tempfile.gettempdir()) / "nutanteg_offline_web_dummy.log",
            dir_bruteforce_threshold=10,
            window_seconds=30,
            alert_cooldown_seconds=5,
        )

        alerts: List[Dict[str, Any]] = []
        simulated_clock = 1000.0
        for line in lines:
            alerts.extend(
                auth_analyzer.analyze_line(
                    line,
                    now=simulated_clock,
                    source_module=f"file_analyzer:{filename}",
                )
            )
            alerts.extend(
                web_analyzer.analyze_line(
                    line,
                    now=simulated_clock,
                    source_module=f"file_analyzer:{filename}",
                )
            )
            simulated_clock += 0.5

        return {
            "filename": filename,
            "file_type": "log",
            "items_analyzed": len(lines),
            "metric_key": "total_logs_analyzed",
            "threats_found": len(alerts),
            "alerts": alerts,
        }

    def analyze_pcap_bytes(self, content: bytes, filename: str) -> Dict[str, Any]:
        """Analyze raw PCAP/PCAPNG bytes using Scapy's rdpcap and PacketSniffer rules."""
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy is not installed; PCAP analysis is unavailable.")

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=Path(filename).suffix or ".pcap"
            ) as tmp:
                tmp.write(content)
                tmp_path = Path(tmp.name)

            packets = rdpcap(str(tmp_path))
            inspector = PacketSniffer(
                syn_port_threshold=15,
                syn_window_seconds=15,
                alert_cooldown_seconds=5,
                force_simulation=True,
            )

            alerts: List[Dict[str, Any]] = []
            for idx, packet in enumerate(packets):
                pkt_time = float(getattr(packet, "time", 1000.0 + idx * 0.05))
                detected = inspector.inspect_packet(
                    packet,
                    now=pkt_time,
                    source_module=f"file_analyzer:{filename}",
                )
                alerts.extend(detected)

            return {
                "filename": filename,
                "file_type": "pcap",
                "items_analyzed": len(packets),
                "metric_key": "total_packets_analyzed",
                "threats_found": len(alerts),
                "alerts": alerts,
            }
        except Exception as exc:
            logger.error("Failed to analyze PCAP '%s': %s", filename, exc)
            raise ValueError(f"Could not parse PCAP file '{filename}': {exc}") from exc
        finally:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
