"""Network packet sniffer and NIDS engine powered by Scapy."""

from __future__ import annotations

import asyncio
import logging
import math
import os
import threading
import time
from collections import defaultdict, deque
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("nutanteg.packet_sniffer")

try:
    from scapy.config import conf  # type: ignore
    from scapy.layers.dns import DNS, DNSQR  # type: ignore
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.l2 import ARP  # type: ignore
    from scapy.sendrecv import sniff  # type: ignore

    SCAPY_AVAILABLE = True
except Exception as exc:  # pragma: no cover - defensive import
    SCAPY_AVAILABLE = False
    logger.warning("Scapy import failed; falling back to Simulation Mode: %s", exc)

AlertCallback = Callable[[Dict[str, Any]], Awaitable[None]]
MetricCallback = Callable[[str, int], None]


class PacketSniffer:
    """Captures live network packets and detects SYN Scans, ARP Spoofing, and suspicious DNS.

    Automatically transitions to Simulation/Safe Mode if live packet capture
    fails due to missing privileges, missing Npcap/libpcap, or container restrictions.
    """

    SUSPICIOUS_DNS_KEYWORDS = ("c2.", "malware", "exfil", "botnet", "ransom", "beacon", "cobalt")
    SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".pw", ".cc")

    def __init__(
        self,
        interface: Optional[str] = None,
        syn_port_threshold: int = 15,
        syn_window_seconds: int = 15,
        alert_cooldown_seconds: int = 20,
        on_alert: Optional[AlertCallback] = None,
        on_metric: Optional[MetricCallback] = None,
        force_simulation: bool = False,
    ) -> None:
        self.interface = interface or os.getenv("NUTANTEG_INTERFACE") or None
        self.syn_port_threshold = syn_port_threshold
        self.syn_window_seconds = syn_window_seconds
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self.on_alert = on_alert
        self.on_metric = on_metric
        self.force_simulation = force_simulation

        self.mode: str = "simulation"
        self.status_reason: str = "Initializing"

        # Detection state
        self._syn_tracker: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self._arp_table: Dict[str, str] = {}
        self._last_alert_time: Dict[Tuple[str, str], float] = {}

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    @staticmethod
    def _shannon_entropy(text: str) -> float:
        """Calculate Shannon entropy to flag DGA or DNS tunneling subdomains."""
        if not text:
            return 0.0
        counts: Dict[str, int] = defaultdict(int)
        for ch in text:
            counts[ch] += 1
        length = len(text)
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    def _should_emit(self, key: Tuple[str, str], now: float) -> bool:
        last = self._last_alert_time.get(key, 0.0)
        if now - last >= self.alert_cooldown_seconds:
            self._last_alert_time[key] = now
            return True
        return False

    def inspect_packet(
        self,
        packet: Any,
        now: Optional[float] = None,
        source_module: str = "packet_sniffer",
    ) -> List[Dict[str, Any]]:
        """Analyze a single Scapy packet and return any triggered NIDS alerts."""
        alerts: List[Dict[str, Any]] = []
        if not SCAPY_AVAILABLE or packet is None:
            return alerts

        current_time = now if now is not None else time.monotonic()

        try:
            # 1. TCP SYN Port Scan Detection (>15 unique destination ports in short window)
            if packet.haslayer(IP) and packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                flags = int(tcp_layer.flags)
                # SYN set (0x02) and ACK not set (0x10)
                if (flags & 0x02) and not (flags & 0x10):
                    src_ip = str(packet[IP].src)
                    dst_port = int(tcp_layer.dport)
                    bucket = self._syn_tracker[src_ip]
                    bucket.append((current_time, dst_port))

                    cutoff = current_time - self.syn_window_seconds
                    while bucket and bucket[0][0] < cutoff:
                        bucket.popleft()

                    unique_ports: Set[int] = {port for _, port in bucket}
                    if len(unique_ports) > self.syn_port_threshold:
                        if self._should_emit(("syn_scan", src_ip), current_time):
                            sample_ports = sorted(unique_ports)[:6]
                            alerts.append(
                                {
                                    "attack_type": "Port Scan (SYN Flood)",
                                    "source_ip": src_ip,
                                    "target": f"TCP/{len(unique_ports)} ports",
                                    "severity": "HIGH",
                                    "source_module": source_module,
                                    "details": (
                                        f"TCP SYN scan detected from {src_ip} targeting "
                                        f"{len(unique_ports)} distinct ports in {self.syn_window_seconds}s "
                                        f"(sample: {sample_ports})."
                                    ),
                                }
                            )

            # 2. ARP Spoofing Detection (same IP claimed by different MAC addresses)
            if packet.haslayer(ARP):
                arp_layer = packet[ARP]
                if int(arp_layer.op) == 2:  # ARP reply (is-at)
                    src_ip = str(arp_layer.psrc)
                    src_mac = str(arp_layer.hwsrc).lower()
                    known_mac = self._arp_table.get(src_ip)
                    if known_mac is None:
                        self._arp_table[src_ip] = src_mac
                    elif known_mac != src_mac:
                        self._arp_table[src_ip] = src_mac
                        if self._should_emit(("arp_spoof", src_ip), current_time):
                            alerts.append(
                                {
                                    "attack_type": "ARP Spoofing",
                                    "source_ip": src_ip,
                                    "target": "LAN/ARP Table",
                                    "severity": "CRITICAL",
                                    "source_module": source_module,
                                    "details": (
                                        f"MAC address conflict for {src_ip}: "
                                        f"changed from {known_mac} to {src_mac}."
                                    ),
                                }
                            )

            # 3. Suspicious DNS Query Detection (tunneling / DGA / malicious keywords)
            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                dns_layer = packet[DNS]
                if int(dns_layer.qr) == 0:  # Standard query
                    raw_qname = packet[DNSQR].qname
                    qname = (
                        raw_qname.decode("utf-8", errors="ignore")
                        if isinstance(raw_qname, bytes)
                        else str(raw_qname)
                    ).rstrip(".").lower()

                    if qname:
                        src_ip = str(packet[IP].src) if packet.haslayer(IP) else "0.0.0.0"
                        labels = qname.split(".")
                        subdomain = labels[0] if len(labels) > 2 else ""
                        entropy = self._shannon_entropy(subdomain)

                        is_tunneling = len(qname) > 55 or (len(subdomain) > 24 and entropy > 3.8)
                        has_bad_keyword = any(k in qname for k in self.SUSPICIOUS_DNS_KEYWORDS)
                        has_bad_tld = any(qname.endswith(tld) for tld in self.SUSPICIOUS_TLDS)

                        if is_tunneling or has_bad_keyword or (has_bad_tld and entropy > 3.5):
                            if self._should_emit(("dns", f"{src_ip}:{qname}"), current_time):
                                reason = (
                                    "High-entropy / DNS tunneling pattern"
                                    if is_tunneling
                                    else "Suspicious domain indicator"
                                )
                                alerts.append(
                                    {
                                        "attack_type": "Suspicious DNS Query",
                                        "source_ip": src_ip,
                                        "target": f"DNS/53 ({qname[:48]})",
                                        "severity": "MEDIUM",
                                        "source_module": source_module,
                                        "details": f"{reason}: queried '{qname}' (entropy={entropy:.2f}).",
                                    }
                                )
        except Exception as exc:
            logger.debug("Packet inspection skipped due to malformed packet: %s", exc)

        return alerts

    def _packet_callback(self, packet: Any) -> None:
        """Scapy sniff callback executed in the capture thread."""
        if self.on_metric:
            self.on_metric("total_packets_analyzed", 1)

        alerts = self.inspect_packet(packet)
        if alerts and self.on_alert and self._loop and self._loop.is_running():
            for alert in alerts:
                asyncio.run_coroutine_threadsafe(self.on_alert(alert), self._loop)

    def _sniff_worker(self) -> None:
        """Background thread running Scapy capture with safe fallback to Simulation Mode."""
        try:
            conf.verb = 0
            sniff_kwargs: Dict[str, Any] = {
                "prn": self._packet_callback,
                "store": False,
                "stop_filter": lambda _: self._stop_event.is_set(),
                "timeout": 2,
            }
            if self.interface:
                sniff_kwargs["iface"] = self.interface

            # Probe capture once to confirm permissions and driver availability
            sniff(**sniff_kwargs)
            self.mode = "active"
            self.status_reason = (
                f"Live capture active on {self.interface or 'default interface'}"
            )
            logger.info("PacketSniffer running in ACTIVE mode (%s).", self.status_reason)

            while not self._stop_event.is_set():
                sniff(**sniff_kwargs)
        except Exception as exc:
            self.mode = "simulation"
            self.status_reason = f"Safe/Simulation Mode ({type(exc).__name__}: {exc})"
            logger.warning(
                "Live packet capture unavailable; switching to Simulation/Safe Mode: %s",
                exc,
            )

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        """Start packet capture thread or enter Simulation Mode immediately."""
        self._loop = loop
        self._stop_event.clear()

        if self.force_simulation or not SCAPY_AVAILABLE:
            self.mode = "simulation"
            self.status_reason = (
                "Simulation/Safe Mode enabled by configuration"
                if self.force_simulation
                else "Scapy unavailable; running in Simulation/Safe Mode"
            )
            logger.info("PacketSniffer started in Simulation/Safe Mode.")
            return

        self._thread = threading.Thread(
            target=self._sniff_worker,
            name="Nutanteg-PacketSniffer",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop the background sniffer thread cleanly."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
