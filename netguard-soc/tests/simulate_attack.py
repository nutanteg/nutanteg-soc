"""Attack traffic and log simulator for demonstrating Nutanteg SOC capabilities.

Usage:
    python tests/simulate_attack.py --mode api --url http://127.0.0.1:8000
    python tests/simulate_attack.py --mode generate --out-dir data/samples
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import List

try:
    from scapy.layers.dns import DNS, DNSQR  # type: ignore
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.l2 import ARP, Ether  # type: ignore
    from scapy.utils import wrpcap  # type: ignore

    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


def generate_ssh_bruteforce_lines(attacker_ip: str = "185.220.101.45", attempts: int = 8) -> List[str]:
    """Create realistic OpenSSH failed authentication log lines."""
    ts = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    users = ["root", "admin", "ubuntu", "deploy", "postgres"]
    lines: List[str] = []
    for idx in range(attempts):
        user = users[idx % len(users)]
        port = 51000 + idx
        lines.append(
            f"{ts} prod-bastion sshd[{9000 + idx}]: Failed password for invalid user {user} "
            f"from {attacker_ip} port {port} ssh2\n"
        )
    lines.append(
        f"{ts} prod-bastion sshd[9199]: POSSIBLE BREAK-IN ATTEMPT! reverse mapping checking "
        f"getaddrinfo for host [{attacker_ip}] failed\n"
    )
    return lines


def generate_sample_log(output_path: Path) -> Path:
    """Write a sample authentication log file containing SSH Brute-Force and unauthorized access."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = generate_ssh_bruteforce_lines(attacker_ip="198.51.100.77", attempts=7)
    lines += generate_ssh_bruteforce_lines(attacker_ip="203.0.113.42", attempts=6)
    output_path.write_text("".join(lines), encoding="utf-8")
    return output_path


def generate_sample_pcap(output_path: Path) -> Path:
    """Write a sample PCAP file containing a SYN Port Scan, ARP Spoofing, and Suspicious DNS."""
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is required to generate sample PCAP files.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    packets = []

    # 1. TCP SYN Port Scan from 45.155.205.88 across 22 ports
    scanner_ip = "45.155.205.88"
    for port in range(20, 42):
        packets.append(
            Ether()
            / IP(src=scanner_ip, dst="10.0.0.10")
            / TCP(sport=random.randint(40000, 65000), dport=port, flags="S")
        )

    # 2. ARP Spoofing conflict on 192.168.1.1
    packets.append(Ether(src="00:11:22:33:44:55") / ARP(op=2, psrc="192.168.1.1", hwsrc="00:11:22:33:44:55"))
    packets.append(Ether(src="de:ad:be:ef:12:34") / ARP(op=2, psrc="192.168.1.1", hwsrc="de:ad:be:ef:12:34"))

    # 3. Suspicious high-entropy DNS exfiltration query
    packets.append(
        Ether()
        / IP(src="10.0.0.25", dst="8.8.8.8")
        / UDP(sport=54321, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.c2.exfil-node.xyz"))
    )

    wrpcap(str(output_path), packets)
    return output_path


def trigger_api_simulation(base_url: str) -> None:
    """Trigger the live /api/simulate endpoint on a running Nutanteg SOC server."""
    url = f"{base_url.rstrip('/')}/api/simulate"
    req = urllib.request.Request(url, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            print(f"[+] API simulation triggered ({resp.status}): {body.get('message')}")
    except urllib.error.URLError as exc:
        print(f"[!] Failed to reach Nutanteg SOC at {url}: {exc}", file=sys.stderr)
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Nutanteg SOC Attack Simulator")
    parser.add_argument(
        "--mode",
        choices=("api", "generate", "log"),
        default="generate",
        help="'api' triggers /api/simulate, 'generate' creates sample .log/.pcap files, 'log' appends to auth.log",
    )
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Base URL of Nutanteg SOC server")
    parser.add_argument("--out-dir", default="data/samples", help="Directory for generated sample files")
    parser.add_argument("--log-file", default="data/auth.log", help="Target auth log file for --mode log")
    args = parser.parse_args()

    if args.mode == "api":
        trigger_api_simulation(args.url)
    elif args.mode == "log":
        target = Path(args.log_file)
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = generate_ssh_bruteforce_lines()
        with target.open("a", encoding="utf-8") as fh:
            fh.writelines(lines)
        print(f"[+] Appended {len(lines)} simulated SSH attack lines to {target}")
    else:
        out_dir = Path(args.out_dir)
        log_path = generate_sample_log(out_dir / "sample_ssh_attack.log")
        print(f"[+] Generated sample auth log: {log_path}")
        if SCAPY_AVAILABLE:
            pcap_path = generate_sample_pcap(out_dir / "sample_network_attack.pcap")
            print(f"[+] Generated sample PCAP: {pcap_path}")
        else:
            print("[!] Scapy not installed; skipped PCAP generation.")


if __name__ == "__main__":
    main()
