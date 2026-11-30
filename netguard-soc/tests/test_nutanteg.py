"""Automated pytest unit and integration suite for Nutanteg SOC."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.auth import AuthManager
from core.file_analyzer import FileAnalyzer
from core.firewall_manager import FirewallManager
from core.log_analyzer import LogAnalyzer
from core.notifier import DiscordNotifier
from core.threat_intel import ThreatIntelEnricher
from core.web_log_analyzer import WebLogAnalyzer
from database.db import DatabaseManager
from tests.simulate_attack import generate_sample_log, generate_sample_pcap


def test_ssh_bruteforce_and_unauthorized_access(tmp_path: Path) -> None:
    analyzer = LogAnalyzer(log_path=tmp_path / "auth.log", brute_force_threshold=5, window_seconds=60)
    alerts = []
    for i in range(6):
        line = f"Nov 26 12:00:0{i} host sshd[100{i}]: Failed password for invalid user admin from 185.220.101.45 port 5000{i} ssh2"
        alerts.extend(analyzer.analyze_line(line, now=100.0 + i))

    assert any(a["attack_type"] == "SSH Brute-Force" and a["severity"] == "HIGH" for a in alerts)

    unauth = analyzer.analyze_line(
        "Nov 26 12:01:00 host sshd[1999]: POSSIBLE BREAK-IN ATTEMPT! [185.220.101.45]",
        now=120.0,
    )
    assert len(unauth) == 1
    assert unauth[0]["attack_type"] == "Unauthorized Access"
    assert unauth[0]["severity"] == "CRITICAL"


def test_web_log_analyzer_sqli_xss_traversal_and_dir_bruteforce(tmp_path: Path) -> None:
    web = WebLogAnalyzer(log_path=tmp_path / "access.log", dir_bruteforce_threshold=10, window_seconds=30)

    sqli = web.analyze_line(
        '91.134.10.22 - - [26/Nov/2026:12:00:01 +0000] "GET /items?id=1%20UNION%20SELECT%201,2%20FROM%20users HTTP/1.1" 500 200',
        now=10.0,
    )
    assert any(a["attack_type"] == "SQL Injection" and a["severity"] == "CRITICAL" for a in sqli)

    xss = web.analyze_line(
        '91.134.10.22 - - [26/Nov/2026:12:00:02 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 400 120',
        now=11.0,
    )
    assert any(a["attack_type"] == "Cross-Site Scripting (XSS)" and a["severity"] == "HIGH" for a in xss)

    lfi = web.analyze_line(
        '91.134.10.22 - - [26/Nov/2026:12:00:03 +0000] "GET /file?name=../../../../etc/passwd HTTP/1.1" 403 95',
        now=12.0,
    )
    assert any(a["attack_type"] == "Path Traversal" and a["severity"] == "HIGH" for a in lfi)

    dir_alerts = []
    for i in range(11):
        dir_alerts.extend(
            web.analyze_line(
                f'198.51.100.9 - - [26/Nov/2026:12:00:{10 + i:02d} +0000] "GET /admin{i} HTTP/1.1" 404 162',
                now=20.0 + i,
            )
        )
    assert any(a["attack_type"] == "Web Directory Brute-Force" for a in dir_alerts)


def test_threat_intel_mitre_and_geoip_enrichment() -> None:
    enricher = ThreatIntelEnricher(abuseipdb_key="")
    enriched = enricher.enrich_alert(
        {
            "attack_type": "SQL Injection",
            "source_ip": "45.155.205.88",
            "target": "HTTP/GET /login",
            "severity": "CRITICAL",
        }
    )
    assert enriched["mitre_id"] == "T1190"
    assert enriched["mitre_tactic"] == "Initial Access"
    assert enriched["country"] != "Unknown"
    assert 0 < enriched["reputation_score"] <= 100


def test_firewall_whitelist_ttl_and_audit(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "soc.db")
    fw = FirewallManager(db=db, dry_run=True)

    # Whitelisted IP must never be blocked
    db.add_whitelist_ip("203.0.113.10", "Admin Bastion")
    with pytest.raises(ValueError, match="Whitelist"):
        fw.block_ip("203.0.113.10", "Should fail")

    # Block with TTL and verify expiration cleanup
    res = fw.block_ip("203.0.113.55", "Brute-force", ttl_minutes=30)
    assert res["success"] is True
    assert res["record"]["expires_at"] is not None
    assert db.is_ip_blocked("203.0.113.55") is True

    # Simulate past expiration timestamp
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.add_blocked_ip("203.0.113.55", "Expired ban", expires_at=past)
    expired = fw.cleanup_expired_blocks()
    assert "203.0.113.55" in expired
    assert db.is_ip_blocked("203.0.113.55") is False

    # Audit log persistence
    entry = db.add_audit_log("admin", "MANUAL_BLOCK", "203.0.113.55", "Unit test")
    assert entry["action"] == "MANUAL_BLOCK"
    assert len(db.get_audit_logs()) == 1


def test_offline_file_analyzer_log_and_pcap(tmp_path: Path) -> None:
    fa = FileAnalyzer()

    log_file = generate_sample_log(tmp_path / "sample.log")
    log_report = fa.analyze_bytes(log_file.read_bytes(), "sample.log")
    assert log_report["threats_found"] >= 2

    pcap_file = generate_sample_pcap(tmp_path / "sample.pcap")
    pcap_report = fa.analyze_bytes(pcap_file.read_bytes(), "sample.pcap")
    detected_types = {a["attack_type"] for a in pcap_report["alerts"]}
    assert "Port Scan (SYN Flood)" in detected_types
    assert "ARP Spoofing" in detected_types
    assert "Suspicious DNS Query" in detected_types


def test_jwt_auth_manager_sign_and_verify() -> None:
    auth = AuthManager(username="admin", password="secret-password", secret_key="unit-test-secret", enabled=True)
    assert auth.verify_credentials("admin", "secret-password") is True
    assert auth.verify_credentials("admin", "wrong") is False

    token = auth.create_token("admin")
    payload = auth.verify_token(token)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert auth.verify_token(token + "tampered") is None


def test_discord_notifier_validation() -> None:
    notifier = DiscordNotifier(webhook_url="")
    assert notifier.is_configured is False
    with pytest.raises(ValueError):
        notifier.set_webhook_url("http://insecure-url")
    notifier.set_webhook_url("https://discord.com/api/webhooks/12345/abcdef")
    assert notifier.is_configured is True
