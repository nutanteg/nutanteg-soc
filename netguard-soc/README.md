# Nutanteg SOC — Mini-SOAR & NIDS Command Center

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111%2B-009688?logo=fastapi&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-NIDS-orange)
![SQLite](https://img.shields.io/badge/SQLite-Embedded-003B57?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/Pytest-7%20Passed-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

**Nutanteg SOC** is a modular, production-ready **Mini-SOAR (Security Orchestration, Automation, and Response)** and **NIDS (Network Intrusion Detection System)** platform built with Python, FastAPI, WebSockets, and Scapy. It unifies real-time authentication log analysis (IPS/SIEM), Nginx/Apache web attack detection, live network packet inspection, MITRE ATT&CK + GeoIP threat enrichment, offline `.pcap`/`.log` forensics, Discord alerting, and automated/manual firewall mitigation inside a single enterprise dashboard with **Light/Dark theme** and **English/Turkish (`EN` / `TR`)** localization.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------+
|                         Nutanteg SOC Dashboard                              |
|  Tailwind CSS + Chart.js + Leaflet GeoIP Map | Light/Dark | EN/TR | JWT UI  |
+--------------------------------------+--------------------------------------+
                                       |  REST API (/api/*) & WebSocket (/ws)
                                       v
+-----------------------------------------------------------------------------+
|                        FastAPI Core Server (main.py)                        |
|   HS256 JWT Auth | ConnectionManager | Auto-Block & TTL Worker | Exporter   |
+-------+--------------------+--------------------+--------------------+------+
        |                    |                    |                    |
        v                    v                    v                    v
+---------------+   +----------------+   +----------------+   +---------------+
|  LogAnalyzer  |   | WebLogAnalyzer |   | PacketSniffer  |   | FileAnalyzer  |
|  (Auth SIEM)  |   | (Nginx/Apache) |   |  (Scapy NIDS)  |   | (.pcap/.log)  |
| - SSH Brute   |   | - SQLi / XSS   |   | - SYN Scan     |   | Offline scan  |
| - Unauth Root |   | - LFI / 404    |   | - ARP / DNS    |   | using engines |
+-------+-------+   +--------+-------+   +--------+-------+   +-------+-------+
        |                    |                    |                   |
        +--------------------+--------------------+-------------------+
                                     |
                                     v
                     +-------------------------------+
                     |      ThreatIntelEnricher      |
                     | MITRE ATT&CK + GeoIP + Score  |
                     |   (Optional AbuseIPDB API)    |
                     +---------------+---------------+
                                     |
          +--------------------------+--------------------------+
          v                          v                          v
+-------------------+      +-------------------+      +-------------------+
|  DatabaseManager  |      |  FirewallManager  |      |  DiscordNotifier  |
|   (SQLite3 DB)    |      | iptables/ufw/netsh|      |  Critical Embeds  |
| - alerts          |      | - DRY_RUN = True  |      |  Async Webhook    |
| - blocked_ips     |      | - IP Whitelist    |      |                   |
| - whitelist       |      | - TTL Auto-Expire |      |                   |
| - audit_logs      |      +-------------------+      +-------------------+
+-------------------+
```

---

## Key Features

- **Real-Time Auth Log Analyzer (`core/log_analyzer.py`):**
  - Continuously tails `/var/log/auth.log` (or falls back to `data/auth.log` on Windows/non-root hosts).
  - Sliding-window detector raises `HIGH` **SSH Brute-Force** alerts (5+ failed logins in 60s) and `CRITICAL` **Unauthorized Access** alerts.
- **Web Attack Log Analyzer (`core/web_log_analyzer.py`):**
  - Monitors Nginx/Apache access logs (and uploaded `.log` files) for **SQL Injection (`CRITICAL`)**, **Cross-Site Scripting (`HIGH`)**, **Path Traversal (`HIGH`)**, and **Web Directory Brute-Force (`MEDIUM`)**.
- **Network Intrusion Detection (`core/packet_sniffer.py`):**
  - Live Scapy capture detecting **Port Scan (SYN Flood)**, **ARP Spoofing**, and **Suspicious DNS Queries** (tunneling/high-entropy domains).
  - Automatically falls back to **Simulation/Safe Mode** if raw socket permissions or Npcap/libpcap are unavailable.
- **MITRE ATT&CK & GeoIP Threat Intelligence (`core/threat_intel.py`):**
  - Maps every alert to its MITRE ATT&CK technique (`T1110.001`, `T1190`, `T1059.007`, `T1083`, `T1046`, `T1557.002`, `T1071.004`), GeoIP coordinates, and 0–100 IP reputation score (with optional live **AbuseIPDB** lookup).
  - Plots attacker origins live on an interactive **Leaflet.js OpenStreetMap** (API-key free, synced with Light/Dark mode).
- **SOAR Mitigation, Whitelist, TTL Bans & Audit Trail (`core/firewall_manager.py`, `database/db.py`):**
  - Cross-platform `iptables`/`ufw` (Linux) and `netsh advfirewall` (Windows), defaulting to safe `DRY_RUN = True`.
  - **IP Whitelist** prevents trusted admin IPs from ever being blocked.
  - **TTL Bans** (`15m`, `1h`, `24h`, or `Permanent`) automatically expire and unblock via a background worker.
  - **Audit Log** records every analyst login, block/unblock, whitelist change, and report export.
- **Discord Critical Alert Webhook (`core/notifier.py`):**
  - Streams rich Discord Embeds for `CRITICAL` alerts with one-click test verification from the UI.
- **JWT Auth & Incident Report Export (`core/auth.py`, `main.py`):**
  - HS256 JWT authentication protects administrative and firewall endpoints (default demo login: `admin` / `nutanteg2026`).
  - One-click **CSV** and **JSON** incident report downloads.
- **Enterprise UX & Automated Testing:**
  - **Light & Dark Mode** toggle + **English (default) / Turkish (`EN` / `TR`)** live switcher.
  - Built-in **Simulate Attack** button, `pytest` unit test suite, and **GitHub Actions CI**.

---

## Project Structure

```text
nutanteg-soc/
├── .github/workflows/ci.yml # GitHub Actions CI (Python 3.10 & 3.11 + pytest)
├── core/
│   ├── __init__.py
│   ├── auth.py              # HS256 JWT & PBKDF2 authentication manager
│   ├── file_analyzer.py     # Offline .pcap and auth/web .log threat parser
│   ├── firewall_manager.py  # Cross-platform iptables/ufw/netsh blocker (Dry-Run, Whitelist, TTL)
│   ├── log_analyzer.py      # Real-time auth.log tailing & SSH brute-force detection
│   ├── notifier.py          # Discord Webhook embed notifier for Critical alerts
│   ├── packet_sniffer.py    # Scapy NIDS (SYN scan, ARP spoof, suspicious DNS)
│   ├── threat_intel.py      # MITRE ATT&CK mapping, GeoIP, & AbuseIPDB enrichment
│   └── web_log_analyzer.py  # Nginx/Apache SQLi, XSS, Path Traversal, 404 flood detector
├── database/
│   ├── __init__.py
│   └── db.py                # Thread-safe SQLite manager (alerts, blocks, whitelist, audit, KPIs)
├── static/
│   ├── index.html           # Enterprise SOC Dashboard (Leaflet, Chart.js, Light/Dark, EN/TR)
│   └── app.js               # WebSocket client, i18n, JWT auth, tabs, and drag-and-drop upload
├── tests/
│   ├── simulate_attack.py   # CLI attack simulator & sample .log/.pcap generator
│   └── test_nutanteg.py     # Pytest unit & integration test suite
├── main.py                  # FastAPI server, REST APIs, WebSocket hub, background workers
├── Dockerfile               # Containerized deployment image
├── requirements.txt         # Python dependencies
├── .env.example             # Environment variable template
├── .gitignore               # Git ignore rules
├── LICENSE                  # MIT License
└── README.md                # Documentation
```

---

## Installation & Quick Start

### Option 1: Local Python Setup (Python 3.10+)

```bash
# Create and activate a virtual environment
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Launch the SOC dashboard
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser and sign in with the default demo credentials (`admin` / `nutanteg2026`).

### Option 2: Docker (Single Command)

```bash
docker build -t nutanteg-soc .
docker run --rm -p 8000:8000 --name nutanteg-soc nutanteg-soc
```

---

## Configuration (Environment Variables)

See [`.env.example`](.env.example) for all available options:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NUTANTEG_DRY_RUN` | `true` | Log firewall commands safely without altering host networking. |
| `NUTANTEG_SIMULATION_MODE` | `false` | Force `Simulation/Safe Mode` without raw socket capture. |
| `NUTANTEG_AUTH_ENABLED` | `true` | Protect mutating/SOAR APIs with HS256 JWT authentication. |
| `NUTANTEG_ADMIN_USER` / `PASS` | `admin` / `nutanteg2026` | Analyst login credentials (change in production). |
| `NUTANTEG_DISCORD_WEBHOOK_URL` | *(empty)* | Discord webhook URL for `CRITICAL` alert embeds. |
| `NUTANTEG_ABUSEIPDB_KEY` | *(empty)* | Optional AbuseIPDB v2 API key for live IP reputation scoring. |

---

## Running Tests & Attack Simulation

```bash
# Run automated pytest suite
pytest -v tests/test_nutanteg.py

# Generate sample forensic .log and .pcap files for offline upload testing
python tests/simulate_attack.py --mode generate --out-dir data/samples
```

---

## Legal Disclaimer

> **For Educational and Authorized Defensive Use Only.**
>
> Nutanteg SOC is designed for defensive security monitoring, SOC workflow demonstrations, and authorized lab environments. Do **not** deploy live packet capture or active firewall blocking (`NUTANTEG_DRY_RUN=false`) on networks or systems without explicit administrative authorization. The authors assume no liability for misuse, service disruption, or unintended network lockouts.
