"""FastAPI server, WebSocket hub, JWT auth, SOAR automation, and REST APIs for Nutanteg SOC."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import os
import platform
import random
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.auth import AuthManager
from core.file_analyzer import FileAnalyzer
from core.firewall_manager import FirewallManager
from core.log_analyzer import LogAnalyzer
from core.notifier import DiscordNotifier
from core.packet_sniffer import SCAPY_AVAILABLE, PacketSniffer
from core.threat_intel import ThreatIntelEnricher
from core.web_log_analyzer import WebLogAnalyzer
from database.db import DatabaseManager

if SCAPY_AVAILABLE:
    from scapy.layers.dns import DNS, DNSQR  # type: ignore
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.l2 import ARP  # type: ignore

logging.basicConfig(
    level=os.getenv("NUTANTEG_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("nutanteg.main")

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


class ConnectionManager:
    """Manages active WebSocket clients and broadcasts real-time SOC events."""

    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.add(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)

    async def broadcast(self, event_type: str, payload: Any) -> None:
        message = {"type": event_type, "data": payload}
        targets = list(self._connections)

        stale: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        for ws in stale:
            self._connections.discard(ws)


# ---------- Pydantic Schemas ----------
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class AutoBlockRequest(BaseModel):
    enabled: bool
    ttl_minutes: Optional[int] = Field(default=None, ge=0, le=43200)


class BlockIPRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(default="Manual SOC intervention", max_length=200)
    ttl_minutes: Optional[int] = Field(default=None, ge=0, le=43200)


class UnblockIPRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)


class WhitelistRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)
    note: str = Field(default="Trusted host", max_length=160)


class DiscordSettingsRequest(BaseModel):
    webhook_url: str = Field(default="", max_length=500)


class SOCRuntime:
    """Holds shared application state, analyzers, SOAR integrations, and background tasks."""

    def __init__(self) -> None:
        dry_run_env = os.getenv("NUTANTEG_DRY_RUN", "true").strip().lower()
        dry_run = dry_run_env not in ("0", "false", "no")
        force_sim_env = os.getenv("NUTANTEG_SIMULATION_MODE", "false").strip().lower()
        force_sim = force_sim_env in ("1", "true", "yes")
        log_path_env = os.getenv("NUTANTEG_LOG_PATH") or None
        web_log_path_env = os.getenv("NUTANTEG_WEB_LOG_PATH") or None
        db_path_env = os.getenv("NUTANTEG_DB_PATH") or str(BASE_DIR / "data" / "nutanteg.db")

        self.db = DatabaseManager(db_path=db_path_env)
        self.firewall = FirewallManager(db=self.db, dry_run=dry_run)
        self.file_analyzer = FileAnalyzer()
        self.threat_intel = ThreatIntelEnricher()
        self.discord = DiscordNotifier()
        self.auth = AuthManager()
        self.ws_manager = ConnectionManager()

        self.auto_block: bool = False
        self.default_ttl_minutes: int = 60  # Default 1h TTL for auto-blocks (0 = permanent)
        self._simulation_running: bool = False

        self.log_analyzer = LogAnalyzer(
            log_path=log_path_env,
            on_alert=self.handle_alert,
            on_metric=self.handle_metric,
        )
        self.web_log_analyzer = WebLogAnalyzer(
            log_path=web_log_path_env,
            on_alert=self.handle_alert,
            on_metric=self.handle_metric,
        )
        self.packet_sniffer = PacketSniffer(
            on_alert=self.handle_alert,
            on_metric=self.handle_metric,
            force_simulation=force_sim,
        )
        self._bg_tasks: List[asyncio.Task[Any]] = []

    def handle_metric(self, key: str, amount: int = 1) -> None:
        self.db.increment_metric(key, amount)

    async def record_audit(self, actor: str, action: str, target: str = "", details: str = "") -> Dict[str, Any]:
        entry = self.db.add_audit_log(actor=actor, action=action, target=target, details=details)
        if entry:
            await self.ws_manager.broadcast("audit_log", entry)
        return entry

    def get_system_status(self) -> Dict[str, Any]:
        is_active = self.packet_sniffer.mode == "active"
        return {
            "mode": "Active" if is_active else "Simulation Mode",
            "sniffer_mode": self.packet_sniffer.mode,
            "status_reason": self.packet_sniffer.status_reason,
            "auto_block": self.auto_block,
            "default_ttl_minutes": self.default_ttl_minutes,
            "dry_run": self.firewall.dry_run,
            "discord_configured": self.discord.is_configured,
            "auth_enabled": self.auth.enabled,
            "log_file": str(self.log_analyzer.log_path),
            "web_log_file": str(self.web_log_analyzer.log_path),
            "os": platform.system(),
            "scapy_available": SCAPY_AVAILABLE,
        }

    async def handle_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich alert with MITRE + GeoIP, persist, trigger Discord/Auto-Block, and broadcast."""
        enriched = self.threat_intel.enrich_alert(alert_data)
        saved = self.db.add_alert(
            attack_type=enriched["attack_type"],
            source_ip=enriched["source_ip"],
            target=enriched["target"],
            severity=enriched["severity"],
            source_module=enriched.get("source_module", "core"),
            details=enriched.get("details", ""),
            mitre_id=enriched.get("mitre_id", ""),
            mitre_tactic=enriched.get("mitre_tactic", ""),
            country=enriched.get("country", "Unknown"),
            latitude=enriched.get("latitude", 0.0),
            longitude=enriched.get("longitude", 0.0),
            reputation_score=enriched.get("reputation_score", 0),
        )
        await self.ws_manager.broadcast("new_alert", saved)

        # Discord SOAR alert for CRITICAL threats only (non-blocking)
        if saved["severity"] == "CRITICAL" and self.discord.is_configured:
            asyncio.create_task(self.discord.notify_critical_alert(saved))

        # Automated SOAR containment for Critical/High threats when Auto-Block is enabled
        if self.auto_block and saved["severity"] in ("CRITICAL", "HIGH"):
            try:
                ttl = self.default_ttl_minutes if self.default_ttl_minutes > 0 else None
                block_result = self.firewall.block_ip(
                    ip=saved["source_ip"],
                    reason=f"Auto-Block: {saved['attack_type']} ({saved['severity']})",
                    auto_blocked=True,
                    ttl_minutes=ttl,
                )
                if (
                    block_result.get("success")
                    and block_result.get("record")
                    and not block_result.get("already_blocked")
                ):
                    await self.ws_manager.broadcast("ip_blocked", block_result["record"])
                    await self.record_audit(
                        actor="SOAR-Engine",
                        action="AUTO_BLOCK",
                        target=saved["source_ip"],
                        details=f"{saved['attack_type']} ({saved['mitre_id']})"
                        + (f" | TTL {ttl}m" if ttl else " | Permanent"),
                    )
            except ValueError as exc:
                logger.info("Auto-Block skipped for %s: %s", saved["source_ip"], exc)

        await self.ws_manager.broadcast("stats_update", self.db.get_dashboard_stats())
        return saved

    async def _stats_heartbeat(self) -> None:
        try:
            while True:
                await asyncio.sleep(5)
                await self.ws_manager.broadcast("stats_update", self.db.get_dashboard_stats())
                await self.ws_manager.broadcast("system_status", self.get_system_status())
        except asyncio.CancelledError:
            pass

    async def _ttl_expiration_worker(self) -> None:
        """Periodically unblocks IPs whose temporary TTL ban has expired."""
        try:
            while True:
                await asyncio.sleep(15)
                expired_ips = self.firewall.cleanup_expired_blocks()
                for ip in expired_ips:
                    await self.ws_manager.broadcast("ip_unblocked", {"ip": ip})
                    await self.record_audit(
                        actor="SOAR-TTL",
                        action="TTL_UNBLOCK",
                        target=ip,
                        details="Temporary ban expired automatically.",
                    )
                if expired_ips:
                    await self.ws_manager.broadcast("stats_update", self.db.get_dashboard_stats())
        except asyncio.CancelledError:
            pass

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self.packet_sniffer.start(loop)
        self._bg_tasks.append(asyncio.create_task(self.log_analyzer.start(), name="log_analyzer"))
        self._bg_tasks.append(asyncio.create_task(self.web_log_analyzer.start(), name="web_log_analyzer"))
        self._bg_tasks.append(asyncio.create_task(self._stats_heartbeat(), name="stats_heartbeat"))
        self._bg_tasks.append(asyncio.create_task(self._ttl_expiration_worker(), name="ttl_worker"))
        logger.info("Nutanteg SOC runtime started.")

    async def stop(self) -> None:
        self.log_analyzer.stop()
        self.web_log_analyzer.stop()
        self.packet_sniffer.stop()
        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()
        logger.info("Nutanteg SOC runtime stopped.")

    async def run_attack_simulation(self) -> Dict[str, Any]:
        """Execute a realistic multi-vector attack scenario (Auth + Network + Web)."""
        if self._simulation_running:
            return {"started": False, "message": "An attack simulation is already running."}

        self._simulation_running = True
        try:
            ssh_attacker = f"185.220.{random.randint(10, 240)}.{random.randint(2, 250)}"
            scan_attacker = f"45.155.{random.randint(10, 240)}.{random.randint(2, 250)}"
            web_attacker = f"91.134.{random.randint(10, 240)}.{random.randint(2, 250)}"
            arp_spoof_ip = f"192.168.1.{random.randint(10, 200)}"
            dns_host = f"10.0.0.{random.randint(15, 220)}"

            # 1. SSH Brute-Force
            ts_prefix = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
            ssh_lines = [
                f"{ts_prefix} soc-gateway sshd[482{i}]: Failed password for invalid user admin "
                f"from {ssh_attacker} port {52100 + i} ssh2\n"
                for i in range(6)
            ]
            try:
                with self.log_analyzer.log_path.open("a", encoding="utf-8") as fh:
                    fh.writelines(ssh_lines)
            except OSError:
                self.handle_metric("total_logs_analyzed", len(ssh_lines))
                for line in ssh_lines:
                    for alert in self.log_analyzer.analyze_line(line, source_module="simulator"):
                        await self.handle_alert(alert)

            await asyncio.sleep(0.6)

            # 2. Web Attacks (SQLi + XSS + Path Traversal) written to monitored access.log
            clf_ts = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
            web_lines = [
                f'{web_attacker} - - [{clf_ts}] "GET /api/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 500 512\n',
                f'{web_attacker} - - [{clf_ts}] "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 400 218\n',
                f'{web_attacker} - - [{clf_ts}] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 190\n',
            ]
            try:
                with self.web_log_analyzer.log_path.open("a", encoding="utf-8") as fh:
                    fh.writelines(web_lines)
            except OSError:
                self.handle_metric("total_logs_analyzed", len(web_lines))
                for line in web_lines:
                    for alert in self.web_log_analyzer.analyze_line(line, source_module="simulator"):
                        await self.handle_alert(alert)

            await asyncio.sleep(0.6)

            # 3. Network Attacks (SYN Scan, ARP Spoofing, Suspicious DNS)
            if SCAPY_AVAILABLE:
                sim_sniffer = PacketSniffer(
                    syn_port_threshold=15,
                    syn_window_seconds=15,
                    alert_cooldown_seconds=1,
                    force_simulation=True,
                )
                for port in range(20, 42):
                    pkt = IP(src=scan_attacker, dst="10.0.0.5") / TCP(
                        sport=random.randint(40000, 60000), dport=port, flags="S"
                    )
                    self.handle_metric("total_packets_analyzed", 1)
                    for alert in sim_sniffer.inspect_packet(pkt, source_module="simulator"):
                        await self.handle_alert(alert)

                await asyncio.sleep(0.6)

                arp_legit = ARP(op=2, psrc=arp_spoof_ip, hwsrc="aa:bb:cc:11:22:33")
                arp_evil = ARP(op=2, psrc=arp_spoof_ip, hwsrc="de:ad:be:ef:00:99")
                self.handle_metric("total_packets_analyzed", 2)
                sim_sniffer.inspect_packet(arp_legit, source_module="simulator")
                for alert in sim_sniffer.inspect_packet(arp_evil, source_module="simulator"):
                    await self.handle_alert(alert)

                await asyncio.sleep(0.6)

                exfil_domain = "a9f8e7d6c5b4a3928170f1e2d3c4b5.c2.malicious-exfil.xyz"
                dns_pkt = (
                    IP(src=dns_host, dst="8.8.8.8")
                    / UDP(sport=53214, dport=53)
                    / DNS(rd=1, qd=DNSQR(qname=exfil_domain))
                )
                self.handle_metric("total_packets_analyzed", 1)
                for alert in sim_sniffer.inspect_packet(dns_pkt, source_module="simulator"):
                    await self.handle_alert(alert)

            await self.ws_manager.broadcast("stats_update", self.db.get_dashboard_stats())
            return {
                "started": True,
                "message": "Simulated SSH Brute-Force, SQLi/XSS/Path Traversal, SYN Scan, ARP Spoofing, and Suspicious DNS.",
            }
        finally:
            self._simulation_running = False


runtime = SOCRuntime()


def require_auth(authorization: Optional[str] = Header(default=None)) -> str:
    """FastAPI dependency validating Bearer JWT token when authentication is enabled."""
    if not runtime.auth.enabled:
        return "anonymous"
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in.")
    token = authorization[7:].strip()
    payload = runtime.auth.verify_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired session token.")
    return str(payload.get("sub", "admin"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    await runtime.start()
    try:
        yield
    finally:
        await runtime.stop()


app = FastAPI(
    title="Nutanteg SOC — Mini-SOAR & NIDS Dashboard",
    description="Real-time Log Analysis (IPS/SIEM), Web Attack Detection, NIDS, Threat Intel, and SOAR Platform.",
    version="2.0.0",
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------- UI & Auth Endpoints ----------
@app.get("/", include_in_schema=False)
async def serve_dashboard() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found.")
    return FileResponse(str(index_path))


@app.post("/api/auth/login")
async def api_login(payload: LoginRequest) -> Dict[str, Any]:
    if not runtime.auth.verify_credentials(payload.username, payload.password):
        await runtime.record_audit(
            actor=payload.username,
            action="LOGIN_FAILED",
            target="SOC-API",
            details="Invalid credentials submitted.",
        )
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = runtime.auth.create_token(payload.username)
    await runtime.record_audit(
        actor=payload.username,
        action="LOGIN_SUCCESS",
        target="SOC-API",
        details="Issued HS256 JWT session token.",
    )
    return {"token": token, "username": payload.username, "role": "soc_admin"}


@app.get("/api/auth/me")
async def api_auth_me(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not runtime.auth.enabled:
        return {"authenticated": True, "auth_enabled": False, "username": "anonymous"}
    if authorization and authorization.startswith("Bearer "):
        payload = runtime.auth.verify_token(authorization[7:].strip())
        if payload:
            return {
                "authenticated": True,
                "auth_enabled": True,
                "username": payload.get("sub", "admin"),
            }
    return {"authenticated": False, "auth_enabled": True, "username": None}


# ---------- Dashboard & Status ----------
@app.get("/api/status")
async def api_status() -> Dict[str, Any]:
    return runtime.get_system_status()


@app.get("/api/dashboard")
async def api_dashboard() -> Dict[str, Any]:
    return {
        "status": runtime.get_system_status(),
        "stats": runtime.db.get_dashboard_stats(),
        "alerts": runtime.db.get_recent_alerts(limit=100),
        "blocked_ips": runtime.db.get_blocked_ips(),
        "whitelist": runtime.db.get_whitelist(),
        "audit_logs": runtime.db.get_audit_logs(limit=60),
    }


# ---------- Settings & Discord SOAR ----------
@app.post("/api/settings/auto-block")
async def api_toggle_auto_block(
    payload: AutoBlockRequest,
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    runtime.auto_block = payload.enabled
    if payload.ttl_minutes is not None:
        runtime.default_ttl_minutes = payload.ttl_minutes
    status = runtime.get_system_status()
    await runtime.ws_manager.broadcast("system_status", status)
    await runtime.record_audit(
        actor=actor,
        action="AUTO_BLOCK_TOGGLE",
        target="SOAR",
        details=f"enabled={runtime.auto_block}, default_ttl={runtime.default_ttl_minutes}m",
    )
    return {"success": True, "auto_block": runtime.auto_block, "status": status}


@app.post("/api/settings/discord")
async def api_update_discord(
    payload: DiscordSettingsRequest,
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    try:
        runtime.discord.set_webhook_url(payload.webhook_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    status = runtime.get_system_status()
    await runtime.ws_manager.broadcast("system_status", status)
    await runtime.record_audit(
        actor=actor,
        action="DISCORD_WEBHOOK_UPDATE",
        target="Discord",
        details="Webhook configured" if runtime.discord.is_configured else "Webhook cleared",
    )
    return {"success": True, "discord_configured": runtime.discord.is_configured}


@app.post("/api/settings/discord/test")
async def api_test_discord(actor: str = Depends(require_auth)) -> Dict[str, Any]:
    ok, msg = await runtime.discord.send_test_message()
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    await runtime.record_audit(actor=actor, action="DISCORD_WEBHOOK_TEST", target="Discord", details=msg)
    return {"success": True, "message": msg}


# ---------- Firewall & Whitelist ----------
@app.post("/api/firewall/block")
async def api_block_ip(
    payload: BlockIPRequest,
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    try:
        ttl = payload.ttl_minutes if payload.ttl_minutes and payload.ttl_minutes > 0 else None
        result = runtime.firewall.block_ip(
            ip=payload.ip,
            reason=payload.reason,
            auto_blocked=False,
            ttl_minutes=ttl,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not result["success"]:
        raise HTTPException(status_code=500, detail=result["message"])

    if result.get("record") and not result.get("already_blocked"):
        await runtime.ws_manager.broadcast("ip_blocked", result["record"])
        await runtime.record_audit(
            actor=actor,
            action="MANUAL_BLOCK",
            target=result["record"]["ip"],
            details=f"{payload.reason}" + (f" | TTL {ttl}m" if ttl else " | Permanent"),
        )
    await runtime.ws_manager.broadcast("stats_update", runtime.db.get_dashboard_stats())
    return result


@app.post("/api/firewall/unblock")
async def api_unblock_ip(
    payload: UnblockIPRequest,
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    try:
        result = runtime.firewall.unblock_ip(payload.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not result["success"]:
        raise HTTPException(status_code=500, detail=result["message"])

    await runtime.ws_manager.broadcast("ip_unblocked", {"ip": result["ip"]})
    await runtime.record_audit(actor=actor, action="UNBLOCK_IP", target=result["ip"], details="Removed firewall block")
    await runtime.ws_manager.broadcast("stats_update", runtime.db.get_dashboard_stats())
    return result


@app.get("/api/whitelist")
async def api_get_whitelist() -> List[Dict[str, Any]]:
    return runtime.db.get_whitelist()


@app.post("/api/whitelist")
async def api_add_whitelist(
    payload: WhitelistRequest,
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    try:
        clean_ip = runtime.firewall.validate_ip(payload.ip, allow_loopback=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = runtime.db.add_whitelist_ip(clean_ip, payload.note)
    await runtime.ws_manager.broadcast("whitelist_updated", runtime.db.get_whitelist())
    await runtime.record_audit(actor=actor, action="WHITELIST_ADD", target=clean_ip, details=payload.note)
    return {"success": True, "record": record}


@app.delete("/api/whitelist/{ip}")
async def api_remove_whitelist(
    ip: str,
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    removed = runtime.db.remove_whitelist_ip(ip)
    if not removed:
        raise HTTPException(status_code=404, detail=f"IP {ip} not found in whitelist.")
    await runtime.ws_manager.broadcast("whitelist_updated", runtime.db.get_whitelist())
    await runtime.record_audit(actor=actor, action="WHITELIST_REMOVE", target=ip, details="Removed trusted IP")
    return {"success": True, "ip": ip}


@app.get("/api/audit-logs")
async def api_audit_logs(limit: int = Query(default=60, ge=1, le=500)) -> List[Dict[str, Any]]:
    return runtime.db.get_audit_logs(limit=limit)


# ---------- Report Export (CSV / JSON) ----------
@app.get("/api/reports/export")
async def api_export_report(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    actor: str = Depends(require_auth),
) -> Response:
    alerts = runtime.db.get_recent_alerts(limit=1000)
    blocked = runtime.db.get_blocked_ips()
    stats = runtime.db.get_dashboard_stats()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    await runtime.record_audit(
        actor=actor,
        action="REPORT_EXPORT",
        target=format.upper(),
        details=f"Exported {len(alerts)} alerts and {len(blocked)} blocked IPs.",
    )

    if format == "json":
        payload = {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "platform": "Nutanteg SOC",
            "stats": stats,
            "blocked_ips": blocked,
            "alerts": alerts,
        }
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="nutanteg_soc_report_{stamp}.json"'},
        )

    buf = io.StringIO()
    fieldnames = [
        "id",
        "timestamp",
        "severity",
        "attack_type",
        "mitre_id",
        "mitre_tactic",
        "source_ip",
        "country",
        "reputation_score",
        "target",
        "source_module",
        "details",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in alerts:
        writer.writerow({k: row.get(k, "") for k in fieldnames})

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="nutanteg_soc_report_{stamp}.csv"'},
    )


# ---------- Offline Upload & Simulation ----------
@app.post("/api/analyze/upload")
async def api_analyze_upload(
    file: UploadFile = File(...),
    actor: str = Depends(require_auth),
) -> Dict[str, Any]:
    filename = file.filename or "uploaded.log"
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(content) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds the 25 MB upload limit.")

    try:
        report = runtime.file_analyzer.analyze_bytes(content, filename)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    runtime.handle_metric(report["metric_key"], report["items_analyzed"])
    persisted_alerts: List[Dict[str, Any]] = []
    for alert in report["alerts"]:
        saved = await runtime.handle_alert(alert)
        persisted_alerts.append(saved)

    if not persisted_alerts:
        await runtime.ws_manager.broadcast("stats_update", runtime.db.get_dashboard_stats())

    await runtime.record_audit(
        actor=actor,
        action="FILE_ANALYZE",
        target=filename,
        details=f"{report['items_analyzed']} items analyzed, {len(persisted_alerts)} threats found.",
    )
    return {
        "success": True,
        "filename": report["filename"],
        "file_type": report["file_type"],
        "items_analyzed": report["items_analyzed"],
        "threats_found": len(persisted_alerts),
        "alerts": persisted_alerts,
    }


@app.post("/api/simulate")
async def api_simulate_attack(actor: str = Depends(require_auth)) -> Dict[str, Any]:
    if runtime._simulation_running:
        return {"started": False, "message": "Simulation is already in progress."}
    await runtime.record_audit(
        actor=actor,
        action="SIMULATE_ATTACK",
        target="SOC-Pipeline",
        details="Triggered multi-vector simulation (SSH, Web SQLi/XSS/LFI, SYN Scan, ARP, DNS).",
    )
    asyncio.create_task(runtime.run_attack_simulation(), name="attack_simulation")
    return {
        "started": True,
        "message": "Attack simulation triggered (SSH, Web SQLi/XSS/LFI, SYN Scan, ARP Spoofing, DNS).",
    }


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await runtime.ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "initial_state",
                "data": {
                    "status": runtime.get_system_status(),
                    "stats": runtime.db.get_dashboard_stats(),
                    "alerts": runtime.db.get_recent_alerts(limit=100),
                    "blocked_ips": runtime.db.get_blocked_ips(),
                    "whitelist": runtime.db.get_whitelist(),
                    "audit_logs": runtime.db.get_audit_logs(limit=60),
                },
            }
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await runtime.ws_manager.disconnect(websocket)
    except Exception:
        await runtime.ws_manager.disconnect(websocket)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host=os.getenv("NUTANTEG_HOST", "0.0.0.0"),
        port=int(os.getenv("NUTANTEG_PORT", "8000")),
        reload=False,
    )
