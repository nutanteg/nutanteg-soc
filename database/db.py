"""SQLite database management for Nutanteg SOC alerts, blocked IPs, whitelist, audit logs, and metrics."""

from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("nutanteg.database")


class DatabaseManager:
    """Thread-safe SQLite storage manager for alerts, firewall rules, whitelist, audit logs, and KPIs."""

    def __init__(self, db_path: str | Path = "data/nutanteg.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _ensure_columns(conn: sqlite3.Connection, table: str, columns: Dict[str, str]) -> None:
        existing = {
            row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        for col_name, col_def in columns.items():
            if col_name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def init_db(self) -> None:
        """Create required database tables, apply safe column migrations, and initialize metrics."""
        with self._lock:
            try:
                with self._connect() as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS alerts (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            attack_type TEXT NOT NULL,
                            source_ip TEXT NOT NULL,
                            target TEXT NOT NULL,
                            severity TEXT NOT NULL,
                            source_module TEXT NOT NULL,
                            details TEXT DEFAULT '',
                            mitre_id TEXT DEFAULT '',
                            mitre_tactic TEXT DEFAULT '',
                            country TEXT DEFAULT 'Unknown',
                            latitude REAL DEFAULT 0.0,
                            longitude REAL DEFAULT 0.0,
                            reputation_score INTEGER DEFAULT 0
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS blocked_ips (
                            ip TEXT PRIMARY KEY,
                            reason TEXT NOT NULL,
                            blocked_at TEXT NOT NULL,
                            auto_blocked INTEGER NOT NULL DEFAULT 0,
                            command_executed TEXT DEFAULT '',
                            expires_at TEXT DEFAULT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS whitelist (
                            ip TEXT PRIMARY KEY,
                            note TEXT DEFAULT '',
                            added_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audit_logs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            actor TEXT NOT NULL,
                            action TEXT NOT NULL,
                            target TEXT DEFAULT '',
                            details TEXT DEFAULT ''
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS metrics (
                            key TEXT PRIMARY KEY,
                            value INTEGER NOT NULL DEFAULT 0
                        )
                        """
                    )

                    # Safe migrations for pre-existing databases
                    self._ensure_columns(
                        conn,
                        "alerts",
                        {
                            "mitre_id": "TEXT DEFAULT ''",
                            "mitre_tactic": "TEXT DEFAULT ''",
                            "country": "TEXT DEFAULT 'Unknown'",
                            "latitude": "REAL DEFAULT 0.0",
                            "longitude": "REAL DEFAULT 0.0",
                            "reputation_score": "INTEGER DEFAULT 0",
                        },
                    )
                    self._ensure_columns(
                        conn,
                        "blocked_ips",
                        {"expires_at": "TEXT DEFAULT NULL"},
                    )

                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(id DESC)"
                    )

                    for metric_key in ("total_logs_analyzed", "total_packets_analyzed"):
                        conn.execute(
                            "INSERT OR IGNORE INTO metrics (key, value) VALUES (?, 0)",
                            (metric_key,),
                        )
                    conn.commit()
            except sqlite3.Error as exc:
                logger.exception("Failed to initialize SQLite database: %s", exc)
                raise

    @staticmethod
    def _utc_now_iso() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # ---------- Alerts ----------
    def add_alert(
        self,
        attack_type: str,
        source_ip: str,
        target: str,
        severity: str,
        source_module: str,
        details: str = "",
        timestamp: Optional[str] = None,
        mitre_id: str = "",
        mitre_tactic: str = "",
        country: str = "Unknown",
        latitude: float = 0.0,
        longitude: float = 0.0,
        reputation_score: int = 0,
    ) -> Dict[str, Any]:
        """Insert a security alert and return the stored record."""
        ts = timestamp or self._utc_now_iso()
        sev = severity.upper()
        with self._lock:
            try:
                with self._connect() as conn:
                    cursor = conn.execute(
                        """
                        INSERT INTO alerts (
                            timestamp, attack_type, source_ip, target, severity,
                            source_module, details, mitre_id, mitre_tactic,
                            country, latitude, longitude, reputation_score
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts,
                            attack_type,
                            source_ip,
                            target,
                            sev,
                            source_module,
                            details,
                            mitre_id,
                            mitre_tactic,
                            country,
                            float(latitude),
                            float(longitude),
                            int(reputation_score),
                        ),
                    )
                    alert_id = cursor.lastrowid
                    conn.commit()
                return {
                    "id": alert_id,
                    "timestamp": ts,
                    "attack_type": attack_type,
                    "source_ip": source_ip,
                    "target": target,
                    "severity": sev,
                    "source_module": source_module,
                    "details": details,
                    "mitre_id": mitre_id,
                    "mitre_tactic": mitre_tactic,
                    "country": country,
                    "latitude": float(latitude),
                    "longitude": float(longitude),
                    "reputation_score": int(reputation_score),
                }
            except sqlite3.Error as exc:
                logger.error("Failed to insert alert: %s", exc)
                raise

    def get_recent_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return the most recent security alerts ordered newest first."""
        with self._lock:
            try:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT id, timestamp, attack_type, source_ip, target, severity,
                               source_module, details, mitre_id, mitre_tactic,
                               country, latitude, longitude, reputation_score
                        FROM alerts
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                return [dict(row) for row in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to query alerts: %s", exc)
                return []

    # ---------- Blocked IPs (with TTL support) ----------
    def add_blocked_ip(
        self,
        ip: str,
        reason: str,
        auto_blocked: bool = False,
        command_executed: str = "",
        expires_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record a blocked IP address in the database."""
        blocked_at = self._utc_now_iso()
        with self._lock:
            try:
                with self._connect() as conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO blocked_ips
                            (ip, reason, blocked_at, auto_blocked, command_executed, expires_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (ip, reason, blocked_at, int(auto_blocked), command_executed, expires_at),
                    )
                    conn.commit()
                return {
                    "ip": ip,
                    "reason": reason,
                    "blocked_at": blocked_at,
                    "auto_blocked": bool(auto_blocked),
                    "command_executed": command_executed,
                    "expires_at": expires_at,
                }
            except sqlite3.Error as exc:
                logger.error("Failed to store blocked IP %s: %s", ip, exc)
                raise

    def remove_blocked_ip(self, ip: str) -> bool:
        """Remove an IP address from the blocked list. Returns True if deleted."""
        with self._lock:
            try:
                with self._connect() as conn:
                    cursor = conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
                    conn.commit()
                    return cursor.rowcount > 0
            except sqlite3.Error as exc:
                logger.error("Failed to remove blocked IP %s: %s", ip, exc)
                return False

    def is_ip_blocked(self, ip: str) -> bool:
        with self._lock:
            try:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT 1 FROM blocked_ips WHERE ip = ? LIMIT 1", (ip,)
                    ).fetchone()
                    return row is not None
            except sqlite3.Error as exc:
                logger.error("Failed to check blocked IP %s: %s", ip, exc)
                return False

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        with self._lock:
            try:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT ip, reason, blocked_at, auto_blocked, command_executed, expires_at
                        FROM blocked_ips
                        ORDER BY blocked_at DESC
                        """
                    ).fetchall()
                result: List[Dict[str, Any]] = []
                for row in rows:
                    item = dict(row)
                    item["auto_blocked"] = bool(item["auto_blocked"])
                    result.append(item)
                return result
            except sqlite3.Error as exc:
                logger.error("Failed to fetch blocked IPs: %s", exc)
                return []

    def get_expired_blocked_ips(self, now_iso: Optional[str] = None) -> List[str]:
        """Return IP addresses whose TTL ban has expired."""
        cutoff = now_iso or self._utc_now_iso()
        with self._lock:
            try:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT ip FROM blocked_ips
                        WHERE expires_at IS NOT NULL AND expires_at <= ?
                        """,
                        (cutoff,),
                    ).fetchall()
                return [row["ip"] for row in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to query expired bans: %s", exc)
                return []

    # ---------- IP Whitelist ----------
    def add_whitelist_ip(self, ip: str, note: str = "") -> Dict[str, Any]:
        added_at = self._utc_now_iso()
        with self._lock:
            try:
                with self._connect() as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO whitelist (ip, note, added_at) VALUES (?, ?, ?)",
                        (ip, note, added_at),
                    )
                    conn.commit()
                return {"ip": ip, "note": note, "added_at": added_at}
            except sqlite3.Error as exc:
                logger.error("Failed to add whitelist IP %s: %s", ip, exc)
                raise

    def remove_whitelist_ip(self, ip: str) -> bool:
        with self._lock:
            try:
                with self._connect() as conn:
                    cursor = conn.execute("DELETE FROM whitelist WHERE ip = ?", (ip,))
                    conn.commit()
                    return cursor.rowcount > 0
            except sqlite3.Error as exc:
                logger.error("Failed to remove whitelist IP %s: %s", ip, exc)
                return False

    def is_ip_whitelisted(self, ip: str) -> bool:
        with self._lock:
            try:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT 1 FROM whitelist WHERE ip = ? LIMIT 1", (ip,)
                    ).fetchone()
                    return row is not None
            except sqlite3.Error as exc:
                logger.error("Failed to check whitelist IP %s: %s", ip, exc)
                return False

    def get_whitelist(self) -> List[Dict[str, Any]]:
        with self._lock:
            try:
                with self._connect() as conn:
                    rows = conn.execute(
                        "SELECT ip, note, added_at FROM whitelist ORDER BY added_at DESC"
                    ).fetchall()
                return [dict(row) for row in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to query whitelist: %s", exc)
                return []

    # ---------- Audit Logs ----------
    def add_audit_log(
        self,
        actor: str,
        action: str,
        target: str = "",
        details: str = "",
    ) -> Dict[str, Any]:
        ts = self._utc_now_iso()
        with self._lock:
            try:
                with self._connect() as conn:
                    cursor = conn.execute(
                        """
                        INSERT INTO audit_logs (timestamp, actor, action, target, details)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (ts, actor, action, target, details),
                    )
                    log_id = cursor.lastrowid
                    conn.commit()
                return {
                    "id": log_id,
                    "timestamp": ts,
                    "actor": actor,
                    "action": action,
                    "target": target,
                    "details": details,
                }
            except sqlite3.Error as exc:
                logger.error("Failed to insert audit log: %s", exc)
                return {}

    def get_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            try:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT id, timestamp, actor, action, target, details
                        FROM audit_logs
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                return [dict(row) for row in rows]
            except sqlite3.Error as exc:
                logger.error("Failed to query audit logs: %s", exc)
                return []

    # ---------- Metrics & KPIs ----------
    def increment_metric(self, key: str, amount: int = 1) -> int:
        if amount <= 0:
            return self.get_metric(key)
        with self._lock:
            try:
                with self._connect() as conn:
                    conn.execute(
                        """
                        INSERT INTO metrics (key, value) VALUES (?, ?)
                        ON CONFLICT(key) DO UPDATE SET value = value + excluded.value
                        """,
                        (key, amount),
                    )
                    row = conn.execute(
                        "SELECT value FROM metrics WHERE key = ?", (key,)
                    ).fetchone()
                    conn.commit()
                    return int(row["value"]) if row else 0
            except sqlite3.Error as exc:
                logger.error("Failed to increment metric %s: %s", key, exc)
                return 0

    def get_metric(self, key: str) -> int:
        with self._lock:
            try:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT value FROM metrics WHERE key = ?", (key,)
                    ).fetchone()
                    return int(row["value"]) if row else 0
            except sqlite3.Error as exc:
                logger.error("Failed to read metric %s: %s", key, exc)
                return 0

    def get_dashboard_stats(self) -> Dict[str, Any]:
        with self._lock:
            try:
                with self._connect() as conn:
                    metric_rows = conn.execute("SELECT key, value FROM metrics").fetchall()
                    metrics = {row["key"]: int(row["value"]) for row in metric_rows}
                    total_logs = metrics.get("total_logs_analyzed", 0)
                    total_packets = metrics.get("total_packets_analyzed", 0)

                    active_threats_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM alerts WHERE severity IN ('CRITICAL', 'HIGH')"
                    ).fetchone()
                    active_threats = int(active_threats_row["cnt"]) if active_threats_row else 0

                    blocked_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM blocked_ips"
                    ).fetchone()
                    blocked_count = int(blocked_row["cnt"]) if blocked_row else 0

                    dist_rows = conn.execute(
                        """
                        SELECT attack_type, COUNT(*) AS cnt
                        FROM alerts
                        GROUP BY attack_type
                        ORDER BY cnt DESC
                        """
                    ).fetchall()
                    attack_distribution = {
                        row["attack_type"]: int(row["cnt"]) for row in dist_rows
                    }
                    top_attack_type = dist_rows[0]["attack_type"] if dist_rows else "None"

                    timeline_rows = conn.execute(
                        """
                        SELECT substr(timestamp, 12, 5) AS bucket, COUNT(*) AS cnt
                        FROM alerts
                        GROUP BY substr(timestamp, 1, 16)
                        ORDER BY substr(timestamp, 1, 16) DESC
                        LIMIT 12
                        """
                    ).fetchall()
                    timeline = [
                        {"label": row["bucket"], "count": int(row["cnt"])}
                        for row in reversed(timeline_rows)
                    ]

                return {
                    "total_analyzed": total_logs + total_packets,
                    "total_logs_analyzed": total_logs,
                    "total_packets_analyzed": total_packets,
                    "active_threats": active_threats,
                    "blocked_ips_count": blocked_count,
                    "top_attack_type": top_attack_type,
                    "attack_distribution": attack_distribution,
                    "timeline": timeline,
                }
            except sqlite3.Error as exc:
                logger.error("Failed to compute dashboard stats: %s", exc)
                return {
                    "total_analyzed": 0,
                    "total_logs_analyzed": 0,
                    "total_packets_analyzed": 0,
                    "active_threats": 0,
                    "blocked_ips_count": 0,
                    "top_attack_type": "None",
                    "attack_distribution": {},
                    "timeline": [],
                }
