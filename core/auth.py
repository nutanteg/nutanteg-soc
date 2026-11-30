"""Lightweight HS256 JWT authentication manager with zero native C dependencies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class AuthManager:
    """Issues and verifies HS256 JWT tokens for protecting SOC administrative endpoints."""

    def __init__(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
        secret_key: Optional[str] = None,
        token_ttl_seconds: int = 86400,
        enabled: Optional[bool] = None,
    ) -> None:
        self.admin_username = username or os.getenv("NUTANTEG_ADMIN_USER", "admin")
        raw_password = password or os.getenv("NUTANTEG_ADMIN_PASS", "nutanteg2026")
        self._secret = (secret_key or os.getenv("NUTANTEG_JWT_SECRET") or secrets.token_hex(32)).encode("utf-8")
        self.token_ttl_seconds = token_ttl_seconds

        if enabled is None:
            env_flag = os.getenv("NUTANTEG_AUTH_ENABLED", "true").strip().lower()
            self.enabled = env_flag not in ("0", "false", "no")
        else:
            self.enabled = enabled

        # Store salted PBKDF2 hash instead of plaintext password
        self._salt = secrets.token_bytes(16)
        self._password_hash = self._hash_password(raw_password, self._salt)

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)

    def verify_credentials(self, username: str, password: str) -> bool:
        """Constant-time verification of username and password."""
        user_ok = hmac.compare_digest(username.strip(), self.admin_username)
        candidate = self._hash_password(password, self._salt)
        pass_ok = hmac.compare_digest(candidate, self._password_hash)
        return user_ok and pass_ok

    def create_token(self, username: str, role: str = "soc_admin") -> str:
        """Generate a signed HS256 JWT token."""
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": username,
            "role": role,
            "iat": now,
            "exp": now + self.token_ttl_seconds,
        }
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Validate HS256 signature and expiration; return payload dict or None."""
        try:
            parts = token.strip().split(".")
            if len(parts) != 3:
                return None
            header_b64, payload_b64, sig_b64 = parts
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
            actual_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(expected_sig, actual_sig):
                return None

            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            if int(payload.get("exp", 0)) < int(time.time()):
                return None
            return payload
        except Exception:
            return None
