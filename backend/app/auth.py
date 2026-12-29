from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Optional

from .config import AUTH_FILE, SESSION_TTL_SECONDS, STATE_DIR, ensure_state_dir

PBKDF2_ITERATIONS = 200_000
SESSION_SECRET_FILE = STATE_DIR / "session.secret"
REVOKED_FILE = STATE_DIR / "revoked_sessions.json"


def _set_private_perms(path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _hash_password(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def _load_or_init_auth() -> dict:
    ensure_state_dir()
    if AUTH_FILE.exists():
        try:
            data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("password_hash") and data.get("salt"):
                return data
        except Exception:
            pass
    default_pw = os.getenv("SHAREBOX_DEFAULT_PASSWORD", "admin")
    salt_hex, hash_hex = _hash_password(default_pw)
    record = {
        "username": "admin",
        "salt": salt_hex,
        "password_hash": hash_hex,
        "must_change_password": os.getenv("SHAREBOX_MODE", "mock") == "live",
        "updated_at": int(time.time()),
    }
    AUTH_FILE.write_text(json.dumps(record, indent=2), encoding="utf-8")
    _set_private_perms(AUTH_FILE)
    return record


def verify_credentials(username: str, password: str) -> bool:
    record = _load_or_init_auth()
    if not hmac.compare_digest(username, str(record.get("username", "admin"))):
        return False
    _, candidate = _hash_password(password, record["salt"])
    return hmac.compare_digest(candidate, record["password_hash"])


def get_admin_info() -> dict:
    record = _load_or_init_auth()
    return {
        "username": record.get("username", "admin"),
        "must_change_password": bool(record.get("must_change_password", False)),
    }


def change_password(current_password: str, new_password: str) -> bool:
    record = _load_or_init_auth()
    _, candidate = _hash_password(current_password, record["salt"])
    if not hmac.compare_digest(candidate, record["password_hash"]):
        return False
    salt_hex, hash_hex = _hash_password(new_password)
    record["salt"] = salt_hex
    record["password_hash"] = hash_hex
    record["must_change_password"] = False
    record["updated_at"] = int(time.time())
    AUTH_FILE.write_text(json.dumps(record, indent=2), encoding="utf-8")
    _set_private_perms(AUTH_FILE)
    return True


def _load_session_secret() -> bytes:
    ensure_state_dir()
    if SESSION_SECRET_FILE.exists():
        try:
            raw = SESSION_SECRET_FILE.read_bytes()
            if len(raw) >= 32:
                return raw
        except OSError:
            pass
    secret = secrets.token_bytes(32)
    SESSION_SECRET_FILE.write_bytes(secret)
    _set_private_perms(SESSION_SECRET_FILE)
    return secret


class SessionStore:
    """HMAC-SHA256 signed persistent session store with explicit revocation."""

    def __init__(self) -> None:
        self._secret: Optional[bytes] = None
        self._revoked: dict[str, int] = {}
        self._loaded_revoked = False

    def _get_secret(self) -> bytes:
        if self._secret is None:
            self._secret = _load_session_secret()
        return self._secret

    def _ensure_revoked(self) -> None:
        if self._loaded_revoked:
            return
        self._loaded_revoked = True
        if REVOKED_FILE.exists():
            try:
                data = json.loads(REVOKED_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._revoked = {k: int(v) for k, v in data.items()}
            except Exception:
                self._revoked = {}

    def _save_revoked(self) -> None:
        now = int(time.time())
        self._revoked = {k: v for k, v in self._revoked.items() if v > now}
        ensure_state_dir()
        REVOKED_FILE.write_text(json.dumps(self._revoked), encoding="utf-8")
        _set_private_perms(REVOKED_FILE)

    def create(self, username: str, role: str = "admin", source: str = "local") -> str:
        payload = {
            "jti": secrets.token_hex(12),
            "username": username,
            "role": role,
            "source": source,
            "exp": int(time.time()) + SESSION_TTL_SECONDS,
        }
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._get_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{raw}.{sig}"

    def get(self, token: Optional[str]) -> Optional[dict]:
        if not token or "." not in token:
            return None
        try:
            raw, sig = token.split(".", 1)
            expected = hmac.new(self._get_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            padded = raw + "=" * ((4 - len(raw) % 4) % 4)
            payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            if int(payload.get("exp", 0)) < int(time.time()):
                return None
            self._ensure_revoked()
            if payload.get("jti") in self._revoked:
                return None
            return {
                "username": str(payload["username"]),
                "role": str(payload.get("role", "admin")),
                "source": str(payload.get("source", "local")),
                "jti": str(payload.get("jti", "")),
                "exp": int(payload["exp"]),
            }
        except Exception:
            return None

    def delete(self, token: Optional[str]) -> None:
        sess = self.get(token)
        if not sess:
            return
        self._ensure_revoked()
        self._revoked[sess["jti"]] = sess["exp"]
        self._save_revoked()


sessions = SessionStore()


class LoginRateLimiter:
    """Bounded brute-force protection: 5 failures per key trigger 60s cooldown."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60, max_keys: int = 5000) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._failures: dict[str, list[float]] = {}

    def _prune_map(self, now: float) -> None:
        if len(self._failures) > self.max_keys:
            expired = [k for k, ts in self._failures.items() if not ts or (now - ts[-1]) >= self.window_seconds]
            for k in expired:
                self._failures.pop(k, None)
            if len(self._failures) > self.max_keys:
                self._failures.clear()

    def check_blocked(self, key: str) -> int:
        now = time.time()
        recent = [t for t in self._failures.get(key, []) if now - t < self.window_seconds]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        if len(recent) >= self.max_attempts:
            return max(1, int(self.window_seconds - (now - recent[0])))
        return 0

    def record_failure(self, key: str) -> None:
        now = time.time()
        self._prune_map(now)
        recent = [t for t in self._failures.get(key, []) if now - t < self.window_seconds]
        recent.append(now)
        self._failures[key] = recent

    def clear(self, key: str) -> None:
        self._failures.pop(key, None)


login_limiter = LoginRateLimiter()
