from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import struct
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from .config import DATA_ROOT, STATE_DIR, ensure_state_dir
from .samba_helpers import run_cmd, validate_domain, validate_hostname, validate_ip, validate_mount_point

TOTP_FILE = STATE_DIR / "totp.json"
SYSLOG_CFG_FILE = STATE_DIR / "syslog.json"
SYSLOG_CONF_PATH = Path("/etc/rsyslog.d/60-sharebox-audit.conf")
CANARY_STATE_FILE = STATE_DIR / "canaries.json"
SNAPSHOT_ROOT = DATA_ROOT / ".snapshots"
SNAPSHOT_CRON = Path("/etc/cron.d/sharebox-snapshots")
UPDATES_CACHE_FILE = STATE_DIR / "updates_cache.json"

DEFAULT_VETO_PATTERNS = [
    "*.exe", "*.bat", "*.cmd", "*.scr", "*.vbs", "*.hta", "*.pif",
    "*.lockbit", "*.encrypted", "*.crypt", "*.wnry",
]


# ---------------- Pure-Python RFC 6238 TOTP 2FA ----------------

def _totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
    clean = re.sub(r"\s+", "", code or "")
    if not clean.isdigit() or len(clean) != 6:
        return False
    step = int(time.time()) // 30
    for delta in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret_b32, step + delta), clean):
            return True
    return False


def get_totp_status() -> dict:
    if TOTP_FILE.exists():
        try:
            data = json.loads(TOTP_FILE.read_text(encoding="utf-8"))
            return {
                "enabled": bool(data.get("enabled", False)),
                "recovery_remaining": len(data.get("recovery_hashes", [])),
            }
        except Exception:
            pass
    return {"enabled": False, "recovery_remaining": 0}


def begin_totp_setup(account_label: str = "admin", issuer: str = "Vasuki OS") -> dict:
    ensure_state_dir()
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    recovery_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(6)]
    rec_hashes = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in recovery_codes]
    record = {
        "enabled": False,
        "pending_secret": secret,
        "secret": "",
        "recovery_hashes": rec_hashes,
        "updated_at": int(time.time()),
    }
    TOTP_FILE.write_text(json.dumps(record, indent=2), encoding="utf-8")
    try:
        os.chmod(TOTP_FILE, 0o600)
    except OSError:
        pass
    uri = f"otpauth://totp/{quote(issuer)}:{quote(account_label)}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"
    return {"secret": secret, "otpauth_uri": uri, "recovery_codes": recovery_codes}


def enable_totp(code: str) -> dict:
    if not TOTP_FILE.exists():
        raise ValueError("Start 2FA setup first.")
    data = json.loads(TOTP_FILE.read_text(encoding="utf-8"))
    pending = data.get("pending_secret", "")
    if not pending:
        raise ValueError("No pending 2FA setup found.")
    if not verify_totp_code(pending, code):
        raise ValueError("Invalid 6-digit authenticator code.")
    data["enabled"] = True
    data["secret"] = pending
    data["pending_secret"] = ""
    data["updated_at"] = int(time.time())
    TOTP_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(TOTP_FILE, 0o600)
    return get_totp_status()


def disable_totp() -> dict:
    if TOTP_FILE.exists():
        TOTP_FILE.unlink(missing_ok=True)
    return {"enabled": False, "recovery_remaining": 0}


def check_totp_or_recovery(code: str) -> bool:
    """Verify TOTP code or consume a single-use recovery code if 2FA is enabled."""
    status = get_totp_status()
    if not status["enabled"]:
        return True
    data = json.loads(TOTP_FILE.read_text(encoding="utf-8"))
    secret = data.get("secret", "")
    if secret and verify_totp_code(secret, code):
        return True
    clean = (code or "").strip().upper()
    if clean:
        chash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        hashes = list(data.get("recovery_hashes", []))
        for h in hashes:
            if hmac.compare_digest(h, chash):
                hashes.remove(h)
                data["recovery_hashes"] = hashes
                TOTP_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
                os.chmod(TOTP_FILE, 0o600)
                return True
    return False


# ---------------- SIEM / Syslog Forwarding ----------------

def get_syslog_config() -> dict:
    default = {"enabled": False, "host": "", "port": 514, "protocol": "udp"}
    if SYSLOG_CFG_FILE.exists():
        try:
            data = json.loads(SYSLOG_CFG_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
        except Exception:
            pass
    return default


def save_syslog_config(payload: dict) -> dict:
    ensure_state_dir()
    enabled = bool(payload.get("enabled", False))
    host = str(payload.get("host", "")).strip()
    port = max(1, min(65535, int(payload.get("port", 514))))
    proto = str(payload.get("protocol", "udp")).lower()
    if proto not in {"udp", "tcp"}:
        raise ValueError("Syslog protocol must be udp or tcp.")
    if host:
        try:
            validate_ip(host)
        except Exception:
            try:
                validate_domain(host)
            except Exception:
                validate_hostname(host)
    if enabled and not host:
        raise ValueError("Syslog server host/IP is required when enabled.")
    cfg = {"enabled": enabled, "host": host, "port": port, "protocol": proto}
    SYSLOG_CFG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    if SYSLOG_CONF_PATH.parent.exists():
        if enabled:
            prefix = "@@" if proto == "tcp" else "@"
            conf = (
                "# Managed by Vasuki OS — SIEM / Syslog Audit Forwarding\n"
                f"local5.* {prefix}{host}:{port}\n"
                f"if $programname == 'smbd_audit' then {prefix}{host}:{port}\n"
            )
            SYSLOG_CONF_PATH.write_text(conf, encoding="utf-8")
            os.chmod(SYSLOG_CONF_PATH, 0o644)
        elif SYSLOG_CONF_PATH.exists():
            SYSLOG_CONF_PATH.unlink(missing_ok=True)
        run_cmd(["systemctl", "restart", "rsyslog"], check=False)
    return cfg


# ---------------- Hardlink Snapshots (Previous Versions / shadow_copy2) ----------------

def _snap_base(share_name: str, share_path: Optional[Path] = None) -> Path:
    if share_path is not None:
        return share_path.parent / ".snapshots" / share_name
    return SNAPSHOT_ROOT / share_name


def create_share_snapshot(share_name: str, share_path: Path) -> dict:
    if not share_path.exists():
        raise KeyError(f"Share path not found: {share_path}")
    # Keep snapshots on the SAME filesystem/mount as the share so cp -al hardlinks work cleanly
    # and never fill the small OS disk.
    snap_base = _snap_base(share_name, share_path)
    snap_base.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("@GMT-%Y.%m.%d-%H.%M.%S", time.gmtime())
    dest = snap_base / ts
    if dest.exists():
        raise ValueError("Snapshot already taken this second; try again.")
    dest.mkdir(parents=True, exist_ok=True)
    for child in share_path.iterdir():
        if child.name == ".RecycleBin" or child.name.startswith(".sharebox-canary"):
            continue
        run_cmd(["cp", "-al", str(child), str(dest / child.name)], timeout=120, check=True)
    snaps = sorted([d for d in snap_base.iterdir() if d.is_dir() and d.name.startswith("@GMT-")])
    for old in snaps[:-14]:
        shutil.rmtree(old, ignore_errors=True)
    return {"share": share_name, "snapshot": ts, "total_snapshots": min(len(snaps), 14)}


def list_share_snapshots(share_name: str, share_path: Optional[Path] = None) -> list[dict]:
    snap_base = _snap_base(share_name, share_path)
    if not snap_base.exists():
        return []
    out = []
    for d in sorted(snap_base.iterdir(), reverse=True):
        if d.is_dir() and d.name.startswith("@GMT-"):
            try:
                st = d.stat()
                out.append({
                    "name": d.name,
                    "created_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(st.st_mtime)),
                })
            except OSError:
                pass
    return out


def delete_share_snapshot(share_name: str, snap_name: str, share_path: Optional[Path] = None) -> dict:
    if not re.match(r"^@GMT-\d{4}\.\d{2}\.\d{2}-\d{2}\.\d{2}\.\d{2}$", snap_name):
        raise ValueError("Invalid snapshot name.")
    snap_base = _snap_base(share_name, share_path).resolve()
    target = (snap_base / snap_name).resolve()
    if snap_base not in target.parents or not target.is_dir():
        raise KeyError("Snapshot not found.")
    shutil.rmtree(target)
    return {"deleted": snap_name}


def sync_snapshot_cron(meta_shares: dict) -> None:
    lines = ["# Managed by Vasuki OS — daily hardlink snapshots for Windows Previous Versions"]
    active = False
    for sname, item in sorted(meta_shares.items()):
        if item.get("snapshots_enabled") and re.match(r"^[A-Za-z0-9_.-]+$", sname):
            lines.append(
                f"30 1 * * * root /opt/sharebox/venv/bin/python -c \"import sys; sys.path.insert(0,'/opt/sharebox/backend'); "
                f"from pathlib import Path; from app.v4_security import create_share_snapshot; "
                f"create_share_snapshot('{sname}', Path('{item.get('path', '')}'))\" >/dev/null 2>&1"
            )
            active = True
    # Only write safe names without single quotes
    try:
        if active and all("'" not in str(v.get("path", "")) for v in meta_shares.values() if v.get("snapshots_enabled")):
            SNAPSHOT_CRON.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(SNAPSHOT_CRON, 0o644)
        elif SNAPSHOT_CRON.exists():
            SNAPSHOT_CRON.unlink()
    except OSError:
        pass


# ---------------- Ransomware Canary Watcher ----------------

def _load_canaries() -> dict:
    if CANARY_STATE_FILE.exists():
        try:
            return json.loads(CANARY_STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def ensure_share_canary(share_name: str, share_path: Path) -> None:
    if not share_path.exists():
        return
    cfile = share_path / ".sharebox-canary.txt"
    canaries = _load_canaries()
    if share_name not in canaries or not cfile.exists():
        content = f"SHAREBOX-CANARY-DO-NOT-MODIFY:{share_name}:{secrets.token_hex(12)}\n"
        cfile.write_text(content, encoding="utf-8")
        try:
            os.chmod(cfile, 0o444)
        except OSError:
            pass
        canaries[share_name] = {
            "path": str(cfile),
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        }
        ensure_state_dir()
        CANARY_STATE_FILE.write_text(json.dumps(canaries, indent=2), encoding="utf-8")


def check_canaries(meta_shares: dict) -> list[dict]:
    canaries = _load_canaries()
    alerts = []
    for sname, item in sorted(meta_shares.items()):
        if not item.get("ransomware_shield"):
            continue
        info = canaries.get(sname)
        if not info:
            continue
        cpath = Path(info["path"])
        if not cpath.exists():
            alerts.append({"share": sname, "issue": "Canary file deleted or renamed!"})
            continue
        try:
            digest = hashlib.sha256(cpath.read_bytes()).hexdigest()
            if not hmac.compare_digest(digest, info["sha256"]):
                alerts.append({"share": sname, "issue": "Canary file modified (possible ransomware)!"})
        except OSError as exc:
            alerts.append({"share": sname, "issue": f"Canary unreadable: {exc}"})
    return alerts


# ---------------- Active NFS Exports & Connected Clients ----------------

def get_nfs_status() -> dict:
    exports = []
    rc, out, _ = run_cmd(["exportfs", "-v"], timeout=8)
    if rc == 0 and out:
        for ln in out.splitlines():
            line = ln.strip()
            if line:
                exports.append(line)
    clients: list[dict] = []
    rc_s, out_s, _ = run_cmd(["ss", "-tn", "sport", "=", ":2049"], timeout=8)
    if rc_s == 0 and out_s:
        for ln in out_s.splitlines()[1:]:
            parts = ln.split()
            if len(parts) >= 5 and parts[0] == "ESTAB":
                clients.append({"state": parts[0], "local": parts[3], "remote": parts[4]})
    return {"exports": exports, "clients": clients}


# ---------------- Disaster-Recovery Full Appliance Backup ----------------

DR_TARGETS = [
    "/var/lib/sharebox",
    "/etc/samba/smb.conf",
    "/etc/exports.d",
    "/etc/ssl/sharebox",
    "/etc/netplan",
    "/etc/chrony/chrony.conf",
    "/etc/nftables.d",
    "/etc/rsyslog.d/60-sharebox-audit.conf",
    "/etc/cron.d/sharebox-recycle-purge",
    "/etc/cron.d/sharebox-snapshots",
    "/etc/cron.d/sharebox-backup",
]


def build_dr_archive() -> Path:
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz")
    tmp_path = Path(tmp.name)
    tmp.close()
    try:
        with tarfile.open(tmp_path, "w:gz") as tf:
            for raw in DR_TARGETS:
                p = Path(raw)
                if p.exists():
                    tf.add(str(p), arcname=raw.lstrip("/"))
        os.chmod(tmp_path, 0o600)
        return tmp_path
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def restore_dr_archive(data: bytes) -> dict:
    """Safely restore only allowlisted paths from a DR tar.gz (zero path traversal)."""
    allowed_prefixes = tuple(t.lstrip("/") for t in DR_TARGETS)
    restored = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf.getmembers():
            name = member.name.lstrip("./")
            if not name or ".." in Path(name).parts or member.issym() or member.islnk() or member.isdev():
                raise ValueError(f"Rejected unsafe archive entry: {member.name}")
            if not any(name == p or name.startswith(p + "/") for p in allowed_prefixes):
                continue
            target = Path("/") / name
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src:
                    target.write_bytes(src.read())
                    os.chmod(target, member.mode & 0o777)
                    restored += 1
    run_cmd(["systemctl", "reload", "nginx"], check=False)
    run_cmd(["smbcontrol", "all", "reload-config"], check=False)
    run_cmd(["exportfs", "-ra"], check=False)
    return {"ok": True, "restored_files": restored}


# ---------------- Real Pending Updates Cache ----------------

def get_updates_status_v4() -> dict:
    # 1. Try update-notifier if present
    apt_check = Path("/usr/lib/update-notifier/apt-check")
    if apt_check.exists():
        try:
            rc, out, _ = run_cmd([str(apt_check)], timeout=8)
            if rc == 0 and ";" in out:
                parts = out.strip().split(";")
                res = {"pending_total": int(parts[0] or 0), "pending_security": int(parts[1] or 0), "checked": True, "source": "apt-check"}
                ensure_state_dir()
                UPDATES_CACHE_FILE.write_text(json.dumps(res), encoding="utf-8")
                return res
        except Exception:
            pass
    # 2. Try apt-get -s upgrade if executable (unlocked)
    apt_bin = Path("/usr/bin/apt-get")
    if apt_bin.exists() and os.access(apt_bin, os.X_OK):
        try:
            rc, out, _ = run_cmd([str(apt_bin), "-s", "upgrade"], timeout=15)
            if rc == 0 and out:
                inst = [ln for ln in out.splitlines() if ln.startswith("Inst ")]
                sec = [ln for ln in inst if "security" in ln.lower()]
                res = {"pending_total": len(inst), "pending_security": len(sec), "checked": True, "source": "apt-sim"}
                ensure_state_dir()
                UPDATES_CACHE_FILE.write_text(json.dumps(res), encoding="utf-8")
                return res
        except Exception:
            pass
    # 3. Return cached result if locked
    if UPDATES_CACHE_FILE.exists():
        try:
            cached = json.loads(UPDATES_CACHE_FILE.read_text(encoding="utf-8"))
            cached["cached"] = True
            return cached
        except Exception:
            pass
    return {"pending_total": 0, "pending_security": 0, "checked": False, "note": "Unlock appliance to refresh pending update counts."}


# ---------------- Quota Usage Helper ----------------

def check_share_quota(used_gb: float, quota_gb: float) -> dict:
    if not quota_gb or quota_gb <= 0:
        return {"enabled": False, "quota_gb": 0, "used_gb": used_gb, "percent": 0, "exceeded": False}
    pct = round((used_gb / quota_gb) * 100.0, 1)
    return {
        "enabled": True,
        "quota_gb": quota_gb,
        "used_gb": used_gb,
        "percent": pct,
        "exceeded": used_gb >= quota_gb,
    }
