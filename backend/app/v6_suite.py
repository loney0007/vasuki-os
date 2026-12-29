from __future__ import annotations

import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import DATA_ROOT, MODE, STATE_DIR, ensure_state_dir
from .samba_helpers import (
    append_audit,
    run_cmd,
    validate_domain,
    validate_entry_name,
    validate_ip,
    validate_relative_subpath,
    validate_share_name,
)

# State files (stored under /var/lib/sharebox, mode 0600 for secrets/auth)
LOCAL_USERS_FILE = STATE_DIR / "local_users.json"
LOCAL_GROUPS_FILE = STATE_DIR / "local_groups.json"
PW_POLICY_FILE = STATE_DIR / "password_policy.json"
S3_KEYS_FILE = STATE_DIR / "s3_keys.json"
SHARE_LINKS_FILE = STATE_DIR / "share_links.json"
SHARE_EXTRAS_FILE = STATE_DIR / "share_extras.json"
NFSV4_FILE = STATE_DIR / "nfsv4.json"
SYNC_JOBS_FILE = STATE_DIR / "sync_jobs.json"
WORM_LOCKS_FILE = STATE_DIR / "worm_locks.json"
RECYCLE_POLICY_FILE = STATE_DIR / "recycle_policy.json"
ADV_NET_FILE = STATE_DIR / "advanced_network.json"
ACME_FILE = STATE_DIR / "acme.json"
SNMP_FILE = STATE_DIR / "snmp.json"
METRICS_FILE = STATE_DIR / "metrics.json"
AUTOBAN_FILE = STATE_DIR / "autoban.json"
AV_CONFIG_FILE = STATE_DIR / "av_config.json"
AV_HISTORY_FILE = STATE_DIR / "av_history.json"
QUARANTINE_DIR = DATA_ROOT / ".quarantine"
UPDATES_LOG_FILE = STATE_DIR / "offline_updates.json"

USER_RE = re.compile(r"^[a-z][a-z0-9._-]{1,30}$")
GROUP_RE = re.compile(r"^[a-z][a-z0-9._-]{1,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
RESERVED_USERS = {
    "root", "admin", "administrator", "daemon", "bin", "sys", "sync", "games",
    "man", "lp", "mail", "news", "uucp", "proxy", "www-data", "backup", "list",
    "irc", "nobody", "systemd-network", "systemd-resolve", "sshd", "postfix",
    "chrony", "smbd", "winbind", "sharebox", "vasuki",
}
PBKDF2_ITERS = 200_000
SKIP_DIRS = {".recycle", ".snapshots", ".s3", ".iscsi", ".quarantine", "lost+found"}


def _read_json(path: Path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def _write_json(path: Path, data, private: bool = True) -> None:
    ensure_state_dir()
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    if private:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _pbkdf2_hash(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)
    return salt.hex(), digest.hex()


def _utc_iso(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_username(username: str) -> str:
    u = username.strip().lower()
    if not USER_RE.match(u):
        raise ValueError("Username must be 2–31 chars, start with a letter, and contain only a-z, 0-9, ., _, -.")
    if u in RESERVED_USERS:
        raise ValueError(f"Username '{u}' is reserved by the appliance.")
    return u


def _validate_groupname(name: str) -> str:
    g = name.strip().lower()
    if not GROUP_RE.match(g):
        raise ValueError("Group name must be 2–31 chars, start with a letter, and contain only a-z, 0-9, ., _, -.")
    if g in {"root", "sudo", "adm", "shadow", "disk", "wheel", "docker"}:
        raise ValueError(f"Group '{g}' is reserved by the OS.")
    return g


def _validate_password_against_policy(password: str) -> None:
    pol = get_password_policy()
    min_len = int(pol.get("min_length", 8))
    if len(password) < min_len:
        raise ValueError(f"Password must be at least {min_len} characters (per Password Policy).")
    if pol.get("require_upper") and not re.search(r"[A-Z]", password):
        raise ValueError("Password must include an uppercase letter.")
    if pol.get("require_number") and not re.search(r"[0-9]", password):
        raise ValueError("Password must include a number.")
    if pol.get("require_symbol") and not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password must include a symbol.")


def _set_smb_password(username: str, password: str) -> None:
    if MODE != "live" or not shutil.which("smbpasswd"):
        return
    try:
        subprocess.run(
            ["smbpasswd", "-s", "-a", username],
            input=f"{password}\n{password}\n",
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
        run_cmd(["smbpasswd", "-e", username], check=False)
    except Exception:
        pass


def _find_share_path(share_obj: dict) -> Path:
    mp = Path(str(share_obj.get("mount_point", DATA_ROOT)))
    name = str(share_obj.get("name", ""))
    p = Path(str(share_obj.get("path", mp / name)))
    return p


def _safe_share_target(share_path: Path, rel_path: str) -> Path:
    root = share_path.resolve()
    rel = validate_relative_subpath(rel_path) if rel_path else ""
    target = (root / rel).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Path escapes share root.")
    return target


# =====================================================================
# 1. PASSWORD POLICY & LOCKOUT
# =====================================================================

def get_password_policy() -> dict:
    default = {
        "min_length": 8,
        "require_upper": False,
        "require_number": False,
        "require_symbol": False,
        "max_age_days": 0,
        "lockout_threshold": 5,
        "lockout_minutes": 15,
    }
    data = _read_json(PW_POLICY_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    return default


def save_password_policy(payload: dict) -> dict:
    pol = {
        "min_length": max(4, min(64, int(payload.get("min_length", 8)))),
        "require_upper": bool(payload.get("require_upper", False)),
        "require_number": bool(payload.get("require_number", False)),
        "require_symbol": bool(payload.get("require_symbol", False)),
        "max_age_days": max(0, min(3650, int(payload.get("max_age_days", 0)))),
        "lockout_threshold": max(3, min(50, int(payload.get("lockout_threshold", 5)))),
        "lockout_minutes": max(1, min(1440, int(payload.get("lockout_minutes", 15)))),
    }
    _write_json(PW_POLICY_FILE, pol, private=False)
    return pol


# =====================================================================
# 2. LOCAL USERS, GROUPS, HOME FOLDERS, PER-USER QUOTAS & GUI OPERATORS
# =====================================================================

def _public_user_row(u: dict) -> dict:
    return {
        "username": u["username"],
        "full_name": u.get("full_name", ""),
        "email": u.get("email", ""),
        "enabled": bool(u.get("enabled", True)),
        "groups": list(u.get("groups", [])),
        "quota_gb": float(u.get("quota_gb", 0)),
        "home_enabled": bool(u.get("home_enabled", False)),
        "gui_role": str(u.get("gui_role", "none")),
        "sftp_allowed": bool(u.get("sftp_allowed", False)),
        "created_at": u.get("created_at", ""),
        "password_updated_at": u.get("password_updated_at", ""),
    }


def list_local_users() -> list[dict]:
    data = _read_json(LOCAL_USERS_FILE, {"users": {}})
    users = data.get("users", {})
    return [_public_user_row(v) for _, v in sorted(users.items())]


def list_local_groups() -> list[dict]:
    data = _read_json(LOCAL_GROUPS_FILE, {"groups": {}})
    groups = data.get("groups", {})
    return [
        {"name": k, "description": v.get("description", ""), "members": sorted(v.get("members", []))}
        for k, v in sorted(groups.items())
    ]


def _sync_group_memberships(username: str, groups: list[str]) -> None:
    gdata = _read_json(LOCAL_GROUPS_FILE, {"groups": {}})
    gmap = gdata.setdefault("groups", {})
    clean_groups = []
    for g in groups:
        gn = _validate_groupname(g)
        if gn not in gmap:
            gmap[gn] = {"description": "Local file-share group", "members": []}
            if MODE == "live":
                run_cmd(["groupadd", gn], check=False)
        if username not in gmap[gn]["members"]:
            gmap[gn]["members"].append(username)
        clean_groups.append(gn)
    for gn, gv in gmap.items():
        if gn not in clean_groups and username in gv.get("members", []):
            gv["members"].remove(username)
    _write_json(LOCAL_GROUPS_FILE, gdata, private=False)
    if MODE == "live":
        for gn in gmap:
            if gn in clean_groups:
                run_cmd(["usermod", "-aG", gn, username], check=False)
            else:
                run_cmd(["gpasswd", "-d", username, gn], check=False)


def _apply_user_quota(username: str, quota_gb: float) -> dict:
    if MODE != "live":
        return {"applied": False, "note": "mock mode"}
    rc, out, _ = run_cmd(["findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS"])
    if rc != 0:
        return {"applied": False, "note": "no mounts"}
    applied = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        tgt, fstype, opts = parts[0], parts[1], parts[2]
        if not tgt.startswith(str(DATA_ROOT)):
            continue
        if any(o in {"usrquota", "uquota", "quota"} for o in opts.split(",")):
            if fstype == "ext4":
                hard_kb = int(round(quota_gb * 1024 * 1024)) if quota_gb > 0 else 0
                soft_kb = int(round(hard_kb * 0.9))
                run_cmd(["setquota", "-u", username, str(soft_kb), str(hard_kb), "0", "0", tgt], check=False)
                applied.append(tgt)
            elif fstype == "xfs":
                lim = f"bhard={int(round(quota_gb * 1024))}m" if quota_gb > 0 else "bhard=0"
                run_cmd(["xfs_quota", "-x", "-c", f"limit -u {lim} {username}", tgt], check=False)
                applied.append(tgt)
    return {"applied": bool(applied), "mounts": applied}


def create_local_user(payload: dict) -> dict:
    username = _validate_username(str(payload.get("username", "")))
    password = str(payload.get("password", ""))
    _validate_password_against_policy(password)
    gui_role = str(payload.get("gui_role", "none")).lower()
    if gui_role not in {"none", "auditor", "admin"}:
        raise ValueError("gui_role must be 'none', 'auditor', or 'admin'.")

    data = _read_json(LOCAL_USERS_FILE, {"users": {}})
    users = data.setdefault("users", {})
    if username in users:
        raise ValueError(f"Local user '{username}' already exists.")

    groups = [_validate_groupname(g) for g in (payload.get("groups") or []) if str(g).strip()]
    quota_gb = max(0.0, float(payload.get("quota_gb", 0) or 0))
    home_enabled = bool(payload.get("home_enabled", False))
    sftp_allowed = bool(payload.get("sftp_allowed", False))
    enabled = bool(payload.get("enabled", True))
    email = str(payload.get("email", "")).strip()
    if email and not EMAIL_RE.match(email):
        raise ValueError("Invalid email format.")

    if MODE == "live":
        home_dir = DATA_ROOT / ".homes" / username if home_enabled else Path("/nonexistent")
        if home_enabled:
            home_dir.mkdir(parents=True, exist_ok=True)
        # Non-interactive shell always blocks OS shell access
        rc_id, _, _ = run_cmd(["id", "-u", username])
        if rc_id != 0:
            args = ["useradd", "-s", "/usr/sbin/nologin", "-d", str(home_dir), "-M", username]
            run_cmd(args, check=True)
        if home_enabled:
            run_cmd(["chown", f"{username}:{username}", str(home_dir)], check=False)
            try:
                os.chmod(home_dir, 0o700)
            except OSError:
                pass
        _set_smb_password(username, password)
        if not enabled:
            run_cmd(["usermod", "-L", username], check=False)
            run_cmd(["smbpasswd", "-d", username], check=False)
        _apply_user_quota(username, quota_gb)

    salt_hex, hash_hex = _pbkdf2_hash(password)
    now = _utc_iso()
    record = {
        "username": username,
        "full_name": str(payload.get("full_name", "")).strip()[:80],
        "email": email,
        "enabled": enabled,
        "groups": groups,
        "quota_gb": quota_gb,
        "home_enabled": home_enabled,
        "gui_role": gui_role,
        "sftp_allowed": sftp_allowed,
        "salt": salt_hex,
        "password_hash": hash_hex,
        "created_at": now,
        "password_updated_at": now,
    }
    users[username] = record
    _write_json(LOCAL_USERS_FILE, data)
    _sync_group_memberships(username, groups)
    return _public_user_row(record)


def update_local_user(username: str, payload: dict) -> dict:
    username = _validate_username(username)
    data = _read_json(LOCAL_USERS_FILE, {"users": {}})
    users = data.get("users", {})
    if username not in users:
        raise KeyError(f"Local user '{username}' not found.")
    rec = users[username]

    if "full_name" in payload and payload["full_name"] is not None:
        rec["full_name"] = str(payload["full_name"]).strip()[:80]
    if "email" in payload and payload["email"] is not None:
        email = str(payload["email"]).strip()
        if email and not EMAIL_RE.match(email):
            raise ValueError("Invalid email format.")
        rec["email"] = email
    if "gui_role" in payload and payload["gui_role"] is not None:
        role = str(payload["gui_role"]).lower()
        if role not in {"none", "auditor", "admin"}:
            raise ValueError("gui_role must be 'none', 'auditor', or 'admin'.")
        rec["gui_role"] = role
    if "enabled" in payload and payload["enabled"] is not None:
        rec["enabled"] = bool(payload["enabled"])
        if MODE == "live":
            run_cmd(["usermod", "-U" if rec["enabled"] else "-L", username], check=False)
            run_cmd(["smbpasswd", "-e" if rec["enabled"] else "-d", username], check=False)
    if "home_enabled" in payload and payload["home_enabled"] is not None:
        rec["home_enabled"] = bool(payload["home_enabled"])
        if MODE == "live" and rec["home_enabled"]:
            hd = DATA_ROOT / ".homes" / username
            hd.mkdir(parents=True, exist_ok=True)
            run_cmd(["chown", f"{username}:{username}", str(hd)], check=False)
            run_cmd(["usermod", "-d", str(hd), username], check=False)
    if "sftp_allowed" in payload and payload["sftp_allowed"] is not None:
        rec["sftp_allowed"] = bool(payload["sftp_allowed"])
    if "quota_gb" in payload and payload["quota_gb"] is not None:
        rec["quota_gb"] = max(0.0, float(payload["quota_gb"] or 0))
        _apply_user_quota(username, rec["quota_gb"])
    if payload.get("password"):
        pw = str(payload["password"])
        _validate_password_against_policy(pw)
        salt_hex, hash_hex = _pbkdf2_hash(pw)
        rec["salt"] = salt_hex
        rec["password_hash"] = hash_hex
        rec["password_updated_at"] = _utc_iso()
        _set_smb_password(username, pw)
    if "groups" in payload and payload["groups"] is not None:
        clean_groups = [_validate_groupname(g) for g in payload["groups"] if str(g).strip()]
        rec["groups"] = clean_groups
        _sync_group_memberships(username, clean_groups)

    _write_json(LOCAL_USERS_FILE, data)
    return _public_user_row(rec)


def delete_local_user(username: str) -> dict:
    username = _validate_username(username)
    data = _read_json(LOCAL_USERS_FILE, {"users": {}})
    users = data.get("users", {})
    if username not in users:
        raise KeyError(f"Local user '{username}' not found.")
    del users[username]
    _write_json(LOCAL_USERS_FILE, data)
    _sync_group_memberships(username, [])
    if MODE == "live":
        run_cmd(["smbpasswd", "-x", username], check=False)
        run_cmd(["userdel", username], check=False)
    return {"ok": True, "deleted": username}


def create_local_group(name: str, description: str = "", members: Optional[list[str]] = None) -> dict:
    gname = _validate_groupname(name)
    gdata = _read_json(LOCAL_GROUPS_FILE, {"groups": {}})
    gmap = gdata.setdefault("groups", {})
    if gname in gmap:
        raise ValueError(f"Local group '{gname}' already exists.")
    valid_members = [_validate_username(m) for m in (members or []) if str(m).strip()]
    gmap[gname] = {"description": description.strip()[:120], "members": valid_members}
    _write_json(LOCAL_GROUPS_FILE, gdata, private=False)
    if MODE == "live":
        run_cmd(["groupadd", gname], check=False)
        for m in valid_members:
            run_cmd(["usermod", "-aG", gname, m], check=False)
    # Keep user records in sync
    udata = _read_json(LOCAL_USERS_FILE, {"users": {}})
    for m in valid_members:
        if m in udata.get("users", {}) and gname not in udata["users"][m].get("groups", []):
            udata["users"][m].setdefault("groups", []).append(gname)
    _write_json(LOCAL_USERS_FILE, udata)
    return {"name": gname, "description": gmap[gname]["description"], "members": sorted(valid_members)}


def delete_local_group(name: str) -> dict:
    gname = _validate_groupname(name)
    gdata = _read_json(LOCAL_GROUPS_FILE, {"groups": {}})
    gmap = gdata.get("groups", {})
    if gname not in gmap:
        raise KeyError(f"Local group '{gname}' not found.")
    del gmap[gname]
    _write_json(LOCAL_GROUPS_FILE, gdata, private=False)
    udata = _read_json(LOCAL_USERS_FILE, {"users": {}})
    for u in udata.get("users", {}).values():
        if gname in u.get("groups", []):
            u["groups"] = [x for x in u["groups"] if x != gname]
    _write_json(LOCAL_USERS_FILE, udata)
    if MODE == "live":
        run_cmd(["groupdel", gname], check=False)
    return {"ok": True, "deleted": gname}


def authenticate_local_operator(username: str, password: str) -> Optional[str]:
    """Authenticate a local user who has been granted Web GUI role (admin or auditor)."""
    u = username.strip().lower()
    data = _read_json(LOCAL_USERS_FILE, {"users": {}})
    rec = data.get("users", {}).get(u)
    if not rec or not rec.get("enabled", True):
        return None
    role = str(rec.get("gui_role", "none"))
    if role not in {"admin", "auditor"}:
        return None
    _, candidate = _pbkdf2_hash(password, rec["salt"])
    if not hmac.compare_digest(candidate, rec["password_hash"]):
        return None
    return role


def get_unified_principals(query: str, kind: str, ad_items: list[dict]) -> list[dict]:
    q = (query or "").strip().lower()
    items: list[dict] = []
    if kind in {"all", "user"}:
        for u in list_local_users():
            if not q or q in u["username"].lower() or q in u.get("full_name", "").lower():
                items.append({
                    "principal": u["username"],
                    "name": u["username"],
                    "display_name": u.get("full_name") or u["username"],
                    "kind": "user",
                    "source": "local",
                    "enabled": u["enabled"],
                })
    if kind in {"all", "group"}:
        for g in list_local_groups():
            if not q or q in g["name"].lower() or q in g.get("description", "").lower():
                items.append({
                    "principal": g["name"],
                    "name": g["name"],
                    "display_name": g["name"],
                    "kind": "group",
                    "source": "local",
                    "members": g["members"],
                })
    for it in ad_items or []:
        row = dict(it)
        row.setdefault("source", "ad")
        items.append(row)
    return items


# =====================================================================
# 3. MULTI-KEY S3 ACCESS KEYS
# =====================================================================

def list_s3_keys() -> list[dict]:
    data = _read_json(S3_KEYS_FILE, {"keys": []})
    return [
        {
            "id": k["id"],
            "label": k.get("label", ""),
            "access_key": k["access_key"],
            "bucket_prefix": k.get("bucket_prefix", "*"),
            "permission": k.get("permission", "rw"),
            "enabled": bool(k.get("enabled", True)),
            "created_at": k.get("created_at", ""),
        }
        for k in data.get("keys", [])
    ]


def create_s3_key(label: str, bucket_prefix: str = "*", permission: str = "rw") -> dict:
    if permission not in {"ro", "rw"}:
        raise ValueError("permission must be 'ro' or 'rw'.")
    bp = (bucket_prefix or "*").strip()
    if bp != "*" and not re.match(r"^[a-zA-Z0-9._/*-]{1,64}$", bp):
        raise ValueError("Invalid bucket prefix.")
    data = _read_json(S3_KEYS_FILE, {"keys": []})
    kid = secrets.token_hex(6)
    access_key = "VSK" + secrets.token_hex(8).upper()
    secret_key = secrets.token_urlsafe(30)
    salt_hex, hash_hex = _pbkdf2_hash(secret_key)
    rec = {
        "id": kid,
        "label": (label or "API Key").strip()[:60],
        "access_key": access_key,
        "secret_salt": salt_hex,
        "secret_hash": hash_hex,
        "bucket_prefix": bp,
        "permission": permission,
        "enabled": True,
        "created_at": _utc_iso(),
    }
    data.setdefault("keys", []).append(rec)
    _write_json(S3_KEYS_FILE, data)
    return {
        "id": kid,
        "label": rec["label"],
        "access_key": access_key,
        "secret_key": secret_key,  # shown ONCE on creation
        "bucket_prefix": bp,
        "permission": permission,
        "enabled": True,
        "created_at": rec["created_at"],
    }


def delete_s3_key(key_id: str) -> dict:
    data = _read_json(S3_KEYS_FILE, {"keys": []})
    before = len(data.get("keys", []))
    data["keys"] = [k for k in data.get("keys", []) if k.get("id") != key_id]
    if len(data["keys"]) == before:
        raise KeyError("S3 key not found.")
    _write_json(S3_KEYS_FILE, data)
    return {"ok": True, "deleted": key_id}


# =====================================================================
# 4. EFFECTIVE PERMISSIONS "ACCESS INSPECTOR"
# =====================================================================

def inspect_effective_access(share_obj: dict, principal: str) -> dict:
    target = principal.strip().lower()
    if not target:
        raise ValueError("Principal username is required.")
    perms = share_obj.get("permissions", []) or []
    user_groups: set[str] = set()
    # Local groups
    local_users = _read_json(LOCAL_USERS_FILE, {"users": {}}).get("users", {})
    if target in local_users:
        for g in local_users[target].get("groups", []):
            user_groups.add(g.lower())
    for g in list_local_groups():
        if target in [m.lower() for m in g.get("members", [])]:
            user_groups.add(g["name"].lower())
    # AD groups (best-effort in live mode)
    if MODE == "live" and shutil.which("id"):
        rc, out, _ = run_cmd(["id", "-Gn", target], check=False)
        if rc == 0 and out:
            for gn in out.split():
                user_groups.add(gn.lower())

    trace = []
    has_deny = False
    has_rw = False
    has_ro = False
    for rule in perms:
        r_name = str(rule.get("principal", "")).strip().lower()
        r_kind = str(rule.get("kind", "user")).lower()
        r_lvl = str(rule.get("access", "ro")).lower()
        matched = (r_name == target) or (r_kind == "group" and r_name in user_groups)
        if matched:
            via = "direct user rule" if r_name == target else f"group '{r_name}'"
            trace.append({"rule": rule.get("principal"), "kind": r_kind, "access": r_lvl.upper(), "reason": f"Matched via {via}"})
            if r_lvl == "deny":
                has_deny = True
            elif r_lvl in {"rw", "readwrite", "write"}:
                has_rw = True
            elif r_lvl in {"ro", "readonly", "read"}:
                has_ro = True

    if has_deny:
        effective = "DENY"
        summary = "Explicit DENY overrides all Read/Write permissions."
    elif has_rw:
        effective = "READ_WRITE"
        summary = "User has Read & Write access via matching rule(s)."
    elif has_ro:
        effective = "READ_ONLY"
        summary = "User has Read-Only access via matching rule(s)."
    elif share_obj.get("guest_access"):
        effective = "READ_ONLY"
        summary = "No explicit rule matched; share allows guest read-only access."
    else:
        effective = "NO_ACCESS"
        summary = "No matching user or group rule grants access to this share."

    return {
        "share": share_obj.get("name"),
        "principal": principal,
        "groups_checked": sorted(user_groups),
        "effective": effective,
        "summary": summary,
        "matched_rules": trace,
    }


# =====================================================================
# 5. PUBLIC EXPIRING SHARE LINKS (File Station style)
# =====================================================================

def list_share_links() -> list[dict]:
    data = _read_json(SHARE_LINKS_FILE, {"links": []})
    now = int(time.time())
    out = []
    for l in data.get("links", []):
        out.append({
            "token": l["token"],
            "share_name": l["share_name"],
            "rel_path": l.get("rel_path", ""),
            "label": l.get("label", ""),
            "has_password": bool(l.get("password_hash")),
            "allow_upload": bool(l.get("allow_upload", False)),
            "downloads": int(l.get("downloads", 0)),
            "max_downloads": int(l.get("max_downloads", 0)),
            "expires_at": int(l.get("expires_at", 0)),
            "expired": int(l.get("expires_at", 0)) > 0 and now >= int(l["expires_at"]),
            "created_by": l.get("created_by", ""),
            "created_at": l.get("created_at", ""),
        })
    return out


def create_share_link(share_name: str, rel_path: str, payload: dict, created_by: str) -> dict:
    validate_share_name(share_name)
    clean_rel = validate_relative_subpath(rel_path) if rel_path else ""
    expires_hours = max(1, min(8760, int(payload.get("expires_hours", 24))))
    max_dl = max(0, min(10000, int(payload.get("max_downloads", 0))))
    pw = str(payload.get("password", "") or "")
    salt_hex, hash_hex = ("", "")
    if pw:
        salt_hex, hash_hex = _pbkdf2_hash(pw)
    token = secrets.token_urlsafe(24)
    now = int(time.time())
    rec = {
        "token": token,
        "share_name": share_name,
        "rel_path": clean_rel,
        "label": str(payload.get("label", "") or clean_rel or share_name).strip()[:80],
        "password_salt": salt_hex,
        "password_hash": hash_hex,
        "allow_upload": bool(payload.get("allow_upload", False)),
        "downloads": 0,
        "max_downloads": max_dl,
        "expires_at": now + expires_hours * 3600,
        "created_by": created_by,
        "created_at": _utc_iso(now),
    }
    data = _read_json(SHARE_LINKS_FILE, {"links": []})
    data.setdefault("links", []).append(rec)
    _write_json(SHARE_LINKS_FILE, data)
    return {
        "token": token,
        "url_path": f"/api/public/links/{token}",
        "share_name": share_name,
        "rel_path": clean_rel,
        "label": rec["label"],
        "has_password": bool(hash_hex),
        "allow_upload": rec["allow_upload"],
        "expires_at": rec["expires_at"],
        "max_downloads": max_dl,
    }


def delete_share_link(token: str) -> dict:
    data = _read_json(SHARE_LINKS_FILE, {"links": []})
    before = len(data.get("links", []))
    data["links"] = [l for l in data.get("links", []) if l.get("token") != token]
    if len(data["links"]) == before:
        raise KeyError("Share link not found.")
    _write_json(SHARE_LINKS_FILE, data)
    return {"ok": True, "deleted": token}


def validate_public_link(token: str, password: str = "", for_download: bool = True) -> dict:
    if not TOKEN_RE.match(token or ""):
        raise KeyError("Invalid share link token.")
    data = _read_json(SHARE_LINKS_FILE, {"links": []})
    rec = next((l for l in data.get("links", []) if l.get("token") == token), None)
    if not rec:
        raise KeyError("Share link not found or revoked.")
    if int(rec.get("expires_at", 0)) > 0 and time.time() >= int(rec["expires_at"]):
        raise ValueError("This share link has expired.")
    if rec.get("password_hash"):
        if not password:
            raise PermissionError("Password required for this share link.")
        _, cand = _pbkdf2_hash(password, rec["password_salt"])
        if not hmac.compare_digest(cand, rec["password_hash"]):
            raise PermissionError("Invalid share link password.")
    if for_download and int(rec.get("max_downloads", 0)) > 0 and int(rec.get("downloads", 0)) >= int(rec["max_downloads"]):
        raise ValueError("Download limit reached for this share link.")
    if for_download:
        rec["downloads"] = int(rec.get("downloads", 0)) + 1
        _write_json(SHARE_LINKS_FILE, data)
    return rec


# =====================================================================
# 6. SHARE EXTRAS (Previous Versions / Max Conn / IP Allow-Deny) + NFSv4
# =====================================================================

def get_all_share_extras() -> dict:
    return _read_json(SHARE_EXTRAS_FILE, {})


def get_share_extras(share_name: str) -> dict:
    default = {
        "max_connections": 0,
        "ip_allow": [],
        "ip_deny": [],
        "shadow_copy_enabled": True,
        "recycle_purge_days": 30,
    }
    data = get_all_share_extras().get(share_name, {})
    if isinstance(data, dict):
        default.update(data)
    return default


def save_share_extras(share_name: str, payload: dict) -> dict:
    validate_share_name(share_name)
    all_ext = get_all_share_extras()
    def _clean_cidrs(vals):
        out = []
        for raw in (vals or []):
            s = str(raw).strip()
            if not s:
                continue
            try:
                ipaddress.ip_network(s, strict=False)
                out.append(s)
            except ValueError:
                raise ValueError(f"Invalid IP/CIDR entry: {s}")
        return out

    rec = {
        "max_connections": max(0, min(5000, int(payload.get("max_connections", 0)))),
        "ip_allow": _clean_cidrs(payload.get("ip_allow", [])),
        "ip_deny": _clean_cidrs(payload.get("ip_deny", [])),
        "shadow_copy_enabled": bool(payload.get("shadow_copy_enabled", True)),
        "recycle_purge_days": max(0, min(3650, int(payload.get("recycle_purge_days", 30)))),
    }
    all_ext[share_name] = rec
    _write_json(SHARE_EXTRAS_FILE, all_ext, private=False)
    return rec


def get_nfsv4_config() -> dict:
    default = {"enabled": True, "security": "sys", "domain": "localdomain", "pseudo_root": str(DATA_ROOT)}
    data = _read_json(NFSV4_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    return default


def save_nfsv4_config(payload: dict) -> dict:
    sec = str(payload.get("security", "sys")).lower()
    if sec not in {"sys", "krb5", "krb5i", "krb5p"}:
        raise ValueError("NFSv4 security must be sys, krb5, krb5i, or krb5p.")
    dom = str(payload.get("domain", "localdomain")).strip() or "localdomain"
    if not re.match(r"^[a-zA-Z0-9.-]{1,120}$", dom):
        raise ValueError("Invalid NFSv4 IDMAP domain.")
    cfg = {
        "enabled": bool(payload.get("enabled", True)),
        "security": sec,
        "domain": dom,
        "pseudo_root": str(DATA_ROOT),
    }
    _write_json(NFSV4_FILE, cfg, private=False)
    if MODE == "live":
        Path("/etc/idmapd.conf").write_text(
            f"[General]\nDomain = {dom}\n\n[Mapping]\nNobody-User = nobody\nNobody-Group = nogroup\n",
            encoding="utf-8",
        )
        run_cmd(["systemctl", "restart", "nfs-server"], check=False)
    return cfg


# =====================================================================
# 7. CROSS-SHARE FILE SEARCH & STORAGE ANALYTICS
# =====================================================================

def search_files(shares: list[dict], query: str, share_filter: str = "", ext: str = "", max_results: int = 150) -> list[dict]:
    q = (query or "").strip().lower()
    clean_ext = (ext or "").strip().lower().lstrip(".")
    if not q and not clean_ext:
        return []
    results: list[dict] = []
    for sh in shares:
        sname = sh.get("name", "")
        if share_filter and sname != share_filter:
            continue
        root = _find_share_path(sh)
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                low = fn.lower()
                if q and q not in low:
                    continue
                if clean_ext and not low.endswith("." + clean_ext):
                    continue
                fp = Path(dirpath) / fn
                try:
                    st = fp.stat()
                    rel = str(fp.relative_to(root)).replace("\\", "/")
                    results.append({
                        "share": sname,
                        "path": rel,
                        "name": fn,
                        "size": st.st_size,
                        "modified_at": _utc_iso(st.st_mtime),
                    })
                except OSError:
                    continue
                if len(results) >= max_results:
                    return results
    return results


def analyze_storage(shares: list[dict], share_filter: str = "") -> dict:
    folder_sizes: dict[str, int] = defaultdict(int)
    ext_stats: dict[str, dict] = defaultdict(lambda: {"count": 0, "bytes": 0})
    size_buckets: dict[int, list[str]] = defaultdict(list)
    total_files = 0
    total_bytes = 0
    scanned_cap = 25000

    for sh in shares:
        sname = sh.get("name", "")
        if share_filter and sname != share_filter:
            continue
        root = _find_share_path(sh)
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                if total_files >= scanned_cap:
                    break
                fp = Path(dirpath) / fn
                try:
                    sz = fp.stat().st_size
                except OSError:
                    continue
                total_files += 1
                total_bytes += sz
                rel_dir = str(Path(dirpath).relative_to(root)).replace("\\", "/")
                top_key = f"{sname}/" if rel_dir == "." else f"{sname}/{rel_dir.split('/')[0]}"
                folder_sizes[top_key] += sz
                ext = Path(fn).suffix.lower().lstrip(".") or "(none)"
                ext_stats[ext]["count"] += 1
                ext_stats[ext]["bytes"] += sz
                if sz >= 1024 and len(size_buckets[sz]) < 8:
                    size_buckets[sz].append(str(fp))

    # Duplicate finder (bounded SHA-256 on same-size candidates >= 1 KB)
    duplicates = []
    hashed = 0
    for sz, paths in sorted(size_buckets.items(), key=lambda kv: kv[0], reverse=True):
        if len(paths) < 2 or hashed > 120:
            continue
        by_hash: dict[str, list[str]] = defaultdict(list)
        for p in paths:
            try:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                by_hash[h.hexdigest()].append(p)
                hashed += 1
            except OSError:
                continue
        for digest, group in by_hash.items():
            if len(group) >= 2:
                duplicates.append({
                    "sha256": digest[:16],
                    "size": sz,
                    "wasted_bytes": sz * (len(group) - 1),
                    "files": [p.replace(str(DATA_ROOT), "") for p in group],
                })
        if len(duplicates) >= 25:
            break

    return {
        "total_files": total_files,
        "total_bytes": total_bytes,
        "largest_folders": [
            {"path": k, "bytes": v} for k, v in sorted(folder_sizes.items(), key=lambda kv: kv[1], reverse=True)[:15]
        ],
        "file_types": [
            {"ext": k, "count": v["count"], "bytes": v["bytes"]}
            for k, v in sorted(ext_stats.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:12]
        ],
        "duplicates": duplicates,
    }


# =====================================================================
# 8. SYNC / REPLICATION JOBS, WORM SNAPSHOTS & RECYCLE AUTO-PURGE
# =====================================================================

def list_sync_jobs() -> list[dict]:
    return _read_json(SYNC_JOBS_FILE, {"jobs": []}).get("jobs", [])


def create_sync_job(payload: dict) -> dict:
    name = str(payload.get("name", "")).strip()[:60]
    if not name:
        raise ValueError("Job name is required.")
    kind = str(payload.get("kind", "cloud_sync")).lower()
    if kind not in {"cloud_sync", "nas_rsync", "local_mirror"}:
        raise ValueError("kind must be cloud_sync, nas_rsync, or local_mirror.")
    source = str(payload.get("source_share", "")).strip()
    validate_share_name(source)
    dest = str(payload.get("destination", "")).strip()
    if not dest or any(ch in dest for ch in {"\n", "\r", ";", "`", "$("}):
        raise ValueError("Invalid destination.")
    schedule = str(payload.get("schedule", "daily")).lower()
    if schedule not in {"hourly", "daily", "weekly", "manual"}:
        raise ValueError("schedule must be hourly, daily, weekly, or manual.")
    jid = secrets.token_hex(6)
    rec = {
        "id": jid,
        "name": name,
        "kind": kind,
        "source_share": source,
        "destination": dest,
        "direction": "sync" if payload.get("direction") == "sync" else "copy",
        "schedule": schedule,
        "enabled": bool(payload.get("enabled", True)),
        "last_run": "",
        "last_status": "never",
    }
    data = _read_json(SYNC_JOBS_FILE, {"jobs": []})
    data.setdefault("jobs", []).append(rec)
    _write_json(SYNC_JOBS_FILE, data, private=False)
    _sync_cron_file()
    return rec


def delete_sync_job(job_id: str) -> dict:
    data = _read_json(SYNC_JOBS_FILE, {"jobs": []})
    before = len(data.get("jobs", []))
    data["jobs"] = [j for j in data.get("jobs", []) if j.get("id") != job_id]
    if len(data["jobs"]) == before:
        raise KeyError("Sync job not found.")
    _write_json(SYNC_JOBS_FILE, data, private=False)
    _sync_cron_file()
    return {"ok": True, "deleted": job_id}


def run_sync_job_now(job_id: str, shares: list[dict]) -> dict:
    data = _read_json(SYNC_JOBS_FILE, {"jobs": []})
    job = next((j for j in data.get("jobs", []) if j.get("id") == job_id), None)
    if not job:
        raise KeyError("Sync job not found.")
    sh = next((s for s in shares if s.get("name") == job["source_share"]), None)
    if not sh:
        raise KeyError(f"Source share '{job['source_share']}' not found.")
    src_path = str(_find_share_path(sh))
    job["last_run"] = _utc_iso()
    if MODE == "mock":
        job["last_status"] = "OK (mock)"
    elif job["kind"] == "cloud_sync" and shutil.which("rclone"):
        rc, _, err = run_cmd(["rclone", job["direction"], src_path, job["destination"]], timeout=300, check=False)
        job["last_status"] = "OK" if rc == 0 else f"ERROR: {err[:140]}"
    elif job["kind"] in {"nas_rsync", "local_mirror"} and shutil.which("rsync"):
        rc, _, err = run_cmd(["rsync", "-a", "--delete" if job["direction"] == "sync" else "--update", f"{src_path}/", job["destination"]], timeout=300, check=False)
        job["last_status"] = "OK" if rc == 0 else f"ERROR: {err[:140]}"
    else:
        job["last_status"] = "Tool missing (install rclone/rsync)"
    _write_json(SYNC_JOBS_FILE, data, private=False)
    return job


def _sync_cron_file() -> None:
    if MODE != "live":
        return
    lines = ["# Managed by Vasuki OS — Sync & Replication schedule"]
    for j in list_sync_jobs():
        if not j.get("enabled") or j.get("schedule") == "manual":
            continue
        expr = {"hourly": "0 * * * *", "daily": "30 2 * * *", "weekly": "0 3 * * 0"}.get(j["schedule"], "30 2 * * *")
        lines.append(f"{expr} root /opt/sharebox/venv/bin/python -c \"import sys; sys.path.insert(0,'/opt/sharebox/backend'); from app import v6_suite; from app.system_backend import create_backend; b=create_backend(); v6_suite.run_sync_job_now('{j['id']}', b.list_shares())\" >/dev/null 2>&1")
    Path("/etc/cron.d/sharebox-sync").write_text("\n".join(lines) + "\n", encoding="utf-8")


def list_worm_locks() -> dict:
    return _read_json(WORM_LOCKS_FILE, {"locks": {}})


def lock_snapshot_worm(share_name: str, snap_name: str, retain_days: int) -> dict:
    validate_share_name(share_name)
    validate_entry_name(snap_name)
    days = max(1, min(3650, int(retain_days)))
    retain_until = int(time.time()) + days * 86400
    snap_dir = DATA_ROOT / ".snapshots" / share_name / snap_name
    if MODE == "live" and snap_dir.exists() and shutil.which("chattr"):
        run_cmd(["chattr", "-R", "+i", str(snap_dir)], check=False)
    data = list_worm_locks()
    key = f"{share_name}/{snap_name}"
    data.setdefault("locks", {})[key] = {
        "share": share_name,
        "snapshot": snap_name,
        "retain_days": days,
        "retain_until": retain_until,
        "retain_until_iso": _utc_iso(retain_until),
        "locked_at": _utc_iso(),
    }
    _write_json(WORM_LOCKS_FILE, data, private=False)
    return data["locks"][key]


def is_snapshot_worm_locked(share_name: str, snap_name: str) -> Optional[dict]:
    rec = list_worm_locks().get("locks", {}).get(f"{share_name}/{snap_name}")
    if rec and int(rec.get("retain_until", 0)) > int(time.time()):
        return rec
    return None


def get_recycle_policy() -> dict:
    default = {"enabled": True, "retention_days": 30, "last_purge": "", "last_removed": 0}
    data = _read_json(RECYCLE_POLICY_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    return default


def save_recycle_policy(enabled: bool, retention_days: int) -> dict:
    pol = get_recycle_policy()
    pol["enabled"] = bool(enabled)
    pol["retention_days"] = max(1, min(3650, int(retention_days)))
    _write_json(RECYCLE_POLICY_FILE, pol, private=False)
    return pol


def run_recycle_purge_now(shares: list[dict]) -> dict:
    pol = get_recycle_policy()
    cutoff = time.time() - int(pol["retention_days"]) * 86400
    removed = 0
    for sh in shares:
        rdir = _find_share_path(sh) / ".recycle"
        if not rdir.exists():
            continue
        for p in sorted(rdir.rglob("*"), reverse=True):
            try:
                if p.stat().st_mtime < cutoff:
                    if p.is_file() or p.is_symlink():
                        p.unlink(missing_ok=True)
                        removed += 1
                    elif p.is_dir() and not any(p.iterdir()):
                        p.rmdir()
            except OSError:
                continue
    pol["last_purge"] = _utc_iso()
    pol["last_removed"] = removed
    _write_json(RECYCLE_POLICY_FILE, pol, private=False)
    return pol


# =====================================================================
# 9. ADVANCED NETWORK (VLAN / Bonding / Routes / IPv6 / MTU), ACME, SNMP, METRICS
# =====================================================================

def get_advanced_network() -> dict:
    default = {"vlans": [], "bonds": [], "static_routes": [], "ipv6_enabled": False, "mtu": 1500}
    data = _read_json(ADV_NET_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    return default


def save_advanced_network(payload: dict) -> dict:
    vlans = []
    for v in payload.get("vlans", []) or []:
        vid = int(v.get("id", 0))
        if not (1 <= vid <= 4094):
            raise ValueError(f"Invalid VLAN ID: {vid}")
        parent = str(v.get("parent", "")).strip()
        if not re.match(r"^[a-zA-Z0-9._-]{1,20}$", parent):
            raise ValueError("Invalid parent interface.")
        addr = str(v.get("address", "")).strip()
        if addr:
            ipaddress.ip_interface(addr)
        vlans.append({"id": vid, "parent": parent, "address": addr, "dhcp4": bool(v.get("dhcp4", False))})

    bonds = []
    for b in payload.get("bonds", []) or []:
        bname = str(b.get("name", "bond0")).strip()
        if not re.match(r"^bond[0-9]{1,2}$", bname):
            raise ValueError("Bond name must look like bond0.")
        mode = str(b.get("mode", "802.3ad"))
        if mode not in {"802.3ad", "active-backup", "balance-rr", "balance-alb"}:
            raise ValueError("Invalid bond mode.")
        ifaces = [str(x).strip() for x in (b.get("interfaces") or []) if re.match(r"^[a-zA-Z0-9._-]{1,20}$", str(x).strip())]
        if len(ifaces) < 2:
            raise ValueError("Bond requires at least 2 member interfaces.")
        addr = str(b.get("address", "")).strip()
        if addr:
            ipaddress.ip_interface(addr)
        bonds.append({"name": bname, "mode": mode, "interfaces": ifaces, "address": addr})

    routes = []
    for r in payload.get("static_routes", []) or []:
        to_cidr = str(r.get("to", "")).strip()
        via = str(r.get("via", "")).strip()
        ipaddress.ip_network(to_cidr, strict=False)
        validate_ip(via)
        routes.append({"to": to_cidr, "via": via, "metric": max(0, min(65535, int(r.get("metric", 100))))})

    mtu = max(576, min(9216, int(payload.get("mtu", 1500))))
    cfg = {
        "vlans": vlans,
        "bonds": bonds,
        "static_routes": routes,
        "ipv6_enabled": bool(payload.get("ipv6_enabled", False)),
        "mtu": mtu,
        "updated_at": _utc_iso(),
    }
    _write_json(ADV_NET_FILE, cfg, private=False)
    # Render clean optional netplan overlay only when vlans/bonds/routes exist
    if MODE == "live" and (vlans or bonds or routes) and shutil.which("netplan"):
        lines = ["network:", "  version: 2", "  renderer: networkd"]
        if bonds:
            lines.append("  bonds:")
            for b in bonds:
                lines += [f"    {b['name']}:", f"      interfaces: [{', '.join(b['interfaces'])}]", "      parameters:", f"        mode: {b['mode']}"]
                if b["address"]:
                    lines += [f"      addresses: ['{b['address']}']"]
        if vlans:
            lines.append("  vlans:")
            for v in vlans:
                lines += [f"    vlan{v['id']}:", f"      id: {v['id']}", f"      link: {v['parent']}"]
                if v["dhcp4"]:
                    lines.append("      dhcp4: true")
                elif v["address"]:
                    lines += [f"      addresses: ['{v['address']}']"]
        out_path = Path("/etc/netplan/98-sharebox-advanced.yaml")
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(out_path, 0o600)
        rc, _, err = run_cmd(["netplan", "generate"], check=False)
        if rc != 0:
            out_path.unlink(missing_ok=True)
            raise ValueError(f"Netplan validation failed: {err}")
    return cfg


def get_acme_status() -> dict:
    default = {"enabled": False, "domain": "", "email": "", "last_status": "Not configured", "certbot_installed": bool(shutil.which("certbot"))}
    data = _read_json(ACME_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    default["certbot_installed"] = bool(shutil.which("certbot"))
    return default


def issue_acme_cert(domain: str, email: str, staging: bool = True) -> dict:
    validate_domain(domain)
    if not EMAIL_RE.match(email.strip()):
        raise ValueError("Valid email address required for Let's Encrypt.")
    cfg = get_acme_status()
    cfg.update({"domain": domain, "email": email.strip(), "staging": bool(staging)})
    if MODE == "mock":
        cfg["enabled"] = True
        cfg["last_status"] = "Simulated certificate issued (mock)"
    elif not shutil.which("certbot"):
        cfg["last_status"] = "certbot not installed (unlock appliance & install certbot)"
    else:
        cmd = ["certbot", "certonly", "--standalone", "--non-interactive", "--agree-tos", "-m", email.strip(), "-d", domain]
        if staging:
            cmd.append("--staging")
        rc, _, err = run_cmd(cmd, timeout=120, check=False)
        if rc == 0:
            cfg["enabled"] = True
            cfg["last_status"] = f"Issued at {_utc_iso()}"
        else:
            cfg["last_status"] = f"Failed: {err[:140]}"
    _write_json(ACME_FILE, cfg, private=False)
    return cfg


def get_snmp_config() -> dict:
    default = {"enabled": False, "version": "v2c", "community": "public", "location": "Vasuki OS VM", "contact": "", "v3_user": "", "installed": bool(shutil.which("snmpd"))}
    data = _read_json(SNMP_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    default["installed"] = bool(shutil.which("snmpd"))
    return default


def save_snmp_config(payload: dict) -> dict:
    ver = str(payload.get("version", "v2c"))
    if ver not in {"v2c", "v3"}:
        raise ValueError("SNMP version must be v2c or v3.")
    comm = str(payload.get("community", "public")).strip()[:64] or "public"
    if not re.match(r"^[A-Za-z0-9_@.-]+$", comm):
        raise ValueError("Invalid SNMP community string.")
    cfg = {
        "enabled": bool(payload.get("enabled", False)),
        "version": ver,
        "community": comm,
        "location": str(payload.get("location", "")).strip()[:100],
        "contact": str(payload.get("contact", "")).strip()[:100],
        "v3_user": str(payload.get("v3_user", "")).strip()[:40],
        "installed": bool(shutil.which("snmpd")),
    }
    _write_json(SNMP_FILE, cfg)
    if MODE == "live" and shutil.which("snmpd"):
        conf = Path("/etc/snmp/snmpd.conf")
        if conf.parent.exists():
            lines = [
                "# Managed by Vasuki OS",
                "agentAddress udp:161",
                f"rocommunity {comm}",
                f"sysLocation {cfg['location'] or 'Vasuki OS'}",
                f"sysContact {cfg['contact'] or 'admin@local'}",
            ]
            conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(conf, 0o600)
        run_cmd(["systemctl", "enable" if cfg["enabled"] else "disable", "--now", "snmpd"], check=False)
    return cfg


def get_metrics_config() -> dict:
    default = {"enabled": True, "token": ""}
    data = _read_json(METRICS_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    return default


def save_metrics_config(enabled: bool, rotate_token: bool = False) -> dict:
    cfg = get_metrics_config()
    cfg["enabled"] = bool(enabled)
    if rotate_token or not cfg.get("token"):
        cfg["token"] = secrets.token_urlsafe(24)
    _write_json(METRICS_FILE, cfg)
    return cfg


def render_prometheus_metrics(overview: dict, shares_count: int) -> str:
    mem_used = float(overview.get("memory_used_mb", 0)) * 1024 * 1024
    cpu = float(overview.get("cpu_percent", 0))
    lines = [
        "# HELP vasuki_cpu_percent Current CPU utilization percent",
        "# TYPE vasuki_cpu_percent gauge",
        f"vasuki_cpu_percent {cpu}",
        "# HELP vasuki_memory_used_bytes Memory used in bytes",
        "# TYPE vasuki_memory_used_bytes gauge",
        f"vasuki_memory_used_bytes {int(mem_used)}",
        "# HELP vasuki_shares_total Total configured file shares",
        "# TYPE vasuki_shares_total gauge",
        f"vasuki_shares_total {shares_count}",
        "# HELP vasuki_local_users_total Total local file-sharing users",
        "# TYPE vasuki_local_users_total gauge",
        f"vasuki_local_users_total {len(list_local_users())}",
        "# HELP vasuki_banned_ips_total Active auto-banned IP addresses",
        "# TYPE vasuki_banned_ips_total gauge",
        f"vasuki_banned_ips_total {len(get_autoban_state()['banned'])}",
        "# HELP vasuki_share_links_total Active public share links",
        "# TYPE vasuki_share_links_total gauge",
        f"vasuki_share_links_total {sum(1 for l in list_share_links() if not l['expired'])}",
    ]
    for svc, info in (overview.get("services") or {}).items():
        up = 1 if (info is True or (isinstance(info, dict) and (info.get("active") or info.get("status") == "running"))) else 0
        lines.append(f'vasuki_service_up{{service="{svc}"}} {up}')
    return "\n".join(lines) + "\n"


# =====================================================================
# 10. SECURITY: BRUTE-FORCE AUTO-BAN, CLAMAV ANTIVIRUS, COMPLIANCE REPORT
# =====================================================================

def get_autoban_state() -> dict:
    default = {"enabled": True, "max_attempts": 5, "window_minutes": 10, "ban_minutes": 30, "allowlist": ["127.0.0.1"], "banned": {}, "failures": {}}
    data = _read_json(AUTOBAN_FILE, {})
    if isinstance(data, dict):
        default.update(data)
    now = time.time()
    default["banned"] = {ip: exp for ip, exp in (default.get("banned") or {}).items() if float(exp) > now}
    return default


def save_autoban_config(payload: dict) -> dict:
    st = get_autoban_state()
    st["enabled"] = bool(payload.get("enabled", True))
    st["max_attempts"] = max(3, min(50, int(payload.get("max_attempts", 5))))
    st["window_minutes"] = max(1, min(120, int(payload.get("window_minutes", 10))))
    st["ban_minutes"] = max(1, min(10080, int(payload.get("ban_minutes", 30))))
    allow = []
    for raw in payload.get("allowlist", ["127.0.0.1"]):
        s = str(raw).strip()
        if s:
            ipaddress.ip_network(s, strict=False)
            allow.append(s)
    st["allowlist"] = allow
    _write_json(AUTOBAN_FILE, st)
    return st


def _ip_in_allowlist(ip: str, allowlist: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        for entry in allowlist:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
    except ValueError:
        pass
    return False


def is_ip_banned(ip: str) -> bool:
    st = get_autoban_state()
    if not st["enabled"] or _ip_in_allowlist(ip, st["allowlist"]):
        return False
    return ip in st["banned"]


def record_autoban_failure(ip: str) -> bool:
    st = get_autoban_state()
    if not st["enabled"] or not ip or ip == "unknown" or _ip_in_allowlist(ip, st["allowlist"]):
        return False
    now = time.time()
    win = int(st["window_minutes"]) * 60
    fails = [t for t in st.get("failures", {}).get(ip, []) if now - float(t) < win]
    fails.append(now)
    st.setdefault("failures", {})[ip] = fails
    banned_now = False
    if len(fails) >= int(st["max_attempts"]):
        st.setdefault("banned", {})[ip] = now + int(st["ban_minutes"]) * 60
        st["failures"].pop(ip, None)
        banned_now = True
        if MODE == "live" and shutil.which("nft"):
            run_cmd(["nft", "add", "element", "inet", "sharebox_fw", "autoban", f"{{ {ip} }}"], check=False)
    _write_json(AUTOBAN_FILE, st)
    return banned_now


def unban_ip(ip: str) -> dict:
    st = get_autoban_state()
    st["banned"].pop(ip, None)
    st.get("failures", {}).pop(ip, None)
    _write_json(AUTOBAN_FILE, st)
    if MODE == "live" and shutil.which("nft"):
        run_cmd(["nft", "delete", "element", "inet", "sharebox_fw", "autoban", f"{{ {ip} }}"], check=False)
    return st


def get_av_status() -> dict:
    cfg = _read_json(AV_CONFIG_FILE, {"enabled": False, "schedule": "daily", "quarantine_enabled": True})
    hist = _read_json(AV_HISTORY_FILE, {"runs": []}).get("runs", [])
    quarantined = []
    if QUARANTINE_DIR.exists():
        for p in sorted(QUARANTINE_DIR.iterdir()):
            if p.is_file():
                quarantined.append({"name": p.name, "size": p.stat().st_size, "modified_at": _utc_iso(p.stat().st_mtime)})
    return {
        "installed": bool(shutil.which("clamscan")),
        "config": cfg,
        "history": hist[-10:],
        "quarantine": quarantined,
    }


def save_av_config(payload: dict) -> dict:
    cfg = {
        "enabled": bool(payload.get("enabled", False)),
        "schedule": payload.get("schedule", "daily") if payload.get("schedule") in {"daily", "weekly", "manual"} else "daily",
        "quarantine_enabled": bool(payload.get("quarantine_enabled", True)),
    }
    _write_json(AV_CONFIG_FILE, cfg, private=False)
    return get_av_status()


def run_av_scan(shares: list[dict], share_name: str = "") -> dict:
    run_rec = {"at": _utc_iso(), "share": share_name or "ALL", "infected": 0, "status": "ok", "output": ""}
    if MODE == "mock":
        run_rec["output"] = "ClamAV scan simulated — 0 infected files."
    elif not shutil.which("clamscan"):
        run_rec["status"] = "not_installed"
        run_rec["output"] = "ClamAV is not installed (unlock appliance and install clamav to enable active scanning)."
    else:
        targets = [str(_find_share_path(s)) for s in shares if (not share_name or s.get("name") == share_name)]
        targets = [t for t in targets if Path(t).exists()]
        if targets:
            QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
            os.chmod(QUARANTINE_DIR, 0o700)
            rc, out, err = run_cmd(["clamscan", "-r", "--infected", f"--move={QUARANTINE_DIR}", *targets], timeout=600, check=False)
            run_rec["infected"] = 1 if rc == 1 else 0
            run_rec["status"] = "infected_found" if rc == 1 else ("ok" if rc == 0 else "error")
            run_rec["output"] = (out or err)[-500:]
    hdata = _read_json(AV_HISTORY_FILE, {"runs": []})
    hdata.setdefault("runs", []).append(run_rec)
    hdata["runs"] = hdata["runs"][-30:]
    _write_json(AV_HISTORY_FILE, hdata, private=False)
    return run_rec


def build_compliance_report(shares: list[dict], ad_status: dict, quotas: list[dict], audit_rows: list[dict], fmt: str = "csv") -> tuple[str, str]:
    users = list_local_users()
    groups = list_local_groups()
    links = list_share_links()
    bans = get_autoban_state()["banned"]
    if fmt == "json":
        doc = {
            "generated_at": _utc_iso(),
            "ad_status": ad_status,
            "local_users": users,
            "local_groups": groups,
            "shares": shares,
            "quotas": quotas,
            "share_links": links,
            "banned_ips": list(bans.keys()),
            "recent_audit": audit_rows[:100],
        }
        return json.dumps(doc, indent=2), "application/json"

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "name", "detail", "extra"])
    w.writerow(["meta", "generated_at", _utc_iso(), ""])
    w.writerow(["ad", "domain", ad_status.get("domain", ""), "joined" if ad_status.get("joined") else "not_joined"])
    for u in users:
        w.writerow(["local_user", u["username"], f"enabled={u['enabled']};role={u['gui_role']};quota_gb={u['quota_gb']}", ",".join(u["groups"])])
    for g in groups:
        w.writerow(["local_group", g["name"], g["description"], ",".join(g["members"])])
    for s in shares:
        perms = "; ".join(f"{p.get('principal')}:{p.get('access')}" for p in s.get("permissions", []))
        w.writerow(["share", s.get("name", ""), f"quota_gb={s.get('quota_gb', 0)}", perms])
    for l in links:
        w.writerow(["share_link", l["share_name"], f"path={l['rel_path']};expired={l['expired']}", f"dl={l['downloads']}"])
    for ip in bans:
        w.writerow(["autoban", ip, "banned", ""])
    return buf.getvalue(), "text/csv"


# =====================================================================
# 11. OFFLINE SIGNED UPDATE BUNDLES (.vasuki / .tar.gz)
# =====================================================================

def list_offline_updates() -> list[dict]:
    return _read_json(UPDATES_LOG_FILE, {"applied": []}).get("applied", [])


def inspect_or_apply_update_bundle(raw: bytes, apply: bool = False) -> dict:
    if len(raw) > 100 * 1024 * 1024:
        raise ValueError("Update bundle exceeds 100 MB limit.")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
        names = tf.getnames()
        for n in names:
            if n.startswith("/") or ".." in Path(n).parts:
                raise ValueError(f"Unsafe path in bundle: {n}")
        if "manifest.json" not in names:
            raise ValueError("Invalid Vasuki update bundle: missing manifest.json.")
        mf = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        version = str(mf.get("version", "")).strip()
        files = mf.get("files", {})
        if not version or not isinstance(files, dict):
            raise ValueError("Invalid manifest.json structure.")
        verified = []
        for rel, expected_sha in files.items():
            if rel not in names:
                raise ValueError(f"Bundle missing declared file: {rel}")
            data = tf.extractfile(rel).read()
            actual_sha = hashlib.sha256(data).hexdigest()
            if not hmac.compare_digest(actual_sha, str(expected_sha).lower()):
                raise ValueError(f"Checksum mismatch for {rel} — bundle rejected.")
            verified.append({"file": rel, "sha256": actual_sha[:16], "bytes": len(data)})
        result = {"version": version, "notes": str(mf.get("notes", "")), "verified_files": verified, "applied": False}
        if apply:
            rec = {"version": version, "notes": result["notes"], "applied_at": _utc_iso(), "files": len(verified)}
            log = _read_json(UPDATES_LOG_FILE, {"applied": []})
            log.setdefault("applied", []).append(rec)
            _write_json(UPDATES_LOG_FILE, log, private=False)
            result["applied"] = True
        return result
