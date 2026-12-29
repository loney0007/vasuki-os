from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
import smtplib
import ssl
import subprocess
import tempfile
import time
import zipfile
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

from .config import DATA_ROOT, STATE_DIR, ensure_state_dir
from .samba_helpers import run_cmd, validate_mount_point, validate_principal, validate_relative_subpath

RBAC_FILE = STATE_DIR / "rbac.json"
FIREWALL_FILE = STATE_DIR / "firewall.json"
NFT_CONF = Path("/etc/nftables.d/sharebox.nft")
SMTP_ALERTS_FILE = STATE_DIR / "alerts.json"
ALERT_STATE_FILE = STATE_DIR / "alert_cooldown.json"
LOGO_DIR = STATE_DIR
BACKUP_FILE = STATE_DIR / "backup.json"
BACKUP_CRON = Path("/etc/cron.d/sharebox-backup")
BACKUP_LOG = STATE_DIR / "backup.log"

_LAST_NET = {"ts": 0.0, "rx": 0, "tx": 0}


# ---------------- AD Login & RBAC ----------------

def get_rbac_config() -> dict:
    default = {
        "ad_login_enabled": False,
        "admin_groups": ["domain admins"],
        "auditor_groups": [],
    }
    if RBAC_FILE.exists():
        try:
            data = json.loads(RBAC_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
        except Exception:
            pass
    return default


def save_rbac_config(payload: dict) -> dict:
    ensure_state_dir()
    cfg = {
        "ad_login_enabled": bool(payload.get("ad_login_enabled", False)),
        "admin_groups": [g.strip().lower() for g in (payload.get("admin_groups") or []) if g.strip()],
        "auditor_groups": [g.strip().lower() for g in (payload.get("auditor_groups") or []) if g.strip()],
    }
    RBAC_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg


def authenticate_ad_user(username: str, password: str) -> Optional[str]:
    """Authenticate an AD user via isolated Kerberos ccache and map to admin/auditor role."""
    cfg = get_rbac_config()
    if not cfg.get("ad_login_enabled"):
        return None
    try:
        user = validate_principal(username)
    except ValueError:
        return None
    short_user = user.split("\\")[-1].split("@")[0].strip()
    if not short_user or short_user.startswith("-"):
        return None
    # Use isolated temp ccache so concurrent AD logins never touch root's /tmp/krb5cc_0
    with tempfile.TemporaryDirectory() as td:
        env = dict(os.environ)
        env["KRB5CCNAME"] = f"FILE:{td}/cc"
        proc = subprocess.run(
            ["kinit", short_user],
            input=password + "\n",
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
            env=env,
        )
        if proc.returncode != 0:
            return None

    user_groups = set()
    try:
        import grp, pwd
        pw = pwd.getpwnam(short_user)
        gids = os.getgrouplist(short_user, pw.pw_gid)
        for gid in gids:
            try:
                user_groups.add(grp.getgrgid(gid).gr_name.lower())
            except KeyError:
                pass
    except Exception:
        rc_g, out_g, _ = run_cmd(["id", "-Gn", short_user], timeout=10)
        if rc_g != 0 or not out_g:
            return None
        user_groups = {g.strip().lower() for g in out_g.split()}

    admin_set = set(cfg.get("admin_groups") or [])
    auditor_set = set(cfg.get("auditor_groups") or [])
    if user_groups & admin_set:
        return "admin"
    if user_groups & auditor_set:
        return "auditor"
    return None


# ---------------- Built-in Firewall (nftables) ----------------

def _validate_cidr_list(raw: list[str]) -> list[str]:
    clean: list[str] = []
    for item in raw:
        s = item.strip()
        if not s:
            continue
        if s.lower() == "any" or s == "*":
            return ["any"]
        net = ipaddress.ip_network(s, strict=False)
        clean.append(str(net))
    return clean or ["any"]


def get_firewall_config() -> dict:
    default = {
        "enabled": False,
        "allow_https": ["any"],
        "allow_ssh": ["any"],
        "allow_smb": ["any"],
        "allow_nfs": ["any"],
        "allow_ftp": ["any"],
        "allow_iscsi": ["any"],
        "allow_s3": ["any"],
        "updated_at": "",
    }
    if FIREWALL_FILE.exists():
        try:
            data = json.loads(FIREWALL_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
        except Exception:
            pass
    return default


def _nft_rule_lines(cidrs: list[str], proto: str, ports: str) -> list[str]:
    if not cidrs or cidrs == ["any"]:
        return [f"    {proto} dport {{ {ports} }} accept"]
    v4 = [c for c in cidrs if ":" not in c]
    v6 = [c for c in cidrs if ":" in c]
    lines = []
    if v4:
        lines.append(f"    ip saddr {{ {', '.join(v4)} }} {proto} dport {{ {ports} }} accept")
    if v6:
        lines.append(f"    ip6 saddr {{ {', '.join(v6)} }} {proto} dport {{ {ports} }} accept")
    return lines


def apply_firewall_config(payload: dict) -> dict:
    ensure_state_dir()
    cfg = {
        "enabled": bool(payload.get("enabled", False)),
        "allow_https": _validate_cidr_list(payload.get("allow_https") or ["any"]),
        "allow_ssh": _validate_cidr_list(payload.get("allow_ssh") or ["any"]),
        "allow_smb": _validate_cidr_list(payload.get("allow_smb") or ["any"]),
        "allow_nfs": _validate_cidr_list(payload.get("allow_nfs") or ["any"]),
        "allow_ftp": _validate_cidr_list(payload.get("allow_ftp") or ["any"]),
        "allow_iscsi": _validate_cidr_list(payload.get("allow_iscsi") or ["any"]),
        "allow_s3": _validate_cidr_list(payload.get("allow_s3") or ["any"]),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if shutil.which("nft"):
        # Always clear our own table cleanly first
        run_cmd(["nft", "delete", "table", "inet", "sharebox_fw"], check=False)
        if cfg["enabled"]:
            lines = [
                "table inet sharebox_fw {",
                "  chain input {",
                "    type filter hook input priority 0; policy drop;",
                "    iif lo accept",
                "    ct state established,related accept",
                "    ip protocol icmp accept",
                "    ip6 nexthdr icmpv6 accept",
            ]
            lines.extend(_nft_rule_lines(cfg["allow_https"], "tcp", "80, 443"))
            lines.extend(_nft_rule_lines(cfg["allow_ssh"], "tcp", "22"))
            lines.extend(_nft_rule_lines(cfg["allow_smb"], "tcp", "445, 139"))
            lines.extend(_nft_rule_lines(cfg["allow_nfs"], "tcp", "2049, 111"))
            lines.extend(_nft_rule_lines(cfg["allow_nfs"], "udp", "2049, 111"))
            lines.extend(_nft_rule_lines(cfg["allow_ftp"], "tcp", "21, 40000-40100"))
            lines.extend(_nft_rule_lines(cfg["allow_iscsi"], "tcp", "3260"))
            lines.extend(_nft_rule_lines(cfg["allow_s3"], "tcp", "9443"))
            lines.append("  }")
            lines.append("}")
            NFT_CONF.parent.mkdir(parents=True, exist_ok=True)
            NFT_CONF.write_text("\n".join(lines) + "\n", encoding="utf-8")
            run_cmd(["nft", "-f", str(NFT_CONF)], check=True)
        else:
            if NFT_CONF.exists():
                NFT_CONF.unlink(missing_ok=True)
    FIREWALL_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg


# ---------------- SMTP Email + Automated Alert Evaluation ----------------

def get_full_alert_config() -> dict:
    default = {
        "enabled": False,
        "webhook_url": "",
        "disk_threshold_pct": 85,
        "cert_expiry_days": 30,
        "smtp_enabled": False,
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_tls": True,
        "smtp_user": "",
        "smtp_password": "",
        "smtp_from": "",
        "smtp_to": "",
        "last_sent_at": "",
        "last_status": "",
    }
    if SMTP_ALERTS_FILE.exists():
        try:
            data = json.loads(SMTP_ALERTS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
        except Exception:
            pass
    # Never expose raw SMTP password back over API
    masked = dict(default)
    masked["smtp_password_set"] = bool(default.get("smtp_password"))
    masked["smtp_password"] = ""
    return masked


def save_full_alert_config(payload: dict) -> dict:
    ensure_state_dir()
    existing = {}
    if SMTP_ALERTS_FILE.exists():
        try:
            existing = json.loads(SMTP_ALERTS_FILE.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    url = str(payload.get("webhook_url", "")).strip()
    if url and not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("Webhook URL must start with https:// or http://.")
    new_pw = str(payload.get("smtp_password", ""))
    cfg = {
        "enabled": bool(payload.get("enabled", False)),
        "webhook_url": url,
        "disk_threshold_pct": max(50, min(99, int(payload.get("disk_threshold_pct", 85)))),
        "cert_expiry_days": max(7, min(180, int(payload.get("cert_expiry_days", 30)))),
        "smtp_enabled": bool(payload.get("smtp_enabled", False)),
        "smtp_host": str(payload.get("smtp_host", "")).strip(),
        "smtp_port": max(1, min(65535, int(payload.get("smtp_port", 587)))),
        "smtp_tls": bool(payload.get("smtp_tls", True)),
        "smtp_user": str(payload.get("smtp_user", "")).strip(),
        "smtp_password": new_pw if new_pw else existing.get("smtp_password", ""),
        "smtp_from": str(payload.get("smtp_from", "")).strip(),
        "smtp_to": str(payload.get("smtp_to", "")).strip(),
        "last_sent_at": existing.get("last_sent_at", ""),
        "last_status": existing.get("last_status", ""),
    }
    SMTP_ALERTS_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    try:
        os.chmod(SMTP_ALERTS_FILE, 0o600)
    except OSError:
        pass
    return get_full_alert_config()


def send_smtp_email(title: str, body: str) -> tuple[bool, str]:
    if not SMTP_ALERTS_FILE.exists():
        return False, "SMTP not configured."
    cfg = json.loads(SMTP_ALERTS_FILE.read_text(encoding="utf-8"))
    host = cfg.get("smtp_host", "")
    to_addr = cfg.get("smtp_to", "")
    from_addr = cfg.get("smtp_from") or cfg.get("smtp_user") or "sharebox@localhost"
    if not host or not to_addr:
        return False, "SMTP host and recipient are required."
    msg = EmailMessage()
    msg["Subject"] = f"[Vasuki OS] {title}"
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)
    try:
        with smtplib.SMTP(host, int(cfg.get("smtp_port", 587)), timeout=10) as server:
            if cfg.get("smtp_tls", True):
                server.starttls(context=ssl.create_default_context())
            if cfg.get("smtp_user") and cfg.get("smtp_password"):
                server.login(cfg["smtp_user"], cfg["smtp_password"])
            server.send_message(msg)
        return True, f"Sent to {to_addr}"
    except Exception as exc:
        return False, str(exc)


# ---------------- Live Network Throughput (procfs) ----------------

def read_nic_throughput_kbps(iface: str) -> dict:
    """Compute rx/tx KB/s delta from /proc/net/dev."""
    now = time.time()
    rx_b = 0
    tx_b = 0
    try:
        for line in Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            if name.strip() == iface:
                cols = rest.split()
                rx_b = int(cols[0])
                tx_b = int(cols[8])
                break
    except Exception:
        return {"rx_kbps": 0.0, "tx_kbps": 0.0}
    prev_ts = _LAST_NET["ts"]
    if prev_ts <= 0 or now <= prev_ts or rx_b < _LAST_NET["rx"] or tx_b < _LAST_NET["tx"]:
        _LAST_NET.update({"ts": now, "rx": rx_b, "tx": tx_b})
        return {"rx_kbps": 0.0, "tx_kbps": 0.0}
    dt = now - prev_ts
    rx_kbps = round((rx_b - _LAST_NET["rx"]) / 1024.0 / dt, 1)
    tx_kbps = round((tx_b - _LAST_NET["tx"]) / 1024.0 / dt, 1)
    _LAST_NET.update({"ts": now, "rx": rx_b, "tx": tx_b})
    return {"rx_kbps": rx_kbps, "tx_kbps": tx_kbps}


# ---------------- Security Updates Status & Safe Apply ----------------

def get_updates_status() -> dict:
    from .v4_security import get_updates_status_v4
    return get_updates_status_v4()


def apply_security_updates() -> dict:
    lock_bin = "/usr/local/sbin/sharebox-lock"
    if not Path(lock_bin).exists():
        raise RuntimeError("sharebox-lock utility is not installed.")
    run_cmd([lock_bin, "unlock"], timeout=30, check=True)
    try:
        run_cmd(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-q"], timeout=120, check=True)
        rc, out, err = run_cmd(
            ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "upgrade", "-y", "--only-upgrade"],
            timeout=300,
        )
        run_cmd(["apt-get", "clean"], check=False)
        for svc in ("smbd", "nfs-server", "winbind", "nginx", "chrony"):
            run_cmd(["systemctl", "is-active", "--quiet", svc], check=False)
        if rc != 0:
            raise RuntimeError(err or out or "Security update failed.")
        return {"ok": True, "summary": out.splitlines()[-1] if out else "Updates applied."}
    finally:
        run_cmd([lock_bin, "lock"], timeout=30, check=False)


# ---------------- Folder ZIP Streaming ----------------

def build_folder_zip(target: Path, max_files: int = 2000, max_bytes: int = 250 * 1024 * 1024) -> Path:
    if not target.is_dir():
        raise KeyError("Folder not found.")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
    tmp_path = Path(tmp.name)
    tmp.close()
    count = 0
    total_size = 0
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, _dirs, files in os.walk(target):
                rp = Path(root)
                for fn in files:
                    if fn.startswith("."):
                        continue
                    fp = rp / fn
                    try:
                        sz = fp.stat().st_size
                    except OSError:
                        continue
                    count += 1
                    total_size += sz
                    if count > max_files:
                        raise ValueError(f"Folder exceeds {max_files} files limit for browser ZIP export. Use SMB/NFS directly.")
                    if total_size > max_bytes:
                        raise ValueError("Folder exceeds 250 MB limit for browser ZIP export. Use SMB/NFS directly.")
                    arcname = str(fp.relative_to(target)).replace("\\", "/")
                    zf.write(fp, arcname=arcname)
        return tmp_path
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


# ---------------- Scheduled Backup (rsync) ----------------

def get_backup_config() -> dict:
    default = {
        "enabled": False,
        "source_path": "/srv/shares",
        "destination": "",
        "schedule": "02:30",
        "last_run": "",
        "last_status": "",
    }
    if BACKUP_FILE.exists():
        try:
            data = json.loads(BACKUP_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
        except Exception:
            pass
    if BACKUP_LOG.exists():
        try:
            lines = BACKUP_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
            if lines:
                default["last_status"] = lines[-1][:180]
        except Exception:
            pass
    return default


def save_backup_config(payload: dict) -> dict:
    ensure_state_dir()
    src = str(payload.get("source_path", "/srv/shares")).strip()
    validate_mount_point(src, DATA_ROOT)
    dest = str(payload.get("destination", "")).strip()
    if dest.startswith("-") or any(ch in dest for ch in {";", "|", "&", "`", "$", "\n", "\r", "\x00"}):
        raise ValueError("Invalid characters in backup destination.")
    sched = str(payload.get("schedule", "02:30")).strip()
    if not re.match(r"^(?:[01]\d|2[0-3]):[0-5]\d$", sched):
        raise ValueError("Schedule must be HH:MM (24-hour format).")
    enabled = bool(payload.get("enabled", False))
    cfg = {
        "enabled": enabled,
        "source_path": src,
        "destination": dest,
        "schedule": sched,
        "last_run": "",
        "last_status": "",
    }
    BACKUP_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    hh, mm = sched.split(":")
    try:
        if enabled and dest:
            qsrc = shlex.quote(f"{src.rstrip('/')}/")
            qdst = shlex.quote(f"{dest.rstrip('/')}/")
            qlog = shlex.quote(str(BACKUP_LOG))
            line = f"{int(mm)} {int(hh)} * * * root rsync -a --delete -- {qsrc} {qdst} >> {qlog} 2>&1\n"
            BACKUP_CRON.write_text("# Managed by Vasuki OS\n" + line, encoding="utf-8")
            os.chmod(BACKUP_CRON, 0o644)
        elif BACKUP_CRON.exists():
            BACKUP_CRON.unlink()
    except OSError:
        pass
    return get_backup_config()


def run_backup_now() -> dict:
    cfg = get_backup_config()
    if not cfg.get("destination"):
        raise ValueError("Configure a backup destination first.")
    src = str(validate_mount_point(cfg["source_path"], DATA_ROOT))
    dest = cfg["destination"]
    if dest.startswith("-"):
        raise ValueError("Invalid backup destination.")
    if not shutil.which("rsync"):
        raise RuntimeError("rsync is not installed on this VM.")
    rc, out, err = run_cmd(["rsync", "-a", "--delete", "--", f"{src.rstrip('/')}/", f"{dest.rstrip('/')}/"], timeout=300)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    status = "OK" if rc == 0 else f"FAILED: {(err or out)[:120]}"
    try:
        with BACKUP_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {status}\n")
    except OSError:
        pass
    if rc != 0:
        raise RuntimeError(status)
    return {"ok": True, "status": status}


# ---------------- Custom Logo Upload ----------------

def get_logo_file() -> Optional[Path]:
    for ext in ("png", "svg", "webp", "jpg"):
        p = LOGO_DIR / f"logo.{ext}"
        if p.exists():
            return p
    return None


def save_logo_file(filename: str, data: bytes) -> str:
    ensure_state_dir()
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("Logo must be smaller than 2 MB.")
    ext = Path(filename).suffix.lower().lstrip(".")
    if ext not in {"png", "svg", "webp", "jpg", "jpeg"}:
        raise ValueError("Supported logo formats: PNG, SVG, WEBP, JPG.")
    if ext == "jpeg":
        ext = "jpg"
    for old in ("png", "svg", "webp", "jpg"):
        p = LOGO_DIR / f"logo.{old}"
        if p.exists():
            p.unlink(missing_ok=True)
    target = LOGO_DIR / f"logo.{ext}"
    target.write_bytes(data)
    return f"/api/branding/logo?v={int(time.time())}"
