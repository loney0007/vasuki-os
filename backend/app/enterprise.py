from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import time
import urllib.request
from pathlib import Path
from typing import Optional

from .config import BRANDING_PATH, DATA_ROOT, STATE_DIR, ensure_state_dir, load_branding
from .samba_helpers import run_cmd, validate_ip, validate_mount_point, validate_relative_subpath

ALERTS_FILE = STATE_DIR / "alerts.json"
RECYCLE_CRON_FILE = Path("/etc/cron.d/sharebox-recycle-purge")
SSL_DIR = Path("/etc/ssl/sharebox")


# ---------------- SMB Open Files / Locks ----------------

def parse_smbstatus_locks() -> list[dict]:
    """Parse locked/open files from smbstatus --json (with text fallback)."""
    rc, out, _ = run_cmd(["smbstatus", "--json"], timeout=10)
    if rc == 0 and out:
        try:
            data = json.loads(out)
            open_files = data.get("open_files") or {}
            rows = []
            for _fid, info in open_files.items():
                service = info.get("service_path", "")
                fname = info.get("filename", "")
                if not fname or fname == ".":
                    continue
                opens = info.get("opens") or {}
                first_open = next(iter(opens.values()), {}) if isinstance(opens, dict) else {}
                rows.append({
                    "share_path": service,
                    "filename": fname,
                    "uid": info.get("uid", ""),
                    "username": first_open.get("username", str(info.get("uid", ""))),
                    "access": (first_open.get("access_mask") or {}).get("hex", ""),
                    "mode": (first_open.get("share_modes") or {}).get("DENY_MODE", "DENY_NONE"),
                    "opened_at": first_open.get("opened_at", ""),
                })
            return rows[:200]
        except Exception:
            pass
    # Text fallback
    rc2, out2, _ = run_cmd(["smbstatus", "--locks"], timeout=10)
    rows2: list[dict] = []
    if rc2 == 0 and out2:
        for ln in out2.splitlines():
            parts = ln.split()
            if len(parts) >= 8 and parts[0].isdigit():
                name = parts[7]
                if name == ".":
                    continue
                rows2.append({
                    "share_path": parts[6],
                    "filename": name,
                    "uid": parts[1],
                    "username": parts[1],
                    "access": parts[3],
                    "mode": parts[2],
                    "opened_at": " ".join(parts[8:13]) if len(parts) >= 13 else "",
                })
    return rows2[:200]


# ---------------- File Access Audit (vfs_full_audit) ----------------

_AUDIT_RE = re.compile(
    r"smbd_audit:\s*(?P<user>[^|]*)\|(?P<ip>[^|]*)\|(?P<share>[^|]*)\|(?P<op>[^|]*)\|(?P<status>[^|]*)(?:\|(?P<path>.*))?"
)


def read_file_audit_logs(limit: int = 120) -> list[dict]:
    """Read vfs_full_audit events from systemd journal."""
    rc, out, _ = run_cmd(
        ["journalctl", "-t", "smbd_audit", "-n", str(limit), "--no-pager", "-o", "short-iso"],
        timeout=10,
    )
    if rc != 0 or not out:
        return []
    entries: list[dict] = []
    for line in reversed(out.splitlines()):
        m = _AUDIT_RE.search(line)
        if not m:
            continue
        ts = line.split()[0] if line else ""
        entries.append({
            "timestamp": ts[:19].replace("T", " "),
            "user": m.group("user").strip(),
            "client_ip": m.group("ip").strip(),
            "share": m.group("share").strip(),
            "operation": m.group("op").strip(),
            "status": m.group("status").strip(),
            "path": (m.group("path") or "").strip(),
        })
    return entries


# ---------------- Recycle Bin Browse, Restore & Auto-Purge ----------------

def list_recycle_items(share_path: Path, limit: int = 200) -> list[dict]:
    rbin = share_path / ".RecycleBin"
    if not rbin.exists() or not rbin.is_dir():
        return []
    items: list[dict] = []
    for root, _dirs, files in os.walk(rbin):
        root_p = Path(root)
        for fname in sorted(files):
            fpath = root_p / fname
            try:
                st = fpath.stat()
            except OSError:
                continue
            rel_in_bin = str(fpath.relative_to(rbin)).replace("\\", "/")
            items.append({
                "bin_path": rel_in_bin,
                "name": fname,
                "size_bytes": st.st_size,
                "deleted_at": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
                "mtime": int(st.st_mtime),
            })
            if len(items) >= limit:
                return sorted(items, key=lambda x: x["mtime"], reverse=True)
    return sorted(items, key=lambda x: x["mtime"], reverse=True)


def restore_recycle_item(share_path: Path, bin_rel: str) -> dict:
    clean = validate_relative_subpath(bin_rel)
    if not clean:
        raise ValueError("Recycle bin item path is required.")
    rbin = (share_path / ".RecycleBin").resolve()
    raw_src = rbin / clean
    if raw_src.is_symlink():
        raise ValueError("Refusing to restore symbolic link.")
    src = validate_mount_point(str(raw_src), rbin)
    if rbin not in src.parents or not src.is_file():
        raise KeyError("Recycle bin file not found.")
    dst = validate_mount_point(str(share_path / clean), share_path.resolve())
    dst.parent.mkdir(parents=True, exist_ok=True)
    # Avoid silently overwriting an existing live file
    if dst.exists():
        stem, suffix = dst.stem, dst.suffix
        dst = dst.parent / f"{stem}_restored_{int(time.time())}{suffix}"
    shutil.move(str(src), str(dst))
    return {"restored_to": str(dst.relative_to(share_path.resolve())).replace("\\", "/")}


def sync_recycle_purge_cron(meta_shares: dict) -> None:
    lines = ["# Managed by Vasuki OS — automatic Recycle Bin cleanup"]
    has_rule = False
    for _sname, item in sorted(meta_shares.items()):
        days = max(0, min(365, int(item.get("recycle_retention_days") or 0)))
        path = str(item.get("path", "")).strip()
        if days > 0 and path and not any(ch in path for ch in {"\n", "\r", "\x00"}):
            qbin = shlex.quote(f"{path.rstrip('/')}/.RecycleBin")
            lines.append(f"15 3 * * * root [ -d {qbin} ] && find {qbin} -type f -mtime +{days} -delete")
            has_rule = True
    try:
        if has_rule:
            RECYCLE_CRON_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(RECYCLE_CRON_FILE, 0o644)
        elif RECYCLE_CRON_FILE.exists():
            RECYCLE_CRON_FILE.unlink()
    except OSError:
        pass


# ---------------- CSR Generator for Internal AD CA ----------------

def generate_csr(common_name: str, org: str, san_ips: list[str]) -> dict:
    cn = common_name.strip()
    if not cn:
        raise ValueError("Common Name (FQDN) is required.")
    org_clean = re.sub(r"[^A-Za-z0-9 .,&-]", "", org.strip()) or "Vasuki OS"
    ips = [validate_ip(ip) for ip in san_ips if ip.strip()]
    san_list = [f"DNS:{cn}"] + [f"IP:{ip}" for ip in ips]
    SSL_DIR.mkdir(parents=True, exist_ok=True)
    key_path = SSL_DIR / "pending.key"
    csr_path = SSL_DIR / "sharebox.csr"
    run_cmd([
        "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path),
        "-out", str(csr_path),
        "-subj", f"/CN={cn}/O={org_clean}",
        "-addext", f"subjectAltName={','.join(san_list)}",
    ], timeout=45, check=True)
    os.chmod(key_path, 0o600)
    return {
        "common_name": cn,
        "san": san_list,
        "csr_pem": csr_path.read_text(encoding="utf-8"),
        "key_saved": str(key_path),
    }


def install_pending_signed_cert(certificate_pem: str) -> None:
    key_path = SSL_DIR / "pending.key"
    if not key_path.exists():
        raise ValueError("No pending CSR private key found. Generate a CSR first or upload both cert and key.")
    if "BEGIN CERTIFICATE" not in certificate_pem:
        raise ValueError("Invalid PEM certificate.")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        tmp_cert = Path(td) / "signed.crt"
        tmp_cert.write_text(certificate_pem, encoding="utf-8")
        run_cmd(["openssl", "x509", "-in", str(tmp_cert), "-noout"], check=True)
        _, pub_c, _ = run_cmd(["openssl", "x509", "-noout", "-pubkey", "-in", str(tmp_cert)], check=True)
        _, pub_k, _ = run_cmd(["openssl", "pkey", "-pubout", "-in", str(key_path)], check=True)
        if pub_c.strip() != pub_k.strip():
            raise ValueError("Signed certificate does not match the pending CSR key.")
        live_crt = SSL_DIR / "sharebox.crt"
        live_key = SSL_DIR / "sharebox.key"
        bak_crt = Path(td) / "bak.crt"
        bak_key = Path(td) / "bak.key"
        if live_crt.exists():
            shutil.copyfile(live_crt, bak_crt)
        if live_key.exists():
            shutil.copyfile(live_key, bak_key)
        shutil.copyfile(tmp_cert, live_crt)
        shutil.copyfile(key_path, live_key)
        os.chmod(live_key, 0o600)
        rc_ng, _, err_ng = run_cmd(["nginx", "-t"])
        if rc_ng != 0:
            if bak_crt.exists():
                shutil.copyfile(bak_crt, live_crt)
            if bak_key.exists():
                shutil.copyfile(bak_key, live_key)
                os.chmod(live_key, 0o600)
            raise ValueError(f"nginx config check failed, reverted certificate: {err_ng}")
    run_cmd(["systemctl", "reload", "nginx"], check=True)


# ---------------- Webhook Alerts ----------------

def get_alert_config() -> dict:
    default = {
        "enabled": False,
        "webhook_url": "",
        "disk_threshold_pct": 85,
        "cert_expiry_days": 30,
        "last_sent_at": "",
        "last_status": "",
    }
    if ALERTS_FILE.exists():
        try:
            data = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data)
        except Exception:
            pass
    return default


def save_alert_config(cfg: dict) -> dict:
    ensure_state_dir()
    url = str(cfg.get("webhook_url", "")).strip()
    if url and not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("Webhook URL must start with https:// or http://.")
    current = get_alert_config()
    current.update({
        "enabled": bool(cfg.get("enabled", False)),
        "webhook_url": url,
        "disk_threshold_pct": max(50, min(99, int(cfg.get("disk_threshold_pct", 85)))),
        "cert_expiry_days": max(7, min(180, int(cfg.get("cert_expiry_days", 30)))),
    })
    ALERTS_FILE.write_text(json.dumps(current, indent=2), encoding="utf-8")
    return current


def send_webhook(url: str, title: str, message: str) -> tuple[bool, str]:
    if not url:
        return False, "No webhook URL configured."
    payload = json.dumps({
        "text": f"**{title}**\n{message}",
        "title": title,
        "message": message,
        "source": "Vasuki OS",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except Exception as exc:
        return False, str(exc)


# ---------------- SSH Status & Toggle ----------------

def get_ssh_status() -> dict:
    for unit in ("ssh", "sshd"):
        rc, out, _ = run_cmd(["systemctl", "is-active", unit])
        if rc == 0 and out == "active":
            return {"unit": unit, "status": "running", "enabled": True}
    return {"unit": "ssh", "status": "stopped", "enabled": False}


def set_ssh_enabled(enabled: bool) -> dict:
    action = "start" if enabled else "stop"
    en_act = "enable" if enabled else "disable"
    rc_u, _, _ = run_cmd(["systemctl", "list-unit-files", "ssh.service"])
    unit = "ssh" if rc_u == 0 else "sshd"
    run_cmd(["systemctl", en_act, unit], check=False)
    run_cmd(["systemctl", action, unit], check=True)
    return get_ssh_status()


# ---------------- Branding Persistence ----------------

def save_branding(payload: dict) -> dict:
    current = load_branding()
    name = str(payload.get("product_name", current["product_name"])).strip()
    subtitle = str(payload.get("product_subtitle", current["product_subtitle"])).strip()
    accent = str(payload.get("accent_color", current["accent_color"])).strip()
    if not name or len(name) > 48:
        raise ValueError("Product name must be 1–48 characters.")
    if not re.match(r"^#[0-9a-fA-F]{6}$", accent):
        raise ValueError("Accent color must be a valid hex color (e.g. #5b3ea8).")
    # Compute slightly darker hover color
    r = max(0, int(accent[1:3], 16) - 18)
    g = max(0, int(accent[3:5], 16) - 18)
    b = max(0, int(accent[5:7], 16) - 18)
    theme = str(payload.get("default_theme", current.get("default_theme", "light"))).lower()
    if theme not in {"light", "dark"}:
        theme = "light"
    wp = str(payload.get("wallpaper_style", current.get("wallpaper_style", "ocean"))).lower()
    if wp not in {"ocean", "midnight", "aurora", "slate", "sunset"}:
        wp = "ocean"
    current.update({
        "product_name": name,
        "product_subtitle": subtitle[:80],
        "accent_color": accent,
        "accent_hover": f"#{r:02x}{g:02x}{b:02x}",
        "default_theme": theme,
        "wallpaper_style": wp,
    })
    ensure_state_dir()
    (STATE_DIR / "branding.json").write_text(json.dumps(current, indent=2), encoding="utf-8")
    return current
