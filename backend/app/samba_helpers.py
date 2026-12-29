from __future__ import annotations

import ipaddress
import re
import subprocess
import time
from pathlib import Path
from typing import Optional

from .config import AUDIT_LOG_FILE, ensure_state_dir

SHARE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
FOLDER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
WORKGROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,16}$")
IFACE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,32}$")
PRINCIPAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\\@ -]{0,127}$")
DEVICE_RE = re.compile(r"^/dev/(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)$")
OU_RE = re.compile(r"^[A-Za-z0-9=,_ -]{1,256}$")


def validate_share_name(name: str) -> str:
    clean = name.strip()
    if not SHARE_NAME_RE.match(clean):
        raise ValueError("Share name must start with a letter/number and use only letters, numbers, '.', '-', or '_'.")
    if clean.lower() in {"global", "homes", "printers", "print$", "ipc$", "admin$"}:
        raise ValueError(f"'{clean}' is a reserved Samba share name.")
    return clean


def validate_folder_name(name: str) -> str:
    clean = name.strip()
    if not FOLDER_NAME_RE.match(clean):
        raise ValueError("Folder name may only contain letters, numbers, '.', '-', or '_'.")
    return clean


def validate_hostname(hostname: str) -> str:
    clean = hostname.strip()
    if not HOSTNAME_RE.match(clean):
        raise ValueError("Invalid hostname. Use letters, numbers, and hyphens (no leading/trailing hyphen).")
    return clean


def validate_domain(domain: str) -> str:
    clean = domain.strip().lower()
    if not DOMAIN_RE.match(clean):
        raise ValueError("Invalid domain/realm name (example: corp.example.com).")
    return clean


def validate_workgroup(workgroup: str) -> str:
    clean = workgroup.strip().upper()
    if not WORKGROUP_RE.match(clean):
        raise ValueError("Workgroup/NetBIOS name must be 1-15 alphanumeric characters (plus '-' or '_').")
    return clean


def validate_ip(value: str) -> str:
    clean = value.strip()
    ipaddress.ip_address(clean)
    return clean


def validate_nfs_clients(clients: list[str]) -> list[str]:
    validated: list[str] = []
    for raw in clients:
        item = raw.strip()
        if not item:
            continue
        if item == "*":
            validated.append("*")
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
            validated.append(str(net) if "/" in item else str(net.network_address))
            continue
        except ValueError:
            pass
        if DOMAIN_RE.match(item.lower()) or HOSTNAME_RE.match(item):
            validated.append(item.lower())
            continue
        raise ValueError(f"Invalid NFS client IP, CIDR, or hostname: {item}")
    return validated


def render_nfs_exports(shares: list[dict]) -> str:
    lines = [
        "# Managed by Vasuki OS Web GUI — do not edit manually",
    ]
    for s in shares:
        if not s.get("nfs_enabled"):
            continue
        path = str(s.get("path", "")).strip()
        if not path or any(ch in path for ch in {'"', "\n", "\r", "\x00", "`", "$", ";"}):
            continue
        clients = validate_nfs_clients(s.get("nfs_allowed_clients") or [])
        if not clients:
            clients = ["*"]
        rw_flag = "ro" if s.get("nfs_read_only") else "rw"
        squash_flag = "root_squash" if s.get("nfs_root_squash", True) else "no_root_squash"
        opts = f"{rw_flag},sync,no_subtree_check,{squash_flag}"
        entries = " ".join(f"{c}({opts})" for c in clients)
        lines.append(f'"{path}" {entries}')
    return "\n".join(lines) + "\n"


def validate_principal(value: str) -> str:
    clean = value.strip()
    if not PRINCIPAL_RE.match(clean):
        raise ValueError(f"Invalid AD user or group name: {value}")
    return clean


def validate_device(value: str) -> str:
    clean = value.strip()
    if not DEVICE_RE.match(clean):
        raise ValueError(f"Unsupported or invalid block device path: {value}")
    return clean


def validate_mount_point(mount_point: str, allowed_root: Path) -> Path:
    resolved_root = allowed_root.resolve()
    raw = Path(mount_point)
    # Refuse explicit symlinks when checking resolved destinations inside shares
    target = raw.resolve()
    if target != resolved_root and resolved_root not in target.parents:
        raise ValueError(f"Path must be inside {resolved_root}.")
    return target


def validate_safe_host(value: str) -> str:
    clean = value.strip()
    if not clean or any(ch in clean for ch in {"\n", "\r", "\x00", " ", "\t", ";"}):
        raise ValueError(f"Invalid host or IP: {value}")
    try:
        return validate_ip(clean)
    except Exception:
        pass
    try:
        return validate_domain(clean)
    except Exception:
        return validate_hostname(clean)


def validate_relative_subpath(rel: str) -> str:
    clean = rel.strip().replace("\\", "/").strip("/")
    if not clean:
        return ""
    parts = [p for p in clean.split("/") if p]
    for p in parts:
        if p in {".", ".."} or any(ch in p for ch in {"\x00", ":", ";", "|", "`", "$"}):
            raise ValueError("Invalid subfolder path.")
    return "/".join(parts)


def validate_label(label: str) -> str:
    clean = label.strip()
    if not LABEL_RE.match(clean):
        raise ValueError("Disk label must be 1-16 characters (letters, numbers, '-' or '_').")
    return clean


def run_cmd(
    args: list[str],
    *,
    input_text: Optional[str] = None,
    timeout: int = 30,
    check: bool = False,
) -> tuple[int, str, str]:
    """Run a system command safely without shell=True."""
    proc = subprocess.run(
        args,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    )
    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(err or f"Command failed ({proc.returncode}): {args[0]}")
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def append_audit(actor: str, action: str, detail: str) -> None:
    ensure_state_dir()
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    safe_detail = detail.replace("\n", " ").replace("\r", " ")[:400]
    line = f"[{ts}] actor={actor} action={action} detail={safe_detail}\n"
    try:
        with AUDIT_LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def read_audit_tail(limit: int = 100) -> list[dict]:
    if not AUDIT_LOG_FILE.exists():
        return []
    try:
        lines = AUDIT_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in reversed(lines[-limit:]):
        m = re.match(r"^\[([^\]]+)\]\s+actor=([^\s]+)\s+action=([^\s]+)\s+detail=(.*)$", line)
        if m:
            out.append({
                "timestamp": m.group(1),
                "actor": m.group(2),
                "action": m.group(3),
                "detail": m.group(4),
            })
        else:
            out.append({"timestamp": "", "actor": "system", "action": "info", "detail": line})
    return out


def render_smb_conf(
    *,
    workgroup: str,
    realm: str,
    netbios_name: str,
    idmap_low: int = 100000,
    idmap_high: int = 999999,
) -> str:
    return f"""[global]
   workgroup = {workgroup}
   realm = {realm.upper()}
   netbios name = {netbios_name.upper()[:15]}
   security = ADS
   server string = Vasuki File Server

   # Dynamic share definitions managed by Vasuki Web GUI
   include = registry

   # Winbind identity mapping (deterministic SID -> UID/GID via RID)
   winbind enum users = no
   winbind enum groups = no
   winbind use default domain = yes
   winbind refresh tickets = yes
   winbind offline logon = yes
   idmap config * : backend = tdb
   idmap config * : range = 10000-99999
   idmap config {workgroup} : backend = rid
   idmap config {workgroup} : range = {idmap_low}-{idmap_high}

   # Native Windows ACL compatibility
   vfs objects = acl_xattr
   map acl inherit = yes
   store dos attributes = yes
   inherit acls = yes
   inherit permissions = yes

   # Security & SMB protocol defaults
   server min protocol = SMB2_10
   client min protocol = SMB2_10
   restrict anonymous = 2
   map to guest = never
   load printers = no
   printing = bsd
   printcap name = /dev/null
   disable spoolss = yes

   # Logging
   log file = /var/log/samba/log.%m
   max log size = 5000
   logging = file
"""


def validate_entry_name(name: str) -> str:
    clean = name.strip()
    if not clean or clean in {".", ".."} or any(ch in clean for ch in {"/", "\\", "\x00"}):
        raise ValueError("Invalid file or folder name.")
    return clean


def parse_posix_acls(target: Path) -> list[dict]:
    """Read real user/group ACL entries from getfacl into Vasuki format."""
    if not target.exists():
        return []
    rc, out, _ = run_cmd(["getfacl", "-p", "--omit-header", str(target)], timeout=10)
    if rc != 0 or not out:
        return []
    entries: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in out.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("default:"):
            continue
        parts = line.split(":")
        if len(parts) != 3:
            continue
        etype, principal, perms = parts
        if etype not in {"user", "group"} or not principal:
            continue
        # Decode octal escapes from getfacl (e.g. \040 -> space)
        principal = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), principal)
        key = (etype, principal.lower())
        if key in seen:
            continue
        seen.add(key)
        pclean = perms.strip().lower()
        if "w" in pclean:
            level = "write"
        elif "r" in pclean:
            level = "read"
        elif pclean == "---":
            level = "deny"
        else:
            level = "none"
        entries.append({"principal": principal, "kind": etype, "level": level})
    return entries


def parse_smbstatus_sessions() -> list[dict]:
    """Parse active SMB sessions from smbstatus --json (fallback to text)."""
    rc, out, _ = run_cmd(["smbstatus", "--json"], timeout=10)
    if rc == 0 and out:
        try:
            data = __import__("json").loads(out)
            sessions_map = data.get("sessions") or {}
            tcons_map = data.get("tcons") or {}
            shares_by_uid: dict[str, list[str]] = {}
            for tc in tcons_map.values():
                sid = str(tc.get("session_id", ""))
                sname = str(tc.get("service", ""))
                if sname and sname != "IPC$":
                    shares_by_uid.setdefault(sid, []).append(sname)
            rows = []
            for sid, info in sessions_map.items():
                pid_val = info.get("server_id", {}).get("pid", 0)
                rows.append({
                    "pid": int(pid_val) if str(pid_val).isdigit() else 0,
                    "username": info.get("username", ""),
                    "group": info.get("groupname", ""),
                    "client_ip": info.get("remote_machine", ""),
                    "hostname": info.get("hostname", ""),
                    "protocol": info.get("protocol_ver") or info.get("protocol") or "SMB3",
                    "encryption": (info.get("encryption") or {}).get("cipher", "-") or "-",
                    "signing": (info.get("signing") or {}).get("cipher", "-") or "-",
                    "shares": sorted(set(shares_by_uid.get(str(sid), []))),
                })
            return rows
        except Exception:
            pass
    # Text fallback for older Samba builds
    rc2, out2, _ = run_cmd(["smbstatus", "--processes"], timeout=10)
    rows2: list[dict] = []
    if rc2 == 0 and out2:
        for ln in out2.splitlines():
            parts = ln.split()
            if len(parts) >= 4 and parts[0].isdigit():
                rows2.append({
                    "pid": int(parts[0]),
                    "username": parts[1],
                    "group": parts[2],
                    "client_ip": parts[3],
                    "hostname": "",
                    "protocol": parts[4] if len(parts) > 4 else "SMB",
                    "encryption": "-",
                    "signing": "-",
                    "shares": [],
                })
    return rows2


def render_krb5_conf(realm: str) -> str:
    upper = realm.upper()
    lower = realm.lower()
    return f"""[libdefaults]
   default_realm = {upper}
   dns_lookup_realm = false
   dns_lookup_kdc = true
   ticket_lifetime = 24h
   renew_lifetime = 7d
   forwardable = true

[realms]
   {upper} = {{
      default_domain = {lower}
   }}

[domain_realm]
   .{lower} = {upper}
   {lower} = {upper}
"""
