from __future__ import annotations

import csv
import io
import json
import os
import re
import secrets
import shutil
import time
from pathlib import Path
from typing import Optional

from .config import DATA_ROOT, STATE_DIR, ensure_state_dir
from .samba_helpers import run_cmd, validate_mount_point, validate_principal, validate_share_name

QUOTA_MAP_FILE = STATE_DIR / "project_quotas.json"
PROTO_STATE_FILE = STATE_DIR / "protocols.json"
ISCSI_STATE_FILE = STATE_DIR / "iscsi.json"
VSFTPD_CONF = Path("/etc/vsftpd.conf")
SFTP_CONF = Path("/etc/ssh/sshd_config.d/60-sharebox-sftp.conf")
WEBDAV_ENV = STATE_DIR / "webdav.env"
S3_ENV = STATE_DIR / "s3.env"
ISCSI_DIR = DATA_ROOT / ".iscsi"
S3_DATA_DIR = DATA_ROOT / ".s3"

IQN_RE = re.compile(r"^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+:[a-zA-Z0-9._:-]+$")


def _chmod600(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# =====================================================================
# 1. HARD KERNEL-ENFORCED PER-SHARE PROJECT QUOTAS (ext4 / XFS)
# =====================================================================

def _load_quota_map() -> dict:
    if QUOTA_MAP_FILE.exists():
        try:
            return json.loads(QUOTA_MAP_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"next_id": 1001, "shares": {}}


def _save_quota_map(data: dict) -> None:
    ensure_state_dir()
    QUOTA_MAP_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _get_mount_info(mount_point: Path) -> tuple[str, str, str]:
    rc, out, _ = run_cmd(["findmnt", "-no", "SOURCE,FSTYPE,OPTIONS", str(mount_point)])
    if rc != 0 or not out:
        return "", "", ""
    parts = out.split(None, 2)
    src = parts[0] if len(parts) > 0 else ""
    fstype = parts[1] if len(parts) > 1 else ""
    opts = parts[2] if len(parts) > 2 else ""
    return src, fstype, opts


def is_prjquota_active(mount_point: Path) -> dict:
    src, fstype, opts = _get_mount_info(mount_point)
    has_opt = any(o.strip() in {"prjquota", "pquota"} for o in opts.split(","))
    return {
        "mount_point": str(mount_point),
        "device": src,
        "fstype": fstype,
        "options": opts,
        "prjquota_active": has_opt,
    }


def _sync_projects_files(qmap: dict) -> None:
    proj_lines = ["# Managed by Vasuki OS — hard kernel project quotas"]
    id_lines = ["# Managed by Vasuki OS — project ID mapping"]
    for share_name, info in sorted(qmap.get("shares", {}).items()):
        pid = int(info["project_id"])
        path = str(info["path"])
        if path and not any(ch in path for ch in {"\n", "\r", ":"}):
            proj_lines.append(f"{pid}:{path}")
            id_lines.append(f"{share_name}:{pid}")
    Path("/etc/projects").write_text("\n".join(proj_lines) + "\n", encoding="utf-8")
    Path("/etc/projid").write_text("\n".join(id_lines) + "\n", encoding="utf-8")


def apply_hard_quota(share_name: str, share_path: Path, mount_point: Path, quota_gb: float) -> dict:
    """Apply real kernel-enforced project quota (ext4 setquota -P or XFS xfs_quota)."""
    info = is_prjquota_active(mount_point)
    if not info["prjquota_active"]:
        return {"enforced": False, "reason": f"Mount {mount_point} is not mounted with prjquota yet."}
    if not share_path.exists():
        return {"enforced": False, "reason": "Share directory missing."}

    qmap = _load_quota_map()
    shares_map = qmap.setdefault("shares", {})
    if share_name not in shares_map:
        pid = int(qmap.get("next_id", 1001))
        qmap["next_id"] = pid + 1
        shares_map[share_name] = {"project_id": pid, "path": str(share_path)}
    else:
        pid = int(shares_map[share_name]["project_id"])
        shares_map[share_name]["path"] = str(share_path)
    _save_quota_map(qmap)
    _sync_projects_files(qmap)

    if info["fstype"] == "ext4":
        # Tag directory hierarchy with project ID + inherit flag (chattr +P -p <pid>)
        run_cmd(["chattr", "-R", "+P", "-p", str(pid), str(share_path)], timeout=120, check=False)
        if quota_gb <= 0:
            run_cmd(["setquota", "-P", str(pid), "0", "0", "0", "0", str(mount_point)], check=False)
            return {"enforced": True, "type": "ext4-project", "project_id": pid, "hard_gb": 0}
        hard_kb = int(round(quota_gb * 1024 * 1024))
        soft_kb = int(round(hard_kb * 0.9))
        run_cmd(["setquota", "-P", str(pid), str(soft_kb), str(hard_kb), "0", "0", str(mount_point)], check=True)
        return {"enforced": True, "type": "ext4-project", "project_id": pid, "soft_gb": round(quota_gb * 0.9, 2), "hard_gb": quota_gb}

    if info["fstype"] == "xfs":
        run_cmd(["xfs_quota", "-x", "-c", f"project -s {share_name}", str(mount_point)], timeout=120, check=False)
        if quota_gb <= 0:
            run_cmd(["xfs_quota", "-x", "-c", f"limit -p bsoft=0 bhard=0 {share_name}", str(mount_point)], check=False)
            return {"enforced": True, "type": "xfs-project", "project_id": pid, "hard_gb": 0}
        bhard = f"{int(round(quota_gb * 1024))}m"
        bsoft = f"{int(round(quota_gb * 1024 * 0.9))}m"
        run_cmd(["xfs_quota", "-x", "-c", f"limit -p bsoft={bsoft} bhard={bhard} {share_name}", str(mount_point)], check=True)
        return {"enforced": True, "type": "xfs-project", "project_id": pid, "soft_gb": round(quota_gb * 0.9, 2), "hard_gb": quota_gb}

    return {"enforced": False, "reason": f"Unsupported filesystem: {info['fstype']}"}


def get_quota_report(mount_point: Path) -> list[dict]:
    info = is_prjquota_active(mount_point)
    if not info["prjquota_active"]:
        return []
    rows = []
    if info["fstype"] == "ext4" and shutil.which("repquota"):
        rc, out, _ = run_cmd(["repquota", "-P", "-O", "csv", str(mount_point)])
        if rc == 0 and out:
            reader = csv.DictReader(io.StringIO(out))
            for row in reader:
                proj = (row.get("Project") or "").strip()
                if not proj or proj == "#0":
                    continue
                try:
                    used_kb = int(row.get("BlockUsed") or 0)
                    soft_kb = int(row.get("BlockSoftLimit") or 0)
                    hard_kb = int(row.get("BlockHardLimit") or 0)
                    rows.append({
                        "project": proj,
                        "status": (row.get("BlockStatus") or "ok").strip(),
                        "used_gb": round(used_kb / (1024 ** 2), 3),
                        "soft_gb": round(soft_kb / (1024 ** 2), 2),
                        "hard_gb": round(hard_kb / (1024 ** 2), 2),
                    })
                except Exception:
                    pass
    elif info["fstype"] == "xfs" and shutil.which("xfs_quota"):
        rc, out, _ = run_cmd(["xfs_quota", "-x", "-c", "report -p -h", str(mount_point)])
        if rc == 0 and out:
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) >= 4 and not parts[0].startswith(("Project", "User", "-", "#")):
                    rows.append({"project": parts[0], "used_raw": parts[1], "soft_raw": parts[2], "hard_raw": parts[3]})
    return rows


# =====================================================================
# 2. MULTI-PROTOCOL SERVICES: FTP/FTPS, SFTP, WebDAV, iSCSI, S3
# =====================================================================

def _load_proto_state() -> dict:
    default = {
        "ftp": {"enabled": False, "tls_only": True, "port": 21, "pasv_min": 40000, "pasv_max": 40100},
        "sftp": {"enabled": False, "port": 22, "chroot_root": str(DATA_ROOT), "allowed_group": "domain users"},
        "webdav": {"enabled": False, "username": "sharebox", "password": "", "port": 8085, "url_path": "/webdav/"},
        "s3": {"enabled": False, "access_key": "shareboxadmin", "secret_key": "", "port": 9000, "tls_port": 9443, "data_dir": str(S3_DATA_DIR)},
    }
    if PROTO_STATE_FILE.exists():
        try:
            saved = json.loads(PROTO_STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                for k, v in saved.items():
                    if k in default and isinstance(v, dict):
                        default[k].update(v)
        except Exception:
            pass
    return default


def _save_proto_state(state: dict) -> None:
    ensure_state_dir()
    PROTO_STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    _chmod600(PROTO_STATE_FILE)


def _svc_active(unit: str) -> str:
    rc, out, _ = run_cmd(["systemctl", "is-active", unit])
    return "running" if rc == 0 and out == "active" else "stopped"


def get_protocols_status() -> dict:
    st = _load_proto_state()
    return {
        "ftp": {
            "enabled": bool(st["ftp"]["enabled"]),
            "status": _svc_active("vsftpd"),
            "installed": shutil.which("vsftpd") is not None,
            "tls_only": bool(st["ftp"]["tls_only"]),
            "port": int(st["ftp"]["port"]),
            "pasv_min": int(st["ftp"]["pasv_min"]),
            "pasv_max": int(st["ftp"]["pasv_max"]),
        },
        "sftp": {
            "enabled": bool(st["sftp"]["enabled"]),
            "status": _svc_active("ssh") if _svc_active("ssh") == "running" else _svc_active("sshd"),
            "installed": True,
            "port": int(st["sftp"]["port"]),
            "chroot_root": st["sftp"]["chroot_root"],
            "allowed_group": st["sftp"]["allowed_group"],
        },
        "webdav": {
            "enabled": bool(st["webdav"]["enabled"]),
            "status": _svc_active("sharebox-webdav"),
            "installed": shutil.which("rclone") is not None,
            "username": st["webdav"]["username"],
            "password_set": bool(st["webdav"].get("password")),
            "url_path": "/webdav/",
        },
        "s3": {
            "enabled": bool(st["s3"]["enabled"]),
            "status": _svc_active("sharebox-s3"),
            "installed": Path("/usr/local/bin/versitygw").exists() or shutil.which("versitygw") is not None,
            "access_key": st["s3"]["access_key"],
            "secret_key_set": bool(st["s3"].get("secret_key")),
            "tls_port": int(st["s3"]["tls_port"]),
            "data_dir": st["s3"]["data_dir"],
        },
        "iscsi": {
            "status": _svc_active("rtslib-fb-targetctl"),
            "installed": shutil.which("targetcli") is not None,
            "targets": list_iscsi_targets(),
        },
    }


def configure_ftp(payload: dict) -> dict:
    st = _load_proto_state()
    enabled = bool(payload.get("enabled", False))
    tls_only = bool(payload.get("tls_only", True))
    pasv_min = max(1024, min(65000, int(payload.get("pasv_min", 40000))))
    pasv_max = max(pasv_min + 1, min(65535, int(payload.get("pasv_max", 40100))))
    st["ftp"].update({"enabled": enabled, "tls_only": tls_only, "pasv_min": pasv_min, "pasv_max": pasv_max})
    _save_proto_state(st)

    if shutil.which("vsftpd"):
        conf = [
            "# Managed by Vasuki OS — FTPS Server",
            "listen=YES",
            "listen_ipv6=NO",
            "anonymous_enable=NO",
            "local_enable=YES",
            "write_enable=YES",
            "local_umask=007",
            "dirmessage_enable=YES",
            "use_localtime=YES",
            "xferlog_enable=YES",
            "connect_from_port_20=YES",
            "chroot_local_user=YES",
            "allow_writeable_chroot=YES",
            f"local_root={DATA_ROOT}",
            "pam_service_name=vsftpd",
            f"pasv_min_port={pasv_min}",
            f"pasv_max_port={pasv_max}",
            "ssl_enable=YES",
            "rsa_cert_file=/etc/ssl/sharebox/sharebox.crt",
            "rsa_private_key_file=/etc/ssl/sharebox/sharebox.key",
            f"force_local_data_ssl={'YES' if tls_only else 'NO'}",
            f"force_local_logins_ssl={'YES' if tls_only else 'NO'}",
            "ssl_tlsv1=NO",
            "ssl_sslv2=NO",
            "ssl_sslv3=NO",
        ]
        VSFTPD_CONF.write_text("\n".join(conf) + "\n", encoding="utf-8")
        if enabled:
            run_cmd(["systemctl", "enable", "--now", "vsftpd"], check=True)
            run_cmd(["systemctl", "restart", "vsftpd"], check=True)
        else:
            run_cmd(["systemctl", "disable", "--now", "vsftpd"], check=False)
    return get_protocols_status()["ftp"]


def configure_sftp(payload: dict) -> dict:
    st = _load_proto_state()
    enabled = bool(payload.get("enabled", False))
    group = str(payload.get("allowed_group", "domain users")).strip() or "domain users"
    group = validate_principal(group)
    st["sftp"].update({"enabled": enabled, "allowed_group": group})
    _save_proto_state(st)

    if SFTP_CONF.parent.exists():
        if enabled:
            # Keep Vasuki shares readable over chrooted SFTP for the AD group (root-owned chroot note)
            conf = (
                "# Managed by Vasuki OS — Dedicated SFTP Subsystem\n"
                f'Match Group "{group}"\n'
                "    ForceCommand internal-sftp -d /\n"
                f"    ChrootDirectory {DATA_ROOT}\n"
                "    AllowTcpForwarding no\n"
                "    X11Forwarding no\n"
                "    PermitTunnel no\n"
            )
            SFTP_CONF.write_text(conf, encoding="utf-8")
            os.chmod(SFTP_CONF, 0o644)
        elif SFTP_CONF.exists():
            SFTP_CONF.unlink(missing_ok=True)
        rc, _, err = run_cmd(["sshd", "-t"])
        if rc != 0:
            SFTP_CONF.unlink(missing_ok=True)
            raise ValueError(f"Invalid sshd config generated: {err}")
        run_cmd(["systemctl", "reload", "ssh"], check=False)
    return get_protocols_status()["sftp"]


def configure_webdav(payload: dict) -> dict:
    st = _load_proto_state()
    enabled = bool(payload.get("enabled", False))
    username = str(payload.get("username", "sharebox")).strip() or "sharebox"
    validate_principal(username)
    password = str(payload.get("password", ""))
    if password:
        st["webdav"]["password"] = password
    elif enabled and not st["webdav"].get("password"):
        st["webdav"]["password"] = secrets.token_urlsafe(14)
    st["webdav"].update({"enabled": enabled, "username": username})
    _save_proto_state(st)

    ensure_state_dir()
    env_lines = [
        f"WEBDAV_USER={username}",
        f"WEBDAV_PASS={st['webdav']['password']}",
        f"WEBDAV_ROOT={DATA_ROOT}",
    ]
    WEBDAV_ENV.write_text("\n".join(env_lines) + "\n", encoding="utf-8")
    _chmod600(WEBDAV_ENV)

    if Path("/etc/systemd/system/sharebox-webdav.service").exists():
        if enabled:
            run_cmd(["systemctl", "enable", "--now", "sharebox-webdav"], check=True)
            run_cmd(["systemctl", "restart", "sharebox-webdav"], check=True)
        else:
            run_cmd(["systemctl", "disable", "--now", "sharebox-webdav"], check=False)
    res = get_protocols_status()["webdav"]
    if password:
        res["password_updated"] = True
    return res


def configure_s3(payload: dict) -> dict:
    st = _load_proto_state()
    enabled = bool(payload.get("enabled", False))
    ak = str(payload.get("access_key", "shareboxadmin")).strip()
    if not re.match(r"^[A-Za-z0-9_-]{4,64}$", ak):
        raise ValueError("S3 Access Key must be 4–64 alphanumeric characters.")
    sk = str(payload.get("secret_key", "")).strip()
    generated_sk = ""
    if sk:
        if len(sk) < 8:
            raise ValueError("S3 Secret Key must be at least 8 characters.")
        st["s3"]["secret_key"] = sk
    elif enabled and not st["s3"].get("secret_key"):
        generated_sk = secrets.token_urlsafe(24)
        st["s3"]["secret_key"] = generated_sk

    data_dir = validate_mount_point(str(payload.get("data_dir") or st["s3"]["data_dir"]), DATA_ROOT)
    data_dir.mkdir(parents=True, exist_ok=True)
    st["s3"].update({"enabled": enabled, "access_key": ak, "data_dir": str(data_dir)})
    _save_proto_state(st)

    ensure_state_dir()
    S3_ENV.write_text(
        f"ROOT_ACCESS_KEY={ak}\nROOT_SECRET_KEY={st['s3']['secret_key']}\nS3_DATA_DIR={data_dir}\n",
        encoding="utf-8",
    )
    _chmod600(S3_ENV)

    if Path("/etc/systemd/system/sharebox-s3.service").exists():
        if enabled:
            run_cmd(["systemctl", "enable", "--now", "sharebox-s3"], check=True)
            run_cmd(["systemctl", "restart", "sharebox-s3"], check=True)
        else:
            run_cmd(["systemctl", "disable", "--now", "sharebox-s3"], check=False)
    res = get_protocols_status()["s3"]
    if generated_sk:
        res["generated_secret_key"] = generated_sk
    return res


# =====================================================================
# 3. iSCSI TARGET (LINUX LIO / targetcli-fb, FILEIO BACKSTORE)
# =====================================================================

def _load_iscsi() -> list[dict]:
    if ISCSI_STATE_FILE.exists():
        try:
            return json.loads(ISCSI_STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return []


def _save_iscsi(items: list[dict]) -> None:
    ensure_state_dir()
    ISCSI_STATE_FILE.write_text(json.dumps(items, indent=2), encoding="utf-8")


def list_iscsi_targets() -> list[dict]:
    return _load_iscsi()


def create_iscsi_target(payload: dict) -> dict:
    name = validate_share_name(str(payload.get("name", ""))).lower()
    size_gb = max(1, min(10000, int(payload.get("size_gb", 10))))
    mount_str = str(payload.get("mount_point", "")).strip() or str(DATA_ROOT)
    mount_path = validate_mount_point(mount_str, DATA_ROOT)
    iqn = str(payload.get("iqn", "")).strip().lower()
    if not iqn:
        ym = time.strftime("%Y-%m")
        iqn = f"iqn.{ym}.local.sharebox:{name}"
    if not IQN_RE.match(iqn):
        raise ValueError("Invalid IQN format (example: iqn.2026-12.local.sharebox:lun01).")
    allowed_init = str(payload.get("allowed_initiator", "")).strip().lower()
    if allowed_init and not IQN_RE.match(allowed_init):
        raise ValueError("Invalid initiator IQN format.")

    items = _load_iscsi()
    if any(x["name"] == name or x["iqn"] == iqn for x in items):
        raise ValueError(f"iSCSI target '{name}' or IQN already exists.")

    iscsi_dir = mount_path / ".iscsi"
    iscsi_dir.mkdir(parents=True, exist_ok=True)
    img_path = iscsi_dir / f"{name}.img"

    if shutil.which("targetcli"):
        run_cmd(["truncate", "-s", f"{size_gb}G", str(img_path)], check=True)
        run_cmd(["targetcli", "/backstores/fileio", "create", name, str(img_path)], check=True)
        run_cmd(["targetcli", "/iscsi", "create", iqn], check=True)
        run_cmd(["targetcli", f"/iscsi/{iqn}/tpg1/luns", "create", f"/backstores/fileio/{name}"], check=True)
        if allowed_init:
            run_cmd(["targetcli", f"/iscsi/{iqn}/tpg1/acls", "create", allowed_init], check=True)
        else:
            run_cmd(["targetcli", f"/iscsi/{iqn}/tpg1", "set", "attribute", "authentication=0", "demo_mode_write_protect=0", "generate_node_acls=1"], check=True)
        run_cmd(["targetcli", "saveconfig"], check=True)
        run_cmd(["systemctl", "enable", "--now", "rtslib-fb-targetctl"], check=False)

    rec = {
        "name": name,
        "iqn": iqn,
        "size_gb": size_gb,
        "image_path": str(img_path),
        "allowed_initiator": allowed_init,
        "port": 3260,
        "created_at": time.strftime("%Y-%m-%d %H:%M"),
    }
    items.append(rec)
    _save_iscsi(items)
    return rec


def delete_iscsi_target(name: str, remove_image: bool = False) -> dict:
    clean = validate_share_name(name).lower()
    items = _load_iscsi()
    target = next((x for x in items if x["name"] == clean), None)
    if not target:
        raise KeyError(f"iSCSI target '{clean}' not found.")
    if shutil.which("targetcli"):
        run_cmd(["targetcli", "/iscsi", "delete", target["iqn"]], check=False)
        run_cmd(["targetcli", "/backstores/fileio", "delete", clean], check=False)
        run_cmd(["targetcli", "saveconfig"], check=False)
    if remove_image:
        p = validate_mount_point(target["image_path"], DATA_ROOT)
        if p.is_file():
            p.unlink(missing_ok=True)
    items = [x for x in items if x["name"] != clean]
    _save_iscsi(items)
    return {"deleted": clean}
