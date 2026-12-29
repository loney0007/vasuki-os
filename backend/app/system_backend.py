from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from .config import DATA_ROOT, MODE, SETUP_STATE_FILE, SHARES_META_FILE, ensure_state_dir, load_branding
from . import enterprise, v4_security, v5_protocols
from .samba_helpers import (
    IFACE_RE,
    OU_RE,
    append_audit,
    parse_posix_acls,
    parse_smbstatus_sessions,
    read_audit_tail,
    render_krb5_conf,
    render_nfs_exports,
    render_smb_conf,
    run_cmd,
    validate_device,
    validate_domain,
    validate_entry_name,
    validate_folder_name,
    validate_hostname,
    validate_ip,
    validate_label,
    validate_mount_point,
    validate_nfs_clients,
    validate_principal,
    validate_relative_subpath,
    validate_safe_host,
    validate_share_name,
    validate_workgroup,
)
from .schemas import (
    ADJoinRequest,
    ADLeaveRequest,
    ADPrecheckRequest,
    ApplianceLockRequest,
    CreateSubfolderRequest,
    DeleteEntryRequest,
    DisconnectSessionRequest,
    DiskFormatMountRequest,
    DiskGrowRequest,
    HTTPSRegenerateRequest,
    HTTPSUploadRequest,
    NetworkConfigRequest,
    RenameEntryRequest,
    ServiceActionRequest,
    ShareCreateRequest,
    SharePermissionEntry,
    ShareUpdateRequest,
    SubfolderPermissionsRequest,
    SystemPowerRequest,
)


def _load_json(path: Path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def _save_json(path: Path, payload) -> None:
    ensure_state_dir()
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class SystemBackend(ABC):
    mode: str

    @abstractmethod
    def get_overview(self) -> dict: ...

    @abstractmethod
    def get_setup_state(self) -> dict: ...

    @abstractmethod
    def save_setup_state(self, completed: bool, step: int) -> dict: ...

    @abstractmethod
    def list_shares(self) -> list[dict]: ...

    @abstractmethod
    def create_share(self, req: ShareCreateRequest, actor: str) -> dict: ...

    @abstractmethod
    def update_share(self, name: str, req: ShareUpdateRequest, actor: str) -> dict: ...

    @abstractmethod
    def delete_share(self, name: str, remove_files: bool, actor: str) -> dict: ...

    @abstractmethod
    def list_subfolders(self, share_name: str, relative_path: str, show_hidden: bool = False) -> dict: ...

    @abstractmethod
    def create_subfolder(self, share_name: str, req: CreateSubfolderRequest, actor: str) -> dict: ...

    @abstractmethod
    def rename_entry(self, share_name: str, req: RenameEntryRequest, actor: str) -> dict: ...

    @abstractmethod
    def delete_entry(self, share_name: str, req: DeleteEntryRequest, actor: str) -> dict: ...

    @abstractmethod
    def resolve_download_path(self, share_name: str, relative_path: str) -> Path: ...

    @abstractmethod
    def save_uploaded_file(self, share_name: str, relative_dir: str, filename: str, content_stream, actor: str) -> dict: ...

    @abstractmethod
    def set_subfolder_permissions(self, share_name: str, req: SubfolderPermissionsRequest, actor: str) -> dict: ...

    @abstractmethod
    def get_sessions(self) -> list[dict]: ...

    @abstractmethod
    def disconnect_session(self, req: DisconnectSessionRequest, actor: str) -> dict: ...

    @abstractmethod
    def run_diagnostics(self) -> dict: ...

    @abstractmethod
    def rescan_disks(self) -> list[dict]: ...

    @abstractmethod
    def power_action(self, req: SystemPowerRequest, actor: str) -> dict: ...

    @abstractmethod
    def empty_recycle_bin(self, share_name: str, actor: str) -> dict: ...

    @abstractmethod
    def import_config(self, payload: dict, actor: str) -> dict: ...

    @abstractmethod
    def get_ad_status(self) -> dict: ...

    @abstractmethod
    def precheck_ad(self, req: ADPrecheckRequest) -> dict: ...

    @abstractmethod
    def join_ad(self, req: ADJoinRequest, actor: str) -> dict: ...

    @abstractmethod
    def leave_ad(self, req: ADLeaveRequest, actor: str) -> dict: ...

    @abstractmethod
    def search_ad_principals(self, query: str, kind: str) -> list[dict]: ...

    @abstractmethod
    def list_disks(self) -> list[dict]: ...

    @abstractmethod
    def format_and_mount_disk(self, req: DiskFormatMountRequest, actor: str) -> dict: ...

    @abstractmethod
    def grow_disk_filesystem(self, req: DiskGrowRequest, actor: str) -> dict: ...

    @abstractmethod
    def get_network(self) -> dict: ...

    @abstractmethod
    def update_network(self, req: NetworkConfigRequest, actor: str) -> dict: ...

    @abstractmethod
    def control_service(self, req: ServiceActionRequest, actor: str) -> dict: ...

    @abstractmethod
    def get_https_status(self) -> dict: ...

    @abstractmethod
    def regenerate_https_cert(self, req: HTTPSRegenerateRequest, actor: str) -> dict: ...

    @abstractmethod
    def upload_https_cert(self, req: HTTPSUploadRequest, actor: str) -> dict: ...

    @abstractmethod
    def get_lock_status(self) -> dict: ...

    @abstractmethod
    def set_lock_state(self, req: ApplianceLockRequest, actor: str) -> dict: ...

    @abstractmethod
    def get_logs(self, limit: int = 80) -> list[dict]: ...

    @abstractmethod
    def export_config(self) -> dict: ...


class MockBackend(SystemBackend):
    """Full-fidelity simulated Debian VM backend for local UI preview and testing."""

    mode = "mock"

    def __init__(self) -> None:
        self._started_at = time.time() - (14 * 86400 + 6 * 3600 + 22 * 60)
        self._setup_state = _load_json(SETUP_STATE_FILE, {"completed": False, "step": 1})
        self._ad = {
            "joined": True,
            "realm": "CORP.ACME.LOCAL",
            "workgroup": "CORP",
            "domain_controller": "dc01.corp.acme.local",
            "ou_path": "OU=FileServers,DC=corp,DC=acme,DC=local",
            "idmap_low": 100000,
            "idmap_high": 999999,
            "time_offset_ms": 18,
            "winbind_healthy": True,
            "last_checked": int(time.time()),
        }
        self._ad_directory = [
            {"principal": "CORP\\Domain Admins", "kind": "group", "display_name": "Domain Admins", "description": "Full administrative control"},
            {"principal": "CORP\\Finance-RW", "kind": "group", "display_name": "Finance-RW", "description": "Finance read/write staff"},
            {"principal": "CORP\\Finance-RO", "kind": "group", "display_name": "Finance-RO", "description": "Finance auditors (read-only)"},
            {"principal": "CORP\\HR-Managers", "kind": "group", "display_name": "HR-Managers", "description": "Human resources managers"},
            {"principal": "CORP\\Engineering", "kind": "group", "display_name": "Engineering", "description": "Engineering & product team"},
            {"principal": "CORP\\Sales-Team", "kind": "group", "display_name": "Sales-Team", "description": "Global sales reps"},
            {"principal": "CORP\\All-Staff", "kind": "group", "display_name": "All-Staff", "description": "All employees"},
            {"principal": "CORP\\j.patel", "kind": "user", "display_name": "Jay Patel", "description": "Finance Controller"},
            {"principal": "CORP\\m.chen", "kind": "user", "display_name": "Maya Chen", "description": "HR Director"},
            {"principal": "CORP\\a.kumar", "kind": "user", "display_name": "Arjun Kumar", "description": "IT Administrator"},
            {"principal": "CORP\\s.miller", "kind": "user", "display_name": "Sarah Miller", "description": "Senior Engineer"},
            {"principal": "CORP\\r.diaz", "kind": "user", "display_name": "Rafael Diaz", "description": "Operations Lead"},
        ]
        self._disks = [
            {
                "device": "/dev/sda",
                "label": "OS",
                "role": "os",
                "model": "VMware Virtual Disk",
                "size_gb": 20.0,
                "used_gb": 4.2,
                "free_gb": 15.8,
                "filesystem": "ext4",
                "mount_point": "/",
                "status": "system",
                "expandable": False,
            },
            {
                "device": "/dev/sdb",
                "label": "DATA01",
                "role": "data",
                "model": "VMware Virtual Disk",
                "size_gb": 500.0,
                "used_gb": 182.4,
                "free_gb": 317.6,
                "filesystem": "ext4",
                "mount_point": "/srv/shares/data01",
                "status": "mounted",
                "expandable": True,
                "unallocated_gb": 100.0,
            },
            {
                "device": "/dev/sdc",
                "label": "",
                "role": "unassigned",
                "model": "VMware Virtual Disk",
                "size_gb": 250.0,
                "used_gb": 0.0,
                "free_gb": 250.0,
                "filesystem": "",
                "mount_point": "",
                "status": "available",
                "expandable": False,
            },
        ]
        self._network = {
            "interface": "eth0",
            "hostname": "sharebox01",
            "fqdn": "sharebox01.corp.acme.local",
            "mode": "static",
            "ip_address": "10.20.30.45",
            "prefix_length": 24,
            "gateway": "10.20.30.1",
            "dns_servers": ["10.20.30.10", "10.20.30.11"],
            "ntp_servers": ["10.20.30.10", "10.20.30.11"],
            "search_domain": "corp.acme.local",
            "mac_address": "00:50:56:a1:2c:8e",
            "link_speed": "10 Gbps (vmxnet3)",
        }
        self._services = {
            "smbd": {"status": "running", "description": "SMB / Windows File Sharing", "uptime": "14d 6h 22m"},
            "nfs-server": {"status": "running", "description": "NFS / Linux File Sharing", "uptime": "14d 6h 22m"},
            "winbind": {"status": "running", "description": "Active Directory Identity Bridge", "uptime": "14d 6h 22m"},
            "chrony": {"status": "running", "description": "NTP Time Synchronization", "uptime": "14d 6h 22m"},
        }
        self._https = {
            "enabled": True,
            "redirect_http": True,
            "port": 443,
            "common_name": "sharebox01.corp.acme.local",
            "san_ips": ["10.20.30.45"],
            "issuer": "Vasuki OS Self-Signed CA",
            "not_after": "2029-04-01",
            "self_signed": True,
            "tls_versions": "TLSv1.2, TLSv1.3",
            "cert_path": "/etc/ssl/sharebox/sharebox.crt",
        }
        self._lock = {
            "locked": True,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "auto_relock_at": "",
        }
        self._shares = [
            {
                "name": "Finance",
                "description": "Quarterly reports, invoices, and payroll exports",
                "path": "/srv/shares/data01/Finance",
                "mount_point": "/srv/shares/data01",
                "unc_path": "\\\\sharebox01.corp.acme.local\\Finance",
                "nfs_path": "sharebox01.corp.acme.local:/srv/shares/data01/Finance",
                "smb_enabled": True,
                "browseable": True,
                "recycle_bin": True,
                "windows_acls": True,
                "nfs_enabled": False,
                "nfs_allowed_clients": [],
                "nfs_read_only": False,
                "nfs_root_squash": True,
                "used_gb": 64.8,
                "active_users": 7,
                "permissions": [
                    {"principal": "CORP\\Domain Admins", "kind": "group", "level": "full"},
                    {"principal": "CORP\\Finance-RW", "kind": "group", "level": "write"},
                    {"principal": "CORP\\Finance-RO", "kind": "group", "level": "read"},
                    {"principal": "CORP\\j.patel", "kind": "user", "level": "full"},
                ],
                "subfolders": {
                    "": [
                        {"name": "2025-Reports", "path": "2025-Reports", "permissions": [
                            {"principal": "CORP\\Domain Admins", "kind": "group", "level": "full"},
                            {"principal": "CORP\\Finance-RO", "kind": "group", "level": "read"},
                        ]},
                        {"name": "2026-Budget", "path": "2026-Budget", "permissions": [
                            {"principal": "CORP\\Domain Admins", "kind": "group", "level": "full"},
                            {"principal": "CORP\\Finance-RW", "kind": "group", "level": "write"},
                            {"principal": "CORP\\j.patel", "kind": "user", "level": "full"},
                        ]},
                        {"name": "Invoices", "path": "Invoices", "permissions": [
                            {"principal": "CORP\\Finance-RW", "kind": "group", "level": "write"},
                        ]},
                    ]
                },
            },
            {
                "name": "HR",
                "description": "Confidential employee records and policies",
                "path": "/srv/shares/data01/HR",
                "mount_point": "/srv/shares/data01",
                "unc_path": "\\\\sharebox01.corp.acme.local\\HR",
                "nfs_path": "sharebox01.corp.acme.local:/srv/shares/data01/HR",
                "smb_enabled": True,
                "browseable": False,
                "recycle_bin": True,
                "windows_acls": True,
                "nfs_enabled": False,
                "nfs_allowed_clients": [],
                "nfs_read_only": False,
                "nfs_root_squash": True,
                "used_gb": 19.2,
                "active_users": 2,
                "permissions": [
                    {"principal": "CORP\\Domain Admins", "kind": "group", "level": "full"},
                    {"principal": "CORP\\HR-Managers", "kind": "group", "level": "write"},
                    {"principal": "CORP\\m.chen", "kind": "user", "level": "full"},
                ],
                "subfolders": {
                    "": [
                        {"name": "Onboarding", "path": "Onboarding", "permissions": [
                            {"principal": "CORP\\HR-Managers", "kind": "group", "level": "write"},
                        ]},
                        {"name": "Policies", "path": "Policies", "permissions": [
                            {"principal": "CORP\\All-Staff", "kind": "group", "level": "read"},
                            {"principal": "CORP\\HR-Managers", "kind": "group", "level": "write"},
                        ]},
                    ]
                },
            },
            {
                "name": "CompanyDocs",
                "description": "Templates, brand assets, and shared reference docs",
                "path": "/srv/shares/data01/CompanyDocs",
                "mount_point": "/srv/shares/data01",
                "unc_path": "\\\\sharebox01.corp.acme.local\\CompanyDocs",
                "nfs_path": "sharebox01.corp.acme.local:/srv/shares/data01/CompanyDocs",
                "smb_enabled": True,
                "browseable": True,
                "recycle_bin": False,
                "windows_acls": True,
                "nfs_enabled": True,
                "nfs_allowed_clients": ["10.20.30.0/24"],
                "nfs_read_only": True,
                "nfs_root_squash": True,
                "used_gb": 98.4,
                "active_users": 18,
                "permissions": [
                    {"principal": "CORP\\Domain Admins", "kind": "group", "level": "full"},
                    {"principal": "CORP\\All-Staff", "kind": "group", "level": "read"},
                    {"principal": "CORP\\Engineering", "kind": "group", "level": "write"},
                ],
                "subfolders": {
                    "": [
                        {"name": "Brand-Kit", "path": "Brand-Kit", "permissions": [
                            {"principal": "CORP\\All-Staff", "kind": "group", "level": "read"},
                        ]},
                        {"name": "IT-Runbooks", "path": "IT-Runbooks", "permissions": [
                            {"principal": "CORP\\Engineering", "kind": "group", "level": "write"},
                        ]},
                    ]
                },
            },
        ]
        self._logs = [
            {"timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "actor": "system", "action": "preview", "detail": "Running in interactive demo mode (no host changes made)."},
            {"timestamp": "2026-12-28 09:12:40", "actor": "admin", "action": "share_acl", "detail": "Updated Finance permissions for CORP\\Finance-RO (read)"},
            {"timestamp": "2026-12-27 17:45:11", "actor": "system", "action": "ad_check", "detail": "Domain controller dc01.corp.acme.local reachable (18ms clock delta)"},
            {"timestamp": "2026-12-26 11:08:03", "actor": "admin", "action": "share_create", "detail": "Created share 'CompanyDocs' on /srv/shares/data01/CompanyDocs"},
        ]

    def _log(self, actor: str, action: str, detail: str) -> None:
        self._logs.insert(0, {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "actor": actor,
            "action": action,
            "detail": detail,
        })
        self._logs = self._logs[:150]

    def _public_share(self, share: dict) -> dict:
        return {k: v for k, v in share.items() if k != "subfolders"}

    def _find_share(self, name: str) -> dict:
        for s in self._shares:
            if s["name"].lower() == name.lower():
                return s
        raise KeyError(f"Share '{name}' not found.")

    def get_overview(self) -> dict:
        data_disks = [d for d in self._disks if d["role"] == "data"]
        total_gb = sum(d["size_gb"] for d in data_disks)
        used_gb = sum(d["used_gb"] for d in data_disks)
        uptime_sec = int(time.time() - self._started_at)
        days, rem = divmod(uptime_sec, 86400)
        hours, rem = divmod(rem, 3600)
        mins = rem // 60
        return {
            "mode": self.mode,
            "branding": load_branding(),
            "hostname": self._network["hostname"],
            "fqdn": self._network["fqdn"],
            "ip_address": self._network["ip_address"],
            "os_version": "Debian 12 (Bookworm) • Vasuki 1.0",
            "kernel": "Linux 6.1 LTS (VM)",
            "uptime": f"{days}d {hours}h {mins}m",
            "cpu_percent": 6.4,
            "memory_used_mb": 612,
            "memory_total_mb": 4096,
            "storage": {
                "total_gb": round(total_gb, 1),
                "used_gb": round(used_gb, 1),
                "free_gb": round(max(0.0, total_gb - used_gb), 1),
                "percent": round((used_gb / total_gb * 100) if total_gb else 0.0, 1),
                "data_disk_count": len(data_disks),
                "available_disk_count": sum(1 for d in self._disks if d["status"] == "available"),
            },
            "ad": {
                "joined": self._ad["joined"],
                "realm": self._ad["realm"],
                "workgroup": self._ad["workgroup"],
                "domain_controller": self._ad["domain_controller"],
                "time_offset_ms": self._ad["time_offset_ms"],
                "healthy": self._ad["winbind_healthy"] and self._ad["joined"],
            },
            "shares_count": len(self._shares),
            "connected_users": sum(s.get("active_users", 0) for s in self._shares),
            "services": self._services,
            "lock_state": self._lock,
            "setup_state": self._setup_state,
        }

    def get_setup_state(self) -> dict:
        return dict(self._setup_state)

    def save_setup_state(self, completed: bool, step: int) -> dict:
        self._setup_state = {"completed": completed, "step": step}
        _save_json(SETUP_STATE_FILE, self._setup_state)
        return dict(self._setup_state)

    def list_shares(self) -> list[dict]:
        return [self._public_share(s) for s in self._shares]

    def create_share(self, req: ShareCreateRequest, actor: str) -> dict:
        name = validate_share_name(req.name)
        if any(s["name"].lower() == name.lower() for s in self._shares):
            raise ValueError(f"Share '{name}' already exists.")
        folder = validate_folder_name(req.folder_name or name)
        mount = req.mount_point.strip()
        data_disks = [d for d in self._disks if d["role"] == "data"]
        if not mount:
            if not data_disks:
                raise ValueError("No mounted data disk found. Format and mount a disk under Storage first.")
            mount = data_disks[0]["mount_point"]
        fqdn = self._network["fqdn"] or self._network["hostname"]
        nfs_clients = validate_nfs_clients(req.nfs_allowed_clients)
        path_str = f"{mount.rstrip('/')}/{folder}"
        share = {
            "name": name,
            "description": req.description.strip(),
            "path": path_str,
            "mount_point": mount,
            "unc_path": f"\\\\{fqdn}\\{name}",
            "nfs_path": f"{fqdn}:{path_str}",
            "smb_enabled": req.smb_enabled,
            "browseable": req.browseable,
            "recycle_bin": req.recycle_bin,
            "recycle_retention_days": req.recycle_retention_days,
            "windows_acls": req.windows_acls,
            "access_based_enum": req.access_based_enum,
            "smb_encrypt": req.smb_encrypt,
            "full_audit": req.full_audit,
            "quota_gb": req.quota_gb,
            "quota": v4_security.check_share_quota(0.0, req.quota_gb),
            "snapshots_enabled": req.snapshots_enabled,
            "ransomware_shield": req.ransomware_shield,
            "nfs_enabled": req.nfs_enabled,
            "nfs_allowed_clients": nfs_clients,
            "nfs_read_only": req.nfs_read_only,
            "nfs_root_squash": req.nfs_root_squash,
            "used_gb": 0.0,
            "active_users": 0,
            "permissions": [p.model_dump() for p in req.permissions],
            "subfolders": {"": []},
        }
        self._shares.append(share)
        self._log(actor, "share_create", f"Created share '{name}' (SMB={req.smb_enabled}, NFS={req.nfs_enabled})")
        return self._public_share(share)

    def update_share(self, name: str, req: ShareUpdateRequest, actor: str) -> dict:
        share = self._find_share(name)
        share["description"] = req.description.strip()
        share["smb_enabled"] = req.smb_enabled
        share["browseable"] = req.browseable
        share["recycle_bin"] = req.recycle_bin
        share["recycle_retention_days"] = req.recycle_retention_days
        share["windows_acls"] = req.windows_acls
        share["access_based_enum"] = req.access_based_enum
        share["smb_encrypt"] = req.smb_encrypt
        share["full_audit"] = req.full_audit
        share["quota_gb"] = req.quota_gb
        share["quota"] = v4_security.check_share_quota(float(share.get("used_gb", 0.0)), req.quota_gb)
        share["snapshots_enabled"] = req.snapshots_enabled
        share["ransomware_shield"] = req.ransomware_shield
        share["nfs_enabled"] = req.nfs_enabled
        share["nfs_allowed_clients"] = validate_nfs_clients(req.nfs_allowed_clients)
        share["nfs_read_only"] = req.nfs_read_only
        share["nfs_root_squash"] = req.nfs_root_squash
        share["permissions"] = [
            {
                "principal": validate_principal(p.principal),
                "kind": p.kind,
                "level": p.level,
            }
            for p in req.permissions
        ]
        self._log(actor, "share_update", f"Updated '{share['name']}' (SMB={req.smb_enabled}, NFS={req.nfs_enabled}, {len(req.permissions)} AD rules)")
        return self._public_share(share)

    def delete_share(self, name: str, remove_files: bool, actor: str) -> dict:
        share = self._find_share(name)
        self._shares = [s for s in self._shares if s["name"].lower() != name.lower()]
        detail = f"Removed share '{share['name']}'" + (" (and deleted folder)" if remove_files else " (kept files on disk)")
        self._log(actor, "share_delete", detail)
        return {"deleted": share["name"], "removed_files": remove_files}

    def list_subfolders(self, share_name: str, relative_path: str, show_hidden: bool = False) -> dict:
        share = self._find_share(share_name)
        rel = validate_relative_subpath(relative_path)
        items = share.setdefault("subfolders", {}).get(rel, [])
        mock_files = [
            {
                "name": "README.txt",
                "path": f"{rel}/README.txt".strip("/"),
                "type": "file",
                "size_bytes": 2480,
                "modified_at": time.strftime("%Y-%m-%d %H:%M"),
                "owner": "CORP\\j.patel",
                "permissions": share["permissions"],
            }
        ] if not rel else []
        return {
            "share": share["name"],
            "current_path": rel,
            "parent_path": "/".join(rel.split("/")[:-1]) if rel else "",
            "folders": [{**f, "type": "dir", "modified_at": time.strftime("%Y-%m-%d %H:%M"), "owner": "root"} for f in items],
            "files": mock_files,
        }

    def rename_entry(self, share_name: str, req: RenameEntryRequest, actor: str) -> dict:
        new_name = validate_entry_name(req.new_name)
        self._log(actor, "entry_rename", f"Renamed '{share_name}/{req.relative_path}' -> '{new_name}'")
        return {"ok": True, "new_name": new_name}

    def delete_entry(self, share_name: str, req: DeleteEntryRequest, actor: str) -> dict:
        self._log(actor, "entry_delete", f"Deleted '{share_name}/{req.relative_path}'")
        return {"ok": True}

    def resolve_download_path(self, share_name: str, relative_path: str) -> Path:
        raise ValueError("File downloads are available on live Debian/Ubuntu appliances.")

    def save_uploaded_file(self, share_name: str, relative_dir: str, filename: str, content_stream, actor: str) -> dict:
        clean = validate_entry_name(filename)
        self._log(actor, "file_upload", f"Uploaded '{clean}' to '{share_name}/{relative_dir}'")
        return {"name": clean, "size_bytes": 0}

    def get_sessions(self) -> list[dict]:
        return [
            {
                "pid": 1482,
                "username": "j.patel",
                "group": "domain users",
                "client_ip": "10.20.30.105",
                "hostname": "WS-FIN-01",
                "protocol": "SMB3_11",
                "encryption": "AES-128-GCM",
                "signing": "AES-128-CMAC",
                "shares": ["Finance"],
            }
        ]

    def disconnect_session(self, req: DisconnectSessionRequest, actor: str) -> dict:
        self._log(actor, "smb_disconnect", f"Disconnected SMB session PID {req.pid}")
        return {"ok": True, "pid": req.pid}

    def run_diagnostics(self) -> dict:
        return {
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "all_ok": True,
            "checks": [
                {"name": "Active Directory Join", "ok": self._ad["joined"], "detail": self._ad["realm"] or "Not joined"},
                {"name": "Winbind Trust", "ok": self._ad["winbind_healthy"], "detail": "Domain trust healthy"},
                {"name": "Samba Config (testparm)", "ok": True, "detail": "Loaded services OK"},
                {"name": "SMB Service", "ok": self._services["smbd"]["status"] == "running", "detail": self._services["smbd"]["status"]},
                {"name": "NFS Service", "ok": self._services["nfs-server"]["status"] == "running", "detail": self._services["nfs-server"]["status"]},
                {"name": "Clock Sync (NTP)", "ok": True, "detail": f"Offset {self._ad['time_offset_ms']} ms"},
                {"name": "HTTPS Certificate", "ok": True, "detail": f"Valid until {self._https['not_after']}"},
                {"name": "Appliance Lock", "ok": self._lock["locked"], "detail": "LOCKED" if self._lock["locked"] else "UNLOCKED"},
            ],
        }

    def rescan_disks(self) -> list[dict]:
        return self.list_disks()

    def power_action(self, req: SystemPowerRequest, actor: str) -> dict:
        self._log(actor, "power", f"Requested system {req.action} (mock mode)")
        return {"ok": True, "action": req.action}

    def empty_recycle_bin(self, share_name: str, actor: str) -> dict:
        self._find_share(share_name)
        self._log(actor, "recycle_empty", f"Emptied recycle bin for '{share_name}'")
        return {"ok": True, "removed": 0}

    def import_config(self, payload: dict, actor: str) -> dict:
        imported = 0
        for s in payload.get("shares", []):
            name = s.get("name")
            if name and not any(x["name"].lower() == name.lower() for x in self._shares):
                self._shares.append(s)
                imported += 1
        self._log(actor, "config_import", f"Imported {imported} share(s) from backup")
        return {"ok": True, "imported_shares": imported}

    def create_subfolder(self, share_name: str, req: CreateSubfolderRequest, actor: str) -> dict:
        share = self._find_share(share_name)
        rel = validate_relative_subpath(req.relative_path)
        if not rel:
            raise ValueError("Subfolder name is required.")
        parts = rel.split("/")
        parent = "/".join(parts[:-1])
        folder_name = parts[-1]
        bucket = share.setdefault("subfolders", {}).setdefault(parent, [])
        if not any(f["name"].lower() == folder_name.lower() for f in bucket):
            bucket.append({
                "name": folder_name,
                "path": rel,
                "permissions": [dict(p) for p in share["permissions"]],
            })
        share["subfolders"].setdefault(rel, [])
        self._log(actor, "folder_create", f"Created subfolder '{rel}' inside share '{share['name']}'")
        return {"share": share["name"], "path": rel}

    def set_subfolder_permissions(self, share_name: str, req: SubfolderPermissionsRequest, actor: str) -> dict:
        share = self._find_share(share_name)
        rel = validate_relative_subpath(req.relative_path)
        if not rel:
            share["permissions"] = [p.model_dump() for p in req.permissions]
        else:
            parent = "/".join(rel.split("/")[:-1])
            bucket = share.setdefault("subfolders", {}).get(parent, [])
            target = next((f for f in bucket if f["path"] == rel), None)
            if target is None:
                raise KeyError(f"Subfolder '{rel}' not found.")
            target["permissions"] = [p.model_dump() for p in req.permissions]
        self._log(
            actor,
            "folder_acl",
            f"Updated ACL on '{share['name']}/{rel or '.'}' ({len(req.permissions)} entries, recursive={req.recursive})",
        )
        return {"share": share["name"], "path": rel, "updated": True}

    def get_ad_status(self) -> dict:
        return dict(self._ad)

    def precheck_ad(self, req: ADPrecheckRequest) -> dict:
        realm = validate_domain(req.realm)
        dns = req.dns_servers or self._network["dns_servers"]
        return {
            "realm": realm.upper(),
            "checks": [
                {"name": "DNS Servers Configured", "ok": bool(dns), "detail": f"Using {', '.join(dns)}" if dns else "No DNS servers configured"},
                {"name": "AD SRV Record Discovery", "ok": True, "detail": f"Found _ldap._tcp.dc._msdcs.{realm} → dc01.{realm}"},
                {"name": "Kerberos Port (88/TCP)", "ok": True, "detail": f"Reachable on dc01.{realm}"},
                {"name": "Clock Sync (NTP)", "ok": True, "detail": f"Offset {self._ad['time_offset_ms']} ms (limit: 300,000 ms)"},
            ],
            "all_ok": bool(dns),
        }

    def join_ad(self, req: ADJoinRequest, actor: str) -> dict:
        realm = validate_domain(req.realm).upper()
        workgroup = validate_workgroup(req.workgroup)
        self._ad = {
            "joined": True,
            "realm": realm,
            "workgroup": workgroup,
            "domain_controller": f"dc01.{realm.lower()}",
            "ou_path": req.ou_path.strip(),
            "idmap_low": req.idmap_low,
            "idmap_high": req.idmap_high,
            "time_offset_ms": 14,
            "winbind_healthy": True,
            "last_checked": int(time.time()),
        }
        self._network["fqdn"] = f"{self._network['hostname']}.{realm.lower()}"
        self._network["search_domain"] = realm.lower()
        for s in self._shares:
            s["unc_path"] = f"\\\\{self._network['fqdn']}\\{s['name']}"
        self._services["winbind"]["status"] = "running"
        self._log(actor, "ad_join", f"Joined Active Directory domain {realm} ({workgroup}) as {self._network['fqdn']}")
        return dict(self._ad)

    def leave_ad(self, req: ADLeaveRequest, actor: str) -> dict:
        old_realm = self._ad.get("realm", "")
        self._ad = {
            "joined": False,
            "realm": "",
            "workgroup": "WORKGROUP",
            "domain_controller": "",
            "ou_path": "",
            "idmap_low": 100000,
            "idmap_high": 999999,
            "time_offset_ms": 0,
            "winbind_healthy": False,
            "last_checked": int(time.time()),
        }
        self._log(actor, "ad_leave", f"Left Active Directory domain {old_realm}")
        return dict(self._ad)

    def search_ad_principals(self, query: str, kind: str) -> list[dict]:
        q = query.strip().lower()
        results = []
        for entry in self._ad_directory:
            if kind in {"user", "group"} and entry["kind"] != kind:
                continue
            if not q or q in entry["principal"].lower() or q in entry["display_name"].lower() or q in entry["description"].lower():
                results.append(entry)
        return results

    def list_disks(self) -> list[dict]:
        return [dict(d) for d in self._disks]

    def format_and_mount_disk(self, req: DiskFormatMountRequest, actor: str) -> dict:
        dev = validate_device(req.device)
        label = validate_label(req.label)
        if not req.confirm_erase:
            raise ValueError("Confirmation required before formatting a disk.")
        disk = next((d for d in self._disks if d["device"] == dev), None)
        if not disk:
            raise KeyError(f"Disk {dev} not found.")
        if disk["role"] == "os":
            raise ValueError("The OS system disk cannot be formatted.")
        mount = req.mount_point.strip() or f"/srv/shares/{label.lower()}"
        disk.update({
            "label": label.upper(),
            "role": "data",
            "filesystem": req.filesystem,
            "mount_point": mount,
            "status": "mounted",
            "used_gb": 0.1,
            "free_gb": round(disk["size_gb"] - 0.1, 1),
        })
        self._log(actor, "disk_mount", f"Formatted {dev} as {req.filesystem} ({label.upper()}) and mounted at {mount}")
        return dict(disk)

    def grow_disk_filesystem(self, req: DiskGrowRequest, actor: str) -> dict:
        disk = next((d for d in self._disks if d["mount_point"] == req.mount_point), None)
        if not disk:
            raise KeyError(f"Mounted disk at {req.mount_point} not found.")
        extra = float(disk.pop("unallocated_gb", 0.0))
        if extra > 0:
            disk["size_gb"] = round(disk["size_gb"] + extra, 1)
            disk["free_gb"] = round(disk["free_gb"] + extra, 1)
        disk["expandable"] = False
        self._log(actor, "disk_grow", f"Expanded {disk['filesystem']} filesystem on {disk['device']} to {disk['size_gb']} GB")
        return dict(disk)

    def get_network(self) -> dict:
        return dict(self._network)

    def update_network(self, req: NetworkConfigRequest, actor: str) -> dict:
        hostname = validate_hostname(req.hostname)
        for dns in req.dns_servers:
            validate_ip(dns)
        if req.mode == "static":
            validate_ip(req.ip_address)
            if req.gateway:
                validate_ip(req.gateway)
        domain = req.search_domain.strip().lower()
        fqdn = req.fqdn.strip().lower() or (f"{hostname}.{domain}" if domain else hostname)
        self._network.update({
            "interface": req.interface,
            "hostname": hostname,
            "fqdn": fqdn,
            "mode": req.mode,
            "ip_address": req.ip_address if req.mode == "static" else self._network["ip_address"],
            "prefix_length": req.prefix_length,
            "gateway": req.gateway,
            "dns_servers": req.dns_servers,
            "ntp_servers": req.ntp_servers,
            "search_domain": domain,
        })
        for s in self._shares:
            s["unc_path"] = f"\\\\{fqdn}\\{s['name']}"
        self._log(actor, "network_update", f"Updated network ({req.mode}) for {fqdn}; DNS={','.join(req.dns_servers)}")
        return dict(self._network)

    def control_service(self, req: ServiceActionRequest, actor: str) -> dict:
        svc = self._services[req.service]
        svc["status"] = "stopped" if req.action == "stop" else "running"
        if req.action == "restart":
            svc["uptime"] = "0d 0h 0m"
        self._log(actor, "service", f"{req.action.title()}ed {req.service}")
        return {"service": req.service, **svc}

    def get_https_status(self) -> dict:
        return dict(self._https)

    def regenerate_https_cert(self, req: HTTPSRegenerateRequest, actor: str) -> dict:
        cn = req.common_name.strip() or self._network["fqdn"] or self._network["hostname"]
        ips = [validate_ip(ip) for ip in req.san_ips if ip.strip()] or [self._network["ip_address"]]
        expiry = time.strftime("%Y-%m-%d", time.localtime(time.time() + req.days * 86400))
        self._https.update({
            "common_name": cn,
            "san_ips": ips,
            "issuer": "Vasuki OS Self-Signed CA",
            "not_after": expiry,
            "self_signed": True,
        })
        self._log(actor, "https_cert", f"Regenerated self-signed TLS certificate for {cn}")
        return dict(self._https)

    def upload_https_cert(self, req: HTTPSUploadRequest, actor: str) -> dict:
        if "BEGIN CERTIFICATE" not in req.certificate_pem or "PRIVATE KEY" not in req.private_key_pem:
            raise ValueError("Upload valid PEM-encoded certificate and private key.")
        self._https.update({
            "issuer": "Custom Uploaded Certificate",
            "self_signed": False,
        })
        self._log(actor, "https_cert", "Uploaded custom HTTPS certificate and private key")
        return dict(self._https)

    def get_lock_status(self) -> dict:
        return dict(self._lock)

    def set_lock_state(self, req: ApplianceLockRequest, actor: str) -> dict:
        relock_at = ""
        if not req.locked and req.auto_relock_minutes > 0:
            relock_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + req.auto_relock_minutes * 60))
        self._lock = {
            "locked": req.locked,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "auto_relock_at": relock_at,
        }
        action_desc = "Locked appliance OS (package installs disabled)" if req.locked else f"Unlocked appliance OS for maintenance ({req.auto_relock_minutes}m timer)"
        self._log(actor, "appliance_lock", action_desc)
        return dict(self._lock)

    def get_logs(self, limit: int = 80) -> list[dict]:
        return self._logs[:limit]

    def export_config(self) -> dict:
        return {
            "exported_at": int(time.time()),
            "mode": self.mode,
            "branding": load_branding(),
            "network": self._network,
            "ad": {k: v for k, v in self._ad.items() if "password" not in k.lower()},
            "shares": [self._public_share(s) for s in self._shares],
        }


class LiveDebianBackend(SystemBackend):
    """Real Debian 12/13 appliance backend managing Samba, Winbind, ACLs, disks, and networking."""

    mode = "live"

    def _meta(self) -> dict:
        return _load_json(SHARES_META_FILE, {"shares": {}, "ad": {}})

    def _save_meta(self, data: dict) -> None:
        _save_json(SHARES_META_FILE, data)

    def _read_uptime(self) -> str:
        try:
            raw = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
            days, rem = divmod(int(raw), 86400)
            hours, rem = divmod(rem, 3600)
            return f"{days}d {hours}h {rem // 60}m"
        except Exception:
            return "unknown"

    def _read_mem(self) -> tuple[int, int]:
        try:
            info = {}
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    info[parts[0].rstrip(":")] = int(parts[1]) // 1024
            total = info.get("MemTotal", 0)
            avail = info.get("MemAvailable", info.get("MemFree", 0))
            return max(0, total - avail), total
        except Exception:
            return 0, 0

    def _read_cpu_percent(self) -> float:
        try:
            load1 = os.getloadavg()[0]
            cpus = os.cpu_count() or 1
            return round(min(100.0, (load1 / cpus) * 100.0), 1)
        except Exception:
            return 0.0

    def _svc_status(self, unit: str, description: str) -> dict:
        rc, out, _ = run_cmd(["systemctl", "is-active", unit])
        status = "running" if rc == 0 and out == "active" else "stopped"
        uptime = ""
        if status == "running":
            rc_t, out_t, _ = run_cmd(["systemctl", "show", unit, "--property=ActiveEnterTimestampMonotonic", "--value"])
            if rc_t == 0 and out_t.isdigit() and int(out_t) > 0:
                try:
                    boot_us = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0]) * 1_000_000
                    elapsed = max(0, int((boot_us - int(out_t)) / 1_000_000))
                    d, rem = divmod(elapsed, 86400)
                    h, rem = divmod(rem, 3600)
                    uptime = f"{d}d {h}h {rem // 60}m"
                except Exception:
                    pass
        return {"status": status, "description": description, "uptime": uptime}

    def _get_hostname_fqdn(self) -> tuple[str, str]:
        host = socket.gethostname()
        fqdn = socket.getfqdn()
        return host, fqdn

    def _primary_ip(self) -> str:
        rc, out, _ = run_cmd(["hostname", "-I"])
        if rc == 0 and out:
            return out.split()[0]
        return "127.0.0.1"

    def _share_path(self, name: str) -> Path:
        meta = self._meta()
        entry = meta.get("shares", {}).get(name)
        if entry and entry.get("path"):
            return validate_mount_point(entry["path"], DATA_ROOT)
        rc, out, _ = run_cmd(["net", "conf", "getparm", name, "path"])
        if rc == 0 and out:
            return validate_mount_point(out, DATA_ROOT)
        raise KeyError(f"Share '{name}' not found.")

    def _apply_share_params(
        self,
        name: str,
        path: Path,
        desc: str,
        browseable: bool,
        recycle_bin: bool,
        windows_acls: bool,
        perms: list[SharePermissionEntry],
        *,
        access_based_enum: bool = True,
        smb_encrypt: str = "desired",
        full_audit: bool = True,
        snapshots_enabled: bool = False,
        ransomware_shield: bool = False,
    ) -> None:
        run_cmd(["net", "conf", "addshare", name, str(path), "writeable=y", "guest_ok=n"], check=False)
        run_cmd(["net", "conf", "setparm", name, "path", str(path)], check=True)
        run_cmd(["net", "conf", "setparm", name, "comment", desc], check=True)
        run_cmd(["net", "conf", "setparm", name, "browseable", "yes" if browseable else "no"], check=True)
        run_cmd(["net", "conf", "setparm", name, "guest ok", "no"], check=True)
        run_cmd(["net", "conf", "setparm", name, "read only", "no"], check=True)
        run_cmd(["net", "conf", "setparm", name, "hide unreadable", "yes" if access_based_enum else "no"], check=False)
        enc_val = smb_encrypt if smb_encrypt in {"off", "desired", "required"} else "desired"
        run_cmd(["net", "conf", "setparm", name, "smb encrypt", enc_val], check=False)

        if ransomware_shield:
            veto_str = "/" + "/".join(v4_security.DEFAULT_VETO_PATTERNS) + "/"
            run_cmd(["net", "conf", "setparm", name, "veto files", veto_str], check=False)
            run_cmd(["net", "conf", "setparm", name, "delete veto files", "no"], check=False)
            v4_security.ensure_share_canary(name, path)
        else:
            run_cmd(["net", "conf", "delparm", name, "veto files"], check=False)

        vfs = []
        if windows_acls:
            vfs.append("acl_xattr")
        if snapshots_enabled:
            vfs.append("shadow_copy2")
            snap_dir = path.parent / ".snapshots" / name
            snap_dir.mkdir(parents=True, exist_ok=True)
            run_cmd(["net", "conf", "setparm", name, "shadow:snapdir", str(snap_dir)], check=False)
            run_cmd(["net", "conf", "setparm", name, "shadow:sort", "desc"], check=False)
            run_cmd(["net", "conf", "setparm", name, "shadow:format", "@GMT-%Y.%m.%d-%H.%M.%S"], check=False)
            run_cmd(["net", "conf", "setparm", name, "shadow:localtime", "no"], check=False)
        if full_audit:
            vfs.append("full_audit")
            run_cmd(["net", "conf", "setparm", name, "full_audit:prefix", "%u|%I|%S"], check=False)
            run_cmd(["net", "conf", "setparm", name, "full_audit:success", "mkdirat renameat unlinkat"], check=False)
            run_cmd(["net", "conf", "setparm", name, "full_audit:failure", "none"], check=False)
            run_cmd(["net", "conf", "setparm", name, "full_audit:facility", "local5"], check=False)
            run_cmd(["net", "conf", "setparm", name, "full_audit:priority", "notice"], check=False)
        if recycle_bin:
            vfs.append("recycle")
            run_cmd(["net", "conf", "setparm", name, "recycle:repository", ".RecycleBin"], check=False)
            run_cmd(["net", "conf", "setparm", name, "recycle:keeptree", "yes"], check=False)
            run_cmd(["net", "conf", "setparm", name, "recycle:versions", "yes"], check=False)
            run_cmd(["net", "conf", "setparm", name, "recycle:exclude", "*.tmp *.TMP ~* ~$*"], check=False)
        run_cmd(["net", "conf", "setparm", name, "inherit permissions", "yes"], check=False)
        run_cmd(["net", "conf", "setparm", name, "inherit acls", "yes"], check=False)
        if vfs:
            run_cmd(["net", "conf", "setparm", name, "vfs objects", " ".join(vfs)], check=False)

        valid_users: list[str] = []
        read_list: list[str] = []
        write_list: list[str] = []
        admin_users: list[str] = []
        invalid_users: list[str] = []

        for p in perms:
            principal = validate_principal(p.principal)
            token = f'@"{principal}"' if p.kind == "group" else f'"{principal}"'
            if p.level == "deny":
                invalid_users.append(token)
            elif p.level == "read":
                valid_users.append(token)
                read_list.append(token)
            elif p.level == "write":
                valid_users.append(token)
                write_list.append(token)
            elif p.level == "full":
                valid_users.append(token)
                write_list.append(token)
                admin_users.append(token)

        for key, items in [
            ("valid users", valid_users),
            ("read list", read_list),
            ("write list", write_list),
            ("admin users", admin_users),
            ("invalid users", invalid_users),
        ]:
            if items:
                run_cmd(["net", "conf", "setparm", name, key, " ".join(items)], check=False)
            else:
                run_cmd(["net", "conf", "delparm", name, key], check=False)

        # Synchronize POSIX ACLs on the underlying share folder.
        self._apply_posix_acls(path, perms, recursive=False)
        run_cmd(["smbcontrol", "all", "reload-config"], check=False)

    def _apply_posix_acls(self, target: Path, perms: list[SharePermissionEntry], recursive: bool) -> None:
        if not target.exists():
            return
        flags = ["-R"] if recursive else []
        is_dir = target.is_dir()
        for p in perms:
            principal = validate_principal(p.principal)
            prefix = "g" if p.kind == "group" else "u"
            if p.level == "none":
                run_cmd(["setfacl", *flags, "-x", f"{prefix}:{principal}", str(target)], check=False)
                if is_dir:
                    run_cmd(["setfacl", *flags, "-x", f"d:{prefix}:{principal}", str(target)], check=False)
                continue
            if p.level == "deny":
                mode = "---"
            elif p.level == "read":
                mode = "r-X"
            else:
                mode = "rwX"
            run_cmd(["setfacl", *flags, "-m", f"{prefix}:{principal}:{mode}", str(target)], check=False)
            if is_dir:
                run_cmd(["setfacl", *flags, "-m", f"d:{prefix}:{principal}:{mode}", str(target)], check=False)

    def get_overview(self) -> dict:
        disks = self.list_disks()
        data_disks = [d for d in disks if d["role"] == "data"]
        total_gb = sum(d["size_gb"] for d in data_disks)
        used_gb = sum(d["used_gb"] for d in data_disks)
        mem_used, mem_total = self._read_mem()
        host, fqdn = self._get_hostname_fqdn()
        ad = self.get_ad_status()
        os_ver = "Linux • Vasuki 1.0"
        try:
            if Path("/etc/os-release").exists():
                for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
                    if line.startswith("PRETTY_NAME="):
                        os_ver = f"{line.split('=', 1)[1].strip().strip('\"')} • Vasuki 1.0"
                        break
            elif Path("/etc/debian_version").exists():
                ver = Path("/etc/debian_version").read_text(encoding="utf-8").strip()
                os_ver = f"Debian {ver} • Vasuki 1.0"
        except Exception:
            pass
        sessions_live = parse_smbstatus_sessions()
        connected = len(sessions_live)
        return {
            "mode": self.mode,
            "branding": load_branding(),
            "hostname": host,
            "fqdn": fqdn,
            "ip_address": self._primary_ip(),
            "os_version": os_ver,
            "kernel": platform.release(),
            "uptime": self._read_uptime(),
            "cpu_percent": self._read_cpu_percent(),
            "memory_used_mb": mem_used,
            "memory_total_mb": mem_total,
            "storage": {
                "total_gb": round(total_gb, 1),
                "used_gb": round(used_gb, 1),
                "free_gb": round(max(0.0, total_gb - used_gb), 1),
                "percent": round((used_gb / total_gb * 100) if total_gb else 0.0, 1),
                "data_disk_count": len(data_disks),
                "available_disk_count": sum(1 for d in disks if d["status"] == "available"),
            },
            "ad": {
                "joined": ad["joined"],
                "realm": ad["realm"],
                "workgroup": ad["workgroup"],
                "domain_controller": ad["domain_controller"],
                "time_offset_ms": ad["time_offset_ms"],
                "healthy": ad["joined"] and ad["winbind_healthy"],
            },
            "shares_count": len(self.list_shares()),
            "connected_users": connected,
            "services": {
                "smbd": self._svc_status("smbd", "SMB / Windows File Sharing"),
                "nfs-server": self._svc_status("nfs-server", "NFS / Linux File Sharing"),
                "winbind": self._svc_status("winbind", "Active Directory Identity Bridge"),
                "chrony": self._svc_status("chrony", "NTP Time Synchronization"),
            },
            "lock_state": self.get_lock_status(),
            "setup_state": self.get_setup_state(),
        }

    def _sync_nfs_exports(self, meta: dict) -> None:
        exports_dir = Path("/etc/exports.d")
        exports_dir.mkdir(parents=True, exist_ok=True)
        share_list = []
        for sname, item in sorted(meta.get("shares", {}).items()):
            share_list.append({"name": sname, **item})
        (exports_dir / "sharebox.exports").write_text(render_nfs_exports(share_list), encoding="utf-8")
        run_cmd(["exportfs", "-ra"], check=False)

    def get_setup_state(self) -> dict:
        return _load_json(SETUP_STATE_FILE, {"completed": False, "step": 1})

    def save_setup_state(self, completed: bool, step: int) -> dict:
        state = {"completed": completed, "step": step}
        _save_json(SETUP_STATE_FILE, state)
        return state

    def list_shares(self) -> list[dict]:
        meta = self._meta().get("shares", {})
        _, fqdn = self._get_hostname_fqdn()
        shares = []
        for name, item in sorted(meta.items()):
            path = Path(item.get("path", ""))
            used_gb = 0.0
            if path.exists():
                try:
                    rc, out, _ = run_cmd(["du", "-sk", str(path)], timeout=4)
                    if rc == 0 and out:
                        used_gb = round(int(out.split()[0]) / (1024 ** 2), 2)
                except Exception:
                    pass
            live_perms = parse_posix_acls(path) if path.exists() else []
            stored_perms = item.get("permissions", [])
            # Merge stored levels (e.g. full/write) with live AD ACLs from Windows Explorer
            stored_map = {(p.get("kind"), p.get("principal", "").lower()): p.get("level") for p in stored_perms}
            merged_perms = []
            seen_keys = set()
            for p in stored_perms:
                k = (p.get("kind"), p.get("principal", "").lower())
                seen_keys.add(k)
                merged_perms.append(p)
            for p in live_perms:
                k = (p.get("kind"), p.get("principal", "").lower())
                if k not in seen_keys and p.get("principal") not in {"root"}:
                    seen_keys.add(k)
                    merged_perms.append(p)
            shares.append({
                "name": name,
                "description": item.get("description", ""),
                "path": str(path),
                "mount_point": item.get("mount_point", ""),
                "unc_path": f"\\\\{fqdn}\\{name}",
                "nfs_path": f"{fqdn}:{path}",
                "smb_enabled": bool(item.get("smb_enabled", True)),
                "browseable": bool(item.get("browseable", True)),
                "recycle_bin": bool(item.get("recycle_bin", True)),
                "recycle_retention_days": int(item.get("recycle_retention_days", 30)),
                "windows_acls": bool(item.get("windows_acls", True)),
                "access_based_enum": bool(item.get("access_based_enum", True)),
                "smb_encrypt": item.get("smb_encrypt", "desired"),
                "full_audit": bool(item.get("full_audit", True)),
                "quota_gb": float(item.get("quota_gb", 0.0)),
                "quota": v4_security.check_share_quota(used_gb, float(item.get("quota_gb", 0.0))),
                "hard_quota": item.get("hard_quota", {"enforced": False}),
                "snapshots_enabled": bool(item.get("snapshots_enabled", False)),
                "ransomware_shield": bool(item.get("ransomware_shield", False)),
                "nfs_enabled": bool(item.get("nfs_enabled", False)),
                "nfs_allowed_clients": list(item.get("nfs_allowed_clients", [])),
                "nfs_read_only": bool(item.get("nfs_read_only", False)),
                "nfs_root_squash": bool(item.get("nfs_root_squash", True)),
                "used_gb": used_gb,
                "active_users": sum(1 for s in parse_smbstatus_sessions() if name in s.get("shares", [])),
                "permissions": merged_perms or stored_perms,
            })
        return shares

    def create_share(self, req: ShareCreateRequest, actor: str) -> dict:
        name = validate_share_name(req.name)
        meta = self._meta()
        if name in meta.get("shares", {}):
            raise ValueError(f"Share '{name}' already exists.")
        folder = validate_folder_name(req.folder_name or name)
        mount = req.mount_point.strip()
        if not mount:
            data_disks = [d for d in self.list_disks() if d["role"] == "data"]
            if not data_disks:
                raise ValueError("No mounted data disk found. Format and mount a disk under Storage first.")
            mount = data_disks[0]["mount_point"]
        mount_path = validate_mount_point(mount, DATA_ROOT)
        share_path = validate_mount_point(str(mount_path / folder), DATA_ROOT)
        share_path.mkdir(parents=True, exist_ok=True)
        os.chmod(share_path, 0o2770)
        nfs_clients = validate_nfs_clients(req.nfs_allowed_clients)

        if req.smb_enabled:
            self._apply_share_params(
                name, share_path, req.description.strip(), req.browseable, req.recycle_bin, req.windows_acls, req.permissions,
                access_based_enum=req.access_based_enum, smb_encrypt=req.smb_encrypt, full_audit=req.full_audit,
                snapshots_enabled=req.snapshots_enabled, ransomware_shield=req.ransomware_shield,
            )
        else:
            self._apply_posix_acls(share_path, req.permissions, recursive=False)
        hard_q = v5_protocols.apply_hard_quota(name, share_path, mount_path, req.quota_gb)
        meta.setdefault("shares", {})[name] = {
            "description": req.description.strip(),
            "path": str(share_path),
            "mount_point": str(mount_path),
            "smb_enabled": req.smb_enabled,
            "browseable": req.browseable,
            "recycle_bin": req.recycle_bin,
            "recycle_retention_days": req.recycle_retention_days,
            "windows_acls": req.windows_acls,
            "access_based_enum": req.access_based_enum,
            "smb_encrypt": req.smb_encrypt,
            "full_audit": req.full_audit,
            "quota_gb": req.quota_gb,
            "hard_quota": hard_q,
            "snapshots_enabled": req.snapshots_enabled,
            "ransomware_shield": req.ransomware_shield,
            "nfs_enabled": req.nfs_enabled,
            "nfs_allowed_clients": nfs_clients,
            "nfs_read_only": req.nfs_read_only,
            "nfs_root_squash": req.nfs_root_squash,
            "permissions": [p.model_dump() for p in req.permissions],
        }
        self._save_meta(meta)
        self._sync_nfs_exports(meta)
        enterprise.sync_recycle_purge_cron(meta.get("shares", {}))
        v4_security.sync_snapshot_cron(meta.get("shares", {}))
        append_audit(actor, "share_create", f"Created share '{name}' (SMB={req.smb_enabled}, NFS={req.nfs_enabled})")
        return next(s for s in self.list_shares() if s["name"] == name)

    def update_share(self, name: str, req: ShareUpdateRequest, actor: str) -> dict:
        meta = self._meta()
        entry = meta.get("shares", {}).get(name)
        if not entry:
            raise KeyError(f"Share '{name}' not found.")
        share_path = validate_mount_point(entry["path"], DATA_ROOT)
        nfs_clients = validate_nfs_clients(req.nfs_allowed_clients)
        if req.smb_enabled:
            self._apply_share_params(
                name, share_path, req.description.strip(), req.browseable, req.recycle_bin, req.windows_acls, req.permissions,
                access_based_enum=req.access_based_enum, smb_encrypt=req.smb_encrypt, full_audit=req.full_audit,
                snapshots_enabled=req.snapshots_enabled, ransomware_shield=req.ransomware_shield,
            )
        else:
            run_cmd(["net", "conf", "delshare", name], check=False)
            run_cmd(["smbcontrol", "all", "reload-config"], check=False)
            self._apply_posix_acls(share_path, req.permissions, recursive=False)
        mount_path_q = Path(entry.get("mount_point", str(DATA_ROOT)))
        hard_q = v5_protocols.apply_hard_quota(name, share_path, mount_path_q, req.quota_gb)
        entry.update({
            "description": req.description.strip(),
            "smb_enabled": req.smb_enabled,
            "browseable": req.browseable,
            "recycle_bin": req.recycle_bin,
            "recycle_retention_days": req.recycle_retention_days,
            "windows_acls": req.windows_acls,
            "access_based_enum": req.access_based_enum,
            "smb_encrypt": req.smb_encrypt,
            "full_audit": req.full_audit,
            "quota_gb": req.quota_gb,
            "hard_quota": hard_q,
            "snapshots_enabled": req.snapshots_enabled,
            "ransomware_shield": req.ransomware_shield,
            "nfs_enabled": req.nfs_enabled,
            "nfs_allowed_clients": nfs_clients,
            "nfs_read_only": req.nfs_read_only,
            "nfs_root_squash": req.nfs_root_squash,
            "permissions": [p.model_dump() for p in req.permissions],
        })
        self._save_meta(meta)
        self._sync_nfs_exports(meta)
        enterprise.sync_recycle_purge_cron(meta.get("shares", {}))
        v4_security.sync_snapshot_cron(meta.get("shares", {}))
        append_audit(actor, "share_update", f"Updated share '{name}' (SMB={req.smb_enabled}, NFS={req.nfs_enabled}, ABE={req.access_based_enum})")
        return next(s for s in self.list_shares() if s["name"] == name)

    def delete_share(self, name: str, remove_files: bool, actor: str) -> dict:
        meta = self._meta()
        entry = meta.get("shares", {}).pop(name, None)
        if not entry:
            raise KeyError(f"Share '{name}' not found.")
        run_cmd(["net", "conf", "delshare", name], check=False)
        run_cmd(["smbcontrol", "all", "reload-config"], check=False)
        self._sync_nfs_exports(meta)
        if remove_files:
            target = validate_mount_point(entry["path"], DATA_ROOT)
            if target != DATA_ROOT.resolve() and target.exists():
                shutil.rmtree(target)
        self._save_meta(meta)
        append_audit(actor, "share_delete", f"Deleted share '{name}' (remove_files={remove_files})")
        return {"deleted": name, "removed_files": remove_files}

    def _owner_name(self, st) -> str:
        try:
            import pwd
            return pwd.getpwuid(st.st_uid).pw_name
        except Exception:
            return str(st.st_uid)

    def list_subfolders(self, share_name: str, relative_path: str, show_hidden: bool = False) -> dict:
        base = self._share_path(share_name)
        rel = validate_relative_subpath(relative_path)
        target = validate_mount_point(str(base / rel) if rel else str(base), DATA_ROOT)
        if not target.exists():
            raise KeyError("Folder does not exist.")
        folders = []
        files = []
        entries = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        for child in entries:
            if not show_hidden and child.name.startswith("."):
                continue
            try:
                st = child.stat()
            except OSError:
                continue
            child_rel = f"{rel}/{child.name}".strip("/")
            mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))
            owner = self._owner_name(st)
            if child.is_dir():
                try:
                    item_count = sum(1 for c in child.iterdir() if show_hidden or not c.name.startswith("."))
                except OSError:
                    item_count = 0
                folders.append({
                    "name": child.name,
                    "path": child_rel,
                    "type": "dir",
                    "item_count": item_count,
                    "modified_at": mtime,
                    "owner": owner,
                    "permissions": parse_posix_acls(child),
                })
            elif child.is_file():
                files.append({
                    "name": child.name,
                    "path": child_rel,
                    "type": "file",
                    "size_bytes": st.st_size,
                    "modified_at": mtime,
                    "owner": owner,
                    "permissions": parse_posix_acls(child),
                })
        return {
            "share": share_name,
            "current_path": rel,
            "parent_path": "/".join(rel.split("/")[:-1]) if rel else "",
            "folders": folders,
            "files": files,
        }

    def rename_entry(self, share_name: str, req: RenameEntryRequest, actor: str) -> dict:
        base = self._share_path(share_name).resolve()
        rel = validate_relative_subpath(req.relative_path)
        if not rel:
            raise ValueError("Cannot rename share root.")
        new_name = validate_entry_name(req.new_name)
        raw_src = base / rel
        if raw_src.is_symlink():
            raise ValueError("Refusing to rename symbolic link.")
        src = validate_mount_point(str(raw_src), base)
        if not src.exists():
            raise KeyError("Item not found.")
        dst = validate_mount_point(str(src.parent / new_name), base)
        if dst.exists():
            raise ValueError(f"'{new_name}' already exists.")
        src.rename(dst)
        append_audit(actor, "entry_rename", f"Renamed '{share_name}/{rel}' -> '{new_name}'")
        return {"ok": True, "new_name": new_name}

    def delete_entry(self, share_name: str, req: DeleteEntryRequest, actor: str) -> dict:
        base = self._share_path(share_name).resolve()
        rel = validate_relative_subpath(req.relative_path)
        if not rel:
            raise ValueError("Cannot delete share root here.")
        raw_target = base / rel
        if raw_target.is_symlink():
            raw_target.unlink()
            append_audit(actor, "entry_delete", f"Removed symlink '{share_name}/{rel}'")
            return {"ok": True}
        target = validate_mount_point(str(raw_target), base)
        if target == base:
            raise ValueError("Cannot delete share root here.")
        if not target.exists():
            raise KeyError("Item not found.")
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        append_audit(actor, "entry_delete", f"Deleted '{share_name}/{rel}'")
        return {"ok": True}

    def resolve_download_path(self, share_name: str, relative_path: str) -> Path:
        base = self._share_path(share_name).resolve()
        rel = validate_relative_subpath(relative_path)
        if not rel:
            raise ValueError("File path is required.")
        raw_target = base / rel
        if raw_target.is_symlink():
            raise ValueError("Refusing to download symbolic link.")
        target = validate_mount_point(str(raw_target), base)
        if not target.is_file():
            raise KeyError("File not found.")
        return target

    def save_uploaded_file(self, share_name: str, relative_dir: str, filename: str, content_stream, actor: str) -> dict:
        base = self._share_path(share_name).resolve()
        rel = validate_relative_subpath(relative_dir)
        clean_name = validate_entry_name(filename)
        dest_dir = validate_mount_point(str(base / rel) if rel else str(base), base)
        dest_dir.mkdir(parents=True, exist_ok=True)
        raw_dest = dest_dir / clean_name
        if raw_dest.is_symlink():
            raise ValueError("Refusing to overwrite symbolic link.")
        dest_file = validate_mount_point(str(raw_dest), base)
        max_bytes = 512 * 1024 * 1024
        total = 0
        try:
            with dest_file.open("wb") as fh:
                while True:
                    chunk = content_stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("File exceeds maximum upload size (512 MB).")
                    fh.write(chunk)
        except Exception:
            dest_file.unlink(missing_ok=True)
            raise
        os.chmod(dest_file, 0o660)
        append_audit(actor, "file_upload", f"Uploaded '{clean_name}' ({total} bytes) to '{share_name}/{rel or '.'}'")
        return {"name": clean_name, "size_bytes": total}

    def get_sessions(self) -> list[dict]:
        return parse_smbstatus_sessions()

    def disconnect_session(self, req: DisconnectSessionRequest, actor: str) -> dict:
        import signal
        if req.pid <= 10:
            raise ValueError("Invalid SMB session PID.")
        # Verify the PID actually belongs to smbd before sending SIGTERM
        cmdline_path = Path(f"/proc/{req.pid}/cmdline")
        if not cmdline_path.exists():
            raise KeyError("Session is no longer active.")
        cmdline = cmdline_path.read_text(encoding="utf-8", errors="ignore")
        if "smbd" not in cmdline:
            raise ValueError("Refusing to terminate non-smbd process.")
        os.kill(req.pid, signal.SIGTERM)
        append_audit(actor, "smb_disconnect", f"Disconnected SMB session PID {req.pid}")
        return {"ok": True, "pid": req.pid}

    def run_diagnostics(self) -> dict:
        checks = []
        ad = self.get_ad_status()
        checks.append({
            "name": "Active Directory Join",
            "ok": ad["joined"],
            "detail": f"Joined to {ad['realm']} ({ad['domain_controller']})" if ad["joined"] else "Not joined to AD",
        })
        checks.append({
            "name": "Winbind Domain Trust",
            "ok": ad["winbind_healthy"],
            "detail": "RPC trust secret verified" if ad["winbind_healthy"] else "Check Winbind / DC connectivity",
        })
        rc_tp, _, err_tp = run_cmd(["testparm", "-s"], timeout=10)
        checks.append({
            "name": "Samba Config (testparm)",
            "ok": rc_tp == 0,
            "detail": "Samba configuration valid" if rc_tp == 0 else (err_tp or "Configuration error"),
        })
        for svc_name, label in [("smbd", "SMB Service"), ("nfs-server", "NFS Service"), ("chrony", "NTP Service")]:
            st = self._svc_status(svc_name, label)
            checks.append({"name": label, "ok": st["status"] == "running", "detail": st["status"]})
        ntp_ok = ad["time_offset_ms"] < 300000
        checks.append({
            "name": "Kerberos Clock Sync",
            "ok": ntp_ok,
            "detail": f"Offset {ad['time_offset_ms']} ms (limit: 300,000 ms)",
        })
        https = self.get_https_status()
        checks.append({
            "name": "HTTPS / TLS Certificate",
            "ok": https["enabled"],
            "detail": f"CN={https['common_name']} • Expires {https['not_after']}" if https["enabled"] else "Missing cert",
        })
        disks = self.list_disks()
        high_disks = [d for d in disks if d["size_gb"] > 0 and (d["used_gb"] / d["size_gb"]) > 0.85]
        checks.append({
            "name": "Storage Headroom",
            "ok": not high_disks,
            "detail": "All disks below 85% usage" if not high_disks else f"High usage on {', '.join(d['device'] for d in high_disks)}",
        })
        lock = self.get_lock_status()
        checks.append({
            "name": "Appliance Lock Mode",
            "ok": bool(lock.get("locked")),
            "detail": "LOCKED (production protected)" if lock.get("locked") else "UNLOCKED (maintenance mode)",
        })
        canary_issues = v4_security.check_canaries(self._meta().get("shares", {}))
        checks.append({
            "name": "Ransomware Canary Watch",
            "ok": not canary_issues,
            "detail": "All canary files intact" if not canary_issues else "; ".join(f"{c['share']}: {c['issue']}" for c in canary_issues),
        })
        return {
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "all_ok": all(c["ok"] for c in checks),
            "checks": checks,
        }

    def rescan_disks(self) -> list[dict]:
        scsi_dir = Path("/sys/class/scsi_host")
        if scsi_dir.exists():
            for host in scsi_dir.iterdir():
                scan = host / "scan"
                if scan.exists():
                    try:
                        scan.write_text("- - -\n", encoding="utf-8")
                    except OSError:
                        pass
        return self.list_disks()

    def power_action(self, req: SystemPowerRequest, actor: str) -> dict:
        import threading
        append_audit(actor, "power", f"Initiated system {req.action}")
        args = ["systemctl", "reboot"] if req.action == "reboot" else ["systemctl", "poweroff"]

        def _delayed() -> None:
            time.sleep(2)
            run_cmd(args, check=False)

        threading.Thread(target=_delayed, daemon=True).start()
        return {"ok": True, "action": req.action}

    def empty_recycle_bin(self, share_name: str, actor: str) -> dict:
        base = self._share_path(share_name)
        rbin = validate_mount_point(str(base / ".RecycleBin"), DATA_ROOT)
        removed = 0
        if rbin.exists() and rbin.is_dir():
            for child in list(rbin.iterdir()):
                try:
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                    removed += 1
                except OSError:
                    pass
        append_audit(actor, "recycle_empty", f"Emptied recycle bin for '{share_name}' ({removed} item(s))")
        return {"ok": True, "removed": removed}

    def import_config(self, payload: dict, actor: str) -> dict:
        meta = self._meta()
        imported = 0
        for s in payload.get("shares", []):
            name = s.get("name")
            if not name:
                continue
            try:
                clean_name = validate_share_name(name)
            except ValueError:
                continue
            if clean_name in meta.get("shares", {}):
                continue
            raw_path = s.get("path", "")
            raw_mount = s.get("mount_point", "")
            if not raw_path or not raw_mount:
                continue
            try:
                share_path = validate_mount_point(raw_path, DATA_ROOT)
                mount_path = validate_mount_point(raw_mount, DATA_ROOT)
            except ValueError:
                continue
            share_path.mkdir(parents=True, exist_ok=True)
            perms = [SharePermissionEntry(**p) for p in s.get("permissions", [])]
            smb_on = bool(s.get("smb_enabled", True))
            if smb_on:
                self._apply_share_params(
                    clean_name,
                    share_path,
                    str(s.get("description", "")),
                    bool(s.get("browseable", True)),
                    bool(s.get("recycle_bin", True)),
                    bool(s.get("windows_acls", True)),
                    perms,
                )
            else:
                self._apply_posix_acls(share_path, perms, recursive=False)
            meta.setdefault("shares", {})[clean_name] = {
                "description": str(s.get("description", "")),
                "path": str(share_path),
                "mount_point": str(mount_path),
                "smb_enabled": smb_on,
                "browseable": bool(s.get("browseable", True)),
                "recycle_bin": bool(s.get("recycle_bin", True)),
                "windows_acls": bool(s.get("windows_acls", True)),
                "nfs_enabled": bool(s.get("nfs_enabled", False)),
                "nfs_allowed_clients": validate_nfs_clients(s.get("nfs_allowed_clients", [])),
                "nfs_read_only": bool(s.get("nfs_read_only", False)),
                "nfs_root_squash": bool(s.get("nfs_root_squash", True)),
                "permissions": [p.model_dump() for p in perms],
            }
            imported += 1
        self._save_meta(meta)
        self._sync_nfs_exports(meta)
        append_audit(actor, "config_import", f"Imported {imported} share(s) from backup")
        return {"ok": True, "imported_shares": imported}

    def create_subfolder(self, share_name: str, req: CreateSubfolderRequest, actor: str) -> dict:
        base = self._share_path(share_name)
        rel = validate_relative_subpath(req.relative_path)
        if not rel:
            raise ValueError("Subfolder path is required.")
        target = validate_mount_point(str(base / rel), DATA_ROOT)
        target.mkdir(parents=True, exist_ok=True)
        os.chmod(target, 0o2770)
        append_audit(actor, "folder_create", f"Created subfolder '{rel}' in share '{share_name}'")
        return {"share": share_name, "path": rel}

    def set_subfolder_permissions(self, share_name: str, req: SubfolderPermissionsRequest, actor: str) -> dict:
        base = self._share_path(share_name)
        rel = validate_relative_subpath(req.relative_path)
        target = validate_mount_point(str(base / rel) if rel else str(base), DATA_ROOT)
        self._apply_posix_acls(target, req.permissions, recursive=req.recursive)
        append_audit(actor, "folder_acl", f"Updated ACL on '{share_name}/{rel or '.'}' (recursive={req.recursive})")
        return {"share": share_name, "path": rel, "updated": True}

    def get_ad_status(self) -> dict:
        meta_ad = self._meta().get("ad", {})
        rc_test, _, _ = run_cmd(["net", "ads", "testjoin"])
        joined = rc_test == 0
        rc_wb, _, _ = run_cmd(["wbinfo", "-t"])
        wb_ok = rc_wb == 0
        dc = meta_ad.get("domain_controller", "")
        if joined and not dc:
            rc_info, out_info, _ = run_cmd(["net", "ads", "info"])
            if rc_info == 0:
                for line in out_info.splitlines():
                    if line.lower().startswith("ldap server name:"):
                        dc = line.split(":", 1)[1].strip()
        offset_ms = 0
        rc_ch, out_ch, _ = run_cmd(["chronyc", "tracking"])
        if rc_ch == 0:
            for line in out_ch.splitlines():
                if line.lower().startswith("system time"):
                    try:
                        sec = float(line.split(":")[1].strip().split()[0])
                        offset_ms = round(abs(sec) * 1000.0, 1)
                    except Exception:
                        pass
        return {
            "joined": joined,
            "realm": meta_ad.get("realm", ""),
            "workgroup": meta_ad.get("workgroup", "WORKGROUP"),
            "domain_controller": dc,
            "ou_path": meta_ad.get("ou_path", ""),
            "idmap_low": meta_ad.get("idmap_low", 100000),
            "idmap_high": meta_ad.get("idmap_high", 999999),
            "time_offset_ms": offset_ms,
            "winbind_healthy": wb_ok,
            "last_checked": int(time.time()),
        }

    def precheck_ad(self, req: ADPrecheckRequest) -> dict:
        realm = validate_domain(req.realm)
        checks = []
        resolv_dns = []
        try:
            for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
                if line.strip().startswith("nameserver"):
                    resolv_dns.append(line.split()[1])
        except Exception:
            pass
        dns_list = req.dns_servers or resolv_dns
        checks.append({
            "name": "DNS Servers Configured",
            "ok": bool(dns_list),
            "detail": f"Using {', '.join(dns_list)}" if dns_list else "No DNS servers found in /etc/resolv.conf",
        })
        srv_name = f"_ldap._tcp.dc._msdcs.{realm}"
        rc_srv, out_srv, _ = run_cmd(["dig", "+short", "SRV", srv_name])
        dc_host = ""
        if rc_srv == 0 and out_srv:
            parts = out_srv.splitlines()[0].split()
            if len(parts) >= 4:
                dc_host = parts[3].rstrip(".")
        checks.append({
            "name": "AD SRV Record Discovery",
            "ok": bool(dc_host),
            "detail": f"Found {dc_host}" if dc_host else f"Could not resolve {srv_name}",
        })
        krb_ok = False
        if dc_host:
            try:
                with socket.create_connection((dc_host, 88), timeout=3):
                    krb_ok = True
            except OSError:
                krb_ok = False
        checks.append({
            "name": "Kerberos Port (88/TCP)",
            "ok": krb_ok,
            "detail": f"Reachable on {dc_host}" if krb_ok else "Unreachable (check DNS/firewall)",
        })
        rc_ch, out_ch, _ = run_cmd(["chronyc", "tracking"])
        offset_ms = None
        if rc_ch == 0:
            for line in out_ch.splitlines():
                if line.lower().startswith("system time"):
                    try:
                        offset_ms = round(abs(float(line.split(":")[1].strip().split()[0])) * 1000.0, 1)
                    except Exception:
                        pass
        ntp_ok = offset_ms is not None and offset_ms < 300000
        checks.append({
            "name": "Clock Sync (NTP)",
            "ok": ntp_ok,
            "detail": f"Offset {offset_ms} ms" if offset_ms is not None else "chrony status unavailable",
        })
        return {"realm": realm.upper(), "checks": checks, "all_ok": all(c["ok"] for c in checks)}

    def join_ad(self, req: ADJoinRequest, actor: str) -> dict:
        realm = validate_domain(req.realm).upper()
        workgroup = validate_workgroup(req.workgroup)
        admin_user = validate_principal(req.admin_user)
        if req.idmap_high <= req.idmap_low:
            raise ValueError("idmap_high must be greater than idmap_low.")
        ou = req.ou_path.strip()
        if ou and not OU_RE.match(ou):
            raise ValueError("Invalid OU path.")
        hostname, _ = self._get_hostname_fqdn()
        netbios = hostname.split(".")[0].upper()[:15]

        Path("/etc/krb5.conf").write_text(render_krb5_conf(realm), encoding="utf-8")
        Path("/etc/samba/smb.conf").write_text(
            render_smb_conf(
                workgroup=workgroup,
                realm=realm,
                netbios_name=netbios,
                idmap_low=req.idmap_low,
                idmap_high=req.idmap_high,
            ),
            encoding="utf-8",
        )
        args = ["net", "ads", "join", "-U", admin_user]
        if ou:
            args.append(f"createcomputer={ou}")
        rc, out, err = run_cmd(args, input_text=req.admin_password + "\n", timeout=60)
        if rc != 0:
            raise RuntimeError(err or out or "Failed to join Active Directory.")
        run_cmd(["systemctl", "enable", "--now", "winbind", "smbd"], check=True)
        run_cmd(["systemctl", "restart", "winbind", "smbd"], check=True)
        run_cmd(["net", "rpc", "rights", "grant", f"{workgroup}\\Domain Admins", "SeDiskOperatorPrivilege", "-U", f"{workgroup}\\{admin_user}"], input_text=req.admin_password + "\n", check=False)

        meta = self._meta()
        meta["ad"] = {
            "realm": realm,
            "workgroup": workgroup,
            "ou_path": ou,
            "idmap_low": req.idmap_low,
            "idmap_high": req.idmap_high,
        }
        self._save_meta(meta)
        append_audit(actor, "ad_join", f"Joined Active Directory domain {realm} ({workgroup})")
        return self.get_ad_status()

    def leave_ad(self, req: ADLeaveRequest, actor: str) -> dict:
        admin_user = validate_principal(req.admin_user)
        rc, out, err = run_cmd(["net", "ads", "leave", "-U", admin_user], input_text=req.admin_password + "\n", timeout=45)
        if rc != 0:
            raise RuntimeError(err or out or "Failed to leave Active Directory.")
        meta = self._meta()
        meta["ad"] = {}
        self._save_meta(meta)
        append_audit(actor, "ad_leave", "Left Active Directory domain")
        return self.get_ad_status()

    def search_ad_principals(self, query: str, kind: str) -> list[dict]:
        q = query.strip().lower()
        results: list[dict] = []
        if kind in {"all", "group"}:
            rc, out, _ = run_cmd(["wbinfo", "-g"], timeout=20)
            if rc == 0:
                for line in out.splitlines():
                    name = line.strip()
                    if not name:
                        continue
                    if not q or q in name.lower():
                        results.append({"principal": name, "kind": "group", "display_name": name, "description": "AD Security Group"})
                    if len(results) >= 100:
                        break
        if kind in {"all", "user"}:
            rc, out, _ = run_cmd(["wbinfo", "-u"], timeout=20)
            if rc == 0:
                for line in out.splitlines():
                    name = line.strip()
                    if not name:
                        continue
                    if not q or q in name.lower():
                        results.append({"principal": name, "kind": "user", "display_name": name, "description": "AD User Account"})
                    if len(results) >= 150:
                        break
        return results

    def _walk_children(self, name: str, by_parent: dict[str, list[dict]]) -> list[dict]:
        found: list[dict] = []
        for child in by_parent.get(name, []):
            found.append(child)
            cname = child.get("name") or ""
            if cname:
                found.extend(self._walk_children(cname, by_parent))
        return found

    def list_disks(self) -> list[dict]:
        rc, out, _ = run_cmd(["lsblk", "-J", "-b", "-o", "NAME,PKNAME,PATH,TYPE,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL"])
        if rc != 0 or not out:
            return []
        try:
            data = json.loads(out)
        except Exception:
            return []
        all_devs = data.get("blockdevices", [])
        by_parent: dict[str, list[dict]] = {}
        for item in all_devs:
            pk = item.get("pkname") or ""
            if pk:
                by_parent.setdefault(pk, []).append(item)
        disks = []
        for dev in all_devs:
            if dev.get("type") != "disk":
                continue
            path = dev.get("path", "")
            if path.startswith("/dev/loop") or path.startswith("/dev/sr"):
                continue
            size_gb = round(int(dev.get("size") or 0) / (1024 ** 3), 1)
            descendants = list(dev.get("children") or [])
            descendants.extend(self._walk_children(dev.get("name") or "", by_parent))
            mount = dev.get("mountpoint") or ""
            fstype = dev.get("fstype") or ""
            label = dev.get("label") or ""
            role = "unassigned"
            status = "available"
            sys_mounts = {"/", "/boot", "/boot/efi", "/var", "/usr", "/home", "[SWAP]"}
            if mount in sys_mounts or any((c.get("mountpoint") or "") in sys_mounts for c in descendants):
                role = "os"
                status = "system"
                mount = "/"
            elif mount.startswith(str(DATA_ROOT)):
                role = "data"
                status = "mounted"
            elif descendants:
                data_child = next((c for c in descendants if (c.get("mountpoint") or "").startswith(str(DATA_ROOT))), None)
                if data_child:
                    role = "data"
                    status = "mounted"
                    mount = data_child.get("mountpoint") or ""
                    fstype = data_child.get("fstype") or ""
                    label = data_child.get("label") or ""
                else:
                    status = "in_use"
                    if any((c.get("fstype") or "") == "LVM2_member" for c in descendants):
                        role = "os"
                        status = "system"
            used_gb = 0.0
            free_gb = size_gb
            if mount and Path(mount).exists():
                usage = shutil.disk_usage(mount)
                used_gb = round(usage.used / (1024 ** 3), 1)
                free_gb = round(usage.free / (1024 ** 3), 1)
                size_gb = round(usage.total / (1024 ** 3), 1)
            disks.append({
                "device": path,
                "label": label,
                "role": role,
                "model": (dev.get("model") or "Virtual Disk").strip(),
                "size_gb": size_gb,
                "used_gb": used_gb,
                "free_gb": free_gb,
                "filesystem": fstype,
                "mount_point": mount,
                "status": status,
                "expandable": role == "data" and fstype in {"ext4", "xfs"},
            })
        return disks

    def format_and_mount_disk(self, req: DiskFormatMountRequest, actor: str) -> dict:
        if not req.confirm_erase:
            raise ValueError("Confirmation required before formatting a disk.")
        dev = validate_device(req.device)
        label = validate_label(req.label)
        target_disk = next((d for d in self.list_disks() if d["device"] == dev), None)
        if not target_disk:
            raise KeyError(f"Disk {dev} not found.")
        if target_disk["role"] == "os":
            raise ValueError("Refusing to format the OS system disk.")
        mount_str = req.mount_point.strip() or str(DATA_ROOT / label.lower())
        mount_path = validate_mount_point(mount_str, DATA_ROOT)
        mount_path.mkdir(parents=True, exist_ok=True)
        if req.filesystem == "ext4":
            run_cmd(["mkfs.ext4", "-F", "-O", "project,quota", "-L", label, dev], timeout=180, check=True)
        else:
            run_cmd(["mkfs.xfs", "-f", "-L", label, dev], timeout=180, check=True)
        rc_uuid, uuid, _ = run_cmd(["blkid", "-s", "UUID", "-o", "value", dev], check=True)
        if rc_uuid == 0 and uuid:
            opts = "defaults,noatime,acl,prjquota" if req.filesystem == "ext4" else "defaults,noatime,prjquota"
            fstab = Path("/etc/fstab")
            current = fstab.read_text(encoding="utf-8")
            if uuid not in current:
                fstab.write_text(current.rstrip() + f"\nUUID={uuid} {mount_path} {req.filesystem} {opts} 0 2\n", encoding="utf-8")
        run_cmd(["mount", str(mount_path)], check=True)
        append_audit(actor, "disk_mount", f"Formatted {dev} ({req.filesystem}, {label}) and mounted at {mount_path}")
        return next((d for d in self.list_disks() if d["mount_point"] == str(mount_path)), {"device": dev, "mount_point": str(mount_path)})

    def grow_disk_filesystem(self, req: DiskGrowRequest, actor: str) -> dict:
        mount_path = validate_mount_point(req.mount_point, DATA_ROOT)
        disk = next((d for d in self.list_disks() if d["mount_point"] == str(mount_path)), None)
        if not disk:
            raise KeyError(f"Mounted data disk not found at {mount_path}.")
        if disk["filesystem"] == "ext4":
            run_cmd(["resize2fs", disk["device"]], timeout=180, check=True)
        elif disk["filesystem"] == "xfs":
            run_cmd(["xfs_growfs", str(mount_path)], timeout=180, check=True)
        else:
            raise ValueError(f"Unsupported filesystem for online grow: {disk['filesystem']}")
        append_audit(actor, "disk_grow", f"Grew {disk['filesystem']} filesystem at {mount_path}")
        return next((d for d in self.list_disks() if d["mount_point"] == str(mount_path)), disk)

    def get_network(self) -> dict:
        host, fqdn = self._get_hostname_fqdn()
        dns_servers = []
        search_domain = ""
        try:
            for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    if parts[1] != "127.0.0.53":
                        dns_servers.append(parts[1])
                elif len(parts) >= 2 and parts[0] in {"search", "domain"}:
                    val = parts[1].strip()
                    if val and val != ".":
                        search_domain = val
        except Exception:
            pass
        if not dns_servers:
            rc_dns, out_dns, _ = run_cmd(["resolvectl", "dns"])
            if rc_dns == 0 and out_dns:
                for line in out_dns.splitlines():
                    if ":" in line:
                        for tok in line.split(":", 1)[1].split():
                            try:
                                validate_ip(tok)
                                if tok not in dns_servers:
                                    dns_servers.append(tok)
                            except Exception:
                                pass
        if not search_domain:
            rc_dom, out_dom, _ = run_cmd(["resolvectl", "domain"])
            if rc_dom == 0 and out_dom:
                for line in out_dom.splitlines():
                    if ":" in line:
                        for tok in line.split(":", 1)[1].split():
                            val = tok.strip().lstrip("~")
                            if val and val != ".":
                                search_domain = val
                                break
        ntp_servers = []
        try:
            for line in Path("/etc/chrony/chrony.conf").read_text(encoding="utf-8").splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] in {"server", "pool"}:
                    ntp_servers.append(parts[1])
        except Exception:
            pass
        gateway = ""
        iface = "eth0"
        prefix_len = 24
        ip_mode = "static"
        rc_rt, out_rt, _ = run_cmd(["ip", "-j", "route", "show", "default"])
        if rc_rt == 0 and out_rt:
            try:
                rt = json.loads(out_rt)
                if rt:
                    gateway = rt[0].get("gateway", "")
                    iface = rt[0].get("dev", "eth0")
            except Exception:
                pass
        rc_addr, out_addr, _ = run_cmd(["ip", "-j", "-4", "addr", "show", "dev", iface])
        if rc_addr == 0 and out_addr:
            try:
                info = json.loads(out_addr)
                if info and info[0].get("addr_info"):
                    a0 = info[0]["addr_info"][0]
                    prefix_len = int(a0.get("prefixlen", 24))
                    if a0.get("dynamic"):
                        ip_mode = "dhcp"
            except Exception:
                pass
        return {
            "interface": iface,
            "hostname": host,
            "fqdn": fqdn,
            "mode": ip_mode,
            "ip_address": self._primary_ip(),
            "prefix_length": prefix_len,
            "gateway": gateway,
            "dns_servers": dns_servers,
            "ntp_servers": ntp_servers,
            "search_domain": search_domain,
            "mac_address": "",
            "link_speed": "Virtual NIC",
        }

    def update_network(self, req: NetworkConfigRequest, actor: str) -> dict:
        hostname = validate_hostname(req.hostname)
        if not IFACE_RE.match(req.interface):
            raise ValueError("Invalid interface name.")
        dns_list = [validate_ip(dns) for dns in req.dns_servers if dns.strip()]
        if req.mode == "static":
            validate_ip(req.ip_address)
            if req.gateway:
                validate_ip(req.gateway)
        domain = validate_domain(req.search_domain) if req.search_domain.strip() else ""
        run_cmd(["hostnamectl", "set-hostname", hostname], check=True)

        # Keep /etc/hosts aligned so hostname -f and Kerberos resolve immediately
        fqdn_line = f"{hostname}.{domain} {hostname}" if domain else hostname
        hosts_ip = req.ip_address.strip() if req.mode == "static" else "127.0.1.1"
        hosts_path = Path("/etc/hosts")
        try:
            existing = [
                ln for ln in hosts_path.read_text(encoding="utf-8").splitlines()
                if hostname not in ln.split() and not ln.strip().startswith("127.0.1.1")
            ]
            existing.append(f"{hosts_ip} {fqdn_line}")
            hosts_path.write_text("\n".join(existing) + "\n", encoding="utf-8")
        except Exception:
            pass

        netplan_dir = Path("/etc/netplan")
        if netplan_dir.exists() and shutil.which("netplan"):
            # Back up existing cloud-init/other netplan YAML so old IP/DNS never merges back in
            backup_dir = Path("/var/lib/sharebox/netplan-backup")
            backup_dir.mkdir(parents=True, exist_ok=True)
            for old in list(netplan_dir.glob("*.yaml")) + list(netplan_dir.glob("*.yml")):
                if old.name == "99-sharebox.yaml":
                    continue
                shutil.move(str(old), str(backup_dir / old.name))

            yaml_lines = [
                "# Managed by Vasuki OS Web GUI",
                "network:",
                "  version: 2",
                "  renderer: networkd",
                "  ethernets:",
                f"    {req.interface}:",
            ]
            if req.mode == "dhcp":
                yaml_lines.append("      dhcp4: true")
                if dns_list or domain:
                    yaml_lines.append("      dhcp4-overrides:")
                    if dns_list:
                        yaml_lines.append("        use-dns: false")
                    if domain:
                        yaml_lines.append("        use-domains: false")
            else:
                yaml_lines.append("      dhcp4: false")
                yaml_lines.append("      addresses:")
                yaml_lines.append(f'      - "{req.ip_address}/{req.prefix_length}"')
                if req.gateway:
                    yaml_lines.append("      routes:")
                    yaml_lines.append('      - to: "default"')
                    yaml_lines.append(f'        via: "{req.gateway}"')
            if dns_list or domain:
                yaml_lines.append("      nameservers:")
                if dns_list:
                    yaml_lines.append("        addresses:")
                    for d in dns_list:
                        yaml_lines.append(f"        - {d}")
                if domain:
                    yaml_lines.append("        search:")
                    yaml_lines.append(f"        - {domain}")
            else:
                yaml_lines.append("      nameservers:")
                yaml_lines.append("        addresses: []")
                yaml_lines.append("        search: []")

            np_file = netplan_dir / "99-sharebox.yaml"
            np_file.write_text("\n".join(yaml_lines) + "\n", encoding="utf-8")
            os.chmod(np_file, 0o600)

            # Remove conflicting raw systemd-networkd file if previously written
            stale_unit = Path(f"/etc/systemd/network/10-sharebox-{req.interface}.network")
            if stale_unit.exists():
                stale_unit.unlink(missing_ok=True)

            run_cmd(["netplan", "generate"], check=True)
            run_cmd(["netplan", "apply"], timeout=30, check=True)
            run_cmd(["systemctl", "restart", "systemd-resolved"], check=False)
        else:
            net_dir = Path("/etc/systemd/network")
            net_dir.mkdir(parents=True, exist_ok=True)
            cfg = net_dir / f"10-sharebox-{req.interface}.network"
            lines = ["[Match]", f"Name={req.interface}", "", "[Network]"]
            if req.mode == "dhcp":
                lines.append("DHCP=yes")
            else:
                lines.append(f"Address={req.ip_address}/{req.prefix_length}")
                if req.gateway:
                    lines.append(f"Gateway={req.gateway}")
            for dns in dns_list:
                lines.append(f"DNS={dns}")
            if domain:
                lines.append(f"Domains={domain}")
            cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
            run_cmd(["systemctl", "restart", "systemd-networkd"], check=False)

        if req.ntp_servers:
            safe_ntps = [validate_safe_host(srv) for srv in req.ntp_servers if srv.strip()]
            chrony_lines = [f"server {srv} iburst" for srv in safe_ntps]
            chrony_lines += [
                "driftfile /var/lib/chrony/chrony.drift",
                "makestep 1.0 3",
                "rtcsync",
                "logdir /var/log/chrony",
            ]
            Path("/etc/chrony/chrony.conf").write_text("\n".join(chrony_lines) + "\n", encoding="utf-8")
            run_cmd(["systemctl", "restart", "chrony"], check=False)

        append_audit(actor, "network_update", f"Updated network ({req.mode}) for {hostname}" + (f".{domain}" if domain else "") + f" DNS={','.join(dns_list)}")
        return self.get_network()

    def control_service(self, req: ServiceActionRequest, actor: str) -> dict:
        run_cmd(["systemctl", req.action, req.service], check=True)
        append_audit(actor, "service", f"{req.action} {req.service}")
        return {"service": req.service, **self._svc_status(req.service, req.service)}

    def get_https_status(self) -> dict:
        cert_path = Path("/etc/ssl/sharebox/sharebox.crt")
        info = {
            "enabled": cert_path.exists(),
            "redirect_http": True,
            "port": 443,
            "common_name": "",
            "san_ips": [],
            "issuer": "",
            "not_after": "",
            "self_signed": True,
            "tls_versions": "TLSv1.2, TLSv1.3",
            "cert_path": str(cert_path),
        }
        if cert_path.exists():
            rc, out, _ = run_cmd(["openssl", "x509", "-in", str(cert_path), "-noout", "-subject", "-issuer", "-enddate", "-ext", "subjectAltName"])
            if rc == 0:
                subj = ""
                issuer = ""
                for line in out.splitlines():
                    if line.startswith("subject="):
                        subj = line.split("=", 1)[1].strip()
                        if "CN" in subj:
                            info["common_name"] = subj.split("CN", 1)[1].lstrip(" =").split(",")[0].strip()
                    elif line.startswith("issuer="):
                        issuer = line.split("=", 1)[1].strip()
                        info["issuer"] = issuer
                    elif line.startswith("notAfter="):
                        info["not_after"] = line.split("=", 1)[1].strip()
                    elif "IP Address:" in line:
                        for part in line.split(","):
                            p = part.strip()
                            if p.startswith("IP Address:"):
                                info["san_ips"].append(p.split(":", 1)[1].strip())
                info["self_signed"] = bool(subj and subj == issuer)
        return info

    def regenerate_https_cert(self, req: HTTPSRegenerateRequest, actor: str) -> dict:
        _, fqdn = self._get_hostname_fqdn()
        cn = req.common_name.strip() or fqdn or "sharebox"
        ips = [validate_ip(ip) for ip in req.san_ips if ip.strip()] or [self._primary_ip()]
        san_entries = [f"DNS:{cn}"] + [f"IP:{ip}" for ip in ips]
        ssl_dir = Path("/etc/ssl/sharebox")
        ssl_dir.mkdir(parents=True, exist_ok=True)
        key_path = ssl_dir / "sharebox.key"
        cert_path = ssl_dir / "sharebox.crt"
        run_cmd([
            "openssl", "req", "-x509", "-nodes",
            "-days", str(req.days),
            "-newkey", "rsa:2048",
            "-keyout", str(key_path),
            "-out", str(cert_path),
            "-subj", f"/CN={cn}/O=Vasuki OS",
            "-addext", f"subjectAltName={','.join(san_entries)}",
        ], timeout=60, check=True)
        os.chmod(key_path, 0o600)
        run_cmd(["nginx", "-t"], check=True)
        run_cmd(["systemctl", "reload", "nginx"], check=True)
        append_audit(actor, "https_cert", f"Regenerated self-signed HTTPS certificate for {cn}")
        return self.get_https_status()

    def upload_https_cert(self, req: HTTPSUploadRequest, actor: str) -> dict:
        import tempfile
        if "BEGIN CERTIFICATE" not in req.certificate_pem or "PRIVATE KEY" not in req.private_key_pem:
            raise ValueError("Invalid PEM certificate or private key.")
        ssl_dir = Path("/etc/ssl/sharebox")
        ssl_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as td:
            tmp_cert = Path(td) / "cert.pem"
            tmp_key = Path(td) / "key.pem"
            tmp_cert.write_text(req.certificate_pem, encoding="utf-8")
            tmp_key.write_text(req.private_key_pem, encoding="utf-8")
            run_cmd(["openssl", "x509", "-in", str(tmp_cert), "-noout"], check=True)
            _, pub_c, _ = run_cmd(["openssl", "x509", "-noout", "-pubkey", "-in", str(tmp_cert)], check=True)
            _, pub_k, _ = run_cmd(["openssl", "pkey", "-pubout", "-in", str(tmp_key)], check=True)
            if pub_c.strip() != pub_k.strip():
                raise ValueError("Certificate and private key do not match.")
            live_crt = ssl_dir / "sharebox.crt"
            live_key = ssl_dir / "sharebox.key"
            bak_crt = Path(td) / "bak.crt"
            bak_key = Path(td) / "bak.key"
            if live_crt.exists():
                shutil.copyfile(live_crt, bak_crt)
            if live_key.exists():
                shutil.copyfile(live_key, bak_key)
            shutil.copyfile(tmp_cert, live_crt)
            shutil.copyfile(tmp_key, live_key)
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
        append_audit(actor, "https_cert", "Uploaded custom HTTPS certificate and key")
        return self.get_https_status()

    def get_lock_status(self) -> dict:
        lock_file = Path("/var/lib/sharebox/appliance_lock.json")
        if lock_file.exists():
            try:
                return json.loads(lock_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"locked": False, "updated_at": "", "auto_relock_at": ""}

    def set_lock_state(self, req: ApplianceLockRequest, actor: str) -> dict:
        script = "/usr/local/sbin/sharebox-lock"
        if not Path(script).exists():
            raise RuntimeError("sharebox-lock utility is not installed.")
        if req.locked:
            run_cmd([script, "lock"], timeout=60, check=True)
            append_audit(actor, "appliance_lock", "Locked appliance OS (package installs blocked)")
        else:
            args = [script, "unlock"]
            if req.auto_relock_minutes > 0:
                args.extend(["--minutes", str(req.auto_relock_minutes)])
            run_cmd(args, timeout=60, check=True)
            append_audit(actor, "appliance_lock", f"Unlocked appliance OS (auto-relock={req.auto_relock_minutes}m)")
        return self.get_lock_status()

    def get_logs(self, limit: int = 80) -> list[dict]:
        return read_audit_tail(limit)

    def export_config(self) -> dict:
        return {
            "exported_at": int(time.time()),
            "mode": self.mode,
            "branding": load_branding(),
            "network": self.get_network(),
            "ad": self.get_ad_status(),
            "shares": self.list_shares(),
        }


def create_backend() -> SystemBackend:
    if MODE == "live":
        return LiveDebianBackend()
    return MockBackend()
