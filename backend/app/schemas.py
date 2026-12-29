from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

PermissionLevel = Literal["none", "read", "write", "full", "deny"]


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str = Field(default="", max_length=16)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=6, max_length=256)


class SharePermissionEntry(BaseModel):
    principal: str = Field(min_length=1, max_length=128)
    kind: Literal["user", "group"] = "group"
    level: PermissionLevel = "read"


class ShareCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    description: str = Field(default="", max_length=200)
    mount_point: str = Field(default="", max_length=256)
    folder_name: str = Field(default="", max_length=64)
    smb_enabled: bool = True
    browseable: bool = True
    recycle_bin: bool = True
    recycle_retention_days: int = Field(default=30, ge=0, le=365)
    windows_acls: bool = True
    access_based_enum: bool = True
    smb_encrypt: Literal["off", "desired", "required"] = "desired"
    full_audit: bool = True
    quota_gb: float = Field(default=0.0, ge=0.0, le=100000.0)
    snapshots_enabled: bool = False
    ransomware_shield: bool = False
    nfs_enabled: bool = False
    nfs_allowed_clients: list[str] = Field(default_factory=list)
    nfs_read_only: bool = False
    nfs_root_squash: bool = True
    permissions: list[SharePermissionEntry] = Field(default_factory=list)


class ShareUpdateRequest(BaseModel):
    description: str = Field(default="", max_length=200)
    smb_enabled: bool = True
    browseable: bool = True
    recycle_bin: bool = True
    recycle_retention_days: int = Field(default=30, ge=0, le=365)
    windows_acls: bool = True
    access_based_enum: bool = True
    smb_encrypt: Literal["off", "desired", "required"] = "desired"
    full_audit: bool = True
    quota_gb: float = Field(default=0.0, ge=0.0, le=100000.0)
    snapshots_enabled: bool = False
    ransomware_shield: bool = False
    nfs_enabled: bool = False
    nfs_allowed_clients: list[str] = Field(default_factory=list)
    nfs_read_only: bool = False
    nfs_root_squash: bool = True
    permissions: list[SharePermissionEntry] = Field(default_factory=list)


class SubfolderPermissionsRequest(BaseModel):
    relative_path: str = Field(min_length=0, max_length=512)
    recursive: bool = False
    permissions: list[SharePermissionEntry] = Field(default_factory=list)


class CreateSubfolderRequest(BaseModel):
    relative_path: str = Field(min_length=1, max_length=512)


class RenameEntryRequest(BaseModel):
    relative_path: str = Field(min_length=1, max_length=512)
    new_name: str = Field(min_length=1, max_length=128)


class DeleteEntryRequest(BaseModel):
    relative_path: str = Field(min_length=1, max_length=512)


class DisconnectSessionRequest(BaseModel):
    pid: int = Field(gt=0)


class SystemPowerRequest(BaseModel):
    action: Literal["reboot", "poweroff"]


class RecycleRestoreRequest(BaseModel):
    bin_path: str = Field(min_length=1, max_length=512)


class CSRGenerateRequest(BaseModel):
    common_name: str = Field(min_length=1, max_length=253)
    organization: str = Field(default="Vasuki OS", max_length=80)
    san_ips: list[str] = Field(default_factory=list)


class InstallSignedCertRequest(BaseModel):
    certificate_pem: str = Field(min_length=64, max_length=32768)


class AlertConfigRequest(BaseModel):
    enabled: bool = False
    webhook_url: str = Field(default="", max_length=512)
    disk_threshold_pct: int = Field(default=85, ge=50, le=99)
    cert_expiry_days: int = Field(default=30, ge=7, le=180)


class SSHToggleRequest(BaseModel):
    enabled: bool


class BrandingUpdateRequest(BaseModel):
    product_name: str = Field(min_length=1, max_length=48)
    product_subtitle: str = Field(default="", max_length=80)
    accent_color: str = Field(default="#0b65c2", max_length=7)
    default_theme: Literal["light", "dark"] = "light"
    wallpaper_style: Literal["ocean", "midnight", "aurora", "slate", "sunset"] = "ocean"


class RBACConfigRequest(BaseModel):
    ad_login_enabled: bool = False
    admin_groups: list[str] = Field(default_factory=list)
    auditor_groups: list[str] = Field(default_factory=list)


class FirewallConfigRequest(BaseModel):
    enabled: bool = False
    allow_https: list[str] = Field(default_factory=lambda: ["any"])
    allow_ssh: list[str] = Field(default_factory=lambda: ["any"])
    allow_smb: list[str] = Field(default_factory=lambda: ["any"])
    allow_nfs: list[str] = Field(default_factory=lambda: ["any"])
    allow_ftp: list[str] = Field(default_factory=lambda: ["any"])
    allow_iscsi: list[str] = Field(default_factory=lambda: ["any"])
    allow_s3: list[str] = Field(default_factory=lambda: ["any"])


class FullAlertConfigRequest(BaseModel):
    enabled: bool = False
    webhook_url: str = Field(default="", max_length=512)
    disk_threshold_pct: int = Field(default=85, ge=50, le=99)
    cert_expiry_days: int = Field(default=30, ge=7, le=180)
    smtp_enabled: bool = False
    smtp_host: str = Field(default="", max_length=253)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_tls: bool = True
    smtp_user: str = Field(default="", max_length=128)
    smtp_password: str = Field(default="", max_length=256)
    smtp_from: str = Field(default="", max_length=128)
    smtp_to: str = Field(default="", max_length=256)


class BackupConfigRequest(BaseModel):
    enabled: bool = False
    source_path: str = Field(default="/srv/shares", max_length=256)
    destination: str = Field(default="", max_length=512)
    schedule: str = Field(default="02:30", max_length=5)


class TOTPVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class SyslogConfigRequest(BaseModel):
    enabled: bool = False
    host: str = Field(default="", max_length=253)
    port: int = Field(default=514, ge=1, le=65535)
    protocol: Literal["udp", "tcp"] = "udp"


class BulkDeleteRequest(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=200)


class MoveEntryRequest(BaseModel):
    relative_path: str = Field(min_length=1, max_length=512)
    dest_dir: str = Field(default="", max_length=512)
    copy_only: bool = False


class DeleteSnapshotRequest(BaseModel):
    snapshot: str = Field(min_length=5, max_length=64)


class FTPConfigRequest(BaseModel):
    enabled: bool = False
    tls_only: bool = True
    pasv_min: int = Field(default=40000, ge=1024, le=65000)
    pasv_max: int = Field(default=40100, ge=1025, le=65535)


class SFTPConfigRequest(BaseModel):
    enabled: bool = False
    allowed_group: str = Field(default="domain users", max_length=128)


class WebDAVConfigRequest(BaseModel):
    enabled: bool = False
    username: str = Field(default="sharebox", max_length=64)
    password: str = Field(default="", max_length=256)


class S3ConfigRequest(BaseModel):
    enabled: bool = False
    access_key: str = Field(default="shareboxadmin", max_length=64)
    secret_key: str = Field(default="", max_length=128)
    data_dir: str = Field(default="/srv/shares/.s3", max_length=256)


class ISCSICreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    size_gb: int = Field(default=10, ge=1, le=10000)
    mount_point: str = Field(default="", max_length=256)
    iqn: str = Field(default="", max_length=180)
    allowed_initiator: str = Field(default="", max_length=180)


class EnableQuotaRequest(BaseModel):
    mount_point: str = Field(min_length=1, max_length=128)


class ADPrecheckRequest(BaseModel):
    realm: str = Field(min_length=1, max_length=253)
    dns_servers: list[str] = Field(default_factory=list)


class ADJoinRequest(BaseModel):
    realm: str = Field(min_length=1, max_length=253)
    workgroup: str = Field(min_length=1, max_length=15)
    admin_user: str = Field(min_length=1, max_length=64)
    admin_password: str = Field(min_length=1, max_length=256)
    ou_path: str = Field(default="", max_length=256)
    idmap_low: int = Field(default=100000, ge=10000, le=99999999)
    idmap_high: int = Field(default=999999, ge=20000, le=999999999)


class ADLeaveRequest(BaseModel):
    admin_user: str = Field(min_length=1, max_length=64)
    admin_password: str = Field(min_length=1, max_length=256)


class DiskFormatMountRequest(BaseModel):
    device: str = Field(min_length=5, max_length=64)
    label: str = Field(min_length=1, max_length=32)
    filesystem: Literal["ext4", "xfs"] = "ext4"
    mount_point: str = Field(default="", max_length=128)
    confirm_erase: bool = False


class DiskGrowRequest(BaseModel):
    mount_point: str = Field(min_length=1, max_length=128)


class NetworkConfigRequest(BaseModel):
    interface: str = Field(default="eth0", max_length=32)
    hostname: str = Field(min_length=1, max_length=63)
    fqdn: str = Field(default="", max_length=253)
    mode: Literal["dhcp", "static"] = "static"
    ip_address: str = Field(default="", max_length=45)
    prefix_length: int = Field(default=24, ge=8, le=32)
    gateway: str = Field(default="", max_length=45)
    dns_servers: list[str] = Field(default_factory=list)
    ntp_servers: list[str] = Field(default_factory=list)
    search_domain: str = Field(default="", max_length=253)


class ServiceActionRequest(BaseModel):
    service: Literal["smbd", "nfs-server", "winbind", "chrony"]
    action: Literal["start", "stop", "restart"]


class HTTPSRegenerateRequest(BaseModel):
    common_name: str = Field(default="", max_length=253)
    san_ips: list[str] = Field(default_factory=list)
    days: int = Field(default=825, ge=30, le=3650)


class HTTPSUploadRequest(BaseModel):
    certificate_pem: str = Field(min_length=64, max_length=32768)
    private_key_pem: str = Field(min_length=64, max_length=32768)


class ApplianceLockRequest(BaseModel):
    locked: bool
    auto_relock_minutes: int = Field(default=30, ge=0, le=240)


class SetupCompleteRequest(BaseModel):
    completed: bool = True
    step: int = Field(default=4, ge=1, le=4)
