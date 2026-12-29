# Vasuki OS

A lightweight, **Ubuntu 22.04/24.04 LTS & Debian 12/13 VM file-sharing appliance** with a **Synology DSM 7-style Web GUI**, **Active Directory + Local Users & Groups**, **hard kernel-enforced per-share quotas** (`prjquota`), **multi-protocol sharing** (**SMB, NFS, FTP/FTPS, SFTP, WebDAV, iSCSI, S3 Object Storage**), **HTTPS enforced**, **VMware ESXi-style locked console (`tty1`)**, and **Appliance Lock Mode** — no RAID or ZFS bloat required.

## One-Click Install (Ubuntu 22.04/24.04 LTS or Debian 12/13)

On a fresh minimal VM (2 vCPU, 2–4 GB RAM, 16 GB+ OS disk + 1+ data disk):

```bash
curl -fsSL https://raw.githubusercontent.com/loney0007/vasuki-os/main/install.sh | sudo bash
```

Optional — skip Appliance Lock Mode during development:

```bash
curl -fsSL https://raw.githubusercontent.com/loney0007/vasuki-os/main/install.sh | sudo bash -s -- --no-lock
```

After installation completes:
1. Open **`https://<vm-ip>`** in your browser (port 80 redirects to HTTPS 443).
2. Sign in with **`admin` / `admin`**, change the password, and finish the Setup Wizard.
3. `tty1` switches to the **VMware ESXi-style locked Direct Console (DCUI)** showing Hostname, IP, Web GUI URL, and active ports (`<F2>` network/password/SSH/firewall, `<F12>` power).

## Highlights

- **Multi-Protocol File Sharing:** SMB, NFS (v3/v4 + Kerberos config), FTP/FTPS (`vsftpd`), SFTP (`internal-sftp` chroot), WebDAV (`/webdav/`), iSCSI Target (`targetcli-fb`), and S3 Object Storage (`versitygw` TLS `:9443`) with **named S3 multi-key management**.
- **Identity & Access:**
  - Native **Active Directory + Windows ACLs** (`samba` + `winbind` + `idmap_rid` + `acl_xattr`) + AD Web GUI RBAC.
  - **Local Users & Groups** (`useradd` + `smbpasswd`, `/usr/sbin/nologin`), private home folders, per-user quotas, local Web GUI operator roles (`admin` / `auditor`), password & lockout policy.
  - Unified **Local + AD** Share Permissions picker and **Access Inspector** (shows effective permission & matching rule trace).
- **Storage & Data Protection:** Hard kernel-enforced **project quotas** (`ext4`/`XFS` `prjquota`), snapshots with **WORM immutable lock**, Recycle Bin auto-purge, **Cloud/NAS Sync jobs** (`rclone`/`rsync`), **Cross-Share File Search**, **Expiring/Password-Protected Share Links**, and **Storage Analytics** (largest folders, file types, SHA-256 duplicate finder).
- **Security & Operations:** Enforced HTTPS with security headers, **TOTP 2FA**, **Brute-force Auto-Ban** (`nftables` + allowlist/unban), ClamAV scan/quarantine hooks, CSV/JSON **Compliance Reports**, offline `.vasuki` SHA-256 update bundle verifier, VLAN/bonding/static routes/IPv6/MTU, Let's Encrypt ACME, SNMP v2c/v3, **Prometheus `/metrics`**, and **Appliance Lock Mode**.
- **Synology DSM 7 Web GUI:** Zero build step (vanilla HTML/CSS/JS), desktop grid + floating windows + bottom dock, dark/light mode (`color-scheme`, adaptive scrollbars, frosted glass, sticky container-aware tables), and selectable wallpaper presets.
- **VMware ESXi-Style Locked Console (`tty1`):** No direct OS shell, `tty2–tty6` masked, password-gated `<F2>`/`<F12>`, SSH disabled by default until toggled on.

## Directory Layout

```text
vasuki-os/
├── install.sh                         # One-click curl|sudo bash installer
├── config/branding.json               # Appliance name, subtitle, accent theme
├── backend/                           # FastAPI REST API + Live & Mock adapters
│   ├── requirements.txt
│   └── app/
│       ├── main.py                    # REST API + static UI serving
│       ├── auth.py                    # PBKDF2 auth, signed sessions, revocation
│       ├── v3_enterprise.py           # Firewall, RBAC, DR, alerts, certs
│       ├── v4_security.py             # TOTP 2FA, snapshots, syslog, updates
│       ├── v5_protocols.py            # Hard prjquota + FTPS/SFTP/WebDAV/iSCSI/S3
│       ├── v6_suite.py                # Local users/groups, links, sync, analytics,
│       │                              # auto-ban, AV, compliance, SNMP, ACME, metrics
│       └── system_backend.py          # LiveDebianBackend & MockBackend
├── web/                               # Synology DSM 7-style Web GUI (no build step)
│   ├── index.html
│   ├── css/app.css
│   └── js/
│       ├── app.js
│       └── v6_ui.js
├── console/sharebox-tui.sh            # ESXi-style locked tty1 DCUI
└── os-builder/
    ├── build-iso.sh                   # Build a bootable hybrid BIOS+UEFI ISO (Linux)
    ├── installer/                     # Branded whiptail installer + casper hook
    ├── scripts/install-appliance.sh   # Core appliance provisioning script
    ├── scripts/sharebox-lock.sh       # Appliance Lock / Unlock manager
    └── templates/                     # nginx, smb.conf, nsswitch, systemd units
```

## Appliance Lock Mode

At the end of install, Vasuki OS locks package managers (`apt`, `apt-get`, `aptitude`, `dpkg`, `snap`), masks background bloat, and sets `chattr +i` on core appliance files while keeping `/srv/shares`, `/var/lib/sharebox`, `/etc/samba`, `/etc/exports.d`, and `/etc/ssl/sharebox` writable for Web GUI operations:

```bash
sudo sharebox-lock status
sudo sharebox-lock unlock --minutes 30
sudo sharebox-lock lock
```

## Optional: Build Your Own Bootable ISO

Run on an Ubuntu/Debian host (ISOs are intentionally not stored in Git):

```bash
sudo apt install -y curl xorriso rsync python3 cpio zstd initramfs-tools
sudo bash os-builder/build-iso.sh
```

Supports smart disk detection (1 disk → auto-install + 2nd-disk prompt; 2+ disks → interactive disk picker) and zero Ubuntu branding across GRUB, installer, and the ESXi-style locked DCUI.

## Local UI Preview (Mock Mode)

```bash
cd backend
python -m venv .venv
pip install -r requirements.txt
SHAREBOX_MODE=mock uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` and sign in with **`admin` / `admin`**.
