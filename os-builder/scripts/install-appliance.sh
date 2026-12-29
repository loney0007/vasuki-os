#!/usr/bin/env bash
set -euo pipefail

# Unified minimal appliance installer for Debian 12/13 and Ubuntu 22.04/24.04.
# Strips unneeded bloat, configures SMB + NFS + AD/Winbind + HTTPS Web GUI,
# and locks the OS so no extra apps or packages can be installed until unlocked.
#
# Usage:
#   sudo bash os-builder/scripts/install-appliance.sh [--no-lock]

SKIP_LOCK="false"
for arg in "$@"; do
  case "${arg}" in
    --no-lock) SKIP_LOCK="true" ;;
    -h|--help)
      echo "Usage: sudo bash $0 [--no-lock]"
      exit 0
      ;;
  esac
done

if [ "${EUID}" -ne 0 ]; then
  echo "Please run as root: sudo bash $0" >&2
  exit 1
fi

if [ ! -f /etc/os-release ]; then
  echo "ERROR: Cannot detect OS (/etc/os-release missing)." >&2
  exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
OS_ID="${ID:-unknown}"
OS_VER="${VERSION_ID:-unknown}"
OS_CODENAME="${VERSION_CODENAME:-unknown}"

case "${OS_ID}" in
  vasuki|debian|ubuntu)
    echo "Detected ${PRETTY_NAME:-${OS_ID} ${OS_VER}} (${OS_CODENAME})"
    ;;
  *)
    echo "ERROR: Unsupported OS '${OS_ID}'. Use minimal Vasuki OS, Debian 12/13, or Ubuntu 22.04/24.04." >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
APP_DIR="/opt/sharebox"
STATE_DIR="/var/lib/sharebox"
DATA_ROOT="/srv/shares"

if [ ! -d "${SRC_DIR}/backend" ] || [ ! -d "${SRC_DIR}/web" ]; then
  echo "ERROR: Vasuki source directories (backend/, web/) not found in ${SRC_DIR}." >&2
  echo "Copy the full sharebox-os repository to this VM and run this script again." >&2
  exit 1
fi

# If re-running on an already locked appliance, unlock briefly first
if [ -x /usr/local/sbin/sharebox-lock ]; then
  /usr/local/sbin/sharebox-lock unlock >/dev/null 2>&1 || true
fi

export DEBIAN_FRONTEND=noninteractive

echo "[1/9] Installing minimal file-sharing, AD, and HTTPS packages..."
# Recover cleanly if a previous first-boot run was interrupted mid-dpkg
dpkg --configure -a >/dev/null 2>&1 || true
# Ensure universe component is enabled for packages like rclone on minimal installs
if [ -f /etc/apt/sources.list.d/ubuntu.sources ] && ! grep -q 'universe' /etc/apt/sources.list.d/ubuntu.sources; then
  sed -i 's/^Components: main restricted$/Components: main restricted universe multiverse/' /etc/apt/sources.list.d/ubuntu.sources || true
fi
# Retry apt-get update briefly in case first-boot DHCP/DNS finishes late
for attempt in 1 2 3; do
  if apt-get update -q; then
    break
  fi
  echo "WARN: apt-get update attempt ${attempt}/3 failed — retrying in 5s..."
  sleep 5
done
COMMON_PKGS=(
  acl
  attr
  chrony
  curl
  dnsutils
  e2fsprogs
  krb5-user
  libnss-winbind
  libpam-winbind
  nfs-kernel-server
  nginx
  openssh-server
  openssl
  python3
  python3-venv
  quota
  rclone
  rsync
  samba
  samba-common-bin
  samba-vfs-modules
  targetcli-fb
  vsftpd
  whiptail
  winbind
  xfsprogs
)
if [ "${OS_ID}" = "ubuntu" ] || [ "${OS_ID}" = "vasuki" ]; then
  # Ensure universe isn't required for core packages; keep minimal server footprint
  apt-get install -y --no-install-recommends "${COMMON_PKGS[@]}"
else
  apt-get install -y --no-install-recommends "${COMMON_PKGS[@]}"
fi

# Install versitygw S3-to-POSIX gateway (Apache-2.0, lightweight Go binary)
if [ ! -x /usr/local/bin/versitygw ] && command -v curl >/dev/null 2>&1; then
  ARCH="$(dpkg --print-architecture)"
  case "${ARCH}" in
    amd64) VGW_ARCH="x86_64" ;;
    arm64) VGW_ARCH="arm64" ;;
    *) VGW_ARCH="" ;;
  esac
  if [ -n "${VGW_ARCH}" ]; then
    echo "Installing versitygw S3 gateway (${VGW_ARCH})..."
    VGW_URL="$(curl -fsSL https://api.github.com/repos/versity/versitygw/releases/latest \
      | python3 -c "import sys,json; d=json.load(sys.stdin); print(next((a['browser_download_url'] for a in d.get('assets',[]) if a['name'].lower().endswith('linux_${VGW_ARCH}.tar.gz')), ''))" || true)"
    if [ -n "${VGW_URL}" ]; then
      TMP_VGW="$(mktemp -d)"
      if curl -fsSL "${VGW_URL}" -o "${TMP_VGW}/vgw.tar.gz"; then
        tar -xzf "${TMP_VGW}/vgw.tar.gz" -C "${TMP_VGW}"
        BIN_FOUND="$(find "${TMP_VGW}" -type f -name versitygw | head -n1 || true)"
        if [ -n "${BIN_FOUND}" ]; then
          install -m 0755 "${BIN_FOUND}" /usr/local/bin/versitygw
        fi
      fi
      rm -rf "${TMP_VGW}"
    else
      echo "WARN: Could not resolve versitygw release URL; S3 gateway can be installed later." >&2
    fi
  fi
fi

echo "[2/9] Disabling non-essential background services for VM speed..."
BLOAT_SERVICES=(
  avahi-daemon.service
  bluetooth.service
  cups.service
  cups-browsed.service
  ModemManager.service
  apport.service
  whoopsie.service
  fwupd.service
  multipathd.service
  cloud-init.service
  packagekit.service
)
for svc in "${BLOAT_SERVICES[@]}"; do
  if systemctl list-unit-files "${svc}" >/dev/null 2>&1; then
    systemctl disable --now "${svc}" >/dev/null 2>&1 || true
  fi
done

# On Ubuntu minimal, disable snapd if present to save RAM/CPU and prevent extra app installs
if systemctl list-unit-files snapd.service >/dev/null 2>&1; then
  systemctl disable --now snapd.service snapd.socket snapd.seeded.service >/dev/null 2>&1 || true
fi

echo "[3/9] Applying lightweight VM file-server performance tuning..."
cp "${SRC_DIR}/os-builder/templates/99-sharebox-perf.conf" /etc/sysctl.d/99-sharebox-perf.conf
sysctl --system >/dev/null 2>&1 || true

echo "[4/9] Preparing appliance directories and copying payload..."
mkdir -p "${APP_DIR}" "${STATE_DIR}" "${DATA_ROOT}" /etc/ssl/sharebox /etc/exports.d
rm -rf "${APP_DIR}/backend" "${APP_DIR}/web" "${APP_DIR}/config" "${APP_DIR}/console"
cp -r "${SRC_DIR}/backend" "${SRC_DIR}/web" "${SRC_DIR}/config" "${SRC_DIR}/console" "${APP_DIR}/"
chmod +x "${APP_DIR}/console/sharebox-tui.sh"

install -m 0755 "${SRC_DIR}/os-builder/scripts/sharebox-lock.sh" /usr/local/sbin/sharebox-lock

echo "[5/9] Setting up Python backend virtual environment..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --no-cache-dir --upgrade pip
"${APP_DIR}/venv/bin/pip" install --no-cache-dir -r "${APP_DIR}/backend/requirements.txt"

echo "[6/9] Configuring NSS, Samba base, NFS exports, and HTTPS certificate..."
cp "${SRC_DIR}/os-builder/templates/nsswitch.conf.tmpl" /etc/nsswitch.conf
if [ ! -f /etc/samba/smb.conf.sharebox-orig ] && [ -f /etc/samba/smb.conf ]; then
  cp /etc/samba/smb.conf /etc/samba/smb.conf.sharebox-orig
fi
cp "${SRC_DIR}/os-builder/templates/smb.conf.tmpl" /etc/samba/smb.conf
if [ ! -f /etc/exports.d/sharebox.exports ]; then
  echo "# Managed by Vasuki OS Web GUI" > /etc/exports.d/sharebox.exports
fi

if [ ! -f /etc/ssl/sharebox/sharebox.crt ]; then
  FQDN_NOW="$(hostname -f 2>/dev/null || hostname)"
  IP_NOW="$(hostname -I 2>/dev/null | awk '{print $1}')"
  SAN_STR="DNS:${FQDN_NOW}"
  if [ -n "${IP_NOW}" ]; then
    SAN_STR="${SAN_STR},IP:${IP_NOW}"
  fi
  openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
    -keyout /etc/ssl/sharebox/sharebox.key \
    -out /etc/ssl/sharebox/sharebox.crt \
    -subj "/CN=${FQDN_NOW}/O=Vasuki OS" \
    -addext "subjectAltName=${SAN_STR}"
  chmod 600 /etc/ssl/sharebox/sharebox.key
fi

echo "[7/9] Configuring nginx HTTPS reverse proxy (port 80 -> 443)..."
cp "${SRC_DIR}/os-builder/templates/nginx-sharebox.conf" /etc/nginx/sites-available/sharebox
ln -sf /etc/nginx/sites-available/sharebox /etc/nginx/sites-enabled/sharebox
rm -f /etc/nginx/sites-enabled/default
nginx -t

echo "[8/9] Enabling appliance services and tty1 console menu..."
cp "${SRC_DIR}/os-builder/templates/sharebox-api.service" /etc/systemd/system/sharebox-api.service
cp "${SRC_DIR}/os-builder/templates/sharebox-tui.service" /etc/systemd/system/sharebox-tui.service
cp "${SRC_DIR}/os-builder/templates/sharebox-fw.service" /etc/systemd/system/sharebox-fw.service
cp "${SRC_DIR}/os-builder/templates/sharebox-alerts.service" /etc/systemd/system/sharebox-alerts.service
cp "${SRC_DIR}/os-builder/templates/sharebox-alerts.timer" /etc/systemd/system/sharebox-alerts.timer
cp "${SRC_DIR}/os-builder/templates/sharebox-webdav.service" /etc/systemd/system/sharebox-webdav.service
cp "${SRC_DIR}/os-builder/templates/sharebox-s3.service" /etc/systemd/system/sharebox-s3.service
systemctl daemon-reload
systemctl enable nginx sharebox-api chrony smbd nfs-server winbind sharebox-tui sharebox-fw.service sharebox-alerts.timer
# Keep SSH disabled by default (VMware ESXi style — toggle via DCUI <F2> or Web GUI)
systemctl disable --now ssh.service ssh.socket sshd.service >/dev/null 2>&1 || true
systemctl restart nginx chrony nfs-server sharebox-api sharebox-alerts.timer
systemctl disable getty@tty1.service >/dev/null 2>&1 || true
# Lock down extra local TTYs (tty2-tty6) like VMware ESXi DCUI (SSH remains toggleable via Web GUI / F2)
for t in tty2 tty3 tty4 tty5 tty6; do
  systemctl mask "getty@${t}.service" >/dev/null 2>&1 || true
done

# Clean apt caches to keep VM disk lean
apt-get autoremove -y --purge >/dev/null 2>&1 || true
apt-get clean >/dev/null 2>&1 || true

echo "[9/9] Applying Appliance Lock Mode..."
if [ "${SKIP_LOCK}" = "true" ]; then
  /usr/local/sbin/sharebox-lock unlock >/dev/null 2>&1 || true
  LOCK_MSG="UNLOCKED (--no-lock specified)"
else
  /usr/local/sbin/sharebox-lock lock
  LOCK_MSG="LOCKED (no extra apps/packages can be installed until unlocked)"
fi

# Detect whether a second virtual disk exists for File Shares
DISK_COUNT="$(lsblk -dn -b -o NAME,TYPE,SIZE,RM 2>/dev/null | awk '$2=="disk" && $4==0 && $3>=4294967296 {c++} END {print c+0}')"
if [ "${DISK_COUNT}" -le 1 ]; then
  echo '{"needs_data_disk": true, "message": "Only 1 disk detected. Attach a second virtual disk for File Shares and rescan in Storage Manager."}' > "${STATE_DIR}/needs_data_disk.json"
  DISK_NOTICE="ACTION NEEDED: Only 1 disk found — attach a 2nd virtual disk for File Shares!"
else
  rm -f "${STATE_DIR}/needs_data_disk.json"
  DISK_NOTICE="OK: ${DISK_COUNT} disks detected (format data disk in Web GUI → Storage Manager)."
fi

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "--------------------------------------------------------------------"
echo "Vasuki OS installed successfully on ${OS_ID} ${OS_VER}!"
echo "Web GUI   : https://${IP:-<vm-ip>}  (HTTP redirects to HTTPS)"
echo "Default   : admin / admin  (change immediately in Setup Wizard)"
echo "OS Status : ${LOCK_MSG}"
echo "Disks     : ${DISK_NOTICE}"
echo "Unlock    : sudo sharebox-lock unlock --minutes 30"
echo "Re-lock   : sudo sharebox-lock lock"
echo "Console   : tty1 displays the Vasuki appliance menu"
echo "--------------------------------------------------------------------"
