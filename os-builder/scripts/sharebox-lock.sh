#!/usr/bin/env bash
set -euo pipefail

# Vasuki OS Appliance Lock / Unlock Manager
# Prevents installing extra apps/features or modifying appliance files until unlocked.

STATE_DIR="/var/lib/sharebox"
LOCK_FILE="${STATE_DIR}/appliance_lock.json"
APT_HOOK="/etc/apt/apt.conf.d/99sharebox-lock"
APP_PATHS=(
  "/opt/sharebox/backend"
  "/opt/sharebox/web"
  "/opt/sharebox/config"
  "/opt/sharebox/console"
  "/etc/nginx/sites-available/sharebox"
  "/etc/systemd/system/sharebox-api.service"
  "/etc/systemd/system/sharebox-tui.service"
)
PKG_BINS=(
  "/usr/bin/apt"
  "/usr/bin/apt-get"
  "/usr/bin/aptitude"
  "/usr/bin/dpkg"
  "/usr/bin/snap"
)

if [ "${EUID}" -ne 0 ] && [ "${1:-status}" != "status" ]; then
  echo "ERROR: Please run as root (sudo sharebox-lock ${1:-lock})" >&2
  exit 1
fi

mkdir -p "${STATE_DIR}"

has_chattr() {
  command -v chattr >/dev/null 2>&1
}

write_state() {
  local locked="$1"
  local relock_at="$2"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  cat > "${LOCK_FILE}" <<EOF
{
  "locked": ${locked},
  "updated_at": "${ts}",
  "auto_relock_at": "${relock_at}"
}
EOF
  chmod 644 "${LOCK_FILE}"
}

lock_appliance() {
  echo "[Vasuki Lock] Entering LOCKED appliance mode..."

  # Cancel any pending auto-relock timer
  systemctl stop sharebox-relock.timer >/dev/null 2>&1 || true
  rm -f /run/systemd/transient/sharebox-relock.* >/dev/null 2>&1 || true

  # 1. Block APT updates/installs cleanly with an informative hook
  cat > "${APT_HOOK}" <<'EOF'
APT::Update::Pre-Invoke { "echo 'ERROR: Vasuki OS is LOCKED. Package operations are disabled. Run: sudo sharebox-lock unlock' >&2; exit 1"; };
DPkg::Pre-Invoke { "echo 'ERROR: Vasuki OS is LOCKED. Installing or removing apps is disabled. Run: sudo sharebox-lock unlock' >&2; exit 1"; };
EOF
  chmod 644 "${APT_HOOK}"

  # 2. Remove execute bit on package managers (dpkg-query remains usable for read-only status)
  for bin in "${PKG_BINS[@]}"; do
    if [ -e "${bin}" ] && [ ! -L "${bin}" ]; then
      chmod 0644 "${bin}" || true
    fi
  done

  # 3. Mask snapd / unattended-upgrades so nothing installs silently in the background
  for svc in snapd.service snapd.socket unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer; do
    if systemctl list-unit-files "${svc}" >/dev/null 2>&1; then
      systemctl stop "${svc}" >/dev/null 2>&1 || true
      systemctl mask "${svc}" >/dev/null 2>&1 || true
    fi
  done

  # 4. Make APT sources and core appliance files immutable (if filesystem supports chattr)
  if has_chattr; then
    for src in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
      [ -f "${src}" ] && chattr +i "${src}" 2>/dev/null || true
    done
    for p in "${APP_PATHS[@]}"; do
      [ -e "${p}" ] && chattr -R +i "${p}" 2>/dev/null || true
    done
    chattr +i "${APT_HOOK}" 2>/dev/null || true
  fi

  write_state "true" ""
  echo "[Vasuki Lock] Appliance is now LOCKED. No extra packages or apps can be installed."
}

unlock_appliance() {
  local minutes="${1:-0}"
  echo "[Vasuki Lock] Unlocking appliance for maintenance..."

  # 1. Remove immutable flags first
  if has_chattr; then
    [ -e "${APT_HOOK}" ] && chattr -i "${APT_HOOK}" 2>/dev/null || true
    for src in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
      [ -f "${src}" ] && chattr -i "${src}" 2>/dev/null || true
    done
    for p in "${APP_PATHS[@]}"; do
      [ -e "${p}" ] && chattr -R -i "${p}" 2>/dev/null || true
    done
  fi

  # 2. Remove APT hook and restore package manager execute permissions
  rm -f "${APT_HOOK}"
  for bin in "${PKG_BINS[@]}"; do
    if [ -e "${bin}" ] && [ ! -L "${bin}" ]; then
      chmod 0755 "${bin}" || true
    fi
  done

  # 3. Schedule optional auto-relock timer
  local relock_at=""
  systemctl stop sharebox-relock.timer >/dev/null 2>&1 || true
  if [ "${minutes}" -gt 0 ] 2>/dev/null; then
    relock_at="$(date -u -d "+${minutes} minutes" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "")"
    if command -v systemd-run >/dev/null 2>&1; then
      systemd-run --unit=sharebox-relock --on-active="${minutes}m" /usr/local/sbin/sharebox-lock lock >/dev/null 2>&1 || true
      echo "[Vasuki Lock] Auto-relock scheduled in ${minutes} minute(s)."
    fi
  fi

  write_state "false" "${relock_at}"
  echo "[Vasuki Lock] Appliance is UNLOCKED for maintenance. Remember to run: sudo sharebox-lock lock"
}

show_status() {
  if [ -f "${LOCK_FILE}" ]; then
    cat "${LOCK_FILE}"
  else
    echo '{"locked": false, "updated_at": "", "auto_relock_at": ""}'
  fi
}

cmd="${1:-status}"
case "${cmd}" in
  lock)
    lock_appliance
    ;;
  unlock)
    minutes="0"
    if [ "${2:-}" = "--minutes" ] && [ -n "${3:-}" ]; then
      minutes="${3}"
    elif [ -n "${2:-}" ] && [[ "${2}" =~ ^[0-9]+$ ]]; then
      minutes="${2}"
    fi
    unlock_appliance "${minutes}"
    ;;
  status)
    show_status
    ;;
  *)
    echo "Usage: sharebox-lock {lock|unlock [--minutes N]|status}" >&2
    exit 1
    ;;
esac
