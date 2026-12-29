#!/usr/bin/env bash
set -euo pipefail

# =====================================================================
# Vasuki OS — One-Click Installer
# Installs the full Vasuki OS file-server appliance onto a minimal
# Ubuntu 22.04/24.04 LTS or Debian 12/13 VM.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/loney0007/vasuki-os/main/install.sh | sudo bash
#
# Optional flags:
#   --no-lock       Install without enabling Appliance Lock Mode at the end
#   --ref <branch>  Git branch/tag to download (default: main)
#   --repo <o/r>    GitHub owner/repo (default: loney0007/vasuki-os)
# =====================================================================

REPO="loney0007/vasuki-os"
REF="main"
EXTRA_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --no-lock) EXTRA_ARGS+=("--no-lock"); shift ;;
    --ref) REF="${2:-main}"; shift 2 ;;
    --repo) REPO="${2:-loney0007/vasuki-os}"; shift 2 ;;
    -h|--help)
      echo "Usage: curl -fsSL https://raw.githubusercontent.com/${REPO}/${REF}/install.sh | sudo bash [-s -- --no-lock]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [ "${EUID}" -ne 0 ]; then
  echo "ERROR: Please run as root (pipe to 'sudo bash')." >&2
  exit 1
fi

echo "================================================================"
echo "           Vasuki OS — One-Click Appliance Installer            "
echo "================================================================"
echo "Source : https://github.com/${REPO} (${REF})"
echo ""

# Ensure curl & tar are present
if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  dpkg --configure -a >/dev/null 2>&1 || true
  apt-get update -q
  apt-get install -y --no-install-recommends curl ca-certificates tar
fi

TMP_DIR="$(mktemp -d /tmp/vasuki-install.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TAR_URL="https://github.com/${REPO}/archive/refs/heads/${REF}.tar.gz"
echo "[1/3] Downloading Vasuki OS source (${REPO}@${REF})..."
if ! curl -fsSL "${TAR_URL}" -o "${TMP_DIR}/vasuki.tar.gz"; then
  # Fallback to tag archive URL
  TAG_URL="https://github.com/${REPO}/archive/refs/tags/${REF}.tar.gz"
  curl -fsSL "${TAG_URL}" -o "${TMP_DIR}/vasuki.tar.gz"
fi

echo "[2/3] Extracting payload..."
tar -xzf "${TMP_DIR}/vasuki.tar.gz" -C "${TMP_DIR}"
SRC_DIR="$(find "${TMP_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n1)"
if [ -z "${SRC_DIR}" ] || [ ! -f "${SRC_DIR}/os-builder/scripts/install-appliance.sh" ]; then
  echo "ERROR: Downloaded archive does not contain os-builder/scripts/install-appliance.sh" >&2
  exit 1
fi

chmod +x "${SRC_DIR}/os-builder/scripts/"*.sh "${SRC_DIR}/console/"*.sh "${SRC_DIR}/os-builder/installer/"*.sh 2>/dev/null || true

echo "[3/3] Running Vasuki OS appliance installer..."
bash "${SRC_DIR}/os-builder/scripts/install-appliance.sh" "${EXTRA_ARGS[@]}"
