#!/usr/bin/env bash
set -euo pipefail

# Builds a bootable Vasuki OS installer ISO (hybrid BIOS + UEFI).
# Uses our branded full-screen Vasuki OS whiptail GUI installer on tty1
# with Subiquity masked and zero Ubuntu branding shown during boot or install.
#
# Run on a Linux host (Ubuntu/Debian) or WSL2 with:
#   sudo apt install -y curl xorriso rsync python3 cpio gzip
#
# Usage:
#   sudo bash os-builder/build-iso.sh [optional-existing-base.iso]

BASE_ISO_ARG="${1:-}"
UBUNTU_SERIES="${UBUNTU_SERIES:-24.04}"
UBUNTU_ISO_URL="${UBUNTU_ISO_URL:-}"
OUT_ISO="vasuki-os-ubuntu-${UBUNTU_SERIES}-amd64.iso"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/vasuki-iso.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

for cmd in curl xorriso rsync python3 cpio gzip; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required tool: $cmd (install with: sudo apt install curl xorriso rsync python3 cpio gzip)" >&2
    exit 1
  fi
done

echo "[1/6] Resolving base system ISO..."
if [ -n "${BASE_ISO_ARG}" ] && [ -f "${BASE_ISO_ARG}" ]; then
  SRC_ISO="${BASE_ISO_ARG}"
  echo "Using provided base ISO: ${SRC_ISO}"
else
  if [ -z "${UBUNTU_ISO_URL}" ]; then
    ISO_FILE="$(curl -fsSL "https://releases.ubuntu.com/${UBUNTU_SERIES}/" \
      | python3 -c "import re,sys; m=sorted(set(re.findall(r'ubuntu-${UBUNTU_SERIES}(?:\.\d+)?-live-server-amd64\.iso', sys.stdin.read()))); print(m[-1] if m else '')")"
    if [ -z "${ISO_FILE}" ]; then
      echo "ERROR: Could not resolve base ISO from releases.ubuntu.com/${UBUNTU_SERIES}/" >&2
      exit 1
    fi
    UBUNTU_ISO_URL="https://releases.ubuntu.com/${UBUNTU_SERIES}/${ISO_FILE}"
  else
    ISO_FILE="$(basename "${UBUNTU_ISO_URL}")"
  fi
  SRC_ISO="${SCRIPT_DIR}/${ISO_FILE}"
  if [ ! -f "${SRC_ISO}" ]; then
    echo "Downloading ${UBUNTU_ISO_URL} ..."
    curl -fL "${UBUNTU_ISO_URL}" -o "${SRC_ISO}"
  fi
fi

echo "[2/6] Extracting base ISO..."
mkdir -p "${WORK_DIR}/iso"
xorriso -osirrox on -indev "${SRC_ISO}" -extract / "${WORK_DIR}/iso" >/dev/null
chmod -R u+w "${WORK_DIR}/iso"

echo "[3/6] Injecting Vasuki OS payload & branded GUI installer..."
rm -rf "${WORK_DIR}/iso/vasuki" "${WORK_DIR}/iso/nocloud"
mkdir -p "${WORK_DIR}/iso/vasuki"
rsync -a \
  --exclude ".local-state" \
  --exclude "__pycache__" \
  --exclude ".venv" \
  --exclude ".git" \
  --exclude "*.iso" \
  --exclude "SHA256SUMS" \
  --exclude "output-vasuki" \
  --exclude "output-sharebox" \
  "${ROOT_DIR}/" "${WORK_DIR}/iso/vasuki/"

chmod +x "${WORK_DIR}/iso/vasuki/os-builder/installer/"*
chmod +x "${WORK_DIR}/iso/vasuki/os-builder/autoinstall/select-install-disk.sh"
chmod +x "${WORK_DIR}/iso/vasuki/os-builder/scripts/"*.sh
chmod +x "${WORK_DIR}/iso/vasuki/console/"*.sh

echo "[4/6] Injecting Vasuki OS hook DIRECTLY into /casper/initrd (guaranteed boot handoff)..."
IRD_WORK="${WORK_DIR}/ird"
mkdir -p "${IRD_WORK}"
if ! command -v unmkinitramfs >/dev/null 2>&1; then
  echo "ERROR: unmkinitramfs (initramfs-tools) is required to patch /casper/initrd." >&2
  exit 1
fi
unmkinitramfs "${WORK_DIR}/iso/casper/initrd" "${IRD_WORK}"
MAIN_DIR="${IRD_WORK}/main"
[ -d "${MAIN_DIR}/scripts/casper-bottom" ] || MAIN_DIR="${IRD_WORK}"

# Put hook + installer script directly inside initrd main segment
cp "${SCRIPT_DIR}/installer/99vasuki_installer" "${MAIN_DIR}/scripts/casper-bottom/99vasuki_installer"
cp "${SCRIPT_DIR}/installer/vasuki-installer.sh" "${MAIN_DIR}/vasuki-installer.sh"
chmod 755 "${MAIN_DIR}/scripts/casper-bottom/99vasuki_installer" "${MAIN_DIR}/vasuki-installer.sh"

ORDER_FILE="${MAIN_DIR}/scripts/casper-bottom/ORDER"
if ! grep -q "99vasuki_installer" "${ORDER_FILE}"; then
  cat >> "${ORDER_FILE}" <<'EOF'
/scripts/casper-bottom/99vasuki_installer "$@"
[ -e /conf/param.conf ] && . /conf/param.conf
EOF
fi

# Repack exact multi-segment initrd (early* uncompressed + main compressed)
NEW_IRD="${WORK_DIR}/initrd.new"
: > "${NEW_IRD}"
for seg in early early2 early3; do
  if [ -d "${IRD_WORK}/${seg}" ]; then
    (cd "${IRD_WORK}/${seg}" && find . -print0 | cpio --null -H newc -o --quiet >> "${NEW_IRD}")
  fi
done
if command -v zstd >/dev/null 2>&1; then
  (cd "${MAIN_DIR}" && find . -print0 | cpio --null -H newc -o --quiet | zstd -q -T0 -3 >> "${NEW_IRD}")
else
  (cd "${MAIN_DIR}" && find . -print0 | cpio --null -H newc -o --quiet | gzip -6 >> "${NEW_IRD}")
fi
mv -f "${NEW_IRD}" "${WORK_DIR}/iso/casper/initrd"
rm -f "${WORK_DIR}/iso/vasuki/vasuki-live-overlay.cpio.gz"

echo "[5/6] Writing branded Vasuki OS GRUB menu (visible startup progress, zero Ubuntu text)..."
cat > "${WORK_DIR}/iso/boot/grub/grub.cfg" <<'EOF'
set timeout=5
set default=0

loadfont unicode
set menu_color_normal=white/blue
set menu_color_highlight=black/light-cyan

menuentry "Install Vasuki OS" {
    set gfxpayload=keep
    linux   /casper/vmlinuz quiet systemd.show_status=true ---
    initrd  /casper/initrd
}

menuentry "Vasuki OS Rescue Console" {
    set gfxpayload=keep
    linux   /casper/vmlinuz vasuki.rescue quiet systemd.show_status=true ---
    initrd  /casper/initrd
}
EOF

echo "[6/6] Rebuilding hybrid BIOS+UEFI bootable ISO: ${OUT_ISO}..."
MBR_OUT="${WORK_DIR}/BOOT-1.img"
EFI_OUT="${WORK_DIR}/BOOT-2.img"
dd if="${SRC_ISO}" bs=1 count=446 of="${MBR_OUT}" status=none

python3 - "${SRC_ISO}" "${EFI_OUT}" <<'PY'
import struct, sys
from pathlib import Path

iso, out_path = sys.argv[1], sys.argv[2]
with open(iso, "rb") as f:
    f.seek(512)
    hdr = f.read(92)
    if hdr[:8] != b"EFI PART":
        raise SystemExit(f"Base ISO does not have a GPT header (got {hdr[:8]!r}).")
    part_lba, _num_parts, part_sz = struct.unpack_from("<QII", hdr, 72)
    f.seek(part_lba * 512 + part_sz)
    entry = f.read(part_sz)
    first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
    total_bytes = (last_lba - first_lba + 1) * 512
    f.seek(first_lba * 512)
    with open(out_path, "wb") as out:
        rem = total_bytes
        while rem > 0:
            chunk = f.read(min(1024 * 1024, rem))
            if not chunk:
                break
            out.write(chunk)
            rem -= len(chunk)
print(f"Extracted EFI partition 2: LBA {first_lba}..{last_lba} ({Path(out_path).stat().st_size} bytes)")
PY

xorriso -as mkisofs \
  -r -V "VASUKI_OS" \
  -o "${ROOT_DIR}/${OUT_ISO}" \
  --grub2-mbr "${MBR_OUT}" \
  --protective-msdos-label \
  -partition_cyl_align off \
  -partition_offset 16 \
  --mbr-force-bootable \
  -append_partition 2 28732ac11ff8d211ba4b00a0c93ec93b "${EFI_OUT}" \
  -appended_part_as_gpt \
  -iso_mbr_part_type a2a0d0ebe5b9334487c068b6b72699c7 \
  -c '/boot.catalog' \
  -b '/boot/grub/i386-pc/eltorito.img' \
  -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info \
  -eltorito-alt-boot \
  -e '--interval:appended_partition_2:::' \
  -no-emul-boot \
  "${WORK_DIR}/iso"

(cd "${ROOT_DIR}" && sha256sum "${OUT_ISO}" > SHA256SUMS)
echo "--------------------------------------------------------------------"
echo "Built   : ${ROOT_DIR}/${OUT_ISO}"
echo "SHA-256 : $(cat "${ROOT_DIR}/SHA256SUMS")"
echo "--------------------------------------------------------------------"
