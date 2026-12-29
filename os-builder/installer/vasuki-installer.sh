#!/usr/bin/env bash
set -uo pipefail

# =====================================================================
# Vasuki OS — Branded Full-Screen Console GUI Installer (whiptail)
# Zero Ubuntu/Subiquity UI — pure Vasuki OS oceanic-blue theme.
#
# Smart Disk Rules:
#   - 1 disk found   -> installs directly onto that disk and prompts
#                       for a 2nd virtual disk for File Shares after boot.
#   - 2+ disks found -> shows interactive disk picker; leaves all other
#                       disks completely untouched.
# =====================================================================

export TERM="${TERM:-linux}"
export NEWT_COLORS='
root=,blue
window=white,black
border=cyan,black
textbox=white,black
button=black,cyan
actbutton=white,blue
listbox=white,black
actlistbox=black,cyan
actsellistbox=black,cyan
title=brightcyan,black
entry=white,blue
label=brightcyan,black
emptyscale=,black
fullscale=,cyan
'

TITLE=" Vasuki OS Installer "
LOG="/var/log/vasuki-install.log"
CDROM="/cdrom"
TARGET="/target"
mkdir -p "$(dirname "${LOG}")"
# NOTE: Do NOT redirect global FD 2 (stderr) — whiptail 3>&1 1>&2 2>&3 needs FD 2 on /dev/tty!
dmesg -n 1 2>/dev/null || true

# Locate install media if mounted elsewhere (e.g., /run/casper)
if [ ! -d "${CDROM}/casper" ]; then
  for mp in /cdrom /run/live/medium /media/cdrom; do
    if [ -d "${mp}/casper" ]; then CDROM="${mp}"; break; fi
  done
fi

clear
if ! command -v whiptail >/dev/null 2>&1; then
  echo "ERROR: whiptail not available. Dropping to Vasuki Rescue Shell."
  exec /bin/bash
fi

# -------------------- SCREEN 1: WELCOME --------------------
if ! whiptail --title "${TITLE}" --yes-button "Install Vasuki OS" --no-button "Rescue Shell" \
  --yesno "\nWelcome to Vasuki OS — Enterprise File Server Appliance\n\n\
This wizard will install Vasuki OS on this virtual machine.\n\n\
  • Protocols : SMB, NFS, FTP/FTPS, SFTP, WebDAV, iSCSI, S3\n\
  • Security  : HTTPS Web GUI, Active Directory ACLs, Lock Mode\n\
  • Storage   : Hard kernel-enforced quotas (ext4 / XFS prjquota)\n\n\
Select 'Install Vasuki OS' to continue." 15 70; then
  clear
  echo "Vasuki OS Rescue Shell — run 'vasuki-installer.sh' to restart setup."
  exec /bin/bash
fi

# -------------------- SCREEN 2: SMART DISK DETECTION --------------------
mapfile -t DISK_LINES < <(
  lsblk -dn -b -o NAME,TYPE,SIZE,RM,MODEL 2>/dev/null | awk '
    $2=="disk" && $4==0 && $3>=4294967296 {
      sz = sprintf("%.1f GB", $3/1073741824);
      model = "";
      for (i=5; i<=NF; i++) model = model (model==""?"":" ") $i;
      if (model=="") model = "Virtual Disk";
      print "/dev/" $1 "|" sz "|" model
    }' | sort
)

DISK_COUNT="${#DISK_LINES[@]}"
if [ "${DISK_COUNT}" -eq 0 ]; then
  whiptail --title "${TITLE}" --msgbox "\nNo installable disk (>= 4 GB) was found.\n\nAttach a virtual disk to this VM and reboot." 10 60
  exec /bin/bash
fi

TARGET_DISK=""
SINGLE_DISK="false"

if [ "${DISK_COUNT}" -eq 1 ]; then
  IFS='|' read -r TARGET_DISK T_SIZE T_MODEL <<< "${DISK_LINES[0]}"
  SINGLE_DISK="true"
  if ! whiptail --title "${TITLE} — Single Disk Detected" --yes-button "Install Now" --no-button "Cancel" \
    --yesno "\nOnly one virtual disk was detected:\n\n\
  Disk  : ${TARGET_DISK} (${T_SIZE} — ${T_MODEL})\n\n\
Vasuki OS will install directly onto this disk.\n\
After first boot, you will be prompted to attach a SECOND\n\
virtual disk for File Shares.\n\n\
WARNING: All existing data on ${TARGET_DISK} will be erased." 14 68; then
    clear; exec /bin/bash
  fi
else
  MENU_ARGS=()
  FIRST="ON"
  for line in "${DISK_LINES[@]}"; do
    IFS='|' read -r ddev dsz dmod <<< "${line}"
    MENU_ARGS+=("${ddev}" "${dsz}  —  ${dmod}" "${FIRST}")
    FIRST="OFF"
  done
  TARGET_DISK=$(whiptail --title "${TITLE} — Select OS Disk" \
    --radiolist "\nMultiple disks detected (${DISK_COUNT}). No disk has been modified.\n\
Choose which disk to install Vasuki OS on (other disks stay untouched):" \
    16 74 "${DISK_COUNT}" "${MENU_ARGS[@]}" 3>&1 1>&2 2>&3) || { clear; exec /bin/bash; }

  if ! whiptail --title "${TITLE} — Confirm Erase" --yes-button "Erase & Install" --no-button "Back" \
    --yesno "\nConfirm installing Vasuki OS on:\n\n  ${TARGET_DISK}\n\n\
All data on ${TARGET_DISK} ONLY will be erased.\n\
All other attached disks will NOT be touched." 14 66; then
    exec "$0"
  fi
fi

# -------------------- SCREEN 3: SYSTEM SETTINGS --------------------
HOSTNAME=$(whiptail --title "${TITLE} — Hostname" --inputbox "\nEnter appliance hostname:" 9 54 "vasuki" 3>&1 1>&2 2>&3) || exec "$0"
HOSTNAME="${HOSTNAME//[^a-zA-Z0-9-]/}"
HOSTNAME="${HOSTNAME:-vasuki}"

ADMIN_USER=$(whiptail --title "${TITLE} — Console Admin" --inputbox "\nEnter SSH / console admin username:" 9 54 "vasuki" 3>&1 1>&2 2>&3) || exec "$0"
ADMIN_USER="${ADMIN_USER//[^a-zA-Z0-9_-]/}"
ADMIN_USER="${ADMIN_USER:-vasuki}"

ADMIN_PASS=$(whiptail --title "${TITLE} — Console Password" --passwordbox "\nSet password for '${ADMIN_USER}' (min 4 chars):" 9 58 3>&1 1>&2 2>&3) || exec "$0"
if [ "${#ADMIN_PASS}" -lt 4 ]; then
  ADMIN_PASS="vasuki"
  whiptail --title "${TITLE}" --msgbox "\nPassword too short — defaulted to 'vasuki'.\nPlease change it after first login!" 9 56
fi

TIMEZONE=$(whiptail --title "${TITLE} — Timezone" --inputbox "\nEnter timezone (e.g. UTC, Asia/Kolkata, America/New_York):" 9 62 "UTC" 3>&1 1>&2 2>&3) || TIMEZONE="UTC"
TIMEZONE="${TIMEZONE:-UTC}"

NET_MODE=$(whiptail --title "${TITLE} — Network" --menu "\nSelect IPv4 configuration for management interface:" 12 60 2 \
  "dhcp" "Automatic (DHCP — recommended)" \
  "static" "Static IPv4 address" 3>&1 1>&2 2>&3) || NET_MODE="dhcp"

STATIC_IP=""
STATIC_GW=""
STATIC_DNS=""
if [ "${NET_MODE}" = "static" ]; then
  STATIC_IP=$(whiptail --title "${TITLE} — Static IP" --inputbox "\nIPv4 CIDR (e.g. 10.10.12.125/24):" 9 54 "" 3>&1 1>&2 2>&3) || NET_MODE="dhcp"
  if [ -n "${STATIC_IP}" ]; then
    STATIC_GW=$(whiptail --title "${TITLE} — Gateway" --inputbox "\nDefault Gateway IP:" 9 54 "" 3>&1 1>&2 2>&3) || STATIC_GW=""
    STATIC_DNS=$(whiptail --title "${TITLE} — DNS" --inputbox "\nDNS Server IP (use AD DC IP if available):" 9 58 "" 3>&1 1>&2 2>&3) || STATIC_DNS=""
  else
    NET_MODE="dhcp"
  fi
fi

# Determine partition naming (nvme/mmcblk use p1/p2/p3)
PART_PRE=""
case "${TARGET_DISK}" in
  *nvme*|*mmcblk*|*loop*) PART_PRE="p" ;;
esac
P_BIOS="${TARGET_DISK}${PART_PRE}1"
P_EFI="${TARGET_DISK}${PART_PRE}2"
P_ROOT="${TARGET_DISK}${PART_PRE}3"

# -------------------- SCREEN 4: INSTALL WITH PROGRESS GAUGE --------------------
gauge() {
  printf 'XXX\n%s\n\n%s\nXXX\n' "$1" "$2"
}
do_install() {
  gauge 5 "Preparing disk ${TARGET_DISK} (GPT BIOS+UEFI layout)..."
  umount -R "${TARGET}" >/dev/null 2>&1 || true
  wipefs -af "${TARGET_DISK}" >/dev/null 2>&1 || true
  sgdisk --zap-all "${TARGET_DISK}" >/dev/null 2>&1 || true
  sgdisk -n 1:2048:+1M -t 1:ef02 -c 1:"VASUKI_BIOS" "${TARGET_DISK}" >/dev/null
  sgdisk -n 2:0:+512M -t 2:ef00 -c 2:"VASUKI_EFI" "${TARGET_DISK}" >/dev/null
  sgdisk -n 3:0:0 -t 3:8300 -c 3:"VASUKI_ROOT" "${TARGET_DISK}" >/dev/null
  partprobe "${TARGET_DISK}" >/dev/null 2>&1 || true
  udevadm settle >/dev/null 2>&1 || true
  sleep 2

  gauge 18 "Formatting EFI and Vasuki OS system partitions..."
  mkfs.vfat -F32 -n "VASUKI_EFI" "${P_EFI}" >/dev/null
  mkfs.ext4 -F -L "VASUKI_ROOT" "${P_ROOT}" >/dev/null

  mkdir -p "${TARGET}"
  mount "${P_ROOT}" "${TARGET}"
  mkdir -p "${TARGET}/boot/efi"
  mount "${P_EFI}" "${TARGET}/boot/efi"

  gauge 30 "Deploying Vasuki OS base system (offline)..."
  for sq in \
    "${CDROM}/casper/ubuntu-server-minimal.squashfs" \
    "${CDROM}/casper/ubuntu-server-minimal.ubuntu-server.squashfs"; do
    if [ -f "${sq}" ]; then
      TMPM="$(mktemp -d)"
      if mount -t squashfs -o loop,ro "${sq}" "${TMPM}" 2>>"${LOG}"; then
        cp -a "${TMPM}/." "${TARGET}/" 2>>"${LOG}" || true
        umount "${TMPM}" 2>>"${LOG}" || true
      else
        unsquashfs -f -d "${TARGET}" "${sq}" >/dev/null 2>>"${LOG}" || true
      fi
      rmdir "${TMPM}" 2>/dev/null || true
    fi
  done

  # Guarantee core system directories are world-traversable (guards against unsquashfs 0700 quirk)
  chmod 0755 "${TARGET}" 2>/dev/null || true
  for d in usr usr/bin usr/sbin usr/lib etc home var opt srv run media mnt; do
    [ -d "${TARGET}/${d}" ] && [ ! -L "${TARGET}/${d}" ] && chmod 0755 "${TARGET}/${d}" 2>/dev/null || true
  done
  for d in "${TARGET}"/usr/lib/python3*; do
    [ -d "${d}" ] && [ ! -L "${d}" ] && chmod 0755 "${d}" 2>/dev/null || true
  done

  # Copy kernel & modules from live environment so boot kernel always exists offline
  gauge 60 "Installing Linux kernel and hardware drivers..."
  mkdir -p "${TARGET}/boot" "${TARGET}/lib/modules"
  KVER="$(uname -r)"
  if [ -f "${CDROM}/casper/vmlinuz" ]; then
    cp -f "${CDROM}/casper/vmlinuz" "${TARGET}/boot/vmlinuz-${KVER}"
  fi
  if [ -d "/lib/modules/${KVER}" ]; then
    cp -a "/lib/modules/${KVER}" "${TARGET}/lib/modules/"
  fi

  # Also extract kernel/grub packages if generic squashfs exists (contains linux-image/grub files)
  if [ -f "${CDROM}/casper/ubuntu-server-minimal.ubuntu-server.installer.generic.squashfs" ]; then
    TMPG="$(mktemp -d)"
    unsquashfs -f -d "${TMPG}" "${CDROM}/casper/ubuntu-server-minimal.ubuntu-server.installer.generic.squashfs" >/dev/null 2>&1 || true
    cp -an "${TMPG}/lib/modules/." "${TARGET}/lib/modules/" 2>/dev/null || true
    cp -an "${TMPG}/boot/." "${TARGET}/boot/" 2>/dev/null || true
    rm -rf "${TMPG}"
  fi

  gauge 72 "Configuring Vasuki OS identity, users, and network..."
  ROOT_UUID="$(blkid -s UUID -o value "${P_ROOT}")"
  EFI_UUID="$(blkid -s UUID -o value "${P_EFI}")"
  cat > "${TARGET}/etc/fstab" <<EOF
UUID=${ROOT_UUID} / ext4 defaults,noatime 0 1
UUID=${EFI_UUID} /boot/efi vfat umask=0077 0 2
EOF

  echo "${HOSTNAME}" > "${TARGET}/etc/hostname"
  cat > "${TARGET}/etc/hosts" <<EOF
127.0.0.1 localhost
127.0.1.1 ${HOSTNAME}
::1 localhost ip6-localhost ip6-loopback
EOF

  # Configure Netplan cleanly (systemd-networkd uses separate globs, NOT 'en*|eth*')
  IFACE="$(ip -o link show | awk -F': ' '$2!="lo" && $2!~/^(docker|virbr)/ {print $2; exit}')"
  IFACE="${IFACE:-eth0}"
  rm -f "${TARGET}/etc/netplan/"*.yaml "${TARGET}/etc/netplan/"*.yml
  mkdir -p "${TARGET}/etc/netplan"
  if [ "${NET_MODE}" = "static" ] && [ -n "${STATIC_IP}" ]; then
    {
      echo "network:"
      echo "  version: 2"
      echo "  renderer: networkd"
      echo "  ethernets:"
      echo "    ${IFACE}:"
      echo "      dhcp4: false"
      echo "      addresses:"
      echo "      - \"${STATIC_IP}\""
      [ -n "${STATIC_GW}" ] && echo "      routes:" && echo "      - to: \"default\"" && echo "        via: \"${STATIC_GW}\""
      [ -n "${STATIC_DNS}" ] && echo "      nameservers:" && echo "        addresses:" && echo "        - ${STATIC_DNS}"
    } > "${TARGET}/etc/netplan/99-sharebox.yaml"
    chmod 600 "${TARGET}/etc/netplan/99-sharebox.yaml"
  else
    cat > "${TARGET}/etc/netplan/99-sharebox.yaml" <<EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    all-en:
      match:
        name: "en*"
      dhcp4: true
    all-eth:
      match:
        name: "eth*"
      dhcp4: true
EOF
    chmod 600 "${TARGET}/etc/netplan/99-sharebox.yaml"
  fi

  # Remove Ubuntu branding completely (keep ID_LIKE & /etc/debian_version for package compatibility)
  cat > "${TARGET}/etc/os-release" <<'EOF'
PRETTY_NAME="Vasuki OS 1.0 (LTS)"
NAME="Vasuki OS"
VERSION_ID="1.0"
VERSION="1.0 (LTS)"
ID=vasuki
ID_LIKE="ubuntu debian"
VERSION_CODENAME=noble
HOME_URL="https://vasuki-os.local"
EOF
  cp -f "${TARGET}/etc/os-release" "${TARGET}/usr/lib/os-release" 2>/dev/null || true
  cat > "${TARGET}/etc/lsb-release" <<'EOF'
DISTRIB_ID=Vasuki
DISTRIB_RELEASE=1.0
DISTRIB_CODENAME=noble
DISTRIB_DESCRIPTION="Vasuki OS 1.0 (LTS)"
EOF
  echo "Vasuki OS 1.0 (LTS) — \n \l" > "${TARGET}/etc/issue"
  echo "Vasuki OS 1.0 (LTS)" > "${TARGET}/etc/issue.net"
  echo "Welcome to Vasuki OS 1.0 (LTS) — Enterprise File Server Appliance" > "${TARGET}/etc/motd"
  rm -f "${TARGET}/etc/update-motd.d/"* 2>/dev/null || true

  # Bind mounts for chroot setup
  for d in dev dev/pts proc sys run; do
    mkdir -p "${TARGET}/${d}"
    mount --bind "/${d}" "${TARGET}/${d}" 2>/dev/null || true
  done
  cp -f /etc/resolv.conf "${TARGET}/etc/resolv.conf" 2>/dev/null || true

  # Create admin user + password + timezone inside chroot (env-safe, errors logged)
  V_USER="${ADMIN_USER}" V_PASS="${ADMIN_PASS}" V_TZ="${TIMEZONE}" chroot "${TARGET}" /bin/bash -c '
    set -e
    ln -sf "/usr/share/zoneinfo/${V_TZ}" /etc/localtime 2>/dev/null || true
    echo "${V_TZ}" > /etc/timezone
    if ! id -u "${V_USER}" >/dev/null 2>&1; then
      useradd -m -s /bin/bash -G sudo "${V_USER}"
    fi
    printf "%s:%s\n" "${V_USER}" "${V_PASS}" | chpasswd
    chown -R "${V_USER}:${V_USER}" "/home/${V_USER}" 2>/dev/null || true
    su - "${V_USER}" -c true || echo "WARN: login self-check failed for ${V_USER}" >&2
    systemctl disable cloud-init cloud-init-local cloud-config cloud-final >/dev/null 2>&1 || true
    systemctl enable ssh systemd-networkd systemd-resolved >/dev/null 2>&1 || true
  ' >>"${LOG}" 2>&1 || echo "WARN: chroot user/service setup returned non-zero" >&2

  gauge 84 "Installing Vasuki OS bootloader (BIOS & UEFI)..."
  mkdir -p "${TARGET}/etc/default"
  cat > "${TARGET}/etc/default/grub" <<'EOF'
GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_TIMEOUT=2
GRUB_DISTRIBUTOR="Vasuki OS"
GRUB_CMDLINE_LINUX_DEFAULT="quiet"
GRUB_CMDLINE_LINUX=""
EOF

  # Ensure initramfs exists for installed kernel
  chroot "${TARGET}" /bin/bash -c "update-initramfs -c -k all || update-initramfs -u -k all || true" >/dev/null 2>&1

  # Install GRUB for BIOS (i386-pc) — try chroot first, then live host --boot-directory
  if ! chroot "${TARGET}" /bin/bash -c "command -v grub-install >/dev/null && grub-install --target=i386-pc --recheck '${TARGET_DISK}'" >/dev/null 2>&1; then
    grub-install --target=i386-pc --boot-directory="${TARGET}/boot" --recheck "${TARGET_DISK}" >/dev/null 2>&1 || true
  fi
  # Copy/install removable UEFI fallback bootloader so UEFI VMs boot cleanly without efivars
  mkdir -p "${TARGET}/boot/efi/EFI/BOOT"
  if chroot "${TARGET}" /bin/bash -c "command -v grub-install >/dev/null && [ -d /usr/lib/grub/x86_64-efi ]"; then
    chroot "${TARGET}" /bin/bash -c "grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=Vasuki --removable --no-nvram || true" >/dev/null 2>&1
  elif command -v grub-install >/dev/null && [ -d /usr/lib/grub/x86_64-efi ]; then
    grub-install --target=x86_64-efi --boot-directory="${TARGET}/boot" --efi-directory="${TARGET}/boot/efi" --bootloader-id=Vasuki --removable --no-nvram >/dev/null 2>&1 || true
  elif [ -f "${CDROM}/EFI/boot/bootx64.efi" ]; then
    cp -f "${CDROM}/EFI/boot/bootx64.efi" "${TARGET}/boot/efi/EFI/BOOT/BOOTX64.EFI" 2>/dev/null || true
    [ -f "${CDROM}/EFI/boot/grubx64.efi" ] && cp -f "${CDROM}/EFI/boot/grubx64.efi" "${TARGET}/boot/efi/EFI/BOOT/grubx64.efi" 2>/dev/null || true
  fi
  # Generate grub.cfg directly if update-grub isn't in chroot
  if ! chroot "${TARGET}" /bin/bash -c "command -v update-grub >/dev/null && update-grub" >/dev/null 2>&1; then
    KERNEL_FILE="$(ls -1 "${TARGET}/boot"/vmlinuz-* 2>/dev/null | sort -V | tail -n1 || true)"
    INITRD_FILE="$(ls -1 "${TARGET}/boot"/initrd.img-* 2>/dev/null | sort -V | tail -n1 || true)"
    if [ -n "${KERNEL_FILE}" ]; then
      KF="/boot/$(basename "${KERNEL_FILE}")"
      IF=""
      [ -n "${INITRD_FILE}" ] && IF="initrd /boot/$(basename "${INITRD_FILE}")"
      mkdir -p "${TARGET}/boot/grub"
      cat > "${TARGET}/boot/grub/grub.cfg" <<GRUBEOF
set timeout=2
set default=0
menuentry "Vasuki OS" {
    search --no-floppy --fs-uuid --set=root ${ROOT_UUID}
    linux ${KF} root=UUID=${ROOT_UUID} ro quiet loglevel=0
    ${IF}
}
GRUBEOF
    fi
  fi
  # Scrub any accidental 'Ubuntu' title generated in grub.cfg
  sed -i 's/Ubuntu/Vasuki OS/g' "${TARGET}/boot/grub/grub.cfg" 2>/dev/null || true

  # Ensure EFI/BOOT/grub.cfg points to our root UUID
  mkdir -p "${TARGET}/boot/efi/EFI/BOOT"
  cat > "${TARGET}/boot/efi/EFI/BOOT/grub.cfg" <<EOF
search.fs_uuid ${ROOT_UUID} root
set prefix=(\$root)/boot/grub
configfile \$prefix/grub.cfg
EOF

  gauge 92 "Staging Vasuki OS appliance & ESXi-style locked console..."
  mkdir -p "${TARGET}/opt/sharebox-src" "${TARGET}/opt/sharebox/console" "${TARGET}/var/lib/sharebox"
  cp -a "${CDROM}/vasuki/." "${TARGET}/opt/sharebox-src/"
  chmod +x "${TARGET}/opt/sharebox-src/os-builder/scripts/"*.sh "${TARGET}/opt/sharebox-src/console/"*.sh
  # Stage DCUI immediately so even offline first boot shows the locked ESXi-style console (never raw login:)
  cp -f "${TARGET}/opt/sharebox-src/console/sharebox-tui.sh" "${TARGET}/opt/sharebox/console/sharebox-tui.sh"
  chmod 755 "${TARGET}/opt/sharebox/console/sharebox-tui.sh"
  cp -f "${TARGET}/opt/sharebox-src/os-builder/templates/sharebox-tui.service" "${TARGET}/etc/systemd/system/sharebox-tui.service"
  if [ "${SINGLE_DISK}" = "true" ]; then
    echo '{"needs_data_disk": true, "message": "Only 1 disk detected. Attach a second virtual disk for File Shares and rescan in Storage Manager."}' > "${TARGET}/var/lib/sharebox/needs_data_disk.json"
  fi
  cp -f "${TARGET}/opt/sharebox-src/os-builder/templates/vasuki-firstboot.service" "${TARGET}/etc/systemd/system/vasuki-firstboot.service"
  chroot "${TARGET}" /bin/bash -c "
    systemctl enable vasuki-firstboot.service sharebox-tui.service >/dev/null 2>&1 || true
    systemctl disable getty@tty1.service >/dev/null 2>&1 || true
    for t in tty2 tty3 tty4 tty5 tty6; do
      systemctl mask getty@\${t}.service >/dev/null 2>&1 || true
    done
  " >>"${LOG}" 2>&1 || true

  # Also drop clean tty1 message for fallback contexts
  cp -f "${TARGET}/etc/issue" "${TARGET}/etc/issue.vasuki" 2>/dev/null || true

  gauge 97 "Syncing disks and finalizing..."
  # Restore systemd-resolved symlink so DNS works cleanly on first boot
  rm -f "${TARGET}/etc/resolv.conf"
  ln -sf /run/systemd/resolve/stub-resolv.conf "${TARGET}/etc/resolv.conf"
  for d in run sys proc dev/pts dev; do
    umount -l "${TARGET}/${d}" >/dev/null 2>&1 || true
  done
  umount -l "${TARGET}/boot/efi" >/dev/null 2>&1 || true
  umount -l "${TARGET}" >/dev/null 2>&1 || true
  sync
  gauge 100 "Vasuki OS installation complete!"
  sleep 1
}

do_install 2>>"${LOG}" | whiptail --title "${TITLE}" --gauge "\nStarting Vasuki OS installation..." 9 68 0

# -------------------- SCREEN 5: COMPLETE --------------------
EXTRA_MSG=""
if [ "${SINGLE_DISK}" = "true" ]; then
  EXTRA_MSG="\n[!] REMINDER: Only 1 disk was found.\n    Attach a SECOND virtual disk for File Shares before\n    creating shares (rescan in Storage Manager).\n"
fi

whiptail --title "${TITLE} — Complete" --ok-button "Reboot Now" \
  --msgbox "\nVasuki OS has been installed successfully!\n\n\
  Hostname : ${HOSTNAME}\n\
  SSH User : ${ADMIN_USER}\n\
  Disk     : ${TARGET_DISK}\n\
${EXTRA_MSG}\n\
On first boot (with internet connected), Vasuki OS will finish\n\
setting up services, HTTPS, and Appliance Lock Mode automatically.\n\n\
Please remove/disconnect the installation ISO after reboot." 17 70

sync
reboot -f || systemctl reboot
