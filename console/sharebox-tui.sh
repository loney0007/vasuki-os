#!/usr/bin/env bash
# =====================================================================
# Vasuki OS — Direct Console User Interface (DCUI, VMware ESXi style)
# Locked down: NO direct OS shell access on tty1.
# Shows live Hostname, IP address, HTTPS Web GUI URL & active ports.
#   F2 (or 2 / Enter) -> Authenticate -> Network, Password, SSH, Ports
#   F12 (or R)        -> Authenticate -> Reboot / Power Off
# =====================================================================

set -uo pipefail
trap '' INT QUIT TSTP HUP

export TERM="${TERM:-linux}"
export NEWT_COLORS='
root=,black
window=white,black
border=yellow,black
textbox=white,black
button=black,yellow
actbutton=white,blue
listbox=white,black
actlistbox=black,yellow
title=yellow,black
entry=white,blue
label=yellow,black
'

verify_admin_pw() {
  local pw prompt
  prompt="\nEnter the Vasuki OS 'admin' password to unlock console options:"
  if [ ! -f /var/lib/sharebox/admin.json ]; then
    prompt="\nEnter the Vasuki OS 'admin' password (default: admin):"
  fi
  pw=$(whiptail --title " Authentication Required " \
    --passwordbox "${prompt}" \
    10 64 3>&1 1>&2 2>&3) || return 1
  if [ -z "${pw}" ]; then
    return 1
  fi
  # Verify directly against the live Web GUI PBKDF2 admin password store
  if [ -x /opt/sharebox/venv/bin/python ] && [ -f /var/lib/sharebox/admin.json ]; then
    VASUKI_CHECK_PW="${pw}" /opt/sharebox/venv/bin/python - <<'PY' >/dev/null 2>&1
import os, sys
sys.path.insert(0, "/opt/sharebox/backend")
from app.auth import verify_credentials
pw = os.environ.get("VASUKI_CHECK_PW", "")
ok = verify_credentials("admin", pw)
sys.exit(0 if ok else 1)
PY
    return $?
  fi
  # Fallback before first-boot init completes
  [ "${pw}" = "admin" ]
}

get_active_ports() {
  local ports="HTTPS :443"
  systemctl is-active --quiet smbd 2>/dev/null && ports="${ports}  SMB :445"
  systemctl is-active --quiet nfs-server 2>/dev/null && ports="${ports}  NFS :2049"
  systemctl is-active --quiet vsftpd 2>/dev/null && ports="${ports}  FTPS :21"
  (systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null) && ports="${ports}  SSH :22"
  systemctl is-active --quiet sharebox-webdav 2>/dev/null && ports="${ports}  WebDAV :443/webdav"
  systemctl is-active --quiet sharebox-s3 2>/dev/null && ports="${ports}  S3 :9443"
  if [ -f /var/lib/sharebox/iscsi.json ] && grep -q '"iqn"' /var/lib/sharebox/iscsi.json 2>/dev/null; then
    ports="${ports}  iSCSI :3260"
  fi
  echo "${ports}"
}

get_ssh_state() {
  if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null; then
    echo "Enabled (port 22)"
  else
    echo "Disabled"
  fi
}

draw_dcui() {
  local IP FQDN HOST AD_STATE LOCK_STATE SSH_STATE PORTS DATA_MOUNTS DISK_WARN VER
  IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  IP="${IP:-No IP assigned}"
  FQDN="$(hostname -f 2>/dev/null || hostname)"
  HOST="$(hostname)"
  VER="Vasuki OS 1.0 (LTS)"
  if [ -f /etc/os-release ]; then
    local pv
    pv="$(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"')"
    [ -n "${pv}" ] && VER="${pv}"
  fi
  AD_STATE="Not Joined"
  net ads testjoin >/dev/null 2>&1 && AD_STATE="Joined"
  LOCK_STATE="Unlocked"
  if [ -f /var/lib/sharebox/appliance_lock.json ] && grep -q '"locked": true' /var/lib/sharebox/appliance_lock.json 2>/dev/null; then
    LOCK_STATE="LOCKED"
  fi
  SSH_STATE="$(get_ssh_state)"
  PORTS="$(get_active_ports)"
  DATA_MOUNTS="$(findmnt -rn -o TARGET 2>/dev/null | grep -c '^/srv/shares/' || true)"
  DISK_WARN=""
  if [ "${DATA_MOUNTS}" -eq 0 ]; then
    DISK_WARN="[!] Attach a 2nd virtual disk for File Shares (Rescan in Web GUI)"
  fi

  local COLS ROWS
  COLS="$(tput cols 2>/dev/null || echo 80)"
  ROWS="$(tput lines 2>/dev/null || echo 25)"
  [ "${COLS}" -lt 60 ] && COLS=80
  [ "${ROWS}" -lt 20 ] && ROWS=25

  clear
  # Top ESXi-style amber/yellow header band
  printf '\033[1;30;43m%-*s\033[0m\n' "${COLS}" "  ${VER}   |   Enterprise File Server Appliance"
  printf '\033[1;37;44m%-*s\033[0m\n' "${COLS}" "  Direct Console (Locked Mode)   |   OS: ${LOCK_STATE}   |   AD: ${AD_STATE}"
  echo ""
  echo ""
  printf '    \033[1;33mHostname\033[0m         :  \033[1;37m%s\033[0m\n' "${HOST}"
  printf '    \033[1;33mFQDN\033[0m             :  \033[1;37m%s\033[0m\n' "${FQDN}"
  printf '    \033[1;33mIP Address\033[0m       :  \033[1;36m%s\033[0m\n' "${IP}"
  echo ""
  printf '    \033[1;33mWeb GUI URL\033[0m      :  \033[1;32mhttps://%s:443\033[0m\n' "${IP}"
  printf '    \033[1;33mActive Ports\033[0m     :  \033[0;37m%s\033[0m\n' "${PORTS}"
  echo ""
  printf '    \033[1;33mSSH Access\033[0m       :  \033[0;37m%s\033[0m\n' "${SSH_STATE}"
  printf '    \033[1;33mData Volumes\033[0m     :  \033[0;37m%s mounted under /srv/shares/\033[0m\n' "${DATA_MOUNTS}"
  if [ ! -f /var/lib/sharebox/.vasuki_firstboot_done ]; then
    local FB_LINE
    FB_LINE="$(tail -n 1 /var/log/vasuki-firstboot.log 2>/dev/null | cut -c1-62 || true)"
    echo ""
    if systemctl is-active --quiet vasuki-firstboot.service 2>/dev/null; then
      printf '    \033[1;33mSetup Status\033[0m     :  \033[1;36mFirst-boot provisioning IN PROGRESS...\033[0m\n'
      [ -n "${FB_LINE}" ] && printf '    \033[0;37mLast Step\033[0m        :  \033[0;37m%s\033[0m\n' "${FB_LINE}"
    elif getent hosts archive.ubuntu.com >/dev/null 2>&1; then
      printf '    \033[1;31mSetup Status\033[0m     :  \033[1;31mINTERRUPTED (Network/DNS is OK)\033[0m\n'
      [ -n "${FB_LINE}" ] && printf '    \033[0;37mLast Error\033[0m       :  \033[0;37m%s\033[0m\n' "${FB_LINE}"
      printf '    \033[0;37mAction\033[0m           :  \033[1;37mPress <F2> -> Restart Mgmt Network to retry\033[0m\n'
    else
      printf '    \033[1;31mSetup Status\033[0m     :  \033[1;31mPENDING — Network/DNS required to finish setup\033[0m\n'
      printf '    \033[0;37mAction\033[0m           :  \033[1;37mPress <F2> to set IP & DNS; setup resumes automatically\033[0m\n'
    fi
  elif [ -n "${DISK_WARN}" ]; then
    echo ""
    printf '    \033[1;31m%s\033[0m\n' "${DISK_WARN}"
  fi
  echo ""
  printf '    \033[0;37mTo manage shares, Active Directory, quotas, and protocols,\033[0m\n'
  printf '    \033[0;37mopen \033[1;36mhttps://%s\033[0;37m in a web browser.\033[0m\n' "${IP}"

  # Bottom ESXi-style function key bar
  tput cup $((ROWS - 2)) 0 2>/dev/null || true
  printf '\033[0;37;44m%-*s\033[0m\n' "${COLS}" "  Direct OS shell access is disabled on this console."
  printf '\033[1;30;43m%-*s\033[0m' "${COLS}" "  <F2> Customize System / View Ports              <F12> Shut Down / Restart  "
}

configure_network() {
  local IFACE CUR_IP CUR_GW CUR_DNS CUR_HOST NEW_HOST NEW_MODE NEW_IP NEW_GW NEW_DNS NEW_DOM
  IFACE="$(ip -o -4 route show to default 2>/dev/null | awk '{print $5}' | head -n1)"
  IFACE="${IFACE:-$(ip -o link show | awk -F': ' '$2!="lo" && $2!~/^(docker|virbr)/ {print $2; exit}')}"
  IFACE="${IFACE:-eth0}"
  CUR_IP="$(ip -o -4 addr show dev "${IFACE}" 2>/dev/null | awk '{print $4}' | head -n1)"
  CUR_GW="$(ip -o -4 route show to default 2>/dev/null | awk '{print $3}' | head -n1)"
  CUR_DNS="$(resolvectl dns "${IFACE}" 2>/dev/null | awk '{for(i=4;i<=NF;i++) printf $i","}' | sed 's/,$//' || true)"
  CUR_HOST="$(hostname)"

  NEW_HOST=$(whiptail --title " Configure Hostname " --inputbox "\nHostname:" 9 58 "${CUR_HOST}" 3>&1 1>&2 2>&3) || return
  NEW_HOST="${NEW_HOST//[^a-zA-Z0-9-]/}"
  NEW_HOST="${NEW_HOST:-${CUR_HOST}}"

  NEW_MODE=$(whiptail --title " Configure Management Network (${IFACE}) " \
    --menu "\nSelect IPv4 configuration mode:" 12 58 2 \
    "static" "Set static IPv4 address and network configuration" \
    "dhcp" "Use dynamic IPv4 address (DHCP)" 3>&1 1>&2 2>&3) || return

  if [ "${NEW_MODE}" = "static" ]; then
    NEW_IP=$(whiptail --title " Static IPv4 " --inputbox "\nIPv4 Address with CIDR (e.g. 192.168.1.50/24):" 9 60 "${CUR_IP}" 3>&1 1>&2 2>&3) || return
    NEW_GW=$(whiptail --title " Default Gateway " --inputbox "\nDefault Gateway IP:" 9 58 "${CUR_GW}" 3>&1 1>&2 2>&3) || return
    NEW_DNS=$(whiptail --title " DNS Servers " --inputbox "\nDNS Server IP(s), comma-separated:" 9 60 "${CUR_DNS}" 3>&1 1>&2 2>&3) || return
    NEW_DOM=$(whiptail --title " Search Domain " --inputbox "\nDNS Search Domain (optional, e.g. corp.local):" 9 60 "" 3>&1 1>&2 2>&3) || NEW_DOM=""
  fi

  hostnamectl set-hostname "${NEW_HOST}" 2>/dev/null || echo "${NEW_HOST}" > /etc/hostname

  if [ -d /etc/netplan ] && command -v netplan >/dev/null 2>&1; then
    mkdir -p /var/lib/sharebox/netplan-backup
    for f in /etc/netplan/*.yaml /etc/netplan/*.yml; do
      [ -f "$f" ] && [ "$(basename "$f")" != "99-sharebox.yaml" ] && mv "$f" /var/lib/sharebox/netplan-backup/
    done
    if [ "${NEW_MODE}" = "dhcp" ]; then
      cat > /etc/netplan/99-sharebox.yaml <<EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    ${IFACE}:
      dhcp4: true
EOF
    else
      {
        echo "network:"
        echo "  version: 2"
        echo "  renderer: networkd"
        echo "  ethernets:"
        echo "    ${IFACE}:"
        echo "      dhcp4: false"
        echo "      addresses:"
        echo "      - \"${NEW_IP}\""
        [ -n "${NEW_GW}" ] && echo "      routes:" && echo "      - to: \"default\"" && echo "        via: \"${NEW_GW}\""
        if [ -n "${NEW_DNS}" ] || [ -n "${NEW_DOM}" ]; then
          echo "      nameservers:"
          if [ -n "${NEW_DNS}" ]; then
            echo "        addresses:"
            IFS=',' read -ra _dns <<< "${NEW_DNS}"
            for d in "${_dns[@]}"; do
              d="$(echo "$d" | xargs)"
              [ -n "$d" ] && echo "        - ${d}"
            done
          fi
          if [ -n "${NEW_DOM}" ]; then
            echo "        search:"
            echo "        - ${NEW_DOM}"
          fi
        fi
      } > /etc/netplan/99-sharebox.yaml
    fi
    chmod 600 /etc/netplan/99-sharebox.yaml
    netplan apply >/dev/null 2>&1 || true
  fi
  if [ ! -f /var/lib/sharebox/.vasuki_firstboot_done ]; then
    if ! systemctl is-active --quiet vasuki-firstboot.service 2>/dev/null; then
      systemctl start vasuki-firstboot.service --no-block >/dev/null 2>&1 || true
      whiptail --title " Network Updated " --msgbox "\nManagement network updated on ${IFACE}.\nFirst-boot appliance setup has been started automatically." 9 62
    else
      whiptail --title " Network Updated " --msgbox "\nManagement network updated on ${IFACE}.\nFirst-boot setup is already running — please wait." 9 60
    fi
  else
    local DISPLAY_ADDR="${NEW_IP:-DHCP}"
    DISPLAY_ADDR="${DISPLAY_ADDR%%/*}"
    whiptail --title " Network Updated " --msgbox "\nManagement network updated on ${IFACE}.\nAddress: ${DISPLAY_ADDR}" 9 54
  fi
}

change_password_menu() {
  local NEW_PW CONFIRM_PW
  NEW_PW=$(whiptail --title " Change Admin Password " \
    --passwordbox "\nEnter new Vasuki OS Web GUI / Console 'admin' password (min 6 chars):" \
    10 64 3>&1 1>&2 2>&3) || return
  if [ "${#NEW_PW}" -lt 6 ]; then
    whiptail --title " Error " --msgbox "\nPassword must be at least 6 characters." 8 46
    return
  fi
  CONFIRM_PW=$(whiptail --title " Confirm Password " \
    --passwordbox "\nRe-enter the new password to confirm:" \
    9 56 3>&1 1>&2 2>&3) || return
  if [ "${NEW_PW}" != "${CONFIRM_PW}" ]; then
    whiptail --title " Error " --msgbox "\nPasswords do not match." 8 40
    return
  fi
  rm -f /var/lib/sharebox/admin.json
  SHAREBOX_DEFAULT_PASSWORD="${NEW_PW}" /opt/sharebox/venv/bin/python - <<'PY' >/dev/null 2>&1
import sys
sys.path.insert(0, "/opt/sharebox/backend")
from app.auth import _load_or_init_auth
_load_or_init_auth()
PY
  whiptail --title " Password Changed " --msgbox "\nThe 'admin' password has been updated for both the Web GUI and this console." 9 60
}

troubleshooting_menu() {
  while true; do
    local SSH_NOW SSH_ACTION
    SSH_NOW="$(get_ssh_state)"
    if [[ "${SSH_NOW}" == Enabled* ]]; then
      SSH_ACTION="Disable SSH (port 22)"
    else
      SSH_ACTION="Enable SSH (port 22)"
    fi
    local TCHOICE
    TCHOICE=$(whiptail --title " Troubleshooting Options " \
      --menu "\nSSH is currently: ${SSH_NOW}\n\nNote: Direct OS shell access on tty1 is disabled." 13 64 3 \
      "1" "${SSH_ACTION}" \
      "2" "Disable Firewall (Lockout Recovery)" \
      "3" "Back" 3>&1 1>&2 2>&3) || return
    case "${TCHOICE}" in
      1)
        if [[ "${SSH_NOW}" == Enabled* ]]; then
          systemctl disable --now ssh ssh.socket sshd >/dev/null 2>&1 || true
          whiptail --title " SSH Disabled " --msgbox "\nRemote SSH access is now DISABLED." 8 46
        else
          if ! command -v sshd >/dev/null 2>&1; then
            whiptail --title " SSH Not Ready " --msgbox "\nSSH server is installed during first-boot setup.\nPlease wait for Setup Status to complete." 9 58
          else
            systemctl enable --now ssh.socket >/dev/null 2>&1 || true
            systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1 || true
            if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null; then
              whiptail --title " SSH Enabled " --msgbox "\nRemote SSH access is now ENABLED on port 22.\nRemember to disable it after maintenance." 9 52
            else
              whiptail --title " SSH Error " --msgbox "\nFailed to start SSH service. Check logs." 8 48
            fi
          fi
        fi
        ;;
      2)
        nft delete table inet sharebox_fw 2>/dev/null || true
        rm -f /etc/nftables.d/sharebox.nft
        whiptail --title " Firewall Disabled " --msgbox "\nFirewall rules cleared. Re-enable anytime in the Web GUI." 8 58
        ;;
      *) return ;;
    esac
  done
}

customize_menu() {
  while true; do
    local CHOICE
    CHOICE=$(whiptail --title " System Customization " \
      --menu "\nUse arrow keys to select an option:" 16 64 6 \
      "1" "Configure Password" \
      "2" "Configure Management Network" \
      "3" "Restart Management Network" \
      "4" "Troubleshooting Options (SSH / Firewall)" \
      "5" "View Active Services & Ports" \
      "6" "Return to Status Screen" 3>&1 1>&2 2>&3) || return
    case "${CHOICE}" in
      1) change_password_menu ;;
      2) configure_network ;;
      3)
        netplan apply >/dev/null 2>&1 || systemctl restart systemd-networkd >/dev/null 2>&1 || true
        if [ ! -f /var/lib/sharebox/.vasuki_firstboot_done ]; then
          if ! systemctl is-active --quiet vasuki-firstboot.service 2>/dev/null; then
            systemctl start vasuki-firstboot.service --no-block >/dev/null 2>&1 || true
            whiptail --title " Restarted " --msgbox "\nManagement network restarted and first-boot setup started." 8 62
          else
            whiptail --title " Restarted " --msgbox "\nManagement network restarted (setup is already running)." 8 60
          fi
        else
          systemctl restart nginx sharebox-api >/dev/null 2>&1 || true
          whiptail --title " Restarted " --msgbox "\nManagement network and Web GUI restarted." 8 50
        fi
        ;;
      4) troubleshooting_menu ;;
      5)
        local IP PORTS
        IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
        PORTS="$(get_active_ports)"
        whiptail --title " Active Services & Ports " --msgbox \
          "IP Address : ${IP:-none}\nWeb GUI    : https://${IP:-<ip>}:443\nPorts      : ${PORTS}\n\nSMB        : $(systemctl is-active smbd 2>/dev/null || echo stopped)\nNFS        : $(systemctl is-active nfs-server 2>/dev/null || echo stopped)\nWinbind    : $(systemctl is-active winbind 2>/dev/null || echo stopped)\nFTPS       : $(systemctl is-active vsftpd 2>/dev/null || echo stopped)\nSSH/SFTP   : $(get_ssh_state)\nWebDAV     : $(systemctl is-active sharebox-webdav 2>/dev/null || echo stopped)\nS3 Gateway : $(systemctl is-active sharebox-s3 2>/dev/null || echo stopped)" \
          16 66
        ;;
      *) return ;;
    esac
  done
}

power_menu() {
  local PCHOICE
  PCHOICE=$(whiptail --title " Shut Down / Restart " \
    --menu "\nSelect power action for Vasuki OS:" 12 50 3 \
    "1" "Restart Vasuki OS" \
    "2" "Shut Down Vasuki OS" \
    "3" "Cancel" 3>&1 1>&2 2>&3) || return
  case "${PCHOICE}" in
    1) systemctl reboot ;;
    2) systemctl poweroff ;;
    *) return ;;
  esac
}

# ==================== MAIN LOCKED DCUI LOOP ====================
while true; do
  draw_dcui
  KEY=""
  IFS= read -rsn1 -t 10 KEY || true
  if [ "${KEY}" = $'\x1b' ]; then
    SEQ=""
    IFS= read -rsn4 -t 0.15 SEQ || true
    KEY="${KEY}${SEQ}"
  fi
  case "${KEY}" in
    $'\x1bOQ'|$'\x1b[[B'|"2"|$'\n'|$'\r')
      if verify_admin_pw; then
        customize_menu
      else
        whiptail --title " Access Denied " --msgbox "\nInvalid password." 8 34
      fi
      ;;
    $'\x1b[24~'|"r"|"R")
      if verify_admin_pw; then
        power_menu
      else
        whiptail --title " Access Denied " --msgbox "\nInvalid password." 8 34
      fi
      ;;
  esac
done
