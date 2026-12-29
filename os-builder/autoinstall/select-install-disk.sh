#!/usr/bin/env bash
set -euo pipefail

# Vasuki OS — Smart Ubuntu 24.04 Subiquity Disk Selection Hook
# Runs in autoinstall `early-commands` BEFORE Subiquity evaluates `storage`.
#
# Rules:
#   - 1 installable disk found  -> install directly (unattended) on that disk
#                                  and mark the VM to prompt for a 2nd File Shares disk.
#   - 2+ installable disks found -> do NOT wipe anything automatically! Force
#                                   Subiquity interactive `storage` picker so the user
#                                   explicitly chooses the OS disk.
#   - 0 disks found              -> fall back to interactive storage safely.

AI_FILE="/autoinstall.yaml"
LOG="/var/log/vasuki-disk-select.log"
mkdir -p "$(dirname "${LOG}")"

# Collect non-removable real block disks >= 4 GiB (excludes loop/ram/cdrom/USB ISO stick)
mapfile -t DISKS < <(
  lsblk -dn -b -o NAME,TYPE,SIZE,RM 2>/dev/null | \
    awk '$2=="disk" && $4==0 && $3>=4294967296 {print "/dev/" $1}' | sort
)

COUNT="${#DISKS[@]}"
echo "[Vasuki OS] Detected ${COUNT} installable disk(s): ${DISKS[*]:-none}" | tee -a "${LOG}"

python3 - "${AI_FILE}" "${COUNT}" "${DISKS[0]:-}" <<'PY' 2>&1 | tee -a "${LOG}"
import sys, yaml
from pathlib import Path

ai_path = Path(sys.argv[1])
count = int(sys.argv[2])
first_disk = sys.argv[3]

if not ai_path.exists():
    print("WARN: /autoinstall.yaml not found — leaving installer defaults.")
    sys.exit(0)

data = yaml.safe_load(ai_path.read_text(encoding="utf-8")) or {}
ai = data.setdefault("autoinstall", {})

if count == 1 and first_disk:
    print(f"[Vasuki OS] Single disk ({first_disk}) — proceeding with direct automatic install.")
    ai["interactive-sections"] = []
    ai["storage"] = {
        "layout": {
            "name": "direct",
            "match": {"path": first_disk},
        }
    }
    Path("/tmp/vasuki-single-disk").write_text(first_disk + "\n", encoding="utf-8")
else:
    print(f"[Vasuki OS] {count} disk(s) detected — switching to interactive disk selection so no disk is wiped automatically.")
    sections = list(ai.get("interactive-sections") or [])
    if "storage" not in sections:
        sections.append("storage")
    ai["interactive-sections"] = sections
    ai.pop("storage", None)
    Path("/tmp/vasuki-single-disk").unlink(missing_ok=True)

ai_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
print("[Vasuki OS] Updated /autoinstall.yaml cleanly.")
PY
