from __future__ import annotations

import json
import os
import platform
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
WEB_DIR = BASE_DIR / "web"
BRANDING_PATH = BASE_DIR / "config" / "branding.json"
STATE_DIR = Path(os.getenv("SHAREBOX_STATE_DIR", "/var/lib/sharebox" if platform.system() == "Linux" else str(BASE_DIR / ".local-state")))
DATA_ROOT = Path(os.getenv("SHAREBOX_DATA_ROOT", "/srv/shares"))
DEFAULT_MODE = "live" if platform.system() == "Linux" and Path("/etc/debian_version").exists() else "mock"
MODE = os.getenv("SHAREBOX_MODE", DEFAULT_MODE).strip().lower()
if MODE not in {"live", "mock"}:
    MODE = "mock"

AUTH_FILE = STATE_DIR / "admin.json"
SHARES_META_FILE = STATE_DIR / "shares_meta.json"
SETUP_STATE_FILE = STATE_DIR / "setup_state.json"
AUDIT_LOG_FILE = STATE_DIR / "audit.log"

SESSION_COOKIE_NAME = "sharebox_session"
SESSION_TTL_SECONDS = int(os.getenv("SHAREBOX_SESSION_TTL", "28800"))  # 8 hours


def load_branding() -> dict:
    fallback = {
        "product_name": "Vasuki OS",
        "product_subtitle": "Active Directory File Server",
        "vendor": "Vasuki OS Appliance",
        "accent_color": "#0b65c2",
        "accent_hover": "#08509b",
        "default_hostname": "vasuki",
        "support_note": "Managed via Web GUI • SMB • NFS • FTPS • SFTP • WebDAV • iSCSI • S3",
    }
    for path in (BRANDING_PATH, STATE_DIR / "branding.json"):
        try:
            if path.exists():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    fallback.update(data)
        except Exception:
            pass
    return fallback


def ensure_state_dir() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
