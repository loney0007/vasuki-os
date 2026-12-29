#!/usr/bin/env python3
"""Periodic alert evaluator (invoked by cron/systemd timer every 15 minutes)."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import enterprise, v3_enterprise, v4_security  # noqa: E402
from app.system_backend import LiveDebianBackend  # noqa: E402

COOLDOWN_SEC = 3600
COOLDOWN_FILE = v3_enterprise.ALERT_STATE_FILE


def main() -> int:
    cfg = v3_enterprise.get_full_alert_config()
    if not cfg.get("enabled") and not cfg.get("smtp_enabled"):
        return 0
    backend = LiveDebianBackend()
    diag = backend.run_diagnostics()
    ov = backend.get_overview()
    issues = []
    for c in diag.get("checks", []):
        if not c.get("ok"):
            issues.append(f"- {c['name']}: {c['detail']}")
    thresh = int(cfg.get("disk_threshold_pct", 85))
    for d in backend.list_disks():
        if d["size_gb"] > 0:
            pct = round((d["used_gb"] / d["size_gb"]) * 100, 1)
            if pct >= thresh:
                issues.append(f"- Disk {d['device']} ({d['mount_point']}): {pct}% used (limit {thresh}%)")
    # Check ransomware canary files and per-share quotas
    meta_shares = backend._meta().get("shares", {})
    for ca in v4_security.check_canaries(meta_shares):
        issues.append(f"- RANSOMWARE ALERT [{ca['share']}]: {ca['issue']}")
    for sh in backend.list_shares():
        q = sh.get("quota") or {}
        if q.get("enabled") and q.get("exceeded"):
            issues.append(f"- Quota exceeded on share '{sh['name']}': {q['used_gb']} / {q['quota_gb']} GB")
    if not issues:
        return 0
    now = time.time()
    prev = {}
    if COOLDOWN_FILE.exists():
        try:
            prev = json.loads(COOLDOWN_FILE.read_text(encoding="utf-8"))
        except Exception:
            prev = {}
    sig = "|".join(sorted(issues))
    if prev.get("sig") == sig and (now - float(prev.get("ts", 0))) < COOLDOWN_SEC:
        return 0
    msg = f"Host: {ov.get('fqdn')} ({ov.get('ip_address')})\n" + "\n".join(issues)
    if cfg.get("enabled") and cfg.get("webhook_url"):
        enterprise.send_webhook(cfg["webhook_url"], "Vasuki OS Alert", msg)
    if cfg.get("smtp_enabled"):
        v3_enterprise.send_smtp_email("Health Alert", msg)
    COOLDOWN_FILE.write_text(json.dumps({"sig": sig, "ts": now}), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
