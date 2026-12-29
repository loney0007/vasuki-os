from __future__ import annotations

import shutil
from pathlib import Path
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

from . import enterprise, v3_enterprise, v4_security, v5_protocols, v6_suite
from .auth import change_password, get_admin_info, login_limiter, sessions, verify_credentials
from .config import DATA_ROOT, MODE, SESSION_COOKIE_NAME, SESSION_TTL_SECONDS, WEB_DIR, load_branding
from .samba_helpers import (
    append_audit,
    validate_entry_name,
    validate_mount_point,
    validate_principal,
    validate_relative_subpath,
)
from .schemas import (
    ADJoinRequest,
    ADLeaveRequest,
    ADPrecheckRequest,
    ApplianceLockRequest,
    BackupConfigRequest,
    BrandingUpdateRequest,
    BulkDeleteRequest,
    CSRGenerateRequest,
    ChangePasswordRequest,
    CreateSubfolderRequest,
    DeleteEntryRequest,
    DeleteSnapshotRequest,
    DisconnectSessionRequest,
    DiskFormatMountRequest,
    DiskGrowRequest,
    FTPConfigRequest,
    FirewallConfigRequest,
    FullAlertConfigRequest,
    HTTPSRegenerateRequest,
    HTTPSUploadRequest,
    ISCSICreateRequest,
    InstallSignedCertRequest,
    LoginRequest,
    MoveEntryRequest,
    NetworkConfigRequest,
    RBACConfigRequest,
    RecycleRestoreRequest,
    RenameEntryRequest,
    S3ConfigRequest,
    SFTPConfigRequest,
    SSHToggleRequest,
    ServiceActionRequest,
    SetupCompleteRequest,
    ShareCreateRequest,
    ShareUpdateRequest,
    SubfolderPermissionsRequest,
    SyslogConfigRequest,
    SystemPowerRequest,
    TOTPVerifyRequest,
    WebDAVConfigRequest,
)
from .system_backend import create_backend

app = FastAPI(title="Vasuki OS API", version="5.0.0", docs_url=None, redoc_url=None, openapi_url=None)
backend = create_backend()


# ---------------- Security Middleware (CSRF Origin check) ----------------

@app.middleware("http")
async def csrf_origin_guard(request: Request, call_next):
    if request.method in {"POST", "PUT", "DELETE", "PATCH"} and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        if origin:
            host = request.headers.get("host", "").split(":")[0].lower()
            origin_host = (urlparse(origin).hostname or "").lower()
            if origin_host and host and origin_host != host:
                return JSONResponse(status_code=403, content={"detail": "Cross-origin request blocked."})
    resp = await call_next(request)
    if request.url.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    if peer in {"127.0.0.1", "::1"}:
        forwarded = request.headers.get("x-real-ip", "").strip()
        if forwarded:
            return forwarded
    return peer


def _get_session(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session = sessions.get(token)
    if not session:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return session


def require_auth(request: Request) -> str:
    """Read-only access (allowed for both 'admin' and 'auditor' roles)."""
    return str(_get_session(request)["username"])


def require_admin(request: Request) -> str:
    """Full administrator access (blocks 'auditor' role with 403)."""
    sess = _get_session(request)
    if sess.get("role", "admin") != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required for this action.")
    return str(sess["username"])


def _handle_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc).strip("'\""))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail=str(exc))


# ---------------- Public Branding & Logo ----------------

@app.get("/api/branding")
def api_branding():
    logo = v3_enterprise.get_logo_file()
    return {
        "mode": MODE,
        "branding": load_branding(),
        "logo_url": f"/api/branding/logo?v={int(logo.stat().st_mtime)}" if logo else "",
    }


@app.get("/api/branding/logo")
def api_get_logo():
    logo = v3_enterprise.get_logo_file()
    if not logo:
        raise HTTPException(status_code=404, detail="No custom logo uploaded.")
    headers = {}
    if logo.suffix.lower() == ".svg":
        # Prevent stored XSS if an SVG contains scripts
        headers["Content-Security-Policy"] = "sandbox"
        headers["X-Content-Type-Options"] = "nosniff"
    return FileResponse(str(logo), headers=headers)


@app.post("/api/branding/logo")
async def api_upload_logo(file: UploadFile = File(...), user: str = Depends(require_admin)):
    try:
        data = await file.read(2 * 1024 * 1024 + 1)
        url = v3_enterprise.save_logo_file(file.filename or "logo.png", data)
        append_audit(user, "branding_logo", f"Uploaded custom logo ({file.filename})")
        return {"ok": True, "logo_url": url}
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/branding")
def api_update_branding(req: BrandingUpdateRequest, user: str = Depends(require_admin)):
    try:
        updated = enterprise.save_branding(req.model_dump())
        append_audit(user, "branding_update", f"Updated branding to '{updated['product_name']}' ({updated['accent_color']})")
        return {"ok": True, "branding": updated}
    except Exception as exc:
        raise _handle_error(exc)


# ---------------- Authentication, Sessions & TOTP 2FA ----------------

@app.post("/api/auth/login")
def api_login(req: LoginRequest, request: Request, response: Response):
    ip = _client_ip(request)
    if v6_suite.is_ip_banned(ip):
        raise HTTPException(status_code=403, detail=f"IP {ip} is temporarily banned due to repeated failed logins.")
    rate_key = f"{ip}|{req.username.strip().lower()}"
    retry_after = max(login_limiter.check_blocked(ip), login_limiter.check_blocked(rate_key))
    if retry_after > 0:
        raise HTTPException(status_code=429, detail=f"Too many failed attempts. Try again in {retry_after}s.")
    role = None
    source = "local"
    if verify_credentials(req.username, req.password):
        if v4_security.get_totp_status()["enabled"]:
            if not req.totp_code:
                return JSONResponse(status_code=401, content={"detail": "Enter your 6-digit authenticator code (2FA required).", "totp_required": True})
            if not v4_security.check_totp_or_recovery(req.totp_code):
                login_limiter.record_failure(ip)
                login_limiter.record_failure(rate_key)
                v6_suite.record_autoban_failure(ip)
                append_audit(req.username, "login_2fa_failed", f"Invalid 2FA code from {ip}")
                return JSONResponse(status_code=401, content={"detail": "Invalid authenticator or recovery code.", "totp_required": True})
        role = "admin"
    else:
        local_op_role = v6_suite.authenticate_local_operator(req.username, req.password)
        if local_op_role:
            role = local_op_role
            source = "local_user"
        elif MODE == "live":
            ad_role = v3_enterprise.authenticate_ad_user(req.username, req.password)
            if ad_role:
                role = ad_role
                source = "ad"
    if not role:
        login_limiter.record_failure(ip)
        login_limiter.record_failure(rate_key)
        banned_now = v6_suite.record_autoban_failure(ip)
        append_audit(req.username, "login_failed", f"Failed login from {ip}{' (AUTO-BANNED)' if banned_now else ''}")
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    login_limiter.clear(ip)
    login_limiter.clear(rate_key)
    token = sessions.create(req.username, role=role, source=source)
    is_https = request.headers.get("x-forwarded-proto", "").lower() == "https" or request.url.scheme == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=is_https,
        max_age=SESSION_TTL_SECONDS,
    )
    append_audit(req.username, "login", f"Signed in ({source}/{role}) from {ip}")
    info = get_admin_info() if source == "local" else {"username": req.username, "must_change_password": False}
    info.update({"role": role, "source": source})
    return {"ok": True, "user": info, "mode": MODE}


@app.post("/api/auth/logout")
def api_logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    sessions.delete(token)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"ok": True}


@app.get("/api/auth/me")
def api_me(request: Request):
    sess = _get_session(request)
    info = get_admin_info() if sess.get("source", "local") == "local" else {"username": sess["username"], "must_change_password": False}
    info.update({"role": sess.get("role", "admin"), "source": sess.get("source", "local")})
    logo = v3_enterprise.get_logo_file()
    return {
        "user": info,
        "mode": MODE,
        "branding": load_branding(),
        "logo_url": f"/api/branding/logo?v={int(logo.stat().st_mtime)}" if logo else "",
    }


@app.post("/api/auth/password")
def api_change_password(req: ChangePasswordRequest, user: str = Depends(require_admin)):
    if not change_password(req.current_password, req.new_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    append_audit(user, "password_change", "Updated local admin password")
    return {"ok": True, "user": get_admin_info()}


@app.get("/api/security/totp")
def api_totp_status(user: str = Depends(require_auth)):
    return v4_security.get_totp_status()


@app.post("/api/security/totp/setup")
def api_totp_setup(user: str = Depends(require_admin)):
    try:
        brand = load_branding().get("product_name", "Vasuki OS")
        res = v4_security.begin_totp_setup(account_label="admin", issuer=brand)
        append_audit(user, "totp_setup", "Initiated TOTP 2FA enrollment")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/security/totp/enable")
def api_totp_enable(req: TOTPVerifyRequest, user: str = Depends(require_admin)):
    try:
        res = v4_security.enable_totp(req.code)
        append_audit(user, "totp_enable", "Enabled TOTP 2FA on local admin account")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/security/totp/disable")
def api_totp_disable(user: str = Depends(require_admin)):
    res = v4_security.disable_totp()
    append_audit(user, "totp_disable", "Disabled TOTP 2FA on local admin account")
    return res


# ---------------- Overview & Setup Wizard ----------------

@app.get("/api/overview")
def api_overview(user: str = Depends(require_auth)):
    ov = backend.get_overview()
    if MODE == "live":
        net_info = backend.get_network()
        ov["throughput"] = v3_enterprise.read_nic_throughput_kbps(net_info.get("interface", "eth0"))
    else:
        import random
        ov["throughput"] = {"rx_kbps": round(random.uniform(120, 880), 1), "tx_kbps": round(random.uniform(80, 540), 1)}
    return ov


@app.post("/api/setup")
def api_save_setup(req: SetupCompleteRequest, user: str = Depends(require_admin)):
    return backend.save_setup_state(req.completed, req.step)


# ---------------- Shares, Files, Snapshots & Recycle Bin ----------------

@app.get("/api/shares")
def api_list_shares(user: str = Depends(require_auth)):
    return {"shares": backend.list_shares()}


@app.post("/api/shares", status_code=201)
def api_create_share(req: ShareCreateRequest, user: str = Depends(require_admin)):
    try:
        return backend.create_share(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/shares/{share_name}")
def api_update_share(share_name: str, req: ShareUpdateRequest, user: str = Depends(require_admin)):
    try:
        return backend.update_share(share_name, req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/shares/{share_name}")
def api_delete_share(
    share_name: str,
    remove_files: bool = Query(default=False),
    user: str = Depends(require_admin),
):
    try:
        return backend.delete_share(share_name, remove_files=remove_files, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/folders")
def api_list_subfolders(
    share_name: str,
    path: str = Query(default=""),
    show_hidden: bool = Query(default=False),
    user: str = Depends(require_auth),
):
    try:
        return backend.list_subfolders(share_name, path, show_hidden=show_hidden)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/folders", status_code=201)
def api_create_subfolder(share_name: str, req: CreateSubfolderRequest, user: str = Depends(require_admin)):
    try:
        return backend.create_subfolder(share_name, req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/folders/rename")
def api_rename_entry(share_name: str, req: RenameEntryRequest, user: str = Depends(require_admin)):
    try:
        return backend.rename_entry(share_name, req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/folders/delete")
def api_delete_entry(share_name: str, req: DeleteEntryRequest, user: str = Depends(require_admin)):
    try:
        return backend.delete_entry(share_name, req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/files/bulk-delete")
def api_bulk_delete(share_name: str, req: BulkDeleteRequest, user: str = Depends(require_admin)):
    deleted = 0
    for rel in req.paths:
        try:
            backend.delete_entry(share_name, DeleteEntryRequest(relative_path=rel), actor=user)
            deleted += 1
        except Exception:
            pass
    return {"ok": True, "deleted": deleted}


@app.post("/api/shares/{share_name}/files/move")
def api_move_entry(share_name: str, req: MoveEntryRequest, user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"ok": True}
        base = backend._share_path(share_name).resolve()
        src_rel = validate_relative_subpath(req.relative_path)
        dst_rel = validate_relative_subpath(req.dest_dir)
        if not src_rel:
            raise ValueError("Source path is required.")
        raw_src = base / src_rel
        if raw_src.is_symlink():
            raise ValueError("Refusing to move symbolic link.")
        src = validate_mount_point(str(raw_src), base)
        dest_dir = validate_mount_point(str(base / dst_rel) if dst_rel else str(base), base)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dst = validate_mount_point(str(dest_dir / validate_entry_name(src.name)), base)
        if dst.exists():
            raise ValueError(f"'{src.name}' already exists in destination.")
        if req.copy_only:
            if src.is_dir():
                shutil.copytree(src, dst, symlinks=True)
            else:
                shutil.copy2(src, dst)
        else:
            shutil.move(str(src), str(dst))
        append_audit(user, "entry_copy" if req.copy_only else "entry_move", f"{share_name}/{src_rel} -> /{dst_rel}")
        return {"ok": True}
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/files/download")
def api_download_file(
    share_name: str,
    path: str = Query(min_length=1),
    user: str = Depends(require_auth),
):
    try:
        target = backend.resolve_download_path(share_name, path)
        return FileResponse(path=str(target), filename=target.name, media_type="application/octet-stream")
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/files/preview")
def api_preview_file(
    share_name: str,
    path: str = Query(min_length=1),
    user: str = Depends(require_auth),
):
    try:
        target = backend.resolve_download_path(share_name, path)
        ext = target.suffix.lower()
        if ext in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf"}:
            return FileResponse(
                path=str(target),
                headers={"Content-Security-Policy": "sandbox", "X-Content-Type-Options": "nosniff"},
            )
        if ext in {".txt", ".md", ".log", ".json", ".csv", ".yaml", ".yml", ".ini", ".conf", ".ts", ".js", ".css", ".py", ".sh", ".html", ".xml"}:
            text = target.read_text(encoding="utf-8", errors="replace")[:65536]
            return {"kind": "text", "name": target.name, "content": text, "truncated": target.stat().st_size > 65536}
        raise ValueError("Inline preview is supported for text, code, images, and PDFs.")
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/folders/zip")
def api_download_folder_zip(
    share_name: str,
    path: str = Query(default=""),
    user: str = Depends(require_auth),
):
    try:
        if MODE == "mock":
            raise ValueError("Folder ZIP download is available on live Debian/Ubuntu appliances.")
        base = backend._share_path(share_name).resolve()
        rel = validate_relative_subpath(path)
        target = validate_mount_point(str(base / rel) if rel else str(base), base)
        if target.is_symlink():
            raise ValueError("Refusing to zip symbolic link.")
        zip_path = v3_enterprise.build_folder_zip(target)
        dl_name = f"{(rel.split('/')[-1] if rel else share_name) or share_name}.zip"
        return FileResponse(
            path=str(zip_path),
            filename=dl_name,
            media_type="application/zip",
            background=BackgroundTask(lambda p: p.unlink(missing_ok=True), zip_path),
        )
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/files/upload")
def api_upload_file(
    share_name: str,
    path: str = Form(default=""),
    file: UploadFile = File(...),
    user: str = Depends(require_admin),
):
    try:
        return backend.save_uploaded_file(share_name, path, file.filename or "upload.bin", file.file, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/shares/{share_name}/folders/permissions")
def api_set_subfolder_permissions(share_name: str, req: SubfolderPermissionsRequest, user: str = Depends(require_admin)):
    try:
        return backend.set_subfolder_permissions(share_name, req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/recycle")
def api_list_recycle(share_name: str, user: str = Depends(require_auth)):
    try:
        if MODE == "mock":
            return {"items": [{"bin_path": "old_report.xlsx", "name": "old_report.xlsx", "size_bytes": 42180, "deleted_at": "2026-12-27 16:40"}]}
        base = backend._share_path(share_name)
        return {"items": enterprise.list_recycle_items(base)}
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/recycle/restore")
def api_restore_recycle(share_name: str, req: RecycleRestoreRequest, user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"restored_to": req.bin_path}
        base = backend._share_path(share_name)
        res = enterprise.restore_recycle_item(base, req.bin_path)
        append_audit(user, "recycle_restore", f"Restored '{req.bin_path}' in '{share_name}' -> '{res['restored_to']}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/recycle/empty")
def api_empty_recycle(share_name: str, user: str = Depends(require_admin)):
    try:
        return backend.empty_recycle_bin(share_name, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/snapshots")
def api_list_snapshots(share_name: str, user: str = Depends(require_auth)):
    if MODE == "mock":
        snaps = [{"name": "@GMT-2026.12.28-01.30.00", "created_at": "2026-12-28 01:30 UTC"}]
    else:
        try:
            base = backend._share_path(share_name)
            snaps = v4_security.list_share_snapshots(share_name, base)
        except Exception as exc:
            raise _handle_error(exc)
    for s in snaps:
        lk = v6_suite.is_snapshot_worm_locked(share_name, s["name"])
        s["worm_locked"] = bool(lk)
        s["worm_retain_until"] = lk.get("retain_until_iso", "") if lk else ""
    return {"snapshots": snaps}


@app.post("/api/shares/{share_name}/snapshots")
def api_create_snapshot(share_name: str, user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"share": share_name, "snapshot": "@GMT-2026.12.29-04.15.00", "total_snapshots": 2}
        base = backend._share_path(share_name)
        res = v4_security.create_share_snapshot(share_name, base)
        append_audit(user, "snapshot_create", f"Created snapshot {res['snapshot']} for '{share_name}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/shares/{share_name}/snapshots/delete")
def api_delete_snapshot(share_name: str, req: DeleteSnapshotRequest, user: str = Depends(require_admin)):
    try:
        lk = v6_suite.is_snapshot_worm_locked(share_name, req.snapshot)
        if lk:
            raise ValueError(f"Snapshot is WORM-locked (immutable) until {lk['retain_until_iso']}.")
        if MODE == "mock":
            return {"deleted": req.snapshot}
        base = backend._share_path(share_name)
        res = v4_security.delete_share_snapshot(share_name, req.snapshot, base)
        append_audit(user, "snapshot_delete", f"Deleted snapshot {req.snapshot} from '{share_name}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


# ---------------- Active Directory ----------------

@app.get("/api/ad/status")
def api_ad_status(user: str = Depends(require_auth)):
    return backend.get_ad_status()


@app.post("/api/ad/precheck")
def api_ad_precheck(req: ADPrecheckRequest, user: str = Depends(require_auth)):
    try:
        return backend.precheck_ad(req)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/ad/join")
def api_ad_join(req: ADJoinRequest, user: str = Depends(require_admin)):
    try:
        return backend.join_ad(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/ad/leave")
def api_ad_leave(req: ADLeaveRequest, user: str = Depends(require_admin)):
    try:
        return backend.leave_ad(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/ad/principals")
def api_ad_principals(
    q: str = Query(default=""),
    kind: str = Query(default="all", pattern="^(all|user|group)$"),
    include_local: bool = Query(default=True),
    user: str = Depends(require_auth),
):
    ad_items = backend.search_ad_principals(q, kind)
    if include_local:
        return {"items": v6_suite.get_unified_principals(q, kind, ad_items)}
    return {"items": ad_items}


# ---------------- Storage, Network & Services ----------------

@app.get("/api/storage/disks")
def api_list_disks(user: str = Depends(require_auth)):
    return {"disks": backend.list_disks()}


@app.post("/api/storage/disks/format")
def api_format_disk(req: DiskFormatMountRequest, user: str = Depends(require_admin)):
    try:
        return backend.format_and_mount_disk(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/storage/disks/grow")
def api_grow_disk(req: DiskGrowRequest, user: str = Depends(require_admin)):
    try:
        return backend.grow_disk_filesystem(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/storage/disks/rescan")
def api_rescan_disks(user: str = Depends(require_admin)):
    try:
        return {"disks": backend.rescan_disks()}
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/network")
def api_get_network(user: str = Depends(require_auth)):
    return backend.get_network()


@app.put("/api/network")
def api_update_network(req: NetworkConfigRequest, user: str = Depends(require_admin)):
    try:
        return backend.update_network(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/services/action")
def api_service_action(req: ServiceActionRequest, user: str = Depends(require_admin)):
    try:
        return backend.control_service(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


# ---------------- HTTPS / TLS Certificates ----------------

@app.get("/api/https/status")
def api_https_status(user: str = Depends(require_auth)):
    return backend.get_https_status()


@app.post("/api/https/regenerate")
def api_https_regenerate(req: HTTPSRegenerateRequest, user: str = Depends(require_admin)):
    try:
        return backend.regenerate_https_cert(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/https/upload")
def api_https_upload(req: HTTPSUploadRequest, user: str = Depends(require_admin)):
    try:
        return backend.upload_https_cert(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/https/csr")
def api_https_csr(req: CSRGenerateRequest, user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {
                "common_name": req.common_name,
                "san": [f"DNS:{req.common_name}"] + [f"IP:{i}" for i in req.san_ips],
                "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nMOCK-CSR-DATA\n-----END CERTIFICATE REQUEST-----\n",
            }
        res = enterprise.generate_csr(req.common_name, req.organization, req.san_ips)
        append_audit(user, "https_csr", f"Generated AD CA CSR for {req.common_name}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/https/install-signed")
def api_https_install_signed(req: InstallSignedCertRequest, user: str = Depends(require_admin)):
    try:
        if MODE != "mock":
            enterprise.install_pending_signed_cert(req.certificate_pem)
        append_audit(user, "https_cert", "Installed CA-signed certificate matching pending CSR")
        return backend.get_https_status()
    except Exception as exc:
        raise _handle_error(exc)


# ---------------- Sessions, Locks, NFS & Audit ----------------

@app.get("/api/sessions")
def api_get_sessions(user: str = Depends(require_auth)):
    return {"sessions": backend.get_sessions()}


@app.post("/api/sessions/disconnect")
def api_disconnect_session(req: DisconnectSessionRequest, user: str = Depends(require_admin)):
    try:
        return backend.disconnect_session(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/sessions/locks")
def api_get_locks(user: str = Depends(require_auth)):
    if MODE == "mock":
        return {"locks": [{"share_path": "/srv/shares/data01/Finance", "filename": "Q4_Budget.xlsx", "username": "j.patel", "mode": "DENY_WRITE", "access": "0x12019f", "opened_at": "2026-12-28 11:10"}]}
    return {"locks": enterprise.parse_smbstatus_locks()}


@app.get("/api/nfs/status")
def api_nfs_status(user: str = Depends(require_auth)):
    if MODE == "mock":
        return {"exports": ["/srv/shares/data01/CompanyDocs 10.20.30.0/24(ro,sync,root_squash)"], "clients": []}
    return v4_security.get_nfs_status()


# ---------------- Hard Kernel Quotas & Multi-Protocol Services ----------------

@app.get("/api/quotas/status")
def api_quotas_status(user: str = Depends(require_auth)):
    if MODE == "mock":
        return {"mounts": [{"mount_point": "/srv/shares/data01", "device": "/dev/sdb", "fstype": "ext4", "prjquota_active": True, "report": []}]}
    mounts = []
    for d in backend.list_disks():
        if d.get("role") == "data" and d.get("mount_point"):
            mp = Path(d["mount_point"])
            info = v5_protocols.is_prjquota_active(mp)
            info["report"] = v5_protocols.get_quota_report(mp)
            mounts.append(info)
    return {"mounts": mounts}


@app.get("/api/protocols")
def api_get_protocols(user: str = Depends(require_auth)):
    if MODE == "mock":
        return {
            "ftp": {"enabled": False, "status": "stopped", "installed": True, "tls_only": True, "port": 21, "pasv_min": 40000, "pasv_max": 40100},
            "sftp": {"enabled": False, "status": "running", "installed": True, "port": 22, "chroot_root": "/srv/shares", "allowed_group": "domain users"},
            "webdav": {"enabled": False, "status": "stopped", "installed": True, "username": "sharebox", "password_set": False, "url_path": "/webdav/"},
            "s3": {"enabled": False, "status": "stopped", "installed": True, "access_key": "shareboxadmin", "secret_key_set": False, "tls_port": 9443, "data_dir": "/srv/shares/.s3"},
            "iscsi": {"status": "stopped", "installed": True, "targets": []},
        }
    return v5_protocols.get_protocols_status()


@app.put("/api/protocols/ftp")
def api_set_ftp(req: FTPConfigRequest, user: str = Depends(require_admin)):
    try:
        res = v5_protocols.configure_ftp(req.model_dump()) if MODE == "live" else {"enabled": req.enabled, "status": "running" if req.enabled else "stopped"}
        append_audit(user, "proto_ftp", f"FTP/FTPS enabled={req.enabled} tls_only={req.tls_only}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/protocols/sftp")
def api_set_sftp(req: SFTPConfigRequest, user: str = Depends(require_admin)):
    try:
        res = v5_protocols.configure_sftp(req.model_dump()) if MODE == "live" else {"enabled": req.enabled, "allowed_group": req.allowed_group}
        append_audit(user, "proto_sftp", f"SFTP enabled={req.enabled} group={req.allowed_group}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/protocols/webdav")
def api_set_webdav(req: WebDAVConfigRequest, user: str = Depends(require_admin)):
    try:
        res = v5_protocols.configure_webdav(req.model_dump()) if MODE == "live" else {"enabled": req.enabled, "username": req.username}
        append_audit(user, "proto_webdav", f"WebDAV enabled={req.enabled} user={req.username}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/protocols/s3")
def api_set_s3(req: S3ConfigRequest, user: str = Depends(require_admin)):
    try:
        res = v5_protocols.configure_s3(req.model_dump()) if MODE == "live" else {"enabled": req.enabled, "access_key": req.access_key}
        append_audit(user, "proto_s3", f"S3 Object Storage enabled={req.enabled} ak={req.access_key}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/protocols/iscsi", status_code=201)
def api_create_iscsi(req: ISCSICreateRequest, user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"name": req.name, "iqn": req.iqn or f"iqn.2026-12.local.sharebox:{req.name}", "size_gb": req.size_gb, "port": 3260}
        res = v5_protocols.create_iscsi_target(req.model_dump())
        append_audit(user, "iscsi_create", f"Created iSCSI LUN '{res['name']}' ({res['size_gb']} GB) {res['iqn']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/protocols/iscsi/{name}")
def api_delete_iscsi(name: str, remove_image: bool = Query(default=False), user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"deleted": name}
        res = v5_protocols.delete_iscsi_target(name, remove_image=remove_image)
        append_audit(user, "iscsi_delete", f"Deleted iSCSI target '{name}' (remove_image={remove_image})")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/audit/files")
def api_file_audit(limit: int = Query(default=120, ge=1, le=500), user: str = Depends(require_auth)):
    if MODE == "mock":
        return {"events": [
            {"timestamp": "2026-12-28 11:18:10", "user": "kiran", "client_ip": "172.30.14.191", "share": "Finance", "operation": "mkdirat", "status": "ok", "path": "2026-Forecast"},
        ]}
    return {"events": enterprise.read_file_audit_logs(limit=limit)}


@app.get("/api/logs")
def api_logs(limit: int = Query(default=80, ge=1, le=200), user: str = Depends(require_auth)):
    return {"logs": backend.get_logs(limit=limit)}


# ---------------- Alerts, RBAC, Firewall, Syslog, SSH, Updates, Lock, Backup, DR ----------------

@app.get("/api/alerts")
def api_get_alerts(user: str = Depends(require_auth)):
    return v3_enterprise.get_full_alert_config()


@app.put("/api/alerts")
def api_save_alerts(req: FullAlertConfigRequest, user: str = Depends(require_admin)):
    try:
        saved = v3_enterprise.save_full_alert_config(req.model_dump())
        append_audit(user, "alerts_update", f"Updated alerts config (webhook={req.enabled}, smtp={req.smtp_enabled})")
        return saved
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/alerts/test")
def api_test_alert(user: str = Depends(require_admin)):
    cfg = v3_enterprise.get_full_alert_config()
    if MODE == "mock":
        return {"ok": True, "detail": "Mock test alert simulated"}
    results = []
    if cfg.get("webhook_url"):
        ok, detail = enterprise.send_webhook(cfg["webhook_url"], "Vasuki OS Test Alert", "Webhook notifications are working cleanly.")
        results.append(f"Webhook: {'OK' if ok else detail}")
    if cfg.get("smtp_enabled"):
        ok, detail = v3_enterprise.send_smtp_email("Test Alert", "SMTP email alerts from Vasuki OS are working cleanly.")
        results.append(f"SMTP: {'OK' if ok else detail}")
    if not results:
        raise HTTPException(status_code=400, detail="Configure a Webhook URL or enable SMTP first.")
    summary = " | ".join(results)
    append_audit(user, "alerts_test", summary)
    return {"ok": True, "detail": summary}


@app.get("/api/security/rbac")
def api_get_rbac(user: str = Depends(require_auth)):
    return v3_enterprise.get_rbac_config()


@app.put("/api/security/rbac")
def api_save_rbac(req: RBACConfigRequest, user: str = Depends(require_admin)):
    saved = v3_enterprise.save_rbac_config(req.model_dump())
    append_audit(user, "rbac_update", f"Updated RBAC (ad_login={req.ad_login_enabled})")
    return saved


@app.get("/api/security/firewall")
def api_get_firewall(user: str = Depends(require_auth)):
    return v3_enterprise.get_firewall_config()


@app.put("/api/security/firewall")
def api_save_firewall(req: FirewallConfigRequest, user: str = Depends(require_admin)):
    try:
        saved = v3_enterprise.apply_firewall_config(req.model_dump())
        append_audit(user, "firewall_update", f"Updated firewall (enabled={req.enabled})")
        return saved
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/security/syslog")
def api_get_syslog(user: str = Depends(require_auth)):
    return v4_security.get_syslog_config()


@app.put("/api/security/syslog")
def api_save_syslog(req: SyslogConfigRequest, user: str = Depends(require_admin)):
    try:
        saved = v4_security.save_syslog_config(req.model_dump())
        append_audit(user, "syslog_update", f"Updated syslog forwarding (enabled={req.enabled}, {req.protocol}://{req.host}:{req.port})")
        return saved
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/security/ssh")
def api_get_ssh(user: str = Depends(require_auth)):
    if MODE == "mock":
        return {"unit": "ssh", "status": "running", "enabled": True}
    return enterprise.get_ssh_status()


@app.post("/api/security/ssh")
def api_toggle_ssh(req: SSHToggleRequest, user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"unit": "ssh", "status": "running" if req.enabled else "stopped", "enabled": req.enabled}
        res = enterprise.set_ssh_enabled(req.enabled)
        append_audit(user, "ssh_toggle", f"SSH service {'enabled' if req.enabled else 'disabled'}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/updates/status")
def api_updates_status(user: str = Depends(require_auth)):
    if MODE == "mock":
        return {"pending_total": 3, "pending_security": 1, "checked": True}
    return v3_enterprise.get_updates_status()


@app.post("/api/updates/apply")
def api_updates_apply(user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"ok": True, "summary": "Simulated security update complete (re-locked)"}
        res = v3_enterprise.apply_security_updates()
        append_audit(user, "os_update", res.get("summary", "Security updates applied"))
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/appliance/lock")
def api_get_lock_status(user: str = Depends(require_auth)):
    return backend.get_lock_status()


@app.post("/api/appliance/lock")
def api_set_lock_state(req: ApplianceLockRequest, user: str = Depends(require_admin)):
    try:
        return backend.set_lock_state(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/backup")
def api_get_backup(user: str = Depends(require_auth)):
    return v3_enterprise.get_backup_config()


@app.put("/api/backup")
def api_save_backup(req: BackupConfigRequest, user: str = Depends(require_admin)):
    try:
        saved = v3_enterprise.save_backup_config(req.model_dump())
        append_audit(user, "backup_config", f"Updated backup schedule ({req.schedule}, enabled={req.enabled})")
        return saved
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/backup/run")
def api_run_backup(user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"ok": True, "status": "OK (mock)"}
        res = v3_enterprise.run_backup_now()
        append_audit(user, "backup_run", res.get("status", "OK"))
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/dr/export")
def api_dr_export(user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            raise ValueError("Disaster-recovery archive export is available on live Debian/Ubuntu appliances.")
        arc = v4_security.build_dr_archive()
        append_audit(user, "dr_export", "Downloaded full appliance DR archive")
        return FileResponse(
            path=str(arc),
            filename="sharebox-dr-backup.tar.gz",
            media_type="application/gzip",
            background=BackgroundTask(lambda p: p.unlink(missing_ok=True), arc),
        )
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/dr/restore")
async def api_dr_restore(file: UploadFile = File(...), user: str = Depends(require_admin)):
    try:
        if MODE == "mock":
            return {"ok": True, "restored_files": 0}
        data = await file.read(64 * 1024 * 1024 + 1)
        if len(data) > 64 * 1024 * 1024:
            raise ValueError("DR archive exceeds 64 MB limit.")
        res = v4_security.restore_dr_archive(data)
        append_audit(user, "dr_restore", f"Restored {res['restored_files']} file(s) from DR archive")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/diagnostics")
def api_diagnostics(user: str = Depends(require_auth)):
    return backend.run_diagnostics()


@app.post("/api/system/power")
def api_power_action(req: SystemPowerRequest, user: str = Depends(require_admin)):
    try:
        return backend.power_action(req, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/config/export")
def api_export_config(user: str = Depends(require_admin)):
    return JSONResponse(
        content=backend.export_config(),
        headers={"Content-Disposition": 'attachment; filename="sharebox-config.json"'},
    )


@app.post("/api/config/import")
async def api_import_config(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("Invalid configuration JSON.")
        return backend.import_config(payload, actor=user)
    except Exception as exc:
        raise _handle_error(exc)


# =====================================================================
# v6 Enterprise Suite: Local Users/Groups, S3 Keys, Share Links, Search,
# Analytics, Sync, WORM, Advanced Network, SNMP, ACME, Auto-Ban, AV,
# Compliance Reports, Offline Bundles & Prometheus /metrics
# =====================================================================

@app.get("/api/users")
def api_list_local_users(user: str = Depends(require_auth)):
    return {"users": v6_suite.list_local_users(), "groups": v6_suite.list_local_groups()}


@app.post("/api/users", status_code=201)
async def api_create_local_user(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        rec = v6_suite.create_local_user(payload)
        append_audit(user, "local_user_create", f"Created local user '{rec['username']}' (role={rec['gui_role']})")
        return rec
    except Exception as exc:
        raise _handle_error(exc)


@app.put("/api/users/{username}")
async def api_update_local_user(username: str, request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        rec = v6_suite.update_local_user(username, payload)
        append_audit(user, "local_user_update", f"Updated local user '{username}'")
        return rec
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/users/{username}")
def api_delete_local_user(username: str, user: str = Depends(require_admin)):
    try:
        res = v6_suite.delete_local_user(username)
        append_audit(user, "local_user_delete", f"Deleted local user '{username}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/groups")
def api_list_local_groups(user: str = Depends(require_auth)):
    return {"groups": v6_suite.list_local_groups()}


@app.post("/api/groups", status_code=201)
async def api_create_local_group(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        rec = v6_suite.create_local_group(payload.get("name", ""), payload.get("description", ""), payload.get("members", []))
        append_audit(user, "local_group_create", f"Created local group '{rec['name']}'")
        return rec
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/groups/{group_name}")
def api_delete_local_group(group_name: str, user: str = Depends(require_admin)):
    try:
        res = v6_suite.delete_local_group(group_name)
        append_audit(user, "local_group_delete", f"Deleted local group '{group_name}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/password-policy")
def api_get_pw_policy(user: str = Depends(require_auth)):
    return v6_suite.get_password_policy()


@app.put("/api/password-policy")
async def api_save_pw_policy(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        pol = v6_suite.save_password_policy(payload)
        append_audit(user, "password_policy", f"Updated password policy (min_len={pol['min_length']})")
        return pol
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/s3-keys")
def api_list_s3_keys(user: str = Depends(require_auth)):
    return {"keys": v6_suite.list_s3_keys()}


@app.post("/api/s3-keys", status_code=201)
async def api_create_s3_key(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        rec = v6_suite.create_s3_key(payload.get("label", ""), payload.get("bucket_prefix", "*"), payload.get("permission", "rw"))
        append_audit(user, "s3_key_create", f"Created S3 key '{rec['label']}' ({rec['access_key']})")
        return rec
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/s3-keys/{key_id}")
def api_delete_s3_key(key_id: str, user: str = Depends(require_admin)):
    try:
        res = v6_suite.delete_s3_key(key_id)
        append_audit(user, "s3_key_delete", f"Deleted S3 key '{key_id}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/access-inspector")
async def api_access_inspector(request: Request, user: str = Depends(require_auth)):
    try:
        payload = await request.json()
        sname = str(payload.get("share", "")).strip()
        principal = str(payload.get("principal", "")).strip()
        shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
        sh = next((s for s in shares if s.get("name") == sname), None)
        if not sh:
            raise KeyError(f"Share '{sname}' not found.")
        return v6_suite.inspect_effective_access(sh, principal)
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/shares/{share_name}/extras")
def api_get_share_extras(share_name: str, user: str = Depends(require_auth)):
    return v6_suite.get_share_extras(share_name)


@app.put("/api/shares/{share_name}/extras")
async def api_save_share_extras(share_name: str, request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.save_share_extras(share_name, payload)
        append_audit(user, "share_extras", f"Updated advanced policy for '{share_name}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/nfsv4")
def api_get_nfsv4(user: str = Depends(require_auth)):
    return v6_suite.get_nfsv4_config()


@app.put("/api/nfsv4")
async def api_save_nfsv4(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.save_nfsv4_config(payload)
        append_audit(user, "nfsv4_config", f"Updated NFSv4 security={res['security']} domain={res['domain']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/links")
def api_list_links(user: str = Depends(require_auth)):
    return {"links": v6_suite.list_share_links()}


@app.post("/api/links", status_code=201)
async def api_create_link(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.create_share_link(str(payload.get("share_name", "")), str(payload.get("rel_path", "")), payload, user)
        append_audit(user, "share_link_create", f"Created share link for '{res['share_name']}/{res['rel_path']}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/links/{token}")
def api_delete_link(token: str, user: str = Depends(require_admin)):
    try:
        res = v6_suite.delete_share_link(token)
        append_audit(user, "share_link_delete", "Revoked share link")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/public/links/{token}")
def api_public_link_download(token: str, password: str = Query(default="")):
    try:
        rec = v6_suite.validate_public_link(token, password=password, for_download=True)
        if MODE == "mock":
            return JSONResponse({"ok": True, "label": rec["label"], "share": rec["share_name"], "path": rec["rel_path"], "mode": "mock"})
        base = backend._share_path(rec["share_name"])
        target = v6_suite._safe_share_target(base, rec.get("rel_path", ""))
        if not target.exists():
            raise KeyError("Shared file not found.")
        if target.is_file():
            return FileResponse(str(target), filename=target.name)
        return JSONResponse({"ok": True, "label": rec["label"], "directory": True, "entries": sorted(p.name for p in target.iterdir() if not p.name.startswith("."))[:200]})
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/public/links/{token}/upload")
async def api_public_link_upload(token: str, file: UploadFile = File(...), password: str = Form(default="")):
    try:
        rec = v6_suite.validate_public_link(token, password=password, for_download=False)
        if not rec.get("allow_upload"):
            raise PermissionError("Uploads are not permitted on this link.")
        safe_name = validate_entry_name(file.filename or "upload.bin")
        if MODE == "mock":
            return {"ok": True, "uploaded": safe_name}
        base = backend._share_path(rec["share_name"])
        target_dir = v6_suite._safe_share_target(base, rec.get("rel_path", ""))
        target_dir.mkdir(parents=True, exist_ok=True)
        data = await file.read(100 * 1024 * 1024 + 1)
        if len(data) > 100 * 1024 * 1024:
            raise ValueError("File exceeds 100 MB upload limit.")
        (target_dir / safe_name).write_bytes(data)
        return {"ok": True, "uploaded": safe_name}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/search")
def api_search_files(q: str = Query(default=""), share: str = Query(default=""), ext: str = Query(default=""), user: str = Depends(require_auth)):
    shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
    return {"items": v6_suite.search_files(shares, q, share, ext)}


@app.get("/api/analytics/storage")
def api_storage_analytics(share: str = Query(default=""), user: str = Depends(require_auth)):
    shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
    return v6_suite.analyze_storage(shares, share)


@app.get("/api/sync-jobs")
def api_list_sync_jobs(user: str = Depends(require_auth)):
    return {"jobs": v6_suite.list_sync_jobs()}


@app.post("/api/sync-jobs", status_code=201)
async def api_create_sync_job(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        rec = v6_suite.create_sync_job(payload)
        append_audit(user, "sync_job_create", f"Created sync job '{rec['name']}' ({rec['kind']})")
        return rec
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/sync-jobs/{job_id}/run")
def api_run_sync_job(job_id: str, user: str = Depends(require_admin)):
    try:
        shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
        res = v6_suite.run_sync_job_now(job_id, shares)
        append_audit(user, "sync_job_run", f"Ran sync job '{res['name']}': {res['last_status']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.delete("/api/sync-jobs/{job_id}")
def api_delete_sync_job(job_id: str, user: str = Depends(require_admin)):
    try:
        res = v6_suite.delete_sync_job(job_id)
        append_audit(user, "sync_job_delete", f"Deleted sync job '{job_id}'")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/snapshots/worm")
async def api_worm_lock_snapshot(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.lock_snapshot_worm(str(payload.get("share", "")), str(payload.get("snapshot", "")), int(payload.get("retain_days", 7)))
        append_audit(user, "snapshot_worm_lock", f"Locked {res['share']}/{res['snapshot']} until {res['retain_until_iso']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/recycle-policy")
def api_get_recycle_policy(user: str = Depends(require_auth)):
    return v6_suite.get_recycle_policy()


@app.put("/api/recycle-policy")
async def api_save_recycle_policy(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.save_recycle_policy(bool(payload.get("enabled", True)), int(payload.get("retention_days", 30)))
        append_audit(user, "recycle_policy", f"Set recycle auto-purge={res['enabled']} ({res['retention_days']}d)")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/recycle-policy/purge")
def api_purge_recycle_now(user: str = Depends(require_admin)):
    shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
    res = v6_suite.run_recycle_purge_now(shares)
    append_audit(user, "recycle_purge", f"Purged {res['last_removed']} expired recycle-bin item(s)")
    return res


@app.get("/api/network/advanced")
def api_get_adv_network(user: str = Depends(require_auth)):
    return v6_suite.get_advanced_network()


@app.put("/api/network/advanced")
async def api_save_adv_network(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.save_advanced_network(payload)
        append_audit(user, "network_advanced", "Updated VLAN/bonding/static routes/IPv6/MTU config")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/acme")
def api_get_acme(user: str = Depends(require_auth)):
    return v6_suite.get_acme_status()


@app.post("/api/acme/issue")
async def api_issue_acme(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.issue_acme_cert(str(payload.get("domain", "")), str(payload.get("email", "")), bool(payload.get("staging", True)))
        append_audit(user, "acme_issue", f"Let's Encrypt {res['domain']}: {res['last_status']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/snmp")
def api_get_snmp(user: str = Depends(require_auth)):
    return v6_suite.get_snmp_config()


@app.put("/api/snmp")
async def api_save_snmp(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.save_snmp_config(payload)
        append_audit(user, "snmp_config", f"SNMP {res['version']} enabled={res['enabled']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.get("/api/metrics-config")
def api_get_metrics_cfg(user: str = Depends(require_auth)):
    return v6_suite.get_metrics_config()


@app.put("/api/metrics-config")
async def api_save_metrics_cfg(request: Request, user: str = Depends(require_admin)):
    payload = await request.json()
    return v6_suite.save_metrics_config(bool(payload.get("enabled", True)), bool(payload.get("rotate_token", False)))


@app.get("/metrics")
def api_prometheus_metrics(request: Request):
    cfg = v6_suite.get_metrics_config()
    if not cfg.get("enabled"):
        raise HTTPException(status_code=404, detail="Metrics endpoint disabled.")
    auth_hdr = request.headers.get("authorization", "")
    sess = sessions.get(request.cookies.get(SESSION_COOKIE_NAME))
    tok = cfg.get("token", "")
    if not sess and (not tok or auth_hdr != f"Bearer {tok}"):
        raise HTTPException(status_code=401, detail="Metrics require session cookie or Bearer token.")
    ov = backend.get_overview()
    ov_dict = ov.model_dump() if hasattr(ov, "model_dump") else dict(ov)
    text = v6_suite.render_prometheus_metrics(ov_dict, len(backend.list_shares()))
    return Response(content=text, media_type="text/plain; version=0.0.4")


@app.get("/api/security/autoban")
def api_get_autoban(user: str = Depends(require_auth)):
    return v6_suite.get_autoban_state()


@app.put("/api/security/autoban")
async def api_save_autoban(request: Request, user: str = Depends(require_admin)):
    try:
        payload = await request.json()
        res = v6_suite.save_autoban_config(payload)
        append_audit(user, "autoban_config", f"Auto-ban enabled={res['enabled']} max={res['max_attempts']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


@app.post("/api/security/autoban/unban")
async def api_unban_ip(request: Request, user: str = Depends(require_admin)):
    payload = await request.json()
    ip = str(payload.get("ip", "")).strip()
    res = v6_suite.unban_ip(ip)
    append_audit(user, "autoban_unban", f"Unbanned IP {ip}")
    return res


@app.get("/api/security/antivirus")
def api_get_av(user: str = Depends(require_auth)):
    return v6_suite.get_av_status()


@app.put("/api/security/antivirus")
async def api_save_av(request: Request, user: str = Depends(require_admin)):
    payload = await request.json()
    return v6_suite.save_av_config(payload)


@app.post("/api/security/antivirus/scan")
async def api_run_av_scan(request: Request, user: str = Depends(require_admin)):
    payload = await request.json()
    shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
    res = v6_suite.run_av_scan(shares, str(payload.get("share", "")))
    append_audit(user, "av_scan", f"ClamAV scan ({res['share']}): {res['status']}")
    return res


@app.get("/api/compliance/report")
def api_compliance_report(fmt: str = Query(default="csv", pattern="^(csv|json)$"), user: str = Depends(require_auth)):
    shares = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in backend.list_shares()]
    ad_st = backend.get_ad_status()
    ad_dict = ad_st.model_dump() if hasattr(ad_st, "model_dump") else dict(ad_st)
    quotas = v5_protocols.get_quotas_status() if hasattr(v5_protocols, "get_quotas_status") else []
    audit = enterprise.read_file_audit_logs(100) if MODE == "live" else []
    content, media = v6_suite.build_compliance_report(shares, ad_dict, quotas, audit, fmt=fmt)
    ext = "csv" if fmt == "csv" else "json"
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="vasuki-compliance-report.{ext}"'},
    )


@app.get("/api/updates/offline")
def api_list_offline_updates(user: str = Depends(require_auth)):
    return {"applied": v6_suite.list_offline_updates()}


@app.post("/api/updates/offline")
async def api_upload_offline_update(file: UploadFile = File(...), apply: bool = Form(default=False), user: str = Depends(require_admin)):
    try:
        raw = await file.read(100 * 1024 * 1024 + 1)
        res = v6_suite.inspect_or_apply_update_bundle(raw, apply=apply)
        append_audit(user, "offline_update", f"Bundle v{res['version']} applied={res['applied']}")
        return res
    except Exception as exc:
        raise _handle_error(exc)


# ---------------- Static Web GUI (traversal-safe) ----------------

if (WEB_DIR / "css").exists():
    app.mount("/css", StaticFiles(directory=str(WEB_DIR / "css")), name="css")
if (WEB_DIR / "js").exists():
    app.mount("/js", StaticFiles(directory=str(WEB_DIR / "js")), name="js")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found.")
    if full_path:
        web_root = WEB_DIR.resolve()
        candidate = (web_root / full_path).resolve()
        if web_root in candidate.parents and candidate.is_file():
            return FileResponse(candidate)
    return FileResponse(WEB_DIR / "index.html")
