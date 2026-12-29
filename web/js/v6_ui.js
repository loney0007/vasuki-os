/* Vasuki OS v6 UI — Users & Groups, Sync & Analytics, Security Center (CSP-safe) */

(function () {
  const v6State = {
    usersSub: "users",
    syncSub: "jobs",
    secSub: "autoban",
  };

  function applyWallpaper(style) {
    const classes = ["wp-ocean", "wp-midnight", "wp-aurora", "wp-slate", "wp-sunset"];
    document.querySelectorAll(".dsm-wallpaper").forEach((el) => {
      classes.forEach((c) => el.classList.remove(c));
      if (style && style !== "ocean") el.classList.add(`wp-${style}`);
    });
  }
  window.applyVasukiWallpaper = applyWallpaper;

  // Apply persisted wallpaper on load
  api("/api/branding").then((info) => {
    if (info?.branding?.wallpaper_style) applyWallpaper(info.branding.wallpaper_style);
    if (info?.branding?.default_theme === "dark" && localStorage.getItem("sharebox_dark") === null) {
      document.body.classList.add("dark");
    }
  }).catch(() => {});

  function subnav(items, active, cls) {
    return `<div class="subtab-bar" style="margin-bottom:16px;">${items.map(([id, label]) =>
      `<button class="subtab ${active === id ? "active" : ""}" data-${cls}="${id}">${esc(label)}</button>`
    ).join("")}</div>`;
  }

  // =====================================================================
  // 1. USERS & GROUPS
  // =====================================================================
  window.renderUsersTab = async function () {
    const root = document.getElementById("tab-users");
    if (!root) return;
    root.innerHTML = `<div class="card"><div class="card-body">Loading Users &amp; Groups…</div></div>`;
    const [ug, pwPol, sharesRes] = await Promise.all([
      api("/api/users"),
      api("/api/password-policy"),
      api("/api/shares").catch(() => ({ shares: [] })),
    ]);
    const users = ug.users || [];
    const groups = ug.groups || [];
    const shares = sharesRes.shares || [];

    const nav = subnav([
      ["users", `Local Users (${users.length})`],
      ["groups", `Local Groups (${groups.length})`],
      ["policy", "Password Policy"],
      ["inspector", "Access Inspector"],
    ], v6State.usersSub, "usub");

    let body = "";
    if (v6State.usersSub === "users") {
      body = `
        <div class="card">
          <div class="card-header"><span>Local File-Sharing &amp; Operator Users</span>
            <button class="btn btn-sm btn-primary" id="v6-add-user">+ Create User</button>
          </div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Username</th><th>Groups</th><th>Quota</th><th>Home</th><th>Web GUI Role</th><th>Status</th><th class="num">Actions</th></tr></thead>
            <tbody>${users.length === 0 ? `<tr><td colspan="7" class="empty-state">No local users yet. Create one for standalone (non-AD) file sharing or operator access.</td></tr>` :
              users.map((u) => `<tr>
                <td><strong>${esc(u.username)}</strong><div class="muted" style="font-size:11px;">${esc(u.full_name || "")}</div></td>
                <td>${esc((u.groups || []).join(", ") || "—")}</td>
                <td>${u.quota_gb > 0 ? `${u.quota_gb} GB` : "Unlimited"}</td>
                <td>${u.home_enabled ? "Enabled" : "Off"}</td>
                <td><span class="status-pill ${u.gui_role === "none" ? "pill-muted" : "pill-info"}">${esc(u.gui_role.toUpperCase())}</span></td>
                <td><span class="status-pill ${u.enabled ? "pill-ok" : "pill-warn"}">${u.enabled ? "Active" : "Disabled"}</span></td>
                <td class="num">
                  <button class="btn btn-xs btn-secondary" data-u-toggle="${esc(u.username)}" data-u-en="${u.enabled ? "0" : "1"}">${u.enabled ? "Disable" : "Enable"}</button>
                  <button class="btn btn-xs btn-secondary" data-u-pw="${esc(u.username)}">Password</button>
                  <button class="btn btn-xs btn-danger" data-u-del="${esc(u.username)}">Delete</button>
                </td>
              </tr>`).join("")}
            </tbody>
          </table></div>
        </div>`;
    } else if (v6State.usersSub === "groups") {
      body = `
        <div class="card">
          <div class="card-header"><span>Local Groups</span></div>
          <form id="v6-grp-form" class="form-row" style="padding:14px 16px 6px;align-items:flex-end;">
            <div class="field"><label>Group Name</label><input id="v6-grp-name" type="text" placeholder="e.g. contractors" required /></div>
            <div class="field"><label>Description</label><input id="v6-grp-desc" type="text" placeholder="External team" /></div>
            <div class="field"><label>Members (comma-separated)</label><input id="v6-grp-mem" type="text" placeholder="alice,bob" /></div>
            <button type="submit" class="btn btn-primary btn-sm" style="margin-bottom:14px;">+ Add Group</button>
          </form>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Group</th><th>Description</th><th>Members</th><th class="num">Action</th></tr></thead>
            <tbody>${groups.length === 0 ? `<tr><td colspan="4" class="empty-state">No local groups created yet.</td></tr>` :
              groups.map((g) => `<tr><td><strong>${esc(g.name)}</strong></td><td>${esc(g.description || "—")}</td><td>${esc((g.members || []).join(", ") || "—")}</td><td class="num"><button class="btn btn-xs btn-danger" data-g-del="${esc(g.name)}">Delete</button></td></tr>`).join("")}
            </tbody>
          </table></div>
        </div>`;
    } else if (v6State.usersSub === "policy") {
      body = `
        <div class="card"><div class="card-header"><span>Local Password &amp; Lockout Policy</span></div>
        <form id="v6-pw-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Minimum Length</label><input id="pp-len" type="number" min="4" max="64" value="${pwPol.min_length}" /></div>
            <div class="field"><label>Max Age (days, 0 = never)</label><input id="pp-age" type="number" min="0" max="3650" value="${pwPol.max_age_days}" /></div>
            <div class="field"><label>Lockout Threshold</label><input id="pp-thr" type="number" min="3" max="50" value="${pwPol.lockout_threshold}" /></div>
            <div class="field"><label>Lockout Minutes</label><input id="pp-min" type="number" min="1" max="1440" value="${pwPol.lockout_minutes}" /></div>
          </div>
          <label class="checkbox-row"><input id="pp-up" type="checkbox" ${pwPol.require_upper ? "checked" : ""} /><span>Require uppercase letter</span></label>
          <label class="checkbox-row"><input id="pp-num" type="checkbox" ${pwPol.require_number ? "checked" : ""} /><span>Require number</span></label>
          <label class="checkbox-row"><input id="pp-sym" type="checkbox" ${pwPol.require_symbol ? "checked" : ""} /><span>Require special symbol</span></label>
          <button class="btn btn-primary btn-sm" type="submit" style="margin-top:8px;">Save Password Policy</button>
        </form></div>`;
    } else if (v6State.usersSub === "inspector") {
      body = `
        <div class="card"><div class="card-header"><span>Effective Permissions — Access Inspector</span></div>
        <div class="card-body">
          <form id="v6-insp-form" class="form-row" style="align-items:flex-end;">
            <div class="field"><label>Share</label><select id="insp-share">${shares.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}</option>`).join("")}</select></div>
            <div class="field"><label>Username (Local or AD)</label><input id="insp-user" type="text" placeholder="alice or domain\\jdoe" required /></div>
            <button class="btn btn-primary btn-sm" type="submit" style="margin-bottom:14px;">Inspect Access</button>
          </form>
          <div id="insp-result"></div>
        </div></div>`;
    }

    root.innerHTML = `<div class="page-head"><div><h2>Users &amp; Groups</h2><p>Manage local file-sharing accounts, groups, quotas, operator roles, and effective ACLs alongside Active Directory.</p></div></div>${nav}${body}`;

    root.querySelectorAll("[data-usub]").forEach((b) => (b.onclick = () => { v6State.usersSub = b.dataset.usub; window.renderUsersTab(); }));

    const addBtn = root.querySelector("#v6-add-user");
    if (addBtn) addBtn.onclick = () => {
      openModal(`
        <div class="modal-header"><h3>Create Local User</h3><button class="modal-close" data-close-modal>&times;</button></div>
        <form id="v6-create-u-form"><div class="modal-body">
          <div class="form-row">
            <div class="field"><label>Username</label><input id="cu-user" type="text" placeholder="alice" required /></div>
            <div class="field"><label>Full Name</label><input id="cu-name" type="text" placeholder="Alice Smith" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>Password</label><input id="cu-pw" type="password" required /></div>
            <div class="field"><label>Per-User Quota (GB, 0=unlimited)</label><input id="cu-q" type="number" step="0.5" min="0" value="0" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>Groups (comma-separated)</label><input id="cu-grp" type="text" placeholder="staff, accounting" /></div>
            <div class="field"><label>Web GUI Role</label><select id="cu-role"><option value="none">File Share Only (no Web GUI)</option><option value="auditor">Read-Only Auditor</option><option value="admin">Appliance Admin</option></select></div>
          </div>
          <label class="checkbox-row"><input id="cu-home" type="checkbox" /><span>Create private home folder (\\\\vasuki\\home)</span></label>
          <label class="checkbox-row"><input id="cu-sftp" type="checkbox" /><span>Allow SFTP access</span></label>
        </div><div class="modal-footer"><button type="button" class="btn btn-secondary" data-close-modal>Cancel</button><button type="submit" class="btn btn-primary">Create User</button></div></form>
      `, { wide: true });
      document.getElementById("v6-create-u-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          await api("/api/users", {
            method: "POST",
            body: {
              username: document.getElementById("cu-user").value.trim(),
              full_name: document.getElementById("cu-name").value.trim(),
              password: document.getElementById("cu-pw").value,
              quota_gb: Number(document.getElementById("cu-q").value || 0),
              groups: document.getElementById("cu-grp").value.split(",").map((x) => x.trim()).filter(Boolean),
              gui_role: document.getElementById("cu-role").value,
              home_enabled: document.getElementById("cu-home").checked,
              sftp_allowed: document.getElementById("cu-sftp").checked,
            },
          });
          closeModal(); toast("Local user created"); window.renderUsersTab();
        } catch (err) { toast(err.message, "err"); }
      };
    };

    root.querySelectorAll("[data-u-toggle]").forEach((b) => (b.onclick = async () => {
      try { await api(`/api/users/${encodeURIComponent(b.dataset.uToggle)}`, { method: "PUT", body: { enabled: b.dataset.uEn === "1" } }); toast("User updated"); window.renderUsersTab(); } catch (err) { toast(err.message, "err"); }
    }));
    root.querySelectorAll("[data-u-pw]").forEach((b) => (b.onclick = async () => {
      const pw = prompt(`Enter new password for '${b.dataset.uPw}':`);
      if (!pw) return;
      try { await api(`/api/users/${encodeURIComponent(b.dataset.uPw)}`, { method: "PUT", body: { password: pw } }); toast("Password updated"); } catch (err) { toast(err.message, "err"); }
    }));
    root.querySelectorAll("[data-u-del]").forEach((b) => (b.onclick = async () => {
      if (!confirm(`Delete local user '${b.dataset.uDel}'?`)) return;
      try { await api(`/api/users/${encodeURIComponent(b.dataset.uDel)}`, { method: "DELETE" }); toast("User deleted"); window.renderUsersTab(); } catch (err) { toast(err.message, "err"); }
    }));

    const gForm = root.querySelector("#v6-grp-form");
    if (gForm) gForm.onsubmit = async (e) => {
      e.preventDefault();
      try {
        await api("/api/groups", { method: "POST", body: { name: root.querySelector("#v6-grp-name").value.trim(), description: root.querySelector("#v6-grp-desc").value.trim(), members: root.querySelector("#v6-grp-mem").value.split(",").map((x) => x.trim()).filter(Boolean) } });
        toast("Group created"); window.renderUsersTab();
      } catch (err) { toast(err.message, "err"); }
    };
    root.querySelectorAll("[data-g-del]").forEach((b) => (b.onclick = async () => {
      try { await api(`/api/groups/${encodeURIComponent(b.dataset.gDel)}`, { method: "DELETE" }); toast("Group deleted"); window.renderUsersTab(); } catch (err) { toast(err.message, "err"); }
    }));

    const pForm = root.querySelector("#v6-pw-form");
    if (pForm) pForm.onsubmit = async (e) => {
      e.preventDefault();
      try {
        await api("/api/password-policy", { method: "PUT", body: {
          min_length: Number(root.querySelector("#pp-len").value),
          max_age_days: Number(root.querySelector("#pp-age").value),
          lockout_threshold: Number(root.querySelector("#pp-thr").value),
          lockout_minutes: Number(root.querySelector("#pp-min").value),
          require_upper: root.querySelector("#pp-up").checked,
          require_number: root.querySelector("#pp-num").checked,
          require_symbol: root.querySelector("#pp-sym").checked,
        } });
        toast("Password policy saved");
      } catch (err) { toast(err.message, "err"); }
    };

    const iForm = root.querySelector("#v6-insp-form");
    if (iForm) iForm.onsubmit = async (e) => {
      e.preventDefault();
      const box = root.querySelector("#insp-result");
      try {
        const res = await api("/api/access-inspector", { method: "POST", body: { share: root.querySelector("#insp-share").value, principal: root.querySelector("#insp-user").value.trim() } });
        const cls = res.effective === "READ_WRITE" ? "pill-ok" : (res.effective === "DENY" ? "pill-err" : "pill-warn");
        box.innerHTML = `<div class="inline-alert" style="margin-top:8px;"><strong>Effective Access:</strong> <span class="status-pill ${cls}">${esc(res.effective)}</span> — ${esc(res.summary)}<div style="font-size:12px;margin-top:6px;">Groups checked: ${esc((res.groups_checked || []).join(", ") || "none")}</div></div>
          ${(res.matched_rules || []).length ? `<table class="data-table"><thead><tr><th>Rule</th><th>Type</th><th>Access</th><th>Reason</th></tr></thead><tbody>${res.matched_rules.map((r) => `<tr><td>${esc(r.rule)}</td><td>${esc(r.kind)}</td><td>${esc(r.access)}</td><td>${esc(r.reason)}</td></tr>`).join("")}</tbody></table>` : ""}`;
      } catch (err) { box.innerHTML = `<div class="inline-alert alert-error">${esc(err.message)}</div>`; }
    };
  };

  // =====================================================================
  // 2. SYNC, SHARE LINKS, SEARCH, ANALYTICS, S3 MULTI-KEY & NFSV4
  // =====================================================================
  window.renderSyncTab = async function () {
    const root = document.getElementById("tab-sync");
    if (!root) return;
    root.innerHTML = `<div class="card"><div class="card-body">Loading Sync &amp; Analytics…</div></div>`;
    const [jobsRes, linksRes, rpol, s3Res, nfs4, sharesRes] = await Promise.all([
      api("/api/sync-jobs"),
      api("/api/links"),
      api("/api/recycle-policy"),
      api("/api/s3-keys"),
      api("/api/nfsv4"),
      api("/api/shares").catch(() => ({ shares: [] })),
    ]);
    const jobs = jobsRes.jobs || [];
    const links = linksRes.links || [];
    const s3Keys = s3Res.keys || [];
    const shares = sharesRes.shares || [];

    const nav = subnav([
      ["jobs", "Cloud / NAS Sync"],
      ["links", `Share Links (${links.length})`],
      ["search", "File Search"],
      ["analytics", "Storage Analytics"],
      ["recycle", "Recycle Auto-Purge"],
      ["keys", "S3 Multi-Key & NFSv4"],
    ], v6State.syncSub, "synsub");

    let body = "";
    if (v6State.syncSub === "jobs") {
      body = `<div class="card"><div class="card-header"><span>Cloud Sync &amp; NAS Replication Jobs</span></div>
        <form id="v6-sync-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Job Name</label><input id="sj-name" required placeholder="Offsite Backup" /></div>
            <div class="field"><label>Type</label><select id="sj-kind"><option value="cloud_sync">Cloud Sync (rclone)</option><option value="nas_rsync">NAS-to-NAS (rsync)</option><option value="local_mirror">Local Mirror</option></select></div>
            <div class="field"><label>Source Share</label><select id="sj-src">${shares.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}</option>`).join("")}</select></div>
            <div class="field"><label>Destination</label><input id="sj-dst" required placeholder="remote:bucket/path or /mnt/backup" /></div>
            <div class="field"><label>Schedule</label><select id="sj-sch"><option value="daily">Daily</option><option value="hourly">Hourly</option><option value="weekly">Weekly</option><option value="manual">Manual</option></select></div>
          </div>
          <button class="btn btn-primary btn-sm" type="submit">+ Add Sync Job</button>
        </form>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Name</th><th>Type</th><th>Source → Dest</th><th>Schedule</th><th>Last Status</th><th class="num">Actions</th></tr></thead>
          <tbody>${jobs.length === 0 ? `<tr><td colspan="6" class="empty-state">No sync jobs configured yet.</td></tr>` :
            jobs.map((j) => `<tr><td><strong>${esc(j.name)}</strong></td><td>${esc(j.kind)}</td><td>${esc(j.source_share)} → ${esc(j.destination)}</td><td>${esc(j.schedule)}</td><td>${esc(j.last_status)}</td><td class="num"><button class="btn btn-xs btn-primary" data-sj-run="${esc(j.id)}">Run Now</button> <button class="btn btn-xs btn-danger" data-sj-del="${esc(j.id)}">Delete</button></td></tr>`).join("")}
          </tbody></table></div></div>`;
    } else if (v6State.syncSub === "links") {
      body = `<div class="card"><div class="card-header"><span>Public Expiring Share Links</span></div>
        <form id="v6-link-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Share</label><select id="lk-share">${shares.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}</option>`).join("")}</select></div>
            <div class="field"><label>Relative File / Folder Path</label><input id="lk-path" placeholder="docs/report.pdf" /></div>
            <div class="field"><label>Expiry (hours)</label><input id="lk-hrs" type="number" value="24" min="1" max="8760" /></div>
            <div class="field"><label>Optional Password</label><input id="lk-pw" type="password" placeholder="Leave blank for open link" /></div>
            <div class="field"><label>Max Downloads (0=∞)</label><input id="lk-max" type="number" value="0" min="0" /></div>
          </div>
          <label class="checkbox-row"><input id="lk-up" type="checkbox" /><span>Allow uploads to folder</span></label>
          <button class="btn btn-primary btn-sm" type="submit">+ Generate Link</button>
          <div id="lk-new-out" style="margin-top:8px;"></div>
        </form>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Share / Path</th><th>Flags</th><th>Downloads</th><th>Status</th><th class="num">Action</th></tr></thead>
          <tbody>${links.length === 0 ? `<tr><td colspan="5" class="empty-state">No public links created yet.</td></tr>` :
            links.map((l) => `<tr><td><strong>${esc(l.share_name)}</strong>/${esc(l.rel_path)}<div class="muted" style="font-size:11px;">/api/public/links/${esc(l.token)}</div></td><td>${l.has_password ? "PW " : ""}${l.allow_upload ? "Upload" : "Download"}</td><td>${l.downloads}${l.max_downloads ? `/${l.max_downloads}` : ""}</td><td><span class="status-pill ${l.expired ? "pill-err" : "pill-ok"}">${l.expired ? "Expired" : "Active"}</span></td><td class="num"><button class="btn btn-xs btn-danger" data-lk-del="${esc(l.token)}">Revoke</button></td></tr>`).join("")}
          </tbody></table></div></div>`;
    } else if (v6State.syncSub === "search") {
      body = `<div class="card"><div class="card-header"><span>Cross-Share File Search</span></div>
        <div class="card-body">
          <form id="v6-srch-form" class="form-row" style="align-items:flex-end;">
            <div class="field"><label>Filename Contains</label><input id="srch-q" placeholder="invoice" /></div>
            <div class="field"><label>Extension</label><input id="srch-ext" placeholder="pdf" /></div>
            <div class="field"><label>Share</label><select id="srch-sh"><option value="">All Shares</option>${shares.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}</option>`).join("")}</select></div>
            <button class="btn btn-primary btn-sm" type="submit" style="margin-bottom:14px;">Search</button>
          </form>
          <div id="srch-out"></div>
        </div></div>`;
    } else if (v6State.syncSub === "analytics") {
      body = `<div class="card"><div class="card-header"><span>Storage Analytics &amp; Duplicate Finder</span>
          <button class="btn btn-sm btn-primary" id="v6-ana-run">Run Analysis</button></div>
        <div class="card-body" id="v6-ana-out"><p class="muted">Click <strong>Run Analysis</strong> to compute largest folders, file-type breakdown, and SHA-256 duplicate files across shares.</p></div></div>`;
    } else if (v6State.syncSub === "recycle") {
      body = `<div class="card"><div class="card-header"><span>Scheduled Recycle Bin Auto-Purge</span>
          <button class="btn btn-sm btn-secondary" id="v6-rec-now">Purge Expired Now</button></div>
        <form id="v6-rec-form" class="card-body">
          <label class="checkbox-row"><input id="rp-en" type="checkbox" ${rpol.enabled ? "checked" : ""} /><span>Automatically delete recycled files older than retention period</span></label>
          <div class="form-row"><div class="field"><label>Retention Days</label><input id="rp-days" type="number" min="1" max="3650" value="${rpol.retention_days}" /></div></div>
          <p class="muted" style="font-size:12px;">Last purge: ${esc(rpol.last_purge || "Never")} (removed ${rpol.last_removed || 0} item(s))</p>
          <button class="btn btn-primary btn-sm" type="submit">Save Retention Policy</button>
        </form></div>`;
    } else if (v6State.syncSub === "keys") {
      body = `<div class="card"><div class="card-header"><span>Named S3 Access Keys</span></div>
        <form id="v6-s3k-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Label</label><input id="sk-lbl" required placeholder="Veeam Backup Key" /></div>
            <div class="field"><label>Bucket Prefix</label><input id="sk-pre" value="*" placeholder="backups/*" /></div>
            <div class="field"><label>Permission</label><select id="sk-perm"><option value="rw">Read / Write</option><option value="ro">Read-Only</option></select></div>
          </div>
          <button class="btn btn-primary btn-sm" type="submit">+ Create S3 Key Pair</button>
          <div id="sk-new-out" style="margin-top:8px;"></div>
        </form>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Label</th><th>Access Key</th><th>Bucket Prefix</th><th>Perm</th><th class="num">Action</th></tr></thead>
          <tbody>${s3Keys.length === 0 ? `<tr><td colspan="5" class="empty-state">No named S3 keys created.</td></tr>` :
            s3Keys.map((k) => `<tr><td><strong>${esc(k.label)}</strong></td><td><code>${esc(k.access_key)}</code></td><td>${esc(k.bucket_prefix)}</td><td>${esc(k.permission.toUpperCase())}</td><td class="num"><button class="btn btn-xs btn-danger" data-sk-del="${esc(k.id)}">Revoke</button></td></tr>`).join("")}
          </tbody></table></div></div>
        <div class="card" style="margin-top:16px;"><div class="card-header"><span>NFSv4 &amp; Kerberos (AD-Authenticated NFS)</span></div>
        <form id="v6-nfs4-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Security Mode</label><select id="n4-sec"><option value="sys" ${nfs4.security === "sys" ? "selected" : ""}>AUTH_SYS (IP-based)</option><option value="krb5" ${nfs4.security === "krb5" ? "selected" : ""}>Kerberos (krb5)</option><option value="krb5i" ${nfs4.security === "krb5i" ? "selected" : ""}>Kerberos Integrity (krb5i)</option><option value="krb5p" ${nfs4.security === "krb5p" ? "selected" : ""}>Kerberos Privacy/TLS (krb5p)</option></select></div>
            <div class="field"><label>IDMAP Domain</label><input id="n4-dom" value="${esc(nfs4.domain || "localdomain")}" /></div>
          </div>
          <label class="checkbox-row"><input id="n4-en" type="checkbox" ${nfs4.enabled ? "checked" : ""} /><span>Enable NFSv4 support</span></label>
          <button class="btn btn-primary btn-sm" type="submit">Save NFSv4 Policy</button>
        </form></div>`;
    }

    root.innerHTML = `<div class="page-head"><div><h2>Sync, Links &amp; Storage Analytics</h2><p>Schedule replication/cloud sync, share expiring links, search files, inspect duplicates, and manage S3 keys &amp; NFSv4.</p></div></div>${nav}${body}`;
    root.querySelectorAll("[data-synsub]").forEach((b) => (b.onclick = () => { v6State.syncSub = b.dataset.synsub; window.renderSyncTab(); }));

    const sjf = root.querySelector("#v6-sync-form");
    if (sjf) sjf.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/sync-jobs", { method: "POST", body: { name: root.querySelector("#sj-name").value, kind: root.querySelector("#sj-kind").value, source_share: root.querySelector("#sj-src").value, destination: root.querySelector("#sj-dst").value, schedule: root.querySelector("#sj-sch").value } }); toast("Sync job added"); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    };
    root.querySelectorAll("[data-sj-run]").forEach((b) => (b.onclick = async () => {
      try { const r = await api(`/api/sync-jobs/${encodeURIComponent(b.dataset.sjRun)}/run`, { method: "POST" }); toast(`Job status: ${r.last_status}`); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    }));
    root.querySelectorAll("[data-sj-del]").forEach((b) => (b.onclick = async () => {
      try { await api(`/api/sync-jobs/${encodeURIComponent(b.dataset.sjDel)}`, { method: "DELETE" }); toast("Sync job deleted"); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    }));

    const lkf = root.querySelector("#v6-link-form");
    if (lkf) lkf.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api("/api/links", { method: "POST", body: { share_name: root.querySelector("#lk-share").value, rel_path: root.querySelector("#lk-path").value.trim(), expires_hours: Number(root.querySelector("#lk-hrs").value || 24), password: root.querySelector("#lk-pw").value, max_downloads: Number(root.querySelector("#lk-max").value || 0), allow_upload: root.querySelector("#lk-up").checked } });
        toast("Share link created");
        root.querySelector("#lk-new-out").innerHTML = `<div class="inline-alert">URL: <code>${esc(location.origin + r.url_path)}</code></div>`;
        setTimeout(() => window.renderSyncTab(), 1500);
      } catch (err) { toast(err.message, "err"); }
    };
    root.querySelectorAll("[data-lk-del]").forEach((b) => (b.onclick = async () => {
      try { await api(`/api/links/${encodeURIComponent(b.dataset.lkDel)}`, { method: "DELETE" }); toast("Link revoked"); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    }));

    const sf = root.querySelector("#v6-srch-form");
    if (sf) sf.onsubmit = async (e) => {
      e.preventDefault();
      const q = root.querySelector("#srch-q").value.trim();
      const ext = root.querySelector("#srch-ext").value.trim();
      const sh = root.querySelector("#srch-sh").value;
      const out = root.querySelector("#srch-out");
      try {
        const res = await api(`/api/search?q=${encodeURIComponent(q)}&ext=${encodeURIComponent(ext)}&share=${encodeURIComponent(sh)}`);
        out.innerHTML = `<table class="data-table"><thead><tr><th>Share</th><th>Path</th><th>Size</th><th>Modified</th></tr></thead><tbody>${(res.items || []).length === 0 ? `<tr><td colspan="4" class="empty-state">No matching files found.</td></tr>` : res.items.map((it) => `<tr><td>${esc(it.share)}</td><td>${esc(it.path)}</td><td>${fmtBytes(it.size)}</td><td>${esc(it.modified_at)}</td></tr>`).join("")}</tbody></table>`;
      } catch (err) { toast(err.message, "err"); }
    };

    const ab = root.querySelector("#v6-ana-run");
    if (ab) ab.onclick = async () => {
      const out = root.querySelector("#v6-ana-out");
      out.innerHTML = "Scanning shares…";
      try {
        const d = await api("/api/analytics/storage");
        out.innerHTML = `<p><strong>Total Files:</strong> ${d.total_files} · <strong>Total Size:</strong> ${fmtBytes(d.total_bytes)}</p>
          <div class="form-row">
            <div><h4>Largest Folders</h4><table class="data-table"><tbody>${(d.largest_folders || []).map((f) => `<tr><td>${esc(f.path)}</td><td class="num">${fmtBytes(f.bytes)}</td></tr>`).join("") || `<tr><td class="empty-state">Empty</td></tr>`}</tbody></table></div>
            <div><h4>File Types</h4><table class="data-table"><tbody>${(d.file_types || []).map((t) => `<tr><td>.${esc(t.ext)} (${t.count})</td><td class="num">${fmtBytes(t.bytes)}</td></tr>`).join("") || `<tr><td class="empty-state">Empty</td></tr>`}</tbody></table></div>
          </div>
          <h4 style="margin-top:14px;">Duplicate Files (${(d.duplicates || []).length})</h4>
          <table class="data-table"><tbody>${(d.duplicates || []).map((dp) => `<tr><td><code>${esc(dp.sha256)}</code></td><td>${fmtBytes(dp.wasted_bytes)} wasted</td><td>${esc(dp.files.join(" | "))}</td></tr>`).join("") || `<tr><td class="empty-state">No duplicate files detected.</td></tr>`}</tbody></table>`;
      } catch (err) { toast(err.message, "err"); }
    };

    const rf = root.querySelector("#v6-rec-form");
    if (rf) rf.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/recycle-policy", { method: "PUT", body: { enabled: root.querySelector("#rp-en").checked, retention_days: Number(root.querySelector("#rp-days").value || 30) } }); toast("Recycle policy saved"); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    };
    const rn = root.querySelector("#v6-rec-now");
    if (rn) rn.onclick = async () => {
      try { const r = await api("/api/recycle-policy/purge", { method: "POST" }); toast(`Purged ${r.last_removed} item(s)`); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    };

    const skf = root.querySelector("#v6-s3k-form");
    if (skf) skf.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api("/api/s3-keys", { method: "POST", body: { label: root.querySelector("#sk-lbl").value, bucket_prefix: root.querySelector("#sk-pre").value || "*", permission: root.querySelector("#sk-perm").value } });
        root.querySelector("#sk-new-out").innerHTML = `<div class="inline-alert"><strong>Save Secret NOW (shown once):</strong><br/>Access Key: <code>${esc(r.access_key)}</code><br/>Secret Key: <code>${esc(r.secret_key)}</code></div>`;
        toast("S3 key pair created");
      } catch (err) { toast(err.message, "err"); }
    };
    root.querySelectorAll("[data-sk-del]").forEach((b) => (b.onclick = async () => {
      try { await api(`/api/s3-keys/${encodeURIComponent(b.dataset.skDel)}`, { method: "DELETE" }); toast("S3 key revoked"); window.renderSyncTab(); } catch (err) { toast(err.message, "err"); }
    }));

    const n4f = root.querySelector("#v6-nfs4-form");
    if (n4f) n4f.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/nfsv4", { method: "PUT", body: { enabled: root.querySelector("#n4-en").checked, security: root.querySelector("#n4-sec").value, domain: root.querySelector("#n4-dom").value.trim() } }); toast("NFSv4 settings saved"); } catch (err) { toast(err.message, "err"); }
    };
  };

  // =====================================================================
  // 3. SECURITY CENTER, ADVANCED NETWORK, SNMP, ACME, COMPLIANCE & APPEARANCE
  // =====================================================================
  window.renderSecurityTab = async function () {
    const root = document.getElementById("tab-security");
    if (!root) return;
    root.innerHTML = `<div class="card"><div class="card-body">Loading Security Center…</div></div>`;
    const [ab, av, advNet, acme, snmp, met, upd, br] = await Promise.all([
      api("/api/security/autoban"),
      api("/api/security/antivirus"),
      api("/api/network/advanced"),
      api("/api/acme"),
      api("/api/snmp"),
      api("/api/metrics-config"),
      api("/api/updates/offline"),
      api("/api/branding"),
    ]);
    const banned = Object.entries(ab.banned || {});
    const b = br.branding || {};

    const nav = subnav([
      ["autoban", `Auto-Ban (${banned.length})`],
      ["av", "Antivirus (ClamAV)"],
      ["compliance", "Compliance Reports"],
      ["offline", "Offline Updates"],
      ["netadv", "Advanced Net / SNMP / ACME"],
      ["appearance", "Wallpaper & Theme"],
    ], v6State.secSub, "secsub");

    let body = "";
    if (v6State.secSub === "autoban") {
      body = `<div class="card"><div class="card-header"><span>Brute-Force Auto-Ban (Fail2Ban-style)</span></div>
        <form id="v6-ab-form" class="card-body">
          <label class="checkbox-row"><input id="ab-en" type="checkbox" ${ab.enabled ? "checked" : ""} /><span>Auto-ban IPs after repeated failed logins</span></label>
          <div class="form-row">
            <div class="field"><label>Max Attempts</label><input id="ab-max" type="number" value="${ab.max_attempts}" min="3" max="50" /></div>
            <div class="field"><label>Window (min)</label><input id="ab-win" type="number" value="${ab.window_minutes}" min="1" max="120" /></div>
            <div class="field"><label>Ban Duration (min)</label><input id="ab-ban" type="number" value="${ab.ban_minutes}" min="1" max="10080" /></div>
            <div class="field"><label>Allowlist CIDRs (comma)</label><input id="ab-allow" value="${esc((ab.allowlist || []).join(", "))}" /></div>
          </div>
          <button class="btn btn-primary btn-sm" type="submit">Save Auto-Ban Policy</button>
        </form>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Banned IP</th><th class="num">Action</th></tr></thead>
          <tbody>${banned.length === 0 ? `<tr><td colspan="2" class="empty-state">No banned IPs currently.</td></tr>` :
            banned.map(([ip]) => `<tr><td><strong>${esc(ip)}</strong></td><td class="num"><button class="btn btn-xs btn-secondary" data-unban="${esc(ip)}">Unban</button></td></tr>`).join("")}
          </tbody></table></div></div>`;
    } else if (v6State.secSub === "av") {
      body = `<div class="card"><div class="card-header"><span>Antivirus Scanning (ClamAV)</span>
          <span class="status-pill ${av.installed ? "pill-ok" : "pill-warn"}">${av.installed ? "Installed" : "Optional Package"}</span></div>
        <div class="card-body">
          <p class="muted">${av.installed ? "ClamAV ready — infected files are quarantined automatically to /srv/shares/.quarantine." : "ClamAV is kept optional to save VM RAM/disk. Unlock the appliance and run apt install clamav to enable live scanning."}</p>
          <button class="btn btn-primary btn-sm" id="v6-av-scan">Scan All Shares Now</button>
          <h4 style="margin-top:14px;">Recent Scans</h4>
          <table class="data-table"><tbody>${(av.history || []).map((r) => `<tr><td>${esc(r.at)}</td><td>${esc(r.share)}</td><td>${esc(r.status)}</td><td>${esc(r.output || "")}</td></tr>`).join("") || `<tr><td class="empty-state">No scans recorded yet.</td></tr>`}</tbody></table>
        </div></div>`;
    } else if (v6State.secSub === "compliance") {
      body = `<div class="card"><div class="card-header"><span>Scheduled &amp; On-Demand Compliance Reports</span></div>
        <div class="card-body">
          <p class="muted">Export complete inventory of shares, permissions, local users &amp; groups, AD status, quotas, share links, and banned IPs.</p>
          <a class="btn btn-primary btn-sm" href="/api/compliance/report?fmt=csv" target="_blank">Download CSV Report</a>
          <a class="btn btn-secondary btn-sm" href="/api/compliance/report?fmt=json" target="_blank" style="margin-left:8px;">Download JSON Report</a>
        </div></div>`;
    } else if (v6State.secSub === "offline") {
      body = `<div class="card"><div class="card-header"><span>Offline Signed Update Bundles (.vasuki / .tar.gz)</span></div>
        <div class="card-body">
          <p class="muted">Air-gapped update verification — validates manifest.json and SHA-256 checksum of every bundled file before applying.</p>
          <input id="v6-upd-file" type="file" accept=".vasuki,.gz,.tgz" />
          <div style="margin-top:10px;">
            <button class="btn btn-secondary btn-sm" id="v6-upd-verify">Verify Bundle</button>
            <button class="btn btn-primary btn-sm" id="v6-upd-apply" style="margin-left:8px;">Verify &amp; Apply</button>
          </div>
          <div id="v6-upd-out" style="margin-top:10px;"></div>
          <h4 style="margin-top:14px;">Applied Bundles</h4>
          <table class="data-table"><tbody>${(upd.applied || []).map((u) => `<tr><td>v${esc(u.version)}</td><td>${esc(u.applied_at)}</td><td>${esc(u.notes)}</td></tr>`).join("") || `<tr><td class="empty-state">No offline bundles applied yet.</td></tr>`}</tbody></table>
        </div></div>`;
    } else if (v6State.secSub === "netadv") {
      body = `<div class="card"><div class="card-header"><span>Multi-NIC, VLANs, Bonding, Static Routes, IPv6 &amp; MTU</span></div>
        <form id="v6-netadv-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>MTU</label><input id="na-mtu" type="number" min="576" max="9216" value="${advNet.mtu || 1500}" /></div>
            <label class="checkbox-row" style="margin-top:22px;"><input id="na-v6" type="checkbox" ${advNet.ipv6_enabled ? "checked" : ""} /><span>Enable IPv6</span></label>
          </div>
          <div class="field"><label>VLANs JSON (e.g. [{"id":100,"parent":"ens18","address":"10.0.100.10/24"}])</label><textarea id="na-vlans" rows="2">${esc(JSON.stringify(advNet.vlans || []))}</textarea></div>
          <div class="field"><label>Static Routes JSON (e.g. [{"to":"192.168.50.0/24","via":"10.0.0.1"}])</label><textarea id="na-routes" rows="2">${esc(JSON.stringify(advNet.static_routes || []))}</textarea></div>
          <button class="btn btn-primary btn-sm" type="submit">Validate &amp; Save Advanced Network</button>
        </form></div>
        <div class="card" style="margin-top:16px;"><div class="card-header"><span>Let's Encrypt / ACME Automatic TLS</span><span class="status-pill ${acme.certbot_installed ? "pill-ok" : "pill-warn"}">${acme.certbot_installed ? "certbot Ready" : "Optional"}</span></div>
        <form id="v6-acme-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Domain (FQDN)</label><input id="ac-dom" value="${esc(acme.domain || "")}" placeholder="nas.company.com" /></div>
            <div class="field"><label>Email</label><input id="ac-mail" value="${esc(acme.email || "")}" placeholder="it@company.com" /></div>
          </div>
          <p class="muted" style="font-size:12px;">Status: ${esc(acme.last_status || "Not configured")}</p>
          <button class="btn btn-primary btn-sm" type="submit">Request / Renew Certificate</button>
        </form></div>
        <div class="card" style="margin-top:16px;"><div class="card-header"><span>SNMP Agent &amp; Prometheus /metrics</span></div>
        <form id="v6-snmp-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>SNMP Version</label><select id="sn-ver"><option value="v2c" ${snmp.version === "v2c" ? "selected" : ""}>v2c</option><option value="v3" ${snmp.version === "v3" ? "selected" : ""}>v3</option></select></div>
            <div class="field"><label>Community</label><input id="sn-com" value="${esc(snmp.community || "public")}" /></div>
            <div class="field"><label>Location</label><input id="sn-loc" value="${esc(snmp.location || "")}" /></div>
          </div>
          <label class="checkbox-row"><input id="sn-en" type="checkbox" ${snmp.enabled ? "checked" : ""} /><span>Enable SNMP Agent (udp:161)</span></label>
          <button class="btn btn-primary btn-sm" type="submit">Save SNMP Settings</button>
          <hr style="margin:14px 0;border:none;border-top:1px solid var(--border);" />
          <p class="muted" style="font-size:12px;">Prometheus endpoint: <code>/metrics</code> · Bearer Token: <code>${esc(met.token || "(click rotate to generate)")}</code></p>
          <button class="btn btn-secondary btn-sm" type="button" id="v6-met-rot">Generate / Rotate Metrics Token</button>
        </form></div>`;
    } else if (v6State.secSub === "appearance") {
      body = `<div class="card"><div class="card-header"><span>Branding, Dark Mode &amp; Login Wallpaper</span></div>
        <form id="v6-app-form" class="card-body">
          <div class="form-row">
            <div class="field"><label>Product Name</label><input id="ap-name" value="${esc(b.product_name || "Vasuki OS")}" /></div>
            <div class="field"><label>Subtitle</label><input id="ap-sub" value="${esc(b.product_subtitle || "")}" /></div>
            <div class="field"><label>Accent Color</label><input id="ap-acc" value="${esc(b.accent_color || "#0b65c2")}" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>Default Theme</label><select id="ap-thm"><option value="light" ${b.default_theme !== "dark" ? "selected" : ""}>Light</option><option value="dark" ${b.default_theme === "dark" ? "selected" : ""}>Dark</option></select></div>
            <div class="field"><label>Wallpaper Style</label><select id="ap-wp"><option value="ocean" ${b.wallpaper_style === "ocean" ? "selected" : ""}>Ocean Blue</option><option value="midnight" ${b.wallpaper_style === "midnight" ? "selected" : ""}>Midnight Indigo</option><option value="aurora" ${b.wallpaper_style === "aurora" ? "selected" : ""}>Aurora Teal</option><option value="slate" ${b.wallpaper_style === "slate" ? "selected" : ""}>Enterprise Slate</option><option value="sunset" ${b.wallpaper_style === "sunset" ? "selected" : ""}>Warm Horizon</option></select></div>
          </div>
          <button class="btn btn-primary btn-sm" type="submit">Save Appearance</button>
        </form></div>`;
    }

    root.innerHTML = `<div class="page-head"><div><h2>Security Center</h2><p>Brute-force auto-ban, ClamAV antivirus, compliance exports, offline updates, advanced networking, SNMP/Prometheus &amp; branding.</p></div></div>${nav}${body}`;
    root.querySelectorAll("[data-secsub]").forEach((b2) => (b2.onclick = () => { v6State.secSub = b2.dataset.secsub; window.renderSecurityTab(); }));

    const abf = root.querySelector("#v6-ab-form");
    if (abf) abf.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/security/autoban", { method: "PUT", body: { enabled: root.querySelector("#ab-en").checked, max_attempts: Number(root.querySelector("#ab-max").value), window_minutes: Number(root.querySelector("#ab-win").value), ban_minutes: Number(root.querySelector("#ab-ban").value), allowlist: root.querySelector("#ab-allow").value.split(",").map((x) => x.trim()).filter(Boolean) } }); toast("Auto-ban policy saved"); } catch (err) { toast(err.message, "err"); }
    };
    root.querySelectorAll("[data-unban]").forEach((btn) => (btn.onclick = async () => {
      try { await api("/api/security/autoban/unban", { method: "POST", body: { ip: btn.dataset.unban } }); toast("IP unbanned"); window.renderSecurityTab(); } catch (err) { toast(err.message, "err"); }
    }));

    const avb = root.querySelector("#v6-av-scan");
    if (avb) avb.onclick = async () => {
      try { const r = await api("/api/security/antivirus/scan", { method: "POST", body: {} }); toast(`Scan: ${r.status}`); window.renderSecurityTab(); } catch (err) { toast(err.message, "err"); }
    };

    const doUpd = async (applyFlag) => {
      const f = root.querySelector("#v6-upd-file")?.files?.[0];
      if (!f) { toast("Select a .vasuki or .tar.gz bundle first.", "err"); return; }
      const fd = new FormData(); fd.append("file", f); fd.append("apply", applyFlag ? "true" : "false");
      try {
        const resp = await fetch("/api/updates/offline", { method: "POST", credentials: "same-origin", body: fd });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || "Upload failed");
        root.querySelector("#v6-upd-out").innerHTML = `<div class="inline-alert">Verified bundle <strong>v${esc(data.version)}</strong> (${data.verified_files.length} files). Applied: ${data.applied}</div>`;
        if (applyFlag) window.renderSecurityTab();
      } catch (err) { toast(err.message, "err"); }
    };
    const uv = root.querySelector("#v6-upd-verify"); if (uv) uv.onclick = () => doUpd(false);
    const ua = root.querySelector("#v6-upd-apply"); if (ua) ua.onclick = () => doUpd(true);

    const naf = root.querySelector("#v6-netadv-form");
    if (naf) naf.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/network/advanced", { method: "PUT", body: { mtu: Number(root.querySelector("#na-mtu").value), ipv6_enabled: root.querySelector("#na-v6").checked, vlans: JSON.parse(root.querySelector("#na-vlans").value || "[]"), static_routes: JSON.parse(root.querySelector("#na-routes").value || "[]") } }); toast("Advanced network saved"); } catch (err) { toast(err.message, "err"); }
    };

    const acf = root.querySelector("#v6-acme-form");
    if (acf) acf.onsubmit = async (e) => {
      e.preventDefault();
      try { const r = await api("/api/acme/issue", { method: "POST", body: { domain: root.querySelector("#ac-dom").value.trim(), email: root.querySelector("#ac-mail").value.trim(), staging: false } }); toast(r.last_status); window.renderSecurityTab(); } catch (err) { toast(err.message, "err"); }
    };

    const snf = root.querySelector("#v6-snmp-form");
    if (snf) snf.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/snmp", { method: "PUT", body: { enabled: root.querySelector("#sn-en").checked, version: root.querySelector("#sn-ver").value, community: root.querySelector("#sn-com").value.trim(), location: root.querySelector("#sn-loc").value.trim() } }); toast("SNMP saved"); } catch (err) { toast(err.message, "err"); }
    };
    const mr = root.querySelector("#v6-met-rot");
    if (mr) mr.onclick = async () => {
      try { await api("/api/metrics-config", { method: "PUT", body: { enabled: true, rotate_token: true } }); toast("Metrics token rotated"); window.renderSecurityTab(); } catch (err) { toast(err.message, "err"); }
    };

    const apf = root.querySelector("#v6-app-form");
    if (apf) apf.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/branding", { method: "PUT", body: { product_name: root.querySelector("#ap-name").value.trim(), product_subtitle: root.querySelector("#ap-sub").value.trim(), accent_color: root.querySelector("#ap-acc").value.trim(), default_theme: root.querySelector("#ap-thm").value, wallpaper_style: root.querySelector("#ap-wp").value } });
        applyWallpaper(res.branding.wallpaper_style);
        document.body.classList.toggle("dark", res.branding.default_theme === "dark");
        localStorage.setItem("sharebox_dark", res.branding.default_theme === "dark" ? "1" : "0");
        toast("Appearance updated");
      } catch (err) { toast(err.message, "err"); }
    };
  };
})();
