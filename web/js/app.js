/* Vasuki OS — Modern Netgear-inspired Appliance Web GUI (zero build step, CSP-safe) */

const state = {
  mode: "mock",
  branding: { product_name: "Vasuki OS", product_subtitle: "DSM File Server Appliance" },
  user: null,
  logoUrl: "",
  activeTab: "system",
  activeAppId: null,
  windowOpen: false,
  windowMaximized: false,
  monitorTab: "sessions",
  settingsSection: "general",
  overview: null,
  shares: [],
  selectedShareName: null,
  shareSubTab: "permissions",
  shareDraft: null,
  subfolderState: { path: "", parent: "", folders: [], files: [], showHidden: false },
  sessions: [],
  locks: [],
  nfsStatus: { exports: [], clients: [] },
  fileAudit: [],
  auditSubTab: "files",
  adStatus: null,
  adDirectory: [],
  disks: [],
  quotasStatus: [],
  protocols: null,
  lastGeneratedS3Secret: "",
  network: null,
  httpsStatus: null,
  alertsCfg: null,
  sshStatus: null,
  rbacCfg: null,
  fwCfg: null,
  updatesInfo: null,
  backupCfg: null,
  totpStatus: null,
  syslogCfg: null,
  logs: [],
  autoRefreshTimer: null,
  cpuHistory: [],
  netHistory: [],
};

const DSM_APPS = [
  { id: "system", tab: "system", label: "Resource Monitor", color: "ic-blue",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>` },
  { id: "shares", tab: "shares", label: "Shared Folders", color: "ic-amber",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path></svg>` },
  { id: "files", tab: "shares", label: "File Station", color: "ic-teal", subtab: "subfolders",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="8" y1="13" x2="16" y2="13"></line><line x1="8" y1="17" x2="13" y2="17"></line></svg>` },
  { id: "protocols", tab: "protocols", label: "File Services", color: "ic-indigo",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="7" rx="1.5"></rect><rect x="2" y="14" width="20" height="7" rx="1.5"></rect><circle cx="6" cy="6.5" r="1" fill="currentColor"></circle><circle cx="6" cy="17.5" r="1" fill="currentColor"></circle><path d="M14 6.5h4M14 17.5h4"></path></svg>` },
  { id: "storage", tab: "storage", label: "Storage Manager", color: "ic-emerald",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"></path></svg>` },
  { id: "ad", tab: "ad", label: "Active Directory", color: "ic-cyan",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle><path d="M23 21v-2a4 4 0 0 0-3-3.87"></path><path d="M16 3.13a4 4 0 0 1 0 7.75"></path></svg>` },
  { id: "audit", tab: "audit", label: "Log Center", color: "ic-rose",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><polyline points="9 12 11 14 15 10"></polyline></svg>` },
  { id: "users", tab: "users", label: "Users & Groups", color: "ic-blue",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="8.5" cy="7" r="4"></circle><line x1="20" y1="8" x2="20" y2="14"></line><line x1="23" y1="11" x2="17" y2="11"></line></svg>` },
  { id: "sync", tab: "sync", label: "Sync & Analytics", color: "ic-emerald",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"></polyline><polyline points="1 20 1 14 7 14"></polyline><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"></path></svg>` },
  { id: "security", tab: "security", label: "Security Center", color: "ic-rose",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><rect x="9" y="10" width="6" height="5" rx="1"></rect><path d="M10 10V8a2 2 0 1 1 4 0v2"></path></svg>` },
  { id: "settings", tab: "settings", label: "Control Panel", color: "ic-slate",
    svg: `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.42 1.09H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>` },
];

const DSM_EXTRA_META = {
  network: {
    id: "network",
    tab: "network",
    label: "Network & DNS",
    color: "ic-blue",
    svg: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>`,
  },
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}

function toast(message, kind = "ok") {
  const root = document.getElementById("toast-root");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

async function api(url, options = {}) {
  const opts = {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  };
  if (opts.body && typeof opts.body !== "string") {
    opts.body = JSON.stringify(opts.body);
  }
  const resp = await fetch(url, opts);
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 401 && !url.includes("/api/auth/login")) {
    showLogin();
    throw new Error("Session expired. Please sign in again.");
  }
  if (!resp.ok) {
    throw new Error(data.detail || `Request failed (${resp.status})`);
  }
  return data;
}

function renderDSMChrome() {
  const grid = document.getElementById("dsm-app-grid");
  if (grid) {
    grid.innerHTML = DSM_APPS.map((app) => `
      <button type="button" class="dsm-app-tile" data-open-app="${app.id}">
        <span class="dsm-squircle ${app.color}">${app.svg}</span>
        <span class="dsm-app-label">${esc(app.label)}</span>
      </button>
    `).join("");
    grid.querySelectorAll("[data-open-app]").forEach((btn) => {
      btn.onclick = () => openApp(btn.dataset.openApp);
    });
  }

  const dock = document.getElementById("dsm-dock");
  if (dock) {
    const homeSvg = `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 10.5L12 3l9 7.5"></path><path d="M5 9.5V20h14V9.5"></path></svg>`;
    dock.innerHTML = `
      <button type="button" class="dock-item ic-blue ${!state.windowOpen ? "active" : ""}" id="dock-home-btn" title="Desktop">${homeSvg}</button>
      <span class="dock-sep"></span>
      ${DSM_APPS.map((app) => {
        const isAct = state.windowOpen && state.activeAppId === app.id;
        return `<button type="button" class="dock-item ${app.color} ${isAct ? "active" : ""}" data-dock-app="${app.id}" title="${esc(app.label)}">${app.svg.replace('width="30" height="30"', 'width="20" height="20"')}</button>`;
      }).join("")}
    `;
    document.getElementById("dock-home-btn").onclick = showDesktop;
    dock.querySelectorAll("[data-dock-app]").forEach((btn) => {
      btn.onclick = () => openApp(btn.dataset.dockApp);
    });
  }
}

function showDesktop() {
  state.windowOpen = false;
  document.getElementById("dsm-window")?.classList.add("hidden");
  document.getElementById("dsm-desktop-grid")?.classList.remove("hidden");
  renderDSMChrome();
}

async function openApp(appId) {
  // Always keep Network & DNS inside Control Panel so the full sidebar stays visible
  if (appId === "network") {
    state.settingsSection = "network";
    appId = "settings";
  }
  const meta = DSM_APPS.find((a) => a.id === appId) || DSM_EXTRA_META[appId] || DSM_APPS[0];
  state.activeAppId = meta.id;
  state.activeTab = meta.tab;
  state.windowOpen = true;

  const win = document.getElementById("dsm-window");
  const ico = document.getElementById("win-ico");
  const ttl = document.getElementById("win-title-text");
  if (ico) {
    ico.className = `dsm-win-ico ${meta.color}`;
    ico.innerHTML = meta.svg.replace('width="30" height="30"', 'width="14" height="14"');
  }
  if (ttl) ttl.textContent = meta.label;
  if (win) {
    win.classList.remove("hidden");
    win.classList.toggle("maximized", state.windowMaximized);
  }
  document.getElementById("dsm-desktop-grid")?.classList.add("hidden");

  if (meta.subtab) state.shareSubTab = meta.subtab;
  else if (meta.id === "shares" && state.shareSubTab === "subfolders") state.shareSubTab = "permissions";

  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${meta.tab}`);
  });
  renderDSMChrome();
  await loadTab(meta.tab, { forceSubfolders: meta.id === "files" });
}

function applyBranding(branding, mode, logoUrl) {
  if (branding) {
    state.branding = branding;
    document.title = `${branding.product_name} — DSM`;
    document.getElementById("login-title").textContent = branding.product_name;
    document.getElementById("login-subtitle").textContent = branding.product_subtitle;
    document.getElementById("top-brand-name").textContent = branding.product_name;
    const wh = document.getElementById("dsm-welcome-host");
    if (wh && !state.overview) wh.textContent = branding.product_name;
    if (branding.accent_color) document.documentElement.style.setProperty("--accent", branding.accent_color);
    if (branding.accent_hover) document.documentElement.style.setProperty("--accent-hover", branding.accent_hover);
  }
  if (logoUrl) {
    state.logoUrl = logoUrl;
    const imgHtml = `<img class="brand-logo-img" src="${esc(logoUrl)}" alt="logo" />`;
    const lb = document.getElementById("login-logo-box");
    const tb = document.getElementById("top-logo-box");
    if (lb) lb.innerHTML = imgHtml;
    if (tb) tb.innerHTML = imgHtml;
  }
  state.mode = mode || state.mode;
  document.getElementById("login-mode-hint").classList.toggle("hidden", state.mode !== "mock");
  document.getElementById("top-mode-badge").classList.toggle("hidden", state.mode !== "mock");
}

function updateTopBar() {
  if (!state.overview) return;
  document.getElementById("top-host-fqdn").textContent = `${state.overview.fqdn} · ${state.overview.ip_address}`;
  const wh = document.getElementById("dsm-welcome-host");
  const ws = document.getElementById("dsm-welcome-sub");
  if (wh) wh.textContent = state.overview.fqdn || state.branding.product_name;
  if (ws) ws.textContent = `${state.overview.os_version} · ${state.overview.shares_count} share(s) · ${state.overview.storage.free_gb} GB free`;

  const adBadge = document.getElementById("top-ad-badge");
  if (state.overview.ad.joined && state.overview.ad.healthy) {
    adBadge.className = "tb-pill tb-ok";
    adBadge.textContent = `AD: ${state.overview.ad.workgroup}`;
  } else if (state.overview.ad.joined) {
    adBadge.className = "tb-pill tb-warn";
    adBadge.textContent = "AD: Check";
  } else {
    adBadge.className = "tb-pill tb-err";
    adBadge.textContent = "AD: Off";
  }

  const lockBadge = document.getElementById("top-lock-badge");
  const locked = state.overview.lock_state?.locked !== false;
  lockBadge.className = `tb-pill ${locked ? "tb-ok" : "tb-warn"}`;
  lockBadge.textContent = locked ? "Locked" : "Unlocked";

  const userBadge = document.getElementById("top-user-badge");
  if (state.user) {
    userBadge.classList.remove("hidden");
    userBadge.textContent = state.user.username;
    userBadge.title = `Role: ${state.user.role || "admin"} (${state.user.source || "local"})`;
  }

  // Hide Setup Wizard button on main bar once setup is completed
  const wizBtn = document.getElementById("btn-open-wizard");
  if (wizBtn) {
    const done = Boolean(state.overview.setup_state?.completed);
    wizBtn.classList.toggle("hidden", done);
  }
}

function showLogin() {
  document.getElementById("login-view").classList.remove("hidden");
  document.getElementById("app-shell").classList.add("hidden");
}

function showShell() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
}

function openModal(html, { wide = false } = {}) {
  const root = document.getElementById("modal-root");
  root.innerHTML = `<div class="modal-card${wide ? " wide" : ""}">${html}</div>`;
  root.classList.remove("hidden");
  root.querySelectorAll("[data-close-modal]").forEach((el) => el.addEventListener("click", closeModal));
  root.onclick = (e) => { if (e.target === root) closeModal(); };
}

function closeModal() {
  const root = document.getElementById("modal-root");
  root.classList.add("hidden");
  root.innerHTML = "";
}

function renderSparkline(values, color) {
  const pts = values && values.length ? values : [0, 0];
  const padded = pts.length === 1 ? [pts[0], pts[0]] : pts;
  const max = Math.max(10, ...padded);
  const w = 180;
  const h = 26;
  const coords = padded.map((v, i) => {
    const x = (i / (padded.length - 1)) * w;
    const y = h - Math.min(1, v / max) * (h - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  return `<svg class="sparkline-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="${coords}" /></svg>`;
}

async function switchTab(tab) {
  await openApp(tab);
}

async function loadTab(tab, opts = {}) {
  try {
    if (tab === "system") {
      const [ov, sess, lcks, nfs, protos] = await Promise.all([
        api("/api/overview"),
        api("/api/sessions"),
        api("/api/sessions/locks"),
        api("/api/nfs/status"),
        api("/api/protocols").catch(() => null),
      ]);
      state.overview = ov;
      state.sessions = sess.sessions || [];
      state.locks = lcks.locks || [];
      state.nfsStatus = nfs || { exports: [], clients: [] };
      if (protos) state.protocols = protos;
      state.cpuHistory = [...state.cpuHistory, Number(ov.cpu_percent || 0)].slice(-20);
      const netTot = Number(ov.throughput?.rx_kbps || 0) + Number(ov.throughput?.tx_kbps || 0);
      state.netHistory = [...state.netHistory, netTot].slice(-20);
      updateTopBar();
      renderSystemTab();
    } else if (tab === "shares") {
      const [sharesRes, disksRes, protos] = await Promise.all([
        api("/api/shares"),
        api("/api/storage/disks"),
        api("/api/protocols").catch(() => null),
      ]);
      state.shares = sharesRes.shares;
      state.disks = disksRes.disks;
      if (protos) state.protocols = protos;
      if (!state.selectedShareName && state.shares.length) state.selectedShareName = state.shares[0].name;
      const current = state.shares.find((s) => s.name === state.selectedShareName) || state.shares[0] || null;
      state.selectedShareName = current ? current.name : null;
      state.shareDraft = current ? JSON.parse(JSON.stringify(current)) : null;
      if (opts.forceSubfolders) state.shareSubTab = "subfolders";
      renderSharesTab();
      if (current && state.shareSubTab === "subfolders") await loadSubfolders(current.name, "");
      if (current && state.shareSubTab === "recycle") await loadRecycleBin(current.name);
      if (current && state.shareSubTab === "snapshots") await loadSnapshots(current.name);
    } else if (tab === "protocols") {
      const [ov, protos, disksRes] = await Promise.all([
        api("/api/overview"),
        api("/api/protocols"),
        api("/api/storage/disks"),
      ]);
      state.overview = ov;
      state.protocols = protos;
      state.disks = disksRes.disks;
      updateTopBar();
      renderProtocolsTab();
    } else if (tab === "ad") {
      const [status, net] = await Promise.all([api("/api/ad/status"), api("/api/network")]);
      state.adStatus = status;
      state.network = net;
      state.adDirectory = status.joined ? (await api("/api/ad/principals?kind=all")).items : [];
      renderADTab();
    } else if (tab === "storage") {
      const [disksRes, quotaRes] = await Promise.all([
        api("/api/storage/disks"),
        api("/api/quotas/status").catch(() => ({ mounts: [] })),
      ]);
      state.disks = disksRes.disks;
      state.quotasStatus = quotaRes.mounts || [];
      renderStorageTab();
    } else if (tab === "network") {
      state.network = await api("/api/network");
      renderNetworkTab();
    } else if (tab === "audit") {
      const [filesRes, adminRes] = await Promise.all([api("/api/audit/files?limit=150"), api("/api/logs?limit=150")]);
      state.fileAudit = filesRes.events || [];
      state.logs = adminRes.logs || [];
      renderAuditTab();
    } else if (tab === "users" && window.renderUsersTab) {
      await window.renderUsersTab();
    } else if (tab === "sync" && window.renderSyncTab) {
      await window.renderSyncTab();
    } else if (tab === "security" && window.renderSecurityTab) {
      await window.renderSecurityTab();
    } else if (tab === "settings") {
      const [ov, logs, httpsInfo, alertsCfg, sshSt, rbacCfg, fwCfg, updInfo, bkCfg, totpSt, sysCfg, netCfg, protos, disksRes] = await Promise.all([
        api("/api/overview"),
        api("/api/logs?limit=60"),
        api("/api/https/status"),
        api("/api/alerts"),
        api("/api/security/ssh"),
        api("/api/security/rbac"),
        api("/api/security/firewall"),
        api("/api/updates/status"),
        api("/api/backup"),
        api("/api/security/totp"),
        api("/api/security/syslog"),
        api("/api/network"),
        api("/api/protocols").catch(() => null),
        api("/api/storage/disks"),
      ]);
      state.overview = ov;
      state.logs = logs.logs;
      state.httpsStatus = httpsInfo;
      state.alertsCfg = alertsCfg;
      state.sshStatus = sshSt;
      state.rbacCfg = rbacCfg;
      state.fwCfg = fwCfg;
      state.updatesInfo = updInfo;
      state.backupCfg = bkCfg;
      state.totpStatus = totpSt;
      state.syslogCfg = sysCfg;
      state.network = netCfg;
      if (protos) state.protocols = protos;
      state.disks = disksRes.disks || [];
      updateTopBar();
      renderSettingsTab();
    }
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ==================== SERVICES HELPER ==================== */
function renderServiceRows(services) {
  return Object.entries(services).map(([key, svc]) => {
    const running = svc.status === "running";
    return `
      <div class="service-row">
        <div>
          <strong>${esc(svc.description)}</strong>
          <div class="field-hint">${esc(key)}${svc.uptime ? ` · up ${esc(svc.uptime)}` : ""}</div>
        </div>
        <div class="row-actions">
          <span class="status-pill ${running ? "pill-ok" : "pill-err"}">${esc(svc.status)}</span>
          ${running
            ? `<button class="btn btn-xs btn-danger-outline" data-svc-action="stop" data-svc="${esc(key)}">Stop</button>`
            : `<button class="btn btn-xs btn-primary" data-svc-action="start" data-svc="${esc(key)}">Start</button>`}
          <button class="btn btn-xs btn-secondary" data-svc-action="restart" data-svc="${esc(key)}">Restart</button>
        </div>
      </div>
    `;
  }).join("");
}

function bindServiceButtons(container, refreshFn) {
  container.querySelectorAll("[data-svc-action]").forEach((btn) => {
    btn.onclick = () => {
      const service = btn.dataset.svc;
      const action = btn.dataset.svcAction;
      const exec = async () => {
        try {
          await api("/api/services/action", { method: "POST", body: { service, action } });
          toast(`${action.charAt(0).toUpperCase() + action.slice(1)}ed ${service}`);
          refreshFn();
        } catch (err) { toast(err.message, "err"); }
      };
      if (action === "stop") {
        openModal(`
          <div class="modal-header"><h3>Stop "${esc(service)}"?</h3><button class="modal-close" data-close-modal>&times;</button></div>
          <div class="modal-body"><div class="inline-alert alert-warn" style="margin-bottom:0;">Stopping <strong>${esc(service)}</strong> may disconnect active users or pause AD authentication.</div></div>
          <div class="modal-footer">
            <button class="btn btn-secondary" data-close-modal>Cancel</button>
            <button class="btn btn-danger" id="confirm-stop-svc">Stop Service</button>
          </div>
        `);
        document.getElementById("confirm-stop-svc").onclick = async () => { closeModal(); await exec(); };
      } else {
        exec();
      }
    };
  });
}

/* ==================== OVERVIEW TAB ==================== */
function renderExtraProtocolRows(protos, fqdn) {
  const p = protos || {};
  const host = fqdn || window.location.hostname || "localhost";
  const iscsiTargets = p.iscsi?.targets || [];
  const items = [
    { name: "FTP / FTPS", sub: `vsftpd · Port ${p.ftp?.port || 21}`, on: Boolean(p.ftp?.enabled && p.ftp?.status === "running"), installed: p.ftp?.installed !== false, running: p.ftp?.status === "running" },
    { name: "SFTP (Chroot)", sub: `OpenSSH internal-sftp · Port ${p.sftp?.port || 22}`, on: Boolean(p.sftp?.enabled), installed: p.sftp?.installed !== false, running: p.sftp?.status === "running" },
    { name: "WebDAV (HTTPS)", sub: `https://${host}/webdav/`, on: Boolean(p.webdav?.enabled && p.webdav?.status === "running"), installed: p.webdav?.installed !== false, running: p.webdav?.status === "running" },
    { name: "S3 Object Storage", sub: `versitygw · https://${host}:${p.s3?.tls_port || 9443}`, on: Boolean(p.s3?.enabled && p.s3?.status === "running"), installed: p.s3?.installed !== false, running: p.s3?.status === "running" },
    { name: "iSCSI Target", sub: `targetcli-fb · Port 3260 · ${iscsiTargets.length} LUN(s)`, on: iscsiTargets.length > 0 && p.iscsi?.status === "running", installed: p.iscsi?.installed !== false, running: p.iscsi?.status === "running" },
  ];
  return items.map((it) => {
    const cls = !it.installed ? "pill-warn" : it.on ? "pill-ok" : "pill-info";
    const lbl = !it.installed ? "Not Installed" : it.on ? "Enabled" : (it.running && it.name === "iSCSI Target" ? "Ready (0 LUN)" : "Disabled");
    return `
      <div class="service-row">
        <div>
          <strong>${esc(it.name)}</strong>
          <div class="field-hint">${esc(it.sub)}</div>
        </div>
        <div class="row-actions">
          <span class="status-pill ${cls}">${lbl}</span>
        </div>
      </div>
    `;
  }).join("");
}

function renderSystemTab() {
  const ov = state.overview;
  const p = state.protocols || {};
  const storageClass = ov.storage.percent > 85 ? "danger" : ov.storage.percent > 70 ? "warn" : "";
  const memPct = ov.memory_total_mb ? Math.round((ov.memory_used_mb / ov.memory_total_mb) * 100) : 0;
  const setupDone = Boolean(ov.setup_state?.completed);
  const panel = document.getElementById("tab-system");
  const iscsiCount = (p.iscsi?.targets || []).length;
  const pBadge = (label, active) => `<span class="status-pill ${active ? "pill-ok" : "pill-info"}">${label}</span>`;

  panel.innerHTML = `
    <div class="page-header">
      <div>
        <h2>System Overview</h2>
        <p>${esc(ov.os_version)} · Uptime ${esc(ov.uptime)} · ${esc(ov.fqdn)}</p>
      </div>
      <div class="header-actions">
        <button class="btn btn-sm btn-secondary" id="sys-autorefresh">${state.autoRefreshTimer ? "Auto: 10s" : "Auto: Off"}</button>
        <button class="btn btn-sm btn-secondary" id="sys-diagnostics">Health Check</button>
        <button class="btn btn-sm btn-secondary" id="sys-refresh">Refresh</button>
        <button class="btn btn-sm btn-primary" id="sys-new-share">+ New Share</button>
      </div>
    </div>

    ${state.user?.must_change_password ? `
      <div class="inline-alert alert-warn" style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">
        <span><strong>Security notice:</strong> Default administrator password is still active. Change it before production use.</span>
        <button class="btn btn-xs btn-primary" id="sys-go-pw">Change Password</button>
      </div>
    ` : ""}

    ${ov.storage.data_disk_count === 0 && ov.storage.available_disk_count === 0 ? `
      <div class="inline-alert alert-warn" style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">
        <span><strong>Second disk required for File Shares:</strong> Only the OS disk is attached. Attach a second virtual disk to this VM in your hypervisor, then open <strong>Storage Manager → Rescan SCSI Bus</strong> to format and mount it.</span>
        <button class="btn btn-xs btn-primary" data-go-tab="storage">Open Storage Manager</button>
      </div>
    ` : ""}

    ${ov.storage.available_disk_count > 0 ? `
      <div class="inline-alert alert-info" style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">
        <span><strong>${ov.storage.available_disk_count} new virtual disk(s)</strong> ready to format and mount for file sharing.</span>
        <button class="btn btn-xs btn-primary" data-go-tab="storage">Open Storage</button>
      </div>
    ` : ""}

    <div class="grid-4">
      <div class="stat-card">
        <div class="stat-top">
          <span class="stat-label">Storage</span>
          <span class="stat-ico"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path></svg></span>
        </div>
        <div class="stat-value">${ov.storage.used_gb} / ${ov.storage.total_gb} GB</div>
        <div class="stat-sub">${ov.storage.free_gb} GB free · ${ov.storage.data_disk_count} data disk(s)</div>
        <div class="progress-track"><div class="progress-fill ${storageClass}" style="width:${ov.storage.percent}%"></div></div>
      </div>

      <div class="stat-card">
        <div class="stat-top">
          <span class="stat-label">Active Directory</span>
          <span class="stat-ico ${ov.ad.healthy ? "ok" : ""}"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle></svg></span>
        </div>
        <div class="stat-value" style="font-size:19px;">${ov.ad.joined ? esc(ov.ad.workgroup) : "Not Joined"}</div>
        <div class="stat-sub">${ov.ad.joined ? `${esc(ov.ad.domain_controller)} · ${ov.ad.time_offset_ms}ms skew` : "Join AD for domain permissions"}</div>
        <div style="margin-top:9px;"><span class="status-pill ${ov.ad.healthy ? "pill-ok" : "pill-err"}">${ov.ad.healthy ? "Trust Healthy" : "Action Needed"}</span></div>
      </div>

      <div class="stat-card">
        <div class="stat-top">
          <span class="stat-label">Shares &amp; Protocols</span>
          <span class="stat-ico info"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path></svg></span>
        </div>
        <div class="stat-value">${ov.shares_count} Share(s)</div>
        <div class="stat-sub">${ov.connected_users} active SMB session(s)</div>
        <div style="margin-top:9px; display:flex; gap:5px; flex-wrap:wrap;">
          <span class="status-pill ${ov.services.smbd?.status === "running" ? "pill-ok" : "pill-err"}">SMB</span>
          <span class="status-pill ${ov.services["nfs-server"]?.status === "running" ? "pill-ok" : "pill-err"}">NFS</span>
          ${pBadge("FTPS", Boolean(p.ftp?.enabled && p.ftp?.status === "running"))}
          ${pBadge("SFTP", Boolean(p.sftp?.enabled))}
          ${pBadge("WebDAV", Boolean(p.webdav?.enabled && p.webdav?.status === "running"))}
          ${pBadge("iSCSI", iscsiCount > 0)}
          ${pBadge("S3", Boolean(p.s3?.enabled && p.s3?.status === "running"))}
        </div>
      </div>

      <div class="stat-card">
        <div class="stat-top">
          <span class="stat-label">VM Resources</span>
          <span class="stat-ico"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg></span>
        </div>
        <div class="stat-value">${ov.cpu_percent}% CPU</div>
        <div class="stat-sub">RAM ${memPct}% · NIC ${ov.throughput?.rx_kbps || 0}↓ / ${ov.throughput?.tx_kbps || 0}↑ KB/s</div>
        <div class="sparkline-wrap" style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
          ${renderSparkline(state.cpuHistory, "#0b65c2")}
          ${renderSparkline(state.netHistory, "#0ea5e9")}
        </div>
      </div>
    </div>

    ${!setupDone ? `
      <div class="card" style="margin-bottom:16px;">
        <div class="card-title">Getting Started</div>
        <div class="quick-grid">
          <button class="quick-tile" id="qa-wizard"><strong>Run Setup Wizard</strong><span>Guided 4-step initial configuration</span></button>
          <button class="quick-tile" data-go-tab="network"><strong>Configure DNS &amp; NTP</strong><span>Point to AD Domain Controllers</span></button>
          <button class="quick-tile" data-go-tab="ad"><strong>Join Active Directory</strong><span>Enable centralized user permissions</span></button>
          <button class="quick-tile" id="qa-create-share"><strong>Create First Share</strong><span>Publish an SMB or NFS folder</span></button>
        </div>
      </div>
    ` : ""}

    <div class="grid-2">
      <div class="card">
        <div class="card-title">
          <span>Core Services</span>
          <button class="btn btn-xs btn-secondary" data-go-tab="protocols">Manage All Protocols →</button>
        </div>
        ${renderServiceRows(ov.services)}
        <div class="section-label">Additional File &amp; Block Protocols</div>
        ${renderExtraProtocolRows(p, ov.fqdn)}
      </div>

      <div class="card">
        <div class="card-title">Appliance Summary</div>
        <div class="service-row"><span><strong>Web Security</strong></span><span class="status-pill pill-ok">HTTPS (:443)</span></div>
        <div class="service-row"><span><strong>OS Protection</strong></span><span class="status-pill ${ov.lock_state?.locked ? "pill-ok" : "pill-warn"}">${ov.lock_state?.locked ? "Locked" : "Unlocked"}</span></div>
        <div class="service-row"><span><strong>IP Address</strong></span><code>${esc(ov.ip_address)}</code></div>
        <div class="service-row"><span><strong>SMB Path</strong></span><code>\\\\${esc(ov.fqdn)}\\&lt;share&gt;</code></div>
        <div class="service-row"><span><strong>NFS Mount</strong></span><code>${esc(ov.fqdn)}:/srv/shares/&lt;disk&gt;/&lt;share&gt;</code></div>
        <div class="service-row"><span><strong>FTPS / SFTP</strong></span><code>${esc(ov.fqdn)} (:21 / :22)</code></div>
        <div class="service-row"><span><strong>WebDAV URL</strong></span><code>https://${esc(ov.fqdn)}/webdav/</code></div>
        <div class="service-row"><span><strong>S3 Endpoint</strong></span><code>https://${esc(ov.fqdn)}:${p.s3?.tls_port || 9443}</code></div>
        <div class="service-row"><span><strong>iSCSI Target</strong></span><code>${esc(ov.fqdn)}:3260 (${iscsiCount} LUN)</code></div>
        <div class="service-row"><span><strong>RAM Usage</strong></span><span>${ov.memory_used_mb} / ${ov.memory_total_mb} MB</span></div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Live Activity Monitor</span>
        <button class="btn btn-xs btn-secondary" id="sys-refresh-mon">Refresh</button>
      </div>
      <div class="subtab-bar">
        <button class="subtab ${state.monitorTab === "sessions" ? "active" : ""}" data-mon-tab="sessions">SMB Sessions (${state.sessions.length})</button>
        <button class="subtab ${state.monitorTab === "locks" ? "active" : ""}" data-mon-tab="locks">Open Files &amp; Locks (${state.locks.length})</button>
        <button class="subtab ${state.monitorTab === "nfs" ? "active" : ""}" data-mon-tab="nfs">NFS Exports (${(state.nfsStatus?.exports || []).length})</button>
        <button class="subtab ${state.monitorTab === "protocols" ? "active" : ""}" data-mon-tab="protocols">Storage Protocols (7)</button>
      </div>

      ${state.monitorTab === "sessions" ? `
        <div class="perm-table-wrap">
          <table class="data-table">
            <thead><tr><th>AD User</th><th>Client IP</th><th>Shares</th><th>Protocol</th><th class="num">Action</th></tr></thead>
            <tbody>
              ${state.sessions.length === 0 ? `<tr><td colspan="5" class="empty-state">No active SMB sessions.</td></tr>` :
                state.sessions.map((s) => `
                  <tr>
                    <td><strong>${esc(s.username)}</strong><div class="field-hint">${esc(s.group || "")}</div></td>
                    <td><code>${esc(s.client_ip)}</code></td>
                    <td>${(s.shares || []).map((sh) => `<span class="tag tag-user">${esc(sh)}</span>`).join(" ") || "—"}</td>
                    <td><span class="tag">${esc(s.protocol)}</span> <span class="field-hint">${esc(s.signing || "")}</span></td>
                    <td class="num"><button class="btn btn-xs btn-danger-outline" data-disc-pid="${s.pid}">Disconnect</button></td>
                  </tr>
                `).join("")}
            </tbody>
          </table>
        </div>
      ` : ""}

      ${state.monitorTab === "locks" ? `
        <div class="perm-table-wrap">
          <table class="data-table">
            <thead><tr><th>File / Folder</th><th>Mode</th><th>Access</th><th>Share Path</th></tr></thead>
            <tbody>
              ${state.locks.length === 0 ? `<tr><td colspan="4" class="empty-state">No open locked files.</td></tr>` :
                state.locks.map((l) => `
                  <tr>
                    <td><strong>${esc(l.filename)}</strong></td>
                    <td><span class="tag">${esc(l.mode)}</span></td>
                    <td><code>${esc(l.access || "")}</code></td>
                    <td class="field-hint">${esc(l.share_path)}</td>
                  </tr>
                `).join("")}
            </tbody>
          </table>
        </div>
      ` : ""}

      ${state.monitorTab === "nfs" ? `
        ${(state.nfsStatus?.exports || []).length === 0
          ? `<div class="empty-state">No active NFS exports configured. Enable NFS inside any share's <strong>Protocols</strong> tab.</div>`
          : `<div class="unc-bar" style="flex-direction:column; align-items:flex-start; margin-bottom:10px;">${state.nfsStatus.exports.map((ex) => `<div>${esc(ex)}</div>`).join("")}</div>`}
        ${(state.nfsStatus?.clients || []).length ? `
          <div class="perm-table-wrap">
            <table class="data-table"><thead><tr><th>State</th><th>Local</th><th>Client</th></tr></thead><tbody>
              ${state.nfsStatus.clients.map((c) => `<tr><td><span class="status-pill pill-ok">${esc(c.state)}</span></td><td><code>${esc(c.local)}</code></td><td><code>${esc(c.remote)}</code></td></tr>`).join("")}
            </tbody></table>
          </div>
        ` : ""}
      ` : ""}

      ${state.monitorTab === "protocols" ? `
        <div class="perm-table-wrap">
          <table class="data-table">
            <thead><tr><th>Protocol</th><th>Status</th><th>Port / Endpoint</th><th class="num">Manage</th></tr></thead>
            <tbody>
              <tr><td><strong>SMB (CIFS)</strong></td><td><span class="status-pill ${ov.services.smbd?.status === "running" ? "pill-ok" : "pill-err"}">${esc(ov.services.smbd?.status || "stopped")}</span></td><td><code>\\\\${esc(ov.fqdn)}\\&lt;share&gt;</code> (:445)</td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="shares">Shares</button></td></tr>
              <tr><td><strong>NFS</strong></td><td><span class="status-pill ${ov.services["nfs-server"]?.status === "running" ? "pill-ok" : "pill-err"}">${esc(ov.services["nfs-server"]?.status || "stopped")}</span></td><td><code>${esc(ov.fqdn)}:/srv/shares/…</code> (:2049)</td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="shares">Shares</button></td></tr>
              <tr><td><strong>FTP / FTPS</strong></td><td><span class="status-pill ${p.ftp?.enabled && p.ftp?.status === "running" ? "pill-ok" : "pill-info"}">${p.ftp?.enabled ? esc(p.ftp.status) : "disabled"}</span></td><td><code>ftps://${esc(ov.fqdn)}:${p.ftp?.port || 21}</code></td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="protocols">Configure</button></td></tr>
              <tr><td><strong>SFTP (Chroot)</strong></td><td><span class="status-pill ${p.sftp?.enabled ? "pill-ok" : "pill-info"}">${p.sftp?.enabled ? "enabled" : "disabled"}</span></td><td><code>sftp://${esc(ov.fqdn)}:${p.sftp?.port || 22}</code></td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="protocols">Configure</button></td></tr>
              <tr><td><strong>WebDAV (HTTPS)</strong></td><td><span class="status-pill ${p.webdav?.enabled && p.webdav?.status === "running" ? "pill-ok" : "pill-info"}">${p.webdav?.enabled ? esc(p.webdav.status) : "disabled"}</span></td><td><code>https://${esc(ov.fqdn)}/webdav/</code></td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="protocols">Configure</button></td></tr>
              <tr><td><strong>S3 Object Storage</strong></td><td><span class="status-pill ${p.s3?.enabled && p.s3?.status === "running" ? "pill-ok" : "pill-info"}">${p.s3?.enabled ? esc(p.s3.status) : "disabled"}</span></td><td><code>https://${esc(ov.fqdn)}:${p.s3?.tls_port || 9443}</code></td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="protocols">Configure</button></td></tr>
              <tr><td><strong>iSCSI Target</strong></td><td><span class="status-pill ${iscsiCount > 0 ? "pill-ok" : "pill-info"}">${iscsiCount} LUN(s)</span></td><td><code>${esc(ov.fqdn)}:3260</code></td><td class="num"><button class="btn btn-xs btn-secondary" data-go-tab="protocols">Configure</button></td></tr>
            </tbody>
          </table>
        </div>
      ` : ""}
    </div>
  `;

  panel.querySelector("#sys-refresh").onclick = () => loadTab("system");
  panel.querySelector("#sys-refresh-mon").onclick = () => loadTab("system");
  panel.querySelector("#sys-diagnostics").onclick = openDiagnosticsModal;
  panel.querySelector("#sys-new-share").onclick = openCreateShareModal;
  const goPw = panel.querySelector("#sys-go-pw");
  if (goPw) goPw.onclick = () => { state.settingsSection = "security"; switchTab("settings"); };
  const qaWiz = panel.querySelector("#qa-wizard");
  if (qaWiz) qaWiz.onclick = () => openSetupWizard(1);
  const qaShare = panel.querySelector("#qa-create-share");
  if (qaShare) qaShare.onclick = openCreateShareModal;

  panel.querySelector("#sys-autorefresh").onclick = () => {
    if (state.autoRefreshTimer) {
      clearInterval(state.autoRefreshTimer);
      state.autoRefreshTimer = null;
      toast("Auto-refresh disabled");
    } else {
      state.autoRefreshTimer = setInterval(() => {
        if (state.activeTab === "system" && !document.getElementById("app-shell").classList.contains("hidden")) loadTab("system");
      }, 10000);
      toast("Auto-refresh enabled (10s)");
    }
    renderSystemTab();
  };

  panel.querySelectorAll("[data-go-tab]").forEach((b) => (b.onclick = () => switchTab(b.dataset.goTab)));
  panel.querySelectorAll("[data-mon-tab]").forEach((b) => (b.onclick = () => { state.monitorTab = b.dataset.monTab; renderSystemTab(); }));
  panel.querySelectorAll("[data-disc-pid]").forEach((b) => {
    b.onclick = async () => {
      try {
        await api("/api/sessions/disconnect", { method: "POST", body: { pid: Number(b.dataset.discPid) } });
        toast(`Disconnected session PID ${b.dataset.discPid}`);
        loadTab("system");
      } catch (err) { toast(err.message, "err"); }
    };
  });
  bindServiceButtons(panel, () => loadTab("system"));
}

async function openDiagnosticsModal() {
  openModal(`<div class="modal-header"><h3>System Health Check</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><div class="empty-state">Running diagnostics…</div></div>`);
  try {
    const res = await api("/api/diagnostics");
    openModal(`
      <div class="modal-header"><h3>System Health Check</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">
        <div class="diag-summary">
          <span class="status-pill ${res.all_ok ? "pill-ok" : "pill-warn"}">${res.all_ok ? "All Checks Passed" : "Attention Needed"}</span>
          <span class="field-hint">Checked ${esc(res.checked_at)}</span>
        </div>
        <div class="check-list">
          ${res.checks.map((c) => `
            <div class="check-row">
              <div><strong>${esc(c.name)}</strong><div class="field-hint">${esc(c.detail)}</div></div>
              <span class="status-pill ${c.ok ? "pill-ok" : "pill-err"}">${c.ok ? "Pass" : "Warn"}</span>
            </div>
          `).join("")}
        </div>
      </div>
      <div class="modal-footer"><button class="btn btn-primary" data-close-modal>Done</button></div>
    `);
  } catch (err) { toast(err.message, "err"); closeModal(); }
}

/* ==================== SHARES TAB ==================== */
function renderSharesTab() {
  const panel = document.getElementById("tab-shares");
  const draft = state.shareDraft;

  panel.innerHTML = `
    <div class="page-header">
      <div>
        <h2>Shared Folders</h2>
        <p>Manage SMB &amp; NFS shares, Active Directory permissions, files, recycle bin, and snapshots.</p>
      </div>
      <button class="btn btn-sm btn-primary" id="btn-new-share">+ New Share</button>
    </div>

    ${state.shares.length === 0 ? `
      <div class="card empty-state">
        <p><strong>No shared folders configured yet.</strong></p>
        <button class="btn btn-primary" id="empty-new-share" style="margin-top:8px;">+ Create First Share</button>
      </div>
    ` : `
      <div class="shares-layout">
        <div class="card share-list-card">
          ${state.shares.map((s) => `
            <button class="share-item ${s.name === state.selectedShareName ? "active" : ""}" data-select-share="${esc(s.name)}">
              <div class="share-item-top">
                <span>${esc(s.name)}</span>
                <span class="tag">${s.used_gb} GB</span>
              </div>
              <div class="share-item-desc">${esc(s.description || s.path)}</div>
              <div class="share-item-meta">
                ${s.smb_enabled !== false ? `<span class="tag tag-user">SMB</span>` : ""}
                ${s.nfs_enabled ? `<span class="tag tag-group">NFS</span>` : ""}
                ${s.ransomware_shield ? `<span class="tag">Shield</span>` : ""}
                <span>${s.permissions.length} rule(s)</span>
              </div>
              ${s.quota?.enabled ? `<div class="progress-track" style="margin-top:6px; height:5px;"><div class="progress-fill ${s.quota.exceeded ? "danger" : s.quota.percent > 80 ? "warn" : ""}" style="width:${Math.min(100, s.quota.percent)}%"></div></div><div class="field-hint">${s.quota.used_gb} / ${s.quota.quota_gb} GB · ${s.hard_quota?.enforced ? "Hard Kernel" : "Soft Only"}</div>` : ""}
            </button>
          `).join("")}
        </div>

        <div class="card">
          ${draft ? renderShareDetail(draft) : `<div class="empty-state">Select a share to manage.</div>`}
        </div>
      </div>
    `}
  `;

  panel.querySelector("#btn-new-share")?.addEventListener("click", openCreateShareModal);
  panel.querySelector("#empty-new-share")?.addEventListener("click", openCreateShareModal);
  panel.querySelectorAll("[data-select-share]").forEach((btn) => {
    btn.onclick = async () => {
      state.selectedShareName = btn.dataset.selectShare;
      if (state.activeAppId !== "files") state.shareSubTab = "permissions";
      const found = state.shares.find((s) => s.name === state.selectedShareName);
      state.shareDraft = found ? JSON.parse(JSON.stringify(found)) : null;
      renderSharesTab();
      if (found && state.shareSubTab === "subfolders") await loadSubfolders(found.name, "");
    };
  });
  if (draft) bindShareDetailEvents(panel, draft);
}

function renderPermMatrixRows(permissions, scope = "share") {
  if (!permissions.length) {
    return `<tr><td colspan="3" class="empty-state">No AD users or groups assigned. Click <strong>+ Add AD User / Group</strong>.</td></tr>`;
  }
  const levels = [["none", "None"], ["read", "Read"], ["write", "Read / Write"], ["full", "Full"], ["deny", "Deny"]];
  return permissions.map((entry, idx) => `
    <tr>
      <td>
        <span class="tag ${entry.kind === "group" ? "tag-group" : "tag-user"}">${entry.kind === "group" ? "GROUP" : "USER"}</span>
        <strong style="margin-left:7px;">${esc(entry.principal)}</strong>
      </td>
      <td>
        <div class="perm-radio-group">
          ${levels.map(([lvl, lbl]) => `<button type="button" class="perm-btn ${entry.level === lvl ? `active-${lvl}` : ""}" data-${scope}-perm-idx="${idx}" data-level="${lvl}">${lbl}</button>`).join("")}
        </div>
      </td>
      <td class="num"><button type="button" class="btn btn-xs btn-secondary" data-${scope}-remove-idx="${idx}">Remove</button></td>
    </tr>
  `).join("");
}

function renderShareDetail(draft) {
  return `
    <div style="display:flex; align-items:flex-start; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:12px;">
      <div>
        <h3 style="margin:0; font-size:18px;">${esc(draft.name)}</h3>
        <div class="field-hint">${esc(draft.path)}</div>
      </div>
      <div class="row-actions">
        <button class="btn btn-sm btn-danger-outline" id="btn-delete-share">Delete</button>
        <button class="btn btn-sm btn-primary" id="btn-save-share">Save Changes</button>
      </div>
    </div>

    <div class="unc-bar">
      <span>${esc(draft.unc_path)}</span>
      <button type="button" class="btn btn-xs btn-secondary" id="btn-copy-unc">Copy</button>
    </div>

    <div class="subtab-bar">
      <button class="subtab ${state.shareSubTab === "permissions" ? "active" : ""}" data-subtab="permissions">Permissions</button>
      <button class="subtab ${state.shareSubTab === "protocols" ? "active" : ""}" data-subtab="protocols">Protocols</button>
      <button class="subtab ${state.shareSubTab === "subfolders" ? "active" : ""}" data-subtab="subfolders">Files</button>
      <button class="subtab ${state.shareSubTab === "recycle" ? "active" : ""}" data-subtab="recycle">Recycle Bin</button>
      <button class="subtab ${state.shareSubTab === "snapshots" ? "active" : ""}" data-subtab="snapshots">Snapshots</button>
      <button class="subtab ${state.shareSubTab === "settings" ? "active" : ""}" data-subtab="settings">Settings</button>
    </div>

    ${state.shareSubTab === "permissions" ? `
      <div style="display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:10px; flex-wrap:wrap;">
        <span class="field-hint" style="margin:0;">Changes sync with Windows File Explorer (<code>acl_xattr</code> + Winbind).</span>
        <button type="button" class="btn btn-sm btn-secondary" id="btn-add-principal">+ Add AD User / Group</button>
      </div>
      <div class="perm-table-wrap">
        <table class="data-table">
          <thead><tr><th>AD User / Group</th><th>Access Level</th><th class="num">Action</th></tr></thead>
          <tbody>${renderPermMatrixRows(draft.permissions, "share")}</tbody>
        </table>
      </div>
    ` : ""}

    ${state.shareSubTab === "protocols" ? `
      <div class="section-label" style="margin-top:0;">SMB (Windows / macOS)</div>
      <label class="checkbox-row"><input type="checkbox" id="proto-smb-enabled" ${draft.smb_enabled !== false ? "checked" : ""} /><span>Enable SMB sharing — path <code>${esc(draft.unc_path)}</code></span></label>
      <div class="section-label">NFS (Linux / Hypervisors)</div>
      <label class="checkbox-row"><input type="checkbox" id="proto-nfs-enabled" ${draft.nfs_enabled ? "checked" : ""} /><span>Export folder via NFS</span></label>
      <div class="field" style="margin-top:8px;">
        <label for="proto-nfs-clients">Allowed NFS Clients (IP, CIDR, or hostname — blank = *)</label>
        <input id="proto-nfs-clients" type="text" value="${esc((draft.nfs_allowed_clients || []).join(", "))}" placeholder="10.20.30.0/24, 10.20.30.50" />
        <div class="field-hint">Mount command: <code>mount -t nfs ${esc(draft.nfs_path || draft.path)} /mnt/${esc(draft.name.toLowerCase())}</code></div>
      </div>
      <div class="form-row">
        <label class="checkbox-row"><input type="checkbox" id="proto-nfs-ro" ${draft.nfs_read_only ? "checked" : ""} /><span>Read-only export</span></label>
        <label class="checkbox-row"><input type="checkbox" id="proto-nfs-squash" ${draft.nfs_root_squash !== false ? "checked" : ""} /><span>Root squash (recommended)</span></label>
      </div>
      <div class="section-label">Additional Protocols Access (Managed in File Services)</div>
      <div class="perm-table-wrap">
        <table class="data-table">
          <thead><tr><th>Protocol</th><th>Status</th><th>Path / Endpoint</th></tr></thead>
          <tbody>
            ${(() => {
              const p = state.protocols || {};
              const host = state.overview?.fqdn || window.location.hostname;
              const rel = (draft.path || "").replace(/^\/srv\/shares\/?/, "");
              return `
                <tr><td><strong>FTP / FTPS</strong></td><td><span class="status-pill ${p.ftp?.enabled && p.ftp?.status === "running" ? "pill-ok" : "pill-info"}">${p.ftp?.enabled ? esc(p.ftp.status) : "Disabled"}</span></td><td><code>/${esc(rel)}</code> (port ${p.ftp?.port || 21})</td></tr>
                <tr><td><strong>SFTP (Chroot)</strong></td><td><span class="status-pill ${p.sftp?.enabled ? "pill-ok" : "pill-info"}">${p.sftp?.enabled ? "Enabled" : "Disabled"}</span></td><td><code>/${esc(rel)}</code> (port ${p.sftp?.port || 22})</td></tr>
                <tr><td><strong>WebDAV (HTTPS)</strong></td><td><span class="status-pill ${p.webdav?.enabled && p.webdav?.status === "running" ? "pill-ok" : "pill-info"}">${p.webdav?.enabled ? esc(p.webdav.status) : "Disabled"}</span></td><td><code>https://${esc(host)}/webdav/${esc(rel)}</code></td></tr>
                <tr><td><strong>S3 &amp; iSCSI</strong></td><td><span class="status-pill ${(p.s3?.enabled || (p.iscsi?.targets || []).length > 0) ? "pill-ok" : "pill-info"}">${p.s3?.enabled ? "S3 On" : "S3 Off"} · ${(p.iscsi?.targets || []).length} LUN</span></td><td><code>:${p.s3?.tls_port || 9443}</code> / <code>:3260</code></td></tr>
              `;
            })()}
          </tbody>
        </table>
      </div>
      <div style="margin-top:10px;"><button type="button" class="btn btn-xs btn-secondary" id="proto-open-services">Configure FTP / SFTP / WebDAV / S3 / iSCSI →</button></div>
    ` : ""}

    ${state.shareSubTab === "subfolders" ? `<div id="subfolder-browser"><div class="empty-state">Loading files…</div></div>` : ""}
    ${state.shareSubTab === "recycle" ? `<div id="recycle-browser"><div class="empty-state">Loading Recycle Bin…</div></div>` : ""}
    ${state.shareSubTab === "snapshots" ? `<div id="snapshots-browser"><div class="empty-state">Loading snapshots…</div></div>` : ""}

    ${state.shareSubTab === "settings" ? `
      <div class="section-label" style="margin-top:0;">General</div>
      <div class="field"><label>Description</label><input id="edit-share-desc" type="text" value="${esc(draft.description)}" /></div>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-browseable" ${draft.browseable ? "checked" : ""} /><span>Show share in network browser</span></label>

      <div class="section-label">Security &amp; Compliance</div>
      <div class="field" style="max-width:300px;">
        <label>SMB3 Encryption</label>
        <select id="edit-share-encrypt">
          <option value="off" ${draft.smb_encrypt === "off" ? "selected" : ""}>Off (trusted LAN)</option>
          <option value="desired" ${(draft.smb_encrypt || "desired") === "desired" ? "selected" : ""}>Desired (recommended)</option>
          <option value="required" ${draft.smb_encrypt === "required" ? "selected" : ""}>Required (strict)</option>
        </select>
      </div>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-abe" ${draft.access_based_enum !== false ? "checked" : ""} /><span>Access-Based Enumeration (<code>hide unreadable</code>)</span></label>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-audit" ${draft.full_audit !== false ? "checked" : ""} /><span>File Access Audit Logging (<code>vfs_full_audit</code>)</span></label>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-shield" ${draft.ransomware_shield ? "checked" : ""} /><span>Ransomware Shield (<code>veto files</code> + canary watch)</span></label>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-acl" ${draft.windows_acls ? "checked" : ""} /><span>Windows ACL Compatibility (<code>acl_xattr</code>)</span></label>

      <div class="section-label">Storage &amp; Recovery</div>
      <div class="form-row">
        <div class="field">
          <label>Quota Limit (GB, 0 = unlimited)</label>
          <input id="edit-share-quota" type="number" min="0" value="${Number(draft.quota_gb || 0)}" />
          <div class="field-hint">${draft.hard_quota?.enforced ? `Hard kernel enforced (${esc(draft.hard_quota.type || "project quota")}, ID ${esc(draft.hard_quota.project_id ?? "—")})` : "Enable prjquota on mount in Storage Manager for hard kernel write blocking."}</div>
        </div>
        <div class="field">
          <label>Recycle Bin Auto-Purge</label>
          <select id="edit-share-retention">
            <option value="0" ${Number(draft.recycle_retention_days) === 0 ? "selected" : ""}>Keep forever</option>
            <option value="7" ${Number(draft.recycle_retention_days) === 7 ? "selected" : ""}>After 7 days</option>
            <option value="30" ${Number(draft.recycle_retention_days ?? 30) === 30 ? "selected" : ""}>After 30 days</option>
            <option value="90" ${Number(draft.recycle_retention_days) === 90 ? "selected" : ""}>After 90 days</option>
          </select>
        </div>
      </div>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-recycle" ${draft.recycle_bin ? "checked" : ""} /><span>Enable Network Recycle Bin</span></label>
      <label class="checkbox-row"><input type="checkbox" id="edit-share-snaps" ${draft.snapshots_enabled ? "checked" : ""} /><span>Daily Hardlink Snapshots (<code>shadow_copy2</code>)</span></label>
    ` : ""}
  `;
}

function bindShareDetailEvents(panel, draft) {
  panel.querySelectorAll("[data-subtab]").forEach((btn) => {
    btn.onclick = async () => {
      state.shareSubTab = btn.dataset.subtab;
      renderSharesTab();
      if (state.shareSubTab === "subfolders") await loadSubfolders(draft.name, "");
      if (state.shareSubTab === "recycle") await loadRecycleBin(draft.name);
      if (state.shareSubTab === "snapshots") await loadSnapshots(draft.name);
    };
  });

  panel.querySelector("#btn-copy-unc").onclick = async () => {
    try { await navigator.clipboard.writeText(draft.unc_path); toast("Copied UNC path"); }
    catch { toast(draft.unc_path); }
  };

  panel.querySelector("#btn-save-share").onclick = async () => {
    try {
      const updated = await api(`/api/shares/${encodeURIComponent(draft.name)}`, {
        method: "PUT",
        body: {
          description: draft.description,
          smb_enabled: draft.smb_enabled !== false,
          browseable: draft.browseable,
          recycle_bin: draft.recycle_bin,
          recycle_retention_days: Number(draft.recycle_retention_days ?? 30),
          windows_acls: draft.windows_acls,
          access_based_enum: draft.access_based_enum !== false,
          smb_encrypt: draft.smb_encrypt || "desired",
          full_audit: draft.full_audit !== false,
          quota_gb: Number(draft.quota_gb || 0),
          snapshots_enabled: Boolean(draft.snapshots_enabled),
          ransomware_shield: Boolean(draft.ransomware_shield),
          nfs_enabled: Boolean(draft.nfs_enabled),
          nfs_allowed_clients: draft.nfs_allowed_clients || [],
          nfs_read_only: Boolean(draft.nfs_read_only),
          nfs_root_squash: draft.nfs_root_squash !== false,
          permissions: draft.permissions,
        },
      });
      const idx = state.shares.findIndex((s) => s.name === updated.name);
      if (idx >= 0) state.shares[idx] = updated;
      state.shareDraft = JSON.parse(JSON.stringify(updated));
      toast(`Saved '${updated.name}'`);
      renderSharesTab();
    } catch (err) { toast(err.message, "err"); }
  };

  panel.querySelector("#btn-delete-share").onclick = () => {
    openModal(`
      <div class="modal-header"><h3>Delete Share "${esc(draft.name)}"</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">
        <p style="margin-top:0;">Removes SMB/NFS export for <strong>${esc(draft.name)}</strong>.</p>
        <label class="checkbox-row"><input type="checkbox" id="del-remove-files" /><span>Also permanently delete files in <code>${esc(draft.path)}</code></span></label>
      </div>
      <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-danger" id="confirm-delete-share">Delete Share</button></div>
    `);
    document.getElementById("confirm-delete-share").onclick = async () => {
      try {
        await api(`/api/shares/${encodeURIComponent(draft.name)}?remove_files=${document.getElementById("del-remove-files").checked}`, { method: "DELETE" });
        closeModal();
        state.selectedShareName = null;
        toast(`Deleted '${draft.name}'`);
        loadTab("shares");
      } catch (err) { toast(err.message, "err"); }
    };
  };

  if (state.shareSubTab === "permissions") {
    panel.querySelectorAll("[data-share-perm-idx]").forEach((b) => (b.onclick = () => { draft.permissions[Number(b.dataset.sharePermIdx)].level = b.dataset.level; renderSharesTab(); }));
    panel.querySelectorAll("[data-share-remove-idx]").forEach((b) => (b.onclick = () => { draft.permissions.splice(Number(b.dataset.shareRemoveIdx), 1); renderSharesTab(); }));
    panel.querySelector("#btn-add-principal")?.addEventListener("click", () => openPrincipalPickerModal((entry) => {
      if (!draft.permissions.some((p) => p.principal.toLowerCase() === entry.principal.toLowerCase())) {
        draft.permissions.push({ principal: entry.principal, kind: entry.kind, level: "read" });
      }
      renderSharesTab();
    }));
  }

  if (state.shareSubTab === "protocols") {
    panel.querySelector("#proto-smb-enabled").onchange = (e) => (draft.smb_enabled = e.target.checked);
    panel.querySelector("#proto-nfs-enabled").onchange = (e) => (draft.nfs_enabled = e.target.checked);
    panel.querySelector("#proto-nfs-clients").oninput = (e) => (draft.nfs_allowed_clients = e.target.value.split(",").map((s) => s.trim()).filter(Boolean));
    panel.querySelector("#proto-nfs-ro").onchange = (e) => (draft.nfs_read_only = e.target.checked);
    panel.querySelector("#proto-nfs-squash").onchange = (e) => (draft.nfs_root_squash = e.target.checked);
    panel.querySelector("#proto-open-services")?.addEventListener("click", () => openApp("protocols"));
  }

  if (state.shareSubTab === "settings") {
    panel.querySelector("#edit-share-desc").oninput = (e) => (draft.description = e.target.value);
    panel.querySelector("#edit-share-browseable").onchange = (e) => (draft.browseable = e.target.checked);
    panel.querySelector("#edit-share-encrypt").onchange = (e) => (draft.smb_encrypt = e.target.value);
    panel.querySelector("#edit-share-abe").onchange = (e) => (draft.access_based_enum = e.target.checked);
    panel.querySelector("#edit-share-audit").onchange = (e) => (draft.full_audit = e.target.checked);
    panel.querySelector("#edit-share-shield").onchange = (e) => (draft.ransomware_shield = e.target.checked);
    panel.querySelector("#edit-share-acl").onchange = (e) => (draft.windows_acls = e.target.checked);
    panel.querySelector("#edit-share-quota").oninput = (e) => (draft.quota_gb = Number(e.target.value || 0));
    panel.querySelector("#edit-share-retention").onchange = (e) => (draft.recycle_retention_days = Number(e.target.value));
    panel.querySelector("#edit-share-recycle").onchange = (e) => (draft.recycle_bin = e.target.checked);
    panel.querySelector("#edit-share-snaps").onchange = (e) => (draft.snapshots_enabled = e.target.checked);
  }
}

async function loadSubfolders(shareName, relPath, showHidden = false) {
  const box = document.getElementById("subfolder-browser");
  if (!box) return;
  try {
    const data = await api(`/api/shares/${encodeURIComponent(shareName)}/folders?path=${encodeURIComponent(relPath)}&show_hidden=${showHidden}`);
    const folders = data.folders || [];
    const files = data.files || [];
    state.subfolderState = { ...data, showHidden };

    const crumbs = data.current_path ? data.current_path.split("/") : [];
    const crumbHtml = [
      `<button class="crumb-btn" data-crumb="">${esc(shareName)}</button>`,
      ...crumbs.map((seg, i) => `<span class="crumb-sep">/</span><button class="crumb-btn" data-crumb="${esc(crumbs.slice(0, i + 1).join("/"))}">${esc(seg)}</button>`),
    ].join("");
    const folderIco = `<svg class="ico-folder" viewBox="0 0 24 24" width="15" height="15" fill="currentColor"><path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2z"/></svg>`;
    const fileIco = `<svg class="ico-file" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;

    const rows = [
      ...folders.map((f) => `
        <tr class="entry-row" data-filter-text="${esc(f.name.toLowerCase())}">
          <td><input type="checkbox" class="sf-sel" value="${esc(f.path)}" /></td>
          <td><div class="entry-name">${folderIco}<button class="entry-link" data-sf-open="${esc(f.path)}">${esc(f.name)}</button></div></td>
          <td>${f.item_count ?? 0} item(s)</td>
          <td>${esc(f.owner || "—")}</td>
          <td style="white-space:nowrap;">${esc(f.modified_at || "—")}</td>
          <td class="num"><div class="row-actions">
            <button class="btn btn-xs btn-secondary" data-sf-open="${esc(f.path)}">Open</button>
            <button class="btn btn-xs btn-secondary" data-sf-menu="${esc(f.path)}" data-sf-name="${esc(f.name)}" data-sf-kind="dir">⋯</button>
          </div></td>
        </tr>
      `),
      ...files.map((fl) => `
        <tr class="entry-row" data-filter-text="${esc(fl.name.toLowerCase())}">
          <td><input type="checkbox" class="sf-sel" value="${esc(fl.path)}" /></td>
          <td><div class="entry-name">${fileIco}<span>${esc(fl.name)}</span></div></td>
          <td>${fmtBytes(fl.size_bytes)}</td>
          <td>${esc(fl.owner || "—")}</td>
          <td style="white-space:nowrap;">${esc(fl.modified_at || "—")}</td>
          <td class="num"><div class="row-actions">
            <button class="btn btn-xs btn-secondary" data-sf-preview="${esc(fl.path)}" data-sf-name="${esc(fl.name)}">Preview</button>
            <a class="btn btn-xs btn-secondary" href="/api/shares/${encodeURIComponent(shareName)}/files/download?path=${encodeURIComponent(fl.path)}" download="${esc(fl.name)}">Download</a>
            <button class="btn btn-xs btn-secondary" data-sf-menu="${esc(fl.path)}" data-sf-name="${esc(fl.name)}" data-sf-kind="file">⋯</button>
          </div></td>
        </tr>
      `),
    ];

    box.innerHTML = `
      <div class="explorer-toolbar">
        <div class="breadcrumbs">${crumbHtml}</div>
        <div class="explorer-controls">
          <input id="sf-filter" class="compact-input" type="text" placeholder="Filter files…" />
          <label class="field-hint" style="margin:0; display:inline-flex; align-items:center; gap:4px; cursor:pointer;">
            <input type="checkbox" id="sf-show-hidden" ${showHidden ? "checked" : ""} /> Hidden
          </label>
          <button class="btn btn-xs btn-danger-outline hidden" id="sf-bulk-del">Delete (0)</button>
          <input type="file" id="sf-upload-input" class="hidden" multiple />
          <a class="btn btn-xs btn-secondary" href="/api/shares/${encodeURIComponent(shareName)}/folders/zip?path=${encodeURIComponent(data.current_path || "")}">↓ ZIP</a>
          <button class="btn btn-xs btn-secondary" id="sf-upload-btn">↑ Upload</button>
          <button class="btn btn-xs btn-primary" id="sf-create">+ Folder</button>
        </div>
      </div>
      <div id="sf-upload-progress" class="hidden" style="margin-bottom:8px;">
        <div class="field-hint" id="sf-upload-label">Uploading…</div>
        <div class="progress-track"><div class="progress-fill" id="sf-upload-bar" style="width:0%"></div></div>
      </div>
      <div class="perm-table-wrap" id="sf-dropzone">
        <table class="data-table">
          <thead><tr><th style="width:32px;"><input type="checkbox" id="sf-sel-all" /></th><th>Name</th><th>Size</th><th>Owner</th><th>Modified</th><th class="num">Actions</th></tr></thead>
          <tbody id="sf-tbody">
            ${rows.length === 0 ? `<tr><td colspan="6" class="empty-state">Empty folder — drag &amp; drop files here or click <strong>↑ Upload</strong>.</td></tr>` : rows.join("")}
          </tbody>
        </table>
      </div>
      <div class="field-hint" style="margin-top:6px;">${folders.length} folder(s) · ${files.length} file(s) · Drag &amp; drop supported</div>
    `;

    box.querySelectorAll("[data-crumb]").forEach((b) => (b.onclick = () => loadSubfolders(shareName, b.dataset.crumb, showHidden)));
    box.querySelector("#sf-show-hidden").onchange = (e) => loadSubfolders(shareName, data.current_path, e.target.checked);
    box.querySelector("#sf-filter").oninput = (e) => {
      const q = e.target.value.toLowerCase();
      box.querySelectorAll("#sf-tbody tr[data-filter-text]").forEach((tr) => (tr.style.display = tr.dataset.filterText.includes(q) ? "" : "none"));
    };

    const uploadInput = box.querySelector("#sf-upload-input");
    const uploadFiles = async (fileList) => {
      const picked = Array.from(fileList || []);
      if (!picked.length) return;
      const progWrap = box.querySelector("#sf-upload-progress");
      const progLbl = box.querySelector("#sf-upload-label");
      const progBar = box.querySelector("#sf-upload-bar");
      progWrap.classList.remove("hidden");
      for (const f of picked) {
        progLbl.textContent = `Uploading ${f.name} (${fmtBytes(f.size)})…`;
        progBar.style.width = "0%";
        await new Promise((resolve) => {
          const fd = new FormData();
          fd.append("path", data.current_path || "");
          fd.append("file", f);
          const xhr = new XMLHttpRequest();
          xhr.open("POST", `/api/shares/${encodeURIComponent(shareName)}/files/upload`);
          xhr.withCredentials = true;
          xhr.upload.onprogress = (ev) => { if (ev.lengthComputable) progBar.style.width = `${Math.round((ev.loaded / ev.total) * 100)}%`; };
          xhr.onload = () => {
            if (xhr.status >= 200 && xhr.status < 300) toast(`Uploaded ${f.name}`);
            else { let m = `Upload failed (${xhr.status})`; try { m = JSON.parse(xhr.responseText).detail || m; } catch {} toast(m, "err"); }
            resolve();
          };
          xhr.onerror = () => { toast(`Upload error: ${f.name}`, "err"); resolve(); };
          xhr.send(fd);
        });
      }
      progWrap.classList.add("hidden");
      uploadInput.value = "";
      loadSubfolders(shareName, data.current_path, showHidden);
    };
    box.querySelector("#sf-upload-btn").onclick = () => uploadInput.click();
    uploadInput.onchange = () => uploadFiles(uploadInput.files);
    const dz = box.querySelector("#sf-dropzone");
    dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("dropzone-active"); };
    dz.ondragleave = () => dz.classList.remove("dropzone-active");
    dz.ondrop = (e) => { e.preventDefault(); dz.classList.remove("dropzone-active"); uploadFiles(e.dataTransfer?.files); };

    const bulkBtn = box.querySelector("#sf-bulk-del");
    const syncBulk = () => {
      const n = box.querySelectorAll(".sf-sel:checked").length;
      bulkBtn.classList.toggle("hidden", n === 0);
      bulkBtn.textContent = `Delete (${n})`;
    };
    box.querySelector("#sf-sel-all").onchange = (e) => { box.querySelectorAll(".sf-sel").forEach((cb) => (cb.checked = e.target.checked)); syncBulk(); };
    box.querySelectorAll(".sf-sel").forEach((cb) => (cb.onchange = syncBulk));
    bulkBtn.onclick = () => {
      const paths = Array.from(box.querySelectorAll(".sf-sel:checked")).map((cb) => cb.value);
      openModal(`
        <div class="modal-header"><h3>Delete ${paths.length} item(s)?</h3><button class="modal-close" data-close-modal>&times;</button></div>
        <div class="modal-body"><div class="inline-alert alert-warn" style="margin:0;">Selected items will be permanently removed from disk.</div></div>
        <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-danger" id="bd-go">Delete All</button></div>
      `);
      document.getElementById("bd-go").onclick = async () => {
        try {
          const out = await api(`/api/shares/${encodeURIComponent(shareName)}/files/bulk-delete`, { method: "POST", body: { paths } });
          closeModal();
          toast(`Deleted ${out.deleted} item(s)`);
          loadSubfolders(shareName, data.current_path, showHidden);
        } catch (err) { toast(err.message, "err"); }
      };
    };

    box.querySelector("#sf-create").onclick = () => {
      openModal(`
        <div class="modal-header"><h3>New Folder</h3><button class="modal-close" data-close-modal>&times;</button></div>
        <div class="modal-body"><div class="field"><label>Folder Name</label><input id="sf-name" type="text" placeholder="e.g. 2026-Audits" autofocus /></div></div>
        <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="sf-save">Create</button></div>
      `);
      document.getElementById("sf-save").onclick = async () => {
        const name = document.getElementById("sf-name").value.trim();
        const full = data.current_path ? `${data.current_path}/${name}` : name;
        try {
          await api(`/api/shares/${encodeURIComponent(shareName)}/folders`, { method: "POST", body: { relative_path: full } });
          closeModal();
          toast(`Created '${name}'`);
          loadSubfolders(shareName, data.current_path, showHidden);
        } catch (err) { toast(err.message, "err"); }
      };
    };

    box.querySelectorAll("[data-sf-open]").forEach((b) => (b.onclick = () => loadSubfolders(shareName, b.dataset.sfOpen, showHidden)));
    box.querySelectorAll("[data-sf-preview]").forEach((b) => {
      b.onclick = async () => {
        const url = `/api/shares/${encodeURIComponent(shareName)}/files/preview?path=${encodeURIComponent(b.dataset.sfPreview)}`;
        const name = b.dataset.sfName;
        const ext = name.split(".").pop().toLowerCase();
        if (["png", "jpg", "jpeg", "webp", "gif"].includes(ext)) {
          openModal(`<div class="modal-header"><h3>${esc(name)}</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body" style="text-align:center;"><img src="${url}" style="max-width:100%; max-height:65vh; border-radius:8px;" /></div>`, { wide: true });
          return;
        }
        if (ext === "pdf") { window.open(url, "_blank", "noopener"); return; }
        try {
          const res = await api(url);
          openModal(`<div class="modal-header"><h3>${esc(res.name)}</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><pre style="max-height:60vh; overflow:auto; font-size:12px; background:var(--surface); padding:12px; border:1px solid var(--border); border-radius:8px;">${esc(res.content)}</pre></div>`, { wide: true });
        } catch (err) { toast(err.message, "err"); }
      };
    });

    // Clean compact "More Actions" modal instead of 6 crowded buttons
    box.querySelectorAll("[data-sf-menu]").forEach((b) => {
      b.onclick = () => {
        const path = b.dataset.sfMenu;
        const name = b.dataset.sfName;
        const kind = b.dataset.sfKind;
        const item = (kind === "file" ? files : folders).find((x) => x.path === path);
        openModal(`
          <div class="modal-header"><h3>${esc(name)}</h3><button class="modal-close" data-close-modal>&times;</button></div>
          <div class="modal-body" style="display:flex; flex-direction:column; gap:8px;">
            <div class="field-hint" style="margin-bottom:4px;">Path: <code>/${esc(path)}</code></div>
            <button class="btn btn-secondary btn-block" id="act-acl">Edit AD Permissions (ACL)</button>
            <button class="btn btn-secondary btn-block" id="act-move">Move / Copy to Folder</button>
            <button class="btn btn-secondary btn-block" id="act-rename">Rename</button>
            <button class="btn btn-danger-outline btn-block" id="act-delete">Delete Permanently</button>
          </div>
        `);
        document.getElementById("act-acl").onclick = () => { if (item) openSubfolderACLModal(shareName, item); };
        document.getElementById("act-move").onclick = () => {
          openModal(`
            <div class="modal-header"><h3>Move / Copy "${esc(name)}"</h3><button class="modal-close" data-close-modal>&times;</button></div>
            <div class="modal-body">
              <div class="field"><label>Destination Folder (relative; blank = root)</label><input id="mv-dest" type="text" value="${esc(data.current_path || "")}" /></div>
              <label class="checkbox-row"><input type="checkbox" id="mv-copy" /><span>Copy instead of Move</span></label>
            </div>
            <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="mv-go">Apply</button></div>
          `);
          document.getElementById("mv-go").onclick = async () => {
            try {
              await api(`/api/shares/${encodeURIComponent(shareName)}/files/move`, {
                method: "POST",
                body: { relative_path: path, dest_dir: document.getElementById("mv-dest").value.trim(), copy_only: document.getElementById("mv-copy").checked },
              });
              closeModal(); toast("Done"); loadSubfolders(shareName, data.current_path, showHidden);
            } catch (err) { toast(err.message, "err"); }
          };
        };
        document.getElementById("act-rename").onclick = () => {
          openModal(`
            <div class="modal-header"><h3>Rename "${esc(name)}"</h3><button class="modal-close" data-close-modal>&times;</button></div>
            <div class="modal-body"><div class="field"><label>New Name</label><input id="rn-name" type="text" value="${esc(name)}" autofocus /></div></div>
            <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="rn-go">Rename</button></div>
          `);
          document.getElementById("rn-go").onclick = async () => {
            try {
              await api(`/api/shares/${encodeURIComponent(shareName)}/folders/rename`, {
                method: "POST",
                body: { relative_path: path, new_name: document.getElementById("rn-name").value.trim() },
              });
              closeModal(); toast("Renamed"); loadSubfolders(shareName, data.current_path, showHidden);
            } catch (err) { toast(err.message, "err"); }
          };
        };
        document.getElementById("act-delete").onclick = () => {
          openModal(`
            <div class="modal-header"><h3>Delete "${esc(name)}"?</h3><button class="modal-close" data-close-modal>&times;</button></div>
            <div class="modal-body"><div class="inline-alert alert-warn" style="margin:0;">Permanently removes <code>${esc(path)}</code>.</div></div>
            <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-danger" id="dl-go">Delete</button></div>
          `);
          document.getElementById("dl-go").onclick = async () => {
            try {
              await api(`/api/shares/${encodeURIComponent(shareName)}/folders/delete`, { method: "POST", body: { relative_path: path } });
              closeModal(); toast(`Deleted '${name}'`); loadSubfolders(shareName, data.current_path, showHidden);
            } catch (err) { toast(err.message, "err"); }
          };
        };
      };
    });
  } catch (err) {
    box.innerHTML = `<div class="inline-alert alert-error">${esc(err.message)}</div>`;
  }
}

async function loadRecycleBin(shareName) {
  const box = document.getElementById("recycle-browser");
  if (!box) return;
  try {
    const items = (await api(`/api/shares/${encodeURIComponent(shareName)}/recycle`)).items || [];
    box.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; gap:8px;">
        <span class="field-hint" style="margin:0;">${items.length} deleted file(s) available for restore.</span>
        <div class="row-actions">
          <button class="btn btn-xs btn-secondary" id="rb-refresh">Refresh</button>
          <button class="btn btn-xs btn-danger-outline" id="rb-empty-all" ${items.length ? "" : "disabled"}>Empty All</button>
        </div>
      </div>
      <div class="perm-table-wrap">
        <table class="data-table">
          <thead><tr><th>Original Path</th><th>Size</th><th>Deleted</th><th class="num">Action</th></tr></thead>
          <tbody>
            ${items.length === 0 ? `<tr><td colspan="4" class="empty-state">Recycle Bin is empty.</td></tr>` :
              items.map((it) => `<tr><td><strong>${esc(it.bin_path)}</strong></td><td>${fmtBytes(it.size_bytes)}</td><td>${esc(it.deleted_at)}</td><td class="num"><button class="btn btn-xs btn-primary" data-rb-restore="${esc(it.bin_path)}">Restore</button></td></tr>`).join("")}
          </tbody>
        </table>
      </div>
    `;
    box.querySelector("#rb-refresh").onclick = () => loadRecycleBin(shareName);
    box.querySelector("#rb-empty-all").onclick = async () => {
      try { const out = await api(`/api/shares/${encodeURIComponent(shareName)}/recycle/empty`, { method: "POST" }); toast(`Emptied (${out.removed} item(s))`); loadRecycleBin(shareName); }
      catch (err) { toast(err.message, "err"); }
    };
    box.querySelectorAll("[data-rb-restore]").forEach((btn) => (btn.onclick = async () => {
      try { const out = await api(`/api/shares/${encodeURIComponent(shareName)}/recycle/restore`, { method: "POST", body: { bin_path: btn.dataset.rbRestore } }); toast(`Restored to ${out.restored_to}`); loadRecycleBin(shareName); }
      catch (err) { toast(err.message, "err"); }
    }));
  } catch (err) { box.innerHTML = `<div class="inline-alert alert-error">${esc(err.message)}</div>`; }
}

async function loadSnapshots(shareName) {
  const box = document.getElementById("snapshots-browser");
  if (!box) return;
  try {
    const snaps = (await api(`/api/shares/${encodeURIComponent(shareName)}/snapshots`)).snapshots || [];
    box.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; gap:8px;">
        <span class="field-hint" style="margin:0;">Space-efficient hardlink snapshots for Windows <em>Previous Versions</em> (keeps last 14).</span>
        <button class="btn btn-xs btn-primary" id="snap-now">+ Take Snapshot</button>
      </div>
      <div class="perm-table-wrap">
        <table class="data-table">
          <thead><tr><th>Snapshot ID</th><th>Created</th><th class="num">Action</th></tr></thead>
          <tbody>
            ${snaps.length === 0 ? `<tr><td colspan="3" class="empty-state">No snapshots yet.</td></tr>` :
              snaps.map((s) => `<tr><td><code>${esc(s.name)}</code></td><td>${esc(s.created_at)}</td><td class="num"><button class="btn btn-xs btn-danger-outline" data-del-snap="${esc(s.name)}">Delete</button></td></tr>`).join("")}
          </tbody>
        </table>
      </div>
    `;
    box.querySelector("#snap-now").onclick = async () => {
      try { const out = await api(`/api/shares/${encodeURIComponent(shareName)}/snapshots`, { method: "POST" }); toast(`Created ${out.snapshot}`); loadSnapshots(shareName); }
      catch (err) { toast(err.message, "err"); }
    };
    box.querySelectorAll("[data-del-snap]").forEach((btn) => (btn.onclick = async () => {
      try { await api(`/api/shares/${encodeURIComponent(shareName)}/snapshots/delete`, { method: "POST", body: { snapshot: btn.dataset.delSnap } }); toast("Snapshot deleted"); loadSnapshots(shareName); }
      catch (err) { toast(err.message, "err"); }
    }));
  } catch (err) { box.innerHTML = `<div class="inline-alert alert-error">${esc(err.message)}</div>`; }
}

function openSubfolderACLModal(shareName, folder) {
  const draftPerms = JSON.parse(JSON.stringify(folder.permissions || []));
  const render = () => {
    openModal(`
      <div class="modal-header"><h3>AD ACL: ${esc(shareName)}/${esc(folder.path)}</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">
        <div style="display:flex; justify-content:flex-end; margin-bottom:10px;"><button class="btn btn-xs btn-secondary" id="sf-add-p">+ Add AD User / Group</button></div>
        <div class="perm-table-wrap">
          <table class="data-table"><thead><tr><th>AD User / Group</th><th>Access</th><th></th></tr></thead><tbody>${renderPermMatrixRows(draftPerms, "sf")}</tbody></table>
        </div>
        <label class="checkbox-row" style="margin-top:8px;"><input type="checkbox" id="sf-recursive" /><span>Apply recursively to child items</span></label>
      </div>
      <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="sf-acl-save">Apply ACL</button></div>
    `, { wide: true });
    document.querySelectorAll("[data-sf-perm-idx]").forEach((b) => (b.onclick = () => { draftPerms[Number(b.dataset.sfPermIdx)].level = b.dataset.level; render(); }));
    document.querySelectorAll("[data-sf-remove-idx]").forEach((b) => (b.onclick = () => { draftPerms.splice(Number(b.dataset.sfRemoveIdx), 1); render(); }));
    document.getElementById("sf-add-p").onclick = () => openPrincipalPickerModal((entry) => {
      if (!draftPerms.some((p) => p.principal.toLowerCase() === entry.principal.toLowerCase())) draftPerms.push({ principal: entry.principal, kind: entry.kind, level: "read" });
      render();
    });
    document.getElementById("sf-acl-save").onclick = async () => {
      try {
        await api(`/api/shares/${encodeURIComponent(shareName)}/folders/permissions`, {
          method: "PUT",
          body: { relative_path: folder.path, recursive: document.getElementById("sf-recursive").checked, permissions: draftPerms },
        });
        closeModal(); toast(`ACL updated`); loadSubfolders(shareName, state.subfolderState.current_path || "", Boolean(state.subfolderState.showHidden));
      } catch (err) { toast(err.message, "err"); }
    };
  };
  render();
}

async function openPrincipalPickerModal(onPick) {
  openModal(`
    <div class="modal-header"><h3>Add Local or Active Directory User / Group</h3><button class="modal-close" data-close-modal>&times;</button></div>
    <div class="modal-body">
      <div class="form-row">
        <div class="field"><label>Search</label><input id="pick-query" type="text" placeholder="Type name or group…" autofocus /></div>
        <div class="field"><label>Filter</label><select id="pick-kind"><option value="all">Users &amp; Groups</option><option value="group">Security Groups</option><option value="user">Users</option></select></div>
      </div>
      <div id="pick-results" class="perm-table-wrap" style="max-height:280px; overflow-y:auto;"></div>
    </div>
    <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Close</button></div>
  `, { wide: true });
  const load = async () => {
    const q = document.getElementById("pick-query").value;
    const kind = document.getElementById("pick-kind").value;
    const box = document.getElementById("pick-results");
    try {
      const items = (await api(`/api/ad/principals?q=${encodeURIComponent(q)}&kind=${kind}`)).items;
      box.innerHTML = `<table class="data-table"><tbody>${items.length === 0 ? `<tr><td class="empty-state">No matches.</td></tr>` :
        items.map((item, i) => {
          const src = (item.source || "ad").toUpperCase();
          const pname = item.principal || item.name || "";
          return `<tr><td><span class="tag ${item.kind === "group" ? "tag-group" : "tag-user"}">${item.kind.toUpperCase()}</span> <span class="status-pill ${src === "LOCAL" ? "pill-ok" : "pill-info"}" style="margin-left:4px;font-size:10px;">${src}</span> <strong style="margin-left:6px;">${esc(pname)}</strong></td><td class="num"><button class="btn btn-xs btn-primary" data-pick-idx="${i}">Add</button></td></tr>`;
        }).join("")}</tbody></table>`;
      box.querySelectorAll("[data-pick-idx]").forEach((btn) => (btn.onclick = () => { const picked = items[Number(btn.dataset.pickIdx)]; closeModal(); onPick(picked); }));
    } catch (err) { box.innerHTML = `<div class="inline-alert alert-error">${esc(err.message)}</div>`; }
  };
  document.getElementById("pick-query").oninput = load;
  document.getElementById("pick-kind").onchange = load;
  await load();
}

function openCreateShareModal() {
  const dataDisks = (state.disks || []).filter((d) => d.role === "data");
  const defaultMount = dataDisks.length ? dataDisks[0].mount_point : "";
  openModal(`
    <div class="modal-header"><h3>Create Shared Folder</h3><button class="modal-close" data-close-modal>&times;</button></div>
    <div class="modal-body">
      <div class="form-row">
        <div class="field"><label>Share Name</label><input id="cs-name" type="text" placeholder="e.g. Engineering" required autofocus /></div>
        <div class="field"><label>Data Disk</label><select id="cs-mount">${dataDisks.length ? dataDisks.map((d) => `<option value="${esc(d.mount_point)}">${esc(d.label || d.device)} — ${d.free_gb} GB free</option>`).join("") : `<option value="">No data disk mounted</option>`}</select></div>
      </div>
      <div class="field"><label>Description</label><input id="cs-desc" type="text" placeholder="Optional description" /></div>
      <div class="field"><label>Initial AD Group (Read / Write, optional)</label><input id="cs-group" type="text" placeholder="e.g. Engineering" /></div>
      <div class="form-row">
        <label class="checkbox-row"><input type="checkbox" id="cs-smb" checked /><span>Enable <strong>SMB</strong></span></label>
        <label class="checkbox-row"><input type="checkbox" id="cs-nfs" /><span>Enable <strong>NFS</strong></span></label>
      </div>
      <div class="field"><label>Allowed NFS Clients (optional)</label><input id="cs-nfs-clients" type="text" placeholder="10.20.30.0/24" /></div>
      <div class="form-row">
        <label class="checkbox-row"><input type="checkbox" id="cs-browse" checked /><span>Show in network</span></label>
        <label class="checkbox-row"><input type="checkbox" id="cs-recycle" checked /><span>Recycle Bin</span></label>
      </div>
    </div>
    <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="cs-submit" ${defaultMount ? "" : "disabled"}>Create Share</button></div>
  `);
  document.getElementById("cs-submit").onclick = async () => {
    const group = document.getElementById("cs-group").value.trim();
    const permissions = group ? [{ principal: group, kind: "group", level: "write" }] : [];
    const nfsClients = document.getElementById("cs-nfs-clients").value.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const created = await api("/api/shares", {
        method: "POST",
        body: {
          name: document.getElementById("cs-name").value.trim(),
          description: document.getElementById("cs-desc").value.trim(),
          mount_point: document.getElementById("cs-mount").value,
          smb_enabled: document.getElementById("cs-smb").checked,
          browseable: document.getElementById("cs-browse").checked,
          recycle_bin: document.getElementById("cs-recycle").checked,
          windows_acls: true,
          nfs_enabled: document.getElementById("cs-nfs").checked,
          nfs_allowed_clients: nfsClients,
          permissions,
        },
      });
      closeModal(); state.selectedShareName = created.name; toast(`Created '${created.name}'`); switchTab("shares");
    } catch (err) { toast(err.message, "err"); }
  };
}

/* ==================== ACTIVE DIRECTORY TAB ==================== */
function renderADTab() {
  const ad = state.adStatus;
  const panel = document.getElementById("tab-ad");
  panel.innerHTML = `
    <div class="page-header">
      <div><h2>Active Directory</h2><p>Connect to your Windows Domain for centralized user &amp; group permissions.</p></div>
      <span class="status-pill ${ad.joined ? "pill-ok" : "pill-err"}">${ad.joined ? `Joined · ${esc(ad.realm)}` : "Not Joined"}</span>
    </div>

    ${ad.joined ? `
      <div class="grid-3">
        <div class="stat-card"><div class="stat-label">Domain Realm</div><div class="stat-value" style="font-size:18px;">${esc(ad.realm)}</div><div class="stat-sub">Workgroup: ${esc(ad.workgroup)}</div></div>
        <div class="stat-card"><div class="stat-label">Domain Controller</div><div class="stat-value" style="font-size:16px; word-break:break-all;">${esc(ad.domain_controller || "Auto")}</div><div class="stat-sub">Clock offset: ${ad.time_offset_ms} ms</div></div>
        <div class="stat-card"><div class="stat-label">ID Mapping (RID)</div><div class="stat-value" style="font-size:18px;">${ad.idmap_low}–${ad.idmap_high}</div><div class="stat-sub">Winbind: ${ad.winbind_healthy ? "Healthy" : "Check Service"}</div></div>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-title">
          <span>Directory Users &amp; Groups</span>
          <div class="row-actions">
            <input id="ad-dir-filter" class="compact-input" type="text" placeholder="Filter directory…" />
            <button class="btn btn-xs btn-danger-outline" id="btn-ad-leave">Leave Domain</button>
          </div>
        </div>
        <div class="perm-table-wrap" style="max-height:320px; overflow-y:auto;">
          <table class="data-table"><thead><tr><th>Type</th><th>Principal</th><th>Description</th></tr></thead><tbody id="ad-dir-tbody">
            ${state.adDirectory.map((item) => `<tr><td><span class="tag ${item.kind === "group" ? "tag-group" : "tag-user"}">${item.kind.toUpperCase()}</span></td><td><strong>${esc(item.principal)}</strong></td><td class="field-hint">${esc(item.description || item.display_name || "")}</td></tr>`).join("")}
          </tbody></table>
        </div>
      </div>
    ` : ""}

    <div class="card">
      <div class="card-title">${ad.joined ? "Rejoin / Update Domain Connection" : "Join Active Directory Domain"}</div>
      <div class="inline-alert alert-info">DNS servers must point to your AD Domain Controllers (current: <code>${esc((state.network.dns_servers || []).join(", ") || "none")}</code>).</div>
      <div class="form-row">
        <div class="field"><label>AD Domain (FQDN)</label><input id="ad-realm" type="text" placeholder="corp.example.com" value="${esc((ad.realm || state.network.search_domain || "").toLowerCase())}" /></div>
        <div class="field"><label>NetBIOS Workgroup</label><input id="ad-workgroup" type="text" placeholder="CORP" value="${esc(ad.workgroup === "WORKGROUP" ? "" : ad.workgroup)}" /></div>
      </div>
      <div class="form-row">
        <div class="field"><label>Domain Join Account</label><input id="ad-user" type="text" placeholder="Administrator" /></div>
        <div class="field"><label>Password (never stored)</label><input id="ad-pass" type="password" /></div>
      </div>
      <div class="field"><label>Computer OU (Optional)</label><input id="ad-ou" type="text" placeholder="OU=FileServers,DC=corp,DC=example,DC=com" value="${esc(ad.ou_path || "")}" /></div>
      <div class="row-actions" style="margin-bottom:12px;">
        <button class="btn btn-sm btn-secondary" id="btn-ad-precheck">1. Test Connectivity</button>
        <button class="btn btn-sm btn-primary" id="btn-ad-join">2. Join Domain</button>
      </div>
      <div id="ad-check-results"></div>
    </div>
  `;

  panel.querySelector("#ad-dir-filter")?.addEventListener("input", (e) => {
    const q = e.target.value.toLowerCase();
    panel.querySelectorAll("#ad-dir-tbody tr").forEach((tr) => (tr.style.display = tr.textContent.toLowerCase().includes(q) ? "" : "none"));
  });
  panel.querySelector("#btn-ad-precheck").onclick = async () => {
    const box = panel.querySelector("#ad-check-results");
    try {
      const res = await api("/api/ad/precheck", { method: "POST", body: { realm: panel.querySelector("#ad-realm").value.trim() } });
      box.innerHTML = `<div class="check-list">${res.checks.map((c) => `<div class="check-row"><div><strong>${esc(c.name)}</strong><div class="field-hint">${esc(c.detail)}</div></div><span class="status-pill ${c.ok ? "pill-ok" : "pill-err"}">${c.ok ? "Pass" : "Fail"}</span></div>`).join("")}</div>`;
    } catch (err) { box.innerHTML = `<div class="inline-alert alert-error">${esc(err.message)}</div>`; }
  };
  panel.querySelector("#btn-ad-join").onclick = async () => {
    try {
      await api("/api/ad/join", { method: "POST", body: { realm: panel.querySelector("#ad-realm").value.trim(), workgroup: panel.querySelector("#ad-workgroup").value.trim(), admin_user: panel.querySelector("#ad-user").value.trim(), admin_password: panel.querySelector("#ad-pass").value, ou_path: panel.querySelector("#ad-ou").value.trim() } });
      toast("Joined Active Directory"); state.overview = await api("/api/overview"); updateTopBar(); loadTab("ad");
    } catch (err) { toast(err.message, "err"); }
  };
  panel.querySelector("#btn-ad-leave")?.addEventListener("click", () => {
    openModal(`
      <div class="modal-header"><h3>Leave Active Directory</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">
        <div class="inline-alert alert-warn">AD users will lose access until rejoined.</div>
        <div class="field"><label>Domain Admin User</label><input id="lv-user" type="text" placeholder="Administrator" /></div>
        <div class="field"><label>Password</label><input id="lv-pass" type="password" /></div>
      </div>
      <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-danger" id="lv-confirm">Leave Domain</button></div>
    `);
    document.getElementById("lv-confirm").onclick = async () => {
      try { await api("/api/ad/leave", { method: "POST", body: { admin_user: document.getElementById("lv-user").value.trim(), admin_password: document.getElementById("lv-pass").value } }); closeModal(); toast("Left domain"); state.overview = await api("/api/overview"); updateTopBar(); loadTab("ad"); }
      catch (err) { toast(err.message, "err"); }
    };
  });
}

/* ==================== FILE SERVICES / PROTOCOLS TAB ==================== */
function renderProtocolsTab() {
  renderProtocolsContent(document.getElementById("tab-protocols"), {
    embedded: false,
    onRefresh: () => loadTab("protocols"),
  });
}

function renderProtocolsContent(panel, { embedded = false, onRefresh = () => loadTab("protocols") } = {}) {
  if (!panel) return;
  const p = state.protocols || {};
  const ov = state.overview || {};
  const host = ov.fqdn || window.location.hostname || "localhost";
  const ftp = p.ftp || {};
  const sftp = p.sftp || {};
  const webdav = p.webdav || {};
  const s3 = p.s3 || {};
  const iscsi = p.iscsi || { targets: [] };
  const dataDisks = (state.disks || []).filter((d) => d.role === "data");
  const pill = (running, installed = true) =>
    !installed ? `<span class="status-pill pill-warn">Not Installed</span>`
      : `<span class="status-pill ${running === "running" ? "pill-ok" : "pill-err"}">${running === "running" ? "Running" : "Stopped"}</span>`;

  const headerHtml = embedded ? `
    <div style="display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:14px; flex-wrap:wrap;">
      <div>
        <h3 style="margin:0; font-size:16px;">File Services &amp; Storage Protocols</h3>
        <div class="field-hint">Manage SMB, NFS, FTP/FTPS, SFTP, WebDAV, S3 Object Storage, and iSCSI block targets.</div>
      </div>
      <button type="button" class="btn btn-sm btn-secondary" id="proto-refresh">Refresh</button>
    </div>
  ` : `
    <div class="page-header">
      <div>
        <h2>File Services &amp; Storage Protocols</h2>
        <p>Configure SMB, NFS, FTP/FTPS, SFTP, WebDAV, S3 Object Storage, and iSCSI block targets.</p>
      </div>
      <div class="header-actions">
        <button class="btn btn-sm btn-secondary" id="proto-refresh">Refresh</button>
      </div>
    </div>
  `;

  panel.innerHTML = `
    ${headerHtml}

    ${state.lastGeneratedS3Secret ? `
      <div class="inline-alert alert-warn" style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">
        <span><strong>New S3 Secret Key generated (save now — shown once):</strong> <code>${esc(state.lastGeneratedS3Secret)}</code></span>
        <button class="btn btn-xs btn-secondary" id="proto-dismiss-s3">Dismiss</button>
      </div>
    ` : ""}

    <div class="card">
      <div class="card-title"><span>Core File Protocols (SMB &amp; NFS)</span></div>
      ${renderServiceRows(ov.services || {})}
    </div>

    <div class="proto-grid">
      <div class="card">
        <div class="proto-head">
          <div><strong>FTP / FTPS</strong><div class="field-hint">vsftpd · Port 21 · AD/local PAM</div></div>
          ${pill(ftp.status, ftp.installed !== false)}
        </div>
        <form id="proto-ftp-form">
          <label class="checkbox-row"><input type="checkbox" id="ftp-en" ${ftp.enabled ? "checked" : ""} /><span>Enable FTP / FTPS server</span></label>
          <label class="checkbox-row"><input type="checkbox" id="ftp-tls" ${ftp.tls_only !== false ? "checked" : ""} /><span>Require TLS encryption (FTPS only)</span></label>
          <div class="form-row">
            <div class="field"><label>PASV Min Port</label><input id="ftp-pmin" type="number" min="1024" max="65000" value="${ftp.pasv_min || 40000}" /></div>
            <div class="field"><label>PASV Max Port</label><input id="ftp-pmax" type="number" min="1025" max="65535" value="${ftp.pasv_max || 40100}" /></div>
          </div>
          <button type="submit" class="btn btn-sm btn-primary" ${ftp.installed === false ? "disabled" : ""}>Save FTPS</button>
        </form>
      </div>

      <div class="card">
        <div class="proto-head">
          <div><strong>SFTP (SSH Chroot)</strong><div class="field-hint">OpenSSH internal-sftp · Port ${sftp.port || 22}</div></div>
          ${pill(sftp.status, sftp.installed !== false)}
        </div>
        <form id="proto-sftp-form">
          <label class="checkbox-row"><input type="checkbox" id="sftp-en" ${sftp.enabled ? "checked" : ""} /><span>Enable chrooted SFTP access for AD group</span></label>
          <div class="field"><label>Allowed AD / Local Group</label><input id="sftp-grp" type="text" value="${esc(sftp.allowed_group || "domain users")}" /></div>
          <div class="field-hint" style="margin-bottom:10px;">Chroot root: <code>${esc(sftp.chroot_root || "/srv/shares")}</code></div>
          <button type="submit" class="btn btn-sm btn-primary">Save SFTP</button>
        </form>
      </div>

      <div class="card">
        <div class="proto-head">
          <div><strong>WebDAV over HTTPS</strong><div class="field-hint">rclone proxy via nginx (:443)</div></div>
          ${pill(webdav.status, webdav.installed !== false)}
        </div>
        <div class="unc-bar" style="margin-bottom:10px;">
          <span>https://${esc(host)}/webdav/</span>
          <button type="button" class="btn btn-xs btn-secondary" data-copy-val="https://${esc(host)}/webdav/">Copy</button>
        </div>
        <form id="proto-dav-form">
          <label class="checkbox-row"><input type="checkbox" id="dav-en" ${webdav.enabled ? "checked" : ""} /><span>Enable WebDAV endpoint</span></label>
          <div class="form-row">
            <div class="field"><label>Username</label><input id="dav-user" type="text" value="${esc(webdav.username || "sharebox")}" /></div>
            <div class="field"><label>Password ${webdav.password_set ? "(saved)" : ""}</label><input id="dav-pass" type="password" placeholder="${webdav.password_set ? "Keep existing" : "Auto-generate if blank"}" /></div>
          </div>
          <button type="submit" class="btn btn-sm btn-primary" ${webdav.installed === false ? "disabled" : ""}>Save WebDAV</button>
        </form>
      </div>

      <div class="card">
        <div class="proto-head">
          <div><strong>S3 Object Storage</strong><div class="field-hint">versitygw · TLS Port ${s3.tls_port || 9443}</div></div>
          ${pill(s3.status, s3.installed !== false)}
        </div>
        <div class="unc-bar" style="margin-bottom:10px;">
          <span>https://${esc(host)}:${s3.tls_port || 9443}</span>
          <button type="button" class="btn btn-xs btn-secondary" data-copy-val="https://${esc(host)}:${s3.tls_port || 9443}">Copy</button>
        </div>
        <form id="proto-s3-form">
          <label class="checkbox-row"><input type="checkbox" id="s3-en" ${s3.enabled ? "checked" : ""} /><span>Enable S3-compatible API</span></label>
          <div class="form-row">
            <div class="field"><label>Access Key</label><input id="s3-ak" type="text" value="${esc(s3.access_key || "shareboxadmin")}" /></div>
            <div class="field"><label>Secret Key ${s3.secret_key_set ? "(saved)" : ""}</label><input id="s3-sk" type="password" placeholder="${s3.secret_key_set ? "Keep existing" : "Auto-generate if blank"}" /></div>
          </div>
          <div class="field"><label>POSIX Data Directory</label><input id="s3-dir" type="text" value="${esc(s3.data_dir || "/srv/shares/.s3")}" /></div>
          <button type="submit" class="btn btn-sm btn-primary" ${s3.installed === false ? "disabled" : ""}>Save S3 Gateway</button>
        </form>
      </div>
    </div>

    <div class="card" style="margin-top:14px;">
      <div class="proto-head">
        <div><strong>iSCSI Targets (Block LUNs)</strong><div class="field-hint">Linux LIO (<code>targetcli-fb</code>) · Port 3260</div></div>
        <div class="row-actions">
          ${pill(iscsi.status, iscsi.installed !== false)}
          <button class="btn btn-xs btn-primary" id="iscsi-new-btn" ${iscsi.installed === false ? "disabled" : ""}>+ New iSCSI LUN</button>
        </div>
      </div>
      <div class="perm-table-wrap">
        <table class="data-table">
          <thead><tr><th>Name</th><th>Target IQN</th><th>Size</th><th>Initiator ACL</th><th>Port</th><th class="num">Action</th></tr></thead>
          <tbody>
            ${(iscsi.targets || []).length === 0 ? `<tr><td colspan="6" class="empty-state">No iSCSI targets configured.</td></tr>` :
              iscsi.targets.map((t) => `
                <tr>
                  <td><strong>${esc(t.name)}</strong><div class="field-hint">${esc(t.image_path || "")}</div></td>
                  <td><code>${esc(t.iqn)}</code></td>
                  <td>${t.size_gb} GB</td>
                  <td>${t.allowed_initiator ? `<code>${esc(t.allowed_initiator)}</code>` : `<span class="tag">Open (demo ACL)</span>`}</td>
                  <td>${t.port || 3260}</td>
                  <td class="num"><button class="btn btn-xs btn-danger-outline" data-iscsi-del="${esc(t.name)}">Delete</button></td>
                </tr>
              `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  panel.querySelector("#proto-refresh").onclick = () => onRefresh();
  panel.querySelector("#proto-dismiss-s3")?.addEventListener("click", () => { state.lastGeneratedS3Secret = ""; renderProtocolsContent(panel, { embedded, onRefresh }); });
  panel.querySelectorAll("[data-copy-val]").forEach((b) => {
    b.onclick = async () => {
      try { await navigator.clipboard.writeText(b.dataset.copyVal); toast("Copied endpoint URL"); }
      catch { toast(b.dataset.copyVal); }
    };
  });
  bindServiceButtons(panel, onRefresh);

  panel.querySelector("#proto-ftp-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/api/protocols/ftp", { method: "PUT", body: { enabled: panel.querySelector("#ftp-en").checked, tls_only: panel.querySelector("#ftp-tls").checked, pasv_min: Number(panel.querySelector("#ftp-pmin").value), pasv_max: Number(panel.querySelector("#ftp-pmax").value) } });
      toast("FTPS settings applied"); onRefresh();
    } catch (err) { toast(err.message, "err"); }
  };
  panel.querySelector("#proto-sftp-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/api/protocols/sftp", { method: "PUT", body: { enabled: panel.querySelector("#sftp-en").checked, allowed_group: panel.querySelector("#sftp-grp").value.trim() } });
      toast("SFTP settings applied"); onRefresh();
    } catch (err) { toast(err.message, "err"); }
  };
  panel.querySelector("#proto-dav-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/api/protocols/webdav", { method: "PUT", body: { enabled: panel.querySelector("#dav-en").checked, username: panel.querySelector("#dav-user").value.trim(), password: panel.querySelector("#dav-pass").value } });
      toast("WebDAV settings applied"); onRefresh();
    } catch (err) { toast(err.message, "err"); }
  };
  panel.querySelector("#proto-s3-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/protocols/s3", { method: "PUT", body: { enabled: panel.querySelector("#s3-en").checked, access_key: panel.querySelector("#s3-ak").value.trim(), secret_key: panel.querySelector("#s3-sk").value.trim(), data_dir: panel.querySelector("#s3-dir").value.trim() } });
      if (res.generated_secret_key) state.lastGeneratedS3Secret = res.generated_secret_key;
      toast("S3 gateway settings applied"); onRefresh();
    } catch (err) { toast(err.message, "err"); }
  };
  panel.querySelector("#iscsi-new-btn")?.addEventListener("click", () => {
    openModal(`
      <div class="modal-header"><h3>Create iSCSI Block LUN</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">
        <div class="form-row">
          <div class="field"><label>LUN Name</label><input id="is-name" type="text" placeholder="e.g. vmbackup01" autofocus /></div>
          <div class="field"><label>Size (GB, thin fileio)</label><input id="is-size" type="number" min="1" max="10000" value="10" /></div>
        </div>
        <div class="field"><label>Backing Data Disk</label><select id="is-mount">${dataDisks.length ? dataDisks.map((d) => `<option value="${esc(d.mount_point)}">${esc(d.mount_point)} (${d.free_gb} GB free)</option>`).join("") : `<option value="/srv/shares">/srv/shares</option>`}</select></div>
        <div class="field"><label>Target IQN (optional)</label><input id="is-iqn" type="text" placeholder="Auto-generated if blank" /></div>
        <div class="field"><label>Allowed Initiator IQN (optional)</label><input id="is-init" type="text" placeholder="iqn.1991-05.com.microsoft:server01" /></div>
      </div>
      <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="is-create">Create LUN</button></div>
    `);
    document.getElementById("is-create").onclick = async () => {
      try {
        await api("/api/protocols/iscsi", {
          method: "POST",
          body: {
            name: document.getElementById("is-name").value.trim(),
            size_gb: Number(document.getElementById("is-size").value || 10),
            mount_point: document.getElementById("is-mount").value,
            iqn: document.getElementById("is-iqn").value.trim(),
            allowed_initiator: document.getElementById("is-init").value.trim(),
          },
        });
        closeModal(); toast("iSCSI target created"); onRefresh();
      } catch (err) { toast(err.message, "err"); }
    };
  });
  panel.querySelectorAll("[data-iscsi-del]").forEach((b) => {
    b.onclick = () => {
      const name = b.dataset.iscsiDel;
      openModal(`
        <div class="modal-header"><h3>Delete iSCSI Target "${esc(name)}"?</h3><button class="modal-close" data-close-modal>&times;</button></div>
        <div class="modal-body">
          <p style="margin-top:0;">Disconnects initiators and removes the LIO target mapping.</p>
          <label class="checkbox-row"><input type="checkbox" id="is-rm-img" /><span>Also delete backing <code>.img</code> file</span></label>
        </div>
        <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-danger" id="is-del-go">Delete</button></div>
      `);
      document.getElementById("is-del-go").onclick = async () => {
        try {
          await api(`/api/protocols/iscsi/${encodeURIComponent(name)}?remove_image=${document.getElementById("is-rm-img").checked}`, { method: "DELETE" });
          closeModal(); toast(`Deleted iSCSI target '${name}'`); onRefresh();
        } catch (err) { toast(err.message, "err"); }
      };
    };
  });
}

/* ==================== STORAGE TAB ==================== */
function renderStorageTab() {
  const panel = document.getElementById("tab-storage");
  const qMounts = state.quotasStatus || [];
  const reportRows = qMounts.flatMap((m) => (m.report || []).map((r) => ({ mount: m.mount_point, ...r })));
  const dataDiskCount = (state.disks || []).filter((d) => d.role === "data").length;
  const availDiskCount = (state.disks || []).filter((d) => d.status === "available").length;
  panel.innerHTML = `
    <div class="page-header">
      <div><h2>Storage Manager</h2><p>Single-disk VM storage (ext4 / XFS) with hard kernel-enforced project quotas.</p></div>
      <button class="btn btn-sm btn-secondary" id="st-refresh">Rescan SCSI Bus</button>
    </div>
    ${dataDiskCount === 0 && availDiskCount === 0 ? `
      <div class="inline-alert alert-warn">
        <strong>Attach a second disk for File Shares:</strong> Vasuki OS is currently running on a single OS disk. Add a second virtual disk in Proxmox / VMware / Hyper-V, then click <strong>Rescan SCSI Bus</strong> above to format and mount it with hard kernel quotas (<code>prjquota</code>).
      </div>
    ` : ""}
    <div class="card">
      <div class="card-title">Virtual Disks</div>
      <div class="perm-table-wrap">
        <table class="data-table">
          <thead><tr><th>Device</th><th>Role</th><th>Mount / FS</th><th>Capacity</th><th class="num">Action</th></tr></thead>
          <tbody>
            ${state.disks.map((d) => {
              const pct = d.size_gb ? Math.round((d.used_gb / d.size_gb) * 100) : 0;
              return `<tr>
                <td><strong>${esc(d.device)}</strong><div class="field-hint">${esc(d.model)}${d.label ? ` · ${esc(d.label)}` : ""}</div></td>
                <td>${d.role === "os" ? `<span class="status-pill pill-info">System OS</span>` : d.status === "mounted" ? `<span class="status-pill pill-ok">Data Disk</span>` : `<span class="status-pill pill-warn">Available</span>`}</td>
                <td>${d.filesystem ? `<code>${esc(d.filesystem)}</code> ${esc(d.mount_point)}` : `<span class="field-hint">Unformatted</span>`}</td>
                <td style="min-width:190px;"><strong>${d.size_gb} GB</strong> ${d.status !== "available" ? `<span class="field-hint">(${d.free_gb} GB free)</span><div class="progress-track"><div class="progress-fill ${pct > 85 ? "danger" : pct > 70 ? "warn" : ""}" style="width:${pct}%"></div></div>` : ""}</td>
                <td class="num">
                  ${d.status === "available" ? `<button class="btn btn-xs btn-primary" data-fmt-dev="${esc(d.device)}" data-fmt-size="${d.size_gb}">Format &amp; Mount</button>` : ""}
                  ${d.expandable && d.role === "data" ? `<button class="btn btn-xs btn-secondary" data-grow-mount="${esc(d.mount_point)}">Grow</button>` : ""}
                  ${d.role === "os" ? `<span class="field-hint">Protected</span>` : ""}
                </td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-title">Hard Kernel Project Quotas (<code>prjquota</code>)</div>
      <div class="perm-table-wrap" style="margin-bottom:${reportRows.length ? "12px" : "0"};">
        <table class="data-table">
          <thead><tr><th>Mount</th><th>Device</th><th>Filesystem</th><th>Kernel Enforcement</th></tr></thead>
          <tbody>
            ${qMounts.length === 0 ? `<tr><td colspan="4" class="empty-state">No data volumes mounted.</td></tr>` :
              qMounts.map((m) => `
                <tr>
                  <td><code>${esc(m.mount_point)}</code></td>
                  <td>${esc(m.device || "—")}</td>
                  <td><span class="tag">${esc(m.fstype || "—")}</span></td>
                  <td>${m.prjquota_active ? `<span class="status-pill pill-ok">Enforced (prjquota)</span>` : `<span class="status-pill pill-warn">Not Active</span>`}</td>
                </tr>
              `).join("")}
          </tbody>
        </table>
      </div>
      ${reportRows.length ? `
        <div class="perm-table-wrap">
          <table class="data-table">
            <thead><tr><th>Project / Share</th><th>Volume</th><th>Used</th><th>Soft Limit</th><th>Hard Limit</th></tr></thead>
            <tbody>
              ${reportRows.map((r) => `
                <tr>
                  <td><strong>${esc(r.project)}</strong></td>
                  <td><code>${esc(r.mount)}</code></td>
                  <td>${r.used_raw ? esc(r.used_raw) : `${r.used_gb} GB`}</td>
                  <td>${r.soft_raw ? esc(r.soft_raw) : `${r.soft_gb} GB`}</td>
                  <td>${r.hard_raw ? esc(r.hard_raw) : `${r.hard_gb} GB`}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      ` : ""}
    </div>
  `;
  panel.querySelector("#st-refresh").onclick = async () => {
    try { state.disks = (await api("/api/storage/disks/rescan", { method: "POST" })).disks; toast("SCSI bus rescanned"); renderStorageTab(); }
    catch (err) { toast(err.message, "err"); }
  };
  panel.querySelectorAll("[data-fmt-dev]").forEach((btn) => (btn.onclick = () => {
    const dev = btn.dataset.fmtDev;
    openModal(`
      <div class="modal-header"><h3>Format &amp; Mount ${esc(dev)}</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">
        <div class="inline-alert alert-warn">Erases all data on <code>${esc(dev)}</code> (${esc(btn.dataset.fmtSize)} GB).</div>
        <div class="form-row">
          <div class="field"><label>Label</label><input id="fm-label" type="text" value="DATA02" /></div>
          <div class="field"><label>Filesystem</label><select id="fm-fs"><option value="ext4">ext4 (Recommended)</option><option value="xfs">XFS (Large files)</option></select></div>
        </div>
        <label class="checkbox-row"><input type="checkbox" id="fm-confirm" /><span>Confirm erasing <code>${esc(dev)}</code></span></label>
      </div>
      <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="fm-go">Format &amp; Mount</button></div>
    `);
    document.getElementById("fm-go").onclick = async () => {
      const label = document.getElementById("fm-label").value.trim();
      try {
        await api("/api/storage/disks/format", { method: "POST", body: { device: dev, label, filesystem: document.getElementById("fm-fs").value, mount_point: `/srv/shares/${label.toLowerCase()}`, confirm_erase: document.getElementById("fm-confirm").checked } });
        closeModal(); toast(`Mounted ${dev}`); loadTab("storage");
      } catch (err) { toast(err.message, "err"); }
    };
  }));
  panel.querySelectorAll("[data-grow-mount]").forEach((btn) => (btn.onclick = async () => {
    try { const res = await api("/api/storage/disks/grow", { method: "POST", body: { mount_point: btn.dataset.growMount } }); toast(`Expanded to ${res.size_gb} GB`); loadTab("storage"); }
    catch (err) { toast(err.message, "err"); }
  }));
}

/* ==================== NETWORK TAB ==================== */
function renderNetworkTab() {
  renderNetworkFormContent(document.getElementById("tab-network"), {
    embedded: false,
    onRefresh: () => loadTab("network"),
  });
}

function renderNetworkFormContent(panel, { embedded = false, onRefresh = () => loadTab("settings") } = {}) {
  if (!panel) return;
  const net = state.network || {};
  panel.innerHTML = `
    ${embedded ? "" : `<div class="page-header"><div><h2>Network, DNS &amp; NTP</h2><p>Static IP configuration synced via Netplan / systemd-networkd.</p></div></div>`}
    <div class="card">
      <div class="card-title">
        <span>Network, DNS &amp; NTP Configuration</span>
        <div class="row-actions">
          <a class="btn btn-xs btn-secondary" href="/api/dr/export" download="sharebox-dr-backup.tar.gz">Backup Network &amp; Config</a>
          ${embedded ? `<button type="button" class="btn btn-xs btn-secondary" id="net-go-backup">Backup &amp; Recovery →</button>` : ""}
        </div>
      </div>
      <p class="field-hint" style="margin-top:0; margin-bottom:14px;">Changes sync to Netplan (<code>99-sharebox.yaml</code>) and <code>systemd-networkd</code>. Keep a DR backup before changing IP/gateway.</p>
      <form id="net-form">
        <div class="form-row">
          <div class="field"><label>Hostname</label><input id="net-host" type="text" value="${esc(net.hostname || "")}" required /></div>
          <div class="field"><label>Search Domain</label><input id="net-domain" type="text" value="${esc(net.search_domain || "")}" placeholder="corp.example.com" /></div>
        </div>
        <div class="form-row">
          <div class="field"><label>Interface</label><input id="net-iface" type="text" value="${esc(net.interface || "")}" /></div>
          <div class="field"><label>IPv4 Mode</label><select id="net-mode"><option value="static" ${net.mode === "static" ? "selected" : ""}>Static IP</option><option value="dhcp" ${net.mode === "dhcp" ? "selected" : ""}>DHCP</option></select></div>
        </div>
        <div class="form-row">
          <div class="field"><label>IP Address</label><input id="net-ip" type="text" value="${esc(net.ip_address || "")}" /></div>
          <div class="field"><label>CIDR Prefix</label><input id="net-prefix" type="number" min="8" max="32" value="${net.prefix_length || 24}" /></div>
        </div>
        <div class="field"><label>Default Gateway</label><input id="net-gw" type="text" value="${esc(net.gateway || "")}" /></div>
        <div class="form-row">
          <div class="field"><label>DNS Servers (AD Domain Controllers)</label><input id="net-dns" type="text" value="${esc((net.dns_servers || []).join(", "))}" /></div>
          <div class="field"><label>NTP Servers</label><input id="net-ntp" type="text" value="${esc((net.ntp_servers || []).join(", "))}" /></div>
        </div>
        <div class="row-actions">
          <button type="submit" class="btn btn-sm btn-primary">Save Network Settings</button>
          <button type="button" class="btn btn-sm btn-secondary" id="net-reload-btn">Refresh</button>
        </div>
      </form>
    </div>
  `;
  const modeSel = panel.querySelector("#net-mode");
  const sync = () => { const d = modeSel.value === "dhcp"; ["#net-ip", "#net-prefix", "#net-gw"].forEach((s) => (panel.querySelector(s).disabled = d)); };
  modeSel.onchange = sync; sync();
  panel.querySelector("#net-reload-btn")?.addEventListener("click", () => onRefresh());
  panel.querySelector("#net-go-backup")?.addEventListener("click", () => { state.settingsSection = "backup"; renderSettingsTab(); });
  panel.querySelector("#net-form").onsubmit = async (e) => {
    e.preventDefault();
    const parse = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
    const newMode = modeSel.value;
    const newIp = panel.querySelector("#net-ip").value.trim();
    const ipChanged = newMode === "static" && newIp && newIp !== net.ip_address;
    try {
      await api("/api/network", { method: "PUT", body: { interface: panel.querySelector("#net-iface").value.trim(), hostname: panel.querySelector("#net-host").value.trim(), search_domain: panel.querySelector("#net-domain").value.trim(), mode: newMode, ip_address: newIp, prefix_length: Number(panel.querySelector("#net-prefix").value), gateway: panel.querySelector("#net-gw").value.trim(), dns_servers: parse(panel.querySelector("#net-dns").value), ntp_servers: parse(panel.querySelector("#net-ntp").value) } });
      if (ipChanged) { toast(`Redirecting to https://${newIp} …`); setTimeout(() => (window.location.href = `https://${newIp}`), 1800); return; }
      toast("Network settings applied"); state.overview = await api("/api/overview"); updateTopBar(); onRefresh();
    } catch (err) {
      if (ipChanged) { toast(`Redirecting to https://${newIp} …`); setTimeout(() => (window.location.href = `https://${newIp}`), 2000); return; }
      toast(err.message, "err");
    }
  };
}

/* ==================== AUDIT TAB ==================== */
function renderAuditTab() {
  const panel = document.getElementById("tab-audit");
  const isFiles = state.auditSubTab !== "admin";
  panel.innerHTML = `
    <div class="page-header">
      <div><h2>Audit Logs</h2><p>Searchable file access (<code>vfs_full_audit</code>) and admin activity history.</p></div>
      <div class="header-actions">
        <input id="aud-filter" class="compact-input" style="width:210px;" type="text" placeholder="Search user, share, IP, file…" />
        <button class="btn btn-sm btn-secondary" id="aud-refresh">Refresh</button>
        <button class="btn btn-sm btn-primary" id="aud-export">Export CSV</button>
      </div>
    </div>
    <div class="card">
      <div class="subtab-bar">
        <button class="subtab ${isFiles ? "active" : ""}" data-aud-tab="files">File Access (${state.fileAudit.length})</button>
        <button class="subtab ${!isFiles ? "active" : ""}" data-aud-tab="admin">Admin Actions (${state.logs.length})</button>
      </div>
      <div class="perm-table-wrap">
        ${isFiles ? `
          <table class="data-table"><thead><tr><th>Time</th><th>AD User</th><th>Client IP</th><th>Share</th><th>Operation</th><th>Path</th></tr></thead>
          <tbody id="aud-tbody">${state.fileAudit.length === 0 ? `<tr><td colspan="6" class="empty-state">No file events yet (recorded as AD users create, rename, or delete items).</td></tr>` :
            state.fileAudit.map((e) => `<tr data-aud-text="${esc(`${e.timestamp} ${e.user} ${e.client_ip} ${e.share} ${e.operation} ${e.path}`.toLowerCase())}"><td><code>${esc(e.timestamp)}</code></td><td><strong>${esc(e.user)}</strong></td><td><code>${esc(e.client_ip)}</code></td><td><span class="tag tag-user">${esc(e.share)}</span></td><td><span class="tag">${esc(e.operation)}</span></td><td>${esc(e.path)}</td></tr>`).join("")}</tbody></table>
        ` : `
          <table class="data-table"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead>
          <tbody id="aud-tbody">${state.logs.length === 0 ? `<tr><td colspan="4" class="empty-state">No admin events recorded.</td></tr>` :
            state.logs.map((l) => `<tr data-aud-text="${esc(`${l.timestamp} ${l.actor} ${l.action} ${l.detail}`.toLowerCase())}"><td><code>${esc(l.timestamp)}</code></td><td>${esc(l.actor)}</td><td><span class="tag">${esc(l.action)}</span></td><td>${esc(l.detail)}</td></tr>`).join("")}</tbody></table>
        `}
      </div>
    </div>
  `;
  panel.querySelectorAll("[data-aud-tab]").forEach((b) => (b.onclick = () => { state.auditSubTab = b.dataset.audTab; renderAuditTab(); }));
  panel.querySelector("#aud-refresh").onclick = () => loadTab("audit");
  panel.querySelector("#aud-filter").oninput = (e) => {
    const q = e.target.value.toLowerCase();
    panel.querySelectorAll("#aud-tbody tr[data-aud-text]").forEach((tr) => (tr.style.display = tr.dataset.audText.includes(q) ? "" : "none"));
  };
  panel.querySelector("#aud-export").onclick = () => {
    const csv = isFiles
      ? ["Timestamp,User,ClientIP,Share,Operation,Status,Path", ...state.fileAudit.map((e) => [e.timestamp, e.user, e.client_ip, e.share, e.operation, e.status, e.path].map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(","))].join("\n")
      : ["Timestamp,Actor,Action,Detail", ...state.logs.map((l) => [l.timestamp, l.actor, l.action, l.detail].map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(","))].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    a.download = isFiles ? "sharebox-file-audit.csv" : "sharebox-admin-audit.csv";
    a.click();
  };
}

/* ==================== SETTINGS CONTROL PANEL (CLEAN SIDEBAR) ==================== */
function renderSettingsTab() {
  const panel = document.getElementById("tab-settings");
  const sec = state.settingsSection || "general";
  const sections = [
    ["general", "General & Branding"],
    ["network", "Network & DNS"],
    ["protocols", "File Services (All)"],
    ["security", "Security & Access"],
    ["https", "HTTPS & Certificates"],
    ["firewall", "Firewall"],
    ["alerts", "Alerts & Syslog"],
    ["backup", "Backup & Recovery"],
    ["maintenance", "Lock & Maintenance"],
  ];
  const https = state.httpsStatus || {};

  let bodyHtml = "";
  if (sec === "general") {
    bodyHtml = `
      <div class="card">
        <div class="card-title">Branding &amp; Appearance</div>
        <form id="brand-form">
          <div class="form-row">
            <div class="field"><label>Appliance Name</label><input id="br-name" type="text" value="${esc(state.branding.product_name)}" /></div>
            <div class="field"><label>Accent Color (Hex)</label><input id="br-color" type="text" value="${esc(state.branding.accent_color || "#0b65c2")}" /></div>
          </div>
          <div class="field"><label>Subtitle</label><input id="br-sub" type="text" value="${esc(state.branding.product_subtitle || "")}" /></div>
          <div class="row-actions">
            <button type="submit" class="btn btn-sm btn-primary">Save Branding</button>
            <input type="file" id="br-logo-input" accept="image/png,image/svg+xml,image/webp,image/jpeg" class="hidden" />
            <button type="button" class="btn btn-sm btn-secondary" id="btn-upload-logo">Upload Logo</button>
          </div>
        </form>
      </div>
      <div class="card">
        <div class="card-title">Appliance Info &amp; Power</div>
        <div class="service-row"><span><strong>Operating System</strong></span><span>${esc(state.overview.os_version)}</span></div>
        <div class="service-row"><span><strong>Runtime Mode</strong></span><code>${esc(state.mode)}</code></div>
        <div class="service-row"><span><strong>Setup Wizard</strong></span><button class="btn btn-xs btn-secondary" id="set-open-wiz">Re-run Wizard</button></div>
        <div class="service-row">
          <span><strong>System Power</strong></span>
          <div class="row-actions">
            <button class="btn btn-xs btn-secondary" id="btn-reboot-vm">Reboot</button>
            <button class="btn btn-xs btn-danger-outline" id="btn-poweroff-vm">Power Off</button>
          </div>
        </div>
      </div>
    `;
  } else if (sec === "security") {
    bodyHtml = `
      <div class="grid-2" style="margin-bottom:0;">
        <div class="card">
          <div class="card-title">Local Admin Password</div>
          <form id="pw-form">
            <div class="field"><label>Current Password</label><input id="pw-cur" type="password" required /></div>
            <div class="field"><label>New Password (min 6 chars)</label><input id="pw-new" type="password" minlength="6" required /></div>
            <button type="submit" class="btn btn-sm btn-primary">Update Password</button>
          </form>
        </div>
        <div class="card">
          <div class="card-title">
            <span>Two-Factor Auth (TOTP)</span>
            <span class="status-pill ${state.totpStatus?.enabled ? "pill-ok" : "pill-warn"}">${state.totpStatus?.enabled ? "Active" : "Off"}</span>
          </div>
          <p class="field-hint" style="margin-top:0;">Protect the local <code>admin</code> account with Google or Microsoft Authenticator.</p>
          ${state.totpStatus?.enabled
            ? `<div class="field-hint" style="margin-bottom:10px;">Recovery codes left: <strong>${state.totpStatus.recovery_remaining}</strong></div><button class="btn btn-sm btn-danger-outline" id="btn-totp-disable">Disable 2FA</button>`
            : `<button class="btn btn-sm btn-primary" id="btn-totp-setup">Enable 2FA</button>`}
          <div class="service-row" style="margin-top:16px; padding-top:14px; border-top:1px solid var(--border);">
            <div><strong>SSH Access</strong><div class="field-hint">Status: ${esc(state.sshStatus?.status || "unknown")}</div></div>
            <button class="btn btn-xs ${state.sshStatus?.status === "running" ? "btn-danger-outline" : "btn-secondary"}" id="btn-toggle-ssh">${state.sshStatus?.status === "running" ? "Disable SSH" : "Enable SSH"}</button>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-title">
          <span>AD Web GUI Login &amp; RBAC</span>
          <span class="status-pill ${state.rbacCfg?.ad_login_enabled ? "pill-ok" : "pill-warn"}">${state.rbacCfg?.ad_login_enabled ? "AD Login ON" : "Local Only"}</span>
        </div>
        <form id="rbac-form">
          <label class="checkbox-row"><input type="checkbox" id="rb-enabled" ${state.rbacCfg?.ad_login_enabled ? "checked" : ""} /><span>Allow Active Directory users to sign in to this Web GUI</span></label>
          <div class="form-row">
            <div class="field"><label>Admin AD Groups (comma-separated)</label><input id="rb-admins" type="text" value="${esc((state.rbacCfg?.admin_groups || ["domain admins"]).join(", "))}" /></div>
            <div class="field"><label>Read-Only Auditor AD Groups</label><input id="rb-auditors" type="text" value="${esc((state.rbacCfg?.auditor_groups || []).join(", "))}" placeholder="helpdesk, auditors" /></div>
          </div>
          <button type="submit" class="btn btn-sm btn-primary">Save RBAC Policy</button>
        </form>
      </div>
    `;
  } else if (sec === "https") {
    bodyHtml = `
      <div class="card">
        <div class="card-title">
          <span>HTTPS / TLS Certificate</span>
          <span class="status-pill ${https.enabled ? "pill-ok" : "pill-warn"}">${https.enabled ? "TLS Active (:443)" : "Not Configured"}</span>
        </div>
        <div class="service-row"><span><strong>Common Name</strong></span><span>${esc(https.common_name || "—")}</span></div>
        <div class="service-row"><span><strong>SAN IP(s)</strong></span><code>${esc((https.san_ips || []).join(", ") || "—")}</code></div>
        <div class="service-row"><span><strong>Issuer</strong></span><span>${esc(https.issuer || "—")}</span></div>
        <div class="service-row"><span><strong>Expires</strong></span><span>${esc(https.not_after || "—")}</span></div>
        <div class="service-row"><span><strong>HTTP Redirect &amp; TLS</strong></span><span>Port 80 → 443 · ${esc(https.tls_versions || "TLSv1.2, TLSv1.3")}</span></div>
        <div class="row-actions" style="margin-top:16px; flex-wrap:wrap;">
          <button class="btn btn-sm btn-secondary" id="btn-regen-cert">Regenerate Self-Signed</button>
          <button class="btn btn-sm btn-secondary" id="btn-gen-csr">Generate AD CA CSR</button>
          <button class="btn btn-sm btn-primary" id="btn-upload-cert">Upload Custom PEM</button>
        </div>
      </div>
    `;
  } else if (sec === "firewall") {
    bodyHtml = `
      <div class="card">
        <div class="card-title">
          <span>Built-in Firewall (nftables)</span>
          <span class="status-pill ${state.fwCfg?.enabled ? "pill-ok" : "pill-warn"}">${state.fwCfg?.enabled ? "Enforcing" : "Disabled"}</span>
        </div>
        <div class="inline-alert alert-info">Rules persist across reboots via <code>sharebox-fw.service</code>. If locked out, disable via option <strong>6</strong> in the VM <code>tty1</code> console menu.</div>
        <form id="fw-form">
          <label class="checkbox-row"><input type="checkbox" id="fw-enabled" ${state.fwCfg?.enabled ? "checked" : ""} /><span>Enable strict subnet allowlists (default drop other inbound traffic)</span></label>
          <div class="form-row">
            <div class="field"><label>HTTPS (80, 443)</label><input id="fw-https" type="text" value="${esc((state.fwCfg?.allow_https || ["any"]).join(", "))}" /></div>
            <div class="field"><label>SSH (22)</label><input id="fw-ssh" type="text" value="${esc((state.fwCfg?.allow_ssh || ["any"]).join(", "))}" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>SMB (445, 139)</label><input id="fw-smb" type="text" value="${esc((state.fwCfg?.allow_smb || ["any"]).join(", "))}" /></div>
            <div class="field"><label>NFS (2049, 111)</label><input id="fw-nfs" type="text" value="${esc((state.fwCfg?.allow_nfs || ["any"]).join(", "))}" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>FTP / FTPS (21, 40000-40100)</label><input id="fw-ftp" type="text" value="${esc((state.fwCfg?.allow_ftp || ["any"]).join(", "))}" /></div>
            <div class="field"><label>iSCSI Target (3260)</label><input id="fw-iscsi" type="text" value="${esc((state.fwCfg?.allow_iscsi || ["any"]).join(", "))}" /></div>
          </div>
          <div class="field" style="max-width:340px;"><label>S3 Object Storage (9443)</label><input id="fw-s3" type="text" value="${esc((state.fwCfg?.allow_s3 || ["any"]).join(", "))}" /></div>
          <button type="submit" class="btn btn-sm btn-primary">Apply Firewall Policy</button>
        </form>
      </div>
    `;
  } else if (sec === "alerts") {
    bodyHtml = `
      <div class="card">
        <div class="card-title"><span>Webhook Alerts (Teams / Slack / JSON)</span><span class="status-pill ${state.alertsCfg?.enabled ? "pill-ok" : "pill-warn"}">${state.alertsCfg?.enabled ? "On" : "Off"}</span></div>
        <form id="alert-form">
          <label class="checkbox-row"><input type="checkbox" id="al-enabled" ${state.alertsCfg?.enabled ? "checked" : ""} /><span>Enable 15-minute automated webhook alerts</span></label>
          <div class="field"><label>Webhook URL</label><input id="al-url" type="text" value="${esc(state.alertsCfg?.webhook_url || "")}" placeholder="https://hooks.slack.com/services/…" /></div>
          <div class="form-row">
            <div class="field"><label>Disk Threshold (%)</label><input id="al-disk" type="number" min="50" max="99" value="${state.alertsCfg?.disk_threshold_pct ?? 85}" /></div>
            <div class="field"><label>Cert Expiry Warning (days)</label><input id="al-cert" type="number" min="7" max="180" value="${state.alertsCfg?.cert_expiry_days ?? 30}" /></div>
          </div>
          <div class="row-actions"><button type="submit" class="btn btn-sm btn-primary">Save Webhook</button><button type="button" class="btn btn-sm btn-secondary" id="btn-test-alert">Send Test Alert</button></div>
        </form>
      </div>
      <div class="grid-2" style="margin-bottom:0;">
        <div class="card">
          <div class="card-title">SMTP Email Alerts</div>
          <form id="smtp-form">
            <label class="checkbox-row"><input type="checkbox" id="sm-enabled" ${state.alertsCfg?.smtp_enabled ? "checked" : ""} /><span>Send email alerts via SMTP</span></label>
            <div class="form-row">
              <div class="field"><label>Host</label><input id="sm-host" type="text" value="${esc(state.alertsCfg?.smtp_host || "")}" placeholder="smtp.office365.com" /></div>
              <div class="field"><label>Port</label><input id="sm-port" type="number" value="${state.alertsCfg?.smtp_port ?? 587}" /></div>
            </div>
            <div class="form-row">
              <div class="field"><label>User</label><input id="sm-user" type="text" value="${esc(state.alertsCfg?.smtp_user || "")}" /></div>
              <div class="field"><label>Password ${state.alertsCfg?.smtp_password_set ? "(saved)" : ""}</label><input id="sm-pass" type="password" placeholder="Keep existing" /></div>
            </div>
            <div class="form-row">
              <div class="field"><label>From</label><input id="sm-from" type="text" value="${esc(state.alertsCfg?.smtp_from || "")}" /></div>
              <div class="field"><label>To</label><input id="sm-to" type="text" value="${esc(state.alertsCfg?.smtp_to || "")}" /></div>
            </div>
            <button type="submit" class="btn btn-sm btn-primary">Save SMTP</button>
          </form>
        </div>
        <div class="card">
          <div class="card-title"><span>SIEM / Syslog Forwarding</span><span class="status-pill ${state.syslogCfg?.enabled ? "pill-ok" : "pill-warn"}">${state.syslogCfg?.enabled ? "On" : "Off"}</span></div>
          <form id="syslog-form">
            <label class="checkbox-row"><input type="checkbox" id="sl-enabled" ${state.syslogCfg?.enabled ? "checked" : ""} /><span>Forward <code>smbd_audit</code> to remote syslog</span></label>
            <div class="field"><label>Syslog Server / IP</label><input id="sl-host" type="text" value="${esc(state.syslogCfg?.host || "")}" placeholder="10.10.12.50" /></div>
            <div class="form-row">
              <div class="field"><label>Port</label><input id="sl-port" type="number" value="${state.syslogCfg?.port ?? 514}" /></div>
              <div class="field"><label>Protocol</label><select id="sl-proto"><option value="udp" ${state.syslogCfg?.protocol !== "tcp" ? "selected" : ""}>UDP</option><option value="tcp" ${state.syslogCfg?.protocol === "tcp" ? "selected" : ""}>TCP</option></select></div>
            </div>
            <button type="submit" class="btn btn-sm btn-primary">Save Syslog</button>
          </form>
        </div>
      </div>
    `;
  } else if (sec === "backup") {
    bodyHtml = `
      <div class="grid-2" style="margin-bottom:0;">
        <div class="card">
          <div class="card-title">Share Config (JSON)</div>
          <p class="field-hint" style="margin-top:0;">Export or restore share definitions, protocols, and AD permission rules.</p>
          <div class="row-actions">
            <input type="file" id="import-cfg-input" accept=".json,application/json" class="hidden" />
            <a class="btn btn-sm btn-primary" href="/api/config/export" download="sharebox-config.json">Export JSON</a>
            <button class="btn btn-sm btn-secondary" id="btn-import-cfg">Import JSON</button>
          </div>
        </div>
        <div class="card">
          <div class="card-title">Disaster Recovery Archive</div>
          <p class="field-hint" style="margin-top:0;">Full <code>.tar.gz</code> backup of Vasuki state, Samba, NFS, TLS certs, Netplan, firewall &amp; cron.</p>
          <div class="row-actions">
            <input type="file" id="import-dr-input" accept=".tar.gz,.tgz" class="hidden" />
            <a class="btn btn-sm btn-primary" href="/api/dr/export" download="sharebox-dr-backup.tar.gz">Download DR</a>
            <button class="btn btn-sm btn-secondary" id="btn-restore-dr">Restore DR</button>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-title">Scheduled Share Backup (rsync)</div>
        <form id="bk-form">
          <label class="checkbox-row"><input type="checkbox" id="bk-enabled" ${state.backupCfg?.enabled ? "checked" : ""} /><span>Run daily automated <code>rsync</code> backup</span></label>
          <div class="form-row">
            <div class="field"><label>Source Path</label><input id="bk-src" type="text" value="${esc(state.backupCfg?.source_path || "/srv/shares")}" /></div>
            <div class="field"><label>Daily Time (24h HH:MM)</label><input id="bk-time" type="text" value="${esc(state.backupCfg?.schedule || "02:30")}" /></div>
          </div>
          <div class="field"><label>Destination</label><input id="bk-dest" type="text" value="${esc(state.backupCfg?.destination || "")}" placeholder="backup@10.10.12.200:/backups/filesrv" /></div>
          ${state.backupCfg?.last_status ? `<div class="field-hint" style="margin-bottom:10px;">Last run: <code>${esc(state.backupCfg.last_status)}</code></div>` : ""}
          <div class="row-actions"><button type="submit" class="btn btn-sm btn-primary">Save Schedule</button><button type="button" class="btn btn-sm btn-secondary" id="btn-bk-run">Run Now</button></div>
        </form>
      </div>
    `;
  } else {
    bodyHtml = `
      <div class="grid-2" style="margin-bottom:0;">
        <div class="card">
          <div class="card-title">
            <span>Appliance Lock Mode</span>
            <span class="status-pill ${state.overview.lock_state?.locked ? "pill-ok" : "pill-warn"}">${state.overview.lock_state?.locked ? "LOCKED" : "UNLOCKED"}</span>
          </div>
          <p class="field-hint" style="margin-top:0;">Blocks <code>apt</code>, <code>dpkg</code>, and <code>snap</code> installs and keeps appliance files immutable.</p>
          ${state.overview.lock_state?.auto_relock_at ? `<div class="inline-alert alert-warn">Auto-relock at <code>${esc(state.overview.lock_state.auto_relock_at)}</code></div>` : ""}
          <div class="row-actions" style="margin-top:12px;">
            ${state.overview.lock_state?.locked
              ? `<select id="unlock-minutes" class="compact-input"><option value="15">15 min</option><option value="30" selected>30 min</option><option value="60">60 min</option><option value="0">Manual</option></select><button class="btn btn-sm btn-secondary" id="btn-toggle-lock">Unlock</button>`
              : `<button class="btn btn-sm btn-primary" id="btn-toggle-lock">Lock Now</button>`}
          </div>
        </div>
        <div class="card">
          <div class="card-title">OS Security Updates</div>
          <p class="field-hint" style="margin-top:0;">${state.updatesInfo?.checked ? `${state.updatesInfo.pending_security} security / ${state.updatesInfo.pending_total} total pending.` : esc(state.updatesInfo?.note || "Auto-unlocks, patches packages, verifies services, and re-locks.")}</p>
          <button class="btn btn-sm btn-primary" id="btn-apply-updates">Apply Security Updates</button>
        </div>
      </div>
      <div class="card">
        <div class="card-title">
          <span>Core &amp; Protocol Services</span>
          <button type="button" class="btn btn-xs btn-secondary" id="maint-open-protos">Configure File Services →</button>
        </div>
        ${renderServiceRows(state.overview.services)}
        <div class="section-label">Additional File &amp; Block Protocols</div>
        ${renderExtraProtocolRows(state.protocols, state.overview.fqdn)}
      </div>
    `;
  }

  panel.innerHTML = `
    <div class="page-header"><div><h2>Control Panel</h2><p>Network, file services (SMB/NFS/FTPS/SFTP/WebDAV/iSCSI/S3), security, firewall, backups, and OS lock mode.</p></div></div>
    <div class="settings-shell">
      <aside class="settings-nav">
        ${sections.map(([id, label]) => `<button class="set-nav-btn ${sec === id ? "active" : ""}" data-set-sec="${id}">${label}</button>`).join("")}
      </aside>
      <div class="settings-content" id="settings-content-pane">${sec === "network" || sec === "protocols" ? "" : bodyHtml}</div>
    </div>
  `;

  panel.querySelectorAll("[data-set-sec]").forEach((b) => (b.onclick = () => {
    state.settingsSection = b.dataset.setSec;
    renderSettingsTab();
  }));

  const pane = panel.querySelector("#settings-content-pane");
  if (sec === "network") {
    renderNetworkFormContent(pane, { embedded: true, onRefresh: () => loadTab("settings") });
    return;
  }
  if (sec === "protocols") {
    renderProtocolsContent(pane, { embedded: true, onRefresh: () => loadTab("settings") });
    return;
  }
  bindSettingsHandlers(panel, sec, https);
}

function bindSettingsHandlers(panel, sec, https) {
  if (sec === "general") {
    panel.querySelector("#set-open-wiz").onclick = () => openSetupWizard(1);
    panel.querySelector("#brand-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/branding", { method: "PUT", body: { product_name: panel.querySelector("#br-name").value.trim(), product_subtitle: panel.querySelector("#br-sub").value.trim(), accent_color: panel.querySelector("#br-color").value.trim() } });
        applyBranding(res.branding, state.mode, state.logoUrl); toast("Branding saved");
      } catch (err) { toast(err.message, "err"); }
    };
    const li = panel.querySelector("#br-logo-input");
    panel.querySelector("#btn-upload-logo").onclick = () => li.click();
    li.onchange = async (e) => {
      const f = e.target.files?.[0]; if (!f) return;
      const fd = new FormData(); fd.append("file", f);
      const r = await fetch("/api/branding/logo", { method: "POST", credentials: "same-origin", body: fd });
      const d = await r.json().catch(() => ({}));
      if (r.ok) { applyBranding(state.branding, state.mode, d.logo_url); toast("Logo updated"); } else toast(d.detail || "Upload failed", "err");
    };
    const confirmPower = (action) => {
      openModal(`<div class="modal-header"><h3>${action === "reboot" ? "Reboot" : "Power Off"} VM?</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><div class="inline-alert alert-warn" style="margin:0;">Active SMB and NFS users will disconnect.</div></div><div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-danger" id="pwr-go">${action === "reboot" ? "Reboot" : "Power Off"}</button></div>`);
      document.getElementById("pwr-go").onclick = async () => { try { await api("/api/system/power", { method: "POST", body: { action } }); closeModal(); toast(`System ${action} initiated`); } catch (err) { toast(err.message, "err"); } };
    };
    panel.querySelector("#btn-reboot-vm").onclick = () => confirmPower("reboot");
    panel.querySelector("#btn-poweroff-vm").onclick = () => confirmPower("poweroff");
  } else if (sec === "security") {
    panel.querySelector("#pw-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/password", { method: "POST", body: { current_password: panel.querySelector("#pw-cur").value, new_password: panel.querySelector("#pw-new").value } });
        state.user = { ...(state.user || {}), ...res.user };
        panel.querySelector("#pw-form").reset();
        toast("Admin password updated");
      } catch (err) { toast(err.message, "err"); }
    };
    panel.querySelector("#btn-totp-setup")?.addEventListener("click", async () => {
      try {
        const res = await api("/api/security/totp/setup", { method: "POST" });
        openModal(`
          <div class="modal-header"><h3>Enable Two-Factor Auth</h3><button class="modal-close" data-close-modal>&times;</button></div>
          <div class="modal-body">
            <div class="inline-alert alert-info">Add this secret key to your Authenticator App (SHA-1, 6 digits, 30s):</div>
            <div class="unc-bar"><code>${esc(res.secret)}</code></div>
            <div class="field"><label>otpauth URI</label><input type="text" readonly value="${esc(res.otpauth_uri)}" /></div>
            <div class="field"><label>6 Single-Use Recovery Codes (save safely!)</label><textarea rows="3" readonly>${esc((res.recovery_codes || []).join("\n"))}</textarea></div>
            <div class="field"><label>Verify 6-digit Code</label><input id="totp-verify" type="text" placeholder="123456" /></div>
          </div>
          <div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="totp-activate">Verify &amp; Enable</button></div>
        `);
        document.getElementById("totp-activate").onclick = async () => {
          try { await api("/api/security/totp/enable", { method: "POST", body: { code: document.getElementById("totp-verify").value.trim() } }); closeModal(); toast("2FA enabled"); loadTab("settings"); }
          catch (err) { toast(err.message, "err"); }
        };
      } catch (err) { toast(err.message, "err"); }
    });
    panel.querySelector("#btn-totp-disable")?.addEventListener("click", async () => {
      try { await api("/api/security/totp/disable", { method: "POST" }); toast("2FA disabled"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    });
    panel.querySelector("#btn-toggle-ssh").onclick = () => {
      const running = state.sshStatus?.status === "running";
      openModal(`<div class="modal-header"><h3>${running ? "Disable" : "Enable"} SSH?</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><div class="inline-alert alert-warn" style="margin:0;">${running ? "Blocks remote SSH until re-enabled here or from tty1." : "Opens SSH on port 22."}</div></div><div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn ${running ? "btn-danger" : "btn-primary"}" id="ssh-go">${running ? "Disable" : "Enable"}</button></div>`);
      document.getElementById("ssh-go").onclick = async () => { try { await api("/api/security/ssh", { method: "POST", body: { enabled: !running } }); closeModal(); toast(running ? "SSH disabled" : "SSH enabled"); loadTab("settings"); } catch (err) { toast(err.message, "err"); } };
    };
    panel.querySelector("#rbac-form").onsubmit = async (e) => {
      e.preventDefault();
      const split = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
      try { await api("/api/security/rbac", { method: "PUT", body: { ad_login_enabled: panel.querySelector("#rb-enabled").checked, admin_groups: split(panel.querySelector("#rb-admins").value), auditor_groups: split(panel.querySelector("#rb-auditors").value) } }); toast("RBAC policy saved"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
  } else if (sec === "https") {
    panel.querySelector("#btn-regen-cert").onclick = () => {
      openModal(`<div class="modal-header"><h3>Regenerate Self-Signed Certificate</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><div class="field"><label>Common Name (FQDN)</label><input id="rc-cn" type="text" value="${esc(https.common_name || state.overview.fqdn)}" /></div><div class="field"><label>SAN IP(s)</label><input id="rc-ips" type="text" value="${esc((https.san_ips || [state.overview.ip_address]).join(", "))}" /></div><div class="field"><label>Validity (Days)</label><input id="rc-days" type="number" min="30" max="3650" value="825" /></div></div><div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="rc-go">Regenerate</button></div>`);
      document.getElementById("rc-go").onclick = async () => {
        try { await api("/api/https/regenerate", { method: "POST", body: { common_name: document.getElementById("rc-cn").value.trim(), san_ips: document.getElementById("rc-ips").value.split(",").map((s) => s.trim()).filter(Boolean), days: Number(document.getElementById("rc-days").value) } }); closeModal(); toast("Certificate regenerated"); loadTab("settings"); }
        catch (err) { toast(err.message, "err"); }
      };
    };
    panel.querySelector("#btn-gen-csr").onclick = () => {
      openModal(`<div class="modal-header"><h3>Generate AD CA CSR</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><div class="form-row"><div class="field"><label>Common Name (FQDN)</label><input id="csr-cn" type="text" value="${esc(https.common_name || state.overview.fqdn)}" /></div><div class="field"><label>Organization</label><input id="csr-org" type="text" value="IT Infrastructure" /></div></div><div class="field"><label>SAN IP(s)</label><input id="csr-ips" type="text" value="${esc((https.san_ips || [state.overview.ip_address]).join(", "))}" /></div><div id="csr-output"></div></div><div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Close</button><button class="btn btn-primary" id="csr-go">Generate CSR</button></div>`, { wide: true });
      document.getElementById("csr-go").onclick = async () => {
        try {
          const res = await api("/api/https/csr", { method: "POST", body: { common_name: document.getElementById("csr-cn").value.trim(), organization: document.getElementById("csr-org").value.trim(), san_ips: document.getElementById("csr-ips").value.split(",").map((s) => s.trim()).filter(Boolean) } });
          document.getElementById("csr-output").innerHTML = `<div class="inline-alert alert-ok">CSR ready — submit to your AD CA and paste the signed certificate below.</div><div class="field"><label>CSR (PEM)</label><textarea rows="5" readonly>${esc(res.csr_pem)}</textarea></div><div class="field"><label>Signed Certificate (PEM)</label><textarea id="csr-signed" rows="4" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div><button class="btn btn-sm btn-primary" id="csr-install">Install Signed Cert</button>`;
          document.getElementById("csr-install").onclick = async () => { try { await api("/api/https/install-signed", { method: "POST", body: { certificate_pem: document.getElementById("csr-signed").value } }); closeModal(); toast("Signed certificate installed"); loadTab("settings"); } catch (err) { toast(err.message, "err"); } };
        } catch (err) { toast(err.message, "err"); }
      };
    };
    panel.querySelector("#btn-upload-cert").onclick = () => {
      openModal(`<div class="modal-header"><h3>Upload Custom Certificate</h3><button class="modal-close" data-close-modal>&times;</button></div><div class="modal-body"><div class="field"><label>Certificate PEM</label><textarea id="uc-cert" rows="5"></textarea></div><div class="field"><label>Private Key PEM</label><textarea id="uc-key" rows="5"></textarea></div></div><div class="modal-footer"><button class="btn btn-secondary" data-close-modal>Cancel</button><button class="btn btn-primary" id="uc-go">Validate &amp; Install</button></div>`, { wide: true });
      document.getElementById("uc-go").onclick = async () => {
        try { await api("/api/https/upload", { method: "POST", body: { certificate_pem: document.getElementById("uc-cert").value, private_key_pem: document.getElementById("uc-key").value } }); closeModal(); toast("Certificate installed"); loadTab("settings"); }
        catch (err) { toast(err.message, "err"); }
      };
    };
  } else if (sec === "firewall") {
    panel.querySelector("#fw-form").onsubmit = async (e) => {
      e.preventDefault();
      const split = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
      try { await api("/api/security/firewall", { method: "PUT", body: { enabled: panel.querySelector("#fw-enabled").checked, allow_https: split(panel.querySelector("#fw-https").value), allow_ssh: split(panel.querySelector("#fw-ssh").value), allow_smb: split(panel.querySelector("#fw-smb").value), allow_nfs: split(panel.querySelector("#fw-nfs").value), allow_ftp: split(panel.querySelector("#fw-ftp").value), allow_iscsi: split(panel.querySelector("#fw-iscsi").value), allow_s3: split(panel.querySelector("#fw-s3").value) } }); toast("Firewall updated"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
  } else if (sec === "alerts") {
    panel.querySelector("#alert-form").onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/alerts", { method: "PUT", body: { ...(state.alertsCfg || {}), smtp_password: "", enabled: panel.querySelector("#al-enabled").checked, webhook_url: panel.querySelector("#al-url").value.trim(), disk_threshold_pct: Number(panel.querySelector("#al-disk").value), cert_expiry_days: Number(panel.querySelector("#al-cert").value) } }); toast("Webhook settings saved"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
    panel.querySelector("#btn-test-alert").onclick = async () => {
      try { const r = await api("/api/alerts/test", { method: "POST" }); toast(r.detail || "Alert sent"); }
      catch (err) { toast(err.message, "err"); }
    };
    panel.querySelector("#smtp-form").onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/alerts", { method: "PUT", body: { ...(state.alertsCfg || {}), smtp_enabled: panel.querySelector("#sm-enabled").checked, smtp_host: panel.querySelector("#sm-host").value.trim(), smtp_port: Number(panel.querySelector("#sm-port").value), smtp_tls: true, smtp_user: panel.querySelector("#sm-user").value.trim(), smtp_password: panel.querySelector("#sm-pass").value, smtp_from: panel.querySelector("#sm-from").value.trim(), smtp_to: panel.querySelector("#sm-to").value.trim() } }); toast("SMTP saved"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
    panel.querySelector("#syslog-form").onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/security/syslog", { method: "PUT", body: { enabled: panel.querySelector("#sl-enabled").checked, host: panel.querySelector("#sl-host").value.trim(), port: Number(panel.querySelector("#sl-port").value), protocol: panel.querySelector("#sl-proto").value } }); toast("Syslog saved"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
  } else if (sec === "backup") {
    const ci = panel.querySelector("#import-cfg-input");
    panel.querySelector("#btn-import-cfg").onclick = () => ci.click();
    ci.onchange = async () => {
      const f = ci.files?.[0]; if (!f) return;
      try { const res = await api("/api/config/import", { method: "POST", body: JSON.parse(await f.text()) }); toast(`Imported ${res.imported_shares} share(s)`); }
      catch (err) { toast(err.message, "err"); }
      ci.value = "";
    };
    const di = panel.querySelector("#import-dr-input");
    panel.querySelector("#btn-restore-dr").onclick = () => di.click();
    di.onchange = async () => {
      const f = di.files?.[0]; if (!f) return;
      const fd = new FormData(); fd.append("file", f);
      const r = await fetch("/api/dr/restore", { method: "POST", credentials: "same-origin", body: fd });
      const d = await r.json().catch(() => ({}));
      if (r.ok) toast(`Restored ${d.restored_files} file(s)`); else toast(d.detail || "Restore failed", "err");
      di.value = "";
    };
    panel.querySelector("#bk-form").onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/backup", { method: "PUT", body: { enabled: panel.querySelector("#bk-enabled").checked, source_path: panel.querySelector("#bk-src").value.trim(), destination: panel.querySelector("#bk-dest").value.trim(), schedule: panel.querySelector("#bk-time").value.trim() } }); toast("Backup schedule saved"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
    panel.querySelector("#btn-bk-run").onclick = async () => {
      try { const r = await api("/api/backup/run", { method: "POST" }); toast(`Backup: ${r.status}`); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
  } else {
    bindServiceButtons(panel, () => loadTab("settings"));
    panel.querySelector("#maint-open-protos")?.addEventListener("click", () => { state.settingsSection = "protocols"; renderSettingsTab(); });
    panel.querySelector("#btn-toggle-lock")?.addEventListener("click", async () => {
      const locked = Boolean(state.overview.lock_state?.locked);
      const mins = locked ? Number(panel.querySelector("#unlock-minutes")?.value || 30) : 0;
      try { await api("/api/appliance/lock", { method: "POST", body: { locked: !locked, auto_relock_minutes: mins } }); toast(locked ? "Unlocked for maintenance" : "Appliance locked"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    });
    panel.querySelector("#btn-apply-updates").onclick = async () => {
      toast("Running updates (unlock → patch → re-lock)…");
      try { const r = await api("/api/updates/apply", { method: "POST" }); toast(r.summary || "Updates applied"); loadTab("settings"); }
      catch (err) { toast(err.message, "err"); }
    };
  }
}

/* ==================== 4-STEP SETUP WIZARD ==================== */
function openSetupWizard(step = 1) {
  const steps = ["1. Welcome", "2. DNS & NTP", "3. Active Directory", "4. Finish"];
  const hdr = `<div class="wizard-steps">${steps.map((lbl, i) => `<div class="wizard-step ${i + 1 === step ? "active" : i + 1 < step ? "done" : ""}">${lbl}</div>`).join("")}</div>`;
  const markDone = async () => {
    try {
      const st = await api("/api/setup", { method: "POST", body: { completed: true, step: 4 } });
      if (state.overview) state.overview.setup_state = st;
      updateTopBar();
    } catch {}
  };

  if (step === 1) {
    openModal(`
      <div class="modal-header"><h3>${esc(state.branding.product_name)} Setup Wizard</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">${hdr}<p>Complete these 4 quick steps to prepare your VM for Active Directory file sharing. Once finished, this wizard hides from the main screen (you can re-run it anytime from <strong>Settings → General</strong>).</p></div>
      <div class="modal-footer"><button class="btn btn-secondary" id="wiz-skip">Skip &amp; Hide</button><button class="btn btn-primary" id="wiz-next">Next →</button></div>
    `);
    document.getElementById("wiz-skip").onclick = async () => { await markDone(); closeModal(); renderSystemTab(); };
    document.getElementById("wiz-next").onclick = () => openSetupWizard(2);
  } else if (step === 2) {
    openModal(`
      <div class="modal-header"><h3>Setup — DNS &amp; NTP</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">${hdr}<p class="field-hint">Point DNS and NTP to your AD Domain Controllers before joining.</p><button class="btn btn-sm btn-secondary" id="wiz-go-net">Open Network Settings</button></div>
      <div class="modal-footer"><button class="btn btn-secondary" id="wiz-back">← Back</button><button class="btn btn-primary" id="wiz-next">Next →</button></div>
    `);
    document.getElementById("wiz-back").onclick = () => openSetupWizard(1);
    document.getElementById("wiz-next").onclick = () => openSetupWizard(3);
    document.getElementById("wiz-go-net").onclick = () => { closeModal(); switchTab("network"); };
  } else if (step === 3) {
    openModal(`
      <div class="modal-header"><h3>Setup — Active Directory</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">${hdr}<p>Status: <span class="status-pill ${state.overview?.ad?.joined ? "pill-ok" : "pill-warn"}">${state.overview?.ad?.joined ? `Joined · ${esc(state.overview.ad.realm)}` : "Not joined yet"}</span></p><button class="btn btn-sm btn-secondary" id="wiz-go-ad">Open Active Directory</button></div>
      <div class="modal-footer"><button class="btn btn-secondary" id="wiz-back">← Back</button><button class="btn btn-primary" id="wiz-next">Next →</button></div>
    `);
    document.getElementById("wiz-back").onclick = () => openSetupWizard(2);
    document.getElementById("wiz-next").onclick = () => openSetupWizard(4);
    document.getElementById("wiz-go-ad").onclick = () => { closeModal(); switchTab("ad"); };
  } else {
    openModal(`
      <div class="modal-header"><h3>Setup Complete</h3><button class="modal-close" data-close-modal>&times;</button></div>
      <div class="modal-body">${hdr}<div class="inline-alert alert-ok" style="margin:0;">Your file server is ready! Click <strong>Finish</strong> to hide the setup wizard from the main screen.</div></div>
      <div class="modal-footer"><button class="btn btn-secondary" id="wiz-back">← Back</button><button class="btn btn-primary" id="wiz-finish">Finish</button></div>
    `);
    document.getElementById("wiz-back").onclick = () => openSetupWizard(3);
    document.getElementById("wiz-finish").onclick = async () => { await markDone(); closeModal(); switchTab("system"); };
  }
}

/* ==================== BOOTSTRAP ==================== */
async function init() {
  try {
    const info = await api("/api/branding");
    applyBranding(info.branding, info.mode, info.logo_url);
  } catch {}

  const applyTheme = (dark) => document.body.classList.toggle("dark", dark);
  applyTheme(localStorage.getItem("sharebox_dark") === "1");
  document.getElementById("btn-theme-toggle").onclick = () => {
    const next = !document.body.classList.contains("dark");
    localStorage.setItem("sharebox_dark", next ? "1" : "0");
    applyTheme(next);
  };

  document.getElementById("btn-logout").onclick = async () => {
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    if (state.autoRefreshTimer) { clearInterval(state.autoRefreshTimer); state.autoRefreshTimer = null; }
    showLogin();
  };
  document.getElementById("btn-open-wizard").onclick = () => openSetupWizard(1);
  document.getElementById("btn-dsm-home").onclick = () => { if (state.windowOpen) showDesktop(); else openApp("system"); };
  document.getElementById("win-btn-min").onclick = showDesktop;
  document.getElementById("win-btn-close").onclick = showDesktop;
  document.getElementById("win-btn-max").onclick = () => {
    state.windowMaximized = !state.windowMaximized;
    document.getElementById("dsm-window")?.classList.toggle("maximized", state.windowMaximized);
  };
  renderDSMChrome();

  const bootstrapSession = async () => {
    showShell();
    try {
      state.overview = await api("/api/overview");
      updateTopBar();
    } catch {}
    showDesktop();
  };

  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    errEl.classList.add("hidden");
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("login-username").value.trim(),
          password: document.getElementById("login-password").value,
          totp_code: (document.getElementById("login-totp")?.value || "").trim(),
        }),
      });
      const res = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        if (res.totp_required) {
          document.getElementById("login-totp-wrap")?.classList.remove("hidden");
          document.getElementById("login-totp")?.focus();
        }
        throw new Error(res.detail || `Sign-in failed (${resp.status})`);
      }
      state.user = res.user;
      document.getElementById("login-totp-wrap")?.classList.add("hidden");
      await bootstrapSession();
      if (state.overview && !state.overview.setup_state?.completed && state.mode === "live") {
        openSetupWizard(1);
      }
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  };

  try {
    const me = await api("/api/auth/me");
    applyBranding(me.branding, me.mode, me.logo_url);
    state.user = me.user;
    await bootstrapSession();
  } catch {
    showLogin();
  }
}

init();
