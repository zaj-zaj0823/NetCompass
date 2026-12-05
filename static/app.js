/* NetCompass 核心前端交互逻辑 */
let state = {
  apps: [],
  ai_presets: [],
  backups: [],
  report: null,
  suggestedApp: null,
  recognizedMatches: [],
  sentinelEnabled: false,
  question_history: [],
  screenshotDataUrl: "",
  screenshotMeta: "",
  scanSeq: 0,
  scanAbortCtrl: null,
  scanEventSource: null,
  scanCancelFn: null,
  scanTimers: [],
  lastRepairNote: "",
  cliShellMode: "ps",
  patchFormat: "clash_prepend",
  patchClient: "clash_verge",
  patchClientManual: false,
  scopedBatScript: "",
  aiChatHistory: [],
  aiBusy: false,
  aiAbortCtrl: null,
  repairBusy: false,
  scenarioBusy: false,
  portSwitching: false,
  snippets: null,
  prevEpMap: {},
  epFilterMode: "all",
  epFilterQuery: "",
  editingAppId: "",
  editingAppOriginal: null,
  mcpConfig: null,
  mcpFormat: "cursor",
  scanHistory: [],
  preRepairSnapshot: null,
};

function safeStorageGet(store, key) {
  try { return store.getItem(key); } catch (_) { return null; }
}
function safeStorageSet(store, key, val) {
  try { store.setItem(key, val); } catch (_) {}
}
function safeStorageRemove(store, key) {
  try { store.removeItem(key); } catch (_) {}
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => { try { URL.revokeObjectURL(url); } catch (_) {} }, 1000);
}

function replayReveal(el) {
  if (!el) return;
  el.classList.remove("render-reveal");
  void el.offsetWidth;
  el.classList.add("render-reveal");
}

function inferToastTone(msg) {
  const txt = String(msg || "");
  if (/(失败|报错|错误|异常|无法|无效|死端口|不可撤销)/.test(txt)) return "bad";
  if (/(警告|注意|提示|请先|请至少|请输入|拦截)/.test(txt)) return "warn";
  if (/(已|完成|成功|恢复|清空|导出|下载|复制|新增|刷新)/.test(txt)) return "ok";
  return "info";
}

function toast(msg, tone) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.dataset.tone = tone || inferToastTone(msg);
  el.classList.remove("visible");
  void el.offsetWidth;
  el.classList.add("visible");
  clearTimeout(window._t);
  window._t = setTimeout(() => { el.classList.remove("visible"); }, 4400);
}

let _activeModalFinish = null;

function uiChoice({ title = "请确认操作", message = "", badge = "操作确认", tone = "mono", choices = [] } = {}) {
  const backdrop = document.getElementById("wndModalBackdrop");
  const badgeEl = document.getElementById("wndModalBadge");
  const titleEl = document.getElementById("wndModalTitle");
  const bodyEl = document.getElementById("wndModalBody");
  const actionsEl = document.getElementById("wndModalActions");
  if (!backdrop || !badgeEl || !titleEl || !bodyEl || !actionsEl) {
    return Promise.resolve(null);
  }
  if (_activeModalFinish) _activeModalFinish(null);
  const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  badgeEl.textContent = badge;
  badgeEl.className = `badge ${tone === "bad" ? "b-bad" : (tone === "warn" ? "b-warn" : (tone === "ok" ? "b-ok" : "b-mono"))}`;
  titleEl.textContent = title;
  bodyEl.classList.remove("rich-modal");
  bodyEl.textContent = message;
  actionsEl.innerHTML = "";

  const cancelItem = choices.find(c => c.isCancel);
  const cancelVal = cancelItem ? cancelItem.value : null;

  return new Promise(resolve => {
    let closed = false;
    const finish = val => {
      if (closed) return;
      closed = true;
      document.removeEventListener("keydown", onKey, true);
      backdrop.removeEventListener("click", onBackdrop);
      if (_activeModalFinish === finish) _activeModalFinish = null;
      backdrop.classList.remove("open");
      backdrop.setAttribute("aria-hidden", "true");
      document.body.classList.remove("modal-open");
      if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) {
        try { prevFocus.focus(); } catch (_) {}
      }
      resolve(val);
    };
    const onKey = ev => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        finish(cancelVal);
      } else if (ev.key === "Tab") {
        const focusables = Array.from(actionsEl.querySelectorAll("button:not([disabled])"));
        if (focusables.length > 0) {
          const idx = focusables.indexOf(document.activeElement);
          if (ev.shiftKey && idx <= 0) {
            ev.preventDefault();
            focusables[focusables.length - 1].focus();
          } else if (!ev.shiftKey && (idx === -1 || idx === focusables.length - 1)) {
            ev.preventDefault();
            focusables[0].focus();
          }
        }
      }
    };
    const onBackdrop = ev => {
      if (ev.target === backdrop) finish(cancelVal);
    };

    _activeModalFinish = finish;
    document.addEventListener("keydown", onKey, true);
    backdrop.addEventListener("click", onBackdrop);

    let focusBtn = null;
    for (const c of choices) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = c.className || "";
      btn.textContent = c.label || "确定";
      btn.addEventListener("click", () => finish(c.value));
      actionsEl.appendChild(btn);
      if (c.isDefault || (!focusBtn && !c.isCancel)) focusBtn = btn;
    }

    document.body.classList.add("modal-open");
    backdrop.classList.add("open");
    backdrop.setAttribute("aria-hidden", "false");
    setTimeout(() => {
      if (closed) return;
      const targetBtn = cancelItem ? actionsEl.querySelector("button.secondary") || focusBtn : focusBtn;
      if (targetBtn) targetBtn.focus();
    }, 30);
  });
}

async function uiConfirm({
  title = "请确认操作",
  message = "",
  badge = "操作确认",
  tone = "warn",
  confirmText = "确认执行",
  cancelText = "取消",
  danger = false,
} = {}) {
  const res = await uiChoice({
    title,
    message,
    badge,
    tone: danger ? "bad" : tone,
    choices: [
      { value: false, label: cancelText, className: "secondary", isCancel: true },
      { value: true, label: confirmText, className: danger ? "danger" : (tone === "warn" ? "warn" : ""), isDefault: true },
    ],
  });
  return res === true;
}

function flashButtonCopied(btnEl, label = "✓ 已复制") {
  if (!btnEl || btnEl.tagName !== "BUTTON") return;
  if (!btnEl.dataset._origLabel) {
    btnEl.dataset._origLabel = btnEl.textContent;
  }
  btnEl.textContent = label;
  btnEl.classList.add("btn-copied");
  clearTimeout(btnEl._copyTimer);
  btnEl._copyTimer = setTimeout(() => {
    btnEl.classList.remove("btn-copied");
    if (btnEl.dataset._origLabel) {
      btnEl.textContent = btnEl.dataset._origLabel;
      delete btnEl.dataset._origLabel;
    }
  }, 1500);
}

function flashSection(el) {
  if (!el) return;
  el.scrollIntoView({ behavior: "smooth", block: "center" });
  el.classList.remove("section-flash");
  void el.offsetWidth;
  el.classList.add("section-flash");
  clearTimeout(el._flashTimer);
  el._flashTimer = setTimeout(() => el.classList.remove("section-flash"), 1300);
}

function handleTopoJump(idx) {
  if (idx === 0) {
    const chips = document.getElementById("quickAppChips");
    const card = chips ? chips.closest(".card") : null;
    flashSection(card);
    toast("已定位到参检软件范围设置", "info");
    return;
  }
  if (idx === 1) {
    const kpi = document.getElementById("kpiGrid");
    flashSection(kpi);
    toast("已定位到系统开关与底层网关详情", "info");
    return;
  }
  if (idx === 2) {
    goToRecommendedRepair("");
    toast("已切换到「一键安全修复」配置代理与分流策略", "info");
    return;
  }
  if (idx === 3) {
    flashSection(document.getElementById("endpointsCard"));
    toast("已定位到各软件与网站逐项实测结果表", "info");
  }
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, c => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

function toggleGeekMode() {
  document.body.classList.toggle("geek", document.getElementById("geekToggle").checked);
}

function syncThemeToggleLabel() {
  const btn = document.getElementById("btnThemeToggle");
  if (!btn) return;
  const theme = document.documentElement.getAttribute("data-theme") || "ink";
  btn.textContent = theme === "dark" ? "🖌️ 切换宣纸水墨" : "🌙 切换玄墨夜色";
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "ink";
  const next = cur === "dark" ? "ink" : "dark";
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduced) {
    document.documentElement.classList.add("theme-morph");
    clearTimeout(window._morphTimer);
    window._morphTimer = setTimeout(() => document.documentElement.classList.remove("theme-morph"), 460);
  }
  document.documentElement.setAttribute("data-theme", next);
  safeStorageSet(localStorage, "wnd_theme", next);
  syncThemeToggleLabel();
  if (state.report) renderTopology(state.report, { animate: false });
}

function switchTab(name, btn) {
  const pane = document.getElementById(`tab-${name}`);
  if (!pane) return;
  document.querySelectorAll(".tab-pane").forEach(el => el.classList.remove("active"));
  void pane.offsetWidth;
  pane.classList.add("active");
  document.querySelectorAll(".nav-btn").forEach(el => el.classList.remove("active"));
  if (btn) btn.classList.add("active");
  if (window.scrollY > 120) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

function getCsrfToken() {
  const el = document.querySelector('meta[name="wnd-csrf"]');
  return el ? el.getAttribute("content") || "" : "";
}

async function api(url, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  const csrf = getCsrfToken();
  if (csrf && csrf !== "__WND_CSRF_TOKEN__") {
    headers["X-Wnd-Token"] = csrf;
  }
  const timeoutMs = Number(opts.timeoutMs || 50000);
  let timerId = 0;
  let internalCtrl = null;
  let fetchSignal = opts.signal;
  if (typeof AbortController !== "undefined" && timeoutMs > 0) {
    internalCtrl = new AbortController();
    timerId = setTimeout(() => {
      try { internalCtrl.abort(); } catch (_) {}
    }, timeoutMs);
    if (opts.signal) {
      if (opts.signal.aborted) {
        clearTimeout(timerId);
        const ab = new Error("请求已取消");
        ab.name = "AbortError";
        throw ab;
      }
      opts.signal.addEventListener("abort", () => {
        clearTimeout(timerId);
        try { internalCtrl.abort(); } catch (_) {}
      }, { once: true });
    }
    fetchSignal = internalCtrl.signal;
  }
  let r;
  try {
    r = await fetch(url, { ...opts, headers, signal: fetchSignal });
  } catch (networkErr) {
    if (opts.signal && opts.signal.aborted) {
      const ab = new Error("请求已取消");
      ab.name = "AbortError";
      throw ab;
    }
    if (internalCtrl && internalCtrl.signal.aborted) {
      throw new Error("请求本地服务超时，请稍后重试或刷新页面");
    }
    throw new Error("无法连接到 NetCompass 本地服务，请确认控制台或系统托盘仍在运行");
  } finally {
    if (timerId) clearTimeout(timerId);
  }
  let d = {};
  try {
    d = await r.json();
  } catch (_) {
    if (!r.ok) throw new Error(`本地服务返回异常状态 (${r.status})`);
  }
  if (!r.ok) {
    if (r.status === 403 && d && typeof d.error === "string" && d.error.includes("CSRF")) {
      throw new Error("本地服务已重启，会话令牌已失效，请按 F5 刷新页面后重试");
    }
    throw new Error(d.error || `请求失败 (${r.status})`);
  }
  return d;
}

async function copyRawText(txt, okMsg = "已复制到剪贴板", btnEl = null) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      flashButtonCopied(btnEl);
      toast(okMsg, "ok");
      return;
    }
  } catch (_) { /* 使用传统 textarea 兜底 */ }
  const ta = document.createElement("textarea");
  ta.value = txt;
  ta.style.cssText = "position:fixed;left:-9999px;top:-9999px;";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    flashButtonCopied(btnEl);
    toast(okMsg, "ok");
  } catch (e) {
    toast("复制失败，请手动框选文本复制", "bad");
  } finally {
    ta.remove();
  }
}

async function initBootstrap() {
  const data = await api("/api/bootstrap");
  state.apps = data.apps || [];
  state.ai_presets = data.ai_presets || [];
  state.backups = data.backups || [];
  state.question_history = data.question_history || [];
  if (data.server_port) {
    document.getElementById("sidePortBadge").textContent = `网站端口: ${data.server_port}`;
    document.getElementById("curPortLabel").textContent = `当前端口: ${data.server_port}`;
    document.getElementById("serverPortInput").value = data.server_port;
  }
  const verEl = document.getElementById("sideVersionBadge");
  if (verEl && data.version) {
    verEl.textContent = `v${data.version}`;
  }
  if (data.sentinel) {
    renderSentinelState(data.sentinel);
  }
  renderApps();
  renderAiPresets();
  renderBackups();
  renderQuestionHistory();
  loadMcpConfig();
  const savedKey = safeStorageGet(sessionStorage, "wnd_api_key");
  const keyEl = document.getElementById("aiKey");
  if (savedKey && keyEl) keyEl.value = savedKey;
}

function renderApps() {
  const chips = document.getElementById("quickAppChips");
  const list = document.getElementById("appManageList");
  chips.innerHTML = "";
  list.innerHTML = "";

  for (const app of state.apps) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = `chip ${app.enabled ? "on" : ""}`;
    chip.textContent = `${app.enabled ? "✓ " : ""}${app.name}`;
    chip.onclick = () => toggleApp(app.id, !app.enabled);
    chips.appendChild(chip);

    const row = document.createElement("div");
    row.style.cssText = "padding:11px 4px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; gap:10px; align-items:flex-start;";
    const epSummary = (app.endpoints || [])
      .map(ep => `${ep.name} (${ep.expected_route === "direct" ? "直连" : (ep.expected_route === "proxy" ? "代理" : "不限")})`)
      .join(" · ");
    row.innerHTML = `
      <div style="min-width:0; flex:1;">
        <div><strong>${escapeHtml(app.name)}</strong> <span class="badge b-mono">${escapeHtml(app.category)}</span></div>
        <div class="muted">${escapeHtml(app.description || ("检测网址数: " + app.endpoints.length))}</div>
        ${epSummary ? `<div class="muted" style="font-size:11.5px; margin-top:3px; opacity:0.85;">探测节点: ${escapeHtml(epSummary)}</div>` : ""}
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:6px; flex-shrink:0;">
        <button type="button" class="small secondary" data-act="test-single-app" data-arg="${escapeHtml(app.id)}">⚡ 即测</button>
        ${app.is_builtin ? "" : `<button type="button" class="small secondary" data-act="edit-app" data-arg="${escapeHtml(app.id)}">✏️ 编辑</button>`}
        <button type="button" class="small ${app.enabled ? "" : "secondary"}" data-act="toggle-app" data-arg="${escapeHtml(app.id)}" data-arg2="${!app.enabled}">
          ${app.enabled ? "已开启" : "已关闭"}
        </button>
        ${app.is_builtin ? "" : `<button type="button" class="small danger" data-act="delete-app" data-arg="${escapeHtml(app.id)}">删除</button>`}
      </div>
    `;
    list.appendChild(row);
  }
}

async function toggleApp(id, enabled) {
  try {
    const res = await api(`/api/apps/${encodeURIComponent(id)}/toggle`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    });
    state.apps = res.apps;
    renderApps();
    toast(`已${enabled ? "开启" : "关闭"}「${res.app.name}」，点击“开始一键体检”更新结果`);
  } catch (e) { toast(e.message); }
}

async function applyQuickScenario(mode) {
  if (state.scenarioBusy) return;
  const map = {
    game: new Set(["steam", "gaming_social", "domestic_base"]),
    agents: new Set(["ai_agents_ide", "ai_apis", "github_dev", "domestic_base"]),
    dev: new Set(["github_dev", "ai_apis", "ai_agents_ide", "domestic_base"]),
    all: new Set(state.apps.map(a => a.id)),
  };
  const wanted = map[mode];
  if (!wanted) return;
  state.scenarioBusy = true;
  try {
    const enabledIds = state.apps.filter(a => wanted.has(a.id)).map(a => a.id);
    const res = await api("/api/apps/bulk-toggle", {
      method: "POST",
      body: JSON.stringify({ enabled_ids: enabledIds }),
    });
    if (Array.isArray(res.apps)) state.apps = res.apps;
    renderApps();
    await runScan(false);
  } catch (e) {
    toast(e.message);
  } finally {
    state.scenarioBusy = false;
  }
}

async function resetAppsToDefaults() {
  const hasCustom = (state.apps || []).some(a => !a.is_builtin);
  let keepCustom = true;
  if (hasCustom) {
    const mode = await uiChoice({
      title: "恢复默认软件选项",
      badge: "规则重置",
      tone: "warn",
      message: "检测到你保存过自定义 / AI 推荐规则条目。\n请选择重置方式：",
      choices: [
        { value: "cancel", label: "取消", className: "secondary", isCancel: true },
        { value: "keep", label: "保留自定义，仅重置内置开关", className: "secondary" },
        { value: "wipe", label: "清空自定义并恢复纯净默认", className: "warn", isDefault: true },
      ],
    });
    if (!mode || mode === "cancel") return;
    keepCustom = mode !== "wipe";
  }
  try {
    const res = await api("/api/apps/reset", {
      method: "POST",
      body: JSON.stringify({ keep_custom: keepCustom }),
    });
    state.apps = res.apps || [];
    if (!keepCustom) cancelEditCustomApp(true);
    renderApps();
    toast("已恢复为 GitHub 开源版初始默认选项");
    await runScan(false);
  } catch (e) { toast(e.message); }
}

function startEditCustomApp(appId) {
  const app = (state.apps || []).find(a => a.id === appId && !a.is_builtin);
  if (!app) {
    toast("仅支持编辑自定义添加的软件条目");
    return;
  }
  state.editingAppId = app.id;
  state.editingAppOriginal = app;
  const ep = (app.endpoints && app.endpoints[0]) || {};
  document.getElementById("newAppName").value = app.name || "";
  document.getElementById("newAppCat").value = app.category || "自定义";
  document.getElementById("newAppUrl").value = ep.url || (ep.host ? `https://${ep.host}/` : "");
  document.getElementById("newAppRoute").value = ep.expected_route || "proxy";
  document.getElementById("newAppBypass").value = (app.required_bypass || []).join(", ");

  const banner = document.getElementById("editAppModeBanner");
  const bannerTxt = document.getElementById("editAppModeText");
  const titleEl = document.getElementById("customAppFormTitle");
  const saveBtn = document.getElementById("btnSaveCustomApp");
  const cancelBtn = document.getElementById("btnCancelEditApp");
  const extraEpCount = Math.max(0, (app.endpoints || []).length - 1);
  if (banner) banner.style.display = "flex";
  if (bannerTxt) {
    bannerTxt.textContent = extraEpCount
      ? `✏️ 正在编辑自定义软件：${app.name}（其余 ${extraEpCount} 个附加节点将自动保留）`
      : `✏️ 正在编辑自定义软件：${app.name}`;
  }
  if (titleEl) titleEl.textContent = `编辑自定义软件：${app.name}`;
  if (saveBtn) saveBtn.textContent = "保存修改并重新即测";
  if (cancelBtn) cancelBtn.style.display = "inline-flex";
  const formCard = document.getElementById("customAppFormCard");
  flashSection(formCard);
  toast(`已载入「${app.name}」到编辑表单`, "info");
}

function cancelEditCustomApp(silent = false) {
  state.editingAppId = "";
  state.editingAppOriginal = null;
  const banner = document.getElementById("editAppModeBanner");
  const titleEl = document.getElementById("customAppFormTitle");
  const saveBtn = document.getElementById("btnSaveCustomApp");
  const cancelBtn = document.getElementById("btnCancelEditApp");
  const probeOut = document.getElementById("newUrlProbeOut");
  if (banner) banner.style.display = "none";
  if (titleEl) titleEl.textContent = "添加你想测的新软件 / 网站";
  if (saveBtn) saveBtn.textContent = "保存并开启测试";
  if (cancelBtn) cancelBtn.style.display = "none";
  if (probeOut) { probeOut.style.display = "none"; probeOut.innerHTML = ""; }
  document.getElementById("newAppName").value = "";
  document.getElementById("newAppCat").value = "自定义";
  document.getElementById("newAppUrl").value = "";
  document.getElementById("newAppRoute").value = "proxy";
  document.getElementById("newAppBypass").value = "";
  if (!silent) toast("已退出编辑模式", "info");
}

async function probeNewCustomUrl() {
  const url = document.getElementById("newAppUrl").value.trim();
  const out = document.getElementById("newUrlProbeOut");
  const btn = document.getElementById("btnProbeNewUrl");
  if (!url) {
    toast("请先填写要测试的网址");
    return;
  }
  if (btn) { btn.disabled = true; btn.textContent = "⚡ 正在实测网址..."; }
  if (out) { out.style.display = "block"; out.innerHTML = '<span class="scan-skeleton" style="width:220px;"></span>'; }
  try {
    const r = await api("/api/apps/probe-url", {
      method: "POST",
      body: JSON.stringify({ url }),
    });
    if (r.url) document.getElementById("newAppUrl").value = r.url;
    const dTxt = r.direct && r.direct.ok ? `直连 HTTP ${r.direct.status_code} (${r.direct.latency_ms}ms)` : `直连失败(${(r.direct && r.direct.error) || "超时"})`;
    const pTxt = r.proxy
      ? (r.proxy.ok ? `代理 HTTP ${r.proxy.status_code} (${r.proxy.latency_ms}ms)` : `代理失败(${r.proxy.error || "超时"})`)
      : "当前未开启系统代理";
    const okAny = Boolean((r.direct && r.direct.ok) || (r.proxy && r.proxy.ok));
    if (out) {
      out.style.display = "block";
      out.innerHTML = `
        <div class="issue-item" style="border-left-color:${okAny ? "var(--ok)" : "var(--warn)"};">
          <div style="min-width:0; flex:1;">
            <strong>${escapeHtml(r.summary || "预探测完成")}</strong>
            <div class="muted" style="margin-top:3px;">${escapeHtml(dTxt)} · ${escapeHtml(pTxt)}</div>
          </div>
          <button type="button" class="small secondary" data-act="apply-probed-route" data-arg="${escapeHtml(r.recommended_route || "proxy")}">采纳推荐路线</button>
        </div>
      `;
    }
    toast("单 URL 预探测完成", okAny ? "ok" : "warn");
  } catch (e) {
    if (out) {
      out.style.display = "block";
      out.innerHTML = `<div class="issue-item critical"><div><strong>预探测未通过</strong><div class="muted">${escapeHtml(e.message)}</div></div></div>`;
    }
    toast(e.message, "bad");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "⚡ 先测这个网址通不通"; }
  }
}

async function createCustomApp() {
  const name = document.getElementById("newAppName").value.trim();
  const category = document.getElementById("newAppCat").value.trim() || "自定义";
  const url = document.getElementById("newAppUrl").value.trim();
  const expected_route = document.getElementById("newAppRoute").value;
  const bypassRaw = document.getElementById("newAppBypass").value.trim();
  if (!name || !url) { toast("请填写软件名称和要测试的网址"); return; }
  const required_bypass = bypassRaw ? bypassRaw.split(/[,，;\r\n]+/).map(s => s.trim()).filter(Boolean) : [];
  let parsedHost = "";
  try {
    const normalizedUrl = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url) ? url : `https://${url}`;
    parsedHost = (new URL(normalizedUrl).hostname || "").trim().toLowerCase();
  } catch (_) {
    parsedHost = "";
  }
  if (expected_route === "direct" && required_bypass.length === 0 && parsedHost && parsedHost.includes(".")) {
    required_bypass.push(parsedHost);
  }
  const isEditing = Boolean(state.editingAppId);
  const orig = isEditing ? (state.editingAppOriginal || (state.apps || []).find(a => a.id === state.editingAppId)) : null;
  let forbidden_bypass = orig && Array.isArray(orig.forbidden_bypass) ? [...orig.forbidden_bypass] : [];
  if (expected_route === "direct") {
    const reqSet = new Set(required_bypass.map(x => x.toLowerCase()));
    forbidden_bypass = forbidden_bypass.filter(x => {
      const xl = String(x || "").toLowerCase();
      return xl && xl !== parsedHost && !reqSet.has(xl);
    });
  } else if (expected_route === "proxy" && parsedHost) {
    const cleanedReq = required_bypass.filter(x => String(x || "").toLowerCase() !== parsedHost);
    required_bypass.length = 0;
    required_bypass.push(...cleanedReq);
  }
  const primaryEp = {
    ...(orig && orig.endpoints && orig.endpoints[0] ? orig.endpoints[0] : {}),
    name,
    url,
    expected_route,
  };
  delete primaryEp.host;
  const restEps = (orig && Array.isArray(orig.endpoints) && orig.endpoints.length > 1)
    ? orig.endpoints.slice(1)
    : [];
  const payload = {
    name,
    category,
    description: orig ? (orig.description || "") : "",
    enabled: orig ? Boolean(orig.enabled) : true,
    required_bypass,
    forbidden_bypass,
    endpoints: [primaryEp, ...restEps],
  };
  if (isEditing) payload.id = state.editingAppId;
  try {
    const res = await api("/api/apps", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.apps = res.apps;
    cancelEditCustomApp(true);
    renderApps();
    toast(`${isEditing ? "已更新" : "已添加"}「${name}」，正在本页立即单软即测...`, "ok");
    if (res.app && res.app.id) {
      await testSingleApp(res.app.id);
    }
  } catch (e) { toast(e.message); }
}

async function deleteApp(id) {
  const ok = await uiConfirm({
    title: "删除自定义软件",
    badge: "确认删除",
    tone: "warn",
    message: "确认从本地适配中心移除这个自定义软件条目吗？",
    confirmText: "确认删除",
  });
  if (!ok) return;
  try {
    const res = await api(`/api/apps/${encodeURIComponent(id)}`, { method: "DELETE" });
    state.apps = res.apps;
    if (state.editingAppId === id) cancelEditCustomApp(true);
    renderApps();
    toast("已删除");
  } catch (e) { toast(e.message); }
}

function plainRouteText(route) {
  if (route === "direct") return "直接联网（不走代理）";
  if (route === "proxy") return "走代理加速通道";
  if (route === "tun_or_direct") return "直接连或走虚拟网卡";
  return route;
}

function _readPrevEpMap() {
  try {
    const raw = sessionStorage.getItem("wnd_prev_endpoints");
    return raw ? JSON.parse(raw) : {};
  } catch (_) {
    return {};
  }
}

function _pickPrimaryProbe(ep) {
  if (!ep) return null;
  if (ep.effective_route === "proxy" && ep.proxy) return ep.proxy;
  return ep.direct || ep.proxy || null;
}

function _savePrevEpMap(endpoints) {
  try {
    const next = {};
    for (const ep of (endpoints || [])) {
      const conc = plainConclusion(ep);
      const actProbe = _pickPrimaryProbe(ep);
      const latVal = actProbe ? (actProbe.avg_ms ?? actProbe.latency_ms) : null;
      const lat = typeof latVal === "number" && Number.isFinite(latVal) ? latVal : null;
      next[ep.id || ep.url] = { badge: conc.badge, lat };
    }
    safeStorageSet(sessionStorage, "wnd_prev_endpoints", JSON.stringify(next));
  } catch (_) { /* 忽略私密模式限制 */ }
}

function _analyzeChannel(probe) {
  if (!probe) {
    return { ok: false, lat: null, attempts: 0, okCount: 0, isFlaky: false, isCongested: false, isSlow: false, attemptTag: "" };
  }
  const attempts = Number(probe.attempts || probe.rounds || 1);
  const okCount = typeof probe.ok_count === "number" ? probe.ok_count : (probe.ok ? attempts : 0);
  const lat = (probe.avg_ms ?? probe.latency_ms);
  const latNum = typeof lat === "number" ? lat : null;
  const isFlaky = Boolean(probe.stability === "flaky" || (attempts > 1 && okCount > 0 && okCount < attempts));
  const isCongested = Boolean(probe.ok && (probe.stability === "congested" || (latNum !== null && latNum >= 4000)));
  const isSlow = Boolean(probe.ok && !isCongested && (probe.stability === "slow" || (latNum !== null && latNum >= 1800)));
  const attemptTag = attempts > 1 ? `${okCount}/${attempts} 次可达` : "";
  return { ok: Boolean(probe.ok), lat: latNum, attempts, okCount, isFlaky, isCongested, isSlow, attemptTag };
}

function plainConclusion(ep) {
  const d = ep.direct;
  const p = ep.proxy;
  const dH = _analyzeChannel(d);
  const pH = _analyzeChannel(p);
  const dLat = dH.lat !== null ? dH.lat : "--";
  const pLat = pH.lat !== null ? pH.lat : "--";

  if (ep.expected_route === "direct") {
    if (ep.route_matches_expectation && dH.ok) {
      if (dH.isFlaky) {
        return { badge: "b-warn", label: "直连波动中", desc: `${dH.attemptTag} (${dLat}ms · 偶发${(d && d.last_error) || "超时"})，建议复测` };
      }
      if (dH.isCongested) {
        return { badge: "b-warn", label: "高延迟拥堵", desc: `虽已直连但耗时 ${dLat}ms（>4秒，易加载转圈）` };
      }
      if (dH.isSlow) {
        return { badge: "b-ok", label: "正常 · 直连偏慢", desc: `直连可达 (${dLat}ms · 响应稍慢)` };
      }
      return { badge: "b-ok", label: "正常 · 已直接连接", desc: `直连顺畅 (${dLat}ms)` };
    }
    if (!ep.route_matches_expectation && dH.ok) {
      return { badge: "b-warn", label: "绕远路了 · 建议改直连", desc: `直接就能连 (${dLat}ms)，现在误走了代理` };
    }
    const dFail = dH.attempts >= 2 ? `（${dH.attempts}次复测均未通：${(d && d.error) || "超时"}）` : "";
    return {
      badge: "b-warn",
      label: "直连偏慢/受阻",
      desc: pH.ok ? `直连受阻${dFail}，目前走代理可通 (${pLat}ms)` : `直连与代理均较慢或超时${dFail}`,
    };
  }

  if (ep.expected_route === "proxy") {
    if (ep.route_matches_expectation && pH.ok) {
      if (pH.isFlaky) {
        return { badge: "b-warn", label: "节点波动 · 偶发超时", desc: `${pH.attemptTag} (${pLat}ms · 曾报${(p && p.last_error) || "超时"})，非持续断网` };
      }
      if (pH.isCongested) {
        return { badge: "b-warn", label: "代理极慢 · 易超时", desc: `虽已走代理连上但耗时 ${pLat}ms（>4秒，商店/社区易卡死）` };
      }
      if (pH.isSlow) {
        return { badge: "b-ok", label: "正常 · 代理偏慢", desc: `走代理可打开 (${pLat}ms · 响应稍慢)` };
      }
      return { badge: "b-ok", label: "正常 · 加速畅通", desc: `走代理可打开 (${pLat}ms)` };
    }
    if (!ep.route_matches_expectation) {
      return { badge: "b-bad", label: "走错路线 · 可能打不开", desc: "这类海外网站应该走代理，目前被当成直连了" };
    }
    const pFailNote = pH.attempts >= 2
      ? `连续 ${pH.attempts} 次探测失败 (${(p && p.error) || "超时"})`
      : `节点当前无响应 (${(p && p.error) || "超时"})`;
    return { badge: "b-bad", label: "代理节点连不上", desc: `路线是对的，但${pFailNote}` };
  }

  const bestH = dH.ok ? dH : (pH.ok ? pH : dH);
  const bestLat = bestH.lat !== null ? bestH.lat : "--";
  if (dH.ok || pH.ok) {
    if (bestH.isFlaky) {
      return { badge: "b-warn", label: "网络偶发波动", desc: `${bestH.attemptTag} (${bestLat}ms)，存在丢包或瞬时超时` };
    }
    if (bestH.isCongested) {
      return { badge: "b-warn", label: "网络严重卡顿", desc: `延迟高达 ${bestLat}ms（>4秒），建议检查路由器或代理负载` };
    }
    return { badge: "b-ok", label: "网络通畅", desc: `延迟 ${bestLat}ms` };
  }
  const failCount = Math.max(dH.attempts, pH.attempts);
  return {
    badge: "b-bad",
    label: "无法访问",
    desc: failCount >= 2 ? `连续 ${failCount} 次检测均失败，请检查物理联网或防火墙` : "请检查电脑网线或 Wi-Fi 是否连接",
  };
}

function plainIssueCopy(issue) {
  const map = {
    PROXY_PORT_MISMATCH: {
      title: "系统代理指向了死端口，但已自动发现本机另一存活代理端口",
      action: "去一键改指到存活端口",
      tab: "repair",
    },
    ORPHAN_PROXY: {
      title: "代理软件关了，但电脑的网络开关还开着（会导致断网）",
      action: "去第 3 页点「清理失效的残留代理开关」",
      tab: "repair",
    },
    ORPHAN_PAC: {
      title: "系统残留了已失效的 PAC 自动代理脚本地址（会导致断网/卡死）",
      action: "去第 3 页点「清理失效的残留代理开关」",
      tab: "repair",
    },
    PAC_CONFIGURED: {
      title: "系统启用了 PAC 自动代理脚本（优先级独立于固定端口开关）",
      action: "查看详情或问 AI",
      tab: "ai",
    },
    NETWORK_UNREACHABLE_ALL: {
      title: "全部网站直连与代理均不可达（请先查物理联网、系统时间或防火墙）",
      action: "查看详情或问 AI",
      tab: "ai",
    },
    DEAD_ENV_PROXY: {
      title: "命令行/写代码工具还记着一个已经关掉的旧代理端口",
      action: "去第 3 页一键清理残留环境变量",
      tab: "repair",
    },
    DEAD_DEV_TOOL_PROXY: {
      title: "Git / npm 自己的全局配置里还留着死代理端口",
      action: "查看 Git/npm 清理指令",
      tab: "ai",
    },
    WATT_TOOLKIT_CONFLICT: {
      title: "Watt Toolkit (Steam++) 与其它代理软件同时运行，443 端口容易打架",
      action: "查看冲突处理建议",
      tab: "ai",
    },
    STALE_FAKE_IP_DNS: {
      title: "本机 DNS 缓存里还残留着 198.18.x.x 假地址（可能导致打不开网页）",
      action: "去第 3 页一键刷新 DNS 缓存",
      tab: "repair",
    },
    CLIENT_RUNTIME_MODE_MISMATCH: {
      title: "代理软件内存运行模式与预期不符（例如切在了全局/直连而非 Rule 模式）",
      action: "问 AI 或回客户端切回规则分流",
      tab: "ai",
    },
    CA_ENV_CONFLICT: {
      title: "命令行 TLS/CA 证书环境变量指向失效路径（Git/pip/Node 易报 SSL 错）",
      action: "查看证书环境处理建议",
      tab: "ai",
    },
    MISSING_BYPASS: {
      title: "部分国内网站/游戏接口目前“绕远路”走了代理",
      action: "去第 3 页点「一键优化系统分流白名单」",
      tab: "repair",
    },
    DANGEROUS_BYPASS: {
      title: "商店/海外网站被误加进了“不走代理”名单，会导致打不开",
      action: "去第 3 页一键清理误伤规则",
      tab: "repair",
    },
    TUN_AND_SYSPROXY_BOTH_ACTIVE: {
      title: "系统代理和虚拟网卡（TUN）同时开着，部分游戏联机容易打架",
      action: "建议在代理软件里关掉其中一个",
      tab: "ai",
    },
    WPAD_AUTO_DETECT_ON: {
      title: "系统「自动检测代理设置 (WPAD)」处于开启状态，易造成首连卡顿",
      action: "去第 3 页一键安全关闭 WPAD",
      tab: "repair",
    },
    CLIENT_CONFIG_DRIFT: {
      title: "代理软件磁盘配置缺少部分直连域名（切换代理后可能覆写白名单）",
      action: "去第 3 页一键复制补齐",
      tab: "repair",
    },
    HOSTS_OVERRIDE_CONFLICT: {
      title: "系统 Hosts 文件里发现与已选软件相关的历史静态映射",
      action: "去第 3 页查看 Hosts 检查指引",
      tab: "repair",
    },
    ORPHAN_WINHTTP: {
      title: "系统后台 WinHTTP 服务代理指向已失效端口",
      action: "查看 WinHTTP 重置建议",
      tab: "ai",
    },
    MULTI_GATEWAY_CONFLICT: {
      title: "检测到多个物理网卡默认网关同时激活（易引发出口跳变）",
      action: "查看多网关排障建议",
      tab: "ai",
    },
    IPV6_BLACKHOLE_RISK: {
      title: "检测到 IPv6 黑洞风险（有 IPv6 解析但无 IPv6 网关，易卡顿 3~5 秒）",
      action: "查看 IPv6 优化建议",
      tab: "ai",
    },
    PROXY_NODE_UNREACHABLE: {
      title: "代理软件本地端口存活，但当前选中的海外节点连不上目标网站",
      action: "问 AI 或在代理软件切节点",
      tab: "ai",
    },
    ENDPOINT_UNSTABLE: {
      title: "部分目标网站当前线路波动、偶发丢包或高延迟拥堵",
      action: "深度测速或问 AI 分析",
      tab: "ai",
    },
  };
  return map[issue.code] || { title: issue.title, action: "查看详情或问 AI", tab: "ai" };
}

function fmtProbeDetail(probe) {
  if (!probe) return "未开代理";
  if (!probe.ok) return `失败(${probe.error || "超时"})`;
  if (probe.rounds && probe.rounds > 1) {
    return `HTTP ${probe.status_code} | 均${probe.avg_ms}ms · 抖动${probe.jitter_ms}ms · 丢包${probe.loss_pct}%`;
  }
  return `HTTP ${probe.status_code} (${probe.latency_ms}ms)`;
}

function clearScanTimers() {
  for (const tid of state.scanTimers) clearTimeout(tid);
  state.scanTimers = [];
}

function setTopoStageBadge(text, badgeCls = "b-mono") {
  const b = document.getElementById("topoStageBadge");
  if (!b) return;
  b.className = `badge ${badgeCls}`;
  b.textContent = text;
}

function renderScanningTopology(stageIdx) {
  const svg = document.getElementById("topoSvg");
  if (!svg) return;
  const cs = getComputedStyle(document.documentElement);
  const colOk = cs.getPropertyValue("--ok").trim() || "#1b6b42";
  const colActive = cs.getPropertyValue("--heading").trim() || "#181a1f";
  const colMuted = cs.getPropertyValue("--muted").trim() || "#5c616d";
  const cardFill = cs.getPropertyValue("--svg-card-fill").trim() || "rgba(255,255,255,0.74)";
  const titleFill = cs.getPropertyValue("--svg-title").trim() || "#101216";
  const subFill = cs.getPropertyValue("--svg-sub").trim() || "#525763";

  const enabledCount = (state.apps || []).filter(a => a.enabled).length;
  const stages = [
    { x: 20,  title: "1. 你的电脑软件", doneSub: `已选 ${enabledCount} 个测试项目`, curSub: "正在读取选中列表..." },
    { x: 260, title: "2. 系统开关与网关", doneSub: "系统开关/环境变量已读", curSub: "检查 WinINet 与环境变量..." },
    { x: 500, title: "3. 网络出口通道", doneSub: "代理端口与客户端就绪", curSub: "探测代理端口与分流规则..." },
    { x: 740, title: "4. 目标游戏/网站", doneSub: "直连/代理对比完成", curSub: "正在并发实测真实连通..." },
  ];

  let out = "";
  for (let i = 0; i < 3; i++) {
    const x1 = stages[i].x + 200;
    const x2 = stages[i + 1].x;
    const activeLink = stageIdx > i;
    const justAppeared = stageIdx === i + 1;
    const linkCls = `topo-link${activeLink ? "" : " is-pending"}${justAppeared ? " anim-in" : ""}`;
    const lCol = activeLink ? colOk : colMuted;
    out += `<g class="${linkCls}">`;
    out += `<line x1="${x1}" y1="82" x2="${x2}" y2="82" stroke="${escapeHtml(lCol)}" stroke-width="2.2" class="${activeLink ? "flow-line" : ""}" />`;
    out += `<polygon points="${x2-6},77 ${x2},82 ${x2-6},87" fill="${escapeHtml(lCol)}" />`;
    out += `</g>`;
  }

  for (let i = 0; i < stages.length; i++) {
    const n = stages[i];
    const isDone = i < stageIdx;
    const isCur = i === stageIdx;
    const isPend = i > stageIdx;
    const col = isDone ? colOk : (isCur ? colActive : colMuted);
    const sub = isDone ? n.doneSub : (isCur ? n.curSub : "排队等待中...");
    const cls = `topo-node${isCur ? " is-pulsing" : ""}${isPend ? " is-pending" : ""}${(stageIdx === 0 || isCur) ? " anim-in" : ""}`;
    out += `
      <g class="${cls}">
        <rect x="${n.x}" y="34" width="200" height="96" rx="14" fill="${escapeHtml(cardFill)}" stroke="${escapeHtml(col)}" stroke-width="${isCur ? "2.1" : "1.5"}" />
        <circle cx="${n.x + 20}" cy="60" r="5" fill="${escapeHtml(col)}" />
        <text x="${n.x + 34}" y="65" fill="${escapeHtml(titleFill)}" font-size="13.5" font-weight="700">${escapeHtml(n.title)}</text>
        <text x="${n.x + 16}" y="98" fill="${escapeHtml(subFill)}" font-size="12">${escapeHtml(sub)}</text>
      </g>
    `;
  }
  svg.innerHTML = out;
}

function beginScanVisualFlow(deep) {
  clearScanTimers();
  const labels = [
    "步骤 1/4 · 载入软件清单",
    "步骤 2/4 · 扫描系统开关",
    "步骤 3/4 · 探测代理通道",
    "步骤 4/4 · 并发实测端口",
  ];
  renderScanningTopology(0);
  setTopoStageBadge(labels[0], "b-mono");

  const delays = deep ? [380, 820, 1280] : [300, 680, 1080];
  delays.forEach((ms, i) => {
    const step = i + 1;
    const tid = setTimeout(() => {
      renderScanningTopology(step);
      setTopoStageBadge(labels[step], "b-mono");
    }, ms);
    state.scanTimers.push(tid);
  });

  const kpiIds = ["kWininet", "kWinhttp", "kEnv", "kTun"];
  for (const id of kpiIds) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = `<span class="scan-skeleton" style="width:118px;"></span>`;
  }
  const subIds = ["kPort", "kWinhttpSub", "kEnvSub", "kHosts"];
  for (const id of subIds) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = `<span class="scan-skeleton" style="width:155px; height:10px; opacity:0.65;"></span>`;
  }
  const ibox = document.getElementById("issuesBox");
  if (ibox) {
    ibox.innerHTML = `<div style="display:flex; flex-direction:column; gap:8px; padding:4px 0;">
      <span class="scan-skeleton" style="width:76%; height:13px;"></span>
      <span class="scan-skeleton" style="width:58%; height:11px; opacity:0.65;"></span>
    </div>`;
  }
  const tb = document.getElementById("epBody");
  if (tb) {
    tb.innerHTML = [0, 1, 2].map(() => `
      <tr>
        <td><span class="scan-skeleton" style="width:62px;"></span></td>
        <td><span class="scan-skeleton" style="width:130px;"></span></td>
        <td><span class="scan-skeleton" style="width:140px;"></span></td>
        <td><span class="scan-skeleton" style="width:72px;"></span></td>
        <td class="tech-only"><span class="scan-skeleton" style="width:160px;"></span></td>
      </tr>
    `).join("");
  }
}

function triggerOverviewWaterfall() {
  const hero = document.getElementById("summaryHero");
  const kpiCards = Array.from(document.querySelectorAll("#kpiGrid > .card"));
  const issuesCard = document.getElementById("issuesCard");
  const endpointsCard = document.getElementById("endpointsCard");

  const targets = [
    [hero, "stage-delay-1"],
    ...kpiCards.map((el, i) => [el, `stage-delay-${Math.min(i + 1, 4)}`]),
    [issuesCard, "stage-delay-issues"],
    [endpointsCard, "stage-delay-table"],
  ];
  const validTargets = targets.filter(([el]) => Boolean(el));
  for (const [el] of validTargets) {
    el.classList.remove("stage-reveal", "stage-delay-1", "stage-delay-2", "stage-delay-3", "stage-delay-4", "stage-delay-issues", "stage-delay-table");
  }
  if (validTargets.length) void validTargets[0][0].offsetWidth;
  for (const [el, delayCls] of validTargets) {
    el.classList.add("stage-reveal", delayCls);
  }
  const rows = document.querySelectorAll("#epBody > tr");
  rows.forEach((tr, idx) => {
    tr.style.animationDelay = `${(0.42 + Math.min(idx, 10) * 0.045).toFixed(3)}s`;
  });
}

function renderKpiWininet(w, wh) {
  if (w) {
    document.getElementById("kWininet").innerHTML = w.proxy_enable
      ? (w.port_alive ? '<span class="badge b-ok">代理正常开启中</span>' : '<span class="badge b-bad">开关开着但代理已断</span>')
      : '<span class="badge b-mono">未开代理（直连）</span>';
    document.getElementById("kPort").textContent = w.proxy_enable
      ? (w.port_alive ? `当前正在使用 ${w.proxy_server} 通道` : "属于“孤儿开关”，会导致浏览器和 Steam 断网")
      : "当前所有流量默认直接连接网络";
    document.getElementById("tWininet").textContent = `WinINet: Enable=${w.proxy_enable} | ${w.proxy_server || "none"}`;
    const swBtn = document.getElementById("btnSwitchSysPort");
    if (swBtn) {
      swBtn.classList.remove("is-recommended");
      if (w.proxy_enable && w.port_alive && w.proxy_port) {
        swBtn.className = "ep-mini-btn secondary";
        swBtn.textContent = `⇄ 切换端口 (:${w.proxy_port})`;
      } else if (w.proxy_enable && !w.port_alive) {
        swBtn.className = "ep-route-btn is-recommended";
        swBtn.textContent = "⚡ 一键换存活端口";
      } else {
        swBtn.className = "ep-mini-btn secondary";
        swBtn.textContent = "⇄ 一键切换/开启代理端口";
      }
    }
  }
  if (wh) {
    document.getElementById("kWinhttp").innerHTML = wh.enabled
      ? (wh.orphan ? '<span class="badge b-bad">后台通道端口失效</span>' : '<span class="badge b-mono">后台走代理</span>')
      : '<span class="badge b-ok">后台正常直连</span>';
    document.getElementById("kWinhttpSub").textContent = wh.enabled ? `服务代理指向 ${wh.proxy_server}` : "系统更新和后台服务走默认直连";
    document.getElementById("tWinhttp").textContent = `WinHTTP: ${wh.enabled ? wh.proxy_server : "Direct"}`;
  }
}

function renderKpiEnv(ev, dev, ca) {
  if (!ev) return;
  const evCount = Object.keys(ev.vars || {}).length;
  const deadDev = (dev && dev.dead_entries && dev.dead_entries.length) || 0;
  const brokenCa = (ca && ca.broken_ca_vars && ca.broken_ca_vars.length) || 0;
  document.getElementById("kEnv").innerHTML = (ev.dead_vars && ev.dead_vars.length)
    ? '<span class="badge b-bad">发现失效环境变量</span>'
    : (deadDev || brokenCa ? '<span class="badge b-warn">开发工具配置有风险</span>' : (evCount ? '<span class="badge b-ok">开发工具代理正常</span>' : '<span class="badge b-mono">跟随系统默认</span>'));
  document.getElementById("kEnvSub").textContent = (ev.dead_vars && ev.dead_vars.length)
    ? "git / pip 可能会报连接失败"
    : (brokenCa ? "证书环境变量路径已失效" : (deadDev ? `Git/npm 残留 ${deadDev} 项死代理` : (evCount ? `已配置 ${evCount} 个命令行代理变量` : "没有残留的命令行死端口")));
  document.getElementById("tEnv").textContent = `Env=${Object.keys(ev.vars || {}).join(", ") || "none"} | DevDead=${deadDev} | CA_Broken=${brokenCa}`;
}

function renderKpiRuntime(tun, hosts, clients) {
  if (tun && hosts) {
    document.getElementById("kTun").innerHTML = tun.active_count
      ? '<span class="badge b-mono">已开启虚拟加速网卡</span>'
      : '<span class="badge b-ok">常规单通道模式</span>';
    document.getElementById("kHosts").textContent = hosts.conflicts.length
      ? `注意：Hosts 里发现 ${hosts.conflicts.length} 条旧域名改写`
      : "没有发现异常 Hosts 改写冲突";
    const rt = clients && clients.mihomo_runtime && clients.mihomo_runtime.found
      ? ` | Core=${(clients.mihomo_runtime.mode || "?").toUpperCase()}`
      : "";
    document.getElementById("tTun").textContent = `TUN=${tun.active_count} | Hosts=${hosts.total_active_lines}${rt}`;
  }
  if (clients) {
    const activeC = clients.active_processes || [];
    const rtNote = clients.mihomo_runtime && clients.mihomo_runtime.found
      ? `（内核实时模式: ${(clients.mihomo_runtime.mode || "?").toUpperCase()}）`
      : "";
    document.getElementById("clientCfgBox").textContent = activeC.length
      ? `检测到的代理软件：${activeC.join("、")}${rtNote}`
      : `当前未检测到常见代理软件在后台运行${rtNote}`;
  }
}

function buildEndpointRowHtml(ep, customProxy) {
  const conc = plainConclusion(ep);
  const dTxt = fmtProbeDetail(ep.direct);
  const pTxt = fmtProbeDetail(ep.proxy);
  const cPort = customProxy ? customProxy.port : "";
  const cTxt = ep.custom_proxy ? ` | 对比端口(${cPort}): ${fmtProbeDetail(ep.custom_proxy)}` : (cPort ? ` | 对比端口(${cPort}): 未监听` : "");
  const customPlain = ep.custom_proxy
    ? `<div class="muted">临时端口 ${cPort}: ${ep.custom_proxy.ok ? `可通 (${ep.custom_proxy.avg_ms ?? ep.custom_proxy.latency_ms}ms)` : "不通"}</div>`
    : "";
  const pacTag = ep.pac_route ? `<span class="badge b-mono">PAC:${escapeHtml(ep.pac_route)}</span>` : "";

  const actProbe = _pickPrimaryProbe(ep);
  const actH = _analyzeChannel(actProbe);
  const sampleTag = actH.attempts >= 2
    ? `<span class="badge b-mono">${actH.okCount}/${actH.attempts}采样</span>`
    : "";

  const prev = (state.prevEpMap || {})[ep.id || ep.url];
  let flipTag = "";
  if (prev && typeof prev === "object") {
    const prevLat = typeof prev.lat === "number" && Number.isFinite(prev.lat) && prev.lat > 0 ? prev.lat : null;
    if (prev.badge === "b-bad" && conc.badge === "b-ok") {
      flipTag = `<span class="badge b-ok" title="上一轮检测异常，本轮已恢复通畅">↻ 较上次已恢复</span>`;
    } else if (prev.badge === "b-ok" && (conc.badge === "b-bad" || conc.badge === "b-warn")) {
      flipTag = `<span class="badge b-warn" title="状态较上一轮发生变化，可能存在瞬时线路波动">≈ 较上次波动</span>`;
    } else if (prevLat !== null && actH.lat !== null && actH.lat >= prevLat * 2.5 && actH.lat >= 1500) {
      flipTag = `<span class="badge b-warn" title="上次 ${escapeHtml(String(prevLat))}ms → 本次 ${escapeHtml(String(actH.lat))}ms">↑ 延迟突增</span>`;
    }
  }

  const showRetest = Boolean(ep.app_id && (conc.badge !== "b-ok" || flipTag));
  const retestBtn = showRetest
    ? `<button type="button" class="ep-mini-btn secondary" data-act="retest-ep-row" data-arg="${escapeHtml(ep.app_id)}" data-arg2="${escapeHtml(ep.id || ep.url || "")}" title="单独复测该软件，快速验证是偶然波动还是持续故障">↻ 复测</button>`
    : "";

  const dH = _analyzeChannel(ep.direct);
  const pH = _analyzeChannel(ep.proxy);
  let routeSwitchBtn = "";
  if (ep.app_id && ep.id) {
    const wininetProxyOn = Boolean(state.report && state.report.wininet && state.report.wininet.proxy_enable);
    const curIsDirect = ep.effective_route === "direct";
    const wantProxy = curIsDirect || (ep.expected_route === "direct" && !dH.ok && pH.ok);
    if (ep.effective_route === "tun_or_direct" && !wininetProxyOn && !wantProxy) {
      routeSwitchBtn = `<span class="muted" style="font-size:11px;" title="当前由虚拟网卡 TUN 模式接管，WinINet 白名单不生效，请在代理客户端内调整分流规则">TUN 模式请改客户端规则</span>`;
    } else {
      const targetRoute = wantProxy ? "proxy" : "direct";
      const targetOk = wantProxy ? pH.ok : dH.ok;
      const targetLat = wantProxy ? pH.lat : dH.lat;
      const curFailed = wantProxy ? !dH.ok : !pH.ok;
      const isRecommended = Boolean(targetOk && (curFailed || !ep.route_matches_expectation));
      const latSuffix = (isRecommended && targetLat !== null) ? ` (${Math.round(targetLat)}ms)` : "";
      const btnLabel = wantProxy
        ? `${isRecommended ? "⚡" : "⇄"} 改走代理${latSuffix}`
        : `${isRecommended ? "⚡" : "⇄"} 改走直连${latSuffix}`;
      const btnCls = isRecommended ? "ep-route-btn is-recommended" : "ep-route-btn secondary";
      const btnTitle = wantProxy
        ? `一键将 ${ep.host} 切为走代理加速（同步规则与系统绕过名单，改前自动备份）`
        : `一键将 ${ep.host} 切为直接联网不走代理（写入系统直连白名单，改前自动备份）`;
      routeSwitchBtn = `<button type="button" class="${btnCls}" data-act="switch-ep-route" data-arg="${escapeHtml(ep.app_id)}" data-arg2="${escapeHtml(ep.id)}" data-route="${targetRoute}" data-host="${escapeHtml(ep.host || "")}" title="${escapeHtml(btnTitle)}">${escapeHtml(btnLabel)}</button>`;
    }
  }

  const dnsTxt = ep.dns && ep.dns.ok ? `${ep.dns.ips[0] || "OK"}${ep.dns.fake_ip ? " (Fake-IP)" : ""}` : "DNS失败";
  const dohTxt = ep.dns && ep.dns.doh && ep.dns.doh.checked
    ? (ep.dns.doh.mismatch ? ` · DoH对照差异(${ep.dns.doh.doh_ips[0] || ""})` : " · DoH一致")
    : "";
  return `
    <td><span class="badge b-mono">${escapeHtml(ep.category)}</span></td>
    <td><strong>${escapeHtml(ep.name)}</strong><div class="muted">${escapeHtml(ep.note)}</div></td>
    <td>
      <div class="ep-pills">
        <span class="badge ${conc.badge}">${escapeHtml(conc.label)}</span>${sampleTag}${flipTag}${pacTag}${retestBtn}
      </div>
      <div class="muted" style="margin-top:3px;">${escapeHtml(conc.desc)}</div>
      ${customPlain}
    </td>
    <td class="muted">
      <div class="ep-route-cell">
        <span>${escapeHtml(plainRouteText(ep.effective_route))}</span>
        ${routeSwitchBtn}
      </div>
    </td>
    <td class="tech-only muted">
      <div>${escapeHtml(ep.host)} · DNS ${escapeHtml(dnsTxt + dohTxt)}</div>
      <div>直连: ${escapeHtml(dTxt)} | 代理: ${escapeHtml(pTxt)}${escapeHtml(cTxt)}</div>
    </td>
  `;
}

function setEndpointFilter(mode) {
  state.epFilterMode = mode || "all";
  document.querySelectorAll('#epFilterBar [data-act="filter-ep"]').forEach(btn => {
    btn.classList.toggle("active", btn.dataset.arg === state.epFilterMode);
  });
  renderFilteredEndpoints();
}

function renderFilteredEndpoints(flashAppId = "", flashEpId = "") {
  const tb = document.getElementById("epBody");
  const countEl = document.getElementById("epFilterCount");
  if (!tb || !state.report || !Array.isArray(state.report.endpoints)) return;
  const allEps = state.report.endpoints;
  const qEl = document.getElementById("epFilterInput");
  const q = String((qEl ? qEl.value : state.epFilterQuery) || "").trim().toLowerCase();
  state.epFilterQuery = q;
  const mode = state.epFilterMode || "all";

  const filtered = allEps.filter(ep => {
    const conc = plainConclusion(ep);
    if (mode === "issues" && conc.badge === "b-ok") return false;
    if (mode === "proxy" && ep.effective_route !== "proxy") return false;
    if (mode === "direct" && ep.effective_route !== "direct") return false;
    if (q) {
      const hay = `${ep.name || ""} ${ep.category || ""} ${ep.host || ""} ${ep.note || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  tb.innerHTML = "";
  if (!filtered.length) {
    tb.innerHTML = `<tr><td colspan="5" class="muted" style="text-align:center; padding:16px;">当前筛选条件下暂无匹配的测试项目（共 ${allEps.length} 项）</td></tr>`;
  } else {
    for (const ep of filtered) {
      const tr = document.createElement("tr");
      tr.innerHTML = buildEndpointRowHtml(ep, state.report.custom_proxy);
      if ((flashAppId && ep.app_id === flashAppId) || (flashEpId && (ep.id === flashEpId || ep.url === flashEpId))) {
        tr.classList.add("section-flash");
      }
      tb.appendChild(tr);
    }
  }
  if (countEl) {
    countEl.textContent = filtered.length === allEps.length
      ? `共 ${allEps.length} 项实测`
      : `已筛选显示 ${filtered.length} / ${allEps.length} 项`;
  }
}

function renderSystemDetailInspector(d) {
  const body = document.getElementById("sysDetailBody");
  if (!body || !d) return;
  const w = d.wininet || {};
  const ov = w.override_health || {};
  const nb = (d.layers && d.layers.network_base) || {};
  const hosts = (d.layers && d.layers.hosts) || {};
  const rawTokens = Array.isArray(w.override_patterns) && w.override_patterns.length
    ? w.override_patterns.map(s => String(s || "").trim()).filter(Boolean)
    : String(w.proxy_override || "").split(";").map(s => s.trim()).filter(Boolean);
  const dangerSet = new Set((ov.dangerous_bypass || []).map(x => String(x).toLowerCase()));
  const missingList = ov.missing_required || [];

  const nicTxt = (nb.active_interfaces && nb.active_interfaces.length) ? nb.active_interfaces.join("、") : "未读取";
  const gwItems = Array.isArray(nb.default_gateways) && nb.default_gateways.length
    ? nb.default_gateways.map(g => (typeof g === "string" ? g : `${g.alias ? g.alias + ": " : ""}${g.next_hop || ""}`)).filter(Boolean)
    : (Array.isArray(nb.ipv4_gateways) ? nb.ipv4_gateways : []);
  const gwTxt = gwItems.length ? gwItems.join(" · ") : "无";
  const ipv6Txt = nb.ok ? (nb.has_ipv6_gateway ? "已配置默认 IPv6 网关" : "无 IPv6 默认网关") : "未读取";
  const dnsTxt = (nb.dns_servers && nb.dns_servers.length) ? nb.dns_servers.join(", ") : "默认";
  const wpadTxt = w.auto_detect ? "开启（建议关闭消除首连卡顿）" : "已关闭";
  const pacTxt = w.auto_config_url || "未配置";

  const tagsHtml = rawTokens.length
    ? rawTokens.map(tok => {
        const isD = dangerSet.has(tok.toLowerCase());
        return `<span class="override-tag${isD ? " is-danger" : ""}">${escapeHtml(tok)}</span>`;
      }).join("")
    : '<span class="muted">（当前 ProxyOverride 为空）</span>';

  const missingHtml = missingList.length
    ? `<div style="margin-top:6px;"><span class="badge b-warn">缺失直连项 (${missingList.length})</span> <span class="muted">${escapeHtml(missingList.join(", "))}</span></div>`
    : "";

  const hostLines = (hosts.conflicts || []).map(c =>
    typeof c === "string" ? c : `${c.ip || ""} ${c.domain || c.host || ""}`.trim()
  ).filter(Boolean);
  const hostsHtml = hostLines.length
    ? `<div class="sys-detail-box" style="margin-top:8px;"><strong>⚠️ Hosts 关联映射 (${hostLines.length} 条)</strong><div class="code-box" style="margin-top:4px; max-height:95px;">${escapeHtml(hostLines.join("\n"))}</div></div>`
    : "";

  body.innerHTML = `
    <div class="sys-detail-grid">
      <div class="sys-detail-box">
        <strong>Layer 0 · 物理网卡与网关</strong>
        <div class="muted">活动网卡：${escapeHtml(nicTxt)}</div>
        <div class="muted">默认网关：${escapeHtml(gwTxt)}</div>
        <div class="muted">IPv6 出口：${escapeHtml(ipv6Txt)}</div>
        <div class="muted">系统 DNS：${escapeHtml(dnsTxt)}</div>
      </div>
      <div class="sys-detail-box">
        <strong>Layer 1 · WinINet 代理明细</strong>
        <div class="muted">ProxyEnable：${w.proxy_enable ? "1 (开启)" : "0 (关闭)"}</div>
        <div class="muted">ProxyServer：${escapeHtml(w.proxy_server || "(空)")}</div>
        <div class="muted">WPAD 自动检测：${escapeHtml(wpadTxt)}</div>
        <div class="muted">PAC 脚本地址：${escapeHtml(pacTxt)}</div>
      </div>
    </div>
    <div class="sys-detail-box">
      <strong>当前系统直连白名单 ProxyOverride（共 ${rawTokens.length} 条 · 红色表示误伤项）</strong>
      <div class="override-tags">${tagsHtml}</div>
      ${missingHtml}
    </div>
    ${hostsHtml}
  `;
}

function renderHealthScoreRing(d) {
  const hs = (d && d.health_score) || null;
  const ring = document.getElementById("heroScoreRing");
  const circle = document.getElementById("heroScoreCircle");
  const numEl = document.getElementById("heroScoreNum");
  const gradeEl = document.getElementById("heroScoreGrade");
  const dimsEl = document.getElementById("heroDimScores");
  if (!ring || !circle || !numEl || !gradeEl) return;
  if (!hs || typeof hs.score !== "number") {
    numEl.textContent = "--";
    gradeEl.textContent = "评分";
    circle.setAttribute("stroke-dashoffset", "207.3");
    if (dimsEl) dimsEl.innerHTML = "";
    return;
  }
  const score = Math.max(0, Math.min(100, Math.round(hs.score)));
  const circum = 207.3;
  const offset = (circum * (1 - score / 100)).toFixed(1);
  ring.classList.remove("tone-warn", "tone-bad");
  if (score < 60) ring.classList.add("tone-bad");
  else if (score < 85) ring.classList.add("tone-warn");
  circle.setAttribute("stroke-dashoffset", offset);
  numEl.textContent = String(score);
  gradeEl.textContent = `${hs.grade || "-"} 级`;
  if (dimsEl && hs.dimensions) {
    const dimMap = [
      ["系统通道", hs.dimensions.system_stack],
      ["分流准确", hs.dimensions.routing_accuracy],
      ["线路质量", hs.dimensions.link_quality],
      ["开发环境", hs.dimensions.dev_env],
    ];
    dimsEl.innerHTML = dimMap.map(([lbl, val]) => {
      const cls = val >= 85 ? "b-ok" : (val >= 60 ? "b-warn" : "b-bad");
      return `<span class="badge ${cls}" style="font-size:11px;">${lbl} ${val}</span>`;
    }).join("");
  }
}

function renderDiscoveredPortsBar(d) {
  const bar = document.getElementById("discoveredPortsBar");
  const repairCardBar = document.getElementById("repointProxyCardBar");
  const disc = (d && d.clients && d.clients.discovered_proxy_ports) || [];
  const w = (d && d.wininet) || {};
  const hasMismatch = (d && d.issues || []).some(i => i.code === "PROXY_PORT_MISMATCH");
  const showRepoint = hasMismatch || !w.proxy_enable || !w.port_alive;

  if (!disc.length) {
    if (bar) { bar.style.display = "none"; bar.innerHTML = ""; }
    if (repairCardBar) { repairCardBar.style.display = "none"; repairCardBar.innerHTML = ""; }
    return;
  }

  const first = disc[0];
  if (bar) {
    bar.style.display = "flex";
    const prefix = hasMismatch
      ? `⚡ 自动发现存活端口：本机 ${first.address} (${first.hint}) 正在监听，但系统代理指着死端口：`
      : (!w.proxy_enable
        ? `💡 检测到本机空闲存活代理端口（当前系统代理未开）：`
        : `💡 额外检测到本机其它存活代理端口（可免改设置并行对比）：`);
    const pills = disc.slice(0, 3).map(p => {
      const protoTag = p.protocol === "socks5" ? "SOCKS5" : "HTTP";
      const repointBtn = showRepoint
        ? `<button type="button" class="small" data-act="repoint-proxy" data-arg="${p.port}">⚡ 一键指向 ${p.port}</button>`
        : "";
      return `<span class="badge b-ok">${escapeHtml(p.address)} · ${escapeHtml(p.hint)} (${protoTag})</span>${repointBtn}<button type="button" class="pill" data-act="test-custom-port" data-arg="${p.port}">对比测速 ${p.port}</button>`;
    }).join("");
    bar.innerHTML = `<span class="muted">${escapeHtml(prefix)}</span>${pills}`;
  }

  if (repairCardBar) {
    if (showRepoint) {
      const protoHint = first.protocol === "socks5" ? "（SOCKS5 端口，将写入 socks= 前缀）" : "";
      repairCardBar.style.display = "block";
      repairCardBar.innerHTML = `
        <div class="muted" style="margin-bottom:6px;">⚡ 已自动探测到本机存活代理端口 <strong>${escapeHtml(first.address)}</strong>（${escapeHtml(first.hint)}）${escapeHtml(protoHint)}，可直接改指而无需关闭代理：</div>
        <div class="btn-group">
          <button type="button" id="btnRepointProxyCard" class="small" data-act="repoint-proxy" data-arg="${first.port}">⚡ 一键将系统代理指向 ${first.port}</button>
          ${disc.slice(1, 3).map(p => `<button type="button" class="small secondary" data-act="repoint-proxy" data-arg="${p.port}">改指 ${p.port} (${escapeHtml(p.hint)})</button>`).join("")}
        </div>
      `;
    } else {
      repairCardBar.style.display = "none";
      repairCardBar.innerHTML = "";
    }
  }
}

const _ACTION_TO_ISSUE_CODES = {
  clear_orphan: ["ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "ORPHAN_PAC"],
  sync_override: ["MISSING_BYPASS", "DANGEROUS_BYPASS"],
  clear_dead_env: ["DEAD_ENV_PROXY"],
  flush_dns: ["STALE_FAKE_IP_DNS"],
  clear_ca_env: ["CA_ENV_CONFLICT"],
  clear_dev_tool: ["DEAD_DEV_TOOL_PROXY"],
  disable_wpad: ["WPAD_AUTO_DETECT_ON"],
};

function _issueCodesForActions(actions) {
  const out = [];
  const seen = new Set();
  for (const act of (actions || [])) {
    for (const c of (_ACTION_TO_ISSUE_CODES[act] || [])) {
      if (!seen.has(c)) {
        seen.add(c);
        out.push(c);
      }
    }
  }
  return out;
}

function capturePreRepairSnapshot(targetedCodes = [], actionLabel = "") {
  if (!state.report) return;
  const r = state.report;
  const epMap = {};
  for (const ep of (r.endpoints || [])) {
    const p = _pickPrimaryProbe(ep);
    epMap[ep.id || ep.url] = {
      name: ep.name || ep.host,
      ok: Boolean(p && p.ok),
      lat: p && p.ok ? (p.avg_ms ?? p.latency_ms ?? null) : null,
    };
  }
  state.preRepairSnapshot = {
    score: (r.health_score && typeof r.health_score.score === "number") ? r.health_score.score : null,
    issues: (r.issues || []).map(i => ({ code: i.code, title: i.title })),
    epMap,
    targetedCodes: Array.isArray(targetedCodes) ? [...targetedCodes] : [],
    actionLabel: String(actionLabel || ""),
    verifiedPersisted: true,
    revertedNote: "",
  };
}

function applyRepairOutcomeMeta(res, okNote) {
  const persistedFailed = Boolean(res && res.verified_persisted === false);
  if (persistedFailed) {
    if (!state.preRepairSnapshot && state.report) {
      capturePreRepairSnapshot([], "");
    }
    if (state.preRepairSnapshot) {
      state.preRepairSnapshot.verifiedPersisted = false;
      state.preRepairSnapshot.revertedNote = String(res.message || "");
    }
    state.lastRepairNote = "";
    return "warn";
  }
  if (!res || !res.changed || res.blocked) {
    state.preRepairSnapshot = null;
    state.lastRepairNote = "";
    return (!res || res.blocked || !res.ok) ? "warn" : "ok";
  }
  state.lastRepairNote = okNote || res.message || "";
  return "ok";
}

function renderRepairOutcomeIfPending(newReport) {
  const snap = state.preRepairSnapshot;
  const boxes = [
    document.getElementById("overviewOutcomeBanner"),
    document.getElementById("repairOutcomeBanner"),
  ].filter(Boolean);
  if (!snap || !boxes.length || !newReport) return;
  state.preRepairSnapshot = null;

  const newScore = (newReport.health_score && typeof newReport.health_score.score === "number") ? newReport.health_score.score : null;
  const oldCodes = new Set((snap.issues || []).map(i => i.code));
  const newIssues = Array.isArray(newReport.issues) ? newReport.issues : [];
  const newCodes = new Set(newIssues.map(i => i.code));
  const resolved = (snap.issues || []).filter(i => !newCodes.has(i.code));
  const newlyAppeared = newIssues.filter(i => !oldCodes.has(i.code));
  const targetedStillPresent = (snap.targetedCodes || [])
    .filter(c => oldCodes.has(c) && newCodes.has(c))
    .map(c => (newIssues.find(i => i.code === c) || {}).title || c);
  const hasRebound = snap.verifiedPersisted === false || targetedStillPresent.length > 0;

  const recoveredEps = [];
  for (const ep of (newReport.endpoints || [])) {
    const prev = snap.epMap[ep.id || ep.url];
    const p = _pickPrimaryProbe(ep);
    const nowOk = Boolean(p && p.ok);
    const nowLat = p && p.ok ? (p.avg_ms ?? p.latency_ms ?? null) : null;
    if (prev && !prev.ok && nowOk) {
      recoveredEps.push(`${ep.name}（不可达 → ${nowLat !== null ? nowLat + "ms" : "已恢复"}）`);
    }
  }

  const scoreDiff = (typeof snap.score === "number" && typeof newScore === "number") ? (newScore - snap.score) : null;
  const scorePart = scoreDiff !== null
    ? `健康评分：${snap.score} → ${newScore}（${scoreDiff >= 0 ? "+" + scoreDiff : scoreDiff} 分）`
    : `异常数：${oldCodes.size} → ${newCodes.size}`;
  const details = [];
  if (hasRebound) {
    if (targetedStillPresent.length) {
      details.push(`刚修复的目标项在复检时仍存在（疑似被回写反弹）：${targetedStillPresent.slice(0, 3).join("；")}`);
    } else if (snap.revertedNote) {
      details.push(snap.revertedNote);
    }
    details.push("常见元凶：运行中的代理客户端自动回写注册表、后台第三方网络守护进程/计划任务、或 HKLM 系统级变量覆盖；建议先排查「同步客户端配置」或检查开机自启/计划任务。");
  }
  if (resolved.length) details.push(`已消除 ${resolved.length} 项问题：${resolved.slice(0, 3).map(x => x.title).join("；")}`);
  if (recoveredEps.length) details.push(`恢复通畅端点：${recoveredEps.slice(0, 3).join("、")}`);
  if (newlyAppeared.length) details.push(`新检出 ${newlyAppeared.length} 项：${newlyAppeared.slice(0, 2).map(x => x.title).join("；")}`);
  if (!details.length) details.push(newCodes.size === 0 ? "所有网络层与软件已恢复绿灯健康状态。" : `当前仍余 ${newCodes.size} 项（多为代理客户端内部规则或节点问题，可按指引处理）。`);

  const titlePrefix = hasRebound ? "⚠️ 检测到修复项被外部程序覆写反弹" : "📊 修复前后对比战报";
  const html = `
    <div style="min-width:0; flex:1;">
      <strong>${escapeHtml(titlePrefix)} · ${escapeHtml(scorePart)}</strong>
      <div class="muted" style="margin-top:4px;">${escapeHtml(details.join(" ｜ "))}</div>
    </div>
    <button type="button" class="small secondary" data-act="dismiss-outcome">收起战报</button>
  `;
  for (const box of boxes) {
    box.classList.toggle("rebound", hasRebound);
    box.style.display = "flex";
    box.innerHTML = html;
  }
}

async function repointProxyNow(portNum, protocol = "auto") {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const port = Number(portNum);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    toast("无效的代理端口号");
    return;
  }
  const ok = await uiConfirm({
    title: `一键将系统代理指向存活端口 ${port}`,
    badge: "改前自动备份",
    tone: "ok",
    confirmText: `备份并指向 127.0.0.1:${port}`,
    message: `确定先自动备份当前 WinINet 设置，再将系统代理切换至经确认正在监听的 127.0.0.1:${port} 吗？\n\n若后续不满意，可随时在「3. 一键安全修复」下方还原点一键回滚。`,
  });
  if (!ok) return;
  capturePreRepairSnapshot(["ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "PROXY_PORT_MISMATCH", "ORPHAN_PAC"], "切换代理端口");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/repoint-proxy", {
      method: "POST",
      body: JSON.stringify({ port, protocol }),
    });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(r, `已将系统代理安全切至存活端口 ${r.proxy_server || ("127.0.0.1:" + port)}`);
    toast(r.message, tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message, "bad");
  } finally {
    state.repairBusy = false;
  }
}

async function switchEndpointRouteNow(appId, epId, targetRoute, hostHint, btnEl) {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  if (!appId || !epId || !["direct", "proxy"].includes(targetRoute)) {
    toast("参数不完整，无法切换路线", "warn");
    return;
  }
  const ep = ((state.report && state.report.endpoints) || []).find(
    x => x.app_id === appId && (x.id === epId || (hostHint && x.host === hostHint))
  );
  const epName = (ep && ep.name) || hostHint || epId;
  const epHost = (ep && ep.host) || hostHint || "";
  const w = (state.report && state.report.wininet) || {};
  const disc = (state.report && state.report.clients && state.report.clients.discovered_proxy_ports) || [];
  const wantProxy = targetRoute === "proxy";

  let enableSysProxy = false;
  let proxyPort = null;

  if (wantProxy && (!w.proxy_enable || !w.port_alive)) {
    const candPort = (w.port_alive && w.proxy_port)
      ? w.proxy_port
      : ((disc.find(x => x.protocol !== "socks5") || disc[0] || {}).port || null);
    if (candPort) {
      const choice = await uiChoice({
        title: `将「${epName}」改走代理加速`,
        badge: "改前自动备份",
        tone: "ok",
        message: `当前系统代理开关未启用（或指向已断开的端口），但检测到本机存活端口 127.0.0.1:${candPort}。\n\n• 选「开启端口并改走代理」：先备份 WinINet，开启 127.0.0.1:${candPort} 并确保 ${epHost} 不在绕过名单中；\n• 选「仅改分流规则」：只更新该项预期策略并清理绕过名单，不动全局系统代理开关。`,
        choices: [
          { value: "cancel", label: "取消", className: "secondary", isCancel: true },
          { value: "rule_only", label: "仅改分流规则", className: "secondary" },
          { value: "enable_and_switch", label: `备份并开启 :${candPort} 走代理`, className: "", isDefault: true },
        ],
      });
      if (!choice || choice === "cancel") return;
      if (choice === "enable_and_switch") {
        enableSysProxy = true;
        proxyPort = candPort;
      }
    } else {
      const ok = await uiConfirm({
        title: `将「${epName}」改走代理加速`,
        badge: "改前自动备份",
        tone: "warn",
        confirmText: "先更新规则与绕过名单",
        message: `未检测到正在监听的本机代理端口。\n点击确认后将把 ${epHost} 的分流策略改为「走代理」并从系统绕过名单中移除（如有）；随后请启动代理软件或在顶部卡片一键开启代理端口。`,
      });
      if (!ok) return;
    }
  } else {
    const matchedHint = (ep && ep.matched_override) ? `\n• 将从系统绕过名单移除匹配项：${ep.matched_override}` : "";
    const actionDesc = wantProxy
      ? `• 目标域名：${epHost}\n• 变更内容：将预期策略改为「走代理加速」，并清理系统绕过名单中阻挡它走代理的规则${matchedHint}`
      : `• 目标域名：${epHost}\n• 变更内容：将预期策略改为「直接联网（不走代理）」，并把 ${epHost} 追加到系统 WinINet 直连白名单`;
    const ok = await uiConfirm({
      title: `一键将「${epName}」${wantProxy ? "改走代理加速" : "改走直连（不走代理）"}`,
      badge: "改前自动备份",
      tone: "ok",
      confirmText: wantProxy ? "备份并改走代理" : "备份并改走直连",
      message: `${actionDesc}\n\n修改系统设置前会自动生成还原点，且可随时再点同一行切回或点「恢复默认选项」重置。`,
    });
    if (!ok) return;
  }

  capturePreRepairSnapshot();
  state.repairBusy = true;
  const origText = btnEl ? btnEl.textContent : "";
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = "切换中...";
  }
  try {
    const r = await api("/api/repair/switch-route", {
      method: "POST",
      body: JSON.stringify({
        app_id: appId,
        endpoint_id: epId,
        target_route: targetRoute,
        host: epHost,
        enable_sys_proxy: enableSysProxy,
        proxy_port: proxyPort,
      }),
    });
    if (r.apps) {
      state.apps = r.apps;
      renderApps();
    }
    if (r.backups) {
      state.backups = r.backups;
      renderBackups();
    }
    const tone = applyRepairOutcomeMeta(r, r.message || "");
    toast(r.message, tone === "warn" || r.needs_proxy_enable ? "warn" : "ok");
    if (r.ok && !r.blocked) {
      await runScan(false);
    }
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(`切换路线失败：${e.message}`, "bad");
  } finally {
    state.repairBusy = false;
    if (btnEl && document.contains(btnEl)) {
      btnEl.disabled = false;
      btnEl.textContent = origText;
    }
  }
}

async function openSwitchProxyPortModal() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const backdrop = document.getElementById("wndModalBackdrop");
  const badgeEl = document.getElementById("wndModalBadge");
  const titleEl = document.getElementById("wndModalTitle");
  const bodyEl = document.getElementById("wndModalBody");
  const actionsEl = document.getElementById("wndModalActions");
  if (!backdrop || !badgeEl || !titleEl || !bodyEl || !actionsEl) return;

  let portInfo = null;
  try {
    portInfo = await api("/api/proxy-ports");
  } catch (e) {
    toast(`读取本机端口状态失败：${e.message}`, "bad");
    return;
  }

  if (_activeModalFinish) _activeModalFinish(null);
  const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  const w = (portInfo && portInfo.wininet) || {};
  const alivePorts = (portInfo && portInfo.alive_ports) || [];
  const defaultPort = (w.port_alive && w.proxy_port)
    ? w.proxy_port
    : ((alivePorts.find(p => p.protocol !== "socks5") || alivePorts[0] || {}).port || w.proxy_port || 7890);

  badgeEl.textContent = "改前自动备份 · 仅允许存活端口";
  badgeEl.className = "badge b-ok";
  titleEl.textContent = "一键切换系统代理端口";
  bodyEl.classList.add("rich-modal");

  const statusBadge = w.proxy_enable
    ? (w.port_alive
      ? `<span class="badge b-ok">代理开启中</span> 当前指向 <code>${escapeHtml(w.proxy_server || "")}</code>（端口存活）`
      : `<span class="badge b-bad">端口已断开</span> 当前指向 <code>${escapeHtml(w.proxy_server || "空")}</code>（未监听）`)
    : `<span class="badge b-mono">未开系统代理</span> 当前默认直连${w.proxy_server ? `（上次记录：<code>${escapeHtml(w.proxy_server)}</code>）` : ""}`;

  const aliveHtml = alivePorts.length
    ? alivePorts.map(p => {
        const isCur = Boolean(w.proxy_enable && w.port_alive && Number(w.proxy_port) === Number(p.port));
        const protoTag = p.protocol === "socks5" ? "SOCKS5" : "HTTP/Mixed";
        return `<button type="button" class="port-chip-btn${isCur ? " is-active" : ""}" data-modal-port="${p.port}" data-modal-proto="${escapeHtml(p.protocol || "auto")}">● ${p.port} · ${escapeHtml(p.hint || "存活端口")} (${protoTag})${isCur ? " [当前]" : ""}</button>`;
      }).join("")
    : `<div class="muted">暂未发现常见默认端口监听（请先启动代理软件，或在下方输入你的自定义端口并探测）。</div>`;

  const quickPorts = [7890, 7897, 7898, 10809, 10808, 2080];
  const quickHtml = quickPorts.map(p => `<button type="button" class="pill" data-modal-quick="${p}">${p}</button>`).join("");

  bodyEl.innerHTML = `
    <div class="port-modal-summary">${statusBadge}</div>
    <div class="port-modal-section">
      <div class="port-modal-label">本机已探测到的存活代理端口（点一下即可填入）</div>
      <div class="port-chip-list" id="modalAlivePortList">${aliveHtml}</div>
    </div>
    <div class="port-modal-section">
      <div class="port-modal-label">目标端口与协议（支持手动填写 1024 ~ 65535）</div>
      <div class="port-custom-row">
        <input id="modalPortInput" type="number" min="1024" max="65535" value="${escapeHtml(String(defaultPort))}" placeholder="如 7890" />
        <select id="modalProtoSelect">
          <option value="auto">自动识别协议（推荐）</option>
          <option value="http">HTTP / Mixed 端口</option>
          <option value="socks5">SOCKS5 端口（socks=）</option>
        </select>
        <button type="button" id="btnModalProbePort" class="small secondary">🔍 探测端口存活</button>
      </div>
      <div class="preset-pills" style="margin-top:8px;">
        <span class="muted" style="font-size:12px; align-self:center;">常用端口：</span>${quickHtml}
      </div>
      <div id="modalPortProbeStatus" class="port-probe-status muted">提示：切换前会自动备份 WinINet 设置；安全门禁会实时校验目标端口处于监听状态，拒绝指向死端口。</div>
    </div>
  `;

  actionsEl.innerHTML = "";
  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "secondary";
  cancelBtn.textContent = "取消";

  const applyBtn = document.createElement("button");
  applyBtn.type = "button";
  applyBtn.textContent = "⚡ 备份并切换端口";

  actionsEl.appendChild(cancelBtn);
  actionsEl.appendChild(applyBtn);

  const portInput = document.getElementById("modalPortInput");
  const protoSel = document.getElementById("modalProtoSelect");
  const probeBtn = document.getElementById("btnModalProbePort");
  const statusEl = document.getElementById("modalPortProbeStatus");

  let closed = false;
  const finish = () => {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey, true);
    backdrop.removeEventListener("click", onBackdrop);
    if (_activeModalFinish === finish) _activeModalFinish = null;
    backdrop.classList.remove("open");
    backdrop.setAttribute("aria-hidden", "true");
    document.body.classList.remove("modal-open");
    bodyEl.classList.remove("rich-modal");
    if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) {
      try { prevFocus.focus(); } catch (_) {}
    }
  };

  const setStatus = (msg, tone = "") => {
    if (!statusEl) return;
    statusEl.className = `port-probe-status ${tone === "ok" ? "" : "muted"}`;
    statusEl.style.color = tone === "ok" ? "var(--ok)" : (tone === "bad" ? "var(--bad)" : (tone === "warn" ? "var(--warn)" : ""));
    statusEl.textContent = msg;
  };

  const highlightActiveChip = portNum => {
    bodyEl.querySelectorAll("[data-modal-port]").forEach(btn => {
      btn.classList.toggle("is-active", Number(btn.dataset.modalPort) === Number(portNum));
    });
  };

  const probeTypedPort = async () => {
    const p = Number(portInput ? portInput.value : "");
    if (!Number.isInteger(p) || p < 1024 || p > 65535) {
      setStatus("请输入 1024 ~ 65535 之间的有效整数端口。", "bad");
      return;
    }
    if (probeBtn) probeBtn.disabled = true;
    setStatus(`正在探测 127.0.0.1:${p} 是否监听...`);
    try {
      const r = await api(`/api/proxy-ports?probe_port=${encodeURIComponent(p)}`);
      const pr = r && r.probed_port;
      if (pr && pr.alive) {
        setStatus(`✓ 127.0.0.1:${p} 当前处于存活监听状态（建议协议：${pr.protocol === "socks5" ? "SOCKS5" : "HTTP/Mixed"}），可以安全切换。`, "ok");
      } else {
        setStatus(`✕ 127.0.0.1:${p} 当前未在监听。请确认代理软件已启动并监听该端口，安全门禁会拦截死端口。`, "bad");
      }
    } catch (e) {
      setStatus(`探测失败：${e.message}`, "bad");
    } finally {
      if (probeBtn) probeBtn.disabled = false;
    }
  };

  const submitPortSwitch = async () => {
    if (state.repairBusy) return;
    const p = Number(portInput ? portInput.value : "");
    const proto = (protoSel && protoSel.value) || "auto";
    if (!Number.isInteger(p) || p < 1024 || p > 65535) {
      setStatus("端口号必须是 1024 ~ 65535 之间的整数。", "bad");
      return;
    }
    capturePreRepairSnapshot(["ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "PROXY_PORT_MISMATCH", "ORPHAN_PAC"], "切换代理端口");
    state.repairBusy = true;
    applyBtn.disabled = true;
    applyBtn.textContent = "校验并切换中...";
    try {
      const r = await api("/api/repair/repoint-proxy", {
        method: "POST",
        body: JSON.stringify({ port: p, protocol: proto }),
      });
      if (r.backups) {
        state.backups = r.backups;
        renderBackups();
      }
      if (!r.ok || r.blocked) {
        state.preRepairSnapshot = null;
        setStatus(r.message || "目标端口未监听，已被安全门禁拦截。", "bad");
        toast(r.message || "端口未监听", "warn");
        return;
      }
      const tone = applyRepairOutcomeMeta(r, r.message || "");
      finish();
      toast(r.message, tone);
      await runScan(false);
    } catch (e) {
      state.preRepairSnapshot = null;
      setStatus(`切换失败：${e.message}`, "bad");
      toast(e.message, "bad");
    } finally {
      state.repairBusy = false;
      if (!closed) {
        applyBtn.disabled = false;
        applyBtn.textContent = "⚡ 备份并切换端口";
      }
    }
  };

  bodyEl.querySelectorAll("[data-modal-port]").forEach(btn => {
    btn.addEventListener("click", () => {
      const p = Number(btn.dataset.modalPort);
      const pr = btn.dataset.modalProto || "auto";
      if (portInput) portInput.value = String(p);
      if (protoSel) protoSel.value = pr === "socks5" ? "socks5" : "auto";
      highlightActiveChip(p);
      setStatus(`✓ 已选中本机存活端口 127.0.0.1:${p}，点击下方「备份并切换端口」即可生效。`, "ok");
    });
  });

  bodyEl.querySelectorAll("[data-modal-quick]").forEach(btn => {
    btn.addEventListener("click", () => {
      const p = Number(btn.dataset.modalQuick);
      if (portInput) portInput.value = String(p);
      highlightActiveChip(p);
      probeTypedPort();
    });
  });

  if (probeBtn) probeBtn.addEventListener("click", probeTypedPort);
  if (portInput) {
    portInput.addEventListener("input", () => highlightActiveChip(portInput.value));
    portInput.addEventListener("keydown", ev => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitPortSwitch();
      }
    });
  }
  cancelBtn.addEventListener("click", finish);
  applyBtn.addEventListener("click", submitPortSwitch);

  const onKey = ev => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      finish();
    }
  };
  const onBackdrop = ev => {
    if (ev.target === backdrop) finish();
  };

  _activeModalFinish = finish;
  document.addEventListener("keydown", onKey, true);
  backdrop.addEventListener("click", onBackdrop);

  document.body.classList.add("modal-open");
  backdrop.classList.add("open");
  backdrop.setAttribute("aria-hidden", "false");
  setTimeout(() => {
    if (!closed && portInput) portInput.focus();
  }, 30);
}

function recordAndRenderScanHistory(d, curAvg) {
  const strip = document.getElementById("scanHistoryStrip");
  if (!strip || !d) return;
  const hhmmss = String(d.checked_at || "").replace("T", " ").slice(11, 19) || new Date().toTimeString().slice(0, 8);
  const sc = (d.health_score && typeof d.health_score.score === "number") ? d.health_score.score : null;
  const entry = {
    time: hhmmss,
    status: d.overall_status || "warning",
    issues: (d.issues || []).length,
    score: sc,
    avg: curAvg,
  };
  state.scanHistory = [entry, ...(state.scanHistory || [])].slice(0, 5);
  if (state.scanHistory.length < 2) {
    strip.style.display = "none";
    strip.innerHTML = "";
    return;
  }
  strip.style.display = "flex";
  strip.innerHTML = '<span class="muted" style="font-size:11px;">本次会话轨迹：</span>' + state.scanHistory.map((h, i) => {
    const dotCls = h.status === "healthy" ? "ok" : (h.status === "critical" ? "bad" : "warn");
    const scPart = typeof h.score === "number" ? ` · ${h.score}分` : "";
    const latPart = typeof h.avg === "number" ? ` · ${h.avg}ms` : "";
    const curTag = i === 0 ? "（最新）" : "";
    return `<span class="scan-history-chip"><span class="dot ${dotCls}"></span>${escapeHtml(h.time)}${escapeHtml(scPart)} · ${h.issues}异常${escapeHtml(latPart)}${curTag}</span>`;
  }).join("");
}

async function retestEndpointRow(appId, epId, btnEl) {
  if (!appId) return;
  const reqSeq = state.scanSeq;
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = "复测中...";
  }
  try {
    let url = `/api/diagnostics/single?app_id=${encodeURIComponent(appId)}`;
    if (state.report && state.report.deep_mode) url += "&deep=1";
    const cPort = state.report && state.report.custom_proxy && state.report.custom_proxy.port;
    if (cPort) url += `&custom_port=${encodeURIComponent(cPort)}`;
    const r = await api(url);
    if (reqSeq !== state.scanSeq) return;
    const freshList = r.endpoints || [];
    if (state.report && Array.isArray(state.report.endpoints)) {
      state.prevEpMap = _readPrevEpMap();
      for (const fep of freshList) {
        const idx = state.report.endpoints.findIndex(x => (x.id && x.id === fep.id) || x.url === fep.url);
        if (idx >= 0) state.report.endpoints[idx] = fep;
      }
      _savePrevEpMap(state.report.endpoints);
    }
    if (state.report && Array.isArray(state.report.endpoints)) {
      renderFilteredEndpoints(appId, epId);
      renderTopology(state.report, { animate: false });
    }
    toast(`已完成「${(r.app && r.app.name) || appId}」单独复测`, "ok");
  } catch (e) {
    toast(`复测失败：${e.message}`, "bad");
    if (btnEl && document.contains(btnEl)) {
      btnEl.disabled = false;
      btnEl.textContent = "↻ 复测";
    }
  }
}

function renderIssueItemHtml(i, idx, pacPrev) {
  const copy = plainIssueCopy(i);
  const btnHtml = copy.tab === "ai"
    ? `<button type="button" class="small secondary" data-act="open-ai-issue" data-arg="${idx}">${escapeHtml(copy.action)}</button>`
    : `<button type="button" class="small secondary" data-act="go-repair" data-arg="${escapeHtml(i.code || "")}">${escapeHtml(copy.action)}</button>`;
  const pacHtml = (i.code === "PAC_CONFIGURED" && pacPrev.length)
    ? `<div class="code-box" style="margin-top:6px; max-height:95px; font-size:11px;">PAC 脚本内容预览：\n${escapeHtml(pacPrev.join("\n"))}</div>`
    : "";
  return `
    <div class="issue-item ${i.severity === "critical" ? "critical" : ""}">
      <div style="min-width:0; flex:1;">
        <strong>${escapeHtml(copy.title)}</strong>
        <div class="muted">${escapeHtml(i.detail)}</div>
        ${pacHtml}
      </div>
      ${btnHtml}
    </div>
  `;
}

async function renderCompletedDiagnostics(d, streamed = false) {
  clearScanTimers();
  state.report = d;
  const diffBox = document.getElementById("repairDiffBox");
  if (diffBox) {
    diffBox.classList.remove("open");
    diffBox.innerHTML = "";
  }
  const customLabel = d.custom_proxy
    ? ` | 对比端口 ${d.custom_proxy.port}(${d.custom_proxy.alive ? "存活" : "未监听"})`
    : "";
  document.getElementById("checkedMeta").textContent =
    `最近体检: ${d.checked_at.replace("T", " ").slice(0, 19)} | ${d.deep_mode ? "深度3轮抖动+DoH对照" : "快速模式"}${customLabel} | 已检查 ${d.selected_apps.length} 个软件`;

  const heroTitle = document.getElementById("heroTitle");
  const heroDesc = document.getElementById("heroDesc");
  const heroAct = document.getElementById("heroActions");
  renderHealthScoreRing(d);
  renderDiscoveredPortsBar(d);
  const mismatchIssue = (d.issues || []).find(i => i.code === "PROXY_PORT_MISMATCH" && i.suggested_port);
  if (d.overall_status === "healthy") {
    heroTitle.innerHTML = `<span class="badge b-ok">体检通过</span> 你的网络通道很健康`;
    heroDesc.textContent = (d.health_score && d.health_score.verdict) || "电脑系统开关、代理软件和所有已选软件的分流路线都匹配得很好，放心使用或打游戏吧。";
    heroAct.innerHTML = `<button type="button" class="secondary" data-act="open-ai-hero">有疑问？问问 AI</button>`;
  } else if (d.overall_status === "critical") {
    heroTitle.innerHTML = `<span class="badge b-bad">发现严重堵点</span> 难怪部分软件/网页打不开`;
    heroDesc.textContent = (d.causal && d.causal.has_root_cause)
      ? d.causal.summary_text
      : `共发现 ${d.issues.length} 个需要处理的项目，最关键的是开关残留或海外网址走错路线，点右边按钮可以直接安全修复。`;
    const repointCta = mismatchIssue
      ? `<button type="button" data-act="repoint-proxy" data-arg="${escapeHtml(String(mismatchIssue.suggested_port))}">⚡ 一键改指存活端口 ${escapeHtml(String(mismatchIssue.suggested_port))}</button>`
      : "";
    heroAct.innerHTML = repointCta + ((d.auto_fixes && d.auto_fixes.length)
      ? `<button type="button" class="${repointCta ? "secondary" : ""}" data-act="run-auto-fix">✨ 一键自动解决 (${d.auto_fixes.length} 项)</button><button type="button" class="secondary" data-act="go-repair">查看端口与修复位置 →</button><button type="button" class="secondary" data-act="open-ai-hero">大白话看原因</button>`
      : `<button type="button" data-act="go-repair">去一键优化 →</button>`);
  } else {
    heroTitle.innerHTML = `<span class="badge b-warn">基本能用，但有 ${d.issues.length} 处可以更顺畅</span>`;
    heroDesc.textContent = (d.causal && d.causal.has_root_cause)
      ? d.causal.summary_text
      : "核心上网没问题，但有个别国内网址绕了远路或代理软件磁盘规则未同步，建议顺手点一下优化。";
    heroAct.innerHTML = (d.auto_fixes && d.auto_fixes.length)
      ? `<button type="button" data-act="run-auto-fix">✨ 一键自动优化 (${d.auto_fixes.length} 项)</button><button type="button" class="secondary" data-act="go-repair">查看端口与修复位置 →</button><button type="button" class="secondary" data-act="open-ai-hero">让 AI 解释原因</button>`
      : `<button type="button" data-act="go-repair">去一键优化 →</button><button type="button" class="secondary" data-act="open-ai-hero">让 AI 解释原因</button>`;
  }

  const navBadge = document.getElementById("navBadge");
  const bCls = d.overall_status === "healthy" ? "b-ok" : (d.overall_status === "warning" ? "b-warn" : "b-bad");
  navBadge.innerHTML = d.issues.length ? `<span class="badge ${bCls}">${d.issues.length}</span>` : "";

  renderKpiWininet(d.wininet, d.layers && d.layers.winhttp);
  renderKpiEnv(d.layers && d.layers.env_proxies, d.layers && d.layers.dev_tool_proxies, d.layers && d.layers.ca_env);
  renderKpiRuntime(d.layers && d.layers.tun_adapters, d.layers && d.layers.hosts, d.clients);

  const ibox = document.getElementById("issuesBox");
  if (!d.issues.length) {
    ibox.innerHTML = '<span class="badge b-ok">干干净净，没有发现网络冲突</span>';
  } else {
    const pacPrev = (d.wininet && d.wininet.pac_preview) || [];
    const issueIndexByCode = new Map();
    d.issues.forEach((it, i) => issueIndexByCode.set(`${it.code}:${it.title}`, i));
    const causal = d.causal;
    if (causal && causal.has_root_cause && causal.root_cause && causal.cascading_symptoms && causal.cascading_symptoms.length) {
      const rc = causal.root_cause;
      const rootIdx = issueIndexByCode.get(`${rc.code}:${rc.title}`) ?? 0;
      const rootIssueObj = d.issues[rootIdx] || d.issues[0];
      const cascHtml = causal.cascading_symptoms.map(ci => {
        const ciIdx = issueIndexByCode.get(`${ci.code}:${ci.title}`) ?? 0;
        return renderIssueItemHtml(ci, ciIdx, pacPrev);
      }).join("");
      const indHtml = (causal.independent_issues || []).map(ii => {
        const iiIdx = issueIndexByCode.get(`${ii.code}:${ii.title}`) ?? 0;
        return renderIssueItemHtml(ii, iiIdx, pacPrev);
      }).join("");
      ibox.innerHTML = `
        <div class="issue-item ${rc.severity === "critical" ? "critical" : ""}" style="border-width:1.5px; border-left-width:4px;">
          <div style="min-width:0; flex:1;">
            <span class="badge ${rc.severity === "critical" ? "b-bad" : "b-warn"}" style="margin-bottom:4px;">🎯 主根因收敛 · ${escapeHtml(rc.layer)}</span>
            <div><strong>${escapeHtml(plainIssueCopy(rootIssueObj).title)}</strong></div>
            <div class="muted" style="margin-top:3px;">${escapeHtml(rc.explanation)} ${escapeHtml(rc.why_cascading)}</div>
          </div>
          <button type="button" class="small" data-act="go-repair" data-arg="${escapeHtml(rc.code)}">优先处理此根因 →</button>
        </div>
        <details class="url-guide-box" style="margin-top:10px; margin-bottom:4px;">
          <summary>已自动折叠 ${causal.cascading_symptoms.length} 条连带衍生告警（主根因修好后通常会一起恢复）</summary>
          <div style="margin-top:6px;">${cascHtml}</div>
        </details>
        ${indHtml}
      `;
    } else {
      ibox.innerHTML = d.issues.map((i, idx) => renderIssueItemHtml(i, idx, pacPrev)).join("");
    }
  }

  renderFilteredEndpoints();
  renderSystemDetailInspector(d);

  const stageBadgeMap = {
    healthy: ["链路全通", "b-ok"],
    critical: ["发现高危阻断", "b-bad"],
    warning: ["存在待优化环节", "b-warn"],
  };
  const [stTxt, stCls] = stageBadgeMap[d.overall_status] || ["体检完成", "b-mono"];
  setTopoStageBadge(stTxt, stCls);

  // Layer 0 网关/DNS 摘要行 + 深度 UWP 豁免
  const l0El = document.getElementById("layer0BaseLine");
  if (l0El) {
    const nb = (d.layers && d.layers.network_base) || {};
    const uwp = (d.layers && d.layers.uwp_loopback) || {};
    const parts = [];
    if (nb.active_interfaces && nb.active_interfaces.length) parts.push(`物理网卡: ${nb.active_interfaces.slice(0, 2).join("/")}`);
    if (nb.dns_servers && nb.dns_servers.length) parts.push(`系统DNS: ${nb.dns_servers.slice(0, 2).join(", ")}`);
    if (nb.ok) parts.push(`IPv6网关: ${nb.has_ipv6_gateway ? "已配置" : "无"}`);
    if (d.deep_mode && uwp.ok) parts.push(`UWP回环豁免: ${uwp.exempt_count || 0}个`);
    l0El.textContent = parts.join(" · ");
  }

  // 修前 vs 修后 Delta 对比徽章（仅存于 sessionStorage 内存级会话对比）
  const deltaEl = document.getElementById("scanDeltaBadge");
  let computedAvgMs = null;
  if (deltaEl) {
    const curIssues = (d.issues || []).length;
    const lats = (d.endpoints || [])
      .map(e => {
        const p = _pickPrimaryProbe(e);
        if (!p || !p.ok) return null;
        return p.avg_ms ?? p.latency_ms ?? null;
      })
      .filter(v => typeof v === "number" && Number.isFinite(v) && v > 0);
    const curAvg = lats.length ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : null;
    computedAvgMs = curAvg;
    try {
      const prevRaw = sessionStorage.getItem("wnd_prev_scan");
      if (prevRaw) {
        const prev = JSON.parse(prevRaw);
        const diffIss = prev.issues - curIssues;
        const deltaParts = [];
        if (diffIss > 0) deltaParts.push(`✅ 异常减少 ${diffIss} 项`);
        else if (diffIss < 0) deltaParts.push(`⚠️ 新增异常 ${Math.abs(diffIss)} 项`);
        if (typeof prev.avg_ms === "number" && typeof curAvg === "number" && prev.avg_ms !== curAvg) {
          deltaParts.push(`均延迟 ${prev.avg_ms}ms → ${curAvg}ms`);
        }
        deltaEl.innerHTML = deltaParts.length
          ? `<span class="badge ${diffIss >= 0 ? "b-ok" : "b-warn"}">对比上次体检：${escapeHtml(deltaParts.join(" · "))}</span>`
          : "";
      } else {
        deltaEl.innerHTML = "";
      }
      sessionStorage.setItem("wnd_prev_scan", JSON.stringify({ issues: curIssues, avg_ms: curAvg }));
    } catch (_) {
      deltaEl.innerHTML = "";
    }
  }
  recordAndRenderScanHistory(d, computedAvgMs);
  _savePrevEpMap(d.endpoints || []);

  renderTopology(d, { animate: !streamed });
  triggerOverviewWaterfall();
  renderRepairChecklist(d);
  renderAutoFixButton(d.auto_fixes);
  renderClientDriftPanel(d);
  renderRepairOutcomeIfPending(d);
  renderRepairGuideBanner(d);
  const seqSnapshot = state.scanSeq;
  // 并行刷新次级面板数据，避免串行等待拖慢“体检完成”体感
  Promise.allSettled([
    loadSnippets(d.wininet && d.wininet.proxy_server).then(() => {
      if (seqSnapshot === state.scanSeq) syncPatchClientFromReport(d);
    }),
    refreshAuditLogs(),
    api("/api/sentinel/status").then(st => {
      if (seqSnapshot === state.scanSeq && typeof renderSentinelState === "function") {
        renderSentinelState(st);
      }
    }),
  ]);
}

async function runScan(deep = false) {
  state.prevEpMap = _readPrevEpMap();
  const btn = document.getElementById("btnScan");
  const btnDeep = document.getElementById("btnDeepScan");
  const customInput = document.getElementById("customPortInput");
  const customPort = customInput ? customInput.value.trim() : "";
  if (state.scanAbortCtrl) {
    try { state.scanAbortCtrl.abort(); } catch (_) {}
  }
  if (state.scanCancelFn) {
    try { state.scanCancelFn(); } catch (_) {}
    state.scanCancelFn = null;
  } else if (state.scanEventSource) {
    try { state.scanEventSource.close(); } catch (_) {}
    state.scanEventSource = null;
  }
  const abortCtrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  state.scanAbortCtrl = abortCtrl;
  const mySeq = ++state.scanSeq;
  btn.disabled = true;
  if (btnDeep) btnDeep.disabled = true;
  btn.textContent = deep ? "深度测速中..." : "正在体检中...";
  const metaEl = document.getElementById("checkedMeta");
  if (metaEl) metaEl.textContent = deep ? "阶段 1/2：正在流式检查五层系统开关与客户端，随后 3 轮测速..." : "阶段 1/2：正在流式检查五层系统开关与各个软件连通性...";
  beginScanVisualFlow(deep);

  const finishButtons = () => {
    if (mySeq === state.scanSeq) {
      btn.disabled = false;
      btn.textContent = "开始一键体检";
      if (btnDeep) btnDeep.disabled = false;
    }
  };

  if (typeof EventSource !== "undefined") {
    let streamUrl = `/api/diagnostics/stream?deep=${deep ? 1 : 0}`;
    if (customPort) streamUrl += `&custom_port=${encodeURIComponent(customPort)}`;
    let closed = false;
    let resolved = false;
    let firstRowCleared = false;
    let probedCnt = 0;
    const sseStartedAt = Date.now();

    await new Promise(resolve => {
      const es = new EventSource(streamUrl);
      state.scanEventSource = es;

      const closeEs = () => {
        if (closed) return;
        closed = true;
        try { es.close(); } catch (_) {}
        if (state.scanEventSource === es) state.scanEventSource = null;
      };
      const settle = () => {
        closeEs();
        if (state.scanCancelFn === cancelAndSettle) state.scanCancelFn = null;
        if (!resolved) {
          resolved = true;
          resolve();
        }
      };
      const cancelAndSettle = () => {
        settle();
      };
      state.scanCancelFn = cancelAndSettle;

      const safeParse = raw => {
        try { return JSON.parse(raw); } catch (_) { return null; }
      };

      const runHttpFallback = async () => {
        if (mySeq !== state.scanSeq) return;
        try {
          let url = `/api/diagnostics?deep=${deep ? 1 : 0}`;
          if (customPort) url += `&custom_port=${encodeURIComponent(customPort)}`;
          const d = await api(url, abortCtrl ? { signal: abortCtrl.signal } : {});
          if (mySeq !== state.scanSeq) return;
          clearScanTimers();
          await renderCompletedDiagnostics(d, false);
        } catch (e) {
          if (mySeq !== state.scanSeq) return;
          clearScanTimers();
          if (!e || e.name !== "AbortError") {
            state.preRepairSnapshot = null;
            setTopoStageBadge("体检失败", "b-bad");
            toast(e ? e.message : "诊断失败");
          }
        } finally {
          finishButtons();
        }
      };

      es.addEventListener("wininet_winhttp", ev => {
        if (mySeq !== state.scanSeq) return settle();
        const p = safeParse(ev.data);
        if (!p) return;
        clearScanTimers();
        renderScanningTopology(1);
        setTopoStageBadge("步骤 1/4 · 已读取系统代理开关", "b-mono");
        renderKpiWininet(p.wininet, p.winhttp);
      });

      es.addEventListener("env_devtools", ev => {
        if (mySeq !== state.scanSeq) return settle();
        const p = safeParse(ev.data);
        if (!p) return;
        renderScanningTopology(2);
        setTopoStageBadge("步骤 2/4 · 环境变量/开发工具已检", "b-mono");
        renderKpiEnv(p.env_proxies, p.dev_tool_proxies, p.ca_env);
      });

      es.addEventListener("proxy_runtime", ev => {
        if (mySeq !== state.scanSeq) return settle();
        const p = safeParse(ev.data);
        if (!p) return;
        renderScanningTopology(3);
        setTopoStageBadge("步骤 3/4 · 实时并发测速软件端点...", "b-mono");
        renderKpiRuntime(p.tun_adapters, p.hosts, p.clients);
      });

      es.addEventListener("endpoint_probe", ev => {
        if (mySeq !== state.scanSeq) return settle();
        const p = safeParse(ev.data);
        if (!p) return;
        const tb = document.getElementById("epBody");
        if (tb && p.endpoint) {
          if (!firstRowCleared) {
            tb.innerHTML = "";
            firstRowCleared = true;
          }
          probedCnt += 1;
          setTopoStageBadge(`步骤 4/4 · 实测软件 (${probedCnt}/${p.total || "?"})`, "b-mono");
          const tr = document.createElement("tr");
          tr.innerHTML = buildEndpointRowHtml(p.endpoint, p.custom_proxy);
          tb.appendChild(tr);
        }
      });

      es.addEventListener("error", ev => {
        if (!ev || typeof ev.data !== "string") return;
        if (mySeq !== state.scanSeq) return settle();
        closeEs();
        const p = safeParse(ev.data);
        clearScanTimers();
        state.preRepairSnapshot = null;
        setTopoStageBadge("体检失败", "b-bad");
        toast((p && p.error) || "诊断流返回错误");
        finishButtons();
        settle();
      });

      es.addEventListener("causal_summary", async ev => {
        if (mySeq !== state.scanSeq) return settle();
        closeEs();
        const report = safeParse(ev.data);
        try {
          if (report) {
            await renderCompletedDiagnostics(report, true);
          } else {
            await runHttpFallback();
            return;
          }
        } catch (err) {
          toast(err.message);
        } finally {
          finishButtons();
          settle();
        }
      });

      es.onerror = async () => {
        if (closed) return;
        closeEs();
        try {
          if (Date.now() - sseStartedAt < 400 && !firstRowCleared) {
            await new Promise(r => setTimeout(r, 450));
          }
          if (mySeq !== state.scanSeq) return;
          await runHttpFallback();
        } finally {
          settle();
        }
      };
    });
    return;
  }

  try {
    let url = `/api/diagnostics?deep=${deep ? 1 : 0}`;
    if (customPort) url += `&custom_port=${encodeURIComponent(customPort)}`;
    const d = await api(url, abortCtrl ? { signal: abortCtrl.signal } : {});
    if (mySeq !== state.scanSeq) return;
    clearScanTimers();
    await renderCompletedDiagnostics(d, false);
  } catch (e) {
    if (mySeq !== state.scanSeq) return;
    clearScanTimers();
    if (e && e.name === "AbortError") return;
    state.preRepairSnapshot = null;
    setTopoStageBadge("体检失败", "b-bad");
    toast(e.message);
  } finally {
    finishButtons();
  }
}

function renderTopology(d, opts = {}) {
  const svg = document.getElementById("topoSvg");
  if (!svg || !d) return;
  const animate = opts.animate !== false;
  const w = d.wininet || {};
  const layers = d.layers || {};
  const envDead = (layers.env_proxies && layers.env_proxies.dead_vars && layers.env_proxies.dead_vars.length) || 0;
  const winhttpOrphan = Boolean(layers.winhttp && layers.winhttp.orphan);
  const devDead = (layers.dev_tool_proxies && layers.dev_tool_proxies.dead_entries && layers.dev_tool_proxies.dead_entries.length) || 0;
  const caBroken = (layers.ca_env && layers.ca_env.broken_ca_vars && layers.ca_env.broken_ca_vars.length) || 0;
  const tunActive = (layers.tun_adapters && layers.tun_adapters.active_count) || 0;
  const hostsConf = (layers.hosts && layers.hosts.conflicts && layers.hosts.conflicts.length) || 0;

  const cs = getComputedStyle(document.documentElement);
  const colOk = cs.getPropertyValue("--ok").trim() || "#1b6b42";
  const colWarn = cs.getPropertyValue("--warn").trim() || "#a65b00";
  const colBad = cs.getPropertyValue("--bad").trim() || "#b82b23";
  const colNeutral = cs.getPropertyValue("--muted").trim() || "#5c616d";
  const cardFill = cs.getPropertyValue("--svg-card-fill").trim() || "rgba(255,255,255,0.74)";
  const titleFill = cs.getPropertyValue("--svg-title").trim() || "#101216";
  const subFill = cs.getPropertyValue("--svg-sub").trim() || "#525763";
  const cApp = colOk;
  const gateCrit = Boolean(w.orphan_proxy || w.orphan_pac || winhttpOrphan || envDead > 0);
  const gateWarn = Boolean(hostsConf > 0 || devDead > 0 || caBroken > 0 || (w.proxy_enable && w.port_alive && tunActive > 0));
  const cGate = gateCrit ? colBad : (gateWarn ? colWarn : colOk);
  const cProxy = w.proxy_enable ? (w.port_alive ? colOk : colBad) : (w.orphan_pac ? colBad : colNeutral);

  const eps = d.endpoints || [];
  let badEndCnt = 0;
  let warnEndCnt = 0;
  for (const ep of eps) {
    const b = plainConclusion(ep).badge;
    if (b === "b-bad") badEndCnt += 1;
    else if (b === "b-warn") warnEndCnt += 1;
  }
  const cTarget = badEndCnt > 0 ? colBad : (warnEndCnt > 0 ? colWarn : colOk);

  const gateSub = w.orphan_proxy
    ? "开关残留 (断网源)"
    : (w.orphan_pac
      ? "失效 PAC 脚本!"
      : (winhttpOrphan
        ? "WinHTTP 死代理!"
        : (envDead > 0
          ? "环境变量死端口!"
          : (devDead > 0 || caBroken > 0
            ? "开发工具/证书异常"
            : (tunActive > 0 ? "TUN 虚拟网卡激活" : "WinINet / 环境变量正常")))));
  const proxySub = w.proxy_enable
    ? (w.port_alive ? `${w.proxy_server} 存活` : `${w.proxy_server} 已关闭!`)
    : (w.orphan_pac ? "PAC 指向死端口!" : "未开代理 (直连)");
  const targetSub = badEndCnt > 0
    ? `${badEndCnt} 个端点无法连通`
    : (warnEndCnt > 0 ? `${warnEndCnt} 处波动/偏离/拥堵` : `${eps.length} 个端点全部通畅`);

  const nodes = [
    { x: 20,  title: "1. 你的电脑软件", sub: `${(d.selected_apps || []).length} 个软件参与体检`, color: cApp },
    { x: 260, title: "2. 系统开关与网关", sub: gateSub, color: cGate },
    { x: 500, title: "3. 网络出口通道", sub: proxySub, color: cProxy },
    { x: 740, title: "4. 目标游戏/网站", sub: targetSub, color: cTarget },
  ];

  const animCls = animate ? " anim-in" : "";
  let out = "";
  for (let i = 0; i < 3; i++) {
    const x1 = nodes[i].x + 200;
    const x2 = nodes[i + 1].x;
    const lCol = nodes[i + 1].color;
    out += `<g class="topo-link step-${i}${animCls}">`;
    out += `<line x1="${x1}" y1="82" x2="${x2}" y2="82" stroke="${escapeHtml(lCol)}" stroke-width="2.2" class="flow-line" />`;
    out += `<polygon points="${x2-6},77 ${x2},82 ${x2-6},87" fill="${escapeHtml(lCol)}" />`;
    out += `</g>`;
  }
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    out += `
      <g class="topo-node step-${i}${animCls}" data-act="topo-jump" data-arg="${i}" role="button" tabindex="0">
        <title>点击快速定位到对应模块</title>
        <rect x="${n.x}" y="34" width="200" height="96" rx="14" fill="${escapeHtml(cardFill)}" stroke="${escapeHtml(n.color)}" stroke-width="1.6" />
        <circle cx="${n.x + 20}" cy="60" r="5" fill="${escapeHtml(n.color)}" />
        <text x="${n.x + 34}" y="65" fill="${escapeHtml(titleFill)}" font-size="13.5" font-weight="700">${escapeHtml(n.title)}</text>
        <text x="${n.x + 16}" y="98" fill="${escapeHtml(subFill)}" font-size="12">${escapeHtml(n.sub)}</text>
      </g>
    `;
  }
  svg.innerHTML = out;
}

function resolveRecommendedRepairTarget(d, preferredCode = "") {
  const issues = (d && d.issues) || [];
  const fixes = (d && d.auto_fixes) || [];
  const codes = new Set(issues.map(i => i.code));
  const disc = (d && d.clients && d.clients.discovered_proxy_ports) || [];
  const code = preferredCode || (codes.has("PROXY_PORT_MISMATCH") ? "PROXY_PORT_MISMATCH" : (fixes.length ? fixes[0].id : ""));

  if (code === "PROXY_PORT_MISMATCH" || code === "repoint_proxy") {
    if (disc.length) {
      const first = disc[0];
      return {
        cardId: "cardClearOrphan",
        btnSelector: "#btnRepointProxyCard",
        title: `系统代理端口错配，已发现本机存活端口 ${first.address} (${first.hint})`,
        desc: `已为你高亮定位卡片 1 中的「⚡ 一键将系统代理指向 ${first.port}」，改前自动备份，无需手动关闭代理。`,
      };
    }
    return {
      cardId: "cardClearOrphan",
      btnSelector: "#btnClearOrphan",
      title: "清理失效代理开关",
      desc: "未检测到其它存活监听端口，请点击下方高亮按钮「清理失效的残留代理开关」。",
    };
  }

  if (code === "ORPHAN_PROXY" || code === "EMPTY_PROXY_SERVER" || code === "ORPHAN_PAC" || code === "clear_orphan") {
    if (fixes.length) {
      return {
        cardId: "repairChecklistCard",
        btnSelector: "#btnRunSelectedRepairs",
        title: "检测到失效代理开关 / 死 PAC 脚本",
        desc: "已为你高亮定位下方按钮：请确认勾选清单后点击「✨ 执行已勾选的安全修复」（或直接点击卡片 1 按钮）。",
      };
    }
    return {
      cardId: "cardClearOrphan",
      btnSelector: "#btnClearOrphan",
      title: "清理失效代理开关",
      desc: "请点击下方高亮按钮「清理失效的残留代理开关」。",
    };
  }
  if (code === "MISSING_BYPASS" || code === "DANGEROUS_BYPASS" || code === "sync_override") {
    if (fixes.length) {
      return {
        cardId: "repairChecklistCard",
        btnSelector: "#btnRunSelectedRepairs",
        title: "系统分流白名单待补全/纠偏",
        desc: "已为你高亮定位：确认勾选后点击「✨ 执行已勾选的安全修复」（或卡片 2「一键优化系统分流白名单」）。",
      };
    }
    return {
      cardId: "cardSyncOverride",
      btnSelector: "#btnSyncOverride",
      title: "同步系统分流白名单",
      desc: "请点击下方高亮按钮「一键优化系统分流白名单」。",
    };
  }
  if (code === "DEAD_ENV_PROXY" || code === "clear_dead_env") {
    if (fixes.length) {
      return {
        cardId: "repairChecklistCard",
        btnSelector: "#btnRunSelectedRepairs",
        title: "检测到失效命令行环境变量",
        desc: "确认勾选后点击「✨ 执行已勾选的安全修复」（或卡片 3「安全清理失效环境变量代理」）。",
      };
    }
    return {
      cardId: "cardClearDeadEnv",
      btnSelector: "#btnClearDeadEnv",
      title: "清理失效环境变量代理",
      desc: "请点击下方高亮按钮「清理失效环境变量」。",
    };
  }
  if (code === "CA_ENV_CONFLICT" || code === "clear_ca_env") {
    if (fixes.some(f => f.id === "clear_ca_env")) {
      return {
        cardId: "repairChecklistCard",
        btnSelector: "#btnRunSelectedRepairs",
        title: "检测到失效命令行 CA 证书环境变量",
        desc: "已纳入安全修复清单：点击「✨ 执行已勾选的安全修复」即可备份并清除失效路径。",
      };
    }
    return {
      cardId: "cardClearDeadEnv",
      btnSelector: "#btnClearCaEnv",
      title: "清理失效 TLS/CA 证书环境变量",
      desc: "请点击下方高亮按钮「清理失效 CA 证书变量」。",
    };
  }
  if (code === "DEAD_DEV_TOOL_PROXY" || code === "clear_dev_tool") {
    if (fixes.some(f => f.id === "clear_dev_tool")) {
      return {
        cardId: "repairChecklistCard",
        btnSelector: "#btnRunSelectedRepairs",
        title: "检测到 Git / npm 全局配置文件残留死端口代理",
        desc: "已纳入安全修复清单：点击「✨ 执行已勾选的安全修复」即可安全解除。",
      };
    }
    return {
      cardId: "cardClearDeadEnv",
      btnSelector: "#btnClearDevTool",
      title: "清理 Git / npm 全局配置死端口代理",
      desc: "请点击下方高亮按钮「清理 Git/npm 死代理」。",
    };
  }
  if (code === "WPAD_AUTO_DETECT_ON" || code === "disable_wpad") {
    if (fixes.some(f => f.id === "disable_wpad")) {
      return {
        cardId: "repairChecklistCard",
        btnSelector: "#btnRunSelectedRepairs",
        title: "检测到 Windows 自动检测代理设置 (WPAD) 处于开启状态",
        desc: "已纳入安全修复清单：点击「✨ 执行已勾选的安全修复」即可备份并关闭 WPAD。",
      };
    }
    return {
      cardId: "cardClearOrphan",
      btnSelector: "#btnDisableWpad",
      title: "关闭 Windows 自动检测代理设置 (WPAD)",
      desc: "请点击下方高亮按钮「关闭自动检测代理 (WPAD)」，可消除家庭/校园网首连卡顿。",
    };
  }
  if (fixes.length) {
    return {
      cardId: "repairChecklistCard",
      btnSelector: "#btnRunSelectedRepairs",
      title: `当前有 ${fixes.length} 项可直接安全自动修复的问题`,
      desc: "请直接点击下方高亮按钮「✨ 执行已勾选的安全修复」，改前会自动留备份。",
    };
  }
  if (code === "CLIENT_CONFIG_DRIFT" || codes.has("CLIENT_CONFIG_DRIFT")) {
    const driftEl = document.getElementById("clientDriftCard");
    if (driftEl && driftEl.style.display !== "none") {
      return {
        cardId: "clientDriftCard",
        btnSelector: "#clientDriftBody button.small",
        title: "当前需要把缺失域名同步到代理客户端内（防止重启覆写）",
        desc: "已为你高亮定位「⚡ 一键安全写入（含备份）」：支持预览 Diff、改前全量备份并无损同步到客户端配置（随时可一键回滚），也可手动复制粘贴。",
      };
    }
    return {
      cardId: "cardClashYaml",
      btnSelector: "#btnCopyClashYaml",
      title: "请复制通用 YAML 规则片段到代理软件",
      desc: "请点击下方高亮按钮「一键复制 YAML 规则」，贴入客户端覆写配置。",
    };
  }
  if (code === "STALE_FAKE_IP_DNS" || codes.has("STALE_FAKE_IP_DNS")) {
    return {
      cardId: "cardCmdSnippets",
      btnSelector: "#btnFlushDnsNow",
      title: "建议一键刷新本机 DNS 缓存（清理残留 Fake-IP）",
      desc: "无需管理员权限也无需打开黑框，直接点击下方高亮按钮「🔄 一键刷新本机 DNS 缓存」。",
    };
  }
  if (code === "HOSTS_OVERRIDE_CONFLICT" || codes.has("HOSTS_OVERRIDE_CONFLICT")) {
    return {
      cardId: "cardCmdSnippets",
      btnSelector: "#btnCopyDnsCmd",
      title: "建议核对系统 Hosts 文件历史映射",
      desc: "请点击下方高亮按钮「复制 DNS / Hosts 指引」，按注释查看 hosts 中多余的旧行。",
    };
  }
  if (issues.length) {
    return {
      cardId: "cardClashYaml",
      btnSelector: "#btnCopyClashYaml",
      title: "当前异常建议通过代理客户端设置调整（如切节点 / 复制分流规则）",
      desc: "系统底层的自动修复项已清空，可复制下方 YAML 规则或返回首页对比切换代理节点端口。",
    };
  }
  return null;
}

function clearRepairSpotlight() {
  document.querySelectorAll(".repair-spotlight").forEach(el => el.classList.remove("repair-spotlight"));
  document.querySelectorAll(".guide-btn-pulse").forEach(el => el.classList.remove("guide-btn-pulse"));
  document.querySelectorAll(".guide-pointer-tag").forEach(el => el.remove());
}

function renderRepairGuideBanner(d, preferredCode = "") {
  const banner = document.getElementById("repairGuideBanner");
  if (!banner) return null;
  const guide = resolveRecommendedRepairTarget(d, preferredCode);
  if (!guide) {
    if (state.lastRepairNote) {
      banner.className = "repair-guide-banner ok";
      banner.style.display = "flex";
      banner.innerHTML = `
        <div>
          <strong>🎉 操作已完成并通过复检！${escapeHtml(state.lastRepairNote)}</strong>
          <div class="muted" style="margin-top:2px;">你可以返回第 1 页查看最新绿灯状态或打开对应软件实测；若对系统修改不满意，可在下方“修改记录与后悔药”随时还原。</div>
        </div>
        <button type="button" class="small" data-act="switch-tab" data-arg="overview">← 回第 1 页看结果</button>
      `;
      clearRepairSpotlight();
      return null;
    }
    banner.className = "repair-guide-banner";
    banner.style.display = "none";
    banner.innerHTML = "";
    clearRepairSpotlight();
    return null;
  }
  banner.className = "repair-guide-banner";
  banner.style.display = "flex";
  const prefix = state.lastRepairNote ? `✅ 上一步已完成（${state.lastRepairNote}）｜接下来：` : "🎯 推荐优先操作：";
  banner.innerHTML = `
    <div>
      <strong>${escapeHtml(prefix + guide.title)}</strong>
      <div class="muted" style="margin-top:2px;">${escapeHtml(guide.desc)}</div>
    </div>
    <div class="btn-group">
      <button type="button" class="small" data-act="spotlight-target" data-arg="${escapeHtml(guide.cardId)}" data-arg2="${escapeHtml(guide.btnSelector)}">👇 定位到按钮</button>
      <button type="button" id="btnGuideVerifyNow" class="small secondary" data-act="repair-recheck">🔄 立即复检验证</button>
    </div>
  `;
  return guide;
}

async function runRepairRecheck() {
  state.lastRepairNote = "已重新扫描验证当前网络状态";
  await runScan(false);
  const banner = document.getElementById("repairGuideBanner");
  if (banner && banner.style.display !== "none") {
    banner.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}

function showPostCopyGuide(title, desc, extraActionsHtml = "") {
  const banner = document.getElementById("repairGuideBanner");
  if (!banner) return;
  banner.className = "repair-guide-banner";
  banner.style.display = "flex";
  banner.innerHTML = `
    <div class="guide-banner-text">
      <strong>✅ ${escapeHtml(title)}</strong>
      <div class="muted" style="margin-top:2px;">${escapeHtml(desc)}</div>
    </div>
    <div class="guide-banner-actions">
      ${extraActionsHtml}
      <span class="guide-btn-wrap">
        <button type="button" id="btnPostCopyRecheck" class="small" data-act="repair-recheck">🔄 我已操作完，立即复检验证</button>
      </span>
    </div>
  `;
  banner.scrollIntoView({ behavior: "smooth", block: "nearest" });
  spotlightRepairTarget("repairGuideBanner", "#btnPostCopyRecheck");
}

const CLIENT_PATCH_GUIDES = {
  clash_verge: {
    name: "Clash Verge Rev",
    defaultFmt: "clash_prepend",
    menuPath: "订阅 (Profiles) → 右键当前订阅 → 编辑规则 (Edit Rules) 或「全局扩展覆写配置 (Global Extend Config)」",
    steps: "选择「Clash 安全前置 (prepend-rules · 推荐)」或「Clash JS 覆写脚本」粘贴并保存，然后点击订阅卡片右上角重载配置。",
    warn: "⚠️ 避坑：切勿把整段「原始 rules:」直接覆写主配置，否则容易覆盖掉原订阅自带的几百条规则；优先用 prepend-rules 或 JS 脚本！",
    openKeywords: ["clash verge", "verge"],
  },
  mihomo_party: {
    name: "Mihomo Party",
    defaultFmt: "clash_prepend",
    menuPath: "左侧「覆写 (Override)」→ 新建 YAML / JS 覆写 → 粘贴保存 → 回到「订阅」勾选启用该覆写",
    steps: "推荐用「Clash JS 覆写脚本」或「Clash 安全前置 (prepend-rules)」，应用到当前订阅后内核会自动热重载。",
    warn: "⚠️ 避坑：新建覆写后一定要在当前订阅设置里勾上该覆写才会生效；若仅改系统白名单也可去「系统代理 → 绕过列表」贴纯域名列表。",
    openKeywords: ["mihomo"],
  },
  flclash: {
    name: "FlClash / CuteCloud",
    defaultFmt: "bypass",
    menuPath: "方案 A（改直连白名单，最简单）：设置 (Settings) → 网络 (Network) → 绕过域名 (Bypass Domain)  ｜  方案 B（改内核分流）：配置 (Profiles) → 覆写 / 脚本 (Override / Script)",
    steps: "如果只是解决国内网站/游戏测区绕远路，直接选「纯域名列表 (专贴 Bypass 框)」贴入绕过域名后，把系统代理关掉再重开一次即可；若需同时控制海外走代理，请切到「Clash JS 覆写脚本」或「prepend-rules」贴进配置覆写。",
    warn: "⚠️ 避坑：千万不要把带 `rules:` / `DOMAIN,` 的 YAML 贴进「绕过域名 (Bypass Domain)」输入框里！Bypass 框只能填纯域名列表。",
    openKeywords: ["cutecloud", "flclash"],
  },
  v2rayn: {
    name: "v2rayN",
    defaultFmt: "v2rayn",
    menuPath: "设置 (Settings) → 路由设置 (Routing Settings) → 添加规则集 / 导入剪贴板规则 (Import from Clipboard)",
    steps: "下方已自动切到「v2rayN 路由 JSON」格式：复制后在路由设置中导入并启用该规则集，重启核心生效；若只需修改系统代理例外，可切到「纯域名列表」贴入「参数设置 → Core/系统代理例外」。",
    warn: "⚠️ 避坑：v2rayN 不识别 Clash 的 YAML 格式，请务必使用「v2rayN 路由 JSON」或「纯域名列表」。",
    openKeywords: ["v2rayn"],
  },
  nekobox: {
    name: "NekoBox / sing-box",
    defaultFmt: "singbox",
    menuPath: "首选项 (Preferences) → 路由设置 (Routing Settings) → 自定义路由规则 (Custom Route) / 简单路由",
    steps: "下方已自动切到「sing-box JSON」格式：复制后贴入自定义路由规则并点击确定重启内核即可生效。",
    warn: "⚠️ 避坑：sing-box 内核不识别 Clash YAML 语法，请确保使用「sing-box JSON」。",
    openKeywords: ["nekobox", "nekoray", "sing-box"],
  },
  other: {
    name: "其它 / 机场专版客户端",
    defaultFmt: "bypass",
    menuPath: "不同机场套壳软件菜单名称各异，请在软件设置页搜索下方中英关键词定位入口：",
    steps: "若你的专版客户端阉割了 YAML/JSON 覆写功能，完全不必死磕！直接用上方卡片 2 的「一键优化系统分流白名单 + 自定义白名单」即可覆盖绝大多数国内直连需求。",
    warn: "💡 实在找不到菜单？点右侧「📷 找不到菜单？截图问 AI」，把代理软件主界面/设置页截张图贴过去，让 AI 直接圈出你该点哪一个按钮。",
    keywords: [
      "找直连白名单：绕过 / 例外 / 不走代理 / Bypass / Ignore",
      "找内核分流：覆写 / 扩展脚本 / 自定义规则 / Override / Rules / Routing",
      "找代理模式：规则模式 / Rule / 全局 / Global / TUN 虚拟网卡",
    ],
    openKeywords: [],
  },
};

function detectClientKeyFromReport(report) {
  const procs = ((report && report.clients && report.clients.active_processes) || []).map(x => String(x || "").toLowerCase());
  const cfgs = ((report && report.clients && report.clients.detected_configs) || [])
    .filter(c => c && c.found)
    .map(c => String(c.client || "").toLowerCase());
  const all = [...procs, ...cfgs];
  if (all.some(s => s.includes("cutecloud") || s.includes("flclash"))) return { key: "flclash", raw: procs.find(s => s.includes("cutecloud") || s.includes("flclash")) || "FlClash / CuteCloud" };
  if (all.some(s => s.includes("verge"))) return { key: "clash_verge", raw: procs.find(s => s.includes("verge")) || "Clash Verge Rev" };
  if (all.some(s => s.includes("mihomo-party") || s.includes("mihomo party"))) return { key: "mihomo_party", raw: procs.find(s => s.includes("mihomo")) || "Mihomo Party" };
  if (all.some(s => s.includes("v2rayn"))) return { key: "v2rayn", raw: procs.find(s => s.includes("v2rayn")) || "v2rayN" };
  if (all.some(s => s.includes("nekoray") || s.includes("nekobox"))) return { key: "nekobox", raw: procs.find(s => s.includes("neko")) || "NekoBox" };
  return { key: null, raw: "" };
}

function findDetectedConfigForClient(clientKey) {
  const g = CLIENT_PATCH_GUIDES[clientKey];
  if (!g || !g.openKeywords || !g.openKeywords.length) return null;
  const cfgs = (state.report && state.report.clients && state.report.clients.detected_configs) || [];
  return cfgs.find(c => {
    if (!c || !c.found) return false;
    const low = String(c.client || "").toLowerCase();
    return g.openKeywords.some(kw => low.includes(kw));
  }) || null;
}

function renderPatchClientGuide() {
  const box = document.getElementById("patchClientGuideBox");
  const tag = document.getElementById("patchClientDetectedTag");
  const key = state.patchClient || "clash_verge";
  const g = CLIENT_PATCH_GUIDES[key] || CLIENT_PATCH_GUIDES.other;
  const det = detectClientKeyFromReport(state.report);
  if (tag) {
    if (det.key) {
      tag.className = "badge b-ok";
      tag.textContent = `已识别当前运行：${det.raw}`;
    } else {
      tag.className = "badge b-mono";
      tag.textContent = "未检测到常见代理进程 · 可手动点选";
    }
  }
  document.querySelectorAll('#patchClientPills [data-act="select-patch-client"]').forEach(b => {
    b.classList.toggle("active", b.dataset.arg === key);
  });
  if (!box) return;

  const matchedCfg = findDetectedConfigForClient(key);
  const autoSyncBtnHtml = matchedCfg
    ? `<button type="button" class="small" data-act="sync-client-bypass" data-arg="${escapeHtml(matchedCfg.client || g.name)}">⚡ 一键安全写入本机配置（含备份）</button>`
    : "";
  const openBtnHtml = matchedCfg
    ? `<button type="button" class="small secondary" data-act="open-client-folder" data-arg="${escapeHtml(matchedCfg.client || g.name)}">📂 打开本机配置目录（只读）</button>`
    : "";
  const flclashQuickFmt = key === "flclash"
    ? `<button type="button" class="small secondary" data-act="select-patch-fmt" data-arg="bypass">切到 Bypass 纯域名</button><button type="button" class="small secondary" data-act="select-patch-fmt" data-arg="clash_prepend">切到 prepend-rules</button>`
    : "";
  const kwHtml = Array.isArray(g.keywords) && g.keywords.length
    ? `<div class="client-kw-grid">${g.keywords.map(k => `<span class="badge b-mono">${escapeHtml(k)}</span>`).join("")}</div>`
    : "";

  box.innerHTML = `
    <div class="client-menu-guide-head">
      <strong>🧭 ${escapeHtml(g.name)} 精确粘贴路径（中英双语菜单）</strong>
      <div class="btn-group">
        ${autoSyncBtnHtml}
        ${flclashQuickFmt}
        ${openBtnHtml}
        <button type="button" class="small secondary" data-act="ask-ai-client-menu">📷 找不到菜单？截图问 AI</button>
      </div>
    </div>
    <div class="client-menu-path">${escapeHtml(g.menuPath)}</div>
    <div class="muted">${escapeHtml(g.steps)}</div>
    ${kwHtml}
    <div class="client-menu-warn">${escapeHtml(g.warn)}</div>
  `;
}

function selectPatchClient(clientKey, { autoSwitchFormat = true, userPicked = false } = {}) {
  const key = CLIENT_PATCH_GUIDES[clientKey] ? clientKey : "other";
  state.patchClient = key;
  if (userPicked) state.patchClientManual = true;
  if (autoSwitchFormat) {
    const defFmt = CLIENT_PATCH_GUIDES[key].defaultFmt || "clash_prepend";
    selectPatchFormat(defFmt);
  }
  renderPatchClientGuide();
}

function syncPatchClientFromReport(report) {
  if (!state.patchClientManual) {
    const det = detectClientKeyFromReport(report);
    if (det.key) {
      selectPatchClient(det.key, { autoSwitchFormat: true, userPicked: false });
      return;
    }
  }
  renderPatchClientGuide();
}

function askAiForClientMenu() {
  const key = state.patchClient || "other";
  const g = CLIENT_PATCH_GUIDES[key] || CLIENT_PATCH_GUIDES.other;
  const det = detectClientKeyFromReport(state.report);
  const clientLabel = det.raw || g.name;
  switchTab("ai", document.querySelectorAll(".nav-btn")[3]);
  const qEl = document.getElementById("aiQuestion");
  if (qEl) {
    qEl.value = `我当前使用的代理软件是「${clientLabel}」，找不到在哪里粘贴分流规则或直连绕过名单。请根据我粘贴的代理软件界面截图，直接一步步告诉我应该点哪个菜单进去贴入；如果这款软件阉割了自定义规则入口，请告诉我最稳妥的替代方案。`;
    qEl.focus();
  }
  const shotBtn = document.querySelector('#tab-ai [data-act="click-target"][data-arg="errScreenshotFile"]');
  flashSection(shotBtn ? shotBtn.closest(".card") : document.getElementById("tab-ai"));
  toast("已切换到 AI 问诊并预填提问！请直接按 Ctrl+V 粘贴你的代理软件界面截图，或点「📷 贴报错截图」上传。", "info");
}

async function openClientConfigFolderNow(clientName) {
  try {
    const r = await api("/api/clients/open-folder", {
      method: "POST",
      body: JSON.stringify({ client: clientName || "" }),
    });
    toast(r.message || "已在资源管理器中定位配置目录", "ok");
  } catch (e) {
    toast(e.message, "warn");
  }
}

async function syncClientBypassNow(clientName) {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  state.repairBusy = true;
  let preview = null;
  try {
    preview = await api("/api/clients/sync-bypass/preview", {
      method: "POST",
      body: JSON.stringify({ client: clientName || "" }),
    });
  } catch (e) {
    state.repairBusy = false;
    toast(e.message, "bad");
    return;
  }

  if (!preview || !preview.changed) {
    state.repairBusy = false;
    toast((preview && preview.message) || "该客户端直连白名单已完全同步，无需改动。", "ok");
    return;
  }

  const addedList = Array.isArray(preview.added) ? preview.added : [];
  const removedList = Array.isArray(preview.removed) ? preview.removed : [];
  const addLines = addedList.length
    ? `+ 新增直连域名 (${addedList.length} 条)：\n  ${addedList.slice(0, 16).join(", ")}${addedList.length > 16 ? ` 等共 ${addedList.length} 条` : ""}`
    : "";
  const remLines = removedList.length
    ? `- 移除误伤规则 (${removedList.length} 条)：\n  ${removedList.join(", ")}`
    : "";
  const restartWarn = preview.requires_restart
    ? `\n\n⚠️ 检测到 ${(preview.running_processes || []).join(" / ")} 正在运行：\n为防止客户端内存态覆写磁盘，确认后将先全量备份原文件，短暂关闭并重启客户端（约 3~5 秒，不会丢失订阅节点），同时进行骨架逐字节校验保护内部浮点格式。`
    : "\n\n✅ 不会强制关闭客户端；写入后如当前已开系统代理，在软件内轻点重开一次系统代理（或重载配置）即可生效。";

  const ok = await uiConfirm({
    title: `安全写入「${preview.client}」直连白名单`,
    badge: preview.requires_restart ? "备份 + 骨架校验 + 短暂重启" : "改前自动备份 · 支持一键回滚",
    tone: preview.requires_restart ? "warn" : "ok",
    confirmText: preview.requires_restart ? "备份并重启写入" : "备份并安全写入",
    message:
      `目标配置：${preview.path_masked || preview.client}\n` +
      `白名单数量：${preview.current_count} 条 → ${preview.new_count} 条\n\n` +
      [addLines, remLines].filter(Boolean).join("\n\n") +
      restartWarn +
      `\n\n🛡️ ${preview.backup_note || "改前自动备份，可在本页下方随时一键还原。"}`,
  });
  if (!ok) {
    state.repairBusy = false;
    return;
  }

  capturePreRepairSnapshot(["CLIENT_CONFIG_DRIFT"], `同步 ${preview.client} 配置`);
  try {
    const r = await api("/api/clients/sync-bypass", {
      method: "POST",
      body: JSON.stringify({
        client: preview.client,
        confirm: true,
        allow_restart: Boolean(preview.requires_restart),
      }),
    });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(
      r,
      `已无损写入「${r.client}」(+${(r.added || []).length} / -${(r.removed || []).length} 条，备份 ${r.backup_filename || "已保存"})`,
    );
    toast(r.message || state.lastRepairNote, tone);
    await refreshAuditLogs();
    if (r.restarted) {
      // 轮询等待客户端拉起并恢复监听代理端口（最多 8 秒），避免硬编码 2.5s 导致误报端口未就绪
      const deadline = Date.now() + 8000;
      await new Promise(resolve => setTimeout(resolve, 1200));
      while (Date.now() < deadline) {
        try {
          const pp = await api("/api/proxy-ports");
          if ((pp && pp.port_alive) || (pp && Array.isArray(pp.discovered_ports) && pp.discovered_ports.length > 0)) {
            break;
          }
        } catch (_) {}
        await new Promise(resolve => setTimeout(resolve, 800));
      }
    }
    await runScan(false);
    const guide = renderRepairGuideBanner(state.report);
    if (guide) setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message, "bad");
  } finally {
    state.repairBusy = false;
  }
}

function spotlightRepairTarget(cardId, btnSelector) {
  clearRepairSpotlight();
  const card = document.getElementById(cardId);
  if (card) {
    card.classList.add("repair-spotlight");
    card.scrollIntoView({ behavior: "smooth", block: "center" });
  }
  const btn = btnSelector ? document.querySelector(btnSelector) : null;
  if (btn) {
    btn.classList.add("guide-btn-pulse");
    const tag = document.createElement("span");
    tag.className = "guide-pointer-tag";
    tag.textContent = "👈 点这里";
    btn.insertAdjacentElement("afterend", tag);
  }
}

function goToRecommendedRepair(preferredCode = "") {
  switchTab("repair", document.querySelectorAll(".nav-btn")[2]);
  const guide = renderRepairGuideBanner(state.report, preferredCode);
  if (guide) {
    setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  }
}

function selectPatchFormat(fmt) {
  state.patchFormat = fmt || "clash_prepend";
  const box = document.getElementById("clashYamlBox");
  const s = state.snippets || {};
  if (box) {
    if (state.patchFormat === "clash_prepend") {
      box.textContent = s.clash_prepend_yaml || s.clash_yaml || "";
    } else if (state.patchFormat === "clash_js") {
      box.textContent = s.clash_js_script || "";
    } else if (state.patchFormat === "singbox") {
      box.textContent = s.singbox_json || "";
    } else if (state.patchFormat === "v2rayn") {
      box.textContent = s.v2rayn_json || "";
    } else if (state.patchFormat === "bypass") {
      box.textContent = s.bypass_domains_text || "";
    } else {
      box.textContent = s.clash_yaml || "";
    }
  }
  document.querySelectorAll('#cardClashYaml [data-act="select-patch-fmt"]').forEach(b => {
    b.classList.remove("chip");
    b.style.outline = "";
    b.classList.toggle("active", b.dataset.arg === state.patchFormat);
  });
}

async function loadSnippets(proxyServer) {
  try {
    const srv = proxyServer || "127.0.0.1:7890";
    const s = await api(`/api/snippets?proxy=${encodeURIComponent(srv)}`);
    state.snippets = s;
    selectPatchFormat(state.patchFormat || "clash_prepend");
    renderPatchClientGuide();
    document.getElementById("gitCmdBox").textContent = `# 让 Git 走代理\n${s.git_set_cmd}\n\n# 取消 Git 代理\n${s.git_unset_cmd}`;
    selectCliShellTab(state.cliShellMode || "ps");
    const dnsEl = document.getElementById("dnsCmdBox");
    if (dnsEl) dnsEl.textContent = s.dns_flush_cmd || "";
  } catch (e) { /* 静默 */ }
}

function selectCliShellTab(mode) {
  state.cliShellMode = mode || "ps";
  const s = state.snippets || {};
  const cliEl = document.getElementById("cliEnvBox");
  const btn = document.getElementById("btnCopyCliEnv");
  if (cliEl) {
    if (state.cliShellMode === "cmd") cliEl.textContent = s.cli_env_cmd_shell || s.cli_env_cmd || "";
    else if (state.cliShellMode === "bash") cliEl.textContent = s.cli_env_bash || s.cli_env_cmd || "";
    else cliEl.textContent = s.cli_env_ps || s.cli_env_cmd || "";
  }
  document.querySelectorAll('#cardCmdSnippets [data-act="select-shell"]').forEach(b => {
    b.classList.toggle("active", b.dataset.arg === state.cliShellMode);
  });
  if (btn) {
    const labelMap = { ps: "PowerShell", cmd: "CMD", bash: "Git Bash" };
    btn.textContent = `复制 ${labelMap[state.cliShellMode] || "终端"} 变量命令`;
    delete btn.dataset._origLabel;
  }
}

async function copyTextById(id, btnEl = null) {
  const txt = document.getElementById(id).textContent || "";
  await copyRawText(txt, "已复制到剪贴板", btnEl);
  if (id === "clashYamlBox") {
    const g = CLIENT_PATCH_GUIDES[state.patchClient || "clash_verge"] || CLIENT_PATCH_GUIDES.other;
    const fmtLabelMap = {
      clash_prepend: "安全前置覆写 (prepend-rules)",
      clash_js: "Clash JS 覆写脚本",
      clash: "Clash 原始 YAML 规则",
      singbox: "sing-box JSON 规则",
      v2rayn: "v2rayN 路由规则 JSON",
      bypass: "纯域名绕过列表 (Bypass)",
    };
    const fmtLabel = fmtLabelMap[state.patchFormat] || "分流规则补丁";
    showPostCopyGuide(
      `${g.name} · ${fmtLabel} 已复制！`,
      `第 1 步：打开 ${g.name} → ${g.menuPath}；第 2 步：粘贴并保存/重载后，回来点右侧「🔄 我已操作完，立即复检验证」。`,
      `<button type="button" class="small secondary" data-act="ask-ai-client-menu">📷 找不到菜单？截图问 AI</button>`
    );
  } else if (id === "dnsCmdBox") {
    showPostCopyGuide(
      "DNS 刷新 / Hosts 指引已复制！下一步操作指引：",
      "1. 打开 PowerShell 或 CMD 粘贴运行 ipconfig /flushdns；2. 如有 Hosts 冲突请按注释检查后保存；3. 点击下方按钮「🔄 立即复检验证」。"
    );
  } else if (id === "gitCmdBox" || id === "cliEnvBox") {
    showPostCopyGuide(
      "终端代理命令已复制！下一步操作指引：",
      "打开 PowerShell / Git Bash 粘贴执行即可生效；若刚才清理过永久环境变量，请重开新终端窗口后再测试 git/pip。"
    );
  }
}

function renderRepairChecklist(d) {
  const banner = document.getElementById("repairTargetPortBanner");
  const body = document.getElementById("repairChecklistBody");
  const execBtn = document.getElementById("btnRunSelectedRepairs");
  if (!banner || !body || !execBtn) return;

  const w = (d && d.wininet) || {};
  const portTxt = w.proxy_enable
    ? `${w.proxy_server || "未填写"}（${w.port_alive ? "当前端口存活" : "⚠️ 端口未监听/已死"}）`
    : "未开启系统代理（直连状态）";
  banner.textContent = `当前系统代理端口：${portTxt}`;

  const fixes = (d && d.auto_fixes) || [];
  if (!fixes.length) {
    body.innerHTML = '<div class="issue-item" style="border-left-color:var(--ok);"><div><strong>当前未检测到需要自动修改系统开关或死端口的问题</strong><div class="muted">下方 1~4 项仍保留供手动按需调整或复制规则使用。</div></div><span class="badge b-ok">安全无需改动</span></div>';
    execBtn.disabled = true;
    execBtn.textContent = "✨ 当前无需自动修复";
    return;
  }

  const initCheckedCount = fixes.filter(x => x.default_checked !== false).length;
  execBtn.disabled = false;
  execBtn.textContent = initCheckedCount ? `✨ 执行已勾选的安全修复 (${initCheckedCount} 项)` : "请先勾选要修复的项目";
  body.innerHTML = "";
  for (const item of fixes) {
    const wrap = document.createElement("div");
    wrap.className = "repair-plan-item";

    const top = document.createElement("div");
    top.className = "repair-plan-top";

    const lbl = document.createElement("label");
    lbl.className = "repair-plan-check";

    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.name = "repairActionChk";
    chk.className = "repair-plan-chk";
    chk.value = item.id;
    chk.checked = item.default_checked !== false;
    chk.onchange = () => {
      const n = document.querySelectorAll(".repair-plan-chk:checked").length;
      execBtn.textContent = n ? `✨ 执行已勾选的安全修复 (${n} 项)` : "请先勾选要修复的项目";
    };

    const textCol = document.createElement("div");
    const titleEl = document.createElement("strong");
    titleEl.textContent = item.label || item.id;
    const targetEl = document.createElement("div");
    targetEl.className = "muted";
    targetEl.style.marginTop = "2px";
    targetEl.textContent = `🎯 ${item.target_summary || "系统代理与分流设置"}`;

    const portsWrap = document.createElement("div");
    portsWrap.style.cssText = "display:flex; flex-wrap:wrap; gap:6px; margin-top:5px;";
    for (const p of (item.ports || [])) {
      const b = document.createElement("span");
      b.className = "badge b-warn";
      b.textContent = `端口/目标: ${p}`;
      portsWrap.appendChild(b);
    }

    textCol.appendChild(titleEl);
    textCol.appendChild(targetEl);
    if ((item.ports || []).length) textCol.appendChild(portsWrap);
    lbl.appendChild(chk);
    lbl.appendChild(textCol);

    const detailBtn = document.createElement("button");
    detailBtn.type = "button";
    detailBtn.className = "small secondary btn-repair-detail";
    detailBtn.textContent = "详细影响 ▾";

    const impactBox = document.createElement("div");
    impactBox.className = "repair-impact-box";
    impactBox.id = `impact-${item.id}`;
    impactBox.textContent = item.impact || "修改前会自动保留备份，可随时一键还原。";

    detailBtn.onclick = () => {
      const opened = impactBox.classList.toggle("open");
      detailBtn.textContent = opened ? "收起影响 ▴" : "详细影响 ▾";
    };

    top.appendChild(lbl);
    top.appendChild(detailBtn);
    wrap.appendChild(top);
    wrap.appendChild(impactBox);
    body.appendChild(wrap);
  }
}

async function runSelectedRepairPlan() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const checked = Array.from(document.querySelectorAll(".repair-plan-chk:checked")).map(el => el.value);
  if (!checked.length) {
    toast("请至少勾选一项要修复的内容");
    return;
  }
  const allFixes = (state.report && state.report.auto_fixes) || [];
  const chosen = allFixes.filter(f => checked.includes(f.id));
  const preview = chosen.map((f, i) => `${i + 1}. ${f.label}\n   (${f.target_summary || ""})`).join("\n");
  const ok = await uiConfirm({
    title: `执行已勾选的 ${chosen.length} 项安全修复`,
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并立即修复",
    message: `以下操作修改前均会自动在 backups/ 生成还原点：\n\n${preview}`,
  });
  if (!ok) return;
  capturePreRepairSnapshot(_issueCodesForActions(checked), "勾选安全修复");
  const execBtn = document.getElementById("btnRunSelectedRepairs");
  state.repairBusy = true;
  if (execBtn) execBtn.disabled = true;
  try {
    const res = await api("/api/repair/auto-fix", {
      method: "POST",
      body: JSON.stringify({ report: state.report, actions: checked }),
    });
    if (res.backups) { state.backups = res.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(res, "已执行勾选的安全修复并自动备份");
    toast(res.message, tone);
    await runScan(false);
    const guide = renderRepairGuideBanner(state.report);
    if (guide) setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
    if (execBtn && state.report && (state.report.auto_fixes || []).length) execBtn.disabled = false;
  }
}

async function refreshAuditLogs() {
  const box = document.getElementById("auditLogBox");
  if (!box) return;
  try {
    const res = await api("/api/security/audit");
    const logs = res.logs || [];
    box.textContent = logs.length ? logs.join("\n") : "暂无系统改动记录";
  } catch (_) { /* 静默 */ }
}

async function resetLocalPrivacyHistory() {
  const ok = await uiConfirm({
    title: "清理提问记忆与审计日志",
    badge: "隐私清理",
    tone: "warn",
    confirmText: "确认清理",
    message: "确定清理所有提问记忆和审计日志吗？（系统还原点 backups 仍会保留以防回滚需要）",
  });
  if (!ok) return;
  try {
    const res = await api("/api/security/reset-history", {
      method: "POST",
      body: JSON.stringify({ confirm: true }),
    });
    state.question_history = [];
    renderQuestionHistory();
    await refreshAuditLogs();
    toast(res.message || "已清理本机隐私记录");
  } catch (e) { toast(e.message); }
}

function getClientSyncSteps(clientName, missingCount, hasDanger) {
  const low = String(clientName || "").toLowerCase();
  if (low.includes("v2rayn")) {
    return [
      `点击右侧「复制分号串 (v2rayN/Win)」，将 ${missingCount} 项直连域名复制到剪贴板。`,
      "打开 v2rayN →「设置 → 参数设置 → Core / 系统代理例外 (Exceptions)」，粘贴到输入框末尾保存；切换一次系统代理模式刷新生效。",
      hasDanger
        ? "检查例外列表中是否误包含了海外商店/AI 域名，如有请删除后保存。"
        : "回到本页点击下方「🔄 我已在软件里贴好，立即复检验证」，确认提示消失且首页软件变绿。",
    ];
  }
  if (low.includes("verge") || low.includes("mihomo")) {
    return [
      `点击右侧「复制缺失域名 (逐行版)」，复制这 ${missingCount} 项需要直连的域名。`,
      "打开客户端「设置 → 系统代理 → 绕过列表 (Bypass)」，粘贴并保存（也可复制下方 Clash YAML 规则加入全局覆写）；建议关闭再重开一次系统代理开关。",
      "回到本页点击下方「🔄 我已在软件里贴好，立即复检验证」，确认不再提示配置漂移。",
    ];
  }
  return [
    `点击右侧「复制缺失域名 (逐行版)」，复制这 ${missingCount} 项直连域名。`,
    "打开代理软件「设置 / 网络设置 → 绕过列表（Bypass Domain / 直连绕过）」，粘贴并保存后，将“系统代理”开关关掉再重开一次让规则写入系统。",
    "回到本页点击下方「🔄 我已在软件里贴好，立即复检验证」，确认该软件提示消失且目标应用畅通。",
  ];
}

function renderClientDriftPanel(d) {
  const card = document.getElementById("clientDriftCard");
  const body = document.getElementById("clientDriftBody");
  if (!card || !body) return;
  const cfgs = ((d && d.clients && d.clients.detected_configs) || []).filter(
    c => c.found && ((c.missing_required && c.missing_required.length) || (c.dangerous_bypass && c.dangerous_bypass.length))
  );
  if (!cfgs.length) {
    card.style.display = "none";
    body.innerHTML = "";
    return;
  }
  card.style.display = "block";
  body.innerHTML = "";
  cfgs.forEach((cfg, cfgIdx) => {
    const missing = cfg.missing_required || [];
    const danger = cfg.dangerous_bypass || [];
    const item = document.createElement("div");
    item.className = "repair-plan-item";

    const head = document.createElement("div");
    head.className = "repair-plan-top";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = `${cfg.client}（缺失 ${missing.length} 项直连域名${danger.length ? ` · 含 ${danger.length} 项误伤` : ""}）`;
    const pathEl = document.createElement("div");
    pathEl.className = "muted";
    pathEl.textContent = `配置文件路径：${cfg.path || "本地配置"}`;
    info.appendChild(title);
    info.appendChild(pathEl);

    const btns = document.createElement("div");
    btns.className = "btn-group";
    const verifyBtnId = `btnClientDriftVerify_${cfgIdx}`;

    const stepsBox = document.createElement("div");
    stepsBox.className = "flow-steps-box";
    const stepTexts = getClientSyncSteps(cfg.client, missing.length, danger.length > 0);

    function _renderStepProgress(copiedDone) {
      stepsBox.innerHTML = `
        <div style="font-size:12px; font-weight:600; color:var(--heading);">
          ${copiedDone ? "✅ 第 1 步已完成！请继续按第 2~3 步完成闭环：" : "📋 完整操作全流程（3 步彻底防覆盖）："}
        </div>
        ${stepTexts.map((txt, sIdx) => {
          const isDone = copiedDone && sIdx === 0;
          const isActive = copiedDone ? sIdx >= 1 : sIdx === 0;
          const cls = isDone ? "done" : (isActive ? "active" : "");
          return `<div class="flow-step ${cls}"><span class="flow-step-num">${isDone ? "✓" : sIdx + 1}</span><span>${escapeHtml(txt)}</span></div>`;
        }).join("")}
        <div class="btn-group" style="margin-top:4px;">
          <span class="guide-btn-wrap">
            <button type="button" id="${verifyBtnId}" class="small ${copiedDone ? "" : "secondary"}" data-act="repair-recheck">🔄 我已在软件里贴好，立即复检验证</button>
          </span>
          <button type="button" class="small secondary" data-act="open-client-folder" data-arg="${escapeHtml(cfg.client || "")}">📂 定位配置目录（只读）</button>
          <button type="button" class="small secondary" data-act="ask-ai-client-menu">📷 找不到菜单？截图问 AI</button>
          <button type="button" class="small secondary" data-act="switch-tab" data-arg="overview">去第 1 页看实测对比</button>
        </div>
      `;
      if (copiedDone) {
        setTimeout(() => spotlightRepairTarget("clientDriftCard", `#${verifyBtnId}`), 30);
      }
    }

    if (missing.length || danger.length) {
      const bAuto = document.createElement("button");
      bAuto.type = "button";
      bAuto.className = "small";
      bAuto.dataset.act = "sync-client-bypass";
      bAuto.dataset.arg = cfg.client || "";
      bAuto.textContent = "⚡ 一键安全写入（含备份）";
      btns.appendChild(bAuto);
    }

    if (missing.length) {
      const b1 = document.createElement("button");
      b1.type = "button";
      b1.className = "small secondary";
      b1.textContent = "复制缺失域名 (逐行版)";
      b1.onclick = async () => {
        await copyRawText(missing.join("\n"), `已复制 ${missing.length} 项直连域名！请按下方第 2 步贴入 ${cfg.client} 绕过列表。`);
        _renderStepProgress(true);
        showPostCopyGuide(
          `第 1 步已完成：已复制 ${cfg.client} 缺失域名！`,
          `第 2 步：打开 ${cfg.client} 的“设置 → 绕过列表”粘贴并重开一次系统代理；第 3 步：回来点卡片底部的「🔄 我已在软件里贴好，立即复检验证」。`
        );
      };
      const b2 = document.createElement("button");
      b2.type = "button";
      b2.className = "small secondary";
      b2.textContent = "复制分号串 (v2rayN/Win)";
      b2.onclick = async () => {
        await copyRawText(missing.join(";"), `已复制分号格式 (${missing.length} 项)，请按第 2 步粘贴后点击复检！`);
        _renderStepProgress(true);
        showPostCopyGuide(
          `第 1 步已完成：已复制分号格式直连列表！`,
          `第 2 步：打开 ${cfg.client} 的“系统代理例外 / Bypass”粘贴并保存；第 3 步：回来点「🔄 我已在软件里贴好，立即复检验证」。`
        );
      };
      btns.appendChild(b1);
      btns.appendChild(b2);
    }

    head.appendChild(info);
    head.appendChild(btns);
    item.appendChild(head);

    if (missing.length) {
      const box = document.createElement("div");
      box.className = "code-box";
      box.style.marginTop = "8px";
      box.style.maxHeight = "110px";
      box.textContent = missing.join(", ");
      item.appendChild(box);
    }
    if (danger.length) {
      const warnEl = document.createElement("div");
      warnEl.className = "muted";
      warnEl.style.marginTop = "6px";
      warnEl.textContent = `⚠️ 建议从该软件绕过名单中删掉：${danger.join(", ")}`;
      item.appendChild(warnEl);
    }
    _renderStepProgress(false);
    item.appendChild(stepsBox);
    body.appendChild(item);
  });
}

async function clearDeadEnv() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "清理失效环境变量代理",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "扫描并清理",
    message: "确认扫描并仅清理指向死端口的用户环境变量代理吗？（清理前会自动备份到 backups/）",
  });
  if (!ok) return;
  capturePreRepairSnapshot(["DEAD_ENV_PROXY"], "清理环境变量代理");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/clear-dead-env", { method: "POST", body: JSON.stringify({}) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(
      r,
      "失效环境变量已备份清理：请重开新命令行窗口后再运行 git / pip 验证",
    );
    toast(r.message, tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

function renderBackups() {
  const box = document.getElementById("backupList");
  if (!state.backups.length) { box.textContent = "暂无备份记录（当你点过上方修复按钮后，这里会自动出现还原点）"; return; }
  box.innerHTML = state.backups.map(b => {
    let meta = "";
    if (b.kind === "env") {
      meta = `环境变量备份 | 变量: ${escapeHtml(b.proxy_server || "无")} (${b.override_count} 项)`;
    } else if (b.kind === "devtool") {
      meta = `Git / npm 清理审计快照 | 记录: ${escapeHtml(b.proxy_server || "无")} (${b.override_count} 项)`;
    } else if (b.kind === "client") {
      meta = `代理客户端备份 | ${escapeHtml(b.proxy_server || "客户端")} (变更 ${b.override_count} 条)`;
    } else {
      meta = `原开关=${b.proxy_enable ? "开" : "关"} | ${escapeHtml(b.proxy_server || "无")} | 白名单 ${b.override_count} 条`;
    }
    const actionHtml = b.kind === "devtool"
      ? `<span class="badge b-mono">只读快照</span>`
      : `<button type="button" class="small secondary" data-act="restore-backup" data-arg="${escapeHtml(b.filename)}">还原成这个备份</button>`;
    return `
      <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; padding:9px 0; border-bottom:1px solid var(--border);">
        <div style="min-width:0; flex:1;">
          <strong>${escapeHtml(b.filename)}</strong>
          <span class="muted"> | ${meta}</span>
        </div>
        <div class="btn-group" style="flex-shrink:0;">
          <button type="button" class="small secondary" data-act="preview-backup" data-arg="${escapeHtml(b.filename)}">👁️ 预览内容</button>
          ${actionHtml}
        </div>
      </div>
    `;
  }).join("");
}

async function previewBackupDetail(filename) {
  if (!filename) return;
  try {
    const r = await api(`/api/backups/detail?filename=${encodeURIComponent(filename)}`);
    const prettyJson = JSON.stringify(r.data || {}, null, 2);
    const choices = [{ value: "close", label: "关闭", className: "secondary", isCancel: true }];
    if (r.restorable) {
      choices.push({ value: "restore", label: "立即还原成此备份", className: "warn", isDefault: true });
    }
    const picked = await uiChoice({
      title: `快照详情：${r.filename}`,
      badge: r.kind === "env" ? "环境变量快照" : (r.kind === "devtool" ? "只读审计快照" : (r.kind === "client" ? "客户端配置快照" : "WinINet 快照")),
      tone: r.restorable ? "mono" : "ok",
      message: `${r.summary || ""}\n\n${prettyJson}`,
      choices,
    });
    if (picked === "restore") {
      await restoreBackup(r.filename);
    }
  } catch (e) {
    toast(e.message, "bad");
  }
}

async function disableWpadNow() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "关闭 Windows 自动检测代理设置 (WPAD)",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并关闭 WPAD",
    message: "确定先自动备份当前 WinINet 设置，再关闭「自动检测代理设置 (AutoDetect=0)」吗？\n\n这不会影响常规代理端口或 PAC 脚本，如后续需要可随时从下方备份一键还原。",
  });
  if (!ok) return;
  capturePreRepairSnapshot(["WPAD_AUTO_DETECT_ON"], "关闭 WPAD 自动检测");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/disable-wpad", { method: "POST", body: JSON.stringify({}) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(r, "已备份并关闭 Windows WPAD 自动检测");
    toast(r.message, tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function addCustomBypassNow() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const inp = document.getElementById("customBypassInput");
  const raw = (inp && inp.value || "").trim();
  if (!raw) {
    toast("请先输入要追加的直连域名或内网 IP 前缀（如 *.corp.local, *.pku.edu.cn）");
    return;
  }
  const ok = await uiConfirm({
    title: "追加自定义直连白名单",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并追加",
    message: `确定先自动备份当前 ProxyOverride，再追加以下直连规则吗？\n\n${raw}`,
  });
  if (!ok) return;
  capturePreRepairSnapshot([], "追加自定义直连规则");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/add-bypass", {
      method: "POST",
      body: JSON.stringify({ domains: raw }),
    });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    if (r.changed && r.verified_persisted !== false && inp) inp.value = "";
    const tone = applyRepairOutcomeMeta(r, `已追加自定义直连白名单 (${(r.added || []).join(", ")})`);
    toast(r.message, tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message, "bad");
  } finally {
    state.repairBusy = false;
  }
}

function downloadCurrentPatch() {
  const fmt = state.patchFormat || "clash_prepend";
  const box = document.getElementById("clashYamlBox");
  const txt = (box && box.textContent || "").trim();
  if (!txt || txt === "加载中...") {
    toast("规则补丁尚未加载完成，请稍候重试");
    return;
  }
  const metaMap = {
    clash_prepend: ["netcompass-prepend-rules.yaml", "text/yaml;charset=utf-8"],
    clash_js: ["netcompass-override.js", "application/javascript;charset=utf-8"],
    clash: ["netcompass-clash-rules.yaml", "text/yaml;charset=utf-8"],
    singbox: ["netcompass-singbox-route.json", "application/json;charset=utf-8"],
    v2rayn: ["netcompass-v2rayn-rules.json", "application/json;charset=utf-8"],
    bypass: ["netcompass-bypass-domains.txt", "text/plain;charset=utf-8"],
  };
  const [fname, mime] = metaMap[fmt] || metaMap.clash_prepend;
  triggerBlobDownload(new Blob([txt + "\n"], { type: mime }), fname);
  toast(`已下载分流补丁文件：${fname}`, "ok");
}

async function loadMcpConfig() {
  try {
    const cfg = await api("/api/mcp/config");
    state.mcpConfig = cfg;
    selectMcpFormat(state.mcpFormat || "cursor");
  } catch (_) { /* 静默保留默认模板 */ }
}

function selectMcpFormat(fmt) {
  state.mcpFormat = fmt || "cursor";
  const box = document.getElementById("mcpConfigBox");
  const cfg = state.mcpConfig || {};
  if (box && state.mcpConfig) {
    if (state.mcpFormat === "claude") box.textContent = cfg.claude_cli || "";
    else if (state.mcpFormat === "codex") box.textContent = cfg.codex_toml || "";
    else if (state.mcpFormat === "portable") box.textContent = cfg.portable_json || "";
    else box.textContent = cfg.cursor_json || "";
  }
  document.querySelectorAll('#cardMcpSetup [data-act="select-mcp-fmt"]').forEach(b => {
    b.classList.toggle("active", b.dataset.arg === state.mcpFormat);
  });
}

async function testAiConnectionNow() {
  const base_url = document.getElementById("aiBaseUrl").value.trim();
  const model = document.getElementById("aiModel").value.trim();
  const api_key = document.getElementById("aiKey").value.trim();
  const proxy_mode = document.getElementById("aiProxyMode").value;
  const btn = document.getElementById("btnTestAiConn");
  const out = document.getElementById("aiConnTestResult");
  if (btn) { btn.disabled = true; btn.textContent = "🔌 正在测试连通性..."; }
  if (out) { out.innerHTML = '<span class="badge b-mono">测试中...</span>'; }
  try {
    const r = await api("/api/ai/test-connection", {
      method: "POST",
      body: JSON.stringify({ base_url, model, api_key, proxy_mode }),
    });
    if (r.ok) {
      if (out) out.innerHTML = `<span class="badge b-ok">✓ 连通正常 (${escapeHtml(String(r.latency_ms))}ms · ${escapeHtml(r.route || "")})</span>`;
      toast(r.message || "AI 接口连通正常！", "ok");
    } else {
      if (out) out.innerHTML = `<span class="badge b-bad">✕ ${escapeHtml(r.error || "连接失败")}</span>`;
      toast(r.error || "AI 接口连接失败", "bad");
    }
  } catch (e) {
    if (out) out.innerHTML = `<span class="badge b-bad">✕ ${escapeHtml(e.message)}</span>`;
    toast(e.message, "bad");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "🔌 测试接口连通性"; }
  }
}

function _posterRoundRect(ctx, x, y, w, h, r) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

function _posterSafeText(raw, maxLen = 68) {
  let s = String(raw || "")
    .replace(/([A-Za-z]:[\\/]Users[\\/])[^\\/\s"']+/gi, "$1***")
    .replace(/(sk-[A-Za-z0-9_-]{6,})/gi, "***")
    .replace(/((?:https?|socks5h?):\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1***:***@")
    .replace(/\s+/g, " ")
    .trim();
  if (s.length > maxLen) s = s.slice(0, maxLen - 1) + "…";
  return s;
}

async function exportDiagnosticPosterPng(btnEl = null) {
  const rep = state.report;
  if (!rep) {
    toast("请先完成一次网络体检，再生成体检战绩海报", "warn");
    return;
  }
  try {
    const W = 960;
    const H = 1120;
    const cvs = document.createElement("canvas");
    cvs.width = W;
    cvs.height = H;
    const ctx = cvs.getContext("2d");
    if (!ctx) throw new Error("当前浏览器不支持 Canvas 绘图");

    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    const C = dark
      ? {
          bg0: "#0b0d12",
          bg1: "#141824",
          card: "rgba(255,255,255,0.055)",
          border: "rgba(255,255,255,0.12)",
          title: "#f4f6fb",
          muted: "#9aa4b8",
          track: "rgba(255,255,255,0.10)",
          ok: "#34d399",
          warn: "#fbbf24",
          bad: "#f87171",
          accent: "#e5e7eb",
        }
      : {
          bg0: "#faf8f3",
          bg1: "#efeae0",
          card: "rgba(255,255,255,0.82)",
          border: "rgba(22,24,30,0.12)",
          title: "#181a20",
          muted: "#5f6675",
          track: "rgba(22,24,30,0.10)",
          ok: "#15803d",
          warn: "#b45309",
          bad: "#b91c1c",
          accent: "#1f2430",
        };

    // 背景渐变与微妙光晕
    const bgGrad = ctx.createLinearGradient(0, 0, W, H);
    bgGrad.addColorStop(0, C.bg0);
    bgGrad.addColorStop(1, C.bg1);
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, W, H);

    const glow = ctx.createRadialGradient(220, 260, 10, 220, 260, 380);
    glow.addColorStop(0, dark ? "rgba(52, 211, 153, 0.14)" : "rgba(21, 128, 61, 0.08)");
    glow.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, W, H);

    const hs = rep.health_score || { score: 0, grade: "-", dimensions: {} };
    const score = Math.max(0, Math.min(100, Math.round(Number(hs.score || 0))));
    const grade = String(hs.grade || (score >= 90 ? "S" : score >= 80 ? "A" : score >= 65 ? "B" : score >= 50 ? "C" : "D"));
    const scoreColor = score >= 85 ? C.ok : (score >= 60 ? C.warn : C.bad);

    // 顶部标题栏（加载 3A 品牌徽标，若加载失败自动平滑回退纯文字）
    let logoImg = null;
    try {
      logoImg = await new Promise(resolve => {
        const img = new Image();
        const timer = setTimeout(() => resolve(null), 1500);
        img.onload = () => { clearTimeout(timer); resolve(img); };
        img.onerror = () => { clearTimeout(timer); resolve(null); };
        img.src = "/static/netcompass-logo.png";
      });
    } catch (_) { logoImg = null; }

    let titleX = 56;
    if (logoImg) {
      ctx.save();
      _posterRoundRect(ctx, 56, 46, 62, 62, 15);
      ctx.clip();
      ctx.drawImage(logoImg, 56, 46, 62, 62);
      ctx.restore();
      titleX = 132;
    }

    ctx.fillStyle = C.title;
    ctx.font = "700 32px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText("NetCompass · 网罗盘 — 网络体检战绩卡", titleX, 82);

    const ts = String(rep.checked_at || "").replace("T", " ").slice(0, 19);
    ctx.fillStyle = C.muted;
    ctx.font = "500 17px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText(`体检时间：${ts || "刚刚"}   ·   已自动脱敏（不含 IP / 路径 / 密钥）`, titleX, 114);

    // 核心评分大卡片
    _posterRoundRect(ctx, 52, 152, W - 104, 286, 24);
    ctx.fillStyle = C.card;
    ctx.fill();
    ctx.strokeStyle = C.border;
    ctx.lineWidth = 1.5;
    ctx.stroke();

    // 左侧评分圆环
    const cx = 192;
    const cy = 295;
    const rad = 86;
    ctx.beginPath();
    ctx.arc(cx, cy, rad, 0, Math.PI * 2);
    ctx.strokeStyle = C.track;
    ctx.lineWidth = 14;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(cx, cy, rad, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * (score / 100));
    ctx.strokeStyle = scoreColor;
    ctx.lineCap = "round";
    ctx.lineWidth = 14;
    ctx.stroke();

    ctx.textAlign = "center";
    ctx.fillStyle = C.title;
    ctx.font = "800 56px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText(String(score), cx, cy + 12);
    ctx.fillStyle = scoreColor;
    ctx.font = "700 22px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText(`${grade} 级评分`, cx, cy + 46);
    ctx.textAlign = "left";

    // 右侧四维评分条
    const dims = hs.dimensions || {};
    const dimRows = [
      ["系统通道", Number(dims.system_stack ?? score)],
      ["分流准确", Number(dims.routing_accuracy ?? score)],
      ["线路质量", Number(dims.link_quality ?? score)],
      ["开发环境", Number(dims.dev_env ?? score)],
    ];
    const barX = 330;
    const barW = 530;
    dimRows.forEach(([label, val], idx) => {
      const y = 204 + idx * 58;
      const v = Math.max(0, Math.min(100, Math.round(val)));
      const col = v >= 85 ? C.ok : (v >= 60 ? C.warn : C.bad);
      ctx.fillStyle = C.title;
      ctx.font = "600 20px 'Segoe UI', 'Microsoft YaHei', sans-serif";
      ctx.fillText(label, barX, y);
      ctx.textAlign = "right";
      ctx.fillStyle = col;
      ctx.font = "700 20px 'Segoe UI', 'Microsoft YaHei', sans-serif";
      ctx.fillText(`${v} 分`, barX + barW, y);
      ctx.textAlign = "left";

      _posterRoundRect(ctx, barX, y + 12, barW, 12, 6);
      ctx.fillStyle = C.track;
      ctx.fill();
      if (v > 0) {
        _posterRoundRect(ctx, barX, y + 12, Math.max(12, barW * (v / 100)), 12, 6);
        ctx.fillStyle = col;
        ctx.fill();
      }
    });

    // 结论与主根因卡片
    _posterRoundRect(ctx, 52, 464, W - 104, 134, 20);
    ctx.fillStyle = C.card;
    ctx.fill();
    ctx.strokeStyle = C.border;
    ctx.stroke();

    const issues = rep.issues || [];
    const verdictHead = rep.overall_status === "healthy"
      ? "✅ 全链路绿灯畅通 · 分流与代理通道健康"
      : (issues.length ? `⚠️ 检测到 ${issues.length} 项待处理问题（已自动收敛根因）` : "ℹ️ 体检已完成");
    const verdictSub = rep.causal && rep.causal.has_root_cause
      ? _posterSafeText(rep.causal.summary_text || "", 58)
      : (issues.length ? _posterSafeText(issues[0].title || "", 58) : "系统开关、代理软件与常用软件直连/加速分流均匹配良好。");

    ctx.fillStyle = scoreColor;
    ctx.font = "700 24px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText(verdictHead, 82, 514);
    ctx.fillStyle = C.muted;
    ctx.font = "500 19px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText(verdictSub, 82, 558);

    // 实测软件网格（最多 6 项，2 列 × 3 行）
    ctx.fillStyle = C.title;
    ctx.font = "700 22px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText("核心软件 / 游戏通道实测（TTFB 首包延迟）", 56, 646);

    const eps = (rep.endpoints || []).slice(0, 6);
    const colW = (W - 104 - 20) / 2;
    eps.forEach((ep, i) => {
      const colIdx = i % 2;
      const rowIdx = Math.floor(i / 2);
      const x = 52 + colIdx * (colW + 20);
      const y = 668 + rowIdx * 106;
      const conc = plainConclusion(ep);
      const dotCol = conc.badge === "b-ok" ? C.ok : (conc.badge === "b-warn" ? C.warn : C.bad);

      _posterRoundRect(ctx, x, y, colW, 90, 16);
      ctx.fillStyle = C.card;
      ctx.fill();
      ctx.strokeStyle = C.border;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(x + 26, y + 32, 6.5, 0, Math.PI * 2);
      ctx.fillStyle = dotCol;
      ctx.fill();

      ctx.fillStyle = C.title;
      ctx.font = "700 19px 'Segoe UI', 'Microsoft YaHei', sans-serif";
      ctx.fillText(_posterSafeText(ep.name || ep.host, 18), x + 44, y + 38);

      ctx.textAlign = "right";
      ctx.fillStyle = dotCol;
      ctx.font = "600 16px 'Segoe UI', 'Microsoft YaHei', sans-serif";
      ctx.fillText(_posterSafeText(conc.label, 12), x + colW - 18, y + 38);
      ctx.textAlign = "left";

      ctx.fillStyle = C.muted;
      ctx.font = "500 15px 'Segoe UI', 'Microsoft YaHei', sans-serif";
      ctx.fillText(_posterSafeText(`${plainRouteText(ep.effective_route)} · ${conc.desc}`, 30), x + 22, y + 70);
    });

    // 底部开源传播签注栏
    _posterRoundRect(ctx, 52, 1004, W - 104, 72, 16);
    ctx.fillStyle = C.card;
    ctx.fill();
    ctx.strokeStyle = C.border;
    ctx.stroke();

    ctx.fillStyle = C.title;
    ctx.font = "700 19px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText(`NetCompass · 网罗盘 v${state.version || "0.1.1"}  ·  开源免费 Windows 网络诊断台`, 80, 1048);
    ctx.textAlign = "right";
    ctx.fillStyle = C.muted;
    ctx.font = "600 17px 'Segoe UI', 'Microsoft YaHei', sans-serif";
    ctx.fillText("默认只读 · 零提权 · GitHub 搜索 NetCompass", W - 80, 1048);
    ctx.textAlign = "left";

    const blob = await new Promise(resolve => cvs.toBlob(resolve, "image/png"));
    if (!blob) throw new Error("海报编码失败");

    let copiedImg = false;
    if (navigator.clipboard && typeof navigator.clipboard.write === "function" && typeof ClipboardItem !== "undefined") {
      try {
        await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
        copiedImg = true;
      } catch (_) { /* 静默回退为仅下载 */ }
    }
    triggerBlobDownload(blob, `netcompass-score-${score}-${grade}.png`);
    flashButtonCopied(btnEl, copiedImg ? "已保存并复制图片" : "已导出 PNG");
    toast(
      copiedImg
        ? `已生成高清战绩海报 PNG 并复制到剪贴板（${score}分 · ${grade}级），可直接 Ctrl+V 发群/小红书！`
        : `已导出高清脱敏战绩海报 PNG（${score}分 · ${grade}级），可直接分享！`,
      "ok"
    );
  } catch (e) {
    toast(`生成海报失败：${e.message}`, "bad");
  }
}

async function exportJsonReport() {
  try {
    const headers = { "Content-Type": "application/json" };
    const csrf = getCsrfToken();
    if (csrf && csrf !== "__WND_CSRF_TOKEN__") {
      headers["X-Wnd-Token"] = csrf;
    }
    const resp = await fetch("/api/export.json", {
      method: "POST",
      headers,
      body: JSON.stringify({ report: state.report }),
    });
    if (!resp.ok) throw new Error("导出 JSON 报告失败");
    const blob = await resp.blob();
    triggerBlobDownload(blob, "netcompass-report.json");
    toast("已导出脱敏后的 JSON 体检报告（含纯白话摘要与完整五层数据）", "ok");
  } catch (e) {
    toast(e.message, "bad");
  }
}

function showShortcutHelp() {
  uiChoice({
    title: "快捷键与交互小技巧",
    badge: "操作指南",
    tone: "ok",
    message: [
      "• Alt + 1 / 2 / 3 / 4 ：快速切换「体检 / 软件适配 / 安全修复 / AI 问诊」四页",
      "• Ctrl + Enter ：在 AI 提问框内直接发送诊断请求",
      "• Esc ：关闭弹窗或清除修复页高亮定位框",
      "• ? ：随时打开本快捷键帮助窗口",
      "• 拓扑图点击 ：点击首页四阶段节点，一键跳转对应排查模块",
      "• 双击背景空白处 ：触发聚集星光粒子瞬间炸开彩蛋",
    ].join("\n"),
    choices: [{ value: "ok", label: "知道了", className: "", isCancel: true, isDefault: true }],
  });
}

async function clearOrphan() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "清理失效系统代理开关",
    badge: "安全保护",
    tone: "warn",
    confirmText: "备份并清理",
    message: "确定检查并清理失效的残留代理开关吗？（如果你正在正常使用加速软件，系统会自动拦截，不会误关）",
  });
  if (!ok) return;
  capturePreRepairSnapshot(["ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "ORPHAN_PAC"], "清理失效代理开关");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/clear-orphan-proxy", { method: "POST", body: JSON.stringify({ force: false }) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(r, "失效系统代理/PAC 开关已安全关闭");
    toast(r.message, tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function syncOverride() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "写入系统直连优化白名单",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并写入",
    message: "确定自动备份当前设置，并把已选软件的直连优化白名单写入系统吗？",
  });
  if (!ok) return;
  capturePreRepairSnapshot(["MISSING_BYPASS", "DANGEROUS_BYPASS"], "同步系统直连白名单");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/sync-override", { method: "POST", body: JSON.stringify({}) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(r, "系统直连白名单已更新并备份");
    toast(r.message, tone);
    await runScan(false);
    const guide = renderRepairGuideBanner(state.report);
    if (guide) setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function restoreBackup(filename) {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "还原历史配置快照",
    badge: "一键回滚",
    tone: "warn",
    confirmText: "确认还原",
    message: `确定要将系统代理 / 环境变量还原到备份：\n${filename} 吗？`,
  });
  if (!ok) return;
  capturePreRepairSnapshot([], `还原备份 ${filename}`);
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/restore", { method: "POST", body: JSON.stringify({ filename }) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    state.lastRepairNote = r.ok ? `已还原快照 ${filename}` : "";
    toast(r.message, r.ok ? "ok" : "warn");
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function changeServerPort() {
  if (state.portSwitching) return;
  const raw = document.getElementById("serverPortInput").value.trim();
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    toast("请输入 1024 ~ 65535 之间的整数端口号");
    return;
  }
  const btn = document.getElementById("btnPortSwitch");
  state.portSwitching = true;
  if (btn) btn.disabled = true;
  let redirecting = false;
  try {
    const res = await api("/api/server/port", { method: "POST", body: JSON.stringify({ port }) });
    toast(res.message);
    if (res.changed && res.new_url) {
      redirecting = true;
      setTimeout(() => { window.location.href = res.new_url; }, 450);
    }
  } catch (e) {
    toast(e.message);
  } finally {
    if (!redirecting) {
      state.portSwitching = false;
      if (btn) btn.disabled = false;
    }
  }
}

function renderAiPresets() {
  const sel = document.getElementById("aiPreset");
  sel.innerHTML = state.ai_presets.map(p =>
    `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`
  ).join("");
  applyAiPreset();
}

function applyAiPreset() {
  const id = document.getElementById("aiPreset").value;
  const p = state.ai_presets.find(x => x.id === id);
  if (!p) return;
  document.getElementById("aiBaseUrl").value = p.base_url || "";
  document.getElementById("aiModel").value = p.default_model || "";
  document.getElementById("aiProxyMode").value = p.recommended_proxy_mode || "auto";
  const hintEl = document.getElementById("aiVisionPresetHint");
  if (hintEl) {
    const badge = p.supports_vision ? "✅ 支持报错截图识图" : "💬 默认纯文本模型";
    hintEl.textContent = `${badge}${p.vision_note ? " · " + p.vision_note : ""}`;
  }
  const connRes = document.getElementById("aiConnTestResult");
  if (connRes) connRes.innerHTML = "";
  const quickPills = document.getElementById("aiModelQuickPills");
  if (quickPills) { quickPills.style.display = "none"; quickPills.innerHTML = ""; }
  const dl = document.getElementById("aiModelSuggestions");
  if (dl) dl.innerHTML = "";
}

async function fetchAiModelsNow() {
  const base_url = document.getElementById("aiBaseUrl").value.trim();
  const api_key = document.getElementById("aiKey").value.trim();
  const proxy_mode = document.getElementById("aiProxyMode").value;
  const btn = document.getElementById("btnFetchAiModels");
  const out = document.getElementById("aiConnTestResult");
  const dl = document.getElementById("aiModelSuggestions");
  const pills = document.getElementById("aiModelQuickPills");
  if (btn) { btn.disabled = true; btn.textContent = "🔄 正在拉取模型..."; }
  try {
    const r = await api("/api/ai/list-models", {
      method: "POST",
      body: JSON.stringify({ base_url, api_key, proxy_mode }),
    });
    if (!r.ok) {
      if (out) out.innerHTML = `<span class="badge b-bad">✕ ${escapeHtml(r.error || "拉取失败")}</span>`;
      toast(r.error || "拉取模型失败", "bad");
      return;
    }
    const list = r.models || [];
    if (dl) {
      dl.innerHTML = list.map(m => `<option value="${escapeHtml(m)}"></option>`).join("");
    }
    if (pills) {
      if (list.length) {
        pills.style.display = "flex";
        pills.innerHTML = `<span class="muted" style="align-self:center; font-size:11.5px;">推荐点选 (${list.length})：</span>` + list.slice(0, 6).map(m =>
          `<button type="button" class="pill" data-act="pick-ai-model" data-arg="${escapeHtml(m)}">${escapeHtml(m)}</button>`
        ).join("");
      } else {
        pills.style.display = "none";
        pills.innerHTML = "";
      }
    }
    if (out) out.innerHTML = `<span class="badge b-ok">✓ 已获取 ${list.length} 个模型</span>`;
    toast(r.message || `已拉取 ${list.length} 个可用模型`, "ok");
  } catch (e) {
    if (out) out.innerHTML = `<span class="badge b-bad">✕ ${escapeHtml(e.message)}</span>`;
    toast(e.message, "bad");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "🔄 拉取可用模型"; }
  }
}

function renderAiSmartFollowups() {
  const box = document.getElementById("aiSmartFollowups");
  if (!box) return;
  const rep = state.report || {};
  const codes = new Set((rep.issues || []).map(i => i.code));
  const det = detectClientKeyFromReport(rep);
  const clientName = det.raw || (CLIENT_PATCH_GUIDES[state.patchClient || ""] || {}).name || "我的代理软件";
  const items = [];
  if (codes.has("CLIENT_CONFIG_DRIFT") || codes.has("MISSING_BYPASS")) {
    items.push(`给我针对 ${clientName} 防止重启覆盖白名单的具体操作步骤`);
  }
  if (codes.has("PROXY_NODE_UNREACHABLE") || codes.has("ENDPOINT_UNSTABLE")) {
    items.push("怎么判断是代理节点本身不稳定，还是本机路由/DNS 导致的卡顿？");
  }
  if (codes.has("DEAD_ENV_PROXY") || codes.has("DEAD_DEV_TOOL_PROXY") || codes.has("CA_ENV_CONFLICT")) {
    items.push("如何配置一套不影响浏览器的 Git / pip / Node 终端代理方案？");
  }
  if (codes.has("TUN_AND_SYSPROXY_BOTH_ACTIVE") || codes.has("WATT_TOOLKIT_CONFLICT")) {
    items.push("系统代理和 TUN 虚拟网卡到底该留哪一个，打游戏和写代码分别怎么选？");
  }
  if (items.length < 3) {
    items.push("帮我按优先级总结今天最应该先做的 2 件事");
  }
  if (items.length < 3) {
    items.push("如何避免下次退出代理软件后再次出现电脑断网？");
  }
  box.style.display = "flex";
  box.innerHTML = '<span class="muted" style="font-size:11.5px;">💡 推荐一键追问：</span>' + items.slice(0, 3).map(q =>
    `<button type="button" class="pill" data-act="quick-followup" data-arg="${escapeHtml(encodeURIComponent(q))}">${escapeHtml(q)}</button>`
  ).join("");
}

function renderReadableMarkdown(el, mdText) {
  if (!el) return;
  const text = String(mdText || "");
  if (!text.trim()) {
    el.textContent = "";
    return;
  }
  const inlineFmt = raw => {
    let s = escapeHtml(raw);
    const codeSlots = [];
    s = s.replace(/`([^`]+)`/g, (_m, inner) => {
      const idx = codeSlots.length;
      codeSlots.push(`<code>${inner}</code>`);
      return `\u0000CODE${idx}\u0000`;
    });
    s = s.replace(/\*\*([\s\S]+?)\*\*/g, "<strong>$1</strong>");
    return s.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeSlots[Number(idx)] || "");
  };
  const lines = text.split(/\r?\n/);
  const out = [];
  let inList = false;
  let inCode = false;
  const closeList = () => { if (inList) { out.push("</ul>"); inList = false; } };

  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      closeList();
      if (!inCode) {
        out.push("<pre><code>");
        inCode = true;
      } else {
        out.push("</code></pre>");
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      out.push(escapeHtml(line) + "\n");
      continue;
    }
    const t = line.trim();
    if (!t) {
      closeList();
      continue;
    }
    if (t.startsWith("#### ")) {
      closeList();
      out.push(`<h4>${inlineFmt(t.slice(5))}</h4>`);
    } else if (t.startsWith("### ") || t.startsWith("## ")) {
      closeList();
      const headTxt = t.startsWith("### ") ? t.slice(4) : t.slice(3);
      out.push(`<h3>${inlineFmt(headTxt)}</h3>`);
    } else if (/^[-*]\s+/.test(t) || /^\d+\.\s+/.test(t)) {
      if (!inList) { out.push("<ul>"); inList = true; }
      const liBody = t.replace(/^(?:[-*]|\d+\.)\s+/, "");
      out.push(`<li>${inlineFmt(liBody)}</li>`);
    } else if (t.startsWith("> ")) {
      closeList();
      out.push(`<blockquote>${inlineFmt(t.slice(2))}</blockquote>`);
    } else {
      closeList();
      out.push(`<p>${inlineFmt(t)}</p>`);
    }
  }
  closeList();
  if (inCode) out.push("</code></pre>");
  el.innerHTML = out.join("");
  replayReveal(el);
}

function fillQuestion(txt) {
  const box = document.getElementById("aiQuestion");
  box.value = txt;
  box.focus();
}

function buildIssueQuestion(issue) {
  if (!issue) return "请帮我用大白话分析当前体检结果，并告诉我怎么处理？";
  const code = issue.code || "";
  const title = issue.title || "";
  const detail = issue.detail || "";
  if (code === "CLIENT_CONFIG_DRIFT") {
    return `体检提示「${title}」（${detail}），为什么软件重启后会覆盖我的系统设置？请教我怎么彻底配置好分流规则。`;
  }
  if (code === "TUN_AND_SYSPROXY_BOTH_ACTIVE") {
    return "我的代理软件同时开了系统代理和虚拟网卡，具体应该关掉哪一个、怎么保留最好用的设置？";
  }
  if (code === "HOSTS_OVERRIDE_CONFLICT") {
    return `体检发现本机 hosts 映射存在历史条目（${detail}），需要清理吗？会有什么影响？`;
  }
  if (code === "STALE_FAKE_IP_DNS") {
    return `没开虚拟网卡却解析出假 IP 地址（${detail}），怎么安全清理缓存恢复访问？`;
  }
  if (code.startsWith("ROUTE_MISMATCH_")) {
    return `「${title}」（${detail}），为什么它走错了网络路线？请告诉我怎么一步步改对。`;
  }
  return `体检发现问题「${title}」（${detail}），请用大白话告诉我原因和最安全的解决方法。`;
}

async function openAiWithQuestion(questionText) {
  const aiNav = document.querySelectorAll(".nav-btn")[3];
  switchTab("ai", aiNav);
  const qBox = document.getElementById("aiQuestion");
  if (qBox && questionText) {
    qBox.value = questionText;
  }

  const keyInput = document.getElementById("aiKey");
  const baseInput = document.getElementById("aiBaseUrl");
  const hasKey = Boolean(keyInput && keyInput.value.trim());
  const baseUrl = (baseInput && baseInput.value.trim()) || "";
  const isLocalOllama = baseUrl.includes("127.0.0.1") || baseUrl.includes("localhost");

  if (hasKey || isLocalOllama) {
    toast("已自动填入针对该问题的提问，正在使用你的 AI 接口问诊...");
    await runAiDiagnosis();
  } else {
    await runLocalFallback();
    if (keyInput) keyInput.focus();
    toast("已自动填入问题并完成本地先行分析；填入你的 API Key 后即可一键深度问诊");
  }
}

async function openAiForIssue(idx) {
  const issues = (state.report && state.report.issues) || [];
  const issue = issues[idx];
  await openAiWithQuestion(buildIssueQuestion(issue));
}

async function openAiFromHero() {
  const issues = (state.report && state.report.issues) || [];
  if (issues.length) {
    await openAiWithQuestion(buildIssueQuestion(issues[0]));
  } else {
    await openAiWithQuestion("当前体检结果正常，请用大白话帮我总结现在各软件的通道状态和日常使用建议。");
  }
}

async function openAiFromErrorMatch(encodedTitle) {
  const title = decodeURIComponent(encodedTitle || "");
  const errRaw = (document.getElementById("errMatcherInput").value || "").trim().slice(0, 120);
  const q = errRaw
    ? `我遇到了报错（${title}）：${errRaw}，请用大白话告诉我原因怎么修？`
    : `我遇到了常见问题「${title}」，怎么安全解决？`;
  await openAiWithQuestion(q);
}

function renderQuestionHistory() {
  const wrap = document.getElementById("questionMemoryWrap");
  const list = document.getElementById("questionMemoryPills");
  if (!wrap || !list) return;
  const items = state.question_history || [];
  if (!items.length) {
    wrap.style.display = "none";
    list.innerHTML = "";
    return;
  }
  wrap.style.display = "block";
  list.innerHTML = "";
  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pill pill-mem";
    btn.title = `${item.normalized_question}（已复用 ${item.use_count} 次）`;
    const labelSpan = document.createElement("span");
    labelSpan.textContent = item.use_count > 1 ? `${item.short_label} ×${item.use_count}` : item.short_label;
    const delSpan = document.createElement("span");
    delSpan.className = "pill-del";
    delSpan.textContent = "×";
    delSpan.title = "删除这条记忆";
    delSpan.onclick = ev => {
      ev.stopPropagation();
      deleteQuestionMemory(item.id);
    };
    btn.onclick = () => fillQuestion(item.normalized_question);
    btn.appendChild(labelSpan);
    btn.appendChild(delSpan);
    list.appendChild(btn);
  }
}

async function normalizeQuestionInput() {
  const box = document.getElementById("aiQuestion");
  const raw = box.value.trim();
  if (!raw) {
    toast("请先输入或填入你想问的问题");
    return;
  }
  try {
    const res = await api("/api/ai/questions/normalize", {
      method: "POST",
      body: JSON.stringify({ question: raw, save: true }),
    });
    if (res.normalized_question) box.value = res.normalized_question;
    if (res.questions) {
      state.question_history = res.questions;
      renderQuestionHistory();
    }
    toast(`已规范整理并记住为「${res.short_label}」`);
  } catch (e) { toast(e.message); }
}

async function deleteQuestionMemory(id) {
  try {
    const res = await api(`/api/ai/questions/${encodeURIComponent(id)}`, { method: "DELETE" });
    state.question_history = res.questions || [];
    renderQuestionHistory();
  } catch (e) { toast(e.message); }
}

async function clearQuestionHistory() {
  const ok = await uiConfirm({
    title: "清空历史提问记忆",
    badge: "记忆管理",
    tone: "warn",
    confirmText: "清空记忆",
    message: "确定清空所有历史提问记忆吗？（内置常见困惑快捷标签仍会保留）",
  });
  if (!ok) return;
  try {
    await api("/api/ai/questions", { method: "DELETE" });
    state.question_history = [];
    renderQuestionHistory();
    toast("已清空历史提问记忆");
  } catch (e) { toast(e.message); }
}

function clearAiChat(silent = false) {
  if (state.aiAbortCtrl) {
    try { state.aiAbortCtrl.abort(); } catch (_) {}
    state.aiAbortCtrl = null;
  }
  state.aiBusy = false;
  state.aiChatHistory = [];
  state.suggestedApp = null;
  const runBtn = document.getElementById("btnAiRun");
  if (runBtn) {
    runBtn.disabled = false;
    runBtn.textContent = state.screenshotDataUrl ? "📷 用我的 API Key 识别截图并诊断" : "用我的 API Key 开始 AI 诊断";
  }
  const hint = document.getElementById("aiFollowupHint");
  if (hint) hint.textContent = "已开启新话题（支持多轮追问，仅保留当前页面内存上下文，退出即清零）。";
  const out = document.getElementById("aiOutput");
  if (out) out.textContent = "点左边的按钮后，这里会直接给出通俗易懂的原因分析和操作步骤。";
  const tag = document.getElementById("aiModelTag");
  if (tag) tag.textContent = "等待诊断";
  const vm = document.getElementById("aiVisionMatches");
  if (vm) vm.innerHTML = "";
  const fixBtn = document.getElementById("btnAutoFixAi");
  if (fixBtn) fixBtn.style.display = "none";
  const applyBtn = document.getElementById("btnApplyAiApp");
  if (applyBtn) applyBtn.style.display = "none";
  const sf = document.getElementById("aiSmartFollowups");
  if (sf) { sf.style.display = "none"; sf.innerHTML = ""; }
  if (!silent) toast("已开启新 AI 问诊上下文");
}

async function runAiDiagnosis() {
  if (state.aiBusy) {
    toast("AI 正在生成中，请稍候或点「开启新话题」中断当前对话");
    return;
  }
  if (state.screenshotDataUrl) {
    await runScreenshotDiagnosis();
    return;
  }
  const base_url = document.getElementById("aiBaseUrl").value.trim();
  const model = document.getElementById("aiModel").value.trim();
  const api_key = document.getElementById("aiKey").value.trim();
  const proxy_mode = document.getElementById("aiProxyMode").value;
  const user_question = document.getElementById("aiQuestion").value.trim();
  if (api_key) safeStorageSet(sessionStorage, "wnd_api_key", api_key);
  else safeStorageRemove(sessionStorage, "wnd_api_key");

  const btn = document.getElementById("btnAiRun");
  const applyBtn = document.getElementById("btnApplyAiApp");
  const fixBtn = document.getElementById("btnAutoFixAi");
  const outEl = document.getElementById("aiOutput");
  const tagEl = document.getElementById("aiModelTag");
  const abortCtrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  state.aiAbortCtrl = abortCtrl;
  state.aiBusy = true;
  applyBtn.style.display = "none";
  fixBtn.style.display = "none";
  state.suggestedApp = null;
  btn.disabled = true;
  btn.textContent = "AI 流式思考中...";
  tagEl.textContent = `${model || "AI"} 输出中...`;
  outEl.textContent = "正在连接你选定的 AI 接口...";

  const finalizeResult = res => {
    if (abortCtrl && abortCtrl.signal.aborted) return;
    if (!res || !res.ok) {
      const errMsg = (res && res.error) || "AI 调用失败";
      toast(errMsg, "bad");
      tagEl.textContent = "调用失败";
      outEl.textContent = "错误: " + errMsg;
      return;
    }
    tagEl.textContent = res.model || model;
    renderReadableMarkdown(outEl, res.diagnosis_markdown || "");
    const asked = res.normalized_question || user_question || "请全面分析当前网络异常并给出建议。";
    state.aiChatHistory.push({ role: "user", content: asked });
    state.aiChatHistory.push({ role: "assistant", content: res.diagnosis_markdown || "" });
    if (state.aiChatHistory.length > 6) state.aiChatHistory = state.aiChatHistory.slice(-6);
    const hint = document.getElementById("aiFollowupHint");
    if (hint) hint.textContent = `已记忆前 ${Math.floor(state.aiChatHistory.length / 2)} 轮对话，可直接继续追问，或点右上角「开启新话题」。`;
    if (res.normalized_question) {
      document.getElementById("aiQuestion").value = "";
    }
    if (res.question_history) {
      state.question_history = res.question_history;
      renderQuestionHistory();
    }
    renderAutoFixButton(res.auto_fixes);
    renderAiSmartFollowups();
    if (res.suggested_app) {
      state.suggestedApp = res.suggested_app;
      applyBtn.textContent = `✨ 一键将 AI 推荐规则「${res.suggested_app.name}」加入适配中心`;
      applyBtn.style.display = "inline-flex";
    }
    toast("AI 诊断完成", "ok");
  };

  try {
    const reqHeaders = { "Content-Type": "application/json" };
    const csrf = getCsrfToken();
    if (csrf && csrf !== "__WND_CSRF_TOKEN__") reqHeaders["X-Wnd-Token"] = csrf;
    const reqBody = JSON.stringify({
      report: state.report,
      base_url,
      model,
      api_key,
      proxy_mode,
      user_question,
      history: state.aiChatHistory,
    });
    const fetchOpts = { method: "POST", headers: reqHeaders, body: reqBody };
    if (abortCtrl) fetchOpts.signal = abortCtrl.signal;
    const streamTimer = abortCtrl ? setTimeout(() => { try { abortCtrl.abort(); } catch (_) {} }, 90000) : null;
    let resp;
    try {
      resp = await fetch("/api/ai/diagnose-stream", fetchOpts);
    } catch (fetchErr) {
      if (streamTimer) clearTimeout(streamTimer);
      throw fetchErr;
    }
    const ctype = (resp.headers.get("content-type") || "").toLowerCase();
    if (resp.ok && resp.body && ctype.includes("text/event-stream")) {
      const reader = resp.body.getReader();
      const dec = new TextDecoder("utf-8");
      let buf = "";
      let liveText = "";
      let donePayload = null;
      let paintQueued = false;
      const scheduleLivePaint = () => {
        if (paintQueued) return;
        paintQueued = true;
        requestAnimationFrame(() => {
          paintQueued = false;
          if (state.aiAbortCtrl === abortCtrl) outEl.textContent = liveText;
        });
      };
      const consumeSseBlock = rawBlock => {
        if (!rawBlock || !rawBlock.trim()) return;
        let evName = "message";
        let evData = "";
        for (const ln of rawBlock.split("\n")) {
          if (ln.startsWith("event:")) evName = ln.slice(6).trim();
          else if (ln.startsWith("data:")) evData += ln.slice(5).trim();
        }
        if (!evData) return;
        let obj = null;
        try { obj = JSON.parse(evData); } catch (_) { return; }
        if (evName === "delta" && obj.text) {
          liveText += obj.text;
          scheduleLivePaint();
        } else if (evName === "error" || evName === "done") {
          donePayload = obj;
        }
      };
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) {
            buf += dec.decode();
            break;
          }
          buf += dec.decode(value, { stream: true });
          let sepIdx;
          while ((sepIdx = buf.indexOf("\n\n")) !== -1) {
            consumeSseBlock(buf.slice(0, sepIdx));
            buf = buf.slice(sepIdx + 2);
          }
        }
        if (buf.trim()) consumeSseBlock(buf);
      } finally {
        if (streamTimer) clearTimeout(streamTimer);
      }
      finalizeResult(donePayload || { ok: Boolean(liveText), model, diagnosis_markdown: liveText, error: liveText ? "" : "流式连接提前中断，请重试" });
      return;
    }
    if (streamTimer) clearTimeout(streamTimer);
    if (!resp.ok) {
      let errObj = {};
      try { errObj = await resp.json(); } catch (_) {}
      finalizeResult({ ok: false, error: errObj.error || `请求失败 (${resp.status})` });
      return;
    }
    const res = await api("/api/ai/diagnose", abortCtrl ? { method: "POST", body: reqBody, signal: abortCtrl.signal } : { method: "POST", body: reqBody });
    finalizeResult(res);
  } catch (e) {
    if (!e || e.name !== "AbortError") {
      const msg = (e && e.message) || "AI 调用异常";
      toast(msg, "bad");
      tagEl.textContent = "调用失败";
      outEl.textContent = "错误: " + msg;
    }
  } finally {
    if (state.aiAbortCtrl === abortCtrl) {
      state.aiAbortCtrl = null;
      state.aiBusy = false;
      btn.disabled = false;
      btn.textContent = state.screenshotDataUrl ? "📷 用我的 API Key 识别截图并诊断" : "用我的 API Key 开始 AI 诊断";
    }
  }
}

async function applyAiSuggestedApp() {
  if (!state.suggestedApp) return;
  const s = state.suggestedApp;
  const btn = document.getElementById("btnApplyAiApp");
  if (btn) btn.disabled = true;
  try {
    const res = await api("/api/apps", {
      method: "POST",
      body: JSON.stringify({
        name: s.name,
        category: "AI 推荐",
        enabled: true,
        required_bypass: s.required_bypass || [],
        endpoints: [{ name: s.name, url: s.url, expected_route: s.expected_route || "proxy" }],
      }),
    });
    state.apps = res.apps;
    state.suggestedApp = null;
    renderApps();
    if (btn) btn.style.display = "none";
    toast(`已采纳「${s.name}」并开启检测！`, "ok");
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderAutoFixButton(fixes) {
  const fixBtn = document.getElementById("btnAutoFixAi");
  if (!fixBtn) return;
  if (fixes && fixes.length) {
    fixBtn.textContent = `✨ 一键自动解决 (${fixes.length} 项安全修复)`;
    fixBtn.style.display = "inline-flex";
  } else {
    fixBtn.style.display = "none";
  }
}

async function runAutoFix() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const fixes = (state.report && state.report.auto_fixes) || [];
  const preview = fixes.map((f, i) => `${i + 1}. ${f.label}\n   (${f.target_summary || ""})`).join("\n");
  const ok = await uiConfirm({
    title: "一键自动执行安全修复",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并修复",
    message: `确定要自动执行以下安全修复吗？（修改前会自动在 backups/ 保留还原点）\n\n${preview || "按当前体检结果执行安全优化"}`,
  });
  if (!ok) return;
  capturePreRepairSnapshot(_issueCodesForActions(fixes.map(f => f.id)), "一键自动安全修复");
  state.repairBusy = true;
  try {
    const res = await api("/api/repair/auto-fix", {
      method: "POST",
      body: JSON.stringify({ report: state.report }),
    });
    if (res.backups) { state.backups = res.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(res, "已执行一键安全修复并自动备份");
    toast(res.message, tone);
    await runScan(false);
    // 如果当前停留在 AI 问诊页，顺便刷新一下本地大白话结论
    if (document.getElementById("tab-ai").classList.contains("active")) {
      await runLocalFallback();
    }
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function previewAiPayload() {
  try {
    const res = await api("/api/ai/preview-payload", {
      method: "POST",
      body: JSON.stringify({
        report: state.report,
        user_question: document.getElementById("aiQuestion").value.trim(),
      }),
    });
    const text = res.preview_text || "（暂无可发送数据）";
    const choice = await uiChoice({
      title: "即将发送给外部 AI 的脱敏数据预览",
      badge: "隐私透明 · 不含 API Key",
      tone: "ok",
      message: text,
      choices: [
        { value: "copy", label: "复制脱敏预览", className: "secondary" },
        { value: "close", label: "关闭预览", className: "", isCancel: true, isDefault: true },
      ],
    });
    if (choice === "copy") {
      await copyRawText(text, "已复制脱敏后的 AI 请求预览");
    }
  } catch (e) { toast(e.message, "bad"); }
}

async function runLocalFallback() {
  try {
    const res = await api("/api/ai/local-summary", {
      method: "POST",
      body: JSON.stringify({ report: state.report, user_question: document.getElementById("aiQuestion").value.trim() }),
    });
    document.getElementById("aiModelTag").textContent = "本地大白话分析";
    renderReadableMarkdown(document.getElementById("aiOutput"), res.diagnosis_markdown);
    if (res.normalized_question) {
      document.getElementById("aiQuestion").value = res.normalized_question;
    }
    if (res.question_history) {
      state.question_history = res.question_history;
      renderQuestionHistory();
    }
    renderAutoFixButton(res.auto_fixes);
    renderAiSmartFollowups();
  } catch (e) { toast(e.message); }
}

function testCustomPort(port) {
  document.getElementById("customPortInput").value = port;
  runScan(false);
}

function clearCustomPort() {
  const inp = document.getElementById("customPortInput");
  if (!inp) return;
  inp.value = "";
  runScan(false);
}

async function copyShareCard(btnEl = null) {
  try {
    const res = await api("/api/share-card", {
      method: "POST",
      body: JSON.stringify({ report: state.report }),
    });
    await copyRawText(res.text, "已复制纯文本求助卡，可直接粘贴到微信 / QQ 群！", btnEl);
  } catch (e) { toast(e.message); }
}

function clearScreenshot() {
  state.screenshotDataUrl = "";
  state.screenshotMeta = "";
  const fileEl = document.getElementById("errScreenshotFile");
  if (fileEl) fileEl.value = "";
  renderScreenshotBars();
  const mainBtn = document.getElementById("btnAiRun");
  if (mainBtn && !mainBtn.disabled) mainBtn.textContent = "用我的 API Key 开始 AI 诊断";
}

function renderScreenshotBars() {
  const bars = [document.getElementById("shotPreviewBar"), document.getElementById("aiShotPreviewBar")];
  const hasShot = Boolean(state.screenshotDataUrl);
  const mainBtn = document.getElementById("btnAiRun");
  if (mainBtn && !mainBtn.disabled) {
    mainBtn.textContent = hasShot ? "📷 用我的 API Key 识别截图并诊断" : "用我的 API Key 开始 AI 诊断";
  }
  for (const bar of bars) {
    if (!bar) continue;
    if (!hasShot) {
      bar.style.display = "none";
      bar.innerHTML = "";
      continue;
    }
    bar.style.display = "flex";
    bar.innerHTML = `
      <div class="shot-thumb-wrap">
        <img src="${state.screenshotDataUrl}" alt="报错截图预览" />
        <div>
          <strong>已载入报错截图</strong>
          <div class="muted">${escapeHtml(state.screenshotMeta || "将使用你的视觉 API Key 提取并定位原因")}</div>
        </div>
      </div>
      <div class="btn-group">
        <button type="button" class="small" data-act="run-shot-diag">✨ 用我的 API Key 识图定位</button>
        <button type="button" class="small secondary" data-act="clear-shot">清除截图</button>
      </div>
    `;
  }
}

function handleScreenshotFile(file) {
  if (!file) return;
  if (!/^image\/(png|jpeg|jpg|webp)$/i.test(file.type || "")) {
    toast("仅支持 PNG / JPG / WebP 格式截图");
    return;
  }
  const reader = new FileReader();
  reader.onerror = () => toast("本地读取截图文件失败，请重试");
  reader.onload = () => {
    const img = new Image();
    img.onload = () => {
      const maxEdge = 1280;
      let w = img.width;
      let h = img.height;
      if (Math.max(w, h) > maxEdge) {
        const ratio = maxEdge / Math.max(w, h);
        w = Math.round(w * ratio);
        h = Math.round(h * ratio);
      }
      const cvs = document.createElement("canvas");
      cvs.width = w;
      cvs.height = h;
      const ctx = cvs.getContext("2d");
      ctx.drawImage(img, 0, 0, w, h);
      const dataUrl = cvs.toDataURL("image/jpeg", 0.84);
      const kb = Math.round((dataUrl.length * 3) / 4 / 1024);
      state.screenshotDataUrl = dataUrl;
      state.screenshotMeta = `${w}×${h}px · 约 ${kb} KB（零落盘，仅发往你选择的接口）`;
      renderScreenshotBars();
      toast("已载入报错截图！点「用我的 API Key 识图定位」即可自动提取原因");
    };
    img.onerror = () => toast("图片读取失败，请重新截图或换一张图片");
    img.src = String(reader.result || "");
  };
  reader.readAsDataURL(file);
}

window.addEventListener("paste", ev => {
  const items = (ev.clipboardData && ev.clipboardData.items) || [];
  for (const item of items) {
    if (item.type && item.type.startsWith("image/")) {
      const f = item.getAsFile();
      if (f) {
        handleScreenshotFile(f);
        break;
      }
    }
  }
});

async function runScreenshotDiagnosis() {
  if (state.aiBusy) {
    toast("AI 正在分析中，请稍候...");
    return;
  }
  if (!state.screenshotDataUrl) {
    toast("请先上传或 Ctrl+V 粘贴一张报错截图");
    return;
  }
  const aiNav = document.querySelectorAll(".nav-btn")[3];
  switchTab("ai", aiNav);

  const keyInput = document.getElementById("aiKey");
  const baseInput = document.getElementById("aiBaseUrl");
  const base_url = (baseInput && baseInput.value.trim()) || "";
  const model = document.getElementById("aiModel").value.trim();
  const api_key = (keyInput && keyInput.value.trim()) || "";
  const proxy_mode = document.getElementById("aiProxyMode").value;
  const user_question = document.getElementById("aiQuestion").value.trim() || "请帮我从这张报错截图中提取错误原因并定位解决办法。";
  const isLocalOllama = base_url.includes("127.0.0.1") || base_url.includes("localhost");

  if (!api_key && !isLocalOllama) {
    if (keyInput) keyInput.focus();
    toast("截图已就绪！请先填写支持视觉识图的 API Key（如 OpenAI / OpenRouter / 硅基流动），再按回车或点击诊断按钮");
    return;
  }
  if (api_key) safeStorageSet(sessionStorage, "wnd_api_key", api_key);
  else safeStorageRemove(sessionStorage, "wnd_api_key");

  const btn = document.getElementById("btnAiRun");
  const shotBtns = Array.from(document.querySelectorAll('[data-act="run-shot-diag"]'));
  const applyBtn = document.getElementById("btnApplyAiApp");
  const fixBtn = document.getElementById("btnAutoFixAi");
  const visionMatchesBox = document.getElementById("aiVisionMatches");
  const tagEl = document.getElementById("aiModelTag");
  const outEl = document.getElementById("aiOutput");
  const abortCtrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  state.aiAbortCtrl = abortCtrl;
  state.aiBusy = true;
  applyBtn.style.display = "none";
  fixBtn.style.display = "none";
  if (visionMatchesBox) visionMatchesBox.innerHTML = "";
  state.suggestedApp = null;
  btn.disabled = true;
  shotBtns.forEach(b => { b.disabled = true; });
  btn.textContent = "正在用你的 API Key 识别截图...";
  if (tagEl) tagEl.textContent = `${model || "AI"} 识图中...`;
  if (outEl) outEl.textContent = "正在上传报错截图至你选定的视觉模型...";
  try {
    const reqOpts = {
      method: "POST",
      body: JSON.stringify({
        report: state.report,
        image_data_url: state.screenshotDataUrl,
        base_url,
        model,
        api_key,
        proxy_mode,
        user_question,
      }),
    };
    if (abortCtrl) reqOpts.signal = abortCtrl.signal;
    const res = await api("/api/ai/diagnose-image", reqOpts);
    if (abortCtrl && abortCtrl.signal.aborted) return;
    if (!res.ok) {
      toast(res.error, "bad");
      if (tagEl) tagEl.textContent = "识图失败";
      if (outEl) outEl.textContent = "错误: " + res.error;
      return;
    }
    if (tagEl) tagEl.textContent = `${res.model} · 视觉识图`;
    renderReadableMarkdown(outEl, res.diagnosis_markdown);
    if (res.normalized_question) {
      document.getElementById("aiQuestion").value = res.normalized_question;
    }
    if (res.question_history) {
      state.question_history = res.question_history;
      renderQuestionHistory();
    }
    renderAutoFixButton(res.auto_fixes);
    if (res.local_matches && res.local_matches.length && visionMatchesBox) {
      const actionMap = {
        clear_orphan: "ORPHAN_PROXY",
        sync_override: "MISSING_BYPASS",
        snippets: "DEAD_ENV_PROXY",
        clear_dead_env: "DEAD_ENV_PROXY",
      };
      visionMatchesBox.innerHTML = res.local_matches.map(m => {
        const actAttr = m.action_type === "deep_scan"
          ? 'data-act="deep-scan-overview"'
          : (m.target_tab === "ai"
            ? `data-act="open-ai-err" data-arg="${escapeHtml(encodeURIComponent(m.title || ""))}"`
            : (m.target_tab === "repair"
              ? `data-act="go-repair" data-arg="${escapeHtml(actionMap[m.action_type] || "")}"`
              : `data-act="switch-tab" data-arg="${escapeHtml(m.target_tab || "repair")}"`));
        return `
          <div class="issue-item">
            <div>
              <strong>从截图中识别出常见错误：${escapeHtml(m.title)}</strong>
              <div class="muted">${escapeHtml(m.suggestion)}</div>
            </div>
            <button type="button" class="small" ${actAttr}>${escapeHtml(m.action_label)}</button>
          </div>
        `;
      }).join("");
    }
    if (res.suggested_app) {
      state.suggestedApp = res.suggested_app;
      applyBtn.textContent = `✨ 一键将 AI 推荐规则「${res.suggested_app.name}」加入适配中心`;
      applyBtn.style.display = "inline-flex";
    }
    // 识图成功后自动释放内存中的 base64 截图，防止后续纯文字追问误重传旧图并长期占用内存
    clearScreenshot();
    toast("截图识别与原因定位完成！（已自动释放截图内存，可直接文字追问）", "ok");
  } catch (e) {
    if (!e || e.name !== "AbortError") {
      const msg = (e && e.message) || "识图异常";
      toast(msg, "bad");
      if (tagEl) tagEl.textContent = "识图失败";
      if (outEl) outEl.textContent = "错误: " + msg;
    }
  } finally {
    if (state.aiAbortCtrl === abortCtrl) {
      state.aiAbortCtrl = null;
      state.aiBusy = false;
      btn.disabled = false;
      shotBtns.forEach(b => { b.disabled = false; });
      btn.textContent = state.screenshotDataUrl ? "📷 用我的 API Key 识别截图并诊断" : "用我的 API Key 开始 AI 诊断";
    }
  }
}

async function runErrorMatch() {
  const txt = document.getElementById("errMatcherInput").value.trim();
  const box = document.getElementById("errMatcherResult");
  if (!txt) { toast("请先输入报错原文或描述你遇到的网络问题"); return; }
  try {
    const res = await api("/api/error-match", {
      method: "POST",
      body: JSON.stringify({ error_text: txt, report: state.report || undefined }),
    });
    if (!res.matched) {
      box.innerHTML = `<div class="muted">${escapeHtml(res.fallback_hint)}</div>`;
      return;
    }
    const parts = [];
    if (res.context_diagnosis) {
      const ctx = res.context_diagnosis;
      let ctxBtn = `<button type="button" class="small" data-act="go-repair" data-arg="${escapeHtml(ctx.action_arg || "")}">${escapeHtml(ctx.action_label || "去处理 →")}</button>`;
      if (ctx.action_type === "repoint_proxy" && ctx.action_arg) {
        ctxBtn = `<button type="button" class="small" data-act="repoint-proxy" data-arg="${escapeHtml(ctx.action_arg)}">${escapeHtml(ctx.action_label)}</button>`;
      } else if (ctx.action_type === "deep_scan") {
        ctxBtn = `<button type="button" class="small" data-act="run-scan" data-arg="1">${escapeHtml(ctx.action_label)}</button>`;
      } else if (ctx.target_tab === "apps") {
        ctxBtn = `<button type="button" class="small" data-act="switch-tab" data-arg="apps">${escapeHtml(ctx.action_label)}</button>`;
      }
      parts.push(`
        <div class="issue-item" style="border-left-color:var(--ok); border-width:1.5px; border-left-width:4px;">
          <div style="min-width:0; flex:1;">
            <span class="badge b-ok" style="margin-bottom:4px;">✨ ${escapeHtml(ctx.badge || "已结合本机体检定位")}</span>
            <div><strong>${escapeHtml(ctx.title)}</strong></div>
            <div class="muted" style="margin-top:2px;">${escapeHtml(ctx.detail)}</div>
          </div>
          ${ctxBtn}
        </div>
      `);
    }
    for (const m of (res.matches || [])) {
      const actionMap = {
        clear_orphan: "ORPHAN_PROXY",
        sync_override: "MISSING_BYPASS",
        snippets: "DEAD_ENV_PROXY",
        clear_dead_env: "DEAD_ENV_PROXY",
      };
      const actAttr = m.action_type === "deep_scan"
        ? 'data-act="run-scan" data-arg="1"'
        : (m.target_tab === "ai"
          ? `data-act="open-ai-err" data-arg="${escapeHtml(encodeURIComponent(m.title || ""))}"`
          : (m.target_tab === "repair"
            ? `data-act="go-repair" data-arg="${escapeHtml(actionMap[m.action_type] || "")}"`
            : `data-act="switch-tab" data-arg="${escapeHtml(m.target_tab || "overview")}"`));
      parts.push(`
        <div class="issue-item">
          <div>
            <strong>命中：${escapeHtml(m.title)}</strong>
            <div class="muted">${escapeHtml(m.cause)}</div>
            <div class="muted" style="margin-top:2px;">建议：${escapeHtml(m.suggestion)}</div>
          </div>
          <button type="button" class="small" ${actAttr}>${escapeHtml(m.action_label)}</button>
        </div>
      `);
    }
    box.innerHTML = parts.join("");
  } catch (e) { toast(e.message); }
}

async function exportReport() {
  try {
    const headers = { "Content-Type": "application/json" };
    const csrf = getCsrfToken();
    if (csrf && csrf !== "__WND_CSRF_TOKEN__") {
      headers["X-Wnd-Token"] = csrf;
    }
    const resp = await fetch("/api/export.txt", {
      method: "POST",
      headers,
      body: JSON.stringify({ report: state.report }),
    });
    if (!resp.ok) throw new Error("导出体检单失败");
    const blob = await resp.blob();
    triggerBlobDownload(blob, "netcompass-report.txt");
    toast("已导出体检单（顶部含大白话精简版，下方附专业详细版）");
  } catch (e) {
    toast(e.message);
  }
}

async function makeDesktopShortcut() {
  try {
    const res = await api("/api/desktop-shortcut", { method: "POST", body: JSON.stringify({}) });
    toast(res.message);
  } catch (e) { toast(e.message); }
}

function renderSentinelState(s) {
  state.sentinelEnabled = Boolean(s && s.enabled);
  const btn = document.getElementById("btnSentinelToggle");
  const badge = document.getElementById("sentinelStatusBadge");
  if (!btn || !badge) return;
  btn.textContent = state.sentinelEnabled ? "关闭后台哨兵提醒" : "开启后台哨兵提醒";
  badge.textContent = state.sentinelEnabled
    ? (s.alert_active ? "预警：发现孤儿代理!" : "哨兵巡检中 (30s)")
    : "哨兵未开启";
  badge.className = `badge ${state.sentinelEnabled ? (s.alert_active ? "b-bad" : "b-ok") : "b-mono"}`;
}

async function toggleSentinel() {
  try {
    const res = await api("/api/sentinel/toggle", {
      method: "POST",
      body: JSON.stringify({ enabled: !state.sentinelEnabled }),
    });
    renderSentinelState(res);
    toast(res.enabled ? "已开启后台孤儿代理哨兵（每 30 秒只读巡检一次）" : "已关闭后台哨兵");
  } catch (e) { toast(e.message); }
}

function handleAppDropFiles(files) {
  if (!files || !files.length) return;
  const names = Array.from(files).map(f => String((f && f.name) || "").trim()).filter(Boolean);
  const fileName = names[0] || "";
  const inputEl = document.getElementById("appDropFileInput");
  if (inputEl) inputEl.value = "";
  if (!fileName) {
    toast("未能读取到文件名，请直接输入软件名称");
    return;
  }
  state._extraDroppedNames = names.slice(1, 8);
  const qEl = document.getElementById("appQuickQueryInput");
  if (qEl) qEl.value = fileName;
  runAppRecognize(fileName, true);
}

function initAppDropZone() {
  const dz = document.getElementById("appDropZone");
  if (!dz) return;
  ["dragenter", "dragover"].forEach(ev => {
    dz.addEventListener(ev, e => {
      e.preventDefault();
      e.stopPropagation();
      dz.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach(ev => {
    dz.addEventListener(ev, e => {
      e.preventDefault();
      e.stopPropagation();
      dz.classList.remove("dragover");
    });
  });
  dz.addEventListener("drop", e => {
    const dt = e.dataTransfer;
    if (dt && dt.files && dt.files.length) {
      handleAppDropFiles(dt.files);
      return;
    }
    const text = dt ? (dt.getData("text/plain") || "").trim() : "";
    if (text) {
      const qEl = document.getElementById("appQuickQueryInput");
      if (qEl) qEl.value = text;
      runAppRecognize(text);
    }
  });
}

async function runAppRecognize(presetQuery, keepExtras = false) {
  const input = document.getElementById("appQuickQueryInput");
  const rawName = typeof presetQuery === "string" ? presetQuery : (input ? input.value.trim() : "");
  if (typeof presetQuery === "string" && input) {
    input.value = presetQuery;
  }
  if (!keepExtras) {
    state._extraDroppedNames = [];
  }
  const box = document.getElementById("appRecognizeResult");
  if (!rawName) {
    toast("请先拖入快捷方式图标或输入软件名称");
    return;
  }
  try {
    const res = await api("/api/apps/recognize", {
      method: "POST",
      body: JSON.stringify({ name: rawName }),
    });
    state.recognizedMatches = res.matches || [];
    if (!box) return;
    const extraList = state._extraDroppedNames || [];
    const extraHtml = extraList.length
      ? `<div class="preset-pills" style="margin-top:8px;"><span class="muted" style="align-self:center;">同时拖入（点一下切换识别）：</span>${extraList.map(n => `<button type="button" class="pill" data-act="recognize-app" data-arg="${escapeHtml(n)}" data-arg2="keep">${escapeHtml(n)}</button>`).join("")}</div>`
      : "";
    if (!res.matched) {
      cancelEditCustomApp(true);
      const draft = res.fallback_draft || {};
      document.getElementById("newAppName").value = draft.name || res.query || "";
      document.getElementById("newAppCat").value = draft.category || "自定义";
      document.getElementById("newAppRoute").value = draft.expected_route || "proxy";
      document.getElementById("newAppUrl").value = "";
      document.getElementById("newAppBypass").value = "";
      const guideEl = document.getElementById("urlExtractGuideDetails");
      if (guideEl) guideEl.open = true;
      box.innerHTML = `
        <div class="issue-item">
          <div>
            <strong>已提取软件名：${escapeHtml(res.query)}</strong>
            <div class="muted">${escapeHtml(draft.note || "未命中内置精选模板，可使用 AI 查官网或下方日志粘贴提取网址。")}</div>
          </div>
          <div class="btn-group">
            <button type="button" class="small secondary" data-act="ai-lookup-app">🤖 AI 查官网</button>
            <button type="button" class="small secondary" data-act="focus-target" data-arg="newAppUrl">去填网址 ↓</button>
          </div>
        </div>
        ${extraHtml}
      `;
      return;
    }
    box.innerHTML = state.recognizedMatches.map((m, idx) => {
      const eps = (m.endpoints || [])
        .map(ep => `${ep.name} (${ep.expected_route === "direct" ? "直连" : (ep.expected_route === "proxy" ? "代理" : "不限")})`)
        .join(" · ");
      const confLabel = m.confidence === "exact" ? "精确匹配" : "关联匹配";
      return `
        <div class="issue-item">
          <div style="min-width:0; flex:1;">
            <div>
              <strong>${escapeHtml(m.name)}</strong>
              <span class="badge b-mono">${escapeHtml(m.category)}</span>
              <span class="badge b-ok">${escapeHtml(confLabel)}</span>
            </div>
            <div class="muted">${escapeHtml(m.description || "")}</div>
            ${eps ? `<div class="muted" style="font-size:11.5px; margin-top:2px;">预设探测节点：${escapeHtml(eps)}</div>` : ""}
          </div>
          <div class="btn-group">
            <button type="button" class="small" data-act="apply-recognized-app" data-arg="${idx}">✨ 一键加入并开启</button>
            <button type="button" class="small secondary" data-act="fill-recognized-app" data-arg="${idx}">填入表单微调</button>
          </div>
        </div>
      `;
    }).join("") + extraHtml;
  } catch (e) { toast(e.message); }
}

function fillCustomAppFormFromMatch(idx) {
  const m = (state.recognizedMatches || [])[idx];
  if (!m) return;
  cancelEditCustomApp(true);
  const firstEp = (m.endpoints && m.endpoints[0]) || {};
  document.getElementById("newAppName").value = m.name || "";
  document.getElementById("newAppCat").value = m.category || "自定义";
  document.getElementById("newAppUrl").value = firstEp.url || "";
  document.getElementById("newAppRoute").value = firstEp.expected_route || "proxy";
  document.getElementById("newAppBypass").value = (m.required_bypass || []).join(", ");
  toast(`已将「${m.name}」填入左下角表单，可继续修改后保存`);
  document.getElementById("newAppUrl").focus();
}

async function applyRecognizedCatalogApp(idx) {
  const m = (state.recognizedMatches || [])[idx];
  if (!m) return;
  try {
    const res = await api("/api/apps", {
      method: "POST",
      body: JSON.stringify({
        name: m.name,
        category: m.category,
        description: m.description || "",
        enabled: true,
        required_bypass: m.required_bypass || [],
        forbidden_bypass: m.forbidden_bypass || [],
        endpoints: m.endpoints || [],
      }),
    });
    state.apps = res.apps || [];
    renderApps();
    toast(`已识别归类并添加「${m.name}」，正在本页立即单软即测...`, "ok");
    if (res.app && res.app.id) {
      await testSingleApp(res.app.id);
    }
  } catch (e) { toast(e.message); }
}

function applyExtractedMainUrl(url) {
  const el = document.getElementById("newAppUrl");
  if (el) {
    el.value = url;
    el.focus();
  }
  toast(`已填入测试网址：${url}`);
}

function appendExtractedBypass(host) {
  const el = document.getElementById("newAppBypass");
  if (!el) return;
  const parts = el.value.split(",").map(s => s.trim()).filter(Boolean);
  if (!parts.includes(host)) parts.push(host);
  el.value = parts.join(", ");
  toast(`已添加直连加速域名：${host}`);
}

async function runExtractAppUrls() {
  const rawEl = document.getElementById("rawLogExtractInput");
  const box = document.getElementById("urlExtractCandidates");
  const rawText = rawEl ? rawEl.value.trim() : "";
  if (!rawText) {
    toast("请先在输入框粘贴代理连接日志、报错原文或网页片段");
    return;
  }
  try {
    const res = await api("/api/apps/extract-urls", {
      method: "POST",
      body: JSON.stringify({ text: rawText }),
    });
    if (!box) return;
    const cands = res.candidates || [];
    if (!cands.length) {
      box.innerHTML = '<div class="muted">未识别到有效公网域名（已自动过滤 127.0.0.1 / 局域网 IP 与本地文件名）。</div>';
      return;
    }
    box.innerHTML = cands.map(c => {
      const roleBadge = c.suggested_role === "bypass"
        ? '<span class="badge b-ok">疑为 CDN/国内直连</span>'
        : '<span class="badge b-mono">主连接候选</span>';
      return `
        <div class="issue-item">
          <div style="min-width:0; flex:1;">
            <strong>${escapeHtml(c.host)}</strong> ${roleBadge}
            <div class="muted" style="font-size:11.5px;">${escapeHtml(c.url)}</div>
          </div>
          <div class="btn-group">
            <button type="button" class="small" data-act="apply-extracted-url" data-arg="${escapeHtml(c.url)}">填入测试网址</button>
            <button type="button" class="small secondary" data-act="append-extracted-bypass" data-arg="${escapeHtml(c.host)}">+ 直连域名</button>
          </div>
        </div>
      `;
    }).join("");
    if (res.bypass_suggestion && !document.getElementById("newAppBypass").value.trim()) {
      document.getElementById("newAppBypass").value = res.bypass_suggestion;
    }
  } catch (e) { toast(e.message); }
}

function openBrowserSearchForApp() {
  const name = (document.getElementById("newAppName") && document.getElementById("newAppName").value.trim()) || "";
  if (!name) {
    toast("请先输入软件或网站名称");
    return;
  }
  const url = `https://www.bing.com/search?q=${encodeURIComponent(name + " official website")}`;
  window.open(url, "_blank", "noopener,noreferrer");
}

async function runAiLookupForApp(triggerBtn = null) {
  const appName = (document.getElementById("newAppName") && document.getElementById("newAppName").value.trim()) || "";
  const banner = document.getElementById("aiLookupDraftBanner");
  if (!appName) {
    toast("请先填写软件或网站名称（例如 Raycast / Notion / Docker）");
    document.getElementById("newAppName").focus();
    return;
  }
  const baseUrl = (document.getElementById("aiBaseUrl") && document.getElementById("aiBaseUrl").value.trim()) || "";
  const model = (document.getElementById("aiModel") && document.getElementById("aiModel").value.trim()) || "";
  const keyInput = document.getElementById("aiKey");
  let apiKey = (keyInput && keyInput.value.trim()) || "";
  if (!apiKey) {
    try {
      const cached = (sessionStorage.getItem("wnd_api_key") || "").trim();
      if (cached) {
        apiKey = cached;
        if (keyInput) keyInput.value = cached;
      }
    } catch (_) {}
  }
  const proxyMode = (document.getElementById("aiProxyMode") && document.getElementById("aiProxyMode").value) || "auto";
  const isOllama = baseUrl.includes("127.0.0.1") || baseUrl.includes("localhost");

  if (!apiKey && !isOllama) {
    if (banner) {
      banner.style.display = "block";
      banner.innerHTML = `
        <div class="issue-item">
          <div>
            <strong>还未填入 API Key</strong>
            <div class="muted">请先到第 4 页填入你自己的 API Key，或展开下方“日志粘贴一键抽域名”/点“去浏览器搜官网”手动获取。</div>
          </div>
          <button type="button" class="small secondary" data-act="switch-tab" data-arg="ai">去第 4 页填 Key →</button>
        </div>
      `;
    }
    toast("请先在第 4 页填写 API Key，或用下方本地日志提取工具");
    return;
  }

  const btn = document.getElementById("btnAiLookupApp");
  const extraBtn = (triggerBtn && triggerBtn !== btn) ? triggerBtn : null;
  const origExtra = extraBtn ? extraBtn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "🤖 AI 查询网址中..."; }
  if (extraBtn) { extraBtn.disabled = true; extraBtn.textContent = "🤖 查询中..."; }
  try {
    const res = await api("/api/apps/ai-lookup", {
      method: "POST",
      body: JSON.stringify({
        app_name: appName,
        base_url: baseUrl,
        model,
        api_key: apiKey,
        proxy_mode: proxyMode,
      }),
    });
    if (!res.ok) {
      toast(res.error || "AI 查询失败");
      if (banner) {
        banner.style.display = "block";
        banner.innerHTML = `<div class="issue-item critical"><div><strong>AI 查询失败</strong><div class="muted">${escapeHtml(res.error || "未知错误")}</div></div></div>`;
        flashSection(banner);
      }
      return;
    }
    const d = res.draft || {};
    if (d.name) document.getElementById("newAppName").value = d.name;
    if (d.category) document.getElementById("newAppCat").value = d.category;
    if (d.url) document.getElementById("newAppUrl").value = d.url;
    if (d.expected_route) document.getElementById("newAppRoute").value = d.expected_route;
    document.getElementById("newAppBypass").value = (d.required_bypass || []).join(", ");
    if (banner) {
      banner.style.display = "block";
      banner.innerHTML = `
        <div class="issue-item" style="border-left-color:var(--ok);">
          <div>
            <strong>✅ AI (${escapeHtml(res.model || model)}) 已生成预填草稿（尚未保存）</strong>
            <div class="muted">${escapeHtml(d.reason || "请核对下方测试网址无误后，再点击「保存并开启测试」。")}</div>
          </div>
        </div>
      `;
      flashSection(banner);
    }
    const urlInput = document.getElementById("newAppUrl");
    if (urlInput) urlInput.focus();
    toast("AI 已将推荐网址填入表单，请核对后点击「保存并开启测试」", "ok");
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "🤖 用我的 AI 查官网与域名（填表预览）"; }
    if (extraBtn) { extraBtn.disabled = false; extraBtn.textContent = origExtra; }
  }
}

async function flushDnsNow() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  capturePreRepairSnapshot(["STALE_FAKE_IP_DNS"], "刷新本地 DNS 缓存");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/flush-dns", { method: "POST", body: JSON.stringify({}) });
    const tone = applyRepairOutcomeMeta(r, r.message || "系统 DNS 缓存已刷新");
    toast(r.message || "系统 DNS 缓存已刷新", tone);
    await runScan(false);
    const guide = renderRepairGuideBanner(state.report);
    if (guide) setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function applyIntranetBypass() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "追加校园网 / 内网直连白名单",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并追加",
    message: "确定将常见校园网 / 内网 / 局域网段写入系统代理直连白名单（含自动备份）吗？",
  });
  if (!ok) return;
  capturePreRepairSnapshot([], "追加校园网/内网直连规则");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/apply-intranet-bypass", { method: "POST", body: JSON.stringify({}) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(
      r,
      `已追加 ${Array.isArray(r.added) ? r.added.length : 0} 条校园网/内网直连规则`,
    );
    toast(r.message || state.lastRepairNote || "校园网/内网直连白名单已处理", tone);
    await runScan(false);
    const guide = renderRepairGuideBanner(state.report);
    if (guide) setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function exportAppsBundle() {
  try {
    const r = await api("/api/apps/export");
    const payload = JSON.stringify(r, null, 2);
    const blob = new Blob([payload], { type: "application/json;charset=utf-8" });
    triggerBlobDownload(blob, `netcompass-apps-${new Date().toISOString().slice(0, 10)}.json`);
    toast(`已导出自定义规则包（${Array.isArray(r.custom_apps) ? r.custom_apps.length : 0} 条自定义规则）`);
  } catch (e) { toast(e.message); }
}

async function importAppsBundle(file) {
  const input = document.getElementById("importAppsFile");
  if (!file) return;
  try {
    const text = await file.text();
    const bundle = JSON.parse(text);
    const r = await api("/api/apps/import", {
      method: "POST",
      body: JSON.stringify(bundle),
    });
    if (Array.isArray(r.apps)) state.apps = r.apps;
    renderApps();
    toast(`导入完成：新增/更新 ${r.imported_custom || 0} 条自定义规则`);
    await runScan(false);
  } catch (e) {
    toast(`导入规则失败：${e.message}`);
  } finally {
    if (input) input.value = "";
  }
}

async function wipeAllLocalData() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "彻底重置并清空本机全部数据",
    badge: "高危不可逆操作",
    tone: "bad",
    danger: true,
    confirmText: "确认彻底清空",
    message: "确定彻底清空本机所有操作日志、代理备份、提问记忆、自定义软件规则与端口配置吗？\n\n此操作不可撤销。",
  });
  if (!ok) return;
  state.repairBusy = true;
  try {
    const r = await api("/api/security/wipe-all", {
      method: "POST",
      body: JSON.stringify({ confirm: true }),
    });
    if (Array.isArray(r.apps)) state.apps = r.apps;
    if (Array.isArray(r.backups)) state.backups = r.backups;
    state.question_history = [];
    state.recognizedMatches = [];
    state._extraDroppedNames = [];
    state.lastRepairNote = "";
    state.scopedBatScript = "";
    state.prevEpMap = {};
    state.scanHistory = [];
    state.epFilterMode = "all";
    state.epFilterQuery = "";
    state.patchClientManual = false;
    state.preRepairSnapshot = null;
    cancelEditCustomApp(true);
    safeStorageRemove(sessionStorage, "wnd_api_key");
    safeStorageRemove(sessionStorage, "wnd_prev_scan");
    safeStorageRemove(sessionStorage, "wnd_prev_endpoints");
    const keyEl = document.getElementById("aiKey");
    if (keyEl) keyEl.value = "";
    const qEl = document.getElementById("aiQuestion");
    if (qEl) qEl.value = "";
    clearAiChat(true);
    if (typeof clearScreenshot === "function") clearScreenshot();
    ["errMatcherInput", "procTraceInput", "appQuickQueryInput", "rawLogExtractInput", "epFilterInput", "customBypassInput"].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    document.querySelectorAll('#epFilterBar [data-act="filter-ep"]').forEach(btn => {
      btn.classList.toggle("active", btn.dataset.arg === "all");
    });
    const histStrip = document.getElementById("scanHistoryStrip");
    if (histStrip) { histStrip.style.display = "none"; histStrip.innerHTML = ""; }
    ["aiSmartFollowups", "aiModelQuickPills", "overviewOutcomeBanner", "repairOutcomeBanner", "discoveredPortsBar", "repointProxyCardBar"].forEach(id => {
      const el = document.getElementById(id);
      if (el) { el.style.display = "none"; el.innerHTML = ""; }
    });
    const dlModels = document.getElementById("aiModelSuggestions");
    if (dlModels) dlModels.innerHTML = "";
    ["errMatcherResult", "procTraceResult", "appRecognizeResult", "singleAppTestOut", "urlExtractCandidates", "repairDiffBox", "scopedLauncherBox", "scanDeltaBadge", "aiConnTestResult"].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.innerHTML = "";
        el.classList.remove("open");
      }
    });
    const draftBanner = document.getElementById("aiLookupDraftBanner");
    if (draftBanner) {
      draftBanner.style.display = "none";
      draftBanner.innerHTML = "";
    }
    renderApps();
    renderBackups();
    renderQuestionHistory();
    await refreshAuditLogs();
    toast(r.message || "本机所有记录、备份、规则与端口配置已彻底清空");
    await runScan(false);
  } catch (e) {
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function traceProcessRoute() {
  const input = document.getElementById("procTraceInput");
  const out = document.getElementById("procTraceResult");
  const pname = (input && input.value || "").trim();
  if (!pname) { toast("请先输入进程名（如 steam / git / node / python）"); return; }
  const port = state.report && state.report.wininet && state.report.wininet.port_alive
    ? state.report.wininet.proxy_port
    : "";
  const qs = port ? `&port=${encodeURIComponent(port)}` : "";
  try {
    if (out) out.innerHTML = `<span class="scan-skeleton" style="width:240px;"></span>`;
    const r = await api(`/api/diagnostics/process-route?name=${encodeURIComponent(pname)}${qs}`);
    if (!out) return;
    if (!r.ok) {
      out.innerHTML = `<div class="issue-item critical"><div><strong>追踪失败</strong><div class="muted">${escapeHtml(r.error || "未知错误")}</div></div></div>`;
      return;
    }
    const badgeCls = r.via_proxy_count > 0 ? "b-ok" : (r.direct_remote_count > 0 ? "b-warn" : "b-mono");
    const samples = (r.remote_samples && r.remote_samples.length)
      ? ` · 外连样本: ${r.remote_samples.join(", ")}`
      : "";
    out.innerHTML = `
      <div class="issue-item">
        <div style="min-width:0; flex:1;">
          <span class="badge ${badgeCls}" style="margin-bottom:4px;">代理连接 ${r.via_proxy_count} · 直连外网 ${r.direct_remote_count}</span>
          <div><strong>${escapeHtml(r.verdict)}</strong></div>
          <div class="muted">目标进程: ${escapeHtml(r.process)}${escapeHtml(samples)}</div>
        </div>
      </div>
    `;
  } catch (e) {
    if (out) out.innerHTML = `<div class="issue-item critical"><div><strong>追踪报错</strong><div class="muted">${escapeHtml(e.message)}</div></div></div>`;
    toast(e.message);
  }
}

async function previewRepairDiff() {
  const box = document.getElementById("repairDiffBox");
  const checked = Array.from(document.querySelectorAll(".repair-plan-chk:checked")).map(el => el.value);
  if (!checked.length) {
    toast("请先勾选至少一项修复内容后再预览 Diff");
    return;
  }
  try {
    const r = await api("/api/repair/preview-diff", {
      method: "POST",
      body: JSON.stringify({ actions: checked, report: state.report || undefined }),
    });
    if (!box) return;
    box.classList.add("open");
    if (!r.diffs || !r.diffs.length) {
      box.textContent = "当前所选项均已符合最佳状态，无需修改任何注册表或环境变量键值。";
      return;
    }
    box.innerHTML = `<strong>${escapeHtml(r.summary || "修改对比预演")}</strong>` + r.diffs.map(d => {
      const addTxt = (d.added && d.added.length) ? `\n  + 新增直连: ${d.added.join(", ")}` : "";
      const remTxt = (d.removed && d.removed.length) ? `\n  - 移除误伤: ${d.removed.join(", ")}` : "";
      return `<div style="margin-top:6px; padding-top:6px; border-top:1px dashed var(--border);">
        <strong>${escapeHtml(d.target)}</strong>
        <div class="muted" style="white-space:pre-wrap;">  原值: ${escapeHtml(d.before)}\n  拟改: ${escapeHtml(d.after)}${escapeHtml(addTxt + remTxt)}</div>
      </div>`;
    }).join("");
  } catch (e) { toast(e.message); }
}

async function generateScopedLauncherCmd(silent = false) {
  const input = document.getElementById("scopedTargetInput");
  const protoEl = document.getElementById("scopedProtoSelect");
  const box = document.getElementById("scopedLauncherBox");
  const srv = (state.report && state.report.wininet && state.report.wininet.proxy_server) || "127.0.0.1:7890";
  const protocol = (protoEl && protoEl.value) || "http";
  try {
    const r = await api("/api/repair/scoped-launcher", {
      method: "POST",
      body: JSON.stringify({ proxy_server: srv, target_cmd: (input && input.value) || "", protocol }),
    });
    state.scopedBatScript = r.bat_script || "";
    if (box) {
      box.textContent = `# PowerShell 单进程代理 [${r.protocol}]（关掉终端即自动清理，不动全局设置）\n${r.ps_command}\n\n# 也可直接点右侧「下载 .bat 启动器」：\n${r.bat_script}`;
    }
    if (!silent) toast("已生成单进程沙盒代理启动指令");
    return r;
  } catch (e) {
    toast(e.message);
    return null;
  }
}

async function downloadScopedBat() {
  const res = await generateScopedLauncherCmd(true);
  if (!res || !state.scopedBatScript) return;
  const blob = new Blob([state.scopedBatScript], { type: "text/plain;charset=utf-8" });
  triggerBlobDownload(blob, "netcompass-scoped-proxy.bat");
  toast("已下载 netcompass-scoped-proxy.bat");
}

async function copyGitHubIssueMd(btnEl = null) {
  try {
    const r = await api("/api/issue-markdown", {
      method: "POST",
      body: JSON.stringify({ report: state.report || undefined }),
    });
    await copyRawText(r.markdown || "", "已复制 GitHub Issue 匿名排障 Markdown 摘要", btnEl);
  } catch (e) { toast(e.message); }
}

async function testSingleApp(appId) {
  const out = document.getElementById("singleAppTestOut");
  if (!appId) return;
  try {
    if (out) out.innerHTML = `<span class="scan-skeleton" style="width:260px;"></span>`;
    const r = await api(`/api/diagnostics/single?app_id=${encodeURIComponent(appId)}`);
    if (!out) return;
    const eps = r.endpoints || [];
    let hasBad = false;
    let hasWarn = false;
    const epHtml = eps.map(ep => {
      const c = plainConclusion(ep);
      if (c.badge === "b-bad") hasBad = true;
      else if (c.badge === "b-warn") hasWarn = true;
      return `<div class="muted" style="margin-top:4px;"><span class="badge ${c.badge}">${escapeHtml(c.label)}</span> <strong>${escapeHtml(ep.name)}</strong> (${escapeHtml(plainRouteText(ep.effective_route))}) — ${escapeHtml(c.desc)}</div>`;
    }).join("");
    const borderCol = hasBad ? "var(--bad)" : (hasWarn ? "var(--warn)" : "var(--ok)");
    out.innerHTML = `
      <div class="issue-item" style="border-left-color:${borderCol};">
        <div style="min-width:0; flex:1;">
          <strong>⚡ 单项即测结果：${escapeHtml((r.app && r.app.name) || appId)}</strong>
          ${epHtml || '<div class="muted">无待探测端点</div>'}
        </div>
      </div>
    `;
    toast(`已完成「${(r.app && r.app.name) || appId}」即测`);
  } catch (e) {
    if (out) out.innerHTML = `<div class="issue-item critical"><div><strong>单测失败</strong><div class="muted">${escapeHtml(e.message)}</div></div></div>`;
    toast(e.message);
  }
}

async function clearCaEnvNow() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "清理失效 TLS / CA 证书变量",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并清理",
    message: "确定先自动备份，再清除指向不存在文件路径的 TLS / CA 证书环境变量吗？",
  });
  if (!ok) return;
  capturePreRepairSnapshot(["CA_ENV_CONFLICT"], "清理失效 CA 证书变量");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/clear-ca-env", { method: "POST", body: JSON.stringify({}) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(r, r.message || "CA 环境变量清理完成");
    toast(r.message || "CA 环境变量清理完成", tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

async function clearDevToolNow() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const ok = await uiConfirm({
    title: "清理 Git / npm 死端口代理",
    badge: "改前自动备份",
    tone: "warn",
    confirmText: "备份并清理",
    message: "确定先自动备份，再移除确认失效的全局 Git / ~/.npmrc 死端口代理配置吗？",
  });
  if (!ok) return;
  capturePreRepairSnapshot(["DEAD_DEV_TOOL_PROXY"], "清理 Git/npm 死代理");
  state.repairBusy = true;
  try {
    const r = await api("/api/repair/clear-dev-tool", { method: "POST", body: JSON.stringify({}) });
    if (r.backups) { state.backups = r.backups; renderBackups(); }
    const tone = applyRepairOutcomeMeta(r, r.message || "Git / npm 死代理清理完成");
    toast(r.message || "Git / npm 死代理清理完成", tone);
    await runScan(false);
  } catch (e) {
    state.preRepairSnapshot = null;
    toast(e.message);
  } finally {
    state.repairBusy = false;
  }
}

function dispatchUiAction(el, ev) {
  const act = el.dataset.act;
  const arg = el.dataset.arg || "";
  const arg2 = el.dataset.arg2 || "";
  const tabs = ["overview", "apps", "repair", "ai"];
  switch (act) {
    case "switch-tab": return switchTab(arg, document.querySelectorAll(".nav-btn")[tabs.indexOf(arg)]);
    case "toggle-theme": return toggleTheme();
    case "run-scan":
      state.lastRepairNote = "";
      return runScan(arg === "1");
    case "deep-scan-overview":
      state.lastRepairNote = "";
      switchTab("overview", document.querySelectorAll(".nav-btn")[0]);
      return runScan(true);
    case "copy-share-card": return copyShareCard(el);
    case "copy-issue-md": return copyGitHubIssueMd(el);
    case "topo-jump": return handleTopoJump(Number(arg));
    case "open-shortcuts": return showShortcutHelp();
    case "export-report": return exportReport();
    case "export-json": return exportJsonReport();
    case "export-poster": return exportDiagnosticPosterPng(el);
    case "filter-ep": return setEndpointFilter(arg);
    case "run-error-match": return runErrorMatch();
    case "click-target": {
      const targetEl = document.getElementById(arg);
      if (targetEl && (!ev || ev.target !== targetEl)) targetEl.click();
      return;
    }
    case "focus-target": return document.getElementById(arg)?.focus();
    case "quick-scenario": return applyQuickScenario(arg);
    case "reset-apps": return resetAppsToDefaults();
    case "test-custom-port": return testCustomPort(Number(arg));
    case "clear-custom-port": return clearCustomPort();
    case "back-and-scan":
      switchTab("overview", document.querySelectorAll(".nav-btn")[0]);
      return runScan(false);
    case "recognize-app": return runAppRecognize(arg || undefined, arg2 === "keep");
    case "ai-lookup-app": return runAiLookupForApp(el);
    case "browser-search-app": return openBrowserSearchForApp();
    case "extract-urls": return runExtractAppUrls();
    case "probe-new-url": return probeNewCustomUrl();
    case "apply-probed-route": {
      const sel = document.getElementById("newAppRoute");
      if (sel && arg) sel.value = arg;
      toast(`已采纳推荐路线：${arg === "direct" ? "国内直连" : "走代理加速"}`, "ok");
      return;
    }
    case "create-custom-app": return createCustomApp();
    case "edit-app": return startEditCustomApp(arg);
    case "cancel-edit-app": return cancelEditCustomApp(false);
    case "export-apps": return exportAppsBundle();
    case "toggle-app": return toggleApp(arg, arg2 === "true");
    case "test-single-app": return testSingleApp(arg);
    case "retest-ep-row": return retestEndpointRow(arg, arg2, el);
    case "switch-ep-route": return switchEndpointRouteNow(arg, arg2, el.dataset.route || "", el.dataset.host || "", el);
    case "open-switch-port": return openSwitchProxyPortModal();
    case "delete-app": return deleteApp(arg);
    case "apply-recognized-app": return applyRecognizedCatalogApp(Number(arg));
    case "fill-recognized-app": return fillCustomAppFormFromMatch(Number(arg));
    case "apply-extracted-url": return applyExtractedMainUrl(arg);
    case "append-extracted-bypass": return appendExtractedBypass(arg);
    case "trace-process": return traceProcessRoute();
    case "run-selected-repairs": return runSelectedRepairPlan();
    case "preview-diff": return previewRepairDiff();
    case "select-patch-fmt": return selectPatchFormat(arg);
    case "select-patch-client": return selectPatchClient(arg, { autoSwitchFormat: true, userPicked: true });
    case "ask-ai-client-menu": return askAiForClientMenu();
    case "open-client-folder": return openClientConfigFolderNow(arg);
    case "sync-client-bypass": return syncClientBypassNow(arg);
    case "download-patch": return downloadCurrentPatch();
    case "select-mcp-fmt": return selectMcpFormat(arg);
    case "gen-scoped": return generateScopedLauncherCmd();
    case "download-scoped-bat": return downloadScopedBat();
    case "clear-orphan": return clearOrphan();
    case "repoint-proxy": return repointProxyNow(Number(arg));
    case "dismiss-outcome": {
      ["overviewOutcomeBanner", "repairOutcomeBanner"].forEach(id => {
        const b = document.getElementById(id);
        if (b) { b.style.display = "none"; b.innerHTML = ""; }
      });
      return;
    }
    case "disable-wpad": return disableWpadNow();
    case "sync-override": return syncOverride();
    case "apply-intranet-bypass": return applyIntranetBypass();
    case "add-custom-bypass": return addCustomBypassNow();
    case "clear-dead-env": return clearDeadEnv();
    case "clear-ca-env": return clearCaEnvNow();
    case "clear-dev-tool": return clearDevToolNow();
    case "select-shell": return selectCliShellTab(arg);
    case "copy-id": return copyTextById(arg, el);
    case "flush-dns": return flushDnsNow();
    case "preview-backup": return previewBackupDetail(arg);
    case "restore-backup": return restoreBackup(arg);
    case "reset-history": return resetLocalPrivacyHistory();
    case "wipe-all": return wipeAllLocalData();
    case "change-port": return changeServerPort();
    case "make-shortcut": return makeDesktopShortcut();
    case "toggle-sentinel": return toggleSentinel();
    case "go-repair": return goToRecommendedRepair(arg || "");
    case "spotlight-target": return spotlightRepairTarget(arg, arg2);
    case "repair-recheck": return runRepairRecheck();
    case "open-ai-hero": return openAiFromHero();
    case "open-ai-issue": return openAiForIssue(Number(arg));
    case "open-ai-err": return openAiFromErrorMatch(arg);
    case "run-auto-fix": return runAutoFix();
    case "apply-ai-app": return applyAiSuggestedApp();
    case "fill-question": return fillQuestion(arg);
    case "clear-q-history": return clearQuestionHistory();
    case "normalize-question": return normalizeQuestionInput();
    case "test-ai-conn": return testAiConnectionNow();
    case "fetch-ai-models": return fetchAiModelsNow();
    case "pick-ai-model": {
      const mEl = document.getElementById("aiModel");
      if (mEl && arg) {
        mEl.value = arg;
        toast(`已选用模型：${arg}`, "ok");
      }
      return;
    }
    case "quick-followup": {
      const qEl = document.getElementById("aiQuestion");
      let qText = "";
      try { qText = decodeURIComponent(arg || ""); } catch (_) { qText = arg || ""; }
      if (qEl && qText) qEl.value = qText;
      const baseUrl = (document.getElementById("aiBaseUrl") && document.getElementById("aiBaseUrl").value.trim()) || "";
      const hasKey = Boolean((document.getElementById("aiKey") && document.getElementById("aiKey").value.trim()) || /(?:127\.0\.0\.1|localhost|\[::1\])/i.test(baseUrl));
      return hasKey ? runAiDiagnosis() : runLocalFallback();
    }
    case "run-ai-diag": return runAiDiagnosis();
    case "clear-ai-chat": return clearAiChat();
    case "run-local-fallback": return runLocalFallback();
    case "preview-ai-payload": return previewAiPayload();
    case "run-shot-diag": return runScreenshotDiagnosis();
    case "clear-shot": return clearScreenshot();
    default: return;
  }
}

function initEventDelegation() {
  const toastEl = document.getElementById("toast");
  if (toastEl) {
    toastEl.title = "点击可立即关闭提示";
    toastEl.addEventListener("click", () => {
      clearTimeout(window._t);
      toastEl.classList.remove("visible");
    });
  }

  const aiKeyEl = document.getElementById("aiKey");
  if (aiKeyEl) {
    aiKeyEl.addEventListener("input", () => {
      const val = aiKeyEl.value.trim();
      if (val) safeStorageSet(sessionStorage, "wnd_api_key", val);
      else safeStorageRemove(sessionStorage, "wnd_api_key");
    });
  }

  document.addEventListener("click", ev => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-act]") : null;
    if (!el) return;
    dispatchUiAction(el, ev);
  });

  document.addEventListener("change", ev => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-change]") : null;
    if (!el) return;
    switch (el.dataset.change) {
      case "toggle-geek": return toggleGeekMode();
      case "screenshot-file": return handleScreenshotFile(el.files && el.files[0]);
      case "app-drop-file": return handleAppDropFiles(el.files);
      case "import-apps-file": return importAppsBundle(el.files && el.files[0]);
      case "ai-preset": return applyAiPreset();
      default: return;
    }
  });

  document.addEventListener("input", ev => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-input]") : null;
    if (!el) return;
    if (el.dataset.input === "filter-ep") {
      renderFilteredEndpoints();
    }
  });

  document.addEventListener("keydown", ev => {
    if (_activeModalFinish) return;

    const tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : "";
    const isTyping = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (ev.target && ev.target.isContentEditable);
    if (!isTyping && !ev.ctrlKey && !ev.metaKey && !ev.altKey && (ev.key === "?" || (ev.key === "/" && ev.shiftKey))) {
      ev.preventDefault();
      showShortcutHelp();
      return;
    }

    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && ["1", "2", "3", "4"].includes(ev.key)) {
      ev.preventDefault();
      const tabs = ["overview", "apps", "repair", "ai"];
      const idx = Number(ev.key) - 1;
      const navBtns = document.querySelectorAll(".nav-btn");
      switchTab(tabs[idx], navBtns[idx]);
      return;
    }

    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter" && ev.target && ev.target.id === "aiQuestion") {
      ev.preventDefault();
      runAiDiagnosis();
      return;
    }

    if (ev.key === "Escape") {
      if (typeof clearRepairSpotlight === "function") clearRepairSpotlight();
      document.querySelectorAll(".repair-spotlight, .guide-btn-pulse, .section-flash").forEach(n => {
        n.classList.remove("repair-spotlight", "guide-btn-pulse", "section-flash");
      });
      return;
    }

    const topoNode = ev.target && ev.target.closest ? ev.target.closest('[data-act="topo-jump"]') : null;
    if (topoNode && (ev.key === "Enter" || ev.key === " ")) {
      ev.preventDefault();
      handleTopoJump(Number(topoNode.dataset.arg));
      return;
    }

    const el = ev.target && ev.target.closest ? ev.target.closest("[data-enter]") : null;
    if (!el) return;
    const mode = el.dataset.enter;
    if (mode === "click-target:appDropFileInput") {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        document.getElementById("appDropFileInput")?.click();
      }
      return;
    }
    if (ev.key !== "Enter") return;
    switch (mode) {
      case "run-error-match": return runErrorMatch();
      case "run-scan-fast": return runScan(false);
      case "recognize-app": return runAppRecognize();
      case "trace-process": return traceProcessRoute();
      case "gen-scoped": return generateScopedLauncherCmd();
      case "add-custom-bypass": return addCustomBypassNow();
      case "change-port": return changeServerPort();
      case "run-ai-diag": return runAiDiagnosis();
      default: return;
    }
  });
}

initEventDelegation();
initAppDropZone();
syncThemeToggleLabel();
initBootstrap().then(() => runScan(false)).catch(e => toast(e.message));
