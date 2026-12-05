// NetCompass v0.2.0 ES Module — apps.mjs
import { plainConclusion, plainRouteText, runScan } from "./scan.mjs";
import { api, escapeHtml, state, triggerBlobDownload } from "./state.mjs";
import { flashSection, toast, uiChoice, uiConfirm } from "./ui.mjs";

export function renderApps() {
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

export async function toggleApp(id, enabled) {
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

export async function applyQuickScenario(mode) {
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

export async function resetAppsToDefaults() {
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

export function startEditCustomApp(appId) {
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

export function cancelEditCustomApp(silent = false) {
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

export async function probeNewCustomUrl() {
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

export async function createCustomApp() {
  const name = document.getElementById("newAppName").value.trim();
  const category = document.getElementById("newAppCat").value.trim() || "自定义";
  const url = document.getElementById("newAppUrl").value.trim();
  const expected_route = document.getElementById("newAppRoute").value;
  const bypassRaw = document.getElementById("newAppBypass").value.trim();
  if (!name || !url) { toast("请填写软件名称和要测试的网址"); return; }
  const required_bypass = bypassRaw ? bypassRaw.split(/[,，;\r\n]+/).map(s => s.trim()).filter(Boolean) : [];
  let parsedHost = "";
  const normalizedUrl = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url) ? url : `https://${url}`;
  try {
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
    url: normalizedUrl,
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

export async function deleteApp(id) {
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

export async function testSingleApp(appId) {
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

export function handleAppDropFiles(files) {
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

export function initAppDropZone() {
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

export async function runAppRecognize(presetQuery, keepExtras = false) {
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

export function fillCustomAppFormFromMatch(idx) {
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

export async function applyRecognizedCatalogApp(idx) {
  const m = (state.recognizedMatches || [])[idx];
  if (!m) return;
  try {
    const normName = String(m.name || "").trim().toLowerCase();
    const firstHost = String((m.endpoints && m.endpoints[0] && m.endpoints[0].host) || "").trim().toLowerCase();
    const dup = (state.apps || []).find(a => {
      if (String(a.name || "").trim().toLowerCase() === normName) return true;
      if (firstHost && Array.isArray(a.endpoints) && a.endpoints.some(ep => String(ep.host || "").trim().toLowerCase() === firstHost)) {
        return true;
      }
      return false;
    });
    if (dup) {
      if (!dup.enabled) {
        const tg = await api(`/api/apps/${encodeURIComponent(dup.id)}/toggle`, {
          method: "POST",
          body: JSON.stringify({ enabled: true }),
        });
        if (Array.isArray(tg.apps)) state.apps = tg.apps;
        renderApps();
      }
      toast(`「${dup.name}」已在检测列表中（已为你保持开启），正在立即单软即测...`, "ok");
      await testSingleApp(dup.id);
      return;
    }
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

export function applyExtractedMainUrl(url) {
  const el = document.getElementById("newAppUrl");
  if (el) {
    el.value = url;
    el.focus();
  }
  toast(`已填入测试网址：${url}`);
}

export function appendExtractedBypass(host) {
  const el = document.getElementById("newAppBypass");
  if (!el) return;
  const parts = el.value.split(",").map(s => s.trim()).filter(Boolean);
  if (!parts.includes(host)) parts.push(host);
  el.value = parts.join(", ");
  toast(`已添加直连加速域名：${host}`);
}

export async function runExtractAppUrls() {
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

export function openBrowserSearchForApp() {
  const name = (document.getElementById("newAppName") && document.getElementById("newAppName").value.trim()) || "";
  if (!name) {
    toast("请先输入软件或网站名称");
    return;
  }
  const url = `https://www.bing.com/search?q=${encodeURIComponent(name + " official website")}`;
  window.open(url, "_blank", "noopener,noreferrer");
}

export async function runAiLookupForApp(triggerBtn = null) {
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
  const isOllama = /(?:127\.0\.0\.1|localhost|\[::1\])/i.test(baseUrl);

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

export async function exportAppsBundle() {
  try {
    const r = await api("/api/apps/export");
    const payload = JSON.stringify(r, null, 2);
    const blob = new Blob([payload], { type: "application/json;charset=utf-8" });
    triggerBlobDownload(blob, `netcompass-apps-${new Date().toISOString().slice(0, 10)}.json`);
    toast(`已导出自定义规则包（${Array.isArray(r.custom_apps) ? r.custom_apps.length : 0} 条自定义规则）`);
  } catch (e) { toast(e.message); }
}

export async function importAppsBundle(file) {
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
