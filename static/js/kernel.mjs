// NetCompass v0.2.0 ES Module — Clash / Mihomo 内核联动、原生内嵌与离线订阅体检
import { api, escapeHtml, safeStorageGet, safeStorageRemove, safeStorageSet, state } from "./state.mjs";
import { copyRawText, replayReveal, switchTab, toast, uiConfirm } from "./ui.mjs";
import { renderBackups } from "./repair.mjs";

const kernelState = {
  overview: null,
  selectedGroup: "",
  lastDelayResult: null,
  integrations: null,
  busy: false,
};

function _getCustomKernelCreds() {
  const ctrlEl = document.getElementById("kernelCtrlInput");
  const secEl = document.getElementById("kernelSecretInput");
  const controller = (ctrlEl ? ctrlEl.value : safeStorageGet(sessionStorage, "wnd_kernel_ctrl")) || "";
  const secret = (secEl ? secEl.value : safeStorageGet(sessionStorage, "wnd_kernel_secret")) || "";
  return { controller: controller.trim(), secret: secret.trim() };
}

export function saveKernelCredInputs() {
  const ctrlEl = document.getElementById("kernelCtrlInput");
  const secEl = document.getElementById("kernelSecretInput");
  if (ctrlEl) {
    const c = ctrlEl.value.trim();
    if (c) safeStorageSet(sessionStorage, "wnd_kernel_ctrl", c);
    else safeStorageRemove(sessionStorage, "wnd_kernel_ctrl");
  }
  if (secEl) {
    const s = secEl.value.trim();
    if (s) safeStorageSet(sessionStorage, "wnd_kernel_secret", s);
    else safeStorageRemove(sessionStorage, "wnd_kernel_secret");
  }
}

export function initKernelCredInputs() {
  const ctrlEl = document.getElementById("kernelCtrlInput");
  const secEl = document.getElementById("kernelSecretInput");
  if (ctrlEl && !ctrlEl.value) {
    ctrlEl.value = safeStorageGet(sessionStorage, "wnd_kernel_ctrl") || "";
  }
  if (secEl && !secEl.value) {
    secEl.value = safeStorageGet(sessionStorage, "wnd_kernel_secret") || "";
  }
}

function _delayBadgeHtml(delayMs, ok = true) {
  if (!ok || delayMs === null || delayMs === undefined || delayMs <= 0) {
    return `<span class="badge b-bad">超时 / 不可达</span>`;
  }
  const ms = Math.round(Number(delayMs));
  const cls = ms <= 180 ? "b-ok" : (ms <= 450 ? "b-mono" : "b-warn");
  return `<span class="badge ${cls}">${ms} ms</span>`;
}

export async function loadKernelStatus(silent = false) {
  const { controller, secret } = _getCustomKernelCreds();
  saveKernelCredInputs();
  const statusEl = document.getElementById("kernelStatusSummary");
  if (statusEl && !silent) {
    statusEl.innerHTML = `<span class="scan-skeleton" style="width:260px;"></span>`;
  }
  try {
    const r = await api("/api/kernel/status", {
      method: "POST",
      body: JSON.stringify({ controller, secret }),
    });
    const prevDisp = kernelState.overview && kernelState.overview.active_target && kernelState.overview.active_target.display;
    const nextDisp = r && r.active_target && r.active_target.display;
    if (prevDisp !== nextDisp || !r.connected) {
      kernelState.lastDelayResult = null;
    }
    kernelState.overview = r;
    renderKernelOverview(r);
    if (!silent) {
      toast(r.message || "内核状态已刷新", r.connected ? "ok" : "warn");
    }
  } catch (e) {
    if (statusEl) {
      statusEl.innerHTML = `<div class="issue-item critical"><div><strong>内核探测失败</strong><div class="muted">${escapeHtml(e.message)}</div></div></div>`;
    }
    if (!silent) toast(e.message, "bad");
  }
}

export function renderKernelOverview(data) {
  const statusEl = document.getElementById("kernelStatusSummary");
  const modeBar = document.getElementById("kernelModeBar");
  const groupSel = document.getElementById("kernelGroupSelect");
  const nodesBox = document.getElementById("kernelNodesBox");
  const badgeEl = document.getElementById("kernelConnBadge");
  if (!statusEl) return;

  if (!data || !data.connected) {
    if (badgeEl) {
      badgeEl.className = data && data.auth_required ? "badge b-warn" : "badge b-mono";
      badgeEl.textContent = data && data.auth_required ? "需要密钥 (secret)" : "未检测到内核通道";
    }
    if (data && data.auth_required) {
      const credsDet = document.getElementById("kernelManualCredsDetails");
      if (credsDet) credsDet.open = true;
    }
    const authHint = data && data.auth_required
      ? `<div class="muted" style="margin-top:6px;">请在下方已展开的「可选：手动指定控制端口/密钥」中临时填入客户端的 secret 后点击刷新（仅存于当前页面内存）。</div>`
      : `<div class="muted" style="margin-top:6px;">提示：Clash Verge Rev / Clash Party 启动后会自动暴露本机 Win32 命名管道免配置直连；FlClash / 其他 Mihomo 客户端可在设置中开启 <code>127.0.0.1:9097</code> 或 <code>9090</code> 外部控制端口。</div>`;
    statusEl.innerHTML = `
      <div class="issue-item ${data && data.auth_required ? "warning" : ""}">
        <div style="min-width:0; flex:1;">
          <strong>${escapeHtml((data && data.auth_required) ? "已发现本机内核，等待填入密钥" : "暂未发现活跃的 Clash / Mihomo 内核控制通道")}</strong>
          <div class="muted" style="margin-top:3px;">${escapeHtml((data && data.message) || "")}</div>
          ${authHint}
        </div>
      </div>
    `;
    if (modeBar) modeBar.style.display = "none";
    if (groupSel) groupSel.innerHTML = `<option value="">（未连接内核）</option>`;
    if (nodesBox) nodesBox.innerHTML = `<div class="muted">连接本机 Clash / Mihomo 内核后，这里会展示策略组与一键并发测速切线控制台。</div>`;
    return;
  }

  const target = data.active_target || {};
  const transLabel = target.transport === "named_pipe" ? "Win32 命名管道免配置直连" : "本机回环 HTTP";
  if (badgeEl) {
    badgeEl.className = "badge b-ok";
    badgeEl.textContent = `✓ 已连 ${target.client || "Mihomo"}`;
  }
  statusEl.innerHTML = `
    <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
      <span class="badge b-ok">${escapeHtml(transLabel)}</span>
      <span class="badge b-mono">${escapeHtml(target.display || "")}</span>
      <span class="badge b-mono">${escapeHtml(data.version || "Mihomo")}</span>
      <span class="badge ${data.tun_enable ? "b-ok" : "b-mono"}">TUN: ${data.tun_enable ? "开启" : "关闭"}</span>
      ${data.mixed_port ? `<span class="badge b-mono">混合端口: ${escapeHtml(String(data.mixed_port))}</span>` : ""}
      <span class="badge b-mono">总节点/组: ${escapeHtml(String(data.total_proxies || 0))}</span>
    </div>
  `;

  if (modeBar) {
    modeBar.style.display = "flex";
    const curMode = String(data.mode || "rule").toLowerCase();
    modeBar.querySelectorAll("[data-kernel-mode]").forEach(btn => {
      const m = btn.dataset.kernelMode;
      btn.classList.toggle("active", m === curMode);
    });
  }

  const groups = Array.isArray(data.groups) ? data.groups : [];
  if (groupSel) {
    if (!groups.length) {
      groupSel.innerHTML = `<option value="">（当前订阅暂无策略组）</option>`;
      kernelState.selectedGroup = "";
    } else {
      const prevStillExists = groups.some(g => g.name === kernelState.selectedGroup);
      if (!prevStillExists) kernelState.selectedGroup = groups[0].name;
      groupSel.innerHTML = groups.map(g => {
        const selAttr = g.name === kernelState.selectedGroup ? " selected" : "";
        const tag = g.selectable ? "可手切" : g.type;
        return `<option value="${escapeHtml(g.name)}"${selAttr}>${escapeHtml(g.name)} [${escapeHtml(tag)}] · 当前: ${escapeHtml(g.now || "-")} (${g.total_nodes}节点)</option>`;
      }).join("");
    }
  }
  renderSelectedKernelGroupNodes();
}

export function selectKernelGroup(groupName) {
  kernelState.selectedGroup = String(groupName || "");
  kernelState.lastDelayResult = null;
  renderSelectedKernelGroupNodes();
}

export function renderSelectedKernelGroupNodes() {
  const nodesBox = document.getElementById("kernelNodesBox");
  const ov = kernelState.overview;
  if (!nodesBox || !ov || !ov.connected) return;
  const group = (ov.groups || []).find(g => g.name === kernelState.selectedGroup);
  if (!group) {
    nodesBox.innerHTML = `<div class="muted">请选择一个策略组查看节点与测速。</div>`;
    return;
  }

  const delayRes = (kernelState.lastDelayResult && kernelState.lastDelayResult.group === group.name)
    ? kernelState.lastDelayResult
    : null;

  let bannerHtml = "";
  if (delayRes && delayRes.best_node) {
    const best = delayRes.best_node;
    const switchBestBtn = group.selectable && best.name !== group.now
      ? `<button type="button" class="small" data-act="kernel-select-node" data-arg="${escapeHtml(group.name)}" data-arg2="${escapeHtml(best.name)}">⚡ 一键切到最优节点 (${best.delay_ms}ms)</button>`
      : `<span class="badge b-ok">${best.name === group.now ? "✓ 当前已是最优节点" : "自动测速组无需手切"}</span>`;
    bannerHtml = `
      <div class="repair-outcome-banner" style="margin-bottom:10px;">
        <div style="min-width:0; flex:1;">
          <strong>🏆 测速冠军：${escapeHtml(best.name)} (${best.delay_ms} ms)</strong>
          <div class="muted" style="margin-top:2px;">${escapeHtml(delayRes.message || "")}</div>
        </div>
        ${switchBestBtn}
      </div>
    `;
  } else if (delayRes) {
    bannerHtml = `
      <div class="repair-outcome-banner rebound" style="margin-bottom:10px;">
        <div style="min-width:0; flex:1;">
          <strong>⚠️ 本组所有测试节点均不可达</strong>
          <div class="muted" style="margin-top:2px;">${escapeHtml(delayRes.message || "")}</div>
        </div>
      </div>
    `;
  }

  let rows;
  if (delayRes) {
    const testedRows = delayRes.results.map(r => ({
      name: r.name,
      type: r.type,
      delay_ms: r.delay_ms,
      ok: r.ok,
      error: r.error || "",
      is_meta: false,
      untested: false,
    }));
    const testedSet = new Set(testedRows.map(r => r.name));
    // 保留未测节点（含 DIRECT/REJECT 及第 41+ 项），避免测速后内置出口或超出上限节点从切换表中消失
    const extraRows = (group.nodes || [])
      .filter(n => !testedSet.has(n.name))
      .map(n => ({
        name: n.name,
        type: n.type,
        delay_ms: n.delay_ms,
        ok: n.delay_ms !== null ? true : n.alive,
        error: "",
        is_meta: n.is_meta,
        untested: true,
      }));
    rows = [...testedRows, ...extraRows];
  } else {
    rows = (group.nodes || []).map(n => ({
      name: n.name,
      type: n.type,
      delay_ms: n.delay_ms,
      ok: n.delay_ms !== null ? true : n.alive,
      error: "",
      is_meta: n.is_meta,
      untested: false,
    }));
  }

  const rowsHtml = rows.slice(0, 80).map(n => {
    const isNow = n.name === group.now;
    const nowTag = isNow ? `<span class="badge b-ok">当前使用</span>` : "";
    const metaTag = n.is_meta ? `<span class="badge b-mono">内置</span>` : `<span class="badge b-mono">${escapeHtml(n.type || "节点")}</span>`;
    const delayCell = n.is_meta
      ? `<span class="muted" style="font-size:12px;">内置策略</span>`
      : ((!n.untested && ((n.delay_ms !== null && n.delay_ms !== undefined) || delayRes))
        ? _delayBadgeHtml(n.delay_ms, n.ok)
        : `<span class="muted" style="font-size:12px;">待测速</span>`);
    const actBtn = group.selectable
      ? (isNow
          ? `<span class="muted" style="font-size:12px;">已选中</span>`
          : `<button type="button" class="small secondary" data-act="kernel-select-node" data-arg="${escapeHtml(group.name)}" data-arg2="${escapeHtml(n.name)}">切至此节点</button>`)
      : `<span class="muted" style="font-size:12px;">${escapeHtml(group.type)}</span>`;
    return `
      <tr>
        <td><strong>${escapeHtml(n.name)}</strong> ${nowTag} ${metaTag}${n.error ? `<div class="muted" style="font-size:11px;">${escapeHtml(n.error)}</div>` : ""}</td>
        <td>${delayCell}</td>
        <td style="text-align:right;">${actBtn}</td>
      </tr>
    `;
  }).join("");

  nodesBox.innerHTML = `
    ${bannerHtml}
    <div style="overflow-x:auto;">
      <table class="ep-table">
        <thead><tr><th>节点名称</th><th style="width:120px;">实时延迟</th><th style="width:110px; text-align:right;">操作</th></tr></thead>
        <tbody>${rowsHtml || '<tr><td colspan="3" class="muted">该策略组暂无可展示节点</td></tr>'}</tbody>
      </table>
    </div>
  `;
  replayReveal(nodesBox);
}

export async function runKernelDelayTest() {
  if (kernelState.busy) { toast("正在执行内核测速，请稍候..."); return; }
  const group = kernelState.selectedGroup || (document.getElementById("kernelGroupSelect")?.value || "");
  if (!group) {
    toast("请先连接内核并选择一个策略组", "warn");
    return;
  }
  const urlSel = document.getElementById("kernelTestUrlSelect");
  const test_url = (urlSel && urlSel.value) || "https://www.gstatic.com/generate_204";
  const { controller, secret } = _getCustomKernelCreds();
  const btn = document.getElementById("btnKernelDelayTest");
  kernelState.busy = true;
  if (btn) { btn.disabled = true; btn.textContent = "⚡ 并发测速中..."; }
  try {
    const r = await api("/api/kernel/delay-test", {
      method: "POST",
      body: JSON.stringify({ group, test_url, timeout_ms: 3500, controller, secret }),
    });
    kernelState.lastDelayResult = r;
    renderSelectedKernelGroupNodes();
    toast(r.message || "节点测速完成", r.alive_count > 0 ? "ok" : "warn");
  } catch (e) {
    toast(`测速失败：${e.message}`, "bad");
  } finally {
    kernelState.busy = false;
    if (btn) { btn.disabled = false; btn.textContent = "⚡ 并发测速本组节点"; }
  }
}

export async function switchKernelNodeNow(groupName, nodeName) {
  if (kernelState.busy) { toast("内核操作进行中，请稍候..."); return; }
  const ok = await uiConfirm({
    title: `切换策略组「${groupName}」出口节点`,
    badge: "内核联动 · 立即生效",
    tone: "ok",
    confirmText: `切换至「${nodeName}」`,
    message: `确定通过本机 Clash / Mihomo 内核将策略组「${groupName}」的出口切换为「${nodeName}」吗？\n\n切换后会自动回读内核验证是否持久生效，并记录至本地审计日志。`,
  });
  if (!ok) return;
  const { controller, secret } = _getCustomKernelCreds();
  kernelState.busy = true;
  try {
    const r = await api("/api/kernel/select-node", {
      method: "POST",
      body: JSON.stringify({ group: groupName, node: nodeName, controller, secret }),
    });
    toast(r.message, r.verified_persisted === false ? "warn" : "ok");
    await loadKernelStatus(true);
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    kernelState.busy = false;
  }
}

export async function switchKernelModeNow(mode) {
  if (kernelState.busy) { toast("内核操作进行中，请稍候..."); return; }
  const modeMap = { rule: "规则分流 (Rule)", global: "全局代理 (Global)", direct: "全局直连 (Direct)" };
  const ok = await uiConfirm({
    title: `切换内核运行模式 → ${modeMap[mode] || mode}`,
    badge: "内核联动",
    tone: mode === "rule" ? "ok" : "warn",
    confirmText: "确认切换模式",
    message: `确定将本机 Clash / Mihomo 内核运行模式切换为「${modeMap[mode] || mode}」吗？`,
  });
  if (!ok) return;
  const { controller, secret } = _getCustomKernelCreds();
  kernelState.busy = true;
  try {
    const r = await api("/api/kernel/set-mode", {
      method: "POST",
      body: JSON.stringify({ mode, controller, secret }),
    });
    toast(r.message, r.verified_persisted === false ? "warn" : "ok");
    await loadKernelStatus(true);
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    kernelState.busy = false;
  }
}

export async function refreshKernelConnections() {
  const { controller, secret } = _getCustomKernelCreds();
  const filterEl = document.getElementById("kernelConnFilter");
  const host_filter = (filterEl && filterEl.value || "").trim();
  const out = document.getElementById("kernelConnectionsBox");
  if (out) out.innerHTML = `<span class="scan-skeleton" style="width:260px;"></span>`;
  try {
    const r = await api("/api/kernel/connections", {
      method: "POST",
      body: JSON.stringify({ host_filter, limit: 60, controller, secret }),
    });
    renderKernelConnections(r);
  } catch (e) {
    if (out) out.innerHTML = `<div class="muted">读取连接失败：${escapeHtml(e.message)}</div>`;
    toast(e.message, "bad");
  }
}

export function renderKernelConnections(data) {
  const out = document.getElementById("kernelConnectionsBox");
  if (!out) return;
  if (!data || !data.connected) {
    out.innerHTML = `<div class="muted">${escapeHtml((data && data.message) || "请先连接本机内核后再抓取实时规则命中。")}</div>`;
    return;
  }
  const conns = Array.isArray(data.connections) ? data.connections : [];
  const rules = Array.isArray(data.matched_rules) ? data.matched_rules : [];
  const connRows = conns.map(c => {
    const fakeBadge = c.is_fake_ip ? `<span class="badge b-warn">Fake-IP</span>` : "";
    const chainStr = (c.chains || []).join(" → ") || "-";
    const outCls = String(c.outbound || "").toUpperCase() === "DIRECT" ? "b-ok" : "b-mono";
    return `
      <tr>
        <td><strong>${escapeHtml(c.host)}</strong> ${fakeBadge}<div class="muted" style="font-size:11px;">${escapeHtml(c.network)} :${escapeHtml(c.destination_port)} ${c.process ? "· " + escapeHtml(c.process) : ""}</div></td>
        <td><span class="badge b-mono">${escapeHtml(c.rule)}</span></td>
        <td><span class="badge ${outCls}">${escapeHtml(chainStr)}</span></td>
      </tr>
    `;
  }).join("");

  const rulesHtml = rules.length
    ? `<div style="margin-top:10px; padding-top:8px; border-top:1px dashed var(--border);">
        <div class="muted" style="margin-bottom:4px;">内核已加载规则匹配预览（共 ${data.total_rules || 0} 条${data.host_filter ? ` · 筛选 "${escapeHtml(data.host_filter)}"` : ""}）：</div>
        <div style="display:flex; flex-wrap:wrap; gap:5px;">
          ${rules.slice(0, 12).map(r => `<span class="badge b-mono">${escapeHtml(r.type)}${r.payload ? ":" + escapeHtml(r.payload) : ""} → ${escapeHtml(r.proxy)}</span>`).join("")}
        </div>
      </div>`
    : "";

  out.innerHTML = `
    <div style="overflow-x:auto;">
      <table class="ep-table">
        <thead><tr><th>目标域名 / 进程</th><th>命中的订阅规则</th><th>实际出口节点链</th></tr></thead>
        <tbody>${connRows || '<tr><td colspan="3" class="muted">当前无匹配的活跃连接（打开对应软件访问一下后再点刷新即可看到实时命中记录）</td></tr>'}</tbody>
      </table>
    </div>
    ${rulesHtml}
  `;
}

export async function loadIntegrationsInfo() {
  try {
    const r = await api("/api/integrations/info");
    kernelState.integrations = r;
    renderIntegrationsPanel(r);
  } catch (e) {
    toast(`加载客户端集成信息失败：${e.message}`, "bad");
  }
}

export function renderIntegrationsPanel(data) {
  const urlBox = document.getElementById("integrationUrlsBox");
  const clientGrid = document.getElementById("integrationClientsGrid");
  const rpPre = document.getElementById("integrationRuleProviderPre");
  if (!data) return;

  const u = data.urls || {};
  if (urlBox) {
    urlBox.innerHTML = `
      <div class="integration-url-row">
        <div><strong>🧩 客户端内嵌面板 (/embed)</strong><div class="muted">填入 Clash Verge Rev / Clash Party 的 External Web UI，即可直接在客户端内打开 NetCompass</div></div>
        <div class="btn-group">
          <code class="mono-pill">${escapeHtml(u.embed || "")}</code>
          <button type="button" class="small secondary" data-act="copy-raw-arg" data-arg="${escapeHtml(u.embed || "")}">复制</button>
          <a class="small secondary link-btn" href="${escapeHtml(u.embed || "/embed")}" target="_blank" rel="noopener">新标签预览</a>
        </div>
      </div>
      <div class="integration-url-row">
        <div><strong>⚡ 动态覆写脚本 (override.js)</strong><div class="muted">自动前置同步 NetCompass 分流规则 + 补全防断网 fake-ip-filter，兼容 Clash Verge Rev / Clash Party Override Hub</div></div>
        <div class="btn-group">
          <code class="mono-pill">${escapeHtml(u.override_js || "")}</code>
          <button type="button" class="small secondary" data-act="copy-raw-arg" data-arg="${escapeHtml(u.override_js || "")}">复制</button>
        </div>
      </div>
      <div class="integration-url-row">
        <div><strong>📦 本机活规则源 (direct.yaml / proxy.yaml)</strong><div class="muted">标准 Clash classical rule-provider，本机实时随你勾选的软件与路线切换自动更新</div></div>
        <div class="btn-group">
          <button type="button" class="small secondary" data-act="copy-raw-arg" data-arg="${escapeHtml(u.direct_yaml || "")}">复制直连 YAML 链接</button>
          <button type="button" class="small secondary" data-act="copy-raw-arg" data-arg="${escapeHtml(u.proxy_yaml || "")}">复制代理 YAML 链接</button>
        </div>
      </div>
    `;
  }

  if (rpPre) {
    rpPre.textContent = data.rule_provider_yaml || "";
  }

  if (clientGrid) {
    const installMap = {};
    for (const it of (data.installable_targets || [])) {
      installMap[it.key] = it;
    }
    clientGrid.innerHTML = (data.clients || []).map(c => {
      const inst = installMap[c.key];
      const statusBadge = c.detected
        ? `<span class="badge b-ok" style="flex-shrink:0; white-space:nowrap;">✓ 本机已检测到</span>`
        : `<span class="badge b-mono" style="flex-shrink:0; white-space:nowrap;">未检测到安装</span>`;
      const installBtn = inst
        ? `<button type="button" class="small" data-act="install-client-override" data-arg="${escapeHtml(c.key)}">⚡ ${inst.exists ? "更新" : "一键写入"}覆写脚本到客户端目录</button>`
        : "";
      return `
        <div class="card integration-client-card">
          <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:6px;">
            <strong>${escapeHtml(c.name)} <span class="muted" style="font-weight:400;">(${escapeHtml(c.stars || "")})</span></strong>
            ${statusBadge}
          </div>
          <div class="muted" style="font-size:12px; margin-bottom:6px;">🔌 ${escapeHtml(c.ipc_support || "")}</div>
          <div class="muted" style="font-size:12px; white-space:pre-line; line-height:1.55;">${escapeHtml(c.embed_steps || "")}</div>
          ${installBtn ? `<div class="btn-group" style="margin-top:10px;">${installBtn}</div>` : ""}
        </div>
      `;
    }).join("");
  }
}

export async function installClientOverrideNow(clientKey) {
  if (!clientKey) return;
  try {
    const pre = await api("/api/integrations/install-override", {
      method: "POST",
      body: JSON.stringify({ client_key: clientKey, dry_run: true }),
    });
    const ok = await uiConfirm({
      title: `写入 NetCompass 覆写脚本至「${pre.client}」`,
      badge: "白名单目录 · 改前自动备份",
      tone: "ok",
      confirmText: pre.will_overwrite ? "备份并更新脚本" : "安全写入脚本",
      message: `${pre.message}\n\n• 目标路径：${pre.script_path_masked}\n• 后续启用：${pre.import_tip}\n\n本操作仅写入独立覆写文件，绝不改动你的订阅节点或主配置。`,
    });
    if (!ok) return;
    const res = await api("/api/integrations/install-override", {
      method: "POST",
      body: JSON.stringify({ client_key: clientKey, dry_run: false }),
    });
    if (res.backups) {
      state.backups = res.backups;
      renderBackups();
    }
    toast(res.message, "ok");
    await loadIntegrationsInfo();
  } catch (e) {
    toast(e.message, "bad");
  }
}

export async function runSubscriptionAudit() {
  const ta = document.getElementById("subAuditInput");
  const out = document.getElementById("subAuditResult");
  const yaml_text = (ta && ta.value || "").trim();
  if (!yaml_text) {
    toast("请先粘贴或拖入 Clash / Mihomo YAML 或 sing-box JSON 配置文件", "warn");
    return;
  }
  if (out) out.innerHTML = `<span class="scan-skeleton" style="width:260px;"></span>`;
  try {
    const r = await api("/api/integrations/audit-subscription", {
      method: "POST",
      body: JSON.stringify({ yaml_text }),
    });
    const isSingbox = r.format === "sing-box";
    const s = r.summary || {};
    const scoreCls = r.score >= 85 ? "b-ok" : (r.score >= 60 ? "b-warn" : "b-bad");
    const issues = Array.isArray(r.issues) ? r.issues : [];
    const hasWarnOrCrit = issues.some(i => i.severity === "critical" || i.severity === "warning");
    const issHtml = issues.length
      ? issues.map(i => {
          const sevCls = i.severity === "critical" ? "critical" : (i.severity === "info" ? "info" : "warning");
          return `
          <div class="issue-item ${sevCls}" style="margin-top:8px;">
            <div style="min-width:0; flex:1;">
              <strong>${escapeHtml(i.title)}</strong>
              <div class="muted" style="margin-top:2px;">${escapeHtml(i.detail)}</div>
              <div style="margin-top:4px; font-size:12px;">💡 建议：${escapeHtml(i.fix)}</div>
            </div>
          </div>
        `;
        }).join("")
      : `<div class="issue-item" style="border-left-color:var(--ok); margin-top:8px;"><div><strong>✅ 未检出高危配置陷阱</strong><div class="muted">${isSingbox ? "该 sing-box JSON 配置结构完整，可直接配合「3. 一键安全修复」中的 sing-box 分流规则片段使用。" : "该订阅结构完整，可直接配合上方 override.js 使用。"}</div></div></div>`;

    if (out) {
      const fmtBadge = `<span class="badge b-mono">${isSingbox ? "sing-box JSON" : "Clash YAML"}</span>`;
      const patchTitle = isSingbox ? "推荐 sing-box 修复补丁 JSON" : "推荐 Merge 修复补丁 YAML";
      out.innerHTML = `
        <div style="display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:6px;">
          <span class="badge ${scoreCls}">离线配置健康分: ${escapeHtml(String(r.score))}/100</span>
          ${fmtBadge}
          <span class="badge b-mono">节点: ${s.proxy_count || 0}</span>
          <span class="badge b-mono">策略组: ${s.group_count || 0}</span>
          <span class="badge b-mono">规则: ${s.rule_count || 0}</span>
          <span class="badge b-mono">DNS: ${escapeHtml(s.dns_mode || "off")}</span>
          <span class="badge b-mono">TUN: ${s.tun_enable ? "开" : "关"}</span>
        </div>
        <div class="muted" style="font-size:11.5px;">🛡️ ${escapeHtml(r.privacy_note || "")}</div>
        ${issHtml}
        <div style="margin-top:10px;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
            <strong style="font-size:12.5px;">${patchTitle}</strong>
            <button type="button" class="small secondary" data-act="copy-id" data-arg="subAuditPatchPre">复制修复补丁</button>
          </div>
          <pre id="subAuditPatchPre" class="code-box" style="max-height:180px;">${escapeHtml(r.merge_patch_yaml || "")}</pre>
        </div>
      `;
      replayReveal(out);
    }
    toast(r.message, hasWarnOrCrit ? "warn" : "ok");
  } catch (e) {
    if (out) out.innerHTML = `<div class="issue-item critical"><div><strong>配置解析失败</strong><div class="muted">${escapeHtml(e.message)}</div></div></div>`;
    toast(e.message, "bad");
  }
}

export async function jumpToKernelRuleHit(host) {
  const cleanHost = String(host || "").trim();
  const navBtns = document.querySelectorAll(".nav-btn");
  switchTab("kernel", navBtns[4]);
  const filterEl = document.getElementById("kernelConnFilter");
  if (filterEl && cleanHost) {
    filterEl.value = cleanHost;
  }
  const xrayCard = document.getElementById("cardKernelXray");
  if (xrayCard) {
    xrayCard.scrollIntoView({ behavior: "smooth", block: "center" });
    xrayCard.classList.remove("section-flash");
    void xrayCard.offsetWidth;
    xrayCard.classList.add("section-flash");
  }
  await refreshKernelConnections();
}

export async function handleSubYamlFile(file) {
  if (!file) return;
  const inputEl = document.getElementById("subYamlFileInput");
  if (file.size > 2 * 1024 * 1024) {
    toast("订阅文件超过 2 MB 安全上限，请先裁减", "warn");
    if (inputEl) inputEl.value = "";
    return;
  }
  try {
    const text = await file.text();
    const ta = document.getElementById("subAuditInput");
    if (ta) ta.value = text;
    const badge = document.getElementById("subAuditFileBadge");
    if (badge) {
      const kb = (file.size / 1024).toFixed(1);
      badge.style.display = "block";
      badge.innerHTML = `<span class="badge b-ok">✓ 已本地载入</span> <code>${escapeHtml(file.name)}</code>（${kb} KB · 仅存内存）`;
    }
    toast(`已本地载入「${file.name}」，正在离线体检...`, "ok");
    await runSubscriptionAudit();
  } catch (e) {
    toast(`读取本地文件失败：${e.message}`, "bad");
  } finally {
    if (inputEl) inputEl.value = "";
  }
}

export function initSubYamlDropZone() {
  const zone = document.getElementById("subAuditDropZone");
  if (!zone) return;
  const prevent = ev => { ev.preventDefault(); ev.stopPropagation(); };
  ["dragenter", "dragover"].forEach(ev => zone.addEventListener(ev, e => { prevent(e); zone.classList.add("dragover"); }));
  ["dragleave", "drop"].forEach(ev => zone.addEventListener(ev, e => { prevent(e); zone.classList.remove("dragover"); }));
  zone.addEventListener("drop", ev => {
    const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (f) handleSubYamlFile(f);
  });
}

export function copyRawArg(text, btnEl) {
  return copyRawText(text || "", "已复制到剪贴板", btnEl);
}
