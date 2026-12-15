// NetCompass v0.2.0 ES Module — repair.mjs
import { clearAiChat, clearScreenshot, renderQuestionHistory, runLocalFallback } from "./ai.mjs";
import { cancelEditCustomApp, renderApps } from "./apps.mjs";
import { _pickPrimaryProbe, runScan } from "./scan.mjs";
import { api, escapeHtml, safeStorageRemove, state, triggerBlobDownload } from "./state.mjs";
import { clearActiveModalFinish, closeActiveModal, copyRawText, flashSection, setActiveModalFinish, switchTab, toast, uiChoice, uiConfirm } from "./ui.mjs";

export const _ACTION_TO_ISSUE_CODES = {
  clear_orphan: ["ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "ORPHAN_PAC"],
  sync_override: ["MISSING_BYPASS", "DANGEROUS_BYPASS"],
  clear_dead_env: ["DEAD_ENV_PROXY"],
  flush_dns: ["STALE_FAKE_IP_DNS"],
  clear_ca_env: ["CA_ENV_CONFLICT"],
  clear_dev_tool: ["DEAD_DEV_TOOL_PROXY"],
  disable_wpad: ["WPAD_AUTO_DETECT_ON"],
};

export function _issueCodesForActions(actions) {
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

export function capturePreRepairSnapshot(targetedCodes = [], actionLabel = "") {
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

export function applyRepairOutcomeMeta(res, okNote) {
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

export function renderRepairOutcomeIfPending(newReport) {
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

export async function repointProxyNow(portNum, protocol = "auto") {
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

export async function switchEndpointRouteNow(appId, epId, targetRoute, hostHint, btnEl) {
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

export async function openSwitchProxyPortModal() {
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

  closeActiveModal();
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
        const protoTag = p.mixed || p.sniffed_protocol === "mixed"
          ? "Mixed"
          : (p.protocol === "socks5" ? "SOCKS5" : "HTTP");
        const cleanHint = String(p.hint || "存活端口").replace(/\s*\((?:HTTP\/Mixed|HTTP|SOCKS5)\)\s*/gi, " ").replace(/\s+\)/g, ")").trim();
        return `<button type="button" class="port-chip-btn${isCur ? " is-active" : ""}" data-modal-port="${p.port}" data-modal-proto="${escapeHtml(p.protocol || "auto")}">● ${p.port} · ${escapeHtml(cleanHint)} (${protoTag})${isCur ? " [当前]" : ""}</button>`;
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
    clearActiveModalFinish(finish);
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

  setActiveModalFinish(finish);
  document.addEventListener("keydown", onKey, true);
  backdrop.addEventListener("click", onBackdrop);

  document.body.classList.add("modal-open");
  backdrop.classList.add("open");
  backdrop.setAttribute("aria-hidden", "false");
  setTimeout(() => {
    if (!closed && portInput) portInput.focus();
  }, 30);
}

export function resolveRecommendedRepairTarget(d, preferredCode = "") {
  const issues = (d && d.issues) || [];
  const fixes = (d && d.auto_fixes) || [];
  const codes = new Set(issues.map(i => i.code));
  const disc = (d && d.clients && d.clients.discovered_proxy_ports) || [];
  const fallbackIssueCode = (d && d.causal && d.causal.root_cause && d.causal.root_cause.code) || (issues[0] && issues[0].code) || "";
  const rawCode = preferredCode || (codes.has("PROXY_PORT_MISMATCH") ? "PROXY_PORT_MISMATCH" : (fixes.length ? fixes[0].id : fallbackIssueCode));
  const fixActionAlias = {
    winhttp_reset: "ORPHAN_WINHTTP", tun_conflict: "TUN_AND_SYSPROXY_BOTH_ACTIVE", client_mode: "CLIENT_RUNTIME_MODE_MISMATCH",
    proxy_node_check: "PROXY_NODE_UNREACHABLE", gateway_check: "MULTI_GATEWAY_CONFLICT", ipv6_check: "IPV6_BLACKHOLE_RISK",
    watt_conflict: "WATT_TOOLKIT_CONFLICT", pac_check: "PAC_CONFIGURED", uwp_loopback_check: "UWP_LOOPBACK_BLOCKED",
    firewall_check: "WINDOWS_FIREWALL_BLOCK_RISK", ca_env_check: "ENTERPRISE_CA_CONFLICT", mtu_check: "MTU_BLACKHOLE_RISK", udp_check: "UDP_QUIC_BLOCKED",
  };
  const code = fixActionAlias[rawCode] || rawCode;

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
  if (code === "snippets" || code.startsWith("snippets:")) {
    const mode = code.includes(":") ? (code.split(":")[1] || "ps") : "ps";
    if (mode === "git") {
      return {
        cardId: "cardCmdSnippets",
        btnSelector: '#cardCmdSnippets [data-arg="gitCmdBox"]',
        title: "复制 Git 代理配置命令",
        desc: "已高亮定位 Git 代理配置命令，点击即可复制到剪贴板；也可切换上方多 Shell / IDE 模板。",
      };
    }
    return {
      cardId: "cardCmdSnippets",
      btnSelector: "#btnCopyCliEnv",
      shellMode: mode,
      title: mode === "wsl2" ? "复制 WSL2 / 宿主机代理配置模板" : "复制终端 / IDE 代理配置模板",
      desc: "已为你自动切到对应配置模板，点击下方高亮按钮即可一键复制（纯只读不写盘）。",
    };
  }
  const readOnlyGuides = {
    DEV_ENV_PROXY_CONFLICT: ["cardCmdSnippets", "#btnCopyCliEnv", "检测到开发工具链残留死代理（只读审计）", "不自动改写用户工具配置：可到第 1 页「只读透视」复制精确清理命令，或在下方复制统一的 Shell / IDE 代理模板。"],
    DEV_ENV_MIRROR_CERT_CONFLICT: ["cardCmdSnippets", "#btnCopyCliEnv", "检测到开发工具镜像源或证书配置异常", "请到第 1 页「只读透视」查看对应工具配置路径与修复建议，备份后再手动调整。"],
    dev_env_check: ["cardCmdSnippets", "#btnCopyCliEnv", "建议按只读审计命令处理开发工具代理/镜像配置", "请到第 1 页「只读透视」复制清理命令，或在下方复制统一的 Shell / IDE 代理模板。"],
    CAPTIVE_PORTAL_DETECTED: ["cardSyncOverride", "#btnIntranetBypass", "请先在浏览器完成校园网 / 公共 Wi-Fi 网页登录", "若登录门户被代理拦截，可点击下方「校园网 / 内网一键直连」备份并放行内网网段。"],
    VPN_TUNNEL_SPLIT_CONFLICT: ["cardSyncOverride", "#btnIntranetBypass", "检测到多网卡 VPN 隧道与代理分流冲突", "建议仅保留一个 TUN/VPN 出口，或点击下方「校园网 / 内网一键直连」为企业内网段追加直连绕过。"],
    vpn_split_check: ["cardSyncOverride", "#btnIntranetBypass", "建议排查 VPN 隧道与代理分流冲突", "可点击下方「校园网 / 内网一键直连」补充内网绕过规则，避免内网流量误走代理。"],
    MTU_BLACKHOLE_RISK: ["cardClashYaml", "#btnCopyClashYaml", "检测到路径 MTU 黑洞或虚拟网卡 MTU 过高", "建议在代理客户端将 TUN / 虚拟网卡 MTU 调低至 1380~1420，避免游戏或语音大包断流。"],
    UDP_QUIC_BLOCKED: ["cardClashYaml", "#btnCopyClashYaml", "检测到 UDP / QUIC 语音或游戏实时通道受阻", "HTTP 系统代理不转发 UDP：请在代理客户端开启 TUN 模式或 UDP 转发，必要时复制下方分流片段。"],
    UWP_LOOPBACK_BLOCKED: ["cardCmdSnippets", "#btnCopyCliEnv", "检测到 UWP / Microsoft Store 回环代理受阻", "请在代理客户端点击「UWP 回环解锁」或开启 TUN 模式，也可在第 1 页「只读透视」复制 CheckNetIsolation 命令。"],
    WINDOWS_FIREWALL_BLOCK_RISK: ["cardCmdSnippets", "#btnCopyCliEnv", "检测到 Windows 防火墙出站/入站严格阻断策略", "请在「高级安全 Windows Defender 防火墙」核查活动配置档的出站/入站默认操作并放行代理内核。"],
    ENTERPRISE_CA_CONFLICT: ["cardCmdSnippets", "#btnCopyCliEnv", "检测到企业审查 CA 或代理证书环境变量冲突", "请到第 1 页「只读透视」核对冲突证书变量与企业 CA 合并建议后再调整。"],
    ORPHAN_WINHTTP: ["cardCmdSnippets", "#btnCopyDnsCmd", "检测到系统 WinHTTP 代理指向已失效端口", "WinHTTP 影响微软商店与系统更新：请以管理员运行 `netsh winhttp reset proxy`（当前卡片可复制系统网络排障命令）。"],
    TUN_AND_SYSPROXY_BOTH_ACTIVE: ["cardClashYaml", "#btnCopyClashYaml", "检测到 TUN 虚拟网卡与系统代理同时开启", "两者并行易造成双层接管与游戏 UDP 丢包：请在代理客户端内关闭系统代理（仅保留 TUN）或关闭 TUN 后复测。"],
    CLIENT_RUNTIME_MODE_MISMATCH: ["cardClashYaml", "#btnCopyClashYaml", "代理客户端内存运行模式非「规则 (Rule)」模式", "请切到第 5 页「内核控制台」一键切回 Rule 模式，避免国内或海外流量被全盘强制直连/代理。"],
    PROXY_NODE_UNREACHABLE: ["cardClashYaml", "#btnCopyClashYaml", "本地代理端口存活，但上游节点无法连通目标网站", "请到第 5 页「内核控制台」测速并切换可用节点，或在首页对比其它监听端口后复测。"],
    MULTI_GATEWAY_CONFLICT: ["cardSyncOverride", "#btnIntranetBypass", "检测到多个激活物理默认网关（Wi-Fi / 有线 / 热点并行）", "多网关并行易引发出口跳变与登录态失效：建议仅保留主上网网卡，或确认内网网段直连规则。"],
    IPV6_BLACKHOLE_RISK: ["cardCmdSnippets", "#btnFlushDnsNow", "检测到 IPv6 黑洞风险（域名有 AAAA 解析但无 IPv6 默认网关）", "建议先刷新 DNS 缓存并检查网卡 IPv6 设置，或在代理客户端关闭故障 IPv6 出站以消除 3~5 秒卡顿。"],
    WATT_TOOLKIT_CONFLICT: ["cardClashYaml", "#btnCopyClashYaml", "检测到 Watt Toolkit (Steam++) 与其它代理并行运行", "两者易争抢 443 端口与证书拦截：建议保留一个加速/代理工具即可，或按下方分流规则放行 Steam 直连。"],
    PAC_CONFIGURED: ["cardClearOrphan", "#btnClearOrphan", "系统当前启用了独立 PAC 自动代理脚本", "PAC 规则优先级独立于常规端口开关；若 PAC 地址不再需要或来源不明，可在此安全备份并清理。"],
    NETWORK_UNREACHABLE_ALL: ["cardCmdSnippets", "#btnFlushDnsNow", "直连与代理全部通道均不可达", "请先检查物理网线/Wi-Fi、系统时间校准及防火墙出站策略，也可先尝试一键刷新本机 DNS 缓存。"],
    ENDPOINT_UNSTABLE: ["cardClashYaml", "#btnCopyClashYaml", "部分目标端点存在高延迟拥堵或偶发丢包", "可到第 5 页切换更稳定的上游节点，或使用深度测速对比直连/代理线路质量。"],
  };
  const hasExplicitNonFixTarget = Boolean(
    preferredCode && (
      code === "CLIENT_CONFIG_DRIFT" || code === "STALE_FAKE_IP_DNS" || code === "HOSTS_OVERRIDE_CONFLICT" || readOnlyGuides[code]
    )
  );
  if (fixes.length && !hasExplicitNonFixTarget) {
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
  if (readOnlyGuides[code]) {
    const [cardId, btnSelector, title, desc] = readOnlyGuides[code];
    return { cardId, btnSelector, title, desc };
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

export function clearRepairSpotlight() {
  document.querySelectorAll(".repair-spotlight").forEach(el => el.classList.remove("repair-spotlight"));
  document.querySelectorAll(".guide-btn-pulse").forEach(el => el.classList.remove("guide-btn-pulse"));
  document.querySelectorAll(".guide-pointer-tag").forEach(el => el.remove());
}

export function renderRepairGuideBanner(d, preferredCode = "") {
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

export async function runRepairRecheck() {
  state.lastRepairNote = "已重新扫描验证当前网络状态";
  await runScan(false);
  const banner = document.getElementById("repairGuideBanner");
  if (banner && banner.style.display !== "none") {
    banner.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}

export function showPostCopyGuide(title, desc, extraActionsHtml = "") {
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

export const CLIENT_PATCH_GUIDES = {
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
    openKeywords: ["mihomo", "clash party"],
  },
  flclash: {
    name: "FlClash / CuteCloud",
    defaultFmt: "bypass",
    menuPath: "方案 A（改直连白名单，最简单）：设置 (Settings) → 网络 (Network) → 绕过域名 (Bypass Domain)  ｜  方案 B（改内核分流）：配置 (Profiles) → 覆写 / 脚本 (Override / Script)",
    steps: "如果只是解决国内网站/国服游戏绕远路，直接选「纯域名列表 (专贴 Bypass 框)」贴入绕过域名后，把系统代理关掉再重开一次即可；若需同时控制海外走代理，请切到「Clash JS 覆写脚本」或「prepend-rules」贴进配置覆写。",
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
  hiddify: {
    name: "Hiddify",
    defaultFmt: "singbox",
    menuPath: "设置 (Settings) → 路由选项 (Routing Options) → 绕过列表 / 自定义路由规则 (sing-box JSON)",
    steps: "已自动切到只读「sing-box JSON」直连片段（不自动改写客户端文件）：复制后贴入自定义路由或切到「纯域名列表」贴入绕过列表。",
    warn: "⚠️ 只读提示：Hiddify 基于 sing-box 内核，切勿粘贴 Clash YAML；本面板仅提供可复制片段，绝不自动写入第三方配置。",
    openKeywords: [],
  },
  gui_for_singbox: {
    name: "GUI.for.SingBox / sing-box",
    defaultFmt: "singbox",
    menuPath: "配置 / 规则集 (Profiles / Rulesets) → 路由规则 (Route Rules) → 导入 sing-box JSON",
    steps: "已自动切到只读「sing-box JSON」直连片段：复制后在路由规则中合并直连域与代理域即可。",
    warn: "⚠️ 只读提示：GUI.for.SingBox 使用 JSON route.rules 语法，绝不自动改写客户端文件。",
    openKeywords: [],
  },
  shadowsocks_windows: {
    name: "Shadowsocks-Windows",
    defaultFmt: "ss_user_rule",
    menuPath: "托盘右键 → PAC → 编辑用户规则 (Edit User Rule / user-rule.txt)",
    steps: "已生成只读 PAC 例外规则（@@||域名 强制直连）：复制后追加到 user-rule.txt；若开全局模式，请切到「Bypass 纯域名」同步系统白名单。",
    warn: "⚠️ 只读提示：Shadowsocks-Windows 不支持 Clash/sing-box 规则，仅读取 user-rule.txt 或系统代理 Bypass。",
    openKeywords: [],
  },
  karing: {
    name: "Karing",
    defaultFmt: "karing_json",
    menuPath: "设置 (Settings) → 分流 (Diversion) → 自定义分流规则 / 绕过列表",
    steps: "已自动切到只读「Karing 分流 JSON」直连片段：复制后在分流设置中导入或粘贴直连域名。",
    warn: "⚠️ 只读提示：Karing 基于 sing-box 内核，本面板仅生成只读可复制片段，绝不修改客户端文件。",
    openKeywords: [],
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

export function detectClientKeyFromReport(report) {
  const procs = ((report && report.clients && report.clients.active_processes) || []).map(x => String(x || "").toLowerCase());
  const cfgs = ((report && report.clients && report.clients.detected_configs) || [])
    .filter(c => c && c.found)
    .map(c => String(c.client || "").toLowerCase());
  const all = [...procs, ...cfgs];
  if (all.some(s => s.includes("cutecloud") || s.includes("flclash"))) return { key: "flclash", raw: procs.find(s => s.includes("cutecloud") || s.includes("flclash")) || "FlClash / CuteCloud" };
  if (all.some(s => s.includes("verge") || s.includes("nyanpasu"))) return { key: "clash_verge", raw: procs.find(s => s.includes("verge") || s.includes("nyanpasu")) || "Clash Verge Rev" };
  if (all.some(s => s.includes("mihomo-party") || s.includes("mihomo party") || s.includes("clash party") || s.includes("clash-party"))) return { key: "mihomo_party", raw: procs.find(s => s.includes("mihomo") || s.includes("party")) || "Mihomo Party / Clash Party" };
  if (all.some(s => s.includes("v2rayn"))) return { key: "v2rayn", raw: procs.find(s => s.includes("v2rayn")) || "v2rayN" };
  if (all.some(s => s.includes("nekoray") || s.includes("nekobox"))) return { key: "nekobox", raw: procs.find(s => s.includes("neko")) || "NekoRay / NekoBox" };
  if (all.some(s => s.includes("hiddify"))) return { key: "hiddify", raw: procs.find(s => s.includes("hiddify")) || "Hiddify" };
  if (all.some(s => s.includes("gui.for.singbox") || s.includes("sing-box"))) return { key: "gui_for_singbox", raw: procs.find(s => s.includes("singbox") || s.includes("sing-box")) || "GUI.for.SingBox" };
  if (all.some(s => s.includes("shadowsocks"))) return { key: "shadowsocks_windows", raw: procs.find(s => s.includes("shadowsocks")) || "Shadowsocks-Windows" };
  if (all.some(s => s.includes("karing"))) return { key: "karing", raw: procs.find(s => s.includes("karing")) || "Karing" };
  return { key: null, raw: "" };
}

export function findDetectedConfigForClient(clientKey) {
  const g = CLIENT_PATCH_GUIDES[clientKey];
  if (!g || !g.openKeywords || !g.openKeywords.length) return null;
  const cfgs = (state.report && state.report.clients && state.report.clients.detected_configs) || [];
  return cfgs.find(c => {
    if (!c || !c.found) return false;
    const low = String(c.client || "").toLowerCase();
    return g.openKeywords.some(kw => low.includes(kw));
  }) || null;
}

export function renderPatchClientGuide() {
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
    : (key === "shadowsocks_windows"
      ? `<button type="button" class="small secondary" data-act="select-patch-fmt" data-arg="ss_user_rule">切到 user-rule.txt</button><button type="button" class="small secondary" data-act="select-patch-fmt" data-arg="bypass">切到 Bypass 纯域名</button>`
      : (key === "karing" ? `<button type="button" class="small secondary" data-act="select-patch-fmt" data-arg="karing_json">切到 Karing 分流 JSON</button><button type="button" class="small secondary" data-act="select-patch-fmt" data-arg="bypass">切到 Bypass 纯域名</button>` : ""));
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

export function selectPatchClient(clientKey, { autoSwitchFormat = true, userPicked = false } = {}) {
  const key = CLIENT_PATCH_GUIDES[clientKey] ? clientKey : "other";
  state.patchClient = key;
  if (userPicked) state.patchClientManual = true;
  if (autoSwitchFormat) {
    const defFmt = CLIENT_PATCH_GUIDES[key].defaultFmt || "clash_prepend";
    selectPatchFormat(defFmt);
  }
  renderPatchClientGuide();
}

export function syncPatchClientFromReport(report) {
  if (!state.patchClientManual) {
    const det = detectClientKeyFromReport(report);
    if (det.key) {
      selectPatchClient(det.key, { autoSwitchFormat: true, userPicked: false });
      return;
    }
  }
  renderPatchClientGuide();
}

export function askAiForClientMenu() {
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

export async function openClientConfigFolderNow(clientName) {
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

export async function syncClientBypassNow(clientName) {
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
          if ((pp && pp.wininet && pp.wininet.port_alive) || (pp && Array.isArray(pp.alive_ports) && pp.alive_ports.length > 0)) {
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

export function spotlightRepairTarget(cardId, btnSelector) {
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

export function goToRecommendedRepair(preferredCode = "") {
  switchTab("repair", document.querySelectorAll(".nav-btn")[2]);
  const guide = renderRepairGuideBanner(state.report, preferredCode);
  if (guide) {
    if (guide.shellMode) selectCliShellTab(guide.shellMode);
    setTimeout(() => spotlightRepairTarget(guide.cardId, guide.btnSelector), 40);
  }
}

export function selectPatchFormat(fmt) {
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
    } else if (state.patchFormat === "ss_user_rule") {
      box.textContent = s.ss_user_rule_text || s.bypass_domains_text || "";
    } else if (state.patchFormat === "karing_json") {
      box.textContent = s.karing_json || s.singbox_json || "";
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

export async function loadSnippets(proxyServer) {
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

export function selectCliShellTab(mode) {
  state.cliShellMode = mode || "ps";
  const s = state.snippets || {};
  const tplMap = (s.shell_ide_templates && s.shell_ide_templates.templates) || {};
  const tplKeyMap = { ps: "powershell7", bash: "git_bash", wsl2: "wsl2", vscode: "vscode", jetbrains: "jetbrains", docker_desktop: "docker_desktop" };
  const tpl = tplMap[tplKeyMap[state.cliShellMode]];
  const cliEl = document.getElementById("cliEnvBox");
  const hintEl = document.getElementById("cliEnvHint");
  const btn = document.getElementById("btnCopyCliEnv");
  if (cliEl) {
    if (state.cliShellMode === "cmd") cliEl.textContent = s.cli_env_cmd_shell || s.cli_env_cmd || "";
    else if (tpl && tpl.snippet) cliEl.textContent = tpl.snippet;
    else if (state.cliShellMode === "bash") cliEl.textContent = s.cli_env_bash || s.cli_env_cmd || "";
    else cliEl.textContent = s.cli_env_ps || s.cli_env_cmd || "";
  }
  if (hintEl) {
    hintEl.textContent = tpl ? `只读配置模板 · 适用位置：${tpl.target}` : (state.cliShellMode === "cmd" ? "只读命令 · Windows CMD 当前窗口临时变量" : "");
  }
  document.querySelectorAll('#cardCmdSnippets [data-act="select-shell"]').forEach(b => {
    b.classList.toggle("active", b.dataset.arg === state.cliShellMode);
  });
  if (btn) {
    const labelMap = { ps: "PowerShell 7", cmd: "CMD", bash: "Git Bash", wsl2: "WSL2", vscode: "VS Code", jetbrains: "JetBrains", docker_desktop: "Docker" };
    btn.textContent = `复制 ${labelMap[state.cliShellMode] || "终端"} 配置模板`;
    delete btn.dataset._origLabel;
  }
}

export async function copyTextById(id, btnEl = null) {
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
      ss_user_rule: "Shadowsocks user-rule.txt 规则",
      karing_json: "Karing 分流规则 JSON",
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

export function renderRepairChecklist(d) {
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

export async function runSelectedRepairPlan() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const checked = Array.from(document.querySelectorAll(".repair-plan-chk:checked")).map(el => el.value);
  if (!checked.length) {
    toast("请至少勾选一项要修复的内容");
    return;
  }
  const allFixes = (state.report && state.report.auto_fixes) || [];
  const chosen = allFixes.filter(f => checked.includes(f.id));
  const preview = chosen.map((f, i) => `${i + 1}. ${f.label}\n   ↳ ${f.target_summary || ""}`).join("\n");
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

export async function refreshAuditLogs() {
  const box = document.getElementById("auditLogBox");
  if (!box) return;
  try {
    const res = await api("/api/security/audit");
    const logs = res.logs || [];
    box.textContent = logs.length ? logs.join("\n") : "暂无系统改动记录";
  } catch (_) { /* 静默 */ }
}

export async function resetLocalPrivacyHistory() {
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

export function getClientSyncSteps(clientName, missingCount, hasDanger) {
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

export function renderClientDriftPanel(d) {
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

export async function clearDeadEnv() {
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

export function renderBackups() {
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

export async function previewBackupDetail(filename) {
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

export async function disableWpadNow() {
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

export async function addCustomBypassNow() {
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

export function downloadCurrentPatch() {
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
    ss_user_rule: ["netcompass-ss-user-rule.txt", "text/plain;charset=utf-8"],
    karing_json: ["netcompass-karing-rules.json", "application/json;charset=utf-8"],
    bypass: ["netcompass-bypass-domains.txt", "text/plain;charset=utf-8"],
  };
  const [fname, mime] = metaMap[fmt] || metaMap.clash_prepend;
  triggerBlobDownload(new Blob([txt + "\n"], { type: mime }), fname);
  toast(`已下载分流补丁文件：${fname}`, "ok");
}

export async function clearOrphan() {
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

export async function syncOverride() {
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

export async function restoreBackup(filename) {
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

export async function changeServerPort() {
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
      let targetUrl = res.new_url;
      try {
        if (document.documentElement.dataset.embed === "1") {
          const u = new URL(res.new_url);
          u.pathname = "/embed";
          u.search = window.location.search || "";
          targetUrl = u.toString();
        }
      } catch (_) {}
      setTimeout(() => { window.location.href = targetUrl; }, 450);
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

export async function runAutoFix() {
  if (state.repairBusy) { toast("正在执行修复操作，请稍候..."); return; }
  const fixes = (state.report && state.report.auto_fixes) || [];
  const preview = fixes.map((f, i) => `${i + 1}. ${f.label}\n   ↳ ${f.target_summary || ""}`).join("\n");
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

export async function flushDnsNow() {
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

export async function applyIntranetBypass() {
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

export async function wipeAllLocalData() {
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
    safeStorageRemove(sessionStorage, "wnd_kernel_ctrl");
    safeStorageRemove(sessionStorage, "wnd_kernel_secret");
    const keyEl = document.getElementById("aiKey");
    if (keyEl) keyEl.value = "";
    const qEl = document.getElementById("aiQuestion");
    if (qEl) qEl.value = "";
    clearAiChat(true);
    if (typeof clearScreenshot === "function") clearScreenshot();
    ["errMatcherInput", "procTraceInput", "appQuickQueryInput", "rawLogExtractInput", "epFilterInput", "customBypassInput", "kernelCtrlInput", "kernelSecretInput", "kernelConnFilter", "subAuditInput"].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    const subBadge = document.getElementById("subAuditFileBadge");
    if (subBadge) { subBadge.style.display = "none"; subBadge.innerHTML = ""; }
    const subRes = document.getElementById("subAuditResult");
    if (subRes) subRes.innerHTML = "";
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

export async function previewRepairDiff() {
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

export async function generateScopedLauncherCmd(silent = false) {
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

export async function downloadScopedBat() {
  const res = await generateScopedLauncherCmd(true);
  if (!res || !state.scopedBatScript) return;
  const blob = new Blob([state.scopedBatScript], { type: "text/plain;charset=utf-8" });
  triggerBlobDownload(blob, "netcompass-scoped-proxy.bat");
  toast("已下载 netcompass-scoped-proxy.bat");
}

export async function clearCaEnvNow() {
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

export async function clearDevToolNow() {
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

export async function loadMcpConfig() {
  try {
    const cfg = await api("/api/mcp/config");
    state.mcpConfig = cfg;
    selectMcpFormat(state.mcpFormat || "cursor");
  } catch (_) { /* 静默保留默认模板 */ }
}

export function selectMcpFormat(fmt) {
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
