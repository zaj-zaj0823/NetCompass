// NetCompass v0.2.0 ES Module — scan.mjs
import { renderAutoFixButton } from "./ai.mjs";
import { loadSnippets, refreshAuditLogs, renderClientDriftPanel, renderRepairChecklist, renderRepairGuideBanner, renderRepairOutcomeIfPending, syncPatchClientFromReport } from "./repair.mjs";
import { api, escapeHtml, safeStorageSet, state } from "./state.mjs";
import { renderSentinelState, toast } from "./ui.mjs";

export function plainRouteText(route) {
  if (route === "direct") return "直接联网（不走代理）";
  if (route === "proxy") return "走代理加速通道";
  if (route === "tun_or_direct") return "直接连或走虚拟网卡";
  return route;
}

export function _readPrevEpMap() {
  try {
    const raw = sessionStorage.getItem("wnd_prev_endpoints");
    return raw ? JSON.parse(raw) : {};
  } catch (_) {
    return {};
  }
}

export function _pickPrimaryProbe(ep) {
  if (!ep) return null;
  if (ep.effective_route === "proxy" && ep.proxy) return ep.proxy;
  return ep.direct || ep.proxy || null;
}

export function _savePrevEpMap(endpoints) {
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

export function _analyzeChannel(probe) {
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

export function plainConclusion(ep) {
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

export function plainIssueCopy(issue) {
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
    EMPTY_PROXY_SERVER: {
      title: "系统代理开关已开启但代理地址为空（会导致应用连网异常）",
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
    CAPTIVE_PORTAL_DETECTED: {
      title: "当前处于未登录的校园网 / 公共 Wi-Fi 认证门户拦截状态",
      action: "请先在浏览器完成网页认证登录",
      tab: "ai",
    },
    DEAD_DEV_TOOL_PROXY: {
      title: "Git / npm 自己的全局配置里还留着死代理端口",
      action: "去第 3 页一键清理 Git/npm 死代理",
      tab: "repair",
    },
    DEV_ENV_PROXY_CONFLICT: {
      title: "uv / pip / conda / cargo / go / Gradle / Maven 配置里残留了死代理端口",
      action: "按只读审计命令备份并清理对应工具代理配置",
      tab: "ai",
    },
    DEV_ENV_MIRROR_CERT_CONFLICT: {
      title: "开发工具镜像源冲突/已废弃或独立证书路径失效",
      action: "查看只读审计提示并统一镜像或修复证书路径",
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
      action: "去第 5 页一键切回 Rule 模式",
      tab: "kernel",
    },
    CA_ENV_CONFLICT: {
      title: "命令行 TLS/CA 证书环境变量指向失效路径（Git/pip/Node 易报 SSL 错）",
      action: "去第 3 页一键清理失效证书变量",
      tab: "repair",
    },
    ENTERPRISE_CA_CONFLICT: {
      title: "企业 SSL 审查根证书或代理 CA 环境变量存在覆盖/混用冲突",
      action: "查看合并根证书与绕行建议",
      tab: "ai",
    },
    VPN_TUNNEL_SPLIT_CONFLICT: {
      title: "多网卡 VPN 隧道与代理通道存在分流或路由优先级冲突",
      action: "查看 VPN 分流与内网白名单建议",
      tab: "ai",
    },
    WINDOWS_FIREWALL_BLOCK_RISK: {
      title: "Windows 防火墙配置档设置了阻止出站或始终阻止入站",
      action: "检查高级安全防火墙出站与入站默认策略",
      tab: "ai",
    },
    UWP_LOOPBACK_BLOCKED: {
      title: "Microsoft Store / Xbox 等 UWP 应用缺少本机代理回环豁免",
      action: "在代理客户端执行 UWP 回环解锁或开启 TUN 模式",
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
    MTU_BLACKHOLE_RISK: {
      title: "检测到路径 MTU 黑洞或虚拟网卡 MTU 过高（易引发游戏/语音大包卡死掉线）",
      action: "查看 TUN/VPN MTU 调优建议",
      tab: "ai",
    },
    UDP_QUIC_BLOCKED: {
      title: "检测到 UDP / QUIC 语音或游戏实时通道受阻（HTTP 系统代理不转发 UDP）",
      action: "开启代理客户端 TUN 或 UDP 转发后复测",
      tab: "ai",
    },
    PROXY_NODE_UNREACHABLE: {
      title: "代理软件本地端口存活，但当前选中的海外节点连不上目标网站",
      action: "去第 5 页并发测速并一键切节点",
      tab: "kernel",
    },
    ENDPOINT_UNSTABLE: {
      title: "部分目标网站当前线路波动、偶发丢包或高延迟拥堵",
      action: "深度测速或问 AI 分析",
      tab: "ai",
    },
  };
  return map[issue.code] || { title: issue.title, action: "查看详情或问 AI", tab: "ai" };
}

export function fmtProbeDetail(probe) {
  if (!probe) return "未开代理";
  if (!probe.ok) return `失败(${probe.error || "超时"})`;
  if (probe.rounds && probe.rounds > 1) {
    return `HTTP ${probe.status_code} | 均${probe.avg_ms}ms · 抖动${probe.jitter_ms}ms · 丢包${probe.loss_pct}%`;
  }
  return `HTTP ${probe.status_code} (${probe.latency_ms}ms)`;
}

export function clearScanTimers() {
  for (const tid of state.scanTimers) clearTimeout(tid);
  state.scanTimers = [];
}

export function setTopoStageBadge(text, badgeCls = "b-mono") {
  const b = document.getElementById("topoStageBadge");
  if (!b) return;
  b.className = `badge ${badgeCls}`;
  b.textContent = text;
}

export function renderScanningTopology(stageIdx) {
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

export function beginScanVisualFlow(deep) {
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

export function triggerOverviewWaterfall() {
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

export function renderKpiWininet(w, wh) {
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

export function renderKpiEnv(ev, dev, ca, devEnv = null, entCa = null) {
  if (!ev) return;
  const evCount = Object.keys(ev.vars || {}).length;
  const deadDev = (dev && dev.dead_entries && dev.dead_entries.length) || 0;
  const brokenCa = (ca && ca.broken_ca_vars && ca.broken_ca_vars.length) || 0;
  const devEnvDead = (devEnv && devEnv.dead_proxies && devEnv.dead_proxies.length) || 0;
  const devEnvConf = ((devEnv && devEnv.mirror_conflicts && devEnv.mirror_conflicts.length) || 0)
    + ((devEnv && devEnv.cert_issues && devEnv.cert_issues.length) || 0);
  const entCaConf = Boolean(entCa && entCa.has_conflict);
  const hasWarn = Boolean(deadDev || brokenCa || devEnvDead || devEnvConf || entCaConf);
  document.getElementById("kEnv").innerHTML = (ev.dead_vars && ev.dead_vars.length)
    ? '<span class="badge b-bad">发现失效环境变量</span>'
    : (hasWarn ? '<span class="badge b-warn">开发工具/证书有风险</span>' : (evCount ? '<span class="badge b-ok">开发工具代理正常</span>' : '<span class="badge b-mono">跟随系统默认</span>'));
  document.getElementById("kEnvSub").textContent = (ev.dead_vars && ev.dead_vars.length)
    ? "git / pip 可能会报连接失败"
    : (entCaConf
      ? "企业/代理 CA 证书变量存在覆盖冲突"
      : (brokenCa
        ? "证书环境变量路径已失效"
        : (devEnvDead
          ? `uv/pip/cargo/go 等残留 ${devEnvDead} 项死代理`
          : (deadDev
            ? `Git/npm 残留 ${deadDev} 项死代理`
            : (devEnvConf ? `开发工具镜像或证书异常 ${devEnvConf} 项` : (evCount ? `已配置 ${evCount} 个命令行代理变量` : "没有残留的命令行死端口"))))));
  document.getElementById("tEnv").textContent = `Env=${Object.keys(ev.vars || {}).join(", ") || "none"} | DevDead=${deadDev + devEnvDead} | CA=${brokenCa + (entCaConf ? 1 : 0)}`;
}

export function renderKpiRuntime(tun, hosts, clients) {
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

export function buildEndpointRowHtml(ep, customProxy) {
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

  const xrayBtn = ep.host
    ? `<button type="button" class="ep-mini-btn secondary" data-act="inspect-rule-hit" data-arg="${escapeHtml(ep.host)}" title="跳到「5. 内核与客户端联动」透视 ${escapeHtml(ep.host)} 命中了订阅里哪条规则与出口节点">🔍 查规则命中</button>`
    : "";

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
        <div style="display:flex; flex-wrap:wrap; gap:5px; align-items:center;">${routeSwitchBtn}${xrayBtn}</div>
      </div>
    </td>
    <td class="tech-only muted">
      <div>${escapeHtml(ep.host)} · DNS ${escapeHtml(dnsTxt + dohTxt)}</div>
      <div>直连: ${escapeHtml(dTxt)} | 代理: ${escapeHtml(pTxt)}${escapeHtml(cTxt)}</div>
    </td>
  `;
}

export function setEndpointFilter(mode) {
  state.epFilterMode = mode || "all";
  document.querySelectorAll('#epFilterBar [data-act="filter-ep"]').forEach(btn => {
    btn.classList.toggle("active", btn.dataset.arg === state.epFilterMode);
  });
  renderFilteredEndpoints();
}

export function renderFilteredEndpoints(flashAppId = "", flashEpId = "") {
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

export function renderSystemDetailInspector(d) {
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
  const adv = (d.layers && d.layers.advanced_udp_mtu) || {};
  const advTxt = adv.summary ? `<div class="muted">UDP / MTU 探测：${escapeHtml(adv.summary)}</div>` : "";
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

  const devEnv = (d.layers && d.layers.dev_env_audit) || {};
  const ent = (d.layers && d.layers.enterprise_net) || {};
  const vpn = ent.vpn_tunnels || {};
  const entCa = ent.ca_conflict || {};
  const uwpFw = ent.uwp_firewall || {};
  const fw = (d.layers && d.layers.windows_firewall) || uwpFw.firewall || {};
  const devFindings = (devEnv.findings || []).slice(0, 4).map(f => `${f.title || ""}${f.config_path ? ` (${f.config_path})` : ""}`).filter(Boolean);
  const devCmds = (devEnv.cleanup_commands || []).slice(0, 3);
  const devEnvHtml = (devEnv.has_issues || devFindings.length)
    ? `<div class="sys-detail-box" style="margin-top:8px;"><strong>🛠️ 开发工具链只读审计（${escapeHtml(devEnv.summary || "发现待处理项")}）</strong><div class="muted" style="margin-top:4px;">${devFindings.map(x => `<div>• ${escapeHtml(x)}</div>`).join("")}</div>${devCmds.map(cmd => `<div style="display:flex;align-items:center;gap:6px;margin-top:4px;"><code style="flex:1;overflow:auto;">${escapeHtml(cmd)}</code><button type="button" class="small secondary" data-act="copy-raw-arg" data-arg="${escapeHtml(cmd)}">📋 复制</button></div>`).join("")}</div>`
    : "";
  const entLines = [
    (vpn.active_vpn_families && vpn.active_vpn_families.length) ? `活跃 VPN/组网隧道：${vpn.active_vpn_families.join("、")}` : "",
    (entCa.has_conflict && entCa.enterprise_vendors && entCa.enterprise_vendors.length) ? `企业/代理 CA 环境：${entCa.enterprise_vendors.join("、")}` : "",
    fw.has_blocking_risk ? `防火墙风险配置档：${[...(fw.outbound_blocked_profiles || []), ...(fw.inbound_block_all_profiles || [])].join("、") || "已启用严格阻断"}` : "",
    uwpFw.uwp_loopback_blocked ? `UWP 回环受阻（缺失：${(uwpFw.missing_core_uwp || []).slice(0, 3).join(", ") || "Store/Xbox"}）` : "",
  ].filter(Boolean);
  const uwpCmds = (uwpFw.copyable_commands || []).slice(0, 2);
  const entHtml = (entLines.length || uwpCmds.length)
    ? `<div class="sys-detail-box" style="margin-top:8px;"><strong>🏢 企业网络 / VPN / 防火墙与 UWP 回环</strong><div class="muted" style="margin-top:4px;">${entLines.map(x => `<div>• ${escapeHtml(x)}</div>`).join("")}</div>${uwpCmds.map(cmd => `<div style="display:flex;align-items:center;gap:6px;margin-top:4px;"><code style="flex:1;overflow:auto;">${escapeHtml(cmd)}</code><button type="button" class="small secondary" data-act="copy-raw-arg" data-arg="${escapeHtml(cmd)}">📋 复制</button></div>`).join("")}</div>`
    : "";

  body.innerHTML = `
    <div class="sys-detail-grid">
      <div class="sys-detail-box">
        <strong>Layer 0 · 物理网卡与网关</strong>
        <div class="muted">活动网卡：${escapeHtml(nicTxt)}</div>
        <div class="muted">默认网关：${escapeHtml(gwTxt)}</div>
        <div class="muted">IPv6 出口：${escapeHtml(ipv6Txt)}</div>
        <div class="muted">系统 DNS：${escapeHtml(dnsTxt)}</div>
        ${advTxt}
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
    ${devEnvHtml}
    ${entHtml}
    ${hostsHtml}
  `;
}

export function renderHealthScoreRing(d) {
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

export function renderDiscoveredPortsBar(d) {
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

export function recordAndRenderScanHistory(d, curAvg) {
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

export async function retestEndpointRow(appId, epId, btnEl) {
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

export function renderIssueItemHtml(i, idx, pacPrev) {
  const copy = plainIssueCopy(i);
  const btnHtml = copy.tab === "ai"
    ? `<button type="button" class="small secondary" data-act="open-ai-issue" data-arg="${idx}">${escapeHtml(copy.action)}</button>`
    : (copy.tab === "kernel"
      ? `<button type="button" class="small secondary" data-act="switch-tab" data-arg="kernel">${escapeHtml(copy.action)}</button>`
      : `<button type="button" class="small secondary" data-act="go-repair" data-arg="${escapeHtml(i.code || "")}">${escapeHtml(copy.action)}</button>`);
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

export async function renderCompletedDiagnostics(d, streamed = false) {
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
  const embedNavBadge = document.getElementById("embedNavBadge");
  const bCls = d.overall_status === "healthy" ? "b-ok" : (d.overall_status === "warning" ? "b-warn" : "b-bad");
  const badgeHtml = d.issues.length ? `<span class="badge ${bCls}">${d.issues.length}</span>` : "";
  if (navBadge) navBadge.innerHTML = badgeHtml;
  if (embedNavBadge) embedNavBadge.innerHTML = badgeHtml;

  renderKpiWininet(d.wininet, d.layers && d.layers.winhttp);
  renderKpiEnv(d.layers && d.layers.env_proxies, d.layers && d.layers.dev_tool_proxies, d.layers && d.layers.ca_env, d.layers && d.layers.dev_env_audit, d.layers && d.layers.enterprise_net && d.layers.enterprise_net.ca_conflict);
  renderKpiRuntime(d.layers && d.layers.tun_adapters, d.layers && d.layers.hosts, d.clients);

  const ibox = document.getElementById("issuesBox");
  if (!d.issues.length) {
    ibox.innerHTML = '<span class="badge b-ok">干干净净，没有发现网络冲突</span>';
  } else {
    const pacPrev = (d.wininet && d.wininet.pac_preview) || [];
    const issueIndexByCode = new Map();
    d.issues.forEach((it, i) => issueIndexByCode.set(`${it.code}:${it.title}`, i));
    const causal = d.causal;
    const hasCasc = Boolean(causal && causal.cascading_symptoms && causal.cascading_symptoms.length);
    const hasConcurrent = Boolean(causal && causal.root_causes && causal.root_causes.length > 1);
    if (causal && causal.has_root_cause && causal.root_cause && (hasCasc || hasConcurrent)) {
      const rc = causal.root_cause;
      const rootIdx = issueIndexByCode.get(`${rc.code}:${rc.title}`) ?? 0;
      const rootIssueObj = d.issues[rootIdx] || d.issues[0];
      const confMap = { high: "高", medium: "中", low: "低" };
      const confTag = rc.confidence ? ` · 置信度${confMap[rc.confidence] || rc.confidence}(${rc.score ?? "--"}分)` : "";
      const peers = hasConcurrent ? causal.root_causes.filter(r => !r.is_primary) : [];
      const peerLine = peers.length
        ? `<div class="muted" style="margin-top:4px;">并发独立根因 (${peers.length})：${peers.slice(0, 3).map(r => `${escapeHtml(r.title || r.code)}(${escapeHtml(String(r.score ?? "--"))}分)`).join(" · ")}</div>`
        : "";
      const cascHtml = (causal.cascading_symptoms || []).map(ci => {
        const ciIdx = issueIndexByCode.get(`${ci.code}:${ci.title}`) ?? 0;
        return renderIssueItemHtml(ci, ciIdx, pacPrev);
      }).join("");
      const indHtml = (causal.independent_issues || []).map(ii => {
        const iiIdx = issueIndexByCode.get(`${ii.code}:${ii.title}`) ?? 0;
        return renderIssueItemHtml(ii, iiIdx, pacPrev);
      }).join("");
      const cascBlock = hasCasc
        ? `<details class="url-guide-box" style="margin-top:10px; margin-bottom:4px;">
          <summary>已自动折叠 ${causal.cascading_symptoms.length} 条连带衍生告警（主根因修好后通常会一起恢复）</summary>
          <div style="margin-top:6px;">${cascHtml}</div>
        </details>`
        : "";
      ibox.innerHTML = `
        <div class="issue-item ${rc.severity === "critical" ? "critical" : ""}" style="border-width:1.5px; border-left-width:4px;">
          <div style="min-width:0; flex:1;">
            <span class="badge ${rc.severity === "critical" ? "b-bad" : "b-warn"}" style="margin-bottom:4px;">🎯 主根因收敛 · ${escapeHtml(rc.layer)}${escapeHtml(confTag)}</span>
            <div><strong>${escapeHtml(plainIssueCopy(rootIssueObj).title)}</strong></div>
            <div class="muted" style="margin-top:3px;">${escapeHtml(rc.explanation)} ${escapeHtml(rc.why_cascading)}</div>
            ${peerLine}
          </div>
          <button type="button" class="small" data-act="go-repair" data-arg="${escapeHtml(rc.code)}">优先处理此根因 →</button>
        </div>
        ${cascBlock}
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

export async function runScan(deep = false) {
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
        renderKpiEnv(p.env_proxies, p.dev_tool_proxies, p.ca_env, p.dev_env_audit);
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

export function renderTopology(d, opts = {}) {
  const svg = document.getElementById("topoSvg");
  if (!svg || !d) return;
  const animate = opts.animate !== false;
  const w = d.wininet || {};
  const layers = d.layers || {};
  const envDead = (layers.env_proxies && layers.env_proxies.dead_vars && layers.env_proxies.dead_vars.length) || 0;
  const winhttpOrphan = Boolean(layers.winhttp && layers.winhttp.orphan);
  const devDead = (layers.dev_tool_proxies && layers.dev_tool_proxies.dead_entries && layers.dev_tool_proxies.dead_entries.length) || 0;
  const caBroken = (layers.ca_env && layers.ca_env.broken_ca_vars && layers.ca_env.broken_ca_vars.length) || 0;
  const devEnvIssues = Boolean(layers.dev_env_audit && layers.dev_env_audit.has_issues);
  const ent = layers.enterprise_net || {};
  const captivePortal = Boolean(layers.network_base && layers.network_base.captive_portal && layers.network_base.captive_portal.detected);
  const fwBlocked = Boolean((layers.windows_firewall && layers.windows_firewall.has_blocking_risk) || (ent.uwp_firewall && ent.uwp_firewall.firewall && ent.uwp_firewall.firewall.has_blocking_risk));
  const uwpBlocked = Boolean(ent.uwp_firewall && ent.uwp_firewall.uwp_loopback_blocked);
  const vpnConf = Boolean(ent.vpn_tunnels && ent.vpn_tunnels.has_conflict);
  const entCaConf = Boolean(ent.ca_conflict && ent.ca_conflict.has_conflict);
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
  const gateCrit = Boolean(w.orphan_proxy || w.orphan_pac || winhttpOrphan || envDead > 0 || captivePortal);
  const gateWarn = Boolean(hostsConf > 0 || devDead > 0 || caBroken > 0 || devEnvIssues || fwBlocked || uwpBlocked || vpnConf || entCaConf || (w.proxy_enable && w.port_alive && tunActive > 0));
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

  const gateSub = captivePortal
    ? "认证门户未登录!"
    : (w.orphan_proxy
      ? "开关残留 (断网源)"
      : (w.orphan_pac
        ? "失效 PAC 脚本!"
        : (winhttpOrphan
          ? "WinHTTP 死代理!"
          : (envDead > 0
            ? "环境变量死端口!"
            : (fwBlocked || uwpBlocked
              ? "防火墙/UWP 回环受限"
              : (vpnConf
                ? "多 VPN 隧道冲突"
                : (devDead > 0 || caBroken > 0 || devEnvIssues || entCaConf
                  ? "开发工具/证书异常"
                  : (tunActive > 0 ? "TUN 虚拟网卡激活" : "WinINet / 环境变量正常"))))))));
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

export function testCustomPort(port) {
  document.getElementById("customPortInput").value = port;
  runScan(false);
}

export function clearCustomPort() {
  const inp = document.getElementById("customPortInput");
  if (!inp) return;
  inp.value = "";
  runScan(false);
}
