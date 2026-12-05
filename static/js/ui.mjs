// NetCompass v0.2.0 ES Module — ui.mjs
import { goToRecommendedRepair } from "./repair.mjs";
import { plainConclusion, plainRouteText, renderTopology } from "./scan.mjs";
import { api, escapeHtml, getCsrfToken, safeStorageSet, state, triggerBlobDownload } from "./state.mjs";

export function replayReveal(el) {
  if (!el) return;
  el.classList.remove("render-reveal");
  void el.offsetWidth;
  el.classList.add("render-reveal");
}

export function inferToastTone(msg) {
  const txt = String(msg || "");
  if (/(失败|报错|错误|异常|无法|无效|死端口|不可撤销)/.test(txt)) return "bad";
  if (/(警告|注意|提示|请先|请至少|请输入|拦截)/.test(txt)) return "warn";
  if (/(已|完成|成功|恢复|清空|导出|下载|复制|新增|刷新)/.test(txt)) return "ok";
  return "info";
}

export function toast(msg, tone) {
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

export function isModalOpen() { return Boolean(_activeModalFinish); }
export function closeActiveModal() { if (_activeModalFinish) _activeModalFinish(null); }
export function setActiveModalFinish(fn) { _activeModalFinish = fn; }
export function clearActiveModalFinish(fn) { if (_activeModalFinish === fn) _activeModalFinish = null; }

export function uiChoice({ title = "请确认操作", message = "", badge = "操作确认", tone = "mono", choices = [] } = {}) {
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

export async function uiConfirm({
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

export function flashButtonCopied(btnEl, label = "✓ 已复制") {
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

export function flashSection(el) {
  if (!el) return;
  el.scrollIntoView({ behavior: "smooth", block: "center" });
  el.classList.remove("section-flash");
  void el.offsetWidth;
  el.classList.add("section-flash");
  clearTimeout(el._flashTimer);
  el._flashTimer = setTimeout(() => el.classList.remove("section-flash"), 1300);
}

export async function copyRawText(txt, okMsg = "已复制到剪贴板", btnEl = null) {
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

export function toggleGeekMode() {
  document.body.classList.toggle("geek", document.getElementById("geekToggle").checked);
}

export function syncThemeToggleLabel() {
  const btn = document.getElementById("btnThemeToggle");
  if (!btn) return;
  const theme = document.documentElement.getAttribute("data-theme") || "ink";
  btn.textContent = theme === "dark" ? "🖌️ 切换宣纸水墨" : "🌙 切换玄墨夜色";
}

export function toggleTheme() {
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

export function switchTab(name, btn) {
  const pane = document.getElementById(`tab-${name}`);
  if (!pane) return;
  document.querySelectorAll(".tab-pane").forEach(el => el.classList.remove("active"));
  void pane.offsetWidth;
  pane.classList.add("active");
  document.querySelectorAll(".nav-btn, .embed-nav-btn").forEach(el => {
    el.classList.toggle("active", el.dataset.arg === name);
  });
  if (btn && !btn.dataset.arg) btn.classList.add("active");
  if (name === "kernel") {
    window.dispatchEvent(new CustomEvent("wnd:kernel-tab-open"));
  }
  if (window.scrollY > 120) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

export function handleTopoJump(idx) {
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

export function renderReadableMarkdown(el, mdText) {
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

export function _posterRoundRect(ctx, x, y, w, h, r) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

export function _posterSafeText(raw, maxLen = 68) {
  let s = String(raw || "")
    .replace(/([A-Za-z]:[\\/]Users[\\/])[^\\/\s"']+/gi, "$1***")
    .replace(/(sk-[A-Za-z0-9_-]{6,})/gi, "***")
    .replace(/((?:https?|socks5h?):\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1***:***@")
    .replace(/\s+/g, " ")
    .trim();
  if (s.length > maxLen) s = s.slice(0, maxLen - 1) + "…";
  return s;
}

export async function exportDiagnosticPosterPng(btnEl = null) {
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
    ctx.fillText(`NetCompass · 网罗盘 v${state.version || "0.2.0"}  ·  开源免费 Windows 网络诊断台`, 80, 1048);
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

export async function exportJsonReport() {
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

export async function exportReport() {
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

export async function copyShareCard(btnEl = null) {
  try {
    const res = await api("/api/share-card", {
      method: "POST",
      body: JSON.stringify({ report: state.report }),
    });
    await copyRawText(res.text, "已复制纯文本求助卡，可直接粘贴到微信 / QQ 群！", btnEl);
  } catch (e) { toast(e.message); }
}

export async function copyGitHubIssueMd(btnEl = null) {
  try {
    const r = await api("/api/issue-markdown", {
      method: "POST",
      body: JSON.stringify({ report: state.report || undefined }),
    });
    await copyRawText(r.markdown || "", "已复制 GitHub Issue 匿名排障 Markdown 摘要", btnEl);
  } catch (e) { toast(e.message); }
}

export function showShortcutHelp() {
  uiChoice({
    title: "快捷键与交互小技巧",
    badge: "操作指南",
    tone: "ok",
    message: [
      "• Alt + 1 / 2 / 3 / 4 / 5 ：快速切换「体检 / 软件适配 / 安全修复 / AI 问诊 / 内核联动」五页",
      "• Ctrl + Enter ：在 AI 提问框内直接发送诊断请求",
      "• Esc ：关闭弹窗或清除修复页高亮定位框",
      "• ? ：随时打开本快捷键帮助窗口",
      "• 拓扑图点击 ：点击首页四阶段节点，一键跳转对应排查模块",
      "• 双击背景空白处 ：触发聚集星光粒子瞬间炸开彩蛋",
    ].join("\n"),
    choices: [{ value: "ok", label: "知道了", className: "", isCancel: true, isDefault: true }],
  });
}

export async function makeDesktopShortcut() {
  try {
    const res = await api("/api/desktop-shortcut", { method: "POST", body: JSON.stringify({}) });
    toast(res.message);
  } catch (e) { toast(e.message); }
}

export function renderSentinelState(s) {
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

export async function toggleSentinel() {
  try {
    const res = await api("/api/sentinel/toggle", {
      method: "POST",
      body: JSON.stringify({ enabled: !state.sentinelEnabled }),
    });
    renderSentinelState(res);
    toast(res.enabled ? "已开启后台孤儿代理哨兵（每 30 秒只读巡检一次）" : "已关闭后台哨兵");
  } catch (e) { toast(e.message); }
}
