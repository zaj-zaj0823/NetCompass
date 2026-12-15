// NetCompass v0.2.0 ES Module — ai.mjs
import { renderApps } from "./apps.mjs";
import { CLIENT_PATCH_GUIDES, detectClientKeyFromReport } from "./repair.mjs";
import { api, escapeHtml, getCsrfToken, safeStorageRemove, safeStorageSet, state } from "./state.mjs";
import { copyRawText, renderReadableMarkdown, switchTab, toast, uiChoice, uiConfirm } from "./ui.mjs";

export function renderAiPresets() {
  const sel = document.getElementById("aiPreset");
  sel.innerHTML = state.ai_presets.map(p =>
    `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`
  ).join("");
  applyAiPreset();
}

export function applyAiPreset() {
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

export async function testAiConnectionNow() {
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

export async function fetchAiModelsNow() {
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

export function renderAiSmartFollowups() {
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

export function fillQuestion(txt) {
  const box = document.getElementById("aiQuestion");
  box.value = txt;
  box.focus();
}

export function buildIssueQuestion(issue) {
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

export async function openAiWithQuestion(questionText) {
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
  const isLocalOllama = /(?:127\.0\.0\.1|localhost|\[::1\])/i.test(baseUrl);

  if (hasKey || isLocalOllama) {
    toast("已自动填入针对该问题的提问，正在使用你的 AI 接口问诊...");
    await runAiDiagnosis();
  } else {
    await runLocalFallback();
    if (keyInput) keyInput.focus();
    toast("已自动填入问题并完成本地先行分析；填入你的 API Key 后即可一键深度问诊");
  }
}

export async function openAiForIssue(idx) {
  const issues = (state.report && state.report.issues) || [];
  const issue = issues[idx];
  await openAiWithQuestion(buildIssueQuestion(issue));
}

export async function openAiFromHero() {
  const issues = (state.report && state.report.issues) || [];
  if (issues.length) {
    await openAiWithQuestion(buildIssueQuestion(issues[0]));
  } else {
    await openAiWithQuestion("当前体检结果正常，请用大白话帮我总结现在各软件的通道状态和日常使用建议。");
  }
}

export async function openAiFromErrorMatch(encodedTitle) {
  const title = decodeURIComponent(encodedTitle || "");
  const errRaw = (document.getElementById("errMatcherInput").value || "").trim().slice(0, 120);
  const q = errRaw
    ? `我遇到了报错（${title}）：${errRaw}，请用大白话告诉我原因怎么修？`
    : `我遇到了常见问题「${title}」，怎么安全解决？`;
  await openAiWithQuestion(q);
}

export function renderQuestionHistory() {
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

export async function normalizeQuestionInput() {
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

export async function deleteQuestionMemory(id) {
  try {
    const res = await api(`/api/ai/questions/${encodeURIComponent(id)}`, { method: "DELETE" });
    state.question_history = res.questions || [];
    renderQuestionHistory();
  } catch (e) { toast(e.message); }
}

export async function clearQuestionHistory() {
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

export function clearAiChat(silent = false) {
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

export async function runAiDiagnosis() {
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
    let streamTimedOut = false;
    const streamTimer = abortCtrl ? setTimeout(() => { streamTimedOut = true; try { abortCtrl.abort(); } catch (_) {} }, 90000) : null;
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
    if (streamTimedOut) {
      const msg = "AI 流式响应超过 90 秒超时，请重试或切换更快的模型/接口";
      toast(msg, "bad");
      tagEl.textContent = "调用超时";
      outEl.textContent = "错误: " + msg;
    } else if (!e || e.name !== "AbortError") {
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

export async function applyAiSuggestedApp() {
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

export function renderAutoFixButton(fixes) {
  const fixBtn = document.getElementById("btnAutoFixAi");
  if (!fixBtn) return;
  if (fixes && fixes.length) {
    fixBtn.textContent = `✨ 一键自动解决 (${fixes.length} 项安全修复)`;
    fixBtn.style.display = "inline-flex";
  } else {
    fixBtn.style.display = "none";
  }
}

export async function previewAiPayload() {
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

export async function runLocalFallback() {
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

export function clearScreenshot() {
  state.screenshotDataUrl = "";
  state.screenshotMeta = "";
  const fileEl = document.getElementById("errScreenshotFile");
  if (fileEl) fileEl.value = "";
  renderScreenshotBars();
  const mainBtn = document.getElementById("btnAiRun");
  if (mainBtn && !mainBtn.disabled) mainBtn.textContent = "用我的 API Key 开始 AI 诊断";
}

export function renderScreenshotBars() {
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

export function handleScreenshotFile(file) {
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

export async function runScreenshotDiagnosis() {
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
  const isLocalOllama = /(?:127\.0\.0\.1|localhost|\[::1\])/i.test(base_url);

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
      visionMatchesBox.innerHTML = res.local_matches.map(m => {
        const actAttr = _buildErrorMatchActionAttr(m, true);
        return `
          <div class="issue-item">
            <div style="min-width:0; flex:1;">
              <strong>从截图中识别出常见错误：${escapeHtml(m.title)}</strong>
              <div class="muted">${escapeHtml(m.suggestion)}</div>
              ${_renderErrorCommandsHtml(m.commands)}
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
    // 写入多轮上下文记忆，确保后续纯文字追问能承接截图诊断结论
    const qNorm = res.normalized_question || user_question;
    state.aiChatHistory.push(
      { role: "user", content: `[报错截图识图提问] ${qNorm}` },
      { role: "assistant", content: String(res.diagnosis_markdown || "").slice(0, 2200) },
    );
    if (state.aiChatHistory.length > 10) {
      state.aiChatHistory = state.aiChatHistory.slice(-10);
    }
    const hintEl = document.getElementById("aiFollowupHint");
    if (hintEl) {
      const turns = Math.floor(state.aiChatHistory.length / 2);
      hintEl.textContent = `当前已连续对话 ${turns} 轮（已记住本次截图结论，可直接输入文字追问，或点右上角开启新话题）。`;
    }
    renderAiSmartFollowups(state.report, res.diagnosis_markdown || "");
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

function _buildErrorMatchActionAttr(m, fromVision = false) {
  if (m.action_type === "deep_scan") {
    return fromVision ? 'data-act="deep-scan-overview"' : 'data-act="run-scan" data-arg="1"';
  }
  if (m.target_tab === "ai") {
    return `data-act="open-ai-err" data-arg="${escapeHtml(encodeURIComponent(m.title || ""))}"`;
  }
  if (m.target_tab === "repair") {
    const actionMap = {
      clear_orphan: "ORPHAN_PROXY",
      sync_override: "MISSING_BYPASS",
      clear_dead_env: "DEAD_ENV_PROXY",
      clear_dev_tool: "DEAD_DEV_TOOL_PROXY",
      clear_ca_env: "CA_ENV_CONFLICT",
    };
    let repairArg = actionMap[m.action_type] || "";
    if (m.action_type === "snippets") {
      repairArg = m.id === "err_wsl2_docker_proxy" ? "snippets:wsl2" : (m.id === "err_git_reset_or_port443" ? "snippets:git" : "snippets:ps");
    } else if (m.id === "sym_ai_ide") {
      repairArg = "snippets:vscode";
    }
    return `data-act="go-repair" data-arg="${escapeHtml(repairArg)}"`;
  }
  return `data-act="switch-tab" data-arg="${escapeHtml(m.target_tab || (fromVision ? "repair" : "overview"))}"`;
}

function _renderErrorCommandsHtml(commands) {
  const cmds = Array.isArray(commands) ? commands.filter(Boolean).slice(0, 3) : [];
  if (!cmds.length) return "";
  return `<div style="display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-top:4px;"><span class="muted" style="font-size:11.5px;">只读排查命令：</span>${cmds.map(c => `<button type="button" class="pill" data-act="copy-raw-arg" data-arg="${escapeHtml(c)}" title="点击复制只读排查命令"><code>${escapeHtml(c)}</code> 📋</button>`).join("")}</div>`;
}

export async function runErrorMatch() {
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
      let ctxBtn = `<button type="button" class="small" data-act="go-repair" data-arg="${escapeHtml(ctx.action_arg || ctx.action_type || "")}">${escapeHtml(ctx.action_label || "去处理 →")}</button>`;
      if (ctx.action_type === "repoint_proxy" && ctx.action_arg) {
        ctxBtn = `<button type="button" class="small" data-act="repoint-proxy" data-arg="${escapeHtml(ctx.action_arg)}">${escapeHtml(ctx.action_label)}</button>`;
      } else if (ctx.action_type === "deep_scan") {
        ctxBtn = `<button type="button" class="small" data-act="run-scan" data-arg="1">${escapeHtml(ctx.action_label)}</button>`;
      } else if (ctx.target_tab && ctx.target_tab !== "repair") {
        ctxBtn = `<button type="button" class="small" data-act="switch-tab" data-arg="${escapeHtml(ctx.target_tab)}">${escapeHtml(ctx.action_label)}</button>`;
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
      const actAttr = _buildErrorMatchActionAttr(m, false);
      parts.push(`
        <div class="issue-item">
          <div style="min-width:0; flex:1;">
            <strong>命中：${escapeHtml(m.title)}</strong>
            <div class="muted">${escapeHtml(m.cause)}</div>
            <div class="muted" style="margin-top:2px;">建议：${escapeHtml(m.suggestion)}</div>
            ${_renderErrorCommandsHtml(m.commands)}
          </div>
          <button type="button" class="small" ${actAttr}>${escapeHtml(m.action_label)}</button>
        </div>
      `);
    }
    box.innerHTML = parts.join("");
  } catch (e) { toast(e.message); }
}

export async function traceProcessRoute() {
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
