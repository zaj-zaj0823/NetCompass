// NetCompass v0.2.0 ES Module — state.mjs

export let state = {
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

export function safeStorageGet(store, key) {
  try { return store.getItem(key); } catch (_) { return null; }
}

export function safeStorageSet(store, key, val) {
  try { store.setItem(key, val); } catch (_) {}
}

export function safeStorageRemove(store, key) {
  try { store.removeItem(key); } catch (_) {}
}

export function getCsrfToken() {
  const el = document.querySelector('meta[name="wnd-csrf"]');
  return el ? el.getAttribute("content") || "" : "";
}

export async function api(url, opts = {}) {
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

export function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, c => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

export function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => { try { URL.revokeObjectURL(url); } catch (_) {} }, 1000);
}
