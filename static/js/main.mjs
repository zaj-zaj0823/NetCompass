// NetCompass v0.2.0 ES Module — main.mjs
import { applyAiPreset, applyAiSuggestedApp, clearAiChat, clearQuestionHistory, clearScreenshot, fetchAiModelsNow, fillQuestion, handleScreenshotFile, normalizeQuestionInput, openAiForIssue, openAiFromErrorMatch, openAiFromHero, previewAiPayload, renderAiPresets, renderQuestionHistory, runAiDiagnosis, runErrorMatch, runLocalFallback, runScreenshotDiagnosis, testAiConnectionNow, traceProcessRoute } from "./ai.mjs";
import { appendExtractedBypass, applyExtractedMainUrl, applyQuickScenario, applyRecognizedCatalogApp, cancelEditCustomApp, createCustomApp, deleteApp, exportAppsBundle, fillCustomAppFormFromMatch, handleAppDropFiles, importAppsBundle, initAppDropZone, openBrowserSearchForApp, probeNewCustomUrl, renderApps, resetAppsToDefaults, runAiLookupForApp, runAppRecognize, runExtractAppUrls, startEditCustomApp, testSingleApp, toggleApp } from "./apps.mjs";
import { addCustomBypassNow, applyIntranetBypass, askAiForClientMenu, changeServerPort, clearCaEnvNow, clearDeadEnv, clearDevToolNow, clearOrphan, clearRepairSpotlight, copyTextById, disableWpadNow, downloadCurrentPatch, downloadScopedBat, flushDnsNow, generateScopedLauncherCmd, goToRecommendedRepair, loadMcpConfig, openClientConfigFolderNow, openSwitchProxyPortModal, previewBackupDetail, previewRepairDiff, renderBackups, repointProxyNow, resetLocalPrivacyHistory, restoreBackup, runAutoFix, runRepairRecheck, runSelectedRepairPlan, selectCliShellTab, selectMcpFormat, selectPatchClient, selectPatchFormat, spotlightRepairTarget, switchEndpointRouteNow, syncClientBypassNow, syncOverride, wipeAllLocalData } from "./repair.mjs";
import { clearCustomPort, renderFilteredEndpoints, retestEndpointRow, runScan, setEndpointFilter, testCustomPort } from "./scan.mjs";
import { api, safeStorageGet, safeStorageRemove, safeStorageSet, state } from "./state.mjs";
import { copyGitHubIssueMd, copyShareCard, exportDiagnosticPosterPng, exportJsonReport, exportReport, handleTopoJump, isModalOpen, makeDesktopShortcut, renderSentinelState, showShortcutHelp, switchTab, syncThemeToggleLabel, toast, toggleGeekMode, toggleSentinel, toggleTheme } from "./ui.mjs";
import { copyRawArg, handleSubYamlFile, initKernelCredInputs, initSubYamlDropZone, installClientOverrideNow, jumpToKernelRuleHit, loadIntegrationsInfo, loadKernelStatus, refreshKernelConnections, runKernelDelayTest, runSubscriptionAudit, selectKernelGroup, switchKernelModeNow, switchKernelNodeNow } from "./kernel.mjs";

export async function initBootstrap() {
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
  if (data.version) {
    state.version = data.version;
    if (verEl) verEl.textContent = `v${data.version}`;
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

export function dispatchUiAction(el, ev) {
  const act = el.dataset.act;
  const arg = el.dataset.arg || "";
  const arg2 = el.dataset.arg2 || "";
  const tabs = ["overview", "apps", "repair", "ai", "kernel"];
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
    case "inspect-rule-hit": return jumpToKernelRuleHit(arg);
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
    case "kernel-refresh": return loadKernelStatus(false);
    case "kernel-delay-test": return runKernelDelayTest();
    case "kernel-select-node": return switchKernelNodeNow(arg, arg2);
    case "kernel-set-mode": return switchKernelModeNow(arg);
    case "kernel-connections": return refreshKernelConnections();
    case "copy-raw-arg": return copyRawArg(arg, el);
    case "install-client-override": return installClientOverrideNow(arg);
    case "run-sub-audit": return runSubscriptionAudit();
    case "clear-sub-audit": {
      const ta = document.getElementById("subAuditInput");
      const out = document.getElementById("subAuditResult");
      const badge = document.getElementById("subAuditFileBadge");
      const finp = document.getElementById("subYamlFileInput");
      if (ta) ta.value = "";
      if (out) out.innerHTML = "";
      if (badge) { badge.style.display = "none"; badge.innerHTML = ""; }
      if (finp) finp.value = "";
      return;
    }
    default: return;
  }
}

export function initEventDelegation() {
  let kernelLoadedOnce = false;
  window.addEventListener("wnd:kernel-tab-open", () => {
    if (!kernelLoadedOnce) {
      kernelLoadedOnce = true;
      loadKernelStatus(true);
      loadIntegrationsInfo();
    }
  });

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
      case "kernel-group": return selectKernelGroup(el.value);
      case "sub-yaml-file": return handleSubYamlFile(el.files && el.files[0]);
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
    if (isModalOpen()) return;

    const tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : "";
    const isTyping = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (ev.target && ev.target.isContentEditable);
    if (!isTyping && !ev.ctrlKey && !ev.metaKey && !ev.altKey && (ev.key === "?" || (ev.key === "/" && ev.shiftKey))) {
      ev.preventDefault();
      showShortcutHelp();
      return;
    }

    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && ["1", "2", "3", "4", "5"].includes(ev.key)) {
      ev.preventDefault();
      const tabs = ["overview", "apps", "repair", "ai", "kernel"];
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
    if (mode === "click-target:appDropFileInput" || mode === "click-target:subYamlFileInput") {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        const tid = mode.split(":")[1];
        document.getElementById(tid)?.click();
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
      case "kernel-connections": return refreshKernelConnections();
      case "kernel-refresh": return loadKernelStatus(false);
      default: return;
    }
  });
}

initEventDelegation();
initAppDropZone();
initKernelCredInputs();
initSubYamlDropZone();
syncThemeToggleLabel();
initBootstrap().then(() => runScan(false)).catch(e => toast(e.message));
