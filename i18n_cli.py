"""CLI 与多格式导出双语本地化模块（zh / en，零第三方依赖、全链路安全兼容 cp1252）。"""

from __future__ import annotations

import copy
import re
import sys
from typing import Any

SUPPORTED_LANGS = ("zh", "en")
_EP_OK_DETAIL_RE = re.compile(r"^(.+?)\s+主通道\s+(\S+)\s+已恢复连通$")
_EP_FAIL_DETAIL_RE = re.compile(r"^(.+?)\s+主通道\s+(\S+)\s+连通失败:\s*(.*)$")
_LANG_ALIASES = {"zh": "zh", "zh-cn": "zh", "zh_cn": "zh", "zh-hans": "zh", "en": "en", "en-us": "en", "en_us": "en", "en-gb": "en", "en_gb": "en"}

_OVERALL_LABEL_EN = {
    "存在断网/死端口/误伤高危故障": "Critical connectivity, dead-port, or bypass-rule fault detected",
    "存在分流漂移或待优化项": "Routing drift or optimization warnings detected",
    "系统网络栈与已选 App 分流健康": "System network stack and selected app routing are healthy",
}
_OVERALL_BY_STATUS_EN = {
    "healthy": "System network stack and selected app routing are healthy",
    "warning": "Routing drift or optimization warnings detected",
    "critical": "Critical connectivity, dead-port, or bypass-rule fault detected",
}
_GRADE_VERDICT_EN = {
    "S": "Excellent link quality, accurate routing, and low latency",
    "A": "Smooth overall connectivity with minor tuning opportunities",
    "B": "Usable baseline with some detour, drift, or link jitter",
    "C": "Noticeable blocking or dead proxy port; quick repair recommended",
    "D": "High disconnection risk; address the primary root cause first",
}
_DIFF_VERDICT_EN = {"improved": "IMPROVED", "degraded": "DEGRADED", "mixed": "MIXED", "unchanged": "UNCHANGED"}
_DRIFT_LABEL_EN = {
    "aligned": "Aligned with expectation",
    "misrouted": "Route misrouted (degraded)",
    "route_switched": "Egress channel switched",
    "rule_changed": "Matched rule changed",
}
_ENV_SHIFT_LABEL_EN = {
    "wininet.proxy_enable": "System Proxy Enabled",
    "wininet.proxy_server": "System Proxy Server",
    "wininet.port_alive": "Proxy Port Alive",
    "network_base.default_gateways": "Default Gateways",
    "network_base.dns_servers": "System DNS",
    "network_base.has_ipv6_gateway": "IPv6 Gateway",
    "tun_adapters.active_count": "Active TUN Adapters",
    "clients.active_processes": "Active Proxy Clients",
}

# (layer_en, title_en, explanation_en) for causal_engine.ROOT_CAUSE_PRIORITY + sub_audit/other codes
_ISSUE_META_EN: dict[str, tuple[str, str, str]] = {
    "NETWORK_UNREACHABLE_ALL": ("Layer 0 - Physical NIC / Baseline", "All outbound channels unreachable", "Baseline network, system clock, or firewall is blocking all outbound traffic."),
    "CAPTIVE_PORTAL_DETECTED": ("Layer 0 - Captive Portal", "Captive portal authentication required", "Network is intercepted by an unauthenticated campus/hotel/public Wi-Fi portal."),
    "PROXY_PORT_MISMATCH": ("Layer 3 - System Proxy Port", "System proxy port mismatch", "System proxy points to a dead port while another local proxy port is actively listening."),
    "ORPHAN_PROXY": ("Layer 3 - WinINet System Proxy", "Orphan system proxy enabled", "Proxy client exited but Windows system proxy still points to a closed local port."),
    "EMPTY_PROXY_SERVER": ("Layer 3 - WinINet System Proxy", "System proxy enabled with empty server", "WinINet ProxyEnable is active while ProxyServer is empty."),
    "ORPHAN_PAC": ("Layer 3 - WinINet PAC Script", "Orphan PAC auto-config script", "System PAC script URL points to an inactive local service."),
    "ORPHAN_WINHTTP": ("Layer 2 - WinHTTP Service Proxy", "Orphan WinHTTP proxy", "System WinHTTP proxy points to a dead port; run netsh winhttp reset proxy as Admin."),
    "DEAD_ENV_PROXY": ("Layer 3 - Shell Env Vars", "Dead proxy environment variable", "HTTP_PROXY / HTTPS_PROXY points to a closed local port, breaking CLI tools."),
    "DANGEROUS_BYPASS": ("Layer 3 - Bypass Allowlist", "Overbroad bypass rule", "Key overseas domains (Steam, GitHub, AI APIs) are included in the direct bypass list."),
    "WINDOWS_FIREWALL_BLOCK_RISK": ("Layer 0 - Windows Firewall", "Restrictive Windows Firewall profile", "Active Windows Firewall profile blocks outbound or all inbound traffic by default."),
    "PROXY_NODE_UNREACHABLE": ("Layer 4 - Upstream Proxy Node", "Upstream proxy node unreachable", "Local proxy port is alive, but upstream node failed to reach target websites."),
    "MULTI_GATEWAY_CONFLICT": ("Layer 0 - Multi-NIC Gateway", "Multiple active default gateways", "Simultaneous Wi-Fi/Ethernet/hotspot gateways may cause route flapping and timeouts."),
    "IPV6_BLACKHOLE_RISK": ("Layer 0 - Dual-Stack IPv6", "IPv6 blackhole risk", "Domain resolves AAAA records while active physical NIC lacks an IPv6 default gateway."),
    "MTU_BLACKHOLE_RISK": ("Layer 0 - Path / NIC MTU", "MTU blackhole risk", "Path MTU DF probe or virtual tunnel MTU (>=1500) drops large packets silently."),
    "CLIENT_RUNTIME_MODE_MISMATCH": ("Layer 4 - Proxy Runtime Mode", "Proxy client runtime mode mismatch", "Proxy runtime mode is Global or Direct instead of Rule-based split routing."),
    "DEAD_DEV_TOOL_PROXY": ("Layer 3 - Git / npm Config", "Dead dev-tool proxy config", "Global .gitconfig or ~/.npmrc still contains a dead local proxy port."),
    "DEV_ENV_PROXY_CONFLICT": ("Layer 3 - Dev Toolchain Proxy", "Dev toolchain dead proxy config", "Dead proxy port found in uv/pip/conda/cargo/go/yarn/pnpm/Gradle/Maven config."),
    "DEV_ENV_MIRROR_CERT_CONFLICT": ("Layer 3 - Mirror / TLS Config", "Dev mirror or TLS cert conflict", "Deprecated/cleartext HTTP mirror, conflicting registry, or missing CA cert path."),
    "CA_ENV_CONFLICT": ("Layer 2 - TLS CA Env Vars", "Invalid TLS CA environment path", "SSL_CERT_FILE / NODE_EXTRA_CA_CERTS points to a missing file."),
    "ENTERPRISE_CA_CONFLICT": ("Layer 2 - Enterprise SSL CA", "Enterprise/proxy CA conflict", "Corporate inspection root CA or debug proxy CA env vars conflict across tools."),
    "STALE_FAKE_IP_DNS": ("Layer 2 - Windows DNS Cache", "Stale Fake-IP DNS cache", "TUN adapter is off, but local DNS cache retains stale 198.18.x.x Fake-IP entries."),
    "WATT_TOOLKIT_CONFLICT": ("Layer 4 - Local Accelerator", "Watt Toolkit conflict", "Watt Toolkit (Steam++) running alongside another proxy may contend on port 443/certs."),
    "TUN_AND_SYSPROXY_BOTH_ACTIVE": ("Layer 4 - TUN + System Proxy", "TUN and system proxy both active", "Both TUN virtual NIC and system proxy are active, causing double interception."),
    "VPN_TUNNEL_SPLIT_CONFLICT": ("Layer 4 - Multi-VPN Split", "Multi-VPN tunnel routing conflict", "Multiple VPN adapters or VPN + local proxy/TUN may compete for routes/DNS."),
    "UWP_LOOPBACK_BLOCKED": ("Layer 2 - UWP Loopback Isolation", "UWP / Store loopback blocked", "Loopback system proxy is active without TUN and UWP apps lack loopback exemption."),
    "PAC_CONFIGURED": ("Layer 3 - WinINet PAC Script", "PAC script active", "System PAC auto-config script is active and takes precedence over static proxy."),
    "WPAD_AUTO_DETECT_ON": ("Layer 3 - WinINet WPAD", "WPAD auto-detect enabled", "Windows AutoDetect (WPAD) is enabled and may add connection startup delays."),
    "MISSING_BYPASS": ("Layer 3 - Bypass Allowlist", "Missing domestic direct bypass", "Domestic login or download CDN domains are missing from system bypass rules."),
    "CLIENT_CONFIG_DRIFT": ("Layer 4 - Client Config Sync", "Proxy client bypass config drift", "Proxy client on-disk bypass list differs from the expected direct-route rules."),
    "HOSTS_OVERRIDE_CONFLICT": ("Layer 2 - System Hosts", "Hosts file override conflict", "System hosts file contains static IP entries overlapping selected app domains."),
    "ENDPOINT_UNSTABLE": ("Layer 5 - End-to-End Link", "Unstable endpoint connectivity", "Some target endpoints experienced packet loss or high latency."),
    "UDP_QUIC_BLOCKED": ("Layer 4 - UDP / QUIC Egress", "UDP / QUIC traffic blocked", "STUN/QUIC/DNS-over-UDP outbound or local SOCKS5 UDP ASSOCIATE is blocked."),
    "BROAD_DIRECT_RULE": ("Layer 4 - Subscription Rules", "Overbroad direct rule", "Subscription rules contain overly broad DIRECT rules."),
    "CIRCULAR_PROXY_GROUP": ("Layer 4 - Subscription Groups", "Circular proxy group reference", "Proxy groups contain a cyclic reference."),
    "DNS_BOOTSTRAP_DEADLOCK": ("Layer 4 - Subscription DNS", "DNS bootstrap deadlock", "Proxy-dependent DNS config lacks bootstrap nameservers."),
    "DNS_NO_CN_POLICY": ("Layer 4 - Subscription DNS", "Missing domestic DNS policy", "DNS config lacks split nameserver-policy for domestic domains."),
    "DNS_NO_NAMESERVER": ("Layer 4 - Subscription DNS", "Empty DNS nameserver list", "Subscription DNS section is enabled with no nameservers."),
    "DUPLICATE_INBOUND_PORT": ("Layer 4 - Subscription Inbounds", "Duplicate inbound port", "Multiple inbound listeners share the same port."),
    "DUPLICATE_PROXY_NAMES": ("Layer 4 - Subscription Proxies", "Duplicate proxy node names", "Subscription contains duplicate outbound node names."),
    "EMPTY_PROXIES": ("Layer 4 - Subscription Proxies", "No proxy nodes configured", "Subscription has no valid outbound proxy nodes."),
    "EMPTY_PROXY_GROUP": ("Layer 4 - Subscription Groups", "Empty proxy group", "A proxy group has no member nodes."),
    "EXPOSED_CONTROLLER_NO_SECRET": ("Layer 4 - Subscription Security", "Exposed controller without secret", "External controller is bound externally without a secret."),
    "INVALID_RULE_GROUP_REF": ("Layer 4 - Subscription Rules", "Dangling rule target reference", "Rule references an undefined proxy group or outbound."),
    "INVALID_RULE_PROVIDER_REF": ("Layer 4 - Subscription Rules", "Invalid rule-provider reference", "RULE-SET references an undefined rule-provider."),
    "MISSING_FAKE_IP_FILTER": ("Layer 4 - Subscription DNS", "Missing Fake-IP filter", "Fake-IP mode lacks standard bypass entries for STUN/NTP/Windows connectivity."),
    "MISSING_MATCH_FALLBACK": ("Layer 4 - Subscription Rules", "Missing final MATCH fallback", "Ruleset lacks a final MATCH/route fallback."),
    "TUN_WITHOUT_DNS": ("Layer 4 - Subscription TUN", "TUN enabled without DNS takeover", "TUN mode is active while DNS hijacking is disabled."),
    "SINGBOX_EMPTY_OUTBOUNDS": ("Layer 4 - sing-box Outbounds", "No sing-box outbounds configured", "sing-box configuration has an empty outbounds list and cannot forward traffic."),
    "SINGBOX_EMPTY_OUTBOUND_GROUP": ("Layer 4 - sing-box Outbounds", "Empty sing-box outbound group", "A selector or urltest outbound group has no member outbounds."),
    "SINGBOX_DANGLING_DETOUR": ("Layer 4 - sing-box Routing", "Dangling sing-box detour or outbound ref", "Detour, route rule, or DNS server references an undefined outbound tag."),
    "SINGBOX_CIRCULAR_OUTBOUND_REF": ("Layer 4 - sing-box Outbounds", "Circular sing-box outbound reference", "Outbound groups or detour references form a cycle that blocks startup."),
    "SINGBOX_DNS_DETOUR_LOOP": ("Layer 4 - sing-box DNS", "sing-box DNS detour bootstrap loop", "Proxy-routed DNS server lacks a direct bootstrap resolver and can deadlock."),
    "SINGBOX_TUN_SYSPROXY_CONFLICT": ("Layer 4 - sing-box Inbounds", "sing-box TUN and system proxy conflict", "TUN auto_route is enabled alongside inbound set_system_proxy, causing double hijack."),
    "SINGBOX_MISSING_SNIFF": ("Layer 4 - sing-box Routing", "sing-box protocol sniffing disabled", "Protocol/domain sniffing is disabled, so domain or protocol rules may not match."),
    "SINGBOX_PLAINTEXT_SECRETS": ("Layer 4 - sing-box Security", "Plaintext credential fields detected (redacted)", "Config contains plaintext secret/UUID/password keys; redact before sharing."),
}


def normalize_lang(lang: Any = None) -> str:
    """规范化语言参数，仅允许 zh / en（兼容常见区域后缀）。"""
    if lang is None or str(lang).strip() == "":
        return "zh"
    norm = _LANG_ALIASES.get(str(lang).strip().lower())
    if norm is None:
        raise ValueError(f"Unsupported language: {lang} (expected: {', '.join(SUPPORTED_LANGS)})")
    return norm


def safe_console_text(text: str, stream: Any = None) -> str:
    """将文本安全适配到目标流编码（防止 cp1252 等单字节终端抛出 UnicodeEncodeError）。"""
    enc = getattr(stream or sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
        return text
    except UnicodeEncodeError:
        return text.encode(enc, errors="replace").decode(enc, errors="replace")


def safe_print(text: str, *, file: Any = None) -> None:
    """跨 UTF-8 / cp1252 安全打印文本行。"""
    target = file or sys.stdout
    try:
        print(text, file=target)
    except UnicodeEncodeError:
        print(safe_console_text(text, target), file=target)


def _translate_root_dict(rc: dict[str, Any], *, include_explanation: bool = True) -> None:
    code = str(rc.get("code") or "")
    meta = _ISSUE_META_EN.get(code)
    if meta is not None:
        rc["layer"], rc["title"] = meta[0], meta[1]
        if include_explanation:
            rc["explanation"] = meta[2]
    elif code.startswith("ROUTE_MISMATCH_"):
        ep = code.removeprefix("ROUTE_MISMATCH_").lower()
        rc["layer"] = "Layer 5 - End-to-End Routing"
        rc["title"] = f"Route mismatch ({ep})"
        if include_explanation:
            rc["explanation"] = "Observed route differs from expected split-routing policy."


def localize_report(report: dict[str, Any], lang: str = "zh") -> dict[str, Any]:
    """按目标语言本地化诊断报告的展示字段（zh 原样返回，en 翻译非输入破坏深拷贝）。"""
    norm = normalize_lang(lang)
    if norm == "zh":
        return report
    out = copy.deepcopy(report)
    status = str(out.get("overall_status") or "unknown").lower()
    raw_lbl = str(out.get("overall_label") or "")
    if raw_lbl in _OVERALL_LABEL_EN:
        out["overall_label"] = _OVERALL_LABEL_EN[raw_lbl]
    elif status in _OVERALL_BY_STATUS_EN and any(ord(ch) > 127 for ch in raw_lbl):
        out["overall_label"] = _OVERALL_BY_STATUS_EN[status]

    hs = out.get("health_score")
    if isinstance(hs, dict):
        grade = str(hs.get("grade") or "")
        if grade in _GRADE_VERDICT_EN:
            hs["verdict"] = _GRADE_VERDICT_EN[grade]

    for iss in out.get("issues") or []:
        if not isinstance(iss, dict):
            continue
        code = str(iss.get("code") or "")
        if code in _ISSUE_META_EN:
            iss["layer"] = _ISSUE_META_EN[code][0]
            iss["title"] = _ISSUE_META_EN[code][1]
        elif code.startswith("ROUTE_MISMATCH_"):
            iss["layer"] = "Layer 5 - End-to-End Routing"
            iss["title"] = f"Route mismatch ({code.removeprefix('ROUTE_MISMATCH_').lower()})"

    causal = out.get("causal")
    if isinstance(causal, dict):
        roots = [r for r in (causal.get("root_causes") or []) if isinstance(r, dict)]
        if isinstance(causal.get("root_cause"), dict):
            _translate_root_dict(causal["root_cause"])
        for rc in roots:
            _translate_root_dict(rc)
        if causal.get("has_root_cause") and isinstance(causal.get("root_cause"), dict):
            rc = causal["root_cause"]
            casc_n = len(causal.get("cascading_symptoms") or [])
            if len(roots) > 1:
                others = ", ".join(f"{r.get('title', r.get('code', '-'))} ({r.get('score', '-')} pts)" for r in roots[1:3])
                causal["summary_text"] = (
                    f"Detected {len(roots)} concurrent root causes; primary [{rc.get('layer')}]: "
                    f"{rc.get('title')} (confidence={rc.get('confidence')}/{rc.get('score')}; concurrent={others})."
                )
            elif casc_n:
                causal["summary_text"] = (
                    f"Converged {len(out.get('issues') or [])} alerts into 1 root cause [{rc.get('layer')}]: "
                    f"{rc.get('title')} (confidence={rc.get('confidence')}/{rc.get('score')}, explaining {casc_n} downstream alerts)."
                )
            else:
                causal["summary_text"] = f"Primary root cause [{rc.get('layer')}]: {rc.get('title')} (confidence={rc.get('confidence')}/{rc.get('score')})."
        elif causal.get("has_root_cause") is False:
            causal["summary_text"] = "No blocking nodes detected across the 5 network layers."
    return out


def localize_diff(diff: dict[str, Any], lang: str = "zh") -> dict[str, Any]:
    """按目标语言本地化前后对比报告的展示文案（不修改入参）。"""
    norm = normalize_lang(lang)
    if norm == "zh":
        return diff
    out = copy.deepcopy(diff)
    verdict = str(out.get("verdict") or "unknown").lower()
    s = out.get("summary") or {}
    bm, am = out.get("before_meta") or {}, out.get("after_meta") or {}
    s_delta = s.get("health_score_delta")
    score_txt = (
        f"Score {bm.get('health_score')}->{am.get('health_score')} ({s_delta:+g})"
        if s_delta is not None and bm.get("health_score") is not None and am.get("health_score") is not None
        else "Score N/A"
    )
    out["summary_text"] = (
        f"Verdict[{_DIFF_VERDICT_EN.get(verdict, verdict.upper())}]: {s.get('status_transition', '-')} | {score_txt} | "
        f"Recovered={s.get('recovered_count', 0)}, Regressions={s.get('regression_count', 0)}, "
        f"RouteDrifts={s.get('route_drift_count', 0)}, LatencySamples={s.get('latency_compared_count', 0)}"
    )
    for sh in out.get("environment_shifts") or []:
        if isinstance(sh, dict) and sh.get("field") in _ENV_SHIFT_LABEL_EN:
            sh["label"] = _ENV_SHIFT_LABEL_EN[sh["field"]]
    for d in out.get("route_drifts") or []:
        if isinstance(d, dict) and d.get("drift_type") in _DRIFT_LABEL_EN:
            d["drift_label"] = _DRIFT_LABEL_EN[d["drift_type"]]
    for bucket in ("recovered", "regressions", "persistent_issues"):
        for it in out.get(bucket) or []:
            if not isinstance(it, dict):
                continue
            code = str(it.get("code") or "")
            if code in _ISSUE_META_EN:
                it["title"] = _ISSUE_META_EN[code][1]
            elif code.startswith("ROUTE_MISMATCH_"):
                it["title"] = f"Route mismatch ({code.removeprefix('ROUTE_MISMATCH_').lower()})"
            elif code.startswith("ENDPOINT_OK_"):
                it["title"] = f"{code.removeprefix('ENDPOINT_OK_').lower()} endpoint recovered"
                m_ok = _EP_OK_DETAIL_RE.match(str(it.get("detail") or ""))
                if m_ok:
                    it["detail"] = f"{m_ok.group(1)} primary channel {m_ok.group(2)} recovered"
            elif code.startswith("ENDPOINT_FAIL_"):
                it["title"] = f"{code.removeprefix('ENDPOINT_FAIL_').lower()} endpoint unreachable"
                m_fail = _EP_FAIL_DETAIL_RE.match(str(it.get("detail") or ""))
                if m_fail:
                    it["detail"] = f"{m_fail.group(1)} primary channel {m_fail.group(2)} failed: {m_fail.group(3)}"
            if it.get("kind") == "severity_escalated":
                it["detail"] = f"Severity escalated: {it.get('before', '-')} -> {it.get('after', '-')}"
    rc_changes = out.get("root_cause_changes")
    if isinstance(rc_changes, dict):
        for bucket in ("resolved", "new", "persistent"):
            for rc in rc_changes.get(bucket) or []:
                if isinstance(rc, dict):
                    _translate_root_dict(rc, include_explanation=("explanation" in rc))
    return out


def format_cli_report_text(report: dict[str, Any], *, lang: str = "zh") -> str:
    """将完整诊断报告渲染为脱敏终端文本（zh 保持原格式，en 输出全英文摘要）。"""
    from report_export import redact_text, sanitize_export_payload

    norm = normalize_lang(lang)
    rep = localize_report(sanitize_export_payload(report), norm)
    w, layers, c = rep.get("wininet") or {}, rep.get("layers") or {}, rep.get("clients") or {}
    apps_txt = ", ".join(a.get("name", "-") for a in rep.get("selected_apps", []))
    hs = rep.get("health_score") or {}
    disc = c.get("discovered_proxy_ports") or []
    causal = rep.get("causal") or {}
    wh = layers.get("winhttp") or {}
    env_vars = (layers.get("env_proxies") or {}).get("vars") or {}
    tun_cnt = (layers.get("tun_adapters") or {}).get("active_count", 0)
    hosts_cnt = len((layers.get("hosts") or {}).get("conflicts") or [])
    en = norm == "en"

    lines = [
        f"=== NetCompass {'5-Layer Network Diagnostics' if en else '五层网络体检报告'} ({rep.get('checked_at', '-')}) ===",
        f"{'Selected Apps' if en else '已选 App'}: {apps_txt}",
        f"{'Overall Status' if en else '总体状态'}: [{str(rep.get('overall_status', 'unknown')).upper()}] {rep.get('overall_label', '')}",
    ]
    if isinstance(hs.get("score"), int):
        dims = hs.get("dimensions") or {}
        dim_lbl = (
            f"[Stack {dims.get('system_stack', '-')} / Routing {dims.get('routing_accuracy', '-')} / Link {dims.get('link_quality', '-')} / DevEnv {dims.get('dev_env', '-')}]"
            if en else
            f"[系统{dims.get('system_stack', '-')} / 分流{dims.get('routing_accuracy', '-')} / 线路{dims.get('link_quality', '-')} / 环境{dims.get('dev_env', '-')}]"
        )
        lines.append(f"{'Health Score' if en else '健康评分'}: {hs['score']}/100 ({hs.get('grade', '-')}) - {hs.get('verdict', '')} {dim_lbl}")
    if disc:
        lines.append(("Discovered Live Proxy Ports: " if en else "自动发现本机存活代理端口: ") + ", ".join(f"{x['address']}({x['hint']})" for x in disc))
    lines.append(
        f"WinINet: ProxyEnable={w.get('proxy_enable')} | ProxyServer={w.get('proxy_server') or ('(none)' if en else '(空)')} "
        f"| {'Port' if en else '端口'}={('ALIVE' if en else '存活') if w.get('port_alive') else ('DEAD' if en else '未监听')} "
        f"| {'Orphan' if en else '孤儿'}={('YES' if en else '是') if w.get('orphan_proxy') else ('NO' if en else '否')}"
    )
    wh_txt = (f"{'ON' if en else '开启'} ({wh.get('proxy_server')})" if wh.get("enabled") else ("Direct" if en else "直连"))
    lines.append(
        f"WinHTTP: {wh_txt} | {'Env Proxy Vars' if en else '环境变量代理'}: {len(env_vars)}{'' if en else '个'} | "
        f"{'TUN Adapters' if en else 'TUN网卡'}: {tun_cnt}{'' if en else '个激活'} | {'Hosts Conflicts' if en else 'Hosts冲突'}: {hosts_cnt}{'' if en else '条'}"
    )
    lines.append(f"{'Active Proxy Clients' if en else '运行中代理进程'}: {', '.join(c.get('active_processes') or []) or ('None' if en else '无')}")
    if causal.get("has_root_cause") and causal.get("root_cause"):
        rc = causal["root_cause"]
        lines.append(f"{'Primary Root Cause' if en else '主根因收敛'}: [{rc.get('layer')}] {rc.get('title')} -> {rc.get('explanation')}")
    if rep.get("issues"):
        lines.append(f"\n[{'Issues Detected' if en else '发现的问题'}]")
        for i, iss in enumerate(rep["issues"], 1):
            lines.append(f"  {i}. ({iss.get('severity')}) {iss.get('title')} -> {iss.get('detail')}")
    if rep.get("endpoints"):
        lines.append(f"\n[{'App Routing & Connectivity Probes' if en else '多 App 分流实测'}]")
        for ep in rep["endpoints"]:
            def _fp(probe: dict[str, Any] | None, empty_lbl: str) -> str:
                if not probe:
                    return empty_lbl
                if not probe.get("ok"):
                    return f"{'FAIL' if en else '失败'}({probe.get('error')})"
                st = probe.get("stability")
                st_t = f"/{st}" if st in ("flaky", "congested", "slow") else ""
                if (probe.get("rounds") or 1) > 1:
                    return f"HTTP {probe.get('status_code', '-')} ({'avg ' if en else '均'}{probe.get('avg_ms', '-')}ms/{'jitter ' if en else '抖动'}{probe.get('jitter_ms', '-')}ms/{'loss ' if en else '丢包'}{probe.get('loss_pct', '-')}%{st_t})"
                return f"HTTP {probe.get('status_code', '-')} ({probe.get('latency_ms', '-')}ms{st_t})"

            d_txt = _fp(ep.get("direct"), "None" if en else "无")
            p_txt = _fp(ep.get("proxy"), "No Proxy" if en else "无代理")
            flag = "OK" if ep.get("route_matches_expectation") else ("MISMATCH" if en else "偏离")
            doh = (ep.get("dns") or {}).get("doh")
            doh_txt = f" | DoH={('MISMATCH' if en else '差异') if doh.get('mismatch') else ('MATCH' if en else '一致')}" if doh and doh.get("checked") else ""
            lbl = (
                f"  - [{ep.get('category')}] {ep.get('name')}: expected={ep.get('expected_route')} actual={ep.get('effective_route')} ({flag}) | direct={d_txt} | proxy={p_txt}{doh_txt}"
                if en else
                f"  - [{ep.get('category')}] {ep.get('name')}: 期望={ep.get('expected_route')} 实际={ep.get('effective_route')} ({flag}) | 直连={d_txt} | 代理={p_txt}{doh_txt}"
            )
            lines.append(lbl)
    return redact_text("\n".join(lines))
