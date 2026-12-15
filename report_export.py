"""NetCompass CLI 诊断报告多格式脱敏导出引擎（Markdown / SARIF 2.1.0 / JSON / Quiet 摘要）。"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from ai_doctor import mask_secret
from causal_engine import _META_BY_CODE
from config import APP_VERSION
from i18n_cli import localize_diff, localize_report, normalize_lang

EXPORT_FORMATS = ("text", "markdown", "sarif", "json")
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVELS = {"critical": "error", "warning": "warning", "info": "note"}
_STATUS_LABELS = {"healthy": "HEALTHY", "warning": "WARNING", "critical": "CRITICAL"}

_USER_HOME_PATH_RE = re.compile(r"((?:[A-Za-z]:|\\\\[^\\/\s]+)?[\\/](?:Users|home)[\\/])([^\\/\s\"'`<>,;\)\]]+)", re.IGNORECASE)
_PROXY_NODE_URI_RE = re.compile(r"\b(vmess|vless|trojan|ss|ssr|hysteria2?|hy2|tuic|snell|juicity)://[^\s\"'<>`]+", re.IGNORECASE)
_SUB_URL_RE = re.compile(
    r"https?://(?:(?:sub|subapi|subscribe)\.[^/\s\"'<>`]+[^\s\"'<>`]*|[^\s\"'<>`]+/(?:api/v\d+/client/subscribe|subscribe|subconverter|sub|link)/[^\s\"'<>`]*|[^\s\"'<>`]+\?(?:[^\s\"'<>`]*&)?(?:token|sub|subscribe|auth|secret|uuid|clash|singbox|v2ray|target|flag|mu)=[^\s\"'<>`]+)",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:secret|password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|clash_secret)\b\s*[:=]\s*[\"']?)([^\s\"',;}{)(\r\n]{4,})([\"']?)"
)
_BASIC_AUTH_RE = re.compile(r"(?i)\b(Basic)\s+[A-Za-z0-9+/=]{8,}")
_SENSITIVE_KEY_HINTS = (
    "subscription_url", "subscribe_url", "sub_url", "api_key", "apikey",
    "access_token", "auth_token", "private_key", "clash_secret", "password", "passwd", "secret",
)
_SAFE_PLACEHOLDER_WORDS = frozenset({"none", "null", "true", "false", "redacted", "***redacted***", "[redacted_subscription_url]"})


def _mask_kv_match(match: re.Match[str]) -> str:
    val = match.group(2)
    if val.strip().lower() in _SAFE_PLACEHOLDER_WORDS or "***" in val:
        return match.group(0)
    return f"{match.group(1)}***REDACTED***{match.group(3)}"


def redact_text(text: Any, extra_secret: str = "") -> str:
    """对文本执行全链路强脱敏：覆盖用户名路径、API Key/Token、Proxy 凭据、节点分享链接与订阅 URL。"""
    s = mask_secret(str(text or ""), extra_secret=extra_secret)
    if not s:
        return ""
    s = _PROXY_NODE_URI_RE.sub(lambda m: f"{m.group(1).lower()}://***REDACTED_NODE***", s)
    s = _SUB_URL_RE.sub("[REDACTED_SUBSCRIPTION_URL]", s)
    s = _BASIC_AUTH_RE.sub(r"\1 ***REDACTED***", s)
    s = _KV_SECRET_RE.sub(_mask_kv_match, s)
    s = _USER_HOME_PATH_RE.sub(r"\1***", s)
    for env_key in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"):
        base = str(os.environ.get(env_key) or "").strip()
        if len(base) >= 4 and base.lower() in s.lower():
            s = re.sub(re.escape(base), f"%{env_key}%", s, flags=re.IGNORECASE)
    return s


def sanitize_export_payload(obj: Any, _parent_key: str = "") -> Any:
    """递归深拷贝并脱敏导出字典/列表中的所有路径、密钥与订阅 URL（绝不原地修改入参）。"""
    if isinstance(obj, str):
        key_low = _parent_key.lower()
        if obj.strip() and any(hint in key_low for hint in _SENSITIVE_KEY_HINTS):
            if "sub" in key_low and "url" in key_low:
                return "[REDACTED_SUBSCRIPTION_URL]"
            if obj.strip().lower() not in _SAFE_PLACEHOLDER_WORDS:
                return "***REDACTED***"
        return redact_text(obj)
    if isinstance(obj, list):
        return [sanitize_export_payload(item, _parent_key=_parent_key) for item in obj]
    if isinstance(obj, dict):
        return {k: sanitize_export_payload(v, _parent_key=str(k)) for k, v in obj.items()}
    return obj


_SUB_LAYER4_PREFIXES = ("SUB_", "SINGBOX_", "EXPOSED_CONTROLLER", "DNS_BOOTSTRAP_", "DNS_NO_", "INVALID_RULE_", "EMPTY_PROXY", "CIRCULAR_PROXY", "DUPLICATE_", "BROAD_DIRECT_", "MISSING_FAKE_IP_", "MISSING_MATCH_", "TUN_WITHOUT_")


def _issue_layer_label(issue: dict[str, Any]) -> str:
    layer = str(issue.get("layer") or "").strip()
    if layer:
        return layer
    code = str(issue.get("code") or "").upper()
    meta = _META_BY_CODE.get(code)
    if meta is not None:
        return meta[1].split("·", 1)[0].strip()
    if code.startswith(("ROUTE_MISMATCH_", "ENDPOINT_FAIL_", "ENDPOINT_OK_")):
        return "Layer 5"
    if code.startswith(_SUB_LAYER4_PREFIXES) or any(k in code for k in ("CLIENT_", "TUN_")):
        return "Layer 4"
    if any(k in code for k in ("DEV_", "CA_", "ENV_")):
        return "Layer 3"
    if any(k in code for k in ("WININET", "PROXY", "PAC", "WPAD", "HOSTS")):
        return "Layer 1/2"
    return "Network"


def _root_causes_list(safe: dict[str, Any]) -> list[dict[str, Any]]:
    causal = safe.get("causal") or {}
    roots = [r for r in (causal.get("root_causes") or []) if isinstance(r, dict)]
    if not roots and isinstance(causal.get("root_cause"), dict):
        roots = [causal["root_cause"]]
    return roots


def _endpoint_stats(endpoints: list[dict[str, Any]]) -> dict[str, int]:
    total = len(endpoints)
    misrouted = sum(1 for ep in endpoints if ep.get("route_matches_expectation") is False)
    failed = sum(1 for ep in endpoints if not (ep.get("direct") or {}).get("ok") and not (ep.get("proxy") or {}).get("ok"))
    bad_idx = {
        i for i, ep in enumerate(endpoints)
        if ep.get("route_matches_expectation") is False or (not (ep.get("direct") or {}).get("ok") and not (ep.get("proxy") or {}).get("ok"))
    }
    return {"total": total, "ok": max(0, total - len(bad_idx)), "misrouted": misrouted, "failed": failed}


def format_quiet_text(report: dict[str, Any], *, lang: str = "zh") -> str:
    """生成适合终端或 CI 日志的精简脱敏单屏摘要（支持 zh / en）。"""
    norm = normalize_lang(lang)
    en = norm == "en"
    safe = localize_report(sanitize_export_payload(report), norm)
    status = _STATUS_LABELS.get(str(safe.get("overall_status") or "").lower(), "UNKNOWN")
    hs = safe.get("health_score") or {}
    score_txt = f"{hs['score']}/100 ({hs.get('grade', '-')})" if isinstance(hs.get("score"), (int, float)) else "N/A"
    issues = [it for it in (safe.get("issues") or []) if isinstance(it, dict)]
    ep_st = _endpoint_stats([ep for ep in (safe.get("endpoints") or []) if isinstance(ep, dict)])
    roots = _root_causes_list(safe)
    hdr = (
        f"[NetCompass {status}] Score={score_txt} | Time={str(safe.get('checked_at') or '-')[:19]} | Issues={len(issues)} | Endpoints={ep_st['ok']}/{ep_st['total']} OK (misrouted={ep_st['misrouted']}/failed={ep_st['failed']})"
        if en else
        f"[NetCompass {status}] 分数={score_txt} | 时间={str(safe.get('checked_at') or '-')[:19]} | 问题={len(issues)}项 | 端点={ep_st['ok']}/{ep_st['total']}正常(偏离{ep_st['misrouted']}/失败{ep_st['failed']})"
    )
    lines = [hdr, f"{'Conclusion' if en else '结论'}: {safe.get('overall_label') or '--'}"]
    if roots:
        rc = roots[0]
        lines.append(f"{'Root Cause' if en else '主根因'}: [{rc.get('layer') or 'Net'}] {rc.get('code') or '-'}: {rc.get('title') or rc.get('explanation') or '-'}")
    for idx, iss in enumerate(issues[:5], 1):
        lines.append(f"  {idx}. [{iss.get('severity', 'warning')}] {iss.get('code', '-')}: {iss.get('title', '-')}")
    if len(issues) > 5:
        more = f"  ... {len(issues) - 5} more issues; use --format markdown or --format json for full details" if en else f"  ... 其余 {len(issues) - 5} 项请改用 --format markdown 或 --format json 查看"
        lines.append(more)
    return redact_text("\n".join(lines))


def format_markdown_report(report: dict[str, Any], *, quiet: bool = False, lang: str = "zh") -> str:
    """生成带严格脱敏的 GitHub Issue / 工单 Markdown 诊断报告（支持 zh / en）。"""
    norm = normalize_lang(lang)
    en = norm == "en"
    safe = localize_report(sanitize_export_payload(report), norm)
    status = str(safe.get("overall_status") or "unknown").lower()
    hs = safe.get("health_score") or {}
    score_txt = f"`{hs['score']}/100` ({hs.get('grade', '-')})" if isinstance(hs.get("score"), (int, float)) else "`N/A`"
    issues = [it for it in (safe.get("issues") or []) if isinstance(it, dict)]
    eps = [ep for ep in (safe.get("endpoints") or []) if isinstance(ep, dict)]
    roots = _root_causes_list(safe)

    if quiet:
        ep_st = _endpoint_stats(eps)
        lines = [
            f"### NetCompass {'Summary' if en else '摘要'} (`{str(safe.get('checked_at') or '-')[:19]}`)",
            f"- **{'Status / Score' if en else '状态 / 健康分'}**: `{status}` / {score_txt} — {safe.get('overall_label') or '--'}",
            (
                f"- **Endpoints**: {ep_st['ok']}/{ep_st['total']} OK (misrouted {ep_st['misrouted']} / unreachable {ep_st['failed']})"
                if en else
                f"- **端点概览**: {ep_st['ok']}/{ep_st['total']} 正常（偏离 {ep_st['misrouted']} / 不可达 {ep_st['failed']}）"
            ),
        ]
        if roots:
            rc = roots[0]
            lines.append(f"- **{'Primary Root Cause' if en else '主根因'}**: `[{rc.get('code') or '-'}]` ({rc.get('layer') or '-'}) {rc.get('title') or rc.get('explanation') or ''}")
        if issues:
            sep = "; " if en else "；"
            lines.append(f"- **{'Top Issues' if en else '核心问题'}**: " + sep.join(f"`{i.get('code')}` {i.get('title')}" for i in issues[:3]))
        return redact_text("\n".join(lines))

    w, layers = safe.get("wininet") or {}, safe.get("layers") or {}
    net_base, winhttp = layers.get("network_base") or {}, layers.get("winhttp") or {}
    env_p, tun = layers.get("env_proxies") or {}, layers.get("tun_adapters") or {}
    clients = (safe.get("clients") or {}).get("active_processes") or []
    dev_env = layers.get("dev_env_audit") if isinstance(layers.get("dev_env_audit"), dict) else {}
    ent = layers.get("enterprise_net") if isinstance(layers.get("enterprise_net"), dict) else {}
    uwp_fw = ent.get("uwp_firewall") if isinstance(ent.get("uwp_firewall"), dict) else {}
    fw = (layers.get("windows_firewall") if isinstance(layers.get("windows_firewall"), dict) else None) or (uwp_fw.get("firewall") if isinstance(uwp_fw.get("firewall"), dict) else {})
    adv = layers.get("advanced_udp_mtu") if isinstance(layers.get("advanced_udp_mtu"), dict) else {}
    ext_bits = [
        *( [f"DevTools={len(dev_env.get('findings') or [])} findings" if en else f"开发工具={len(dev_env.get('findings') or [])}项异常"] if (dev_env.get("checked_tools") or dev_env.get("has_issues")) else [] ),
        *( [f"VPN={','.join((ent.get('vpn_tunnels') or {}).get('active_vpn_families') or [])}"] if (ent.get("vpn_tunnels") or {}).get("active_vpn_families") else [] ),
        *( [f"EnterpriseCA={','.join((ent.get('ca_conflict') or {}).get('enterprise_vendors') or [])}"] if (ent.get("ca_conflict") or {}).get("enterprise_vendors") else [] ),
        *( [("Firewall=blocking" if en else "防火墙=阻断风险")] if fw.get("has_blocking_risk") else [] ),
        *( [("UWP_Loopback=blocked" if en else "UWP回环=受阻")] if uwp_fw.get("uwp_loopback_blocked") else [] ),
        *( [f"UDP/MTU={adv.get('summary')}"] if adv.get("summary") else [] ),
    ]
    md = [
        f"## NetCompass {'Diagnostic Report' if en else '诊断报告'} (`{str(safe.get('checked_at') or '-')[:19]}`)",
        "",
        f"- **{'Version' if en else '工具版本'}**: `v{APP_VERSION}`" + (f" (read-only redacted export)" if en else "（已启用只读导出与全链路敏感信息脱敏）"),
        f"- **{'Overall Status' if en else '总体状态'}**: `{status}` — {safe.get('overall_label') or '--'}",
        f"- **{'Health Score' if en else '健康评分'}**: {score_txt}" + (f" · {hs.get('verdict')}" if hs.get("verdict") else ""),
        f"- **{'System Proxy (WinINet)' if en else '系统代理 (WinINet)'}**: Enable=`{w.get('proxy_enable')}`, Server=`{w.get('proxy_server') or 'none'}`, PortAlive=`{w.get('port_alive')}`, WPAD=`{w.get('auto_detect')}`",
        f"- **{'WinHTTP / Env Vars / TUN' if en else 'WinHTTP / 环境变量 / TUN'}**: WinHTTP=`{winhttp.get('proxy_server') if winhttp.get('enabled') else 'direct'}`, EnvVars=`{len(env_p.get('vars') or {})}`, TUN=`{tun.get('active_count', 0)}`",
        f"- **{'Layer 0 Gateway & DNS' if en else 'Layer 0 网关与 DNS'}**: Gateways=`{len(net_base.get('default_gateways') or [])}`, DNS=`{', '.join(net_base.get('dns_servers') or []) or 'none'}`, IPv6_GW=`{net_base.get('has_ipv6_gateway')}`",
        f"- **{'Active Proxy Clients' if en else '活跃代理进程'}**: {', '.join(clients) or ('None detected' if en else '未检测到')}",
        *( [f"- **{'Extended Layers (Dev/Enterprise/UDP)' if en else '扩展诊断层 (开发/企业/UDP)'}**: {' | '.join(ext_bits)}"] if ext_bits else [] ),
    ]
    if roots:
        rc = roots[0]
        conf = (
            (f" *(confidence `{rc.get('confidence')}` / `{rc.get('score', '--')}` pts)*" if en else f" *(置信度 `{rc.get('confidence')}` / `{rc.get('score', '--')}`分)*")
            if rc.get("confidence") else ""
        )
        md.append(f"- **{'Primary Root Cause' if en else '主根因收敛'}**: `[{rc.get('code') or '-'}]` ({rc.get('layer') or '-'}) — {rc.get('explanation') or rc.get('title') or ''}{conf}")
        if len(roots) > 1:
            sep = "; " if en else "；"
            unit = " pts" if en else "分"
            md.append(f"- **{'Concurrent Root Causes' if en else '并发独立根因'}**: " + sep.join(f"`[{r.get('code') or '-'}]` ({r.get('confidence', '-')}/{r.get('score', '-')}{unit})" for r in roots[1:5]))
    md.append("")
    if issues:
        md.append(f"### {'Issues Detected' if en else '检测到的问题'} ({len(issues)})")
        for idx, iss in enumerate(issues[:20], 1):
            md.append(f"{idx}. **[{iss.get('severity', 'warning')}] `{iss.get('code', '-')}`** — {iss.get('title', '-')}")
            if iss.get("detail"):
                md.append(f"   - {'Detail' if en else '详情'}: {iss['detail']}")
            sug = iss.get("suggestion") or iss.get("fix")
            if sug:
                md.append(f"   - {'Suggestion' if en else '建议'}: {sug}")
        md.append("")
    else:
        md.append("### Issues Detected\n- No configuration issues or conflicts found.\n" if en else "### 检测到的问题\n- 未发现配置异常或冲突。\n")

    if eps:
        tbl_hdr = "| App | Category | Expected | Actual | Match | Direct | Proxy |" if en else "| 应用 | 类别 | 期望 | 实际 | 匹配 | 直连 | 代理 |"
        sum_lbl = f"App Routing & Connectivity Probes ({len(eps)} items)" if en else f"多 App 分流与连通实测明细 ({len(eps)} 项)"
        md.extend([f"<details><summary>{sum_lbl}</summary>\n", tbl_hdr, "| --- | --- | --- | --- | --- | --- | --- |"])
        for ep in eps:
            d_info = ep.get("direct")
            d_ok = "-" if not d_info else ("OK" if d_info.get("ok") else "FAIL")
            p_info = ep.get("proxy")
            p_ok = "-" if not p_info else ("OK" if p_info.get("ok") else "FAIL")
            matched = "YES" if ep.get("route_matches_expectation") else "NO"
            md.append(f"| {ep.get('name', '-')} | {ep.get('category', '-')} | {ep.get('expected_route', '-')} | {ep.get('effective_route', '-')} | {matched} | {d_ok} | {p_ok} |")
        md.append("\n</details>")
    return redact_text("\n".join(md))


def format_sarif_report(report: dict[str, Any], *, quiet: bool = False, lang: str = "zh") -> str:
    """生成符合 SARIF v2.1.0 规范、兼容 GitHub/CI 的全脱敏诊断报告 JSON（支持 zh / en）。"""
    norm = normalize_lang(lang)
    en = norm == "en"
    safe = localize_report(sanitize_export_payload(report), norm)
    issues = [it for it in (safe.get("issues") or []) if isinstance(it, dict)]
    eps = [ep for ep in (safe.get("endpoints") or []) if isinstance(ep, dict)]
    hs = safe.get("health_score") or {}
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    seen_route_ids = {str(it.get("code") or "").upper() for it in issues}

    def _add(rule_id: str, name: str, level: str, text: str, layer: str, props: dict[str, Any] | None = None) -> None:
        if rule_id not in rules_map:
            r_obj: dict[str, Any] = {"id": rule_id, "name": name or rule_id, "shortDescription": {"text": name or rule_id}, "defaultConfiguration": {"level": level}}
            if not quiet:
                r_obj["properties"] = {"layer": layer, "tags": ["netcompass", "network-diagnostics"]}
            rules_map[rule_id] = r_obj
        slug = re.sub(r"[^a-z0-9_-]+", "_", layer.lower()).strip("_") or "network"
        res: dict[str, Any] = {
            "ruleId": rule_id, "level": level, "message": {"text": text},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f"netcompass://diagnostics/{slug}"}},
                "logicalLocations": [{"name": layer, "fullyQualifiedName": f"netcompass/{slug}/{rule_id}", "kind": "module"}],
            }],
        }
        if props and not quiet:
            res["properties"] = props
        results.append(res)

    for iss in issues:
        rid = str(iss.get("code") or "NETCOMPASS_ISSUE").strip() or "NETCOMPASS_ISSUE"
        sev = str(iss.get("severity") or "warning").lower()
        lvl, layer = _SARIF_LEVELS.get(sev, "warning"), _issue_layer_label(iss)
        title, detail = str(iss.get("title") or rid), str(iss.get("detail") or "")
        msg = f"{title}: {detail}" if detail else title
        sug = iss.get("suggestion") or iss.get("fix")
        if not quiet and sug:
            msg = f"{msg} | {'Suggestion' if en else '建议'}: {sug}"
        _add(rid, title, lvl, msg, layer, {"severity": sev, "layer": layer})

    for ep in eps:
        ep_id = str(ep.get("id") or ep.get("name") or "endpoint").upper()
        rc = f"ROUTE_MISMATCH_{ep_id}"
        if ep.get("route_matches_expectation") is False and rc not in seen_route_ids:
            title = f"{ep.get('name', ep_id)} {'route mismatch' if en else '路由不符合预期'}"
            rt_msg = (
                f"{title}: expected={ep.get('expected_route', '-')} actual={ep.get('effective_route', '-')}"
                if en else
                f"{title}: 期望={ep.get('expected_route', '-')} 实际={ep.get('effective_route', '-')}"
            )
            _add(rc, title, "warning", rt_msg, "Layer 5", {"endpoint_id": ep.get("id") or "", "layer": "Layer 5"})

    sarif_obj = {
        "$schema": _SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "NetCompass", "version": APP_VERSION, "semanticVersion": APP_VERSION, "rules": list(rules_map.values())}},
            "invocations": [{"executionSuccessful": True}],
            "results": results,
            "properties": {"checked_at": safe.get("checked_at") or "", "overall_status": safe.get("overall_status") or "unknown", "health_score": hs.get("score"), "quiet": quiet, "lang": norm},
        }],
    }
    return redact_text(json.dumps(sanitize_export_payload(sarif_obj), ensure_ascii=False, indent=2))


def format_json_report(report: dict[str, Any], *, quiet: bool = False, lang: str = "zh") -> str:
    """生成全脱敏 JSON 报告（quiet 模式输出紧凑核心摘要字段，支持 zh / en）。"""
    norm = normalize_lang(lang)
    safe = localize_report(sanitize_export_payload(report), norm)
    if not quiet:
        return redact_text(json.dumps(safe, ensure_ascii=False, indent=2))
    issues = [it for it in (safe.get("issues") or []) if isinstance(it, dict)]
    eps = [ep for ep in (safe.get("endpoints") or []) if isinstance(ep, dict)]
    roots = _root_causes_list(safe)
    compact = {
        "checked_at": safe.get("checked_at") or "",
        "overall_status": safe.get("overall_status") or "unknown",
        "overall_label": safe.get("overall_label") or "",
        "health_score": safe.get("health_score"),
        "primary_root_cause": roots[0] if roots else None,
        "issue_count": len(issues),
        "issues": [{"code": i.get("code"), "severity": i.get("severity"), "title": i.get("title")} for i in issues],
        "endpoint_summary": _endpoint_stats(eps),
    }
    return redact_text(json.dumps(compact, ensure_ascii=False, indent=2))


def export_report(report: dict[str, Any], *, fmt: str = "text", quiet: bool = False, lang: str = "zh") -> str:
    """按指定格式（text/markdown/sarif/json）与语言（zh/en）导出全脱敏诊断报告。"""
    norm_lang = normalize_lang(lang)
    norm = str(fmt or "text").strip().lower()
    if norm not in EXPORT_FORMATS:
        raise ValueError(f"Unsupported export format: {fmt}" if norm_lang == "en" else f"不支持的导出格式: {fmt}（可选: {', '.join(EXPORT_FORMATS)}）")
    if norm == "markdown":
        return format_markdown_report(report, quiet=quiet, lang=norm_lang)
    if norm == "sarif":
        return format_sarif_report(report, quiet=quiet, lang=norm_lang)
    if norm == "json":
        return format_json_report(report, quiet=quiet, lang=norm_lang)
    return format_quiet_text(report, lang=norm_lang)


def export_diff_report(diff: dict[str, Any], *, fmt: str = "text", quiet: bool = False, lang: str = "zh") -> str:
    """按指定格式（text/markdown/sarif/json）与语言（zh/en）导出两份报告的前后漂移对比结果。"""
    from report_diff import format_diff_text

    norm_lang = normalize_lang(lang)
    en = norm_lang == "en"
    safe = localize_diff(sanitize_export_payload(diff), norm_lang)
    norm = str(fmt or "text").strip().lower()
    if norm not in EXPORT_FORMATS:
        raise ValueError(f"Unsupported export format: {fmt}" if en else f"不支持的导出格式: {fmt}（可选: {', '.join(EXPORT_FORMATS)}）")
    if norm == "json":
        payload = {"verdict": safe.get("verdict"), "summary_text": safe.get("summary_text"), "summary": safe.get("summary")} if quiet else safe
        return redact_text(json.dumps(payload, ensure_ascii=False, indent=2))
    if norm == "markdown":
        s = safe.get("summary") or {}
        lines = [
            f"## NetCompass {'Diagnostic Diff' if en else '诊断前后对比'} (`{str(safe.get('verdict') or 'unknown').upper()}`)", "",
            f"- **{'Verdict' if en else '结论'}**: {safe.get('summary_text') or '--'}",
            f"- **{'Status Transition' if en else '状态变化'}**: `{s.get('status_transition', '-')}` · {'Health Score Delta' if en else '健康分增量'} `{s.get('health_score_delta')}`",
        ]
        if not quiet:
            if safe.get("environment_shifts"):
                lines.extend([f"\n### {'Environment & Proxy Changes' if en else '网络与代理环境变化'}", *(f"- {sh.get('label')}: `{sh.get('before')}` -> `{sh.get('after')}`" for sh in safe["environment_shifts"])])
            if safe.get("recovered"):
                lines.extend([f"\n### {'Recovered' if en else '已恢复项'}", *(f"- `{x.get('code')}`: {x.get('title')}" for x in safe["recovered"])])
            if safe.get("regressions"):
                lines.extend([f"\n### {'Regressions' if en else '新出现退化项'}", *(f"- **[{x.get('severity')}]** `{x.get('code')}`: {x.get('title')} — {x.get('detail', '')}" for x in safe["regressions"])])
            if safe.get("route_drifts"):
                lines.extend([f"\n### {'Route Drifts' if en else '路由漂移项'}", *(f"- {d.get('name')} (`{d.get('host')}`): `{d.get('before_route')}` -> `{d.get('after_route')}` ({d.get('drift_label')})" for d in safe["route_drifts"])])
            rc_ch = safe.get("root_cause_changes") if isinstance(safe.get("root_cause_changes"), dict) else {}
            if any(rc_ch.get(k) for k in ("resolved", "new", "persistent")):
                lines.append(f"\n### {'Root Cause Changes' if en else '根因变化'}")
                for key, lbl in (("resolved", "Resolved" if en else "已消除"), ("new", "New" if en else "新增"), ("persistent", "Persistent" if en else "持续存在")):
                    items = [f"`{r.get('code') or '-'}` {r.get('title') or ''}".strip() for r in (rc_ch.get(key) or []) if isinstance(r, dict)]
                    if items:
                        lines.append(f"- **{lbl}**: {('; ' if en else '；').join(items)}")
            if safe.get("latency_changes_top_n"):
                lines.append(f"\n### {'Latency Changes Top-N' if en else '延迟变化 Top-N'}")
                for lat in safe["latency_changes_top_n"]:
                    d_ms = lat.get("delta_ms")
                    d_txt = f"{d_ms:+g}ms" if isinstance(d_ms, (int, float)) else "-"
                    pct = f" ({lat['delta_pct']:+g}%)" if isinstance(lat.get("delta_pct"), (int, float)) else ""
                    lines.append(f"- {lat.get('name')}: `{lat.get('before_ms')}ms` ({lat.get('before_channel')}) -> `{lat.get('after_ms')}ms` ({lat.get('after_channel')}) | `{d_txt}`{pct}")
        return redact_text("\n".join(lines))
    if norm == "sarif":
        regs = [r for r in (safe.get("regressions") or []) if isinstance(r, dict)]
        issues = [{"code": r.get("code") or "DIFF_REGRESSION", "severity": r.get("severity") or "warning", "title": r.get("title") or "", "detail": r.get("detail") or ""} for r in regs]
        seen_codes = {str(i.get("code") or "").upper() for i in issues}
        for d in safe.get("route_drifts") or []:
            if not isinstance(d, dict) or d.get("drift_type") != "misrouted":
                continue
            ep_id = str(d.get("endpoint_id") or d.get("name") or "endpoint").upper()
            rc_code = f"ROUTE_MISMATCH_{ep_id}"
            if rc_code not in seen_codes:
                seen_codes.add(rc_code)
                issues.append({
                    "code": rc_code,
                    "severity": "warning",
                    "title": f"{d.get('name', ep_id)} {'route mismatch regression' if en else '路由偏离退化'}",
                    "detail": (
                        f"Expected {d.get('expected_route', '-')}, shifted {d.get('before_route', '-')} -> {d.get('after_route', '-')}"
                        if en else
                        f"期望 {d.get('expected_route', '-')}，由 {d.get('before_route', '-')} 退化为 {d.get('after_route', '-')}"
                    ),
                })
        synthetic = {
            "checked_at": (safe.get("after_meta") or {}).get("checked_at") or "",
            "overall_status": (safe.get("after_meta") or {}).get("overall_status") or "unknown",
            "health_score": {"score": (safe.get("after_meta") or {}).get("health_score")},
            "issues": issues,
            "endpoints": [],
        }
        return format_sarif_report(synthetic, quiet=quiet, lang=norm_lang)
    return redact_text(f"[{str(safe.get('verdict') or 'unknown').upper()}] {safe.get('summary_text') or ''}" if quiet else format_diff_text(safe, lang=norm_lang))
