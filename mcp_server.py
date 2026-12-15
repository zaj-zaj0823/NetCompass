"""NetCompass 纯标准库只读 MCP (Model Context Protocol) stdio 服务端。

严格只读设计：绝不向 AI Agent 暴露任何注册表写回、配置覆写或数据擦除工具；所有输出默认脱敏本机用户名与凭据。
"""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, Optional, TextIO

from ai_doctor import match_error_text, simplify_and_normalize_question
from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from config import APP_VERSION, list_profiles
from dev_env_audit import audit_dev_environment
from error_kb import list_error_categories
from kernel_bridge import get_kernel_overview, inspect_live_rule_hits
from net_probe import inspect_process_routing, run_full_diagnostics
from repair import generate_rule_snippets
from report_diff import diff_reports, load_report_json
from report_export import redact_text, sanitize_export_payload
from sub_audit_rules import audit_singbox_json
from subscription_audit import audit_subscription_yaml

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "netcompass-readonly", "version": APP_VERSION}
_PATCH_FORMAT_KEYS = {
    "clash": "clash_yaml",
    "clash_prepend": "clash_prepend_yaml",
    "clash_js": "clash_js_script",
    "singbox": "singbox_json",
    "v2rayn": "v2rayn_json",
    "karing": "karing_json",
    "karing_json": "karing_json",
    "shadowsocks": "ss_user_rule_text",
    "shadowsocks_windows": "ss_user_rule_text",
    "ss_user_rule": "ss_user_rule_text",
    "bypass": "bypass_domains_text",
}
_VALID_SHELL_IDES = ("powershell7", "git_bash", "wsl2", "vscode", "jetbrains", "docker_desktop")
_MAX_STDIO_LINE_CHARS = 4 * 1024 * 1024


def _parse_mcp_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off", ""):
            return False
    raise ValueError("布尔参数格式无效")


def _parse_int_range(val: Any, name: str, lo: int, hi: int, default: Optional[int] = None, *, clamp: bool = False) -> Optional[int]:
    if val is None:
        return default
    if isinstance(val, (bool, float)):
        raise ValueError(f"{name} 必须是 {lo} ~ {hi} 之间的整数")
    if isinstance(val, str) and not val.strip().lstrip("+-").isdigit():
        raise ValueError(f"{name} 必须是 {lo} ~ {hi} 之间的整数")
    try:
        num = int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} 必须是 {lo} ~ {hi} 之间的整数") from exc
    if clamp:
        return max(lo, min(hi, num))
    if not (lo <= num <= hi):
        raise ValueError(f"{name} 必须在 {lo} ~ {hi} 之间")
    return num


def _req_str(targs: dict[str, Any], key: str, msg: str) -> str:
    val = targs.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(msg)
    return val.strip()


def _opt_str(targs: dict[str, Any], key: str) -> str:
    val = targs.get(key)
    if val is None:
        return ""
    if not isinstance(val, str):
        raise ValueError(f"{key} 必须是字符串")
    return val.strip()


def _opt_str_list(targs: dict[str, Any], key: str) -> Optional[list[str]]:
    val = targs.get(key)
    if val is None:
        return None
    if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
        raise ValueError(f"{key} 必须是非空字符串数组")
    return [x.strip() for x in val]


def _sanitize_error_text(text: str, extra_secret: str = "") -> str:
    return redact_text(str(text or ""), extra_secret=extra_secret)[:600]


def _tool(name: str, desc: str, props: Optional[dict[str, Any]] = None, req: Optional[list[str]] = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": props or {}}
    if req:
        schema["required"] = req
    return {"name": name, "description": desc, "inputSchema": schema}


def _profile_desc() -> str:
    ids = [str(p.get("id") or "").strip() for p in list_profiles() if p.get("id")]
    return f"Optional built-in profile ID ({', '.join(ids)})." if ids else "Optional built-in profile ID such as generic_dev."


TOOL_DEFINITIONS = [
    _tool("diagnose_windows_network", "Read-only 5-layer Windows network & proxy diagnostics with causal root-cause convergence (sanitized).", {
        "profile_id": {"type": "string", "description": _profile_desc()},
        "app_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional enabled app IDs to probe."},
        "deep": {"type": "boolean", "description": "Run 3-round latency benchmark, DoH comparison and UWP check."},
    }),
    _tool("match_network_error", "Match a pasted proxy/network error message (Chrome/Git/pip/Steam/AI API) to likely cause and safe fix steps.", {
        "error_text": {"type": "string", "description": "Raw error text or log snippet."},
    }, ["error_text"]),
    _tool("generate_bypass_patch", "Generate sanitized proxy client split-tunnel patches (Clash/Mihomo/sing-box/v2rayN/Karing/Shadowsocks/bypass) and optional Shell/IDE proxy templates.", {
        "client_format": {
            "type": "string",
            "enum": ["clash", "clash_prepend", "clash_js", "singbox", "v2rayn", "karing", "shadowsocks", "ss_user_rule", "bypass"],
            "description": "Target proxy client rule format (default: clash).",
        },
        "proxy_server": {"type": "string", "description": "Local proxy host:port, e.g. 127.0.0.1:7890."},
        "shell_ide": {
            "type": "string",
            "enum": [*_VALID_SHELL_IDES, "all"],
            "description": "Optional read-only Shell/IDE proxy template to include (powershell7, git_bash, wsl2, vscode, jetbrains, docker_desktop, or all).",
        },
    }),
    _tool("inspect_process_route", "Read-only inspection of an active Windows process TCP connections to verify whether it routes through local proxy port or connects direct.", {
        "process_name": {"type": "string", "description": "Process executable name without path, e.g. steam or git."},
        "proxy_port": {"type": "integer", "description": "Optional local proxy port to verify against, e.g. 7890."},
    }, ["process_name"]),
    _tool("inspect_clash_kernel", "Read-only discovery and status overview of local Clash / Mihomo kernel (Win32 Named Pipe or 127.0.0.1 controller): version, runtime mode, TUN state, proxy groups, and active selected nodes (zero secrets exposed).", {
        "controller": {"type": "string", "description": "Optional loopback controller address, e.g. 127.0.0.1:9097."},
        "secret": {"type": "string", "description": "Optional controller Bearer secret (never echoed or persisted)."},
    }),
    _tool("inspect_clash_rule_hits", "Read-only live Clash / Mihomo /connections and /rules X-Ray: filter by host or process to see which subscription rule and proxy chain an app actually hit, plus Fake-IP tagging.", {
        "host_filter": {"type": "string", "description": "Optional domain or process substring filter, e.g. steampowered.com or git."},
        "limit": {"type": "integer", "description": "Max active connections to return (1-100, default 30)."},
        "controller": {"type": "string", "description": "Optional loopback controller address, e.g. 127.0.0.1:9097."},
        "secret": {"type": "string", "description": "Optional controller Bearer secret (never echoed or persisted)."},
    }),
    _tool("audit_clash_subscription", "100% offline in-memory static audit of a Clash / Mihomo subscription YAML (<=2 MB): checks fake-ip-filter, exposed 0.0.0.0 controller, TUN/DNS deadlock, invalid rule proxy-group refs, port conflicts, and returns a sanitized score + Merge fix patch.", {
        "yaml_text": {"type": "string", "description": "Raw Clash / Mihomo YAML content to audit locally in memory."},
    }, ["yaml_text"]),
    _tool("diff_diagnostic_reports", "Read-only before/after or cross-network diff between two saved NetCompass JSON diagnostic reports (or inline report objects): classifies recovered items, new regressions, route drifts, and top-N latency changes (sanitized).", {
        "before_path": {"type": "string", "description": "Path to baseline/before NetCompass JSON report file."},
        "after_path": {"type": "string", "description": "Path to target/after NetCompass JSON report file."},
        "before_report": {"type": "object", "description": "Inline baseline NetCompass report object (alternative to before_path)."},
        "after_report": {"type": "object", "description": "Inline target NetCompass report object (alternative to after_path)."},
        "top_n": {"type": "integer", "description": "Number of largest latency changes to return (1-50, default 5)."},
    }),
    _tool("inspect_dev_env_proxies", "Read-only audit of Layer 3 dev toolchain proxies, mirrors & TLS certificates (uv/pip/conda/cargo/go/npm/yarn/pnpm/Gradle/Maven); never modifies host files and masks paths/credentials.", {
        "tools": {"type": "array", "items": {"type": "string"}, "description": "Optional tool filter, e.g. uv, pip, cargo, go, npm, yarn, pnpm, conda, gradle, maven."},
        "only_issues": {"type": "boolean", "description": "When true, omit healthy raw proxy/mirror/cert rows and focus on detected issues."},
    }),
    _tool("audit_singbox_config", "100% offline in-memory static audit of a sing-box JSON config (<=2 MB, depth<=48): checks DNS detour loop, TUN auto_route + sysproxy conflict, missing sniff, dangling detour, exposed clash_api, and plaintext secret locations (zero secrets echoed).", {
        "json_text": {"type": "string", "description": "Raw sing-box JSON configuration text to audit locally in memory."},
    }, ["json_text"]),
    _tool("explain_network_symptom", "Read-only network symptom/error explainer combining question normalization, bounded error KB matching, and optional diagnostic report causal correlation (sanitized).", {
        "symptom_text": {"type": "string", "description": "Natural-language symptom or error message."},
        "report": {"type": "object", "description": "Optional NetCompass JSON diagnostic report for context-aware causal correlation."},
        "category": {"type": "string", "description": "Optional error KB category filter (e.g. dev_toolchain, gaming_nat, enterprise_network)."},
        "limit": {"type": "integer", "description": "Max matched KB rules to return (1-30, default 5)."},
    }, ["symptom_text"]),
]


def _run_inspect_dev_env(targs: dict[str, Any], dev_env_audit_fn: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    tools_filter = _opt_str_list(targs, "tools")
    only_issues = _parse_mcp_bool(targs.get("only_issues"), default=False)
    res = dict(dev_env_audit_fn())
    if tools_filter:
        valid_map = {str(t).lower(): str(t) for t in (res.get("checked_tools") or [])}
        if valid_map:
            unknown = [t for t in tools_filter if t.lower() not in valid_map]
            if unknown:
                raise ValueError(f"不支持的开发工具过滤项：{', '.join(unknown)}；可选：{', '.join(res.get('checked_tools') or [])}")
        wanted = {t.lower() for t in tools_filter}
        eco_wanted = set(wanted)
        if {"uv", "pip"} <= wanted:
            eco_wanted.add("python")
        if len(wanted & {"npm", "yarn", "pnpm"}) >= 2:
            eco_wanted.add("nodejs")
        _keep = lambda rows: [r for r in (rows or []) if str(r.get("tool") or r.get("ecosystem") or "").lower() in eco_wanted]
        for key in ("proxies", "mirrors", "certs", "dead_proxies", "mirror_conflicts", "cert_issues", "findings", "parse_warnings"):
            if key in res:
                res[key] = _keep(res.get(key))
        res["checked_tools"] = [valid_map.get(t.lower(), t.lower()) for t in tools_filter]
        res["cleanup_commands"] = list(dict.fromkeys(f["cleanup_cmd"] for f in res.get("findings") or [] if f.get("cleanup_cmd")))
        res["rollback_steps"] = list(dict.fromkeys(f["rollback_hint"] for f in res.get("findings") or [] if f.get("rollback_hint")))
        res["has_issues"] = bool(res.get("findings"))
        dp_n, mc_n, ci_n = len(res.get("dead_proxies") or []), len(res.get("mirror_conflicts") or []), len(res.get("cert_issues") or [])
        parts = [*(["死代理(" + str(dp_n) + "项)"] if dp_n else []), *(["镜像冲突(" + str(mc_n) + "项)"] if mc_n else []), *(["证书风险(" + str(ci_n) + "项)"] if ci_n else [])]
        res["summary"] = " | ".join(parts) if parts else "Layer 3 开发工具代理、镜像与证书未发现异常"
    if only_issues:
        res["proxies"] = list(res.get("dead_proxies") or [])
        res["mirrors"] = []
        res["certs"] = []
    res["read_only"] = True
    res["auto_write_expanded"] = False
    return sanitize_export_payload(res)


def _run_explain_symptom(targs: dict[str, Any]) -> dict[str, Any]:
    symptom = _req_str(targs, "symptom_text", "symptom_text 必须是非空字符串")
    cat = _opt_str(targs, "category")
    cats = list_error_categories()
    if cat:
        valid_cats = {c["id"] for c in cats}
        if cat not in valid_cats:
            raise ValueError(f"未知报错分类 {cat}，可选：{', '.join(sorted(valid_cats))}")
    lim = _parse_int_range(targs.get("limit"), "limit", 1, 30, default=5)
    raw_rep = targs.get("report")
    eff_rep: Optional[dict[str, Any]] = None
    if raw_rep is not None:
        if not isinstance(raw_rep, dict):
            raise ValueError("report 必须是 JSON 对象")
        nested = raw_rep.get("report")
        eff_rep = nested if isinstance(nested, dict) and not ({"issues", "endpoints", "causal"} & set(raw_rep)) else dict(raw_rep)
        if not isinstance(eff_rep.get("causal"), dict) and isinstance(eff_rep.get("issues"), list):
            eff_rep = {**eff_rep, "causal": analyze_causal_chain(eff_rep)}

    matched = match_error_text(symptom, report=eff_rep, category=cat or None, limit=int(lim or 5))
    norm = simplify_and_normalize_question(symptom)
    causal_ctx = None
    if eff_rep and isinstance(eff_rep.get("causal"), dict):
        cobj = eff_rep["causal"]
        causal_ctx = {
            "has_root_cause": bool(cobj.get("has_root_cause")),
            "concurrent_count": int(cobj.get("concurrent_count") or 0),
            "summary_text": str(cobj.get("summary_text") or ""),
            "root_cause": cobj.get("root_cause"),
            "root_causes": list(cobj.get("root_causes") or [])[:3],
        }
    out: dict[str, Any] = {
        "ok": True,
        "normalized_question": norm["normalized_question"],
        "short_label": norm["short_label"],
        "matched": matched["matched"],
        "matched_count": len(matched["matches"]),
        "context_diagnosis": matched["context_diagnosis"],
        "matches": matched["matches"],
        "causal_context": causal_ctx,
        "fallback_hint": matched["fallback_hint"],
    }
    if not matched["matched"]:
        out["available_categories"] = [{"id": c["id"], "label": c["label"]} for c in cats]
    return sanitize_export_payload(out)


def _run_diff_reports(targs: dict[str, Any]) -> dict[str, Any]:
    b_obj, a_obj = targs.get("before_report"), targs.get("after_report")
    if b_obj is not None and not isinstance(b_obj, dict):
        raise ValueError("before_report 必须是 JSON 对象")
    if a_obj is not None and not isinstance(a_obj, dict):
        raise ValueError("after_report 必须是 JSON 对象")
    if b_obj is None:
        b_obj = load_report_json(_req_str(targs, "before_path", "必须提供 before_report 或 before_path"))
    if a_obj is None:
        a_obj = load_report_json(_req_str(targs, "after_path", "必须提供 after_report 或 after_path"))
    top_n = _parse_int_range(targs.get("top_n"), "top_n", 1, 50, default=5)
    return sanitize_export_payload(diff_reports(b_obj, a_obj, top_n=int(top_n or 5)))


def handle_mcp_message(
    msg: dict[str, Any],
    diag_fn: Optional[Callable[..., dict[str, Any]]] = None,
    app_store: Optional[AppRuleStore] = None,
    process_route_fn: Callable[..., dict[str, Any]] = inspect_process_routing,
    kernel_overview_fn: Callable[..., dict[str, Any]] = get_kernel_overview,
    kernel_rule_hits_fn: Callable[..., dict[str, Any]] = inspect_live_rule_hits,
    sub_audit_fn: Callable[[str], dict[str, Any]] = audit_subscription_yaml,
    dev_env_audit_fn: Callable[..., dict[str, Any]] = audit_dev_environment,
    singbox_audit_fn: Callable[[str], dict[str, Any]] = audit_singbox_json,
) -> Optional[dict[str, Any]]:
    """处理单条 JSON-RPC 2.0 MCP 请求；通知消息（无 id 键）返回 None。"""
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    has_id = "id" in msg
    req_id = msg.get("id")
    if has_id and req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int, float))):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: invalid id type"}}
    method = msg.get("method")

    _ok = lambda result: {"jsonrpc": "2.0", "id": req_id, "result": result}
    _err = lambda code, message: {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    if not isinstance(method, str) or not method:
        return _err(-32600, "Invalid Request: missing method") if has_id else None
    if method.startswith("notifications/") or not has_id:
        return None

    raw_params = msg.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return _err(-32602, "Invalid params: expected object")

    if method == "initialize":
        return _ok({"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO})
    if method == "ping":
        return _ok({})
    if method == "tools/list":
        return _ok({"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return _err(-32602, "Invalid tool name: expected non-empty string")
        tname = raw_name.strip()
        raw_args = params.get("arguments")
        if raw_args is None:
            targs: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            targs = raw_args
        else:
            return _err(-32602, "Invalid arguments: expected object")
        try:
            if tname == "diagnose_windows_network":
                profile_id = _opt_str(targs, "profile_id") or None
                app_ids = _opt_str_list(targs, "app_ids")
                deep = _parse_mcp_bool(targs.get("deep"), default=False)
                runner = diag_fn or (lambda **kw: run_full_diagnostics(app_store=app_store or AppRuleStore(read_only=True), **kw))
                payload = sanitize_export_payload(runner(profile_id=profile_id, app_ids=app_ids, deep=deep))
            elif tname == "match_network_error":
                payload = sanitize_export_payload(match_error_text(_req_str(targs, "error_text", "请先输入报错原文或描述你遇到的网络问题")))
            elif tname == "generate_bypass_patch":
                fmt = (_opt_str(targs, "client_format") or "clash").lower()
                if fmt not in _PATCH_FORMAT_KEYS:
                    raise ValueError(f"client_format 不支持 '{fmt}'，可选：{', '.join(sorted(_PATCH_FORMAT_KEYS))}")
                shell_ide = (_opt_str(targs, "shell_ide")).lower()
                if shell_ide and shell_ide not in (*_VALID_SHELL_IDES, "all"):
                    raise ValueError(f"shell_ide 不支持 '{shell_ide}'，可选：{', '.join((*_VALID_SHELL_IDES, 'all'))}")
                srv = _opt_str(targs, "proxy_server") or "127.0.0.1:7890"
                snips = generate_rule_snippets(proxy_server=srv, app_store=app_store or AppRuleStore(read_only=True))
                patch_out: dict[str, Any] = {"read_only": True, "client_format": fmt, "proxy_server": snips["proxy_server"], "patch": snips.get(_PATCH_FORMAT_KEYS[fmt], "")}
                if shell_ide:
                    tpls = ((snips.get("shell_ide_templates") or {}).get("templates") or {})
                    patch_out["shell_ide"] = tpls if shell_ide == "all" else tpls.get(shell_ide)
                payload = sanitize_export_payload(patch_out)
            elif tname == "inspect_process_route":
                pname = _req_str(targs, "process_name", "process_name 必须是非空字符串")
                valid_port = _parse_int_range(targs.get("proxy_port"), "proxy_port", 1, 65535, default=None)
                payload = sanitize_export_payload(process_route_fn(pname, valid_port))
            elif tname == "inspect_clash_kernel":
                payload = sanitize_export_payload(kernel_overview_fn(custom_controller=_opt_str(targs, "controller"), custom_secret=_opt_str(targs, "secret")))
            elif tname == "inspect_clash_rule_hits":
                lim = int(_parse_int_range(targs.get("limit"), "limit", 1, 100, default=30, clamp=True) or 30)
                payload = sanitize_export_payload(kernel_rule_hits_fn(
                    host_filter=_opt_str(targs, "host_filter"), limit=lim,
                    custom_controller=_opt_str(targs, "controller"), custom_secret=_opt_str(targs, "secret"),
                ))
            elif tname == "audit_clash_subscription":
                payload = sanitize_export_payload(sub_audit_fn(_req_str(targs, "yaml_text", "yaml_text 必须是非空 Clash / Mihomo YAML 字符串")))
            elif tname == "diff_diagnostic_reports":
                payload = _run_diff_reports(targs)
            elif tname == "inspect_dev_env_proxies":
                payload = _run_inspect_dev_env(targs, dev_env_audit_fn)
            elif tname == "audit_singbox_config":
                payload = sanitize_export_payload(singbox_audit_fn(_req_str(targs, "json_text", "json_text 必须是非空 sing-box JSON 字符串")))
            elif tname == "explain_network_symptom":
                payload = _run_explain_symptom(targs)
            else:
                return _err(-32602, f"Unknown tool: {tname}")

            return _ok({"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}], "isError": False})
        except Exception as exc:
            sec = targs.get("secret") if isinstance(targs.get("secret"), str) else ""
            safe_err = _sanitize_error_text(str(exc), sec.strip())
            return _ok({"content": [{"type": "text", "text": json.dumps({"ok": False, "error": safe_err}, ensure_ascii=False)}], "isError": True})

    return _err(-32601, f"Method not found: {method}")


def run_mcp_stdio(
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    diag_fn: Optional[Callable[..., dict[str, Any]]] = None,
    app_store: Optional[AppRuleStore] = None,
) -> int:
    """运行换行分隔 JSON-RPC 2.0 stdio 事件循环，直到输入关闭。"""
    for _stream in (stdin, stdout):
        if _stream in (sys.stdin, sys.stdout) and _stream is not None and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    def _write(obj: dict[str, Any]) -> bool:
        try:
            try:
                stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            except UnicodeEncodeError:
                stdout.write(json.dumps(obj, ensure_ascii=True) + "\n")
            stdout.flush()
            return True
        except (BrokenPipeError, OSError):
            return False

    for raw_line in stdin:
        if len(raw_line) > _MAX_STDIO_LINE_CHARS:
            if not _write({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: line too large"}}):
                break
            continue
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            if not _write({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}):
                break
            continue
        if not isinstance(msg, dict):
            if not _write({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}):
                break
            continue
        try:
            resp = handle_mcp_message(msg, diag_fn=diag_fn, app_store=app_store)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": _sanitize_error_text(str(exc))}}
        if resp is not None and not _write(resp):
            break
    return 0
