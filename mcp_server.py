"""NetCompass 纯标准库只读 MCP (Model Context Protocol) stdio 服务端。

严格只读设计：绝不向 AI Agent 暴露任何注册表写回或数据擦除工具；所有输出默认脱敏本机用户名与凭据。
"""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, Optional, TextIO

from ai_doctor import mask_secret, match_error_text, sanitize_payload
from app_store import AppRuleStore
from config import APP_VERSION
from kernel_bridge import get_kernel_overview, inspect_live_rule_hits
from net_probe import inspect_process_routing, run_full_diagnostics
from repair import generate_rule_snippets
from subscription_audit import audit_subscription_yaml

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "netcompass-readonly", "version": APP_VERSION}
_VALID_PATCH_FORMATS = {"clash", "singbox", "v2rayn"}


def _parse_mcp_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off", ""):
            return False
    raise ValueError("布尔参数格式无效")

TOOL_DEFINITIONS = [
    {
        "name": "diagnose_windows_network",
        "description": "Read-only 5-layer Windows network & proxy diagnostics with causal root-cause convergence (sanitized).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_id": {"type": "string", "description": "Optional built-in profile ID such as generic_dev."},
                "app_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional enabled app IDs to probe.",
                },
                "deep": {"type": "boolean", "description": "Run 3-round latency benchmark, DoH comparison and UWP check."},
            },
        },
    },
    {
        "name": "match_network_error",
        "description": "Match a pasted proxy/network error message (Chrome/Git/pip/Steam/AI API) to likely cause and safe fix steps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "error_text": {"type": "string", "description": "Raw error text or log snippet."},
            },
            "required": ["error_text"],
        },
    },
    {
        "name": "generate_bypass_patch",
        "description": "Generate sanitized Clash/Mihomo YAML, sing-box JSON, or v2rayN JSON split-tunnel patch for active apps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "client_format": {
                    "type": "string",
                    "enum": ["clash", "singbox", "v2rayn"],
                    "description": "Target proxy client rule format.",
                },
                "proxy_server": {"type": "string", "description": "Local proxy host:port, e.g. 127.0.0.1:7890."},
            },
        },
    },
    {
        "name": "inspect_process_route",
        "description": "Read-only inspection of an active Windows process TCP connections to verify whether it routes through local proxy port or connects direct.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "process_name": {"type": "string", "description": "Process executable name without path, e.g. steam or git."},
                "proxy_port": {"type": "integer", "description": "Optional local proxy port to verify against, e.g. 7890."},
            },
            "required": ["process_name"],
        },
    },
    {
        "name": "inspect_clash_kernel",
        "description": "Read-only discovery and status overview of local Clash / Mihomo kernel (Win32 Named Pipe or 127.0.0.1 controller): version, runtime mode, TUN state, proxy groups, and active selected nodes (zero secrets exposed).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "controller": {"type": "string", "description": "Optional loopback controller address, e.g. 127.0.0.1:9097."},
                "secret": {"type": "string", "description": "Optional controller Bearer secret (never echoed or persisted)."},
            },
        },
    },
    {
        "name": "inspect_clash_rule_hits",
        "description": "Read-only live Clash / Mihomo /connections and /rules X-Ray: filter by host or process to see which subscription rule and proxy chain an app actually hit, plus Fake-IP tagging.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_filter": {"type": "string", "description": "Optional domain or process substring filter, e.g. steampowered.com or git."},
                "limit": {"type": "integer", "description": "Max active connections to return (1-100, default 30)."},
                "controller": {"type": "string", "description": "Optional loopback controller address, e.g. 127.0.0.1:9097."},
                "secret": {"type": "string", "description": "Optional controller Bearer secret (never echoed or persisted)."},
            },
        },
    },
    {
        "name": "audit_clash_subscription",
        "description": "100% offline in-memory static audit of a Clash / Mihomo subscription YAML (<=2 MB): checks fake-ip-filter, exposed 0.0.0.0 controller, TUN/DNS deadlock, invalid rule proxy-group refs, port conflicts, and returns a sanitized score + Merge fix patch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "yaml_text": {"type": "string", "description": "Raw Clash / Mihomo YAML content to audit locally in memory."},
            },
            "required": ["yaml_text"],
        },
    },
]


def handle_mcp_message(
    msg: dict[str, Any],
    diag_fn: Optional[Callable[..., dict[str, Any]]] = None,
    app_store: Optional[AppRuleStore] = None,
    process_route_fn: Callable[..., dict[str, Any]] = inspect_process_routing,
    kernel_overview_fn: Callable[..., dict[str, Any]] = get_kernel_overview,
    kernel_rule_hits_fn: Callable[..., dict[str, Any]] = inspect_live_rule_hits,
    sub_audit_fn: Callable[[str], dict[str, Any]] = audit_subscription_yaml,
) -> Optional[dict[str, Any]]:
    """处理单条 JSON-RPC 2.0 MCP 请求；通知消息（无 id 键）返回 None。"""
    has_id = "id" in msg
    req_id = msg.get("id")
    method = msg.get("method")

    def _ok(result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    if not isinstance(method, str) or not method:
        return _err(-32600, "Invalid Request: missing method") if has_id else None

    if method.startswith("notifications/"):
        return None
    if not has_id:
        return None

    raw_params = msg.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return _err(-32602, "Invalid params: expected object")

    if method == "initialize":
        return _ok(
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            }
        )

    if method == "ping":
        return _ok({})

    if method == "tools/list":
        return _ok({"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        tname = str(params.get("name") or "")
        raw_args = params.get("arguments")
        if raw_args is None:
            targs: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            targs = raw_args
        else:
            return _err(-32602, "Invalid arguments: expected object")
        try:
            if tname == "diagnose_windows_network":
                raw_pid = targs.get("profile_id")
                if raw_pid is not None and not isinstance(raw_pid, str):
                    raise ValueError("profile_id 必须是字符串")
                profile_id = raw_pid.strip() if isinstance(raw_pid, str) and raw_pid.strip() else None

                raw_aids = targs.get("app_ids")
                if raw_aids is not None:
                    if not isinstance(raw_aids, list) or not all(isinstance(x, str) and x.strip() for x in raw_aids):
                        raise ValueError("app_ids 必须是字符串数组")
                    app_ids: Optional[list[str]] = [x.strip() for x in raw_aids]
                else:
                    app_ids = None

                deep = _parse_mcp_bool(targs.get("deep"), default=False)
                runner = diag_fn or (
                    lambda **kw: run_full_diagnostics(app_store=app_store or AppRuleStore(read_only=True), **kw)
                )
                raw = runner(profile_id=profile_id, app_ids=app_ids, deep=deep)
                payload = sanitize_payload(raw)
            elif tname == "match_network_error":
                payload = match_error_text(str(targs.get("error_text") or ""))
            elif tname == "generate_bypass_patch":
                fmt = str(targs.get("client_format") or "clash").strip().lower()
                if fmt not in _VALID_PATCH_FORMATS:
                    raise ValueError(f"client_format 仅支持 clash / singbox / v2rayn，收到: {fmt}")
                srv = str(targs.get("proxy_server") or "127.0.0.1:7890")
                snips = generate_rule_snippets(proxy_server=srv, app_store=app_store or AppRuleStore(read_only=True))
                if fmt == "singbox":
                    patch_text = snips["singbox_json"]
                elif fmt == "v2rayn":
                    patch_text = snips["v2rayn_json"]
                else:
                    patch_text = snips["clash_yaml"]
                payload = {"client_format": fmt, "proxy_server": snips["proxy_server"], "patch": patch_text}
            elif tname == "inspect_process_route":
                pname = str(targs.get("process_name") or "")
                pport = targs.get("proxy_port")
                valid_port: Optional[int] = None
                if pport is not None:
                    if isinstance(pport, bool) or isinstance(pport, float):
                        raise ValueError("proxy_port 必须是 1 ~ 65535 之间的整数")
                    try:
                        valid_port = int(pport)
                    except (TypeError, ValueError) as exc:
                        raise ValueError("proxy_port 必须是 1 ~ 65535 之间的整数") from exc
                    if not (1 <= valid_port <= 65535):
                        raise ValueError("proxy_port 必须在 1 ~ 65535 之间")
                payload = sanitize_payload(process_route_fn(pname, valid_port))
            elif tname == "inspect_clash_kernel":
                ctrl = str(targs.get("controller") or "").strip()
                sec = str(targs.get("secret") or "").strip()
                raw_ov = kernel_overview_fn(custom_controller=ctrl, custom_secret=sec)
                payload = sanitize_payload(raw_ov)
            elif tname == "inspect_clash_rule_hits":
                ctrl = str(targs.get("controller") or "").strip()
                sec = str(targs.get("secret") or "").strip()
                hfilter = str(targs.get("host_filter") or "").strip()
                raw_lim = targs.get("limit", 30)
                if isinstance(raw_lim, bool) or isinstance(raw_lim, float):
                    raise ValueError("limit 必须是 1 ~ 100 之间的整数")
                try:
                    lim = int(raw_lim)
                except (TypeError, ValueError) as exc:
                    raise ValueError("limit 必须是 1 ~ 100 之间的整数") from exc
                lim = max(1, min(100, lim))
                raw_hits = kernel_rule_hits_fn(host_filter=hfilter, limit=lim, custom_controller=ctrl, custom_secret=sec)
                payload = sanitize_payload(raw_hits)
            elif tname == "audit_clash_subscription":
                raw_yaml = targs.get("yaml_text")
                if not isinstance(raw_yaml, str) or not raw_yaml.strip():
                    raise ValueError("yaml_text 必须是非空 Clash / Mihomo YAML 字符串")
                payload = sanitize_payload(sub_audit_fn(raw_yaml))
            else:
                return _err(-32602, f"Unknown tool: {tname}")

            return _ok(
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, indent=2),
                        }
                    ],
                    "isError": False,
                }
            )
        except Exception as exc:
            extra_sec = str(targs.get("secret") or "").strip()
            safe_err = mask_secret(str(exc), extra_sec)
            return _ok(
                {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": safe_err}, ensure_ascii=False)}],
                    "isError": True,
                }
            )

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
            resp = {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {"code": -32603, "message": mask_secret(str(exc))},
            }
        if resp is not None:
            if not _write(resp):
                break
    return 0
