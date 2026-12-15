"""CLI + 完整网页版成品服务入口：多 App 适配、五层网络诊断、安全回滚与 BYOK AI 诊断。"""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import re
import secrets
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, unquote, urlparse

from ai_doctor import (
    build_local_fallback_diagnosis,
    build_plain_export_summary,
    compute_auto_fix_plan,
    diagnose_screenshot_with_api_key,
    diagnose_with_api_key,
    format_dual_export_report,
    format_github_issue_markdown,
    format_plain_share_card,
    iter_diagnose_with_api_key,
    list_ai_models,
    lookup_app_endpoints_with_api_key,
    mask_secret,
    match_error_text,
    preview_ai_payload,
    sanitize_payload,
    simplify_and_normalize_question,
    test_ai_connection,
    validate_ai_base_url,
)
from app_catalog import extract_urls_from_text, recognize_app_by_name
from app_store import AppRuleStore
from config import (
    AI_PROVIDER_PRESETS,
    APP_VERSION,
    BASE_DIR,
    DEFAULT_HOST,
    DEFAULT_PORT,
    SERVER_CONFIG_PATH,
    SOCKS_ONLY_PROXY_PORTS,
    STATIC_DIR,
    list_profiles,
    load_server_port,
    save_server_port,
    validate_port,
)
from mcp_server import run_mcp_stdio
from net_probe import (
    check_tcp_listen,
    discover_local_proxy_ports,
    inspect_process_routing,
    iter_diagnostics_events,
    parse_proxy_scheme_host_port,
    probe_single_url,
    read_wininet_registry,
    run_full_diagnostics,
)
from i18n_cli import SUPPORTED_LANGS, format_cli_report_text, normalize_lang, safe_print
from report_diff import diff_report_files, format_diff_text
from report_export import EXPORT_FORMATS, export_diff_report, export_report, redact_text
from repair import (
    add_custom_bypass_domains,
    apply_campus_intranet_bypass,
    clear_audit_logs,
    clear_dead_ca_env_vars,
    clear_dead_dev_tool_proxies,
    clear_dead_env_proxies,
    clear_orphan_proxy,
    create_desktop_shortcut,
    disable_wpad_autodetect,
    flush_dns_cache,
    generate_rule_snippets,
    generate_scoped_launcher,
    list_audit_logs,
    list_backups,
    open_client_config_folder,
    preview_client_bypass_sync,
    preview_repair_diff,
    read_backup_detail,
    repoint_proxy_to_alive_port,
    restore_backup,
    run_safe_auto_fix,
    switch_endpoint_route,
    sync_client_bypass_config,
    sync_proxy_override,
    wipe_backups_and_audit,
)
from kernel_bridge import (
    get_kernel_overview,
    inspect_live_rule_hits,
    switch_group_node,
    switch_kernel_mode,
    test_group_delays,
)
from subscription_audit import (
    audit_subscription_yaml,
    build_client_integration_guide,
    install_override_script_to_client,
    render_override_js,
    render_rule_provider_yaml,
)
from tray import OrphanProxySentinel, copy_text_to_clipboard, start_tray_async, stop_active_tray


class _AppThreadingHTTPServer(ThreadingHTTPServer):
    """本地并发 HTTP 服务：请求线程设为守护线程、允许平滑关闭，并在 Windows 上禁用 SO_REUSEADDR 防止双进程重复监听同端口。"""

    daemon_threads = True
    block_on_close = False
    allow_reuse_address = sys.platform != "win32"


class ServerController:
    """管理本地 HTTP 服务实例，支持网页端校验占用、持久化并热切换监听端口。"""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        app_store: Optional[AppRuleStore] = None,
        diag_fn: Optional[Callable[[Optional[str], Optional[list[str]]], dict[str, Any]]] = None,
        clear_fn: Optional[Callable[[bool], dict[str, Any]]] = None,
        clear_env_fn: Optional[Callable[[], dict[str, Any]]] = None,
        sync_fn: Optional[Callable[[Optional[str], Optional[list[str]]], dict[str, Any]]] = None,
        restore_fn: Optional[Callable[[str], dict[str, Any]]] = None,
        flush_dns_fn: Optional[Callable[[], dict[str, Any]]] = None,
        intranet_bypass_fn: Optional[Callable[[], dict[str, Any]]] = None,
        disable_wpad_fn: Optional[Callable[[], dict[str, Any]]] = None,
        add_bypass_fn: Optional[Callable[[Any], dict[str, Any]]] = None,
        repoint_proxy_fn: Optional[Callable[[Any], dict[str, Any]]] = None,
        switch_route_fn: Optional[Callable[..., dict[str, Any]]] = None,
        clear_ca_fn: Optional[Callable[[], dict[str, Any]]] = None,
        clear_dev_tool_fn: Optional[Callable[[], dict[str, Any]]] = None,
        shortcut_fn: Callable[[], dict[str, Any]] = create_desktop_shortcut,
        open_client_folder_fn: Callable[[str], dict[str, Any]] = open_client_config_folder,
        preview_client_sync_fn: Optional[Callable[[str], dict[str, Any]]] = None,
        sync_client_bypass_fn: Optional[Callable[[str, bool], dict[str, Any]]] = None,
        process_route_fn: Callable[..., dict[str, Any]] = inspect_process_routing,
        probe_url_fn: Callable[..., dict[str, Any]] = probe_single_url,
        ai_fn: Callable[..., dict[str, Any]] = diagnose_with_api_key,
        ai_stream_fn: Callable[..., Any] = iter_diagnose_with_api_key,
        ai_image_fn: Callable[..., dict[str, Any]] = diagnose_screenshot_with_api_key,
        ai_lookup_fn: Callable[..., dict[str, Any]] = lookup_app_endpoints_with_api_key,
        ai_test_fn: Callable[..., dict[str, Any]] = test_ai_connection,
        ai_models_fn: Callable[..., dict[str, Any]] = list_ai_models,
        sentinel: Optional[OrphanProxySentinel] = None,
        server_config_path: Path = SERVER_CONFIG_PATH,
        backup_dir: Optional[Path] = None,
    ) -> None:
        self.host = host
        self.app_store = app_store or AppRuleStore()
        self.diag_fn = diag_fn
        self.clear_fn = clear_fn
        self.clear_env_fn = clear_env_fn
        self.sync_fn = sync_fn
        self.restore_fn = restore_fn
        self.flush_dns_fn = flush_dns_fn
        self.intranet_bypass_fn = intranet_bypass_fn
        self.disable_wpad_fn = disable_wpad_fn
        self.add_bypass_fn = add_bypass_fn
        self.repoint_proxy_fn = repoint_proxy_fn
        self.switch_route_fn = switch_route_fn
        self.clear_ca_fn = clear_ca_fn
        self.clear_dev_tool_fn = clear_dev_tool_fn
        self.shortcut_fn = shortcut_fn
        self.open_client_folder_fn = open_client_folder_fn
        self.preview_client_sync_fn = preview_client_sync_fn
        self.sync_client_bypass_fn = sync_client_bypass_fn
        self.process_route_fn = process_route_fn
        self.probe_url_fn = probe_url_fn
        self.ai_fn = ai_fn
        self.ai_stream_fn = ai_stream_fn
        self.ai_image_fn = ai_image_fn
        self.ai_lookup_fn = ai_lookup_fn
        self.ai_test_fn = ai_test_fn
        self.ai_models_fn = ai_models_fn
        self.sentinel = sentinel or OrphanProxySentinel()
        self.server_config_path = server_config_path
        self.backup_dir = backup_dir
        self._lock = threading.Lock()
        self.repair_lock = threading.Lock()
        self.diag_semaphore = threading.Semaphore(3)
        self._started = False
        self.stop_event = threading.Event()
        self.csrf_token = secrets.token_urlsafe(24)
        self.server = self._bind(port)
        self.port = int(self.server.server_address[1])

    def _bind(self, port: int) -> ThreadingHTTPServer:
        handler = make_handler(
            app_store=self.app_store,
            diag_fn=self.diag_fn,
            clear_fn=self.clear_fn,
            clear_env_fn=self.clear_env_fn,
            sync_fn=self.sync_fn,
            restore_fn=self.restore_fn,
            flush_dns_fn=self.flush_dns_fn,
            intranet_bypass_fn=self.intranet_bypass_fn,
            disable_wpad_fn=self.disable_wpad_fn,
            add_bypass_fn=self.add_bypass_fn,
            repoint_proxy_fn=self.repoint_proxy_fn,
            switch_route_fn=self.switch_route_fn,
            clear_ca_fn=self.clear_ca_fn,
            clear_dev_tool_fn=self.clear_dev_tool_fn,
            shortcut_fn=self.shortcut_fn,
            open_client_folder_fn=self.open_client_folder_fn,
            preview_client_sync_fn=self.preview_client_sync_fn,
            sync_client_bypass_fn=self.sync_client_bypass_fn,
            process_route_fn=self.process_route_fn,
            probe_url_fn=self.probe_url_fn,
            ai_fn=self.ai_fn,
            ai_stream_fn=self.ai_stream_fn,
            ai_image_fn=self.ai_image_fn,
            ai_lookup_fn=self.ai_lookup_fn,
            ai_test_fn=self.ai_test_fn,
            ai_models_fn=self.ai_models_fn,
            sentinel=self.sentinel,
            controller=self,
            csrf_token=self.csrf_token,
            backup_dir=self.backup_dir,
            repair_lock=self.repair_lock,
            diag_semaphore=self.diag_semaphore,
        )
        return _AppThreadingHTTPServer((self.host, port), handler)

    def start_background(self) -> None:
        self._started = True
        t = threading.Thread(target=self.server.serve_forever, daemon=True)
        t.start()

    def switch_port(self, new_port: Any) -> dict[str, Any]:
        target_port = validate_port(new_port)
        with self._lock:
            url_host = "127.0.0.1" if self.host == "0.0.0.0" else self.host
            if target_port == self.port:
                return {
                    "ok": True,
                    "changed": False,
                    "port": self.port,
                    "new_url": f"http://{url_host}:{self.port}/",
                    "message": f"当前网站已经运行在端口 {self.port}",
                }
            probe_host = "127.0.0.1" if self.host in ("0.0.0.0", "127.0.0.1", "localhost") else self.host
            if check_tcp_listen(probe_host, target_port, timeout_sec=0.2):
                raise RuntimeError(f"端口 {target_port} 当前已被其它本地服务占用，请更换一个空闲端口")
            try:
                new_server = self._bind(target_port)
            except OSError as exc:
                raise RuntimeError(f"端口 {target_port} 已被其他程序占用，请换一个端口（{exc}）") from exc

            bound_port = int(new_server.server_address[1])
            try:
                save_server_port(bound_port, config_path=self.server_config_path)
            except OSError as exc:
                try:
                    new_server.server_close()
                except Exception:
                    pass
                raise RuntimeError(f"保存新端口配置失败：{exc}") from exc

            old_server = self.server
            old_port = self.port
            was_started = self._started
            self.server = new_server
            self.port = bound_port
            self._started = True

            threading.Thread(target=self.server.serve_forever, daemon=True).start()

            def _graceful_stop_old() -> None:
                time.sleep(0.35)
                try:
                    if was_started:
                        old_server.shutdown()
                    old_server.server_close()
                except Exception:
                    pass

            threading.Thread(target=_graceful_stop_old, daemon=True).start()
            return {
                "ok": True,
                "changed": True,
                "old_port": old_port,
                "port": self.port,
                "new_url": f"http://{url_host}:{self.port}/",
                "message": f"端口已由 {old_port} 切换为 {self.port}，正在自动跳转...",
            }

    def shutdown(self) -> None:
        self.sentinel.stop()
        self.stop_event.set()
        stop_active_tray()
        with self._lock:
            srv = self.server
            started = self._started
            self._started = False
        try:
            if started:
                srv.shutdown()
            srv.server_close()
        except Exception:
            pass


def _is_loopback_host(host: str) -> bool:
    return (host or "").strip().lower() in ("127.0.0.1", "localhost", "::1", "[::1]")


def build_mcp_client_configs() -> dict[str, Any]:
    """生成开箱即用的只读 MCP 客户端配置（自动适配源码运行与打包 .exe）。"""
    if getattr(sys, "frozen", False):
        command = str(Path(sys.executable).resolve())
        args = ["--mcp"]
        cwd = str(Path(sys.executable).resolve().parent)
    else:
        command = str(Path(sys.executable).resolve())
        args = [str((BASE_DIR / "app.py").resolve()), "--mcp"]
        cwd = str(BASE_DIR.resolve())

    mcp_json_obj = {
        "mcpServers": {
            "netcompass": {
                "command": command,
                "args": args,
                "cwd": cwd,
            }
        }
    }
    portable_obj = {
        "mcpServers": {
            "netcompass": {
                "command": "python",
                "args": ["app.py", "--mcp"],
            }
        }
    }
    codex_args_toml = ", ".join(json.dumps(a, ensure_ascii=False) for a in args)
    codex_toml = (
        "[mcp_servers.netcompass]\n"
        f"command = {json.dumps(command, ensure_ascii=False)}\n"
        f"args = [{codex_args_toml}]\n"
        f"cwd = {json.dumps(cwd, ensure_ascii=False)}\n"
    )
    claude_cmd = f'claude mcp add netcompass -- "{command}" ' + " ".join(f'"{a}"' for a in args)
    return {
        "ok": True,
        "command": command,
        "args": args,
        "cwd": cwd,
        "cursor_json": json.dumps(mcp_json_obj, ensure_ascii=False, indent=2),
        "claude_cli": claude_cmd,
        "codex_toml": codex_toml,
        "portable_json": json.dumps(portable_obj, ensure_ascii=False, indent=2),
    }


def make_handler(
    app_store: Optional[AppRuleStore] = None,
    diag_fn: Optional[Callable[[Optional[str], Optional[list[str]]], dict[str, Any]]] = None,
    clear_fn: Optional[Callable[[bool], dict[str, Any]]] = None,
    clear_env_fn: Optional[Callable[[], dict[str, Any]]] = None,
    sync_fn: Optional[Callable[[Optional[str], Optional[list[str]]], dict[str, Any]]] = None,
    restore_fn: Optional[Callable[[str], dict[str, Any]]] = None,
    flush_dns_fn: Optional[Callable[[], dict[str, Any]]] = None,
    intranet_bypass_fn: Optional[Callable[[], dict[str, Any]]] = None,
    disable_wpad_fn: Optional[Callable[[], dict[str, Any]]] = None,
    add_bypass_fn: Optional[Callable[[Any], dict[str, Any]]] = None,
    repoint_proxy_fn: Optional[Callable[[Any], dict[str, Any]]] = None,
    switch_route_fn: Optional[Callable[..., dict[str, Any]]] = None,
    clear_ca_fn: Optional[Callable[[], dict[str, Any]]] = None,
    clear_dev_tool_fn: Optional[Callable[[], dict[str, Any]]] = None,
    shortcut_fn: Callable[[], dict[str, Any]] = create_desktop_shortcut,
    open_client_folder_fn: Callable[[str], dict[str, Any]] = open_client_config_folder,
    preview_client_sync_fn: Optional[Callable[[str], dict[str, Any]]] = None,
    sync_client_bypass_fn: Optional[Callable[[str, bool], dict[str, Any]]] = None,
    process_route_fn: Callable[..., dict[str, Any]] = inspect_process_routing,
    probe_url_fn: Callable[..., dict[str, Any]] = probe_single_url,
    ai_fn: Callable[..., dict[str, Any]] = diagnose_with_api_key,
    ai_stream_fn: Callable[..., Any] = iter_diagnose_with_api_key,
    ai_image_fn: Callable[..., dict[str, Any]] = diagnose_screenshot_with_api_key,
    ai_lookup_fn: Callable[..., dict[str, Any]] = lookup_app_endpoints_with_api_key,
    ai_test_fn: Callable[..., dict[str, Any]] = test_ai_connection,
    ai_models_fn: Callable[..., dict[str, Any]] = list_ai_models,
    sentinel: Optional[OrphanProxySentinel] = None,
    controller: Optional[ServerController] = None,
    csrf_token: Optional[str] = None,
    backup_dir: Optional[Path] = None,
    repair_lock: Optional[threading.Lock] = None,
    diag_semaphore: Optional[threading.Semaphore] = None,
):
    store = app_store or AppRuleStore()
    sentinel_obj = sentinel or OrphanProxySentinel()
    session_csrf = csrf_token or secrets.token_urlsafe(24)
    repair_lock_obj = repair_lock or threading.Lock()
    diag_semaphore_obj = diag_semaphore or threading.Semaphore(3)
    bdir_kw: dict[str, Any] = {"backup_dir": backup_dir} if backup_dir is not None else {}

    eff_clear_fn: Callable[[bool], dict[str, Any]] = clear_fn or (lambda f: clear_orphan_proxy(force=f, **bdir_kw))
    eff_clear_env_fn: Callable[[], dict[str, Any]] = clear_env_fn or (lambda: clear_dead_env_proxies(**bdir_kw))
    eff_restore_fn: Callable[[str], dict[str, Any]] = restore_fn or (lambda fn: restore_backup(fn, **bdir_kw))
    eff_flush_dns_fn: Callable[[], dict[str, Any]] = flush_dns_fn or (lambda: flush_dns_cache(**bdir_kw))
    eff_intranet_bypass_fn: Callable[[], dict[str, Any]] = intranet_bypass_fn or (lambda: apply_campus_intranet_bypass(**bdir_kw))
    eff_disable_wpad_fn: Callable[[], dict[str, Any]] = disable_wpad_fn or (lambda: disable_wpad_autodetect(**bdir_kw))
    eff_add_bypass_fn: Callable[[Any], dict[str, Any]] = add_bypass_fn or (lambda d: add_custom_bypass_domains(d, **bdir_kw))
    eff_repoint_proxy_fn: Callable[[Any, str], dict[str, Any]] = (
        (lambda p, _proto="auto": repoint_proxy_fn(p))
        if repoint_proxy_fn is not None
        else (lambda p, proto="auto": repoint_proxy_to_alive_port(p, protocol=proto, **bdir_kw))
    )
    eff_switch_route_fn: Callable[..., dict[str, Any]] = switch_route_fn or (
        lambda app_id, ep_id, target_route, host="", enable_sys_proxy=False, proxy_port=None: switch_endpoint_route(
            app_id,
            ep_id,
            target_route,
            host=host,
            enable_sys_proxy=enable_sys_proxy,
            proxy_port=proxy_port,
            app_store=store,
            **bdir_kw,
        )
    )
    eff_clear_ca_fn: Callable[[], dict[str, Any]] = clear_ca_fn or (lambda: clear_dead_ca_env_vars(**bdir_kw))
    eff_clear_dev_tool_fn: Callable[[], dict[str, Any]] = clear_dev_tool_fn or (lambda: clear_dead_dev_tool_proxies(**bdir_kw))
    eff_preview_client_sync_fn: Callable[[str], dict[str, Any]] = preview_client_sync_fn or (
        lambda c: preview_client_bypass_sync(c, app_store=store)
    )
    eff_sync_client_bypass_fn: Callable[[str, bool], dict[str, Any]] = sync_client_bypass_fn or (
        lambda c, restart: sync_client_bypass_config(c, allow_restart=restart, app_store=store, **bdir_kw)
    )

    def _parse_bool_flag(val: Any, default: bool = False) -> bool:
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

    def _parse_str_list(val: Any, field_name: str) -> Optional[list[str]]:
        if val is None:
            return None
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ValueError(f"{field_name} 必须是字符串数组")
        return [x.strip() for x in val if x.strip()]

    class DiagRateLimitError(RuntimeError):
        pass

    def _run_diag(
        profile_id: Optional[str],
        app_ids: Optional[list[str]],
        deep: bool = False,
        custom_proxy_port: Optional[int] = None,
    ) -> dict[str, Any]:
        acquired = diag_semaphore_obj.acquire(timeout=0.5)
        if not acquired:
            raise DiagRateLimitError("当前网络体检请求过于频繁，请稍候再试")
        try:
            if diag_fn is not None:
                return diag_fn(profile_id, app_ids)
            return run_full_diagnostics(
                profile_id=profile_id,
                app_ids=app_ids,
                app_store=store,
                deep=deep,
                custom_proxy_port=custom_proxy_port,
            )
        finally:
            diag_semaphore_obj.release()

    def _run_sync(profile_id: Optional[str], app_ids: Optional[list[str]]) -> dict[str, Any]:
        if sync_fn is not None:
            return sync_fn(profile_id, app_ids)
        return sync_proxy_override(profile_id=profile_id, app_ids=app_ids, app_store=store, **bdir_kw)

    def _resolve_sys_proxy_url(report: Optional[dict[str, Any]] = None) -> Optional[str]:
        if report is not None:
            w = report.get("wininet", {})
            if w.get("proxy_enable") == 1 and w.get("port_alive") and w.get("proxy_host") and w.get("proxy_port"):
                scheme = w.get("proxy_scheme") or "http"
                eff_scheme = "socks5h" if scheme == "socks5" else scheme
                fmt_h = f"[{w['proxy_host']}]" if ":" in str(w["proxy_host"]) else w["proxy_host"]
                return f"{eff_scheme}://{fmt_h}:{w['proxy_port']}"
            return None
        w = read_wininet_registry()
        if int(w.get("proxy_enable", 0)) == 1:
            scheme, h, p = parse_proxy_scheme_host_port(str(w.get("proxy_server", "")))
            if h and p and check_tcp_listen(h, p, timeout_sec=0.3):
                eff_scheme = "socks5h" if scheme == "socks5" else scheme
                fmt_h = f"[{h}]" if ":" in h else h
                return f"{eff_scheme}://{fmt_h}:{p}"
        return None

    aux_semaphore_obj = threading.BoundedSemaphore(4)

    class NetDiagHandler(BaseHTTPRequestHandler):
        # 防止挂起/半开连接无限阻塞 rfile.read / SSE wfile.write 永久占满 diag_semaphore
        timeout = 30.0

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_security_headers(self, *, allow_local_embed: bool = False) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if allow_local_embed:
                frame_rule = "frame-ancestors 'self' http://127.0.0.1:* http://localhost:* tauri://localhost http://tauri.localhost https://tauri.localhost"
            else:
                self.send_header("X-Frame-Options", "DENY")
                frame_rule = "frame-ancestors 'none'"
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; "
                f"object-src 'none'; base-uri 'self'; {frame_rule}; form-action 'self'",
            )

        def _allowed_hosts(self) -> set[str]:
            hosts = {"127.0.0.1", "localhost", "::1"}
            if controller and controller.host:
                hosts.add(controller.host.strip().lower())
            return hosts

        def _check_host_header(self) -> bool:
            raw_host = (self.headers.get("Host") or "").strip()
            if not raw_host:
                self._send_json(
                    {"error": "拒绝缺少 Host 头的请求"},
                    HTTPStatus.FORBIDDEN,
                )
                return False
            try:
                parsed_h = urlparse(f"//{raw_host}")
                hostname = (parsed_h.hostname or "").lower()
            except ValueError:
                self._send_json(
                    {"error": "拒绝非法 Host 头访问（防 DNS Rebinding 保护）"},
                    HTTPStatus.FORBIDDEN,
                )
                return False
            if hostname not in self._allowed_hosts():
                self._send_json(
                    {"error": "拒绝非法 Host 头访问（防 DNS Rebinding 保护）"},
                    HTTPStatus.FORBIDDEN,
                )
                return False
            return True

        def _drain_small_body(self, max_bytes: int = 65536) -> None:
            """排空小型未读请求体，避免 Windows 下先回 403 再关连接触发 TCP RST (WinError 10053)。"""
            try:
                length = int((self.headers.get("Content-Length") or "0").strip())
            except ValueError:
                return
            if 0 < length <= max_bytes:
                try:
                    self.rfile.read(length)
                except OSError:
                    pass

        def _check_csrf_and_origin(self) -> bool:
            sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_fetch and sec_fetch not in ("same-origin", "none"):
                self._drain_small_body()
                self._send_json({"error": "拒绝跨站修改请求 (Sec-Fetch-Site)"}, HTTPStatus.FORBIDDEN)
                return False

            srv_port = int(self.server.server_port)
            allowed = self._allowed_hosts()
            origin = (self.headers.get("Origin") or "").strip()
            referer = (self.headers.get("Referer") or "").strip()

            if origin:
                if origin.lower() == "null":
                    self._drain_small_body()
                    self._send_json({"error": "拒绝来自隔离沙箱的 Origin: null 请求"}, HTTPStatus.FORBIDDEN)
                    return False
                try:
                    po = urlparse(origin)
                    ohost = (po.hostname or "").lower()
                    oport = po.port or (443 if po.scheme == "https" else 80)
                except ValueError:
                    self._drain_small_body()
                    self._send_json({"error": "拒绝非法 Origin 请求头"}, HTTPStatus.FORBIDDEN)
                    return False
                if ohost not in allowed or oport != srv_port:
                    self._drain_small_body()
                    self._send_json({"error": "拒绝跨源修改请求 (Origin 不匹配)"}, HTTPStatus.FORBIDDEN)
                    return False

            if not origin and referer:
                try:
                    pr = urlparse(referer)
                    rhost = (pr.hostname or "").lower()
                    rport = pr.port or (443 if pr.scheme == "https" else 80)
                except ValueError:
                    self._drain_small_body()
                    self._send_json({"error": "拒绝非法 Referer 请求头"}, HTTPStatus.FORBIDDEN)
                    return False
                if rhost not in allowed or rport != srv_port:
                    self._drain_small_body()
                    self._send_json({"error": "拒绝跨源修改请求 (Referer 不匹配)"}, HTTPStatus.FORBIDDEN)
                    return False

            req_tok = (self.headers.get("X-Wnd-Token") or "").strip()
            if not req_tok or not hmac.compare_digest(req_tok, session_csrf):
                self._drain_small_body()
                self._send_json({"error": "安全校验失败：缺少或无效的会话 CSRF 令牌"}, HTTPStatus.FORBIDDEN)
                return False
            return True

        def _safe_write_bytes(self, data: bytes) -> bool:
            try:
                self.wfile.write(data)
                return True
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                self.close_connection = True
                return False

        def _send_bytes(
            self,
            data: bytes,
            content_type: str,
            status: int = HTTPStatus.OK,
            extra_headers: Optional[dict[str, str]] = None,
            *,
            allow_local_embed: bool = False,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self._send_security_headers(allow_local_embed=allow_local_embed)
                self.end_headers()
                self._safe_write_bytes(data)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                self.close_connection = True

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self._send_bytes(body, "application/json; charset=utf-8", status=status, extra_headers={"Cache-Control": "no-store"})

        def _read_json(self) -> dict[str, Any]:
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("非法的 Content-Length 请求头") from exc
            if length < 0:
                raise ValueError("非法的 Content-Length 请求头")
            if length > 5 * 1024 * 1024:
                raise ValueError("请求体过大（超过 5MB 上限）")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("请求体不是有效的 JSON") from exc

        def _run_diag_http(
            self,
            profile_id: Optional[str],
            app_ids: Optional[list[str]],
            deep: bool = False,
            custom_proxy_port: Optional[int] = None,
        ) -> Optional[dict[str, Any]]:
            try:
                return _run_diag(profile_id, app_ids, deep=deep, custom_proxy_port=custom_proxy_port)
            except DiagRateLimitError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.TOO_MANY_REQUESTS)
                return None

        def do_GET(self) -> None:
            if not self._check_host_header():
                return
            try:
                self._handle_get()
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except DiagRateLimitError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.TOO_MANY_REQUESTS)
            except Exception as exc:
                self._send_json({"error": mask_secret(str(exc))}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def _handle_get(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            profile_id = qs.get("profile", [None])[0]
            apps_param = qs.get("apps", [None])[0]
            app_ids = [x.strip() for x in apps_param.split(",") if x.strip()] if apps_param else None
            deep = qs.get("deep", ["0"])[0] in ("1", "true", "True", "yes")
            custom_port_raw = qs.get("custom_port", [None])[0]
            custom_port: Optional[int] = None
            if custom_port_raw:
                try:
                    custom_port = validate_port(custom_port_raw)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                    return

            if path in ("/", "/index.html", "/embed"):
                index_file = STATIC_DIR / "index.html"
                if not index_file.exists():
                    self._send_json({"error": "前端文件不存在"}, HTTPStatus.NOT_FOUND)
                    return
                is_embed = path == "/embed"
                html_text = index_file.read_text(encoding="utf-8").replace("__WND_CSRF_TOKEN__", session_csrf)
                if is_embed:
                    html_text = html_text.replace('<html lang="zh-CN"', '<html lang="zh-CN" data-embed="1"', 1)
                self._send_bytes(
                    html_text.encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers={"Cache-Control": "no-store"},
                    allow_local_embed=is_embed,
                )
                return

            if path == "/providers/direct.yaml":
                body = render_rule_provider_yaml(app_store=store, route="direct", app_ids=app_ids)
                self._send_bytes(body.encode("utf-8"), "text/yaml; charset=utf-8", extra_headers={"Cache-Control": "no-store"})
                return

            if path == "/providers/proxy.yaml":
                body = render_rule_provider_yaml(app_store=store, route="proxy", app_ids=app_ids)
                self._send_bytes(body.encode("utf-8"), "text/yaml; charset=utf-8", extra_headers={"Cache-Control": "no-store"})
                return

            if path == "/providers/override.js":
                cur_port = controller.port if controller else int(self.server.server_address[1])
                include_fip = qs.get("fakeip", ["1"])[0] not in ("0", "false", "False", "no")
                body = render_override_js(app_store=store, server_port=cur_port, include_fake_ip_fix=include_fip, app_ids=app_ids)
                self._send_bytes(body.encode("utf-8"), "application/javascript; charset=utf-8", extra_headers={"Cache-Control": "no-store"})
                return

            if path == "/favicon.ico":
                ico = STATIC_DIR / "netcompass.ico"
                if ico.exists():
                    self._send_bytes(ico.read_bytes(), "image/x-icon", extra_headers={"Cache-Control": "public, max-age=86400"})
                else:
                    self._send_bytes(b"", "image/x-icon", status=HTTPStatus.NO_CONTENT)
                return

            if path.startswith("/static/"):
                rel = path[len("/static/"):]
                if not rel or "\\" in rel or ".." in rel or "%" in rel or rel.startswith("/"):
                    self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
                    return
                parts = rel.split("/")
                # 仅放行顶层静态文件或 static/js/<name>.mjs 单层模块化脚本目录
                if len(parts) > 2 or (len(parts) == 2 and parts[0] != "js") or any(not seg or seg in (".", "..") for seg in parts):
                    self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
                    return
                static_root = STATIC_DIR.resolve()
                target = (STATIC_DIR / rel).resolve()
                if not target.is_relative_to(static_root) or not target.exists() or not target.is_file():
                    self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
                    return
                ctype_map = {
                    ".css": "text/css; charset=utf-8",
                    ".js": "application/javascript; charset=utf-8",
                    ".mjs": "application/javascript; charset=utf-8",
                    ".ico": "image/x-icon",
                    ".png": "image/png",
                    ".svg": "image/svg+xml",
                }
                ctype = ctype_map.get(target.suffix.lower())
                if not ctype:
                    self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_bytes(target.read_bytes(), ctype)
                return

            if path == "/api/kernel/status":
                ctrl_hint = (qs.get("controller", [""])[0] or "").strip()
                sec_hdr = (self.headers.get("X-Kernel-Secret") or "").strip()
                self._send_json(get_kernel_overview(custom_controller=ctrl_hint, custom_secret=sec_hdr))
                return

            if path == "/api/kernel/connections":
                ctrl_hint = (qs.get("controller", [""])[0] or "").strip()
                host_q = (qs.get("q", [""])[0] or "").strip()
                sec_hdr = (self.headers.get("X-Kernel-Secret") or "").strip()
                self._send_json(inspect_live_rule_hits(host_filter=host_q, custom_controller=ctrl_hint, custom_secret=sec_hdr))
                return

            if path == "/api/integrations/info":
                cur_port = controller.port if controller else int(self.server.server_address[1])
                self._send_json(build_client_integration_guide(server_port=cur_port))
                return

            if path == "/api/health":
                self._send_json({"status": "ok", "app": "NetCompass", "version": APP_VERSION})
                return

            if path == "/api/bootstrap":
                cur_port = controller.port if controller else int(self.server.server_address[1])
                self._send_json(
                    {
                        "version": APP_VERSION,
                        "apps": store.list_apps(),
                        "ai_presets": AI_PROVIDER_PRESETS,
                        "backups": list_backups(**bdir_kw),
                        "profiles": list_profiles(),
                        "server_port": cur_port,
                        "sentinel": sentinel_obj.status(),
                        "question_history": store.list_question_history(),
                    }
                )
                return

            if path == "/api/ai/questions":
                self._send_json({"questions": store.list_question_history()})
                return

            if path == "/api/sentinel/status":
                self._send_json(sentinel_obj.status())
                return

            if path == "/api/apps":
                self._send_json({"apps": store.list_apps()})
                return

            if path == "/api/apps/export":
                bundle = store.export_apps_bundle()
                body = json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(
                    body,
                    "application/json; charset=utf-8",
                    extra_headers={"Content-Disposition": 'attachment; filename="netcompass-apps.json"'},
                )
                return

            if path == "/api/backups":
                self._send_json({"backups": list_backups(**bdir_kw)})
                return

            if path == "/api/backups/detail":
                fname = qs.get("filename", [""])[0]
                try:
                    self._send_json(read_backup_detail(fname, **bdir_kw))
                except FileNotFoundError as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
                return

            if path == "/api/mcp/config":
                self._send_json(build_mcp_client_configs())
                return

            if path == "/api/security/audit":
                self._send_json({"logs": list_audit_logs(**bdir_kw)})
                return

            if path == "/api/snippets":
                proxy_srv = qs.get("proxy", ["127.0.0.1:7890"])[0]
                self._send_json(generate_rule_snippets(proxy_server=proxy_srv, app_store=store))
                return

            if path == "/api/proxy-ports":
                raw_probe = qs.get("probe_port", [""])[0].strip()
                probed_port: Optional[dict[str, Any]] = None
                if raw_probe:
                    try:
                        pnum = int(raw_probe)
                    except ValueError:
                        self._send_json({"error": "probe_port 必须是 1024 ~ 65535 之间的整数"}, HTTPStatus.BAD_REQUEST)
                        return
                    if not (1024 <= pnum <= 65535):
                        self._send_json({"error": "probe_port 必须在 1024 ~ 65535 之间"}, HTTPStatus.BAD_REQUEST)
                        return
                    probed_port = {
                        "port": pnum,
                        "address": f"127.0.0.1:{pnum}",
                        "alive": bool(check_tcp_listen("127.0.0.1", pnum, timeout_sec=0.25)),
                        "protocol": "socks5" if pnum in SOCKS_ONLY_PROXY_PORTS else "http",
                    }
                w = read_wininet_registry()
                raw_w_srv = str(w.get("proxy_server", "") or "").strip()
                w_srv = re.sub(r"((?:https?|socks5h?)://)([^:@/\s]+):([^@/\s]+)@", r"\1***:***@", raw_w_srv)
                w_scheme, w_host, w_port = parse_proxy_scheme_host_port(raw_w_srv)
                w_alive = bool(w_host and w_port and check_tcp_listen(w_host, w_port, timeout_sec=0.25))
                alive_ports = discover_local_proxy_ports(exclude_port=None)
                if w_alive and w_port and w_host in ("127.0.0.1", "localhost", "::1") and not any(
                    int(x.get("port") or 0) == int(w_port) for x in alive_ports
                ):
                    alive_ports.insert(
                        0,
                        {
                            "port": int(w_port),
                            "address": f"127.0.0.1:{w_port}",
                            "hint": "当前系统代理正在使用",
                            "protocol": "socks5" if (w_scheme == "socks5" or w_port in SOCKS_ONLY_PROXY_PORTS) else "http",
                        },
                    )
                self._send_json(
                    {
                        "ok": True,
                        "wininet": {
                            "proxy_enable": int(w.get("proxy_enable", 0) or 0),
                            "proxy_server": w_srv,
                            "proxy_host": w_host,
                            "proxy_port": w_port,
                            "proxy_scheme": w_scheme,
                            "port_alive": w_alive,
                        },
                        "alive_ports": alive_ports,
                        "probed_port": probed_port,
                    }
                )
                return

            if path == "/api/diagnostics":
                rep = self._run_diag_http(profile_id, app_ids, deep=deep, custom_proxy_port=custom_port)
                if rep is None:
                    return
                rep["auto_fixes"] = compute_auto_fix_plan(rep)
                self._send_json(rep)
                return

            if path == "/api/diagnostics/stream":
                acquired = diag_semaphore_obj.acquire(timeout=0.5)
                if not acquired:
                    self._send_json({"error": "当前网络体检请求过于频繁，请稍候再试"}, HTTPStatus.TOO_MANY_REQUESTS)
                    return
                cancel_ev = threading.Event()
                try:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.send_header("X-Accel-Buffering", "no")
                    self._send_security_headers()
                    self.end_headers()

                    def _emit_sse(event_name: str, data: dict[str, Any]) -> None:
                        block = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")
                        try:
                            self.wfile.write(block)
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                            # 必须在 contextlib.closing 调用 ev_gen.close() 之前先置位 cancel_ev，
                            # 否则生成器 finally 块会观测到 _cancelled()==False 并同步 wait=True 阻塞信号量！
                            cancel_ev.set()
                            raise

                    if diag_fn is not None:
                        rep = diag_fn(profile_id, app_ids)
                        rep["auto_fixes"] = compute_auto_fix_plan(rep)
                        eps = rep.get("endpoints") or []
                        _emit_sse(
                            "wininet_winhttp",
                            {
                                "selected_apps": rep.get("selected_apps") or [],
                                "endpoint_count": len(eps),
                                "wininet": rep.get("wininet") or {},
                                "winhttp": (rep.get("layers") or {}).get("winhttp") or {},
                                "custom_proxy": rep.get("custom_proxy"),
                            },
                        )
                        _emit_sse(
                            "env_devtools",
                            {
                                "env_proxies": (rep.get("layers") or {}).get("env_proxies") or {},
                                "dev_tool_proxies": (rep.get("layers") or {}).get("dev_tool_proxies") or {},
                                "ca_env": (rep.get("layers") or {}).get("ca_env") or {},
                            },
                        )
                        _emit_sse(
                            "proxy_runtime",
                            {
                                "tun_adapters": (rep.get("layers") or {}).get("tun_adapters") or {},
                                "hosts": (rep.get("layers") or {}).get("hosts") or {},
                                "clients": rep.get("clients") or {},
                                "uwp_loopback": (rep.get("layers") or {}).get("uwp_loopback") or {},
                                "issues_so_far": rep.get("issues") or [],
                            },
                        )
                        for idx, ep in enumerate(eps):
                            _emit_sse(
                                "endpoint_probe",
                                {
                                    "index": idx,
                                    "total": len(eps),
                                    "endpoint": ep,
                                    "custom_proxy": rep.get("custom_proxy"),
                                },
                            )
                        _emit_sse("causal_summary", rep)
                    else:
                        with contextlib.closing(
                            iter_diagnostics_events(
                                profile_id=profile_id,
                                app_ids=app_ids,
                                app_store=store,
                                deep=deep,
                                custom_proxy_port=custom_port,
                                cancel_event=cancel_ev,
                            )
                        ) as ev_gen:
                            for ev_name, payload in ev_gen:
                                if ev_name == "causal_summary":
                                    payload["auto_fixes"] = compute_auto_fix_plan(payload)
                                _emit_sse(ev_name, payload)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    cancel_ev.set()
                    self.close_connection = True
                except Exception as exc:
                    cancel_ev.set()
                    self.close_connection = True
                    try:
                        err_blk = f"event: error\ndata: {json.dumps({'ok': False, 'error': mask_secret(str(exc))}, ensure_ascii=False)}\n\n".encode("utf-8")
                        self.wfile.write(err_blk)
                        self.wfile.flush()
                    except OSError:
                        pass
                finally:
                    cancel_ev.set()
                    diag_semaphore_obj.release()
                return

            if path == "/api/diagnostics/process-route":
                pname = qs.get("name", [""])[0]
                pport_raw = qs.get("port", [""])[0].strip()
                pport: Optional[int] = None
                if pport_raw:
                    if not pport_raw.isdigit() or not (1 <= int(pport_raw) <= 65535):
                        self._send_json({"error": "port 必须是 1 ~ 65535 之间的整数"}, HTTPStatus.BAD_REQUEST)
                        return
                    pport = int(pport_raw)
                if not aux_semaphore_obj.acquire(timeout=0.5):
                    self._send_json({"error": "进程路由追踪请求过于频繁，请稍候再试"}, HTTPStatus.TOO_MANY_REQUESTS)
                    return
                try:
                    self._send_json(process_route_fn(pname, pport))
                finally:
                    aux_semaphore_obj.release()
                return

            if path == "/api/diagnostics/single":
                target_id = qs.get("app_id", [""])[0].strip()
                app_obj = store.get_app(target_id) if target_id else None
                if app_obj is None:
                    self._send_json({"error": f"未找到软件规则: {target_id}"}, HTTPStatus.NOT_FOUND)
                    return
                rep = self._run_diag_http(None, [target_id], deep=deep, custom_proxy_port=custom_port)
                if rep is None:
                    return
                self._send_json(
                    {
                        "ok": True,
                        "app": app_obj,
                        "overall_status": rep.get("overall_status"),
                        "endpoints": rep.get("endpoints", []),
                        "issues": rep.get("issues", []),
                    }
                )
                return

            if path == "/api/export.txt":
                report = self._run_diag_http(profile_id, app_ids, deep=deep, custom_proxy_port=custom_port)
                if report is None:
                    return
                body = format_dual_export_report(report).encode("utf-8")
                self._send_bytes(
                    body,
                    "text/plain; charset=utf-8",
                    extra_headers={"Content-Disposition": 'attachment; filename="netcompass-report.txt"'},
                )
                return

            if path == "/api/export.json":
                raw_report = self._run_diag_http(profile_id, app_ids, deep=deep, custom_proxy_port=custom_port)
                if raw_report is None:
                    return
                report = sanitize_payload(raw_report)
                export_payload = {"plain_summary": build_plain_export_summary(report), **report}
                body = json.dumps(export_payload, ensure_ascii=False, indent=2).encode("utf-8")
                self._send_bytes(
                    body,
                    "application/json; charset=utf-8",
                    extra_headers={"Content-Disposition": 'attachment; filename="netcompass-report.json"'},
                )
                return

            self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)

        def _resolve_report_from_body(self, body: dict[str, Any]) -> dict[str, Any]:
            raw_rep = body.get("report")
            if raw_rep is not None:
                if not isinstance(raw_rep, dict):
                    raise ValueError("report 参数必须是 JSON 对象")
                return raw_rep
            req_app_ids = _parse_str_list(body.get("app_ids"), "app_ids")
            raw_prof = body.get("profile")
            req_prof = str(raw_prof).strip() if isinstance(raw_prof, str) and raw_prof.strip() else None
            return _run_diag(req_prof, req_app_ids)

        def do_POST(self) -> None:
            if not self._check_host_header() or not self._check_csrf_and_origin():
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json()

                if path == "/api/apps":
                    created = store.upsert_custom_app(body)
                    self._send_json({"app": created, "apps": store.list_apps()}, HTTPStatus.CREATED)
                    return

                if path == "/api/apps/reset":
                    keep_custom = _parse_bool_flag(body.get("keep_custom"), default=True)
                    apps = store.reset_to_defaults(keep_custom=keep_custom)
                    self._send_json({"apps": apps, "keep_custom": keep_custom})
                    return

                if path == "/api/apps/import":
                    res = store.import_apps_bundle(body)
                    self._send_json(res)
                    return

                if path == "/api/apps/recognize":
                    raw_name = str(body.get("name", ""))
                    res = recognize_app_by_name(raw_name)
                    self._send_json(res)
                    return

                if path == "/api/apps/extract-urls":
                    raw_text = str(body.get("text", ""))
                    self._send_json(extract_urls_from_text(raw_text))
                    return

                if path == "/api/apps/probe-url":
                    raw_url = str(body.get("url", ""))
                    if not aux_semaphore_obj.acquire(timeout=0.5):
                        self._send_json({"error": "网址探测请求过于频繁，请稍候再试"}, HTTPStatus.TOO_MANY_REQUESTS)
                        return
                    try:
                        self._send_json(probe_url_fn(raw_url))
                    finally:
                        aux_semaphore_obj.release()
                    return

                if path == "/api/apps/ai-lookup":
                    res = ai_lookup_fn(
                        app_name=str(body.get("app_name", "")),
                        base_url=str(body.get("base_url", "")),
                        model=str(body.get("model", "")),
                        api_key=str(body.get("api_key", "")),
                        proxy_mode=str(body.get("proxy_mode", "auto")),
                        system_proxy_url=_resolve_sys_proxy_url(),
                    )
                    self._send_json(res)
                    return

                if path == "/api/apps/bulk-toggle":
                    enabled_ids = _parse_str_list(body.get("enabled_ids"), "enabled_ids")
                    if enabled_ids is None:
                        raise ValueError("enabled_ids 必须是字符串数组")
                    apps_after = store.bulk_set_enabled(enabled_ids)
                    self._send_json({"ok": True, "apps": apps_after})
                    return

                m_toggle = re.fullmatch(r"/api/apps/([^/]+)/toggle", path)
                if m_toggle:
                    app_id = unquote(m_toggle.group(1))
                    updated = store.set_app_enabled(app_id, _parse_bool_flag(body.get("enabled"), default=True))
                    self._send_json({"app": updated, "apps": store.list_apps()})
                    return

                if path == "/api/repair/clear-orphan-proxy":
                    with repair_lock_obj:
                        res = eff_clear_fn(_parse_bool_flag(body.get("force"), default=False))
                    if res.get("changed"):
                        sentinel_obj.acknowledge_cleaned()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/clear-dead-env":
                    with repair_lock_obj:
                        res = eff_clear_env_fn()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/sync-override":
                    raw_prof = body.get("profile")
                    profile_id = str(raw_prof).strip() if isinstance(raw_prof, str) and raw_prof.strip() else None
                    app_ids = _parse_str_list(body.get("app_ids"), "app_ids")
                    with repair_lock_obj:
                        res = _run_sync(profile_id, app_ids)
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/restore":
                    filename = str(body.get("filename", ""))
                    with repair_lock_obj:
                        res = eff_restore_fn(filename)
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/auto-fix":
                    req_app_ids = _parse_str_list(body.get("app_ids"), "app_ids")
                    raw_prof = body.get("profile")
                    req_prof = str(raw_prof).strip() if isinstance(raw_prof, str) and raw_prof.strip() else None
                    report = self._resolve_report_from_body(body)
                    actions = _parse_str_list(body.get("actions"), "actions")
                    with repair_lock_obj:
                        res = run_safe_auto_fix(
                            report=report,
                            actions=actions,
                            clear_orphan_fn=lambda: eff_clear_fn(False),
                            sync_override_fn=lambda: _run_sync(req_prof, req_app_ids),
                            clear_env_fn=eff_clear_env_fn,
                            flush_dns_fn=eff_flush_dns_fn,
                            clear_ca_fn=eff_clear_ca_fn,
                            clear_dev_tool_fn=eff_clear_dev_tool_fn,
                            disable_wpad_fn=eff_disable_wpad_fn,
                        )
                    if res.get("changed"):
                        sentinel_obj.acknowledge_cleaned()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/flush-dns":
                    with repair_lock_obj:
                        res = eff_flush_dns_fn()
                    self._send_json(res)
                    return

                if path == "/api/repair/disable-wpad":
                    with repair_lock_obj:
                        res = eff_disable_wpad_fn()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/add-bypass":
                    raw_domains = body.get("domains")
                    with repair_lock_obj:
                        res = eff_add_bypass_fn(raw_domains)
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/repoint-proxy":
                    proto = str(body.get("protocol") or "auto").strip().lower()
                    with repair_lock_obj:
                        res = eff_repoint_proxy_fn(body.get("port"), proto)
                    if res.get("changed"):
                        sentinel_obj.acknowledge_cleaned()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/switch-route":
                    app_id = str(body.get("app_id") or "").strip()
                    endpoint_id = str(body.get("endpoint_id") or "").strip()
                    target_route = str(body.get("target_route") or "").strip().lower()
                    host_hint = str(body.get("host") or "").strip()
                    enable_sys_proxy = _parse_bool_flag(body.get("enable_sys_proxy"), default=False)
                    proxy_port = body.get("proxy_port")
                    with repair_lock_obj:
                        res = eff_switch_route_fn(
                            app_id,
                            endpoint_id,
                            target_route,
                            host=host_hint,
                            enable_sys_proxy=enable_sys_proxy,
                            proxy_port=proxy_port,
                        )
                    if res.get("proxy_enabled_now") or res.get("wininet_changed"):
                        sentinel_obj.acknowledge_cleaned()
                    res["apps"] = store.list_apps()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/clear-ca-env":
                    with repair_lock_obj:
                        res = eff_clear_ca_fn()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/clear-dev-tool":
                    with repair_lock_obj:
                        res = eff_clear_dev_tool_fn()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/apply-intranet-bypass":
                    with repair_lock_obj:
                        res = eff_intranet_bypass_fn()
                    res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/repair/preview-diff":
                    req_app_ids = _parse_str_list(body.get("app_ids"), "app_ids")
                    raw_prof = body.get("profile")
                    req_prof = str(raw_prof).strip() if isinstance(raw_prof, str) and raw_prof.strip() else None
                    report = self._resolve_report_from_body(body)
                    actions = _parse_str_list(body.get("actions"), "actions")
                    res = preview_repair_diff(
                        report=report,
                        actions=actions,
                        profile_id=req_prof,
                        app_ids=req_app_ids,
                        app_store=store,
                    )
                    self._send_json(res)
                    return

                if path == "/api/repair/scoped-launcher":
                    proxy_srv = str(body.get("proxy_server") or "127.0.0.1:7890")
                    target_cmd = str(body.get("target_cmd") or "")
                    proto = str(body.get("protocol") or "http")
                    self._send_json(generate_scoped_launcher(proxy_server=proxy_srv, target_cmd=target_cmd, protocol=proto))
                    return

                if path == "/api/server/port":
                    if controller is None:
                        self._send_json({"error": "当前实例未启用端口热切换控制器"}, HTTPStatus.BAD_REQUEST)
                        return
                    try:
                        res = controller.switch_port(body.get("port"))
                        self._send_json(res)
                    except RuntimeError as exc:
                        self._send_json({"error": str(exc)}, HTTPStatus.CONFLICT)
                    return

                if path == "/api/sentinel/toggle":
                    res = sentinel_obj.set_enabled(_parse_bool_flag(body.get("enabled"), default=True))
                    self._send_json(res)
                    return

                if path == "/api/security/reset-history":
                    if not _parse_bool_flag(body.get("confirm"), default=False):
                        self._send_json({"error": "请先确认后再清理提问记忆与审计日志"}, HTTPStatus.BAD_REQUEST)
                        return
                    with repair_lock_obj:
                        cleared_q = store.clear_question_history()
                        cleared_audit = clear_audit_logs(**bdir_kw)
                    self._send_json(
                        {
                            "ok": True,
                            "cleared_questions": cleared_q,
                            "cleared_audit": cleared_audit,
                            "message": "已清理提问记忆与审计日志（已保留代理还原备份）",
                        }
                    )
                    return

                if path == "/api/security/wipe-all":
                    if not _parse_bool_flag(body.get("confirm"), default=False):
                        self._send_json({"error": "请先二次确认后再擦除本机全部运行记录"}, HTTPStatus.BAD_REQUEST)
                        return
                    with repair_lock_obj:
                        cleared_q = store.clear_question_history()
                        store.reset_to_defaults(keep_custom=False)
                        removed_bks = wipe_backups_and_audit(**bdir_kw)
                        if controller:
                            with controller._lock:
                                if controller.server_config_path.exists():
                                    try:
                                        controller.server_config_path.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                    self._send_json(
                        {
                            "ok": True,
                            "cleared_questions": cleared_q,
                            "removed_backup_files": removed_bks,
                            "apps": store.list_apps(),
                            "backups": list_backups(**bdir_kw),
                            "message": "已彻底擦除提问记忆、审计日志、自定义规则与所有历史备份文件。",
                        }
                    )
                    return

                if path == "/api/desktop-shortcut":
                    self._send_json(shortcut_fn())
                    return

                if path == "/api/clients/open-folder":
                    cname = str(body.get("client", "")).strip()
                    self._send_json(open_client_folder_fn(cname))
                    return

                if path == "/api/clients/sync-bypass/preview":
                    cname = str(body.get("client", "")).strip()
                    self._send_json(eff_preview_client_sync_fn(cname))
                    return

                if path == "/api/clients/sync-bypass":
                    if not _parse_bool_flag(body.get("confirm"), False):
                        self._send_json(
                            {"error": "安全门禁：写入代理客户端配置前需先预览 Diff 并显式确认（confirm=true）"},
                            HTTPStatus.BAD_REQUEST,
                        )
                        return
                    cname = str(body.get("client", "")).strip()
                    allow_restart = _parse_bool_flag(body.get("allow_restart"), False)
                    with repair_lock_obj:
                        res = eff_sync_client_bypass_fn(cname, allow_restart)
                        res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                if path == "/api/error-match":
                    rep_ctx = body.get("report") if isinstance(body.get("report"), dict) else None
                    self._send_json(match_error_text(str(body.get("error_text", "")), report=rep_ctx))
                    return

                if path == "/api/share-card":
                    report = self._resolve_report_from_body(body)
                    self._send_json({"ok": True, "text": format_plain_share_card(report)})
                    return

                if path == "/api/issue-markdown":
                    report = self._resolve_report_from_body(body)
                    self._send_json({"ok": True, "markdown": format_github_issue_markdown(report)})
                    return

                if path == "/api/export.txt":
                    report = self._resolve_report_from_body(body)
                    raw = format_dual_export_report(report).encode("utf-8")
                    self._send_bytes(
                        raw,
                        "text/plain; charset=utf-8",
                        extra_headers={"Content-Disposition": 'attachment; filename="netcompass-report.txt"'},
                    )
                    return

                if path == "/api/export.json":
                    raw_report = self._resolve_report_from_body(body)
                    report = sanitize_payload(raw_report)
                    export_payload = {"plain_summary": build_plain_export_summary(report), **report}
                    raw = json.dumps(export_payload, ensure_ascii=False, indent=2).encode("utf-8")
                    self._send_bytes(
                        raw,
                        "application/json; charset=utf-8",
                        extra_headers={"Content-Disposition": 'attachment; filename="netcompass-report.json"'},
                    )
                    return

                if path == "/api/ai/questions/normalize":
                    raw_q = str(body.get("question", ""))
                    info = simplify_and_normalize_question(raw_q)
                    if _parse_bool_flag(body.get("save"), default=False) and info["normalized_question"]:
                        store.record_question_history(
                            short_label=info["short_label"],
                            normalized_question=info["normalized_question"],
                            raw_question=info["raw"],
                            fingerprint=info["fingerprint"],
                        )
                    self._send_json(
                        {
                            "ok": True,
                            **info,
                            "questions": store.list_question_history(),
                        }
                    )
                    return

                if path == "/api/ai/local-summary":
                    report = self._resolve_report_from_body(body)
                    info = simplify_and_normalize_question(str(body.get("user_question", "")))
                    norm_q = info["normalized_question"]
                    if norm_q:
                        store.record_question_history(
                            short_label=info["short_label"],
                            normalized_question=norm_q,
                            raw_question=info["raw"],
                            fingerprint=info["fingerprint"],
                        )
                    md = build_local_fallback_diagnosis(report, norm_q)
                    self._send_json(
                        {
                            "ok": True,
                            "model": "local-rules",
                            "diagnosis_markdown": md,
                            "auto_fixes": compute_auto_fix_plan(report),
                            "normalized_question": norm_q,
                            "short_label": info["short_label"],
                            "question_history": store.list_question_history(),
                        }
                    )
                    return

                if path == "/api/ai/preview-payload":
                    report = self._resolve_report_from_body(body)
                    norm_q = simplify_and_normalize_question(str(body.get("user_question", "")))["normalized_question"]
                    self._send_json(preview_ai_payload(report, norm_q))
                    return

                if path == "/api/ai/test-connection":
                    res = ai_test_fn(
                        base_url=str(body.get("base_url", "")),
                        model=str(body.get("model", "")),
                        api_key=str(body.get("api_key", "")),
                        proxy_mode=str(body.get("proxy_mode", "auto")),
                        system_proxy_url=_resolve_sys_proxy_url(),
                    )
                    self._send_json(res)
                    return

                if path == "/api/ai/list-models":
                    res = ai_models_fn(
                        base_url=str(body.get("base_url", "")),
                        api_key=str(body.get("api_key", "")),
                        proxy_mode=str(body.get("proxy_mode", "auto")),
                        system_proxy_url=_resolve_sys_proxy_url(),
                    )
                    self._send_json(res)
                    return

                if path == "/api/ai/diagnose":
                    report = self._resolve_report_from_body(body)
                    sys_proxy_url = _resolve_sys_proxy_url(report)
                    info = simplify_and_normalize_question(str(body.get("user_question", "")))
                    norm_q = info["normalized_question"]
                    if norm_q:
                        store.record_question_history(
                            short_label=info["short_label"],
                            normalized_question=norm_q,
                            raw_question=info["raw"],
                            fingerprint=info["fingerprint"],
                        )
                    ai_kw: dict[str, Any] = {}
                    if isinstance(body.get("history"), list) and body.get("history"):
                        ai_kw["history"] = body.get("history")
                    res = ai_fn(
                        report=report,
                        base_url=str(body.get("base_url", "")),
                        model=str(body.get("model", "")),
                        api_key=str(body.get("api_key", "")),
                        user_question=norm_q,
                        proxy_mode=str(body.get("proxy_mode", "auto")),
                        system_proxy_url=sys_proxy_url,
                        **ai_kw,
                    )
                    res["normalized_question"] = norm_q
                    res["short_label"] = info["short_label"]
                    res["question_history"] = store.list_question_history()
                    self._send_json(res)
                    return

                if path == "/api/ai/diagnose-stream":
                    base_url_val = str(body.get("base_url", ""))
                    model_val = str(body.get("model", "")).strip()
                    api_key_val = str(body.get("api_key", ""))
                    pmode_val = str(body.get("proxy_mode", "auto"))
                    report = self._resolve_report_from_body(body)
                    sys_proxy_url = _resolve_sys_proxy_url(report)
                    # 在发送 HTTP 200 SSE 响应头之前先完成基础参数校验（走代理时豁免本机 DNS 污染误判）
                    _, is_local_ollama = validate_ai_base_url(
                        base_url_val,
                        skip_dns_check=bool(sys_proxy_url and pmode_val != "direct"),
                    )
                    if not model_val:
                        raise ValueError("请填写模型名称（例如 deepseek-chat / gpt-4o-mini）")
                    if not api_key_val.strip() and not is_local_ollama:
                        raise ValueError("请填写你的 API Key（本工具不会将 Key 写入磁盘或日志）")

                    info = simplify_and_normalize_question(str(body.get("user_question", "")))
                    norm_q = info["normalized_question"]
                    if norm_q:
                        store.record_question_history(
                            short_label=info["short_label"],
                            normalized_question=norm_q,
                            raw_question=info["raw"],
                            fingerprint=info["fingerprint"],
                        )
                    try:
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("Connection", "close")
                        self._send_security_headers()
                        self.end_headers()
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                        self.close_connection = True
                        return

                    stream_kw: dict[str, Any] = {}
                    if isinstance(body.get("history"), list) and body.get("history"):
                        stream_kw["history"] = body.get("history")
                    try:
                        stream_iter = ai_stream_fn(
                            report=report,
                            base_url=base_url_val,
                            model=model_val,
                            api_key=api_key_val,
                            user_question=norm_q,
                            proxy_mode=str(body.get("proxy_mode", "auto")),
                            system_proxy_url=sys_proxy_url,
                            **stream_kw,
                        )
                        with contextlib.closing(stream_iter):
                            for ev_name, payload in stream_iter:
                                if ev_name == "done":
                                    payload["normalized_question"] = norm_q
                                    payload["short_label"] = info["short_label"]
                                    payload["question_history"] = store.list_question_history()
                                blk = f"event: {ev_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
                                self.wfile.write(blk)
                                self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                        self.close_connection = True
                    except Exception as exc:
                        self.close_connection = True
                        try:
                            safe_err = mask_secret(str(exc), extra_secret=api_key_val)
                            err_blk = f"event: error\ndata: {json.dumps({'ok': False, 'error': safe_err}, ensure_ascii=False)}\n\n".encode("utf-8")
                            self.wfile.write(err_blk)
                            self.wfile.flush()
                        except OSError:
                            pass
                    return

                if path == "/api/ai/diagnose-image":
                    report = self._resolve_report_from_body(body)
                    sys_proxy_url = _resolve_sys_proxy_url(report)
                    info = simplify_and_normalize_question(str(body.get("user_question", "")))
                    norm_q = info["normalized_question"]
                    if norm_q:
                        store.record_question_history(
                            short_label=info["short_label"],
                            normalized_question=norm_q,
                            raw_question=info["raw"],
                            fingerprint=info["fingerprint"],
                        )
                    res = ai_image_fn(
                        report=report,
                        image_data_url=str(body.get("image_data_url", "")),
                        base_url=str(body.get("base_url", "")),
                        model=str(body.get("model", "")),
                        api_key=str(body.get("api_key", "")),
                        user_question=norm_q,
                        proxy_mode=str(body.get("proxy_mode", "auto")),
                        system_proxy_url=sys_proxy_url,
                    )
                    res["normalized_question"] = norm_q
                    res["short_label"] = info["short_label"]
                    res["question_history"] = store.list_question_history()
                    self._send_json(res)
                    return

                if path == "/api/kernel/status":
                    ctrl_hint = str(body.get("controller") or "").strip()
                    sec_val = str(body.get("secret") or "").strip()
                    self._send_json(get_kernel_overview(custom_controller=ctrl_hint, custom_secret=sec_val))
                    return

                if path == "/api/kernel/delay-test":
                    if not aux_semaphore_obj.acquire(blocking=False):
                        self._send_json({"error": "节点测速任务并发已满，请稍候重试"}, HTTPStatus.TOO_MANY_REQUESTS)
                        return
                    try:
                        group_name = str(body.get("group") or "").strip()
                        test_url = str(body.get("test_url") or "").strip()
                        raw_to = body.get("timeout_ms", 3500)
                        try:
                            to_ms = int(raw_to)
                        except (TypeError, ValueError):
                            to_ms = 3500
                        ctrl_hint = str(body.get("controller") or "").strip()
                        sec_val = str(body.get("secret") or "").strip()
                        res = test_group_delays(
                            group_name,
                            test_url=test_url,
                            timeout_ms=to_ms,
                            custom_controller=ctrl_hint,
                            custom_secret=sec_val,
                        )
                        self._send_json(res)
                    finally:
                        aux_semaphore_obj.release()
                    return

                if path == "/api/kernel/select-node":
                    group_name = str(body.get("group") or "").strip()
                    node_name = str(body.get("node") or "").strip()
                    ctrl_hint = str(body.get("controller") or "").strip()
                    sec_val = str(body.get("secret") or "").strip()
                    with repair_lock_obj:
                        res = switch_group_node(
                            group_name,
                            node_name,
                            custom_controller=ctrl_hint,
                            custom_secret=sec_val,
                            **bdir_kw,
                        )
                    self._send_json(res)
                    return

                if path == "/api/kernel/set-mode":
                    mode_val = str(body.get("mode") or "").strip().lower()
                    ctrl_hint = str(body.get("controller") or "").strip()
                    sec_val = str(body.get("secret") or "").strip()
                    with repair_lock_obj:
                        res = switch_kernel_mode(
                            mode_val,
                            custom_controller=ctrl_hint,
                            custom_secret=sec_val,
                            **bdir_kw,
                        )
                    self._send_json(res)
                    return

                if path == "/api/kernel/connections":
                    host_q = str(body.get("host_filter") or "").strip()
                    ctrl_hint = str(body.get("controller") or "").strip()
                    sec_val = str(body.get("secret") or "").strip()
                    raw_lim = body.get("limit", 80)
                    try:
                        lim = int(raw_lim)
                    except (TypeError, ValueError):
                        lim = 80
                    self._send_json(
                        inspect_live_rule_hits(
                            host_filter=host_q,
                            limit=lim,
                            custom_controller=ctrl_hint,
                            custom_secret=sec_val,
                        )
                    )
                    return

                if path == "/api/integrations/audit-subscription":
                    yaml_txt = str(body.get("yaml_text") or "")
                    self._send_json(audit_subscription_yaml(yaml_txt))
                    return

                if path == "/api/integrations/install-override":
                    ckey = str(body.get("client_key") or "").strip()
                    dry = _parse_bool_flag(body.get("dry_run"), default=False)
                    cur_port = controller.port if controller else int(self.server.server_address[1])
                    with repair_lock_obj:
                        res = install_override_script_to_client(
                            ckey,
                            app_store=store,
                            server_port=cur_port,
                            dry_run=dry,
                            **bdir_kw,
                        )
                    if not dry:
                        res["backups"] = list_backups(**bdir_kw)
                    self._send_json(res)
                    return

                self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
            except PermissionError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
            except KeyError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
            except DiagRateLimitError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.TOO_MANY_REQUESTS)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": mask_secret(str(exc))}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_DELETE(self) -> None:
            if not self._check_host_header() or not self._check_csrf_and_origin():
                return
            path = urlparse(self.path).path
            m_app = re.fullmatch(r"/api/apps/([^/]+)", path)
            if m_app:
                try:
                    app_id = unquote(m_app.group(1))
                    deleted = store.delete_custom_app(app_id)
                    if not deleted:
                        self._send_json({"error": "未找到该自定义 App"}, HTTPStatus.NOT_FOUND)
                        return
                    self._send_json({"deleted": True, "apps": store.list_apps()})
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            if path == "/api/ai/questions":
                count = store.clear_question_history()
                self._send_json({"cleared": count, "questions": []})
                return
            m_q = re.fullmatch(r"/api/ai/questions/(\d+)", path)
            if m_q:
                qid = int(m_q.group(1))
                deleted = store.delete_question_history(qid)
                if not deleted:
                    self._send_json({"error": "未找到该历史提问记忆"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"deleted": True, "questions": store.list_question_history()})
                return
            self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)

    return NetDiagHandler


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    app_store: Optional[AppRuleStore] = None,
    diag_fn: Optional[Callable[[Optional[str], Optional[list[str]]], dict[str, Any]]] = None,
    clear_fn: Callable[[bool], dict[str, Any]] = lambda f: clear_orphan_proxy(force=f),
    sync_fn: Optional[Callable[[Optional[str], Optional[list[str]]], dict[str, Any]]] = None,
    restore_fn: Callable[[str], dict[str, Any]] = restore_backup,
    ai_fn: Callable[..., dict[str, Any]] = diagnose_with_api_key,
) -> ThreadingHTTPServer:
    handler = make_handler(
        app_store=app_store,
        diag_fn=diag_fn,
        clear_fn=clear_fn,
        sync_fn=sync_fn,
        restore_fn=restore_fn,
        ai_fn=ai_fn,
    )
    return _AppThreadingHTTPServer((host, port), handler)


def print_cli_report(report: dict[str, Any], *, lang: str = "zh") -> None:
    safe_print(format_cli_report_text(report, lang=lang))


def _is_existing_netcompass(host: str, port: int) -> bool:
    """直连探测端口上是否已有 NetCompass 实例在运行（强制绕过系统代理，防孤儿代理阻断唤醒）。"""
    import urllib.request

    probe_host = "127.0.0.1" if host in ("0.0.0.0", "127.0.0.1", "localhost") else host
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(f"http://{probe_host}:{port}/api/health", method="GET")
        with opener.open(req, timeout=0.6) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                return isinstance(payload, dict) and payload.get("app") == "NetCompass"
    except Exception:
        return False
    return False


def _find_existing_netcompass_port(host: str, preferred_port: int, scan_fallback: bool = True) -> Optional[int]:
    ports = [preferred_port]
    if scan_fallback:
        for offset in range(1, 11):
            cand = preferred_port + offset
            if 1024 <= cand <= 65535:
                ports.append(cand)
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "127.0.0.1", "localhost") else host
    for p in ports:
        if check_tcp_listen(probe_host, p, timeout_sec=0.15) and _is_existing_netcompass(host, p):
            return p
    return None


def _show_startup_error_box(title: str, message: str) -> None:
    print(f"[{title}] {message}", file=sys.stderr)
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.WinDLL("user32", use_last_error=True).MessageBoxW(None, message, title, 0x10)
        except Exception:
            pass


def start_controller_with_fallback(
    host: str,
    preferred_port: int,
    allow_port_fallback: bool = True,
    controller_cls: type[ServerController] = ServerController,
) -> ServerController:
    """优先绑定首选端口；若被非本工具占用且允许顺延，则自动探测后续空闲端口。"""
    candidates = [preferred_port]
    if allow_port_fallback:
        for offset in range(1, 11):
            cand = preferred_port + offset
            if 1024 <= cand <= 65535:
                candidates.append(cand)
        candidates.append(0)

    last_exc: Optional[Exception] = None
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "127.0.0.1", "localhost") else host
    for port in candidates:
        if port > 0 and check_tcp_listen(probe_host, port, timeout_sec=0.15):
            last_exc = OSError(f"端口 {port} 已被本地其它服务占用")
            continue
        try:
            return controller_cls(host=host, port=port)
        except OSError as exc:
            last_exc = exc
            continue
    raise OSError(f"无法绑定端口 {preferred_port} 及其顺延端口: {last_exc}")


def main() -> None:
    for _stream in (sys.stdin, sys.stdout, sys.stderr):
        if _stream is not None and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = argparse.ArgumentParser(description="NetCompass - 多 App Windows 网络诊断与 AI 排障台")
    parser.add_argument("--version", action="version", version=f"NetCompass {APP_VERSION}")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=None, help="指定监听端口（默认读取已保存端口或 8766）")
    parser.add_argument("--profile", default=None, help="可选：指定静态规则集 ID（profiles/*.json）")
    parser.add_argument("--apps", default=None, help="配合 --cli 使用：逗号分隔指定要测的 App ID（如 steam,github_dev）")
    parser.add_argument("--list-apps", action="store_true", help="列出当前所有内置与自定义 App ID 后退出")
    parser.add_argument("--list-profiles", action="store_true", help="列出所有可用多场景诊断配置包 ID（profiles/*.json）后退出")
    parser.add_argument("--cli", action="store_true", help="仅在终端输出只读体检报告后退出")
    parser.add_argument("--diff", nargs=2, metavar=("BEFORE_JSON", "AFTER_JSON"), help="对比两份保存的 JSON 诊断报告并输出前后漂移分析")
    parser.add_argument("--json", action="store_true", help="配合 --cli / --diff 使用，直接输出脱敏 JSON 报告")
    parser.add_argument("--format", choices=list(EXPORT_FORMATS), default=None, help="配合 --cli / --diff 指定脱敏导出格式（text|markdown|sarif|json）")
    def _cli_lang(raw_lang: str) -> str:
        try:
            return normalize_lang(raw_lang)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc

    parser.add_argument("--lang", choices=list(SUPPORTED_LANGS), default="zh", type=_cli_lang, help="CLI 与导出报告语言（zh|en，默认 zh）")
    parser.add_argument("--quiet", action="store_true", help="配合 --cli / --diff / --format 输出精简摘要")
    parser.add_argument("--exit-code", action="store_true", help="配合 --cli 使用：healthy=0, warning=1, critical=2（便于脚本/CI 判断）")
    parser.add_argument("--mcp", action="store_true", help="以只读 MCP stdio JSON-RPC 2.0 协议运行（供 AI 编程工具接入）")
    parser.add_argument("--deep", action="store_true", help="CLI 模式启用 3 轮测速抖动与 DoH DNS 对照")
    parser.add_argument("--no-browser", action="store_true", help="Web 模式启动时不自动打开浏览器")
    parser.add_argument("--no-tray", action="store_true", help="禁用 Windows 系统托盘图标")
    parser.add_argument(
        "--unsafe-allow-lan",
        action="store_true",
        help="允许绑定非 127.0.0.1/localhost 地址（不建议，存在局域网暴露风险）",
    )
    args = parser.parse_args()

    if args.mcp:
        sys.exit(run_mcp_stdio())

    lang = normalize_lang(args.lang)

    if args.list_apps:
        ro_store = AppRuleStore(read_only=True)
        for item in ro_store.list_apps():
            mark = "ON " if item.get("enabled") else "OFF"
            kind = ("builtin" if item.get("is_builtin") else "custom") if lang == "en" else ("内置" if item.get("is_builtin") else "自定义")
            safe_print(f"[{mark}] {item['id']:<18} | {item['name']} ({item.get('category', '')} · {kind})")
        return

    if args.list_profiles:
        for prof in list_profiles():
            safe_print(f"{prof['id']:<18} | {prof['name']} — {prof.get('description', '')}")
        return

    if args.json and args.format and args.format != "json":
        safe_print(
            "[Argument Conflict] --json and --format cannot specify different formats."
            if lang == "en" else "[参数冲突] --json 与 --format 不能指定不同格式。",
            file=sys.stderr,
        )
        sys.exit(2)
    effective_fmt = "json" if args.json else (args.format or "text")

    if args.diff:
        try:
            diff_res = diff_report_files(args.diff[0], args.diff[1])
        except ValueError as exc:
            safe_print(f"[{'Diff Failed' if lang == 'en' else '对比失败'}] {redact_text(str(exc))}", file=sys.stderr)
            sys.exit(2)
        if effective_fmt == "text" and not args.quiet:
            safe_print(format_diff_text(diff_res, lang=lang))
        else:
            safe_print(export_diff_report(diff_res, fmt=effective_fmt, quiet=args.quiet, lang=lang))
        if args.exit_code:
            regs = diff_res.get("regressions") or []
            if any(r.get("severity") == "critical" for r in regs):
                sys.exit(2)
            sys.exit(1 if (regs or diff_res.get("verdict") == "degraded") else 0)
        return

    if args.cli:
        cli_app_ids = [x.strip() for x in args.apps.split(",") if x.strip()] if args.apps else None
        rep = run_full_diagnostics(profile_id=args.profile, app_ids=cli_app_ids, deep=args.deep)
        if effective_fmt == "text" and not args.quiet:
            print_cli_report(rep, lang=lang)
        else:
            safe_print(export_report(rep, fmt=effective_fmt, quiet=args.quiet, lang=lang))
        if args.exit_code:
            code_map = {"healthy": 0, "warning": 1, "critical": 2}
            sys.exit(code_map.get(str(rep.get("overall_status") or ""), 1))
        return

    if not _is_loopback_host(args.host) and not args.unsafe_allow_lan:
        print(
            f"[安全拦截] 拒绝监听非本机回环地址 '{args.host}'，防止将本机配置修改接口暴露给局域网。"
            "如确需开放，请显式附加 --unsafe-allow-lan。",
            file=sys.stderr,
        )
        sys.exit(2)

    if args.port is not None:
        try:
            start_port = validate_port(args.port)
        except ValueError as exc:
            _show_startup_error_box("NetCompass 端口参数无效", str(exc))
            sys.exit(2)
    else:
        start_port = load_server_port()

    browser_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    existing_port = _find_existing_netcompass_port(args.host, start_port, scan_fallback=(args.port is None))
    if existing_port is not None:
        existing_url = f"http://{browser_host}:{existing_port}/"
        print(f"检测到 NetCompass 已在运行，正在打开: {existing_url}")
        if not args.no_browser:
            webbrowser.open(existing_url)
        return

    try:
        ctrl = start_controller_with_fallback(
            host=args.host,
            preferred_port=start_port,
            allow_port_fallback=(args.port is None),
        )
    except OSError as exc:
        _show_startup_error_box(
            "NetCompass 启动失败",
            f"端口 {start_port} 已被占用，且自动顺延空闲端口失败：{exc}\n\n请尝试使用 --port 参数指定其它端口。",
        )
        sys.exit(1)

    if ctrl.port != start_port:
        print(f"[提示] 默认端口 {start_port} 已被占用，已自动改用空闲端口 {ctrl.port}。")
    ctrl.start_background()
    url = f"http://{browser_host}:{ctrl.port}/"
    print(f"NetCompass 已启动: {url}")
    if not args.no_tray:
        def _tray_clean_orphan() -> str:
            with ctrl.repair_lock:
                res = clear_orphan_proxy(force=False)
            if res.get("changed"):
                ctrl.sentinel.acknowledge_cleaned()
            return str(res.get("message", "已检查代理开关"))

        def _tray_quick_scan() -> str:
            rep = run_full_diagnostics(app_store=ctrl.app_store, deep=False)
            hs = rep.get("health_score") or {}
            score = hs.get("score", "-")
            grade = hs.get("grade", "-")
            n_issues = len(rep.get("issues") or [])
            if n_issues == 0:
                return f"健康分 {score}/100 ({grade}级) · 网络通道畅通，0 项异常。"
            top_title = str((rep.get("issues") or [{}])[0].get("title") or "发现待优化项")
            return f"健康分 {score}/100 ({grade}级) · 共 {n_issues} 项提醒，首要：{top_title[:80]}"

        def _tray_flush_dns() -> str:
            with ctrl.repair_lock:
                res = flush_dns_cache()
            return str(res.get("message", "已执行 DNS 缓存刷新"))

        def _tray_copy_embed() -> str:
            embed_url = f"http://{browser_host}:{ctrl.port}/embed?theme=dark"
            ok = copy_text_to_clipboard(embed_url)
            if ok:
                return f"已复制内嵌面板地址：{embed_url}（可直接贴入 Clash Verge Rev / Clash Party External Web UI）"
            return f"请手动复制地址：{embed_url}"

        tray_ok, notify_fn = start_tray_async(
            on_open=lambda: webbrowser.open(f"http://{browser_host}:{ctrl.port}/"),
            on_exit=ctrl.shutdown,
            sentinel=ctrl.sentinel,
            on_shortcut=lambda: create_desktop_shortcut(),
            on_clean_orphan=_tray_clean_orphan,
            on_quick_scan=_tray_quick_scan,
            on_flush_dns=_tray_flush_dns,
            on_copy_embed=_tray_copy_embed,
        )
        ctrl.sentinel.on_alert = notify_fn
        if tray_ok:
            print("已启用右下角系统托盘图标（右键可随时快速体检、刷 DNS、复制嵌入地址、清理孤儿代理、开关哨兵或退出）。")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        while not ctrl.stop_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        print("\n服务已停止。")
    finally:
        ctrl.shutdown()


if __name__ == "__main__":
    main()
