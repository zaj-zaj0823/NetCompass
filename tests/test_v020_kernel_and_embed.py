"""NetCompass v0.2.0 专项回归测试：Win32 命名管道内核桥接、离线订阅体检、活规则源、/embed 与 ES Modules。"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app import ServerController
from app_store import AppRuleStore
from kernel_bridge import (
    get_kernel_overview,
    inspect_live_rule_hits,
    is_safe_mihomo_pipe,
    named_pipe_http_request,
    normalize_loopback_controller_url,
    parse_http1_response,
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


class TestV020KernelAndEmbed(unittest.TestCase):
    def test_01_named_pipe_http_and_whitelist_guard(self) -> None:
        # 白名单与路径穿越护栏
        self.assertTrue(is_safe_mihomo_pipe(r"\\.\pipe\verge-mihomo"))
        self.assertTrue(is_safe_mihomo_pipe(r"\\.\pipe\MihomoParty\测试中文用户"))
        self.assertTrue(is_safe_mihomo_pipe(r"\\.\pipe\ClashParty-core"))
        self.assertTrue(is_safe_mihomo_pipe(r"\\.\pipe\FlClashCore"))
        self.assertFalse(is_safe_mihomo_pipe(r"\\.\pipe\lsass"))
        self.assertFalse(is_safe_mihomo_pipe(r"\\.\pipe\verge-mihomo\..\evil"))
        self.assertFalse(is_safe_mihomo_pipe(r"C:\Windows\System32\cmd.exe"))
        self.assertFalse(is_safe_mihomo_pipe("\\\\.\\pipe\\verge-mihomo\r\nInject: 1"))

        # 回环控制器 URL 严格校验
        self.assertEqual(normalize_loopback_controller_url("127.0.0.1:9097"), "http://127.0.0.1:9097")
        self.assertEqual(normalize_loopback_controller_url(":9090"), "http://127.0.0.1:9090")
        self.assertEqual(normalize_loopback_controller_url("0.0.0.0:9090"), "http://127.0.0.1:9090")
        self.assertIsNone(normalize_loopback_controller_url("http://192.168.1.5:9090"))
        self.assertIsNone(normalize_loopback_controller_url("http://example.com:9090"))
        self.assertIsNone(normalize_loopback_controller_url("127.0.0.1:80"))

        # Content-Length 响应解析
        raw_cl = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 17\r\n\r\n"
            b'{"mode": "rule"}!'
        )
        st, hdrs, body = parse_http1_response(raw_cl)
        self.assertEqual(st, 200)
        self.assertEqual(body, b'{"mode": "rule"}!')

        # Transfer-Encoding: chunked 解析
        chunk_body = b'{"version":"v1.18.9","meta":true}'
        chunk_hex = f"{len(chunk_body):x}".encode("ascii")
        raw_ch = (
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            + chunk_hex
            + b"\r\n"
            + chunk_body
            + b"\r\n0\r\n\r\n"
        )
        st2, _, body2 = parse_http1_response(raw_ch)
        self.assertEqual(st2, 200)
        self.assertEqual(json.loads(body2.decode("utf-8"))["meta"], True)

        # 命名管道 HTTP 请求封装与非法管道拦截
        seen_req: list[bytes] = []

        def _fake_exchange(pipe: str, req_bytes: bytes, timeout_sec: float) -> bytes:
            seen_req.append(req_bytes)
            payload = b'{"mode":"rule","mixed-port":7897}'
            return (
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(payload)).encode("ascii")
                + b"\r\n\r\n"
                + payload
            )

        code, data = named_pipe_http_request(
            r"\\.\pipe\verge-mihomo",
            "GET",
            "/configs",
            headers={"Authorization": "Bearer secret-demo"},
            exchange_fn=_fake_exchange,
        )
        self.assertEqual(code, 200)
        self.assertEqual(data["mode"], "rule")
        self.assertIn(b"GET /configs HTTP/1.1", seen_req[0])
        self.assertIn(b"Authorization: Bearer secret-demo", seen_req[0])

        with self.assertRaises(ValueError):
            named_pipe_http_request(r"\\.\pipe\arbitrary-system-pipe", "GET", "/configs", exchange_fn=_fake_exchange)

    def test_02_kernel_overview_delay_switch_mode_and_rule_hits(self) -> None:
        mock_state: dict[str, Any] = {
            "mode": "global",
            "tun": {"enable": False},
            "mixed-port": 7897,
            "now": "HK-01",
        }

        def _mock_req(target: dict[str, Any], method: str, path: str, payload: Any, timeout: float) -> tuple[int, Any]:
            if method == "GET" and path == "/configs":
                return 200, {"mode": mock_state["mode"], "tun": mock_state["tun"], "mixed-port": mock_state["mixed-port"]}
            if method == "PATCH" and path == "/configs":
                mock_state["mode"] = str(payload.get("mode", "rule"))
                return 204, {}
            if method == "GET" and path == "/version":
                return 200, {"version": "1.19.1", "meta": True}
            if method == "GET" and path == "/proxies":
                return 200, {
                    "proxies": {
                        "PROXY": {
                            "type": "Selector",
                            "now": mock_state["now"],
                            "all": ["HK-01", "JP-03", "US-Slow", "DIRECT"],
                        },
                        "HK-01": {"type": "Vmess", "alive": False, "history": [{"delay": 0}]},
                        "JP-03": {"type": "Trojan", "alive": True, "history": [{"delay": 68}]},
                        "US-Slow": {"type": "Shadowsocks", "alive": True, "history": [{"delay": 290}]},
                        "DIRECT": {"type": "Direct", "alive": True, "history": []},
                    }
                }
            if method == "GET" and path.startswith("/proxies/") and "/delay?" in path:
                node_name = unquote(path.split("/proxies/", 1)[1].split("/delay?", 1)[0])
                if node_name == "JP-03":
                    return 200, {"delay": 64}
                if node_name == "US-Slow":
                    return 200, {"delay": 285}
                return 504, {"message": "timeout"}
            if method == "PUT" and path == "/proxies/PROXY":
                mock_state["now"] = str(payload.get("name"))
                return 204, {}
            if method == "GET" and path == "/proxies/PROXY":
                return 200, {"type": "Selector", "now": mock_state["now"]}
            if method == "GET" and path == "/connections":
                return 200, {
                    "connections": [
                        {
                            "metadata": {
                                "host": "api.steampowered.com",
                                "destinationIP": "198.18.0.42",
                                "destinationPort": "443",
                                "network": "tcp",
                                "process": "steam.exe",
                            },
                            "rule": "DOMAIN-SUFFIX",
                            "rulePayload": "steampowered.com",
                            "chains": ["JP-03", "PROXY"],
                            "upload": 1200,
                            "download": 9800,
                        },
                        {
                            "metadata": {
                                "host": "api.bilibili.com",
                                "destinationIP": "119.3.1.2",
                                "destinationPort": "443",
                                "network": "tcp",
                                "process": "chrome.exe",
                            },
                            "rule": "DOMAIN-SUFFIX",
                            "rulePayload": "bilibili.com",
                            "chains": ["DIRECT"],
                            "upload": 500,
                            "download": 2000,
                        },
                    ]
                }
            if method == "GET" and path == "/rules":
                return 200, {
                    "rules": [
                        {"type": "DOMAIN-SUFFIX", "payload": "steampowered.com", "proxy": "PROXY"},
                        {"type": "DOMAIN-SUFFIX", "payload": "bilibili.com", "proxy": "DIRECT"},
                        {"type": "MATCH", "payload": "", "proxy": "PROXY"},
                    ]
                }
            return 404, {"message": "not found"}

        pipes = lambda: [r"\\.\pipe\verge-mihomo"]
        secret_tok = "ultra-secret-token-never-leak"

        ov = get_kernel_overview(custom_secret=secret_tok, pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_mock_req)
        self.assertTrue(ov["connected"])
        self.assertEqual(ov["active_target"]["transport"], "named_pipe")
        self.assertEqual(ov["mode"], "global")
        self.assertTrue(ov["active_target"]["has_secret"])
        self.assertNotIn(secret_tok, json.dumps(ov, ensure_ascii=False))

        # 并发测速排序与最优节点推荐
        dres = test_group_delays("PROXY", pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_mock_req)
        self.assertEqual(dres["alive_count"], 2)
        self.assertEqual(dres["best_node"]["name"], "JP-03")
        self.assertEqual(dres["best_node"]["delay_ms"], 64)
        self.assertFalse(dres["results"][-1]["ok"])

        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            sw_n = switch_group_node("PROXY", "JP-03", pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_mock_req, backup_dir=bdir)
            self.assertTrue(sw_n["ok"])
            self.assertTrue(sw_n["verified_persisted"])
            self.assertEqual(sw_n["node"], "JP-03")

            sw_m = switch_kernel_mode("rule", pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_mock_req, backup_dir=bdir)
            self.assertTrue(sw_m["ok"])
            self.assertTrue(sw_m["verified_persisted"])
            self.assertEqual(sw_m["mode"], "rule")
            with self.assertRaises(ValueError):
                switch_kernel_mode("invalid", pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_mock_req)

        hits = inspect_live_rule_hits(host_filter="steam", pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_mock_req)
        self.assertTrue(hits["connected"])
        self.assertEqual(len(hits["connections"]), 1)
        self.assertTrue(hits["connections"][0]["is_fake_ip"])
        self.assertEqual(hits["connections"][0]["chains"], ["PROXY", "JP-03"])
        self.assertEqual(hits["connections"][0]["outbound"], "PROXY")
        self.assertEqual(hits["connections"][0]["final_node"], "JP-03")
        self.assertEqual(hits["total_rules"], 3)
        # MATCH 空 payload 绝不可误命中 host_filter="steam"
        self.assertEqual(len(hits["matched_rules"]), 1)
        self.assertEqual(hits["matched_rules"][0]["payload"], "steampowered.com")

    def test_03_subscription_audit_providers_and_client_install(self) -> None:
        secret_pwd = "MySuperPrivateSubPassword999"
        secret_uuid = "11111111-2222-3333-4444-555555555555"
        risky_yaml = f"""
port: 7890
mixed-port: 7890
external-controller: 0.0.0.0:9090
tun:
  enable: true
dns:
  enable: false
  enhanced-mode: fake-ip
proxies:
  - name: HK-Node
    type: vmess
    server: 198.51.100.88
    port: 443
    uuid: {secret_uuid}
  - name: HK-Node
    type: ss
    server: 198.51.100.89
    port: 8388
    password: {secret_pwd}
rules:
  - DOMAIN-SUFFIX,steampowered.com,DIRECT
"""
        aud = audit_subscription_yaml(risky_yaml)
        self.assertTrue(aud["ok"])
        codes = {i["code"] for i in aud["issues"]}
        for expected in (
            "DUPLICATE_PROXY_NAMES",
            "EXPOSED_CONTROLLER_NO_SECRET",
            "MISSING_FAKE_IP_FILTER",
            "TUN_WITHOUT_DNS",
            "MISSING_MATCH_FALLBACK",
            "BROAD_DIRECT_RULE",
            "DUPLICATE_INBOUND_PORT",
        ):
            self.assertIn(expected, codes)
        # 严格脱敏：响应中严禁包含节点密码、UUID 或真实服务器 IP
        serialized = json.dumps(aud, ensure_ascii=False)
        self.assertNotIn(secret_pwd, serialized)
        self.assertNotIn(secret_uuid, serialized)
        self.assertNotIn("198.51.100.88", serialized)

        with self.assertRaises(ValueError):
            audit_subscription_yaml("a" * (2 * 1024 * 1024 + 50))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            store = AppRuleStore(db_path=tmp_p / "apps.db")
            bdir = tmp_p / "backups"

            direct_y = render_rule_provider_yaml(store, route="direct")
            proxy_y = render_rule_provider_yaml(store, route="proxy")
            self.assertIn("payload:", direct_y)
            self.assertIn("payload:", proxy_y)

            ov_js = render_override_js(store, server_port=8766)
            self.assertIn("function main(config, profileName)", ov_js)
            self.assertIn("_pickProxyGroup", ov_js)
            # 用 Node --check 验证动态生成的 override.js 与仓库独立插件脚本语法完全合法
            ov_tmp = tmp_p / "gen_override.js"
            ov_tmp.write_text(ov_js, encoding="utf-8")
            for js_file in (ov_tmp, IMPL_DIR / "integrations" / "netcompass-override.js"):
                proc = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)

            # 模拟 Clash Verge Rev 目录一键预演 + 写入 + 覆写自动备份
            cv_dir = tmp_p / "verge_home"
            cv_dir.mkdir(parents=True, exist_ok=True)
            verge_yaml = cv_dir / "verge.yaml"
            verge_yaml.write_text("enable_system_proxy: true\n", encoding="utf-8")
            fake_cfgs = [{"client": "Clash Verge Rev", "kind": "clash_verge_yaml", "path": verge_yaml}]

            guide = build_client_integration_guide(8766, configs_provider=lambda: fake_cfgs)
            self.assertEqual(guide["urls"]["embed"], "http://127.0.0.1:8766/embed")
            self.assertEqual(len(guide["installable_targets"]), 1)

            pre = install_override_script_to_client("clash_verge", app_store=store, server_port=8766, dry_run=True, backup_dir=bdir, configs_provider=lambda: fake_cfgs)
            self.assertTrue(pre["dry_run"])
            self.assertFalse(pre["will_overwrite"])

            inst1 = install_override_script_to_client("clash_verge", app_store=store, server_port=8766, dry_run=False, backup_dir=bdir, configs_provider=lambda: fake_cfgs)
            self.assertTrue(inst1["changed"])
            self.assertTrue((cv_dir / "profiles" / "netcompass-override.js").exists())

            inst2 = install_override_script_to_client("clash_verge", app_store=store, server_port=8766, dry_run=False, backup_dir=bdir, configs_provider=lambda: fake_cfgs)
            self.assertTrue(inst2["backup_path"])

    def test_04_http_v020_embed_providers_esm_and_kernel_apis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            store = AppRuleStore(db_path=tmp_p / "apps_http.db")
            bdir = tmp_p / "backups"
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {"overall_status": "healthy", "issues": [], "endpoints": []},
                server_config_path=tmp_p / "sc.json",
                backup_dir=bdir,
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    # 1. 主路由 / 保持严格 X-Frame-Options: DENY + frame-ancestors 'none'
                    home = c.get(f"{base}/")
                    self.assertEqual(home.status_code, 200)
                    self.assertEqual(home.headers.get("X-Frame-Options"), "DENY")
                    self.assertIn("frame-ancestors 'none'", home.headers.get("Content-Security-Policy", ""))
                    self.assertIn('/static/js/main.mjs', home.text)

                    # 2. /embed 返回 data-embed="1" 且放行回环 frame-ancestors（不设 DENY）
                    emb = c.get(f"{base}/embed")
                    self.assertEqual(emb.status_code, 200)
                    self.assertIn('data-embed="1"', emb.text)
                    self.assertIsNone(emb.headers.get("X-Frame-Options"))
                    self.assertIn("frame-ancestors 'self' http://127.0.0.1:*", emb.headers.get("Content-Security-Policy", ""))

                    # 3. ES Modules /static/js/*.mjs 路由与严格穿越拦截
                    for m in ("main.mjs", "state.mjs", "ui.mjs", "apps.mjs", "scan.mjs", "repair.mjs", "ai.mjs", "kernel.mjs"):
                        rm = c.get(f"{base}/static/js/{m}")
                        self.assertEqual(rm.status_code, 200, m)
                        self.assertIn("javascript", rm.headers.get("Content-Type", ""))
                    self.assertEqual(c.get(f"{base}/static/js/../../app.py").status_code, 404)
                    self.assertEqual(c.get(f"{base}/static/other/test.js").status_code, 404)
                    self.assertEqual(c.get(f"{base}/static/js/sub/a.mjs").status_code, 404)

                    # 4. 本机活规则源 /providers/*
                    self.assertIn("payload:", c.get(f"{base}/providers/direct.yaml").text)
                    self.assertIn("payload:", c.get(f"{base}/providers/proxy.yaml").text)
                    ov_resp = c.get(f"{base}/providers/override.js")
                    self.assertEqual(ov_resp.status_code, 200)
                    self.assertIn("function main(config", ov_resp.text)

                    # 5. /api/integrations/info 与 POST CSRF 门禁
                    info = c.get(f"{base}/api/integrations/info").json()
                    self.assertTrue(info["ok"])
                    self.assertIn(f":{ctrl.port}/embed", info["urls"]["embed"])

                    tok = re.search(r'<meta\s+name="wnd-csrf"\s+content="([^"]+)"', home.text).group(1)  # type: ignore[union-attr]
                    hdrs = {"X-Wnd-Token": tok}

                    # 无 CSRF 必须 403
                    self.assertEqual(c.post(f"{base}/api/integrations/audit-subscription", json={"yaml_text": "mode: rule"}).status_code, 403)
                    self.assertEqual(c.post(f"{base}/api/kernel/set-mode", json={"mode": "rule"}).status_code, 403)

                    # 带 CSRF 离线订阅体检 200
                    aud_r = c.post(
                        f"{base}/api/integrations/audit-subscription",
                        json={"yaml_text": "mode: rule\ndns:\n  enable: true\nproxies:\n  - name: n1\n    type: ss\nrules:\n  - MATCH,PROXY\n"},
                        headers=hdrs,
                    )
                    self.assertEqual(aud_r.status_code, 200)
                    self.assertTrue(aud_r.json()["ok"])
            finally:
                ctrl.shutdown()

    def test_05_v021_mcp_clash_tools_deep_audit_and_tray_clipboard(self) -> None:
        import os
        import yaml
        from mcp_server import TOOL_DEFINITIONS, handle_mcp_message
        import tray

        # 1. MCP 工具清单升级至 11 个只读工具
        tool_names = {t["name"] for t in TOOL_DEFINITIONS}
        self.assertEqual(len(TOOL_DEFINITIONS), 11)
        for expected_tool in (
            "inspect_clash_kernel",
            "inspect_clash_rule_hits",
            "audit_clash_subscription",
            "diff_diagnostic_reports",
            "inspect_dev_env_proxies",
            "audit_singbox_config",
            "explain_network_symptom",
        ):
            self.assertIn(expected_tool, tool_names)

        # 2. 3 个新增只读 MCP 工具调用 + 异常密钥脱敏校验
        r_list = handle_mcp_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        self.assertEqual(len(r_list["result"]["tools"]), 11)

        r_k = handle_mcp_message(
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "inspect_clash_kernel", "arguments": {}}},
            kernel_overview_fn=lambda **kw: {"connected": True, "mode": "rule", "version": "1.19.1", "groups": []},
        )
        self.assertFalse(r_k["result"]["isError"])
        self.assertIn('"connected": true', r_k["result"]["content"][0]["text"])

        r_hits = handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "inspect_clash_rule_hits", "arguments": {"host_filter": "steam", "limit": 10}},
            },
            kernel_rule_hits_fn=lambda **kw: {"connected": True, "host_filter": kw["host_filter"], "connections": [{"host": "api.steampowered.com", "rule": "DOMAIN"}]},
        )
        self.assertFalse(r_hits["result"]["isError"])
        self.assertIn("api.steampowered.com", r_hits["result"]["content"][0]["text"])

        # 异常抛错时必须剥离自定义 secret
        secret_val = "SuperSecretCtrlToken888"
        def _boom(**kw: Any) -> dict[str, Any]:
            raise RuntimeError(f"auth failed with {kw.get('custom_secret')}")

        r_err = handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "inspect_clash_kernel", "arguments": {"secret": secret_val}},
            },
            kernel_overview_fn=_boom,
        )
        self.assertTrue(r_err["result"]["isError"])
        self.assertNotIn(secret_val, r_err["result"]["content"][0]["text"])

        # 3. 深层订阅体检：无效策略组引用 + DoH 无 IP 引导死锁 + 全海外 DNS 缺国内分流 + Merge YAML 可合法解析
        deep_risky = """
external-controller: 0.0.0.0:9090
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://dns.google/dns-query
    - https://cloudflare-dns.com/dns-query
proxies:
  - name: JP-01
    type: vmess
    server: 198.51.100.22
    port: 443
    uuid: 99999999-aaaa-bbbb-cccc-111111111111
proxy-groups:
  - name: PROXY
    type: select
    proxies: [JP-01]
rules:
  - DOMAIN,example.com,MISSING_GROUP_TYPO
  - IP-CIDR,1.1.1.0/24,PROXY,no-resolve
  - MATCH,PROXY
"""
        r_aud = handle_mcp_message(
            {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "audit_clash_subscription", "arguments": {"yaml_text": deep_risky}}}
        )
        self.assertFalse(r_aud["result"]["isError"])
        aud_obj = json.loads(r_aud["result"]["content"][0]["text"])
        codes = {i["code"] for i in aud_obj["issues"]}
        self.assertIn("INVALID_RULE_GROUP_REF", codes)
        self.assertIn("DNS_BOOTSTRAP_DEADLOCK", codes)
        self.assertIn("DNS_NO_CN_POLICY", codes)
        self.assertNotIn("99999999-aaaa-bbbb-cccc-111111111111", r_aud["result"]["content"][0]["text"])
        # 生成的 merge_patch_yaml 必须是合法无重复键的 YAML
        parsed_patch = yaml.safe_load(aud_obj["merge_patch_yaml"])
        self.assertIsInstance(parsed_patch, dict)
        self.assertIn("dns", parsed_patch)
        self.assertIn("default-nameserver", parsed_patch["dns"])
        self.assertIn("fake-ip-filter", parsed_patch["dns"])

        # 4. 动态 render_override_js 在 Node VM 中验证智能主代理组识别（含空组保护、国内组跳过与幂等性）
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            ov_js = render_override_js(store, server_port=8766)
            node_verify = r"""
const vm = require('vm');
const assert = require('assert');
const code = process.env.OV_CODE;
const ctx = {};
vm.createContext(ctx);
vm.runInContext(code, ctx);
const c1 = ctx.main({
  'proxy-groups': [{ name: '国内直连', type: 'select' }, { name: '海外线路', type: 'select' }],
  rules: ['MATCH,海外线路']
});
assert(c1.rules.some(r => r.endsWith(',海外线路')));
const c2 = ctx.main({ 'proxy-groups': [], rules: [] });
assert(c2.rules.every(r => r.endsWith(',DIRECT')));
assert.strictEqual(c2.dns, undefined);
const lenBefore = c1.rules.length;
ctx.main(c1);
assert.strictEqual(c1.rules.length, lenBefore);
"""
            env = dict(os.environ, OV_CODE=ov_js)
            proc = subprocess.run(["node", "-e", node_verify], capture_output=True, text=True, encoding="utf-8", env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)

        # 5. 托盘新签名与无头环境安全降级校验
        orig_desktop = tray.is_interactive_desktop
        try:
            tray.is_interactive_desktop = lambda: False  # type: ignore[assignment]
            ok, fn = tray.start_tray_async(
                on_open=lambda: None,
                on_exit=lambda: None,
                on_quick_scan=lambda: "ok",
                on_flush_dns=lambda: "ok",
                on_copy_embed=lambda: "ok",
            )
            self.assertFalse(ok)
            self.assertTrue(callable(fn))
        finally:
            tray.is_interactive_desktop = orig_desktop  # type: ignore[assignment]

    def test_06_v021_algorithms_and_full_audit_fixes(self) -> None:
        import socket
        import threading
        import yaml
        from causal_engine import analyze_causal_chain
        from kernel_bridge import _is_chunked_complete, parse_http1_response
        from net_probe import (
            OverrideMatcher,
            analyze_override_health,
            benchmark_endpoint,
            sniff_local_proxy_protocol,
            summarize_probe_samples,
        )
        from repair import restore_backup

        # 1. Algorithm C: OverrideMatcher Trie + CIDR + [::1] + <local> IPv6 修复 + 通配包含关系
        m = OverrideMatcher(["<local>", "[::1]", "10.0.0.0/8", "fe80::/10", "http://*.qq.com:443", "example.com:8080"])
        self.assertTrue(m.match("intranet")[0])
        self.assertFalse(m.match("2606:4700:4700::1111")[0])  # 公网 IPv6 绝不可被 <local> 误判
        self.assertTrue(m.match("::1")[0])
        self.assertFalse(m.match(":")[0])  # [::1] 绝不可被 fnmatch 误编成字符类
        self.assertTrue(m.match("10.24.8.1")[0])
        self.assertFalse(m.match("11.0.0.1")[0])
        self.assertTrue(m.match("fe80::1")[0])
        self.assertTrue(m.match("api.weixin.qq.com")[0])
        self.assertFalse(m.match("evilqq.com")[0])
        self.assertTrue(m.match("example.com")[0])

        h = analyze_override_health(["*.qq.com", "<local>"], required_bypass=["*.weixin.qq.com", "api.qq.com"], forbidden_bypass=[])
        self.assertEqual(h["missing_required"], [])

        # 2. Algorithm A: 主动协议握手嗅探（SOCKS5 / HTTP 407 / 非代理 Web 501）
        def _start_ephemeral(reply_fn: Any) -> tuple[int, threading.Event]:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            srv.settimeout(0.4)
            port = srv.getsockname()[1]
            stop = threading.Event()

            def _loop() -> None:
                try:
                    while not stop.is_set():
                        try:
                            conn, _ = srv.accept()
                        except OSError:
                            continue
                        with conn:
                            conn.settimeout(0.3)
                            try:
                                req = conn.recv(512)
                                out = reply_fn(req)
                                if out:
                                    conn.sendall(out)
                            except OSError:
                                pass
                finally:
                    srv.close()

            threading.Thread(target=_loop, daemon=True).start()
            return port, stop

        p_socks, st1 = _start_ephemeral(lambda req: b"\x05\x00" if req.startswith(b"\x05") else b"")
        p_http, st2 = _start_ephemeral(lambda req: b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n" if req.startswith(b"CONNECT ") else b"")
        p_web, st3 = _start_ephemeral(lambda req: b"HTTP/1.1 501 Not Implemented\r\nContent-Type: text/html\r\n\r\n<html>No CONNECT</html>" if req.startswith(b"CONNECT ") else b"")
        try:
            self.assertEqual(sniff_local_proxy_protocol("127.0.0.1", p_socks, timeout_sec=0.25), "socks5")
            self.assertEqual(sniff_local_proxy_protocol("127.0.0.1", p_http, timeout_sec=0.25), "http")
            self.assertEqual(sniff_local_proxy_protocol("127.0.0.1", p_web, timeout_sec=0.25), "non_proxy")
        finally:
            st1.set(); st2.set(); st3.set()

        # 3. Algorithm B: RFC 3550 真连续抖动 + 确定性 407 快败 + Captive Portal 因果收敛
        s3 = summarize_probe_samples([
            {"ok": True, "latency_ms": 50.0},
            {"ok": True, "latency_ms": 80.0},
            {"ok": True, "latency_ms": 110.0},
        ])
        self.assertEqual(s3["jitter_ms"], 30.0)
        call_cnt = {"n": 0}
        def _det_407(u: str, px: Any) -> dict[str, Any]:
            call_cnt["n"] += 1
            return {"ok": False, "status_code": 407, "latency_ms": 12.0, "error": "代理需账号密码认证 (HTTP 407)"}
        bm = benchmark_endpoint("https://example.com/", "http://127.0.0.1:7890", _det_407, rounds=3)
        self.assertEqual(call_cnt["n"], 1)
        self.assertEqual(bm["attempts"], 1)

        causal_cp = analyze_causal_chain({
            "issues": [
                {"code": "CAPTIVE_PORTAL_DETECTED", "severity": "critical", "title": "校园网认证拦截", "detail": "302"},
                {"code": "PROXY_NODE_UNREACHABLE", "severity": "critical", "title": "节点不可达", "detail": ""},
                {"code": "ROUTE_MISMATCH_STEAM", "severity": "warning", "title": "Steam 异常", "detail": ""},
            ]
        })
        self.assertEqual(causal_cp["root_cause"]["code"], "CAPTIVE_PORTAL_DETECTED")
        self.assertEqual(len(causal_cp["cascading_symptoms"]), 2)

        # 4. Named Pipe Chunked 边界 + Mihomo 原生 /group/{g}/delay 单请求快路径 + Global 模式可见 GLOBAL 组
        self.assertTrue(_is_chunked_complete(b"0\r\n\r\n"))
        self.assertTrue(_is_chunked_complete(b"0;ext=1\r\n\r\n"))
        self.assertTrue(_is_chunked_complete(b"2\r\nok\r\n0\r\nX-Trailer: 1\r\n\r\n"))
        self.assertFalse(_is_chunked_complete(b"5\r\nhi"))
        st204, _, body204 = parse_http1_response(b"HTTP/1.1 204 No Content\r\n\r\n")
        self.assertEqual(st204, 204)
        self.assertEqual(body204, b"")

        native_calls: list[str] = []
        def _native_mock(target: dict[str, Any], method: str, path: str, payload: Any, timeout: float) -> tuple[int, Any]:
            native_calls.append(path)
            if path == "/configs":
                return 200, {"mode": "global", "tun": {"enable": False}}
            if path == "/version":
                return 200, {"version": "1.19.2", "meta": True}
            if path == "/proxies":
                return 200, {
                    "proxies": {
                        "GLOBAL": {"type": "Selector", "now": "SG-01", "all": ["SG-01", "JP-01", "DIRECT"]},
                        "PROXY": {"type": "Selector", "now": "JP-01", "all": ["SG-01", "JP-01", "DIRECT"]},
                        "SG-01": {"type": "Trojan", "alive": True},
                        "JP-01": {"type": "Vmess", "alive": True},
                    }
                }
            if path.startswith("/group/PROXY/delay?"):
                return 200, {"SG-01": 42, "JP-01": 88}
            return 404, {}

        pipes = lambda: [r"\\.\pipe\verge-mihomo"]
        ov_g = get_kernel_overview(pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_native_mock)
        self.assertEqual(ov_g["groups"][0]["name"], "GLOBAL")  # Global 模式下 GLOBAL 组置顶可见
        gd = test_group_delays("PROXY", pipes_provider=pipes, tcp_checker=lambda h, p: False, request_fn=_native_mock)
        self.assertTrue(gd["used_native_group_api"])
        self.assertEqual(gd["best_node"]["name"], "SG-01")
        self.assertEqual(gd["best_node"]["delay_ms"], 42)
        self.assertFalse(any(p.startswith("/proxies/") and "/delay" in p for p in native_calls))

        # 5. Subscription 3-color DFS 循环引用 + 空策略组 + 缺失 rule-provider + 无误报检验
        cyc_yaml = """
dns:
  enable: true
  default-nameserver: [system]
  nameserver:
    - dhcp://en0
    - https://dns.alidns.com/dns-query
proxies:
  - name: N1
    type: ss
proxy-groups:
  - name: G_A
    type: select
    proxies: [G_B]
  - name: G_B
    type: select
    proxies: [G_A]
  - name: G_EMPTY
    type: select
rules:
  - DOMAIN,api.steampowered.com,DIRECT
  - RULE-SET,missing_rp,G_A
  - DOMAIN,ads.test,REJECT-NO-DROP
  - MATCH,G_A
"""
        aud_c = audit_subscription_yaml(cyc_yaml)
        c_codes = {i["code"] for i in aud_c["issues"]}
        self.assertIn("CIRCULAR_PROXY_GROUP", c_codes)
        self.assertIn("EMPTY_PROXY_GROUP", c_codes)
        self.assertIn("INVALID_RULE_PROVIDER_REF", c_codes)
        self.assertNotIn("DNS_BOOTSTRAP_DEADLOCK", c_codes)
        self.assertNotIn("BROAD_DIRECT_RULE", c_codes)
        self.assertNotIn("INVALID_RULE_GROUP_REF", c_codes)
        self.assertNotIn("结构良好", aud_c["merge_patch_yaml"])

        # 6. P0 #1: Tab 5 override_js 覆盖备份 -> Tab 3 restore_backup() 成功逐字节还原
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            store = AppRuleStore(db_path=tmp_p / "apps.db")
            bdir = tmp_p / "backups"
            cv_dir = tmp_p / "verge_home"
            (cv_dir / "profiles").mkdir(parents=True, exist_ok=True)
            verge_yaml = cv_dir / "verge.yaml"
            verge_yaml.write_text("enable_system_proxy: true\n", encoding="utf-8")
            script_f = cv_dir / "profiles" / "netcompass-override.js"
            orig_script = "// my original user override script\nfunction main(c){ return c; }\n"
            script_f.write_text(orig_script, encoding="utf-8")
            fake_cfgs = [{"client": "Clash Verge Rev", "kind": "clash_verge_yaml", "path": verge_yaml}]

            inst = install_override_script_to_client(
                "clash_verge",
                app_store=store,
                server_port=8766,
                dry_run=False,
                backup_dir=bdir,
                configs_provider=lambda: fake_cfgs,
            )
            self.assertTrue(inst["ok"])
            self.assertTrue(inst["backup_filename"])
            self.assertNotEqual(script_f.read_text(encoding="utf-8"), orig_script)

            rest = restore_backup(inst["backup_filename"], backup_dir=bdir, configs_provider=lambda: fake_cfgs)
            self.assertTrue(rest["ok"])
            self.assertEqual(script_f.read_text(encoding="utf-8"), orig_script)

        # 7. P0 #3: /embed CSP 必须放行 Windows Tauri v2 (http/https://tauri.localhost)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            store = AppRuleStore(db_path=tmp_p / "apps.db")
            ctrl = ServerController(host="127.0.0.1", port=0, app_store=store, backup_dir=tmp_p / "backups")
            ctrl.start_background()
            try:
                with httpx.Client(trust_env=False, timeout=5.0) as c:
                    emb = c.get(f"http://127.0.0.1:{ctrl.port}/embed")
                    csp = emb.headers.get("Content-Security-Policy", "")
                    self.assertIn("http://tauri.localhost", csp)
                    self.assertIn("https://tauri.localhost", csp)
            finally:
                ctrl.shutdown()

        # 8. 自动修复清单文案精准性：仅含误伤项时不显示「补齐 0 项」「游戏测区」，并给出具体误伤域名
        from ai_doctor import compute_auto_fix_plan
        plan_danger_only = compute_auto_fix_plan({
            "wininet": {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7890",
                "override_health": {"missing_required": [], "dangerous_bypass": ["*.steampowered.com"]},
            },
            "issues": [{"code": "DANGEROUS_BYPASS", "severity": "critical"}],
            "layers": {"env_proxies": {"dead_vars": []}},
        })
        self.assertEqual(len(plan_danger_only), 1)
        self.assertNotIn("补齐 0 项", plan_danger_only[0]["target_summary"])
        self.assertNotIn("游戏测区", plan_danger_only[0]["label"])
        self.assertIn("*.steampowered.com", plan_danger_only[0]["target_summary"])

        # 9. Clash/Mihomo 订阅审计：LAN IP external-controller 无 secret、fallback DoH 引导缺口、fake-ip-filter 等价语法
        lan_fallback_yaml = """
external-controller: 192.168.1.50:9090
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter:
    - geosite:private
    - +.msftconnecttest.com
    - +.msftncsi.com
    - +.edu.cn
  nameserver:
    - 223.5.5.5
  fallback:
    - https://dns.google/dns-query
proxies:
  - name: Node-1
    type: ss
rules:
  - MATCH,DIRECT
"""
        aud_lf = audit_subscription_yaml(lan_fallback_yaml)
        lf_codes = {i["code"] for i in aud_lf["issues"]}
        self.assertIn("EXPOSED_CONTROLLER_NO_SECRET", lf_codes)
        self.assertIn("DNS_BOOTSTRAP_DEADLOCK", lf_codes)
        self.assertNotIn("MISSING_FAKE_IP_FILTER", lf_codes)

        plus_lan_yaml = """
dns:
  enable: true
  enhanced-mode: fake-ip
  default-nameserver: [223.5.5.5]
  fake-ip-filter: [+.lan, +.local, '*.msftconnecttest.com', '*.msftncsi.com', '*.edu.cn']
  nameserver: [223.5.5.5]
proxies:
  - name: Node-1
    type: ss
rules:
  - MATCH,DIRECT
"""
        self.assertNotIn("MISSING_FAKE_IP_FILTER", {i["code"] for i in audit_subscription_yaml(plus_lan_yaml)["issues"]})

    def test_07_ipv6_wildcard_nyanpasu_sysproxy_and_broad_direct_rules(self) -> None:
        from kernel_bridge import discover_kernel_targets
        from net_probe import (
            _extract_loopback_controller_targets,
            _normalize_loopback_ctrl_url,
            inspect_all_client_configs,
            inspect_mihomo_runtime,
            inspect_yaml_proxy_config,
        )

        # 1. [::]:port 双栈通配回环控制器归一化
        self.assertEqual(normalize_loopback_controller_url("[::]:9097"), "http://[::1]:9097")
        self.assertEqual(normalize_loopback_controller_url("https://[::]:9098"), "https://[::1]:9098")
        self.assertEqual(_normalize_loopback_ctrl_url("[::]:9097"), "http://[::1]:9097")
        self.assertIsNone(_normalize_loopback_ctrl_url("127.0.0.1:80"))
        self.assertIsNone(_normalize_loopback_ctrl_url("http://[::1:bad"))

        # 2. Clash Nyanpasu 同级 clash-config.yaml 控制器/密钥发现 & sysProxy.enable 解析
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            nyan_dir = tmp_p / "clash-nyanpasu"
            nyan_dir.mkdir(parents=True, exist_ok=True)
            nyan_cfg = nyan_dir / "nyanpasu-config.yaml"
            nyan_cfg.write_text("sysProxy:\n  enable: true\n  bypass: []\n", encoding="utf-8")
            (nyan_dir / "clash-config.yaml").write_text(
                'external-controller: "[::]:9097"\nsecret: "nyan-secret"\n',
                encoding="utf-8",
            )
            fake_cfgs = [{"client": "Clash Nyanpasu", "kind": "clash_nyanpasu_yaml", "path": nyan_cfg}]
            targets = discover_kernel_targets(
                configs=fake_cfgs,
                active_clients=["Clash Nyanpasu"],
                pipes_provider=lambda: [],
                tcp_checker=lambda h, p: p == 9097,
            )
            self.assertTrue(any(t["endpoint"] == "http://[::1]:9097" and t["has_secret"] for t in targets))
            extracted = _extract_loopback_controller_targets(configs=fake_cfgs)
            self.assertIn(("[::]:9097", "nyan-secret"), extracted)

            rt = inspect_mihomo_runtime(
                configs=fake_cfgs,
                active_clients=["Clash Nyanpasu"],
                http_get=lambda url, hdrs: (200, {"tun": {"enable": True}}) if "[::1]:9097" in url and hdrs.get("Authorization") == "Bearer nyan-secret" else (404, {}),
                allow_named_pipe=False,
            )
            self.assertTrue(rt["found"])
            self.assertTrue(rt["tun_enable"])

            y_insp = inspect_yaml_proxy_config(nyan_cfg, ["api.bilibili.com"], ["api.steampowered.com"], "Clash Nyanpasu")
            self.assertTrue(y_insp["system_proxy_enabled"])
            all_insp = inspect_all_client_configs(["api.bilibili.com"], ["api.steampowered.com"], detected_configs=fake_cfgs)
            self.assertEqual(len(all_insp), 1)
            self.assertTrue(all_insp[0]["system_proxy_enabled"])

        # 3. 订阅审计：BROAD_DIRECT_RULE 扩展 AI/游戏域名与修饰符，且不误报 api.steampowered.com / *.googleapis.cn
        risky_ai_yaml = """
proxies:
  - name: Node-A
    type: ss
rules:
  - DOMAIN-SUFFIX,anthropic.com,DIRECT
  - DOMAIN,claude.ai,DIRECT
  - DOMAIN-SUFFIX,steampowered.com,DIRECT,no-resolve
  - MATCH , Node-A
"""
        aud_ai = audit_subscription_yaml(risky_ai_yaml)
        ai_codes = {i["code"] for i in aud_ai["issues"]}
        self.assertIn("BROAD_DIRECT_RULE", ai_codes)
        self.assertNotIn("MISSING_MATCH_FALLBACK", ai_codes)
        broad_issue = next(i for i in aud_ai["issues"] if i["code"] == "BROAD_DIRECT_RULE")
        self.assertIn("anthropic.com", broad_issue["detail"])
        self.assertIn("claude.ai", broad_issue["detail"])
        self.assertIn("steampowered.com", broad_issue["detail"])

        safe_cn_yaml = """
proxies:
  - name: Node-A
    type: ss
rules:
  - DOMAIN,api.steampowered.com,DIRECT
  - DOMAIN,api.steampowered.com,DIRECT,no-resolve
  - DOMAIN,services.googleapis.cn,DIRECT
  - MATCH , Node-A
"""
        aud_safe = audit_subscription_yaml(safe_cn_yaml)
        safe_codes = {i["code"] for i in aud_safe["issues"]}
        self.assertNotIn("BROAD_DIRECT_RULE", safe_codes)
        self.assertNotIn("MISSING_MATCH_FALLBACK", safe_codes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
