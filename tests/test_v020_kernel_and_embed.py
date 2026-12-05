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
                            "chains": ["PROXY", "JP-03"],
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
        self.assertEqual(hits["connections"][0]["final_node"], "JP-03")
        self.assertEqual(hits["total_rules"], 3)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
