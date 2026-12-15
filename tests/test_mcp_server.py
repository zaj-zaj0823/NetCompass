"""只读 MCP 服务端扩展与边界加固单测（T14：全隔离 mock / 临时目录、零宿主写操作、脱敏与 JSON-RPC 边界）。"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app_store import AppRuleStore
from dev_env_audit import audit_dev_environment
from mcp_server import TOOL_DEFINITIONS, _MAX_STDIO_LINE_CHARS, handle_mcp_message, run_mcp_stdio


class TestMcpServerT14(unittest.TestCase):
    def test_01_tools_list_readonly_contract_and_schema(self) -> None:
        resp = handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertIsNotNone(resp)
        tools = resp["result"]["tools"]
        self.assertEqual(len(tools), 11)
        names = [t["name"] for t in tools]
        self.assertEqual(len(names), len(set(names)))
        for expected in (
            "inspect_dev_env_proxies",
            "audit_singbox_config",
            "explain_network_symptom",
            "diff_diagnostic_reports",
        ):
            self.assertIn(expected, names)

        # 严格只读不变量：任何工具名/schema 都不得暴露写回、修复或删除能力
        forbidden_verbs = ("write", "fix", "repair", "delete", "clear", "reset", "set_proxy", "apply")
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertFalse(any(v in tool["name"].lower() for v in forbidden_verbs), tool["name"])

        with tempfile.TemporaryDirectory() as tmp:
            ro_db = Path(tmp) / "isolated" / "apps.db"
            store = AppRuleStore(db_path=ro_db, read_only=True)
            r_ping = handle_mcp_message({"jsonrpc": "2.0", "id": 2, "method": "ping"}, app_store=store)
            self.assertEqual(r_ping["result"], {})
            self.assertFalse(ro_db.exists())

    def test_02_inspect_dev_env_proxies_filtering_and_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / "AppData" / "Roaming"
            uv_dir = appdata / "uv"
            uv_dir.mkdir(parents=True)
            (uv_dir / "uv.toml").write_text(
                'index-url = "https://pypi.tuna.tsinghua.edu.cn/simple"\n',
                encoding="utf-8",
            )
            pip_dir = appdata / "pip"
            pip_dir.mkdir(parents=True)
            (pip_dir / "pip.ini").write_text(
                "[global]\nproxy = http://alice:TopSecret99@127.0.0.1:19999\nindex-url = http://pypi.douban.com/simple\n",
                encoding="utf-8",
            )

            def _isolated_audit() -> dict:
                return audit_dev_environment(
                    home=root,
                    appdata=appdata,
                    localappdata=root / "AppData" / "Local",
                    env_vars={"SSL_CERT_FILE": str(root / "missing-ca.pem")},
                    go_env_reader=lambda: {},
                    tcp_checker=lambda _h, _p: False,
                    allow_host_probe=False,
                )

            # 1. 工具过滤 + 脱敏校验
            r_pip = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "inspect_dev_env_proxies", "arguments": {"tools": ["pip"]}},
                },
                dev_env_audit_fn=_isolated_audit,
            )
            self.assertFalse(r_pip["result"]["isError"])
            txt = r_pip["result"]["content"][0]["text"]
            data = json.loads(txt)
            self.assertTrue(data["read_only"])
            self.assertFalse(data["auto_write_expanded"])
            self.assertTrue(data["has_issues"])
            self.assertEqual(data["checked_tools"], ["pip"])
            self.assertNotIn("TopSecret99", txt)
            self.assertNotIn("alice:", txt)
            self.assertTrue(all(p["tool"] == "pip" for p in data["proxies"]))

            # 1b. 过滤到健康工具 uv 时 summary 与 has_issues 保持一致；过滤 ["uv", "pip"] 保留 python 跨工具镜像冲突
            r_uv = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {"name": "inspect_dev_env_proxies", "arguments": {"tools": ["uv"]}},
                },
                dev_env_audit_fn=_isolated_audit,
            )
            d_uv = json.loads(r_uv["result"]["content"][0]["text"])
            self.assertFalse(d_uv["has_issues"])
            self.assertEqual(d_uv["findings"], [])
            self.assertIn("未发现异常", d_uv["summary"])

            r_py = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {"name": "inspect_dev_env_proxies", "arguments": {"tools": ["uv", "pip"]}},
                },
                dev_env_audit_fn=_isolated_audit,
            )
            d_py = json.loads(r_py["result"]["content"][0]["text"])
            self.assertTrue(any(c.get("kind") == "python_cross_tool_mirror_mismatch" for c in d_py["mirror_conflicts"]))

            # 1c. tools=["npm"] 与 ["npm", "pnpm"] 过滤校验
            (root / ".npmrc").write_text("registry=https://registry.npm.taobao.org/\n", encoding="utf-8")
            (root / ".config" / "pnpm").mkdir(parents=True, exist_ok=True)
            (root / ".config" / "pnpm" / "rc").write_text("registry=https://registry.npmjs.org/\n", encoding="utf-8")
            r_npm = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 103,
                    "method": "tools/call",
                    "params": {"name": "inspect_dev_env_proxies", "arguments": {"tools": ["npm"]}},
                },
                dev_env_audit_fn=_isolated_audit,
            )
            self.assertFalse(r_npm["result"]["isError"])
            d_npm = json.loads(r_npm["result"]["content"][0]["text"])
            self.assertEqual(d_npm["checked_tools"], ["npm"])
            self.assertTrue(any(c.get("kind") == "deprecated_mirror" for c in d_npm["mirror_conflicts"]))

            r_node = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 104,
                    "method": "tools/call",
                    "params": {"name": "inspect_dev_env_proxies", "arguments": {"tools": ["npm", "pnpm"]}},
                },
                dev_env_audit_fn=_isolated_audit,
            )
            d_node = json.loads(r_node["result"]["content"][0]["text"])
            self.assertTrue(any(c.get("kind") == "nodejs_cross_tool_mirror_mismatch" for c in d_node["mirror_conflicts"]))

            # 2. only_issues=True 收敛健康明细
            r_issues = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "inspect_dev_env_proxies", "arguments": {"only_issues": True}},
                },
                dev_env_audit_fn=_isolated_audit,
            )
            self.assertFalse(r_issues["result"]["isError"])
            d_iss = json.loads(r_issues["result"]["content"][0]["text"])
            self.assertEqual(d_iss["mirrors"], [])
            self.assertEqual(d_iss["certs"], [])
            self.assertGreaterEqual(len(d_iss["findings"]), 1)

            # 3. 非法参数边界拦截
            for bad_args in (
                {"tools": "pip"},
                {"tools": [""]},
                {"tools": ["unknown_pkg_mgr"]},
                {"only_issues": "not_bool"},
            ):
                r_bad = handle_mcp_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 12,
                        "method": "tools/call",
                        "params": {"name": "inspect_dev_env_proxies", "arguments": bad_args},
                    },
                    dev_env_audit_fn=_isolated_audit,
                )
                self.assertTrue(r_bad["result"]["isError"], bad_args)

    def test_03_audit_singbox_config_and_boundaries(self) -> None:
        secret_uuid = "11112222-3333-4444-5555-666677778888"
        sb_cfg = {
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "auto_route": True},
                {"type": "mixed", "tag": "mixed-in", "listen_port": 7890, "set_system_proxy": True},
            ],
            "outbounds": [
                {"type": "vmess", "tag": "proxy-out", "server": "198.51.100.88", "uuid": secret_uuid},
                {"type": "direct", "tag": "direct"},
            ],
            "dns": {"servers": [{"tag": "remote", "address": "https://dns.google/dns-query", "detour": "proxy-out"}]},
            "route": {"rules": [{"geosite": ["cn"], "outbound": "direct"}]},
        }
        r_ok = handle_mcp_message({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {"name": "audit_singbox_config", "arguments": {"json_text": json.dumps(sb_cfg)}},
        })
        self.assertFalse(r_ok["result"]["isError"])
        txt = r_ok["result"]["content"][0]["text"]
        res = json.loads(txt)
        codes = {i["code"] for i in res["issues"]}
        self.assertIn("SINGBOX_TUN_SYSPROXY_CONFLICT", codes)
        self.assertIn("SINGBOX_MISSING_SNIFF", codes)
        self.assertIn("SINGBOX_PLAINTEXT_SECRETS", codes)
        self.assertNotIn(secret_uuid, txt)
        self.assertNotIn("198.51.100.88", txt)

        # 非法类型、空白、畸形 JSON、深层嵌套防 DoS
        deep_nested = ('{"a":' * 55) + "1" + ("}" * 55)
        for bad_val in ("", "   ", 123, {"inbounds": []}, "{not-json", deep_nested):
            r_bad = handle_mcp_message({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "audit_singbox_config", "arguments": {"json_text": bad_val}},
            })
            self.assertTrue(r_bad["result"]["isError"], repr(bad_val)[:40])

    def test_04_explain_network_symptom_causal_and_sanitization(self) -> None:
        sample_report = {
            "issues": [
                {"code": "ENTERPRISE_CA_CONFLICT", "severity": "critical", "title": "企业 SSL 根证书环境变量冲突"},
                {"code": "ENDPOINT_UNSTABLE", "severity": "warning", "title": "端点抖动"},
            ],
            "endpoints": [{"id": "pypi", "proxy": {"ok": False}, "route_matches_expectation": False}],
        }
        fake_sk = "sk-" + ("Ab12" * 6)
        r_hit = handle_mcp_message({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "explain_network_symptom",
                "arguments": {
                    "symptom_text": f"请问 pip install 报 SSLCertVerificationError {fake_sk} C:\\Users\\alice\\cert.pem 怎么办？",
                    "report": sample_report,
                    "category": "tls_certificate",
                    "limit": 3,
                },
            },
        })
        self.assertFalse(r_hit["result"]["isError"])
        txt = r_hit["result"]["content"][0]["text"]
        data = json.loads(txt)
        self.assertTrue(data["matched"])
        self.assertLessEqual(len(data["matches"]), 3)
        self.assertIsNotNone(data["causal_context"])
        self.assertEqual(data["causal_context"]["root_cause"]["code"], "ENTERPRISE_CA_CONFLICT")
        self.assertNotIn(fake_sk, txt)
        self.assertNotIn("alice", txt)

        # POSIX / UNC 路径、节点分享 URI、订阅 URL 与 KV 凭据在正常返回体中同样全链路脱敏
        r_posix = handle_mcp_message({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "explain_network_symptom",
                "arguments": {
                    "symptom_text": (
                        "pip failed on /home/alice/.pip/pip.conf and /Users/bob_dev/.npmrc "
                        "via vless://11111111-2222-3333-4444-555555555555@node.example.invalid:443 "
                        "sub=https://sub.example.invalid/api/v1/client/subscribe?token=mcpSubSecret99 "
                        "clash_secret: mcpCtrlSecret88"
                    ),
                },
            },
        })
        self.assertFalse(r_posix["result"]["isError"])
        txt_posix = r_posix["result"]["content"][0]["text"]
        for leaked in ("alice", "bob_dev", "11111111-2222-3333-4444-555555555555", "mcpSubSecret99", "mcpCtrlSecret88"):
            self.assertNotIn(leaked, txt_posix)

        # 未命中返回可选分类向导
        r_miss = handle_mcp_message({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {"name": "explain_network_symptom", "arguments": {"symptom_text": "totally_unmatched_xyz_9981"}},
        })
        self.assertFalse(r_miss["result"]["isError"])
        d_miss = json.loads(r_miss["result"]["content"][0]["text"])
        self.assertFalse(d_miss["matched"])
        self.assertGreater(len(d_miss.get("available_categories") or []), 5)

        # 参数边界拒绝
        for bad_args in (
            {"symptom_text": ""},
            {"symptom_text": 42},
            {"symptom_text": "pip error", "category": "no_such_cat"},
            {"symptom_text": "pip error", "limit": True},
            {"symptom_text": "pip error", "limit": 0},
            {"symptom_text": "pip error", "limit": 31},
            {"symptom_text": "pip error", "report": ["bad"]},
        ):
            r_bad = handle_mcp_message({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {"name": "explain_network_symptom", "arguments": bad_args},
            })
            self.assertTrue(r_bad["result"]["isError"], bad_args)

    def test_05_jsonrpc_boundary_error_masking_and_oversized_stdio(self) -> None:
        # 1. 非法顶层消息与 id 类型
        self.assertEqual(handle_mcp_message(["bad"])["error"]["code"], -32600)  # type: ignore[arg-type]
        self.assertEqual(handle_mcp_message({"jsonrpc": "2.0", "id": True, "method": "ping"})["error"]["code"], -32600)
        self.assertEqual(handle_mcp_message({"jsonrpc": "2.0", "id": {"k": 1}, "method": "ping"})["error"]["code"], -32600)
        self.assertEqual(
            handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 123}})["error"]["code"],
            -32602,
        )

        # 2. 参数类型严格拒绝 + 异常中 POSIX/Windows 用户路径与密钥脱敏
        r_proc = handle_mcp_message({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {"name": "inspect_process_route", "arguments": {"process_name": ["steam"]}},
        })
        self.assertTrue(r_proc["result"]["isError"])

        r_diff_bad = handle_mcp_message({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {"name": "diff_diagnostic_reports", "arguments": {"before_report": ["bad"], "after_report": {}}},
        })
        self.assertTrue(r_diff_bad["result"]["isError"])

        fake_ghp = "ghp_" + ("12ab" * 7)

        def _leaky_audit(_raw: str) -> dict:
            raise RuntimeError(f"failed reading /Users/alice/secret.json with token {fake_ghp}")

        r_leak = handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {"name": "audit_singbox_config", "arguments": {"json_text": "{}"}},
            },
            singbox_audit_fn=_leaky_audit,
        )
        self.assertTrue(r_leak["result"]["isError"])
        err_txt = r_leak["result"]["content"][0]["text"]
        self.assertNotIn("alice", err_txt)
        self.assertNotIn(fake_ghp, err_txt)

        # 3. stdio 超长单行防 DoS 后仍可继续服务后续请求
        oversized = ("x" * (_MAX_STDIO_LINE_CHARS + 16)) + "\n" + json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}) + "\n"
        out_buf = io.StringIO()
        rc = run_mcp_stdio(stdin=io.StringIO(oversized), stdout=out_buf)
        self.assertEqual(rc, 0)
        out_lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(out_lines[0]["error"]["code"], -32600)
        self.assertEqual(out_lines[1], {"jsonrpc": "2.0", "id": 99, "result": {}})

    def test_06_generate_bypass_patch_extended_clients_and_shell_ide(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.db", read_only=True)
            tools = {t["name"]: t for t in TOOL_DEFINITIONS}
            prof_desc = tools["diagnose_windows_network"]["inputSchema"]["properties"]["profile_id"]["description"]
            for pid in ("generic_dev", "ai_coding_ide", "campus_edu", "overseas_gaming", "steam_pubg"):
                self.assertIn(pid, prof_desc)

            for fmt in ("karing", "shadowsocks", "ss_user_rule", "clash_prepend", "clash_js", "bypass"):
                resp = handle_mcp_message(
                    {
                        "jsonrpc": "2.0",
                        "id": f"patch-{fmt}",
                        "method": "tools/call",
                        "params": {
                            "name": "generate_bypass_patch",
                            "arguments": {"client_format": fmt, "proxy_server": "http://u1:pwSecret99@127.0.0.1:7897"},
                        },
                    },
                    app_store=store,
                )
                self.assertFalse(resp["result"]["isError"], fmt)
                txt = resp["result"]["content"][0]["text"]
                self.assertNotIn("pwSecret99", txt)
                data = json.loads(txt)
                self.assertTrue(data["read_only"])
                self.assertEqual(data["proxy_server"], "127.0.0.1:7897")
                self.assertTrue(data["patch"])
                if fmt == "karing":
                    self.assertIn("rules", json.loads(data["patch"]))
                elif fmt in ("shadowsocks", "ss_user_rule"):
                    self.assertIn("@@||", data["patch"])

            r_shell = handle_mcp_message(
                {
                    "jsonrpc": "2.0",
                    "id": "patch-shell",
                    "method": "tools/call",
                    "params": {
                        "name": "generate_bypass_patch",
                        "arguments": {"client_format": "singbox", "proxy_server": "127.0.0.1:2080", "shell_ide": "wsl2"},
                    },
                },
                app_store=store,
            )
            self.assertFalse(r_shell["result"]["isError"])
            d_shell = json.loads(r_shell["result"]["content"][0]["text"])
            self.assertEqual(d_shell["shell_ide"]["id"], "wsl2")
            self.assertIn("autoProxy=true", d_shell["shell_ide"]["snippet"])

            for bad in ({"client_format": "unknown_client"}, {"client_format": "clash", "shell_ide": "invalid_ide"}):
                r_bad = handle_mcp_message(
                    {
                        "jsonrpc": "2.0",
                        "id": "patch-bad",
                        "method": "tools/call",
                        "params": {"name": "generate_bypass_patch", "arguments": bad},
                    },
                    app_store=store,
                )
                self.assertTrue(r_bad["result"]["isError"], bad)


if __name__ == "__main__":
    unittest.main()
