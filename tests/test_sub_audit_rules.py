"""离线 sing-box JSON 配置审计规则单测（T08：正常、冲突、畸形 JSON、超大嵌套防 DoS 与严格脱敏）。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from mcp_server import handle_mcp_message
from sub_audit_rules import audit_singbox_json
from subscription_audit import audit_subscription_yaml


class TestSingboxAuditRules(unittest.TestCase):
    def test_healthy_singbox_config_and_dispatch(self) -> None:
        secret_uuid = "99999999-8888-7777-6666-555555555555"
        secret_server = "hk-node.private-example.net"
        healthy = {
            "dns": {
                "servers": [
                    {"tag": "local", "type": "udp", "server": "223.5.5.5", "detour": "direct"},
                    {"tag": "remote", "type": "https", "server": "dns.google", "domain_resolver": "local", "detour": "select"},
                ],
                "rules": [{"outbound": "any", "server": "local"}],
                "final": "remote",
            },
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "auto_route": True, "sniff": True},
                {"type": "mixed", "tag": "mixed-in", "listen_port": 7890, "set_system_proxy": False, "sniff": True},
            ],
            "outbounds": [
                {"type": "selector", "tag": "select", "outbounds": ["hk-1", "direct"]},
                {"type": "vless", "tag": "hk-1", "server": secret_server, "server_port": 443, "uuid": secret_uuid, "domain_resolver": "local"},
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ["edu.cn"], "outbound": "direct"},
                    {"geosite": ["geolocation-!cn"], "outbound": "select"},
                ],
                "final": "select",
                "default_domain_resolver": "local",
            },
        }
        raw = json.dumps(healthy)
        res = audit_singbox_json(raw)
        self.assertTrue(res["ok"])
        self.assertEqual(res["format"], "sing-box")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["summary"]["proxy_count"], 1)
        self.assertEqual(res["summary"]["group_count"], 1)
        self.assertTrue(res["summary"]["tun_enable"])
        codes = {i["code"] for i in res["issues"]}
        self.assertEqual(codes, {"SINGBOX_PLAINTEXT_SECRETS"})
        self.assertEqual(res["issues"][0]["severity"], "info")

        # 严格脱敏：UUID 与服务器域名绝不出现在输出中
        dumped = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(secret_uuid, dumped)
        self.assertNotIn(secret_server, dumped)

        # 通过 audit_subscription_yaml 自动分发应得到完全一致的 sing-box 审计结果
        via_sub = audit_subscription_yaml(raw)
        self.assertEqual(via_sub["format"], "sing-box")
        self.assertEqual(via_sub["score"], 100)

        # sing-box 1.12+ 对象格式 domain_resolver / default_domain_resolver 不得误报 DNS 回环
        modern_112 = {
            "dns": {
                "servers": [
                    {"tag": "local", "type": "udp", "server": "223.5.5.5", "detour": "direct"},
                    {"tag": "remote", "type": "https", "server": "dns.google", "domain_resolver": {"server": "local"}, "detour": "select"},
                ],
                "final": "remote",
            },
            "inbounds": [{"type": "tun", "tag": "tun-in", "auto_route": True, "sniff": True}],
            "outbounds": [
                {"type": "selector", "tag": "select", "outbounds": ["hk-1", "direct"]},
                {"type": "vless", "tag": "hk-1", "server": secret_server, "server_port": 443, "uuid": secret_uuid, "domain_resolver": {"server": "local"}},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"default_domain_resolver": {"server": "local"}, "final": "select"},
        }
        res_112 = audit_singbox_json(json.dumps(modern_112))
        self.assertNotIn("SINGBOX_DNS_DETOUR_LOOP", {i["code"] for i in res_112["issues"]})

        # 流式 Clash JSON 仍走 Clash 审计通道
        flow_clash = json.dumps({
            "proxies": [{"name": "N1", "type": "ss", "server": "198.51.100.1", "port": 8388, "password": "pwd"}],
            "rules": ["MATCH,DIRECT"],
        })
        clash_res = audit_subscription_yaml(flow_clash)
        self.assertNotIn("format", clash_res)
        self.assertEqual(clash_res["summary"]["proxy_count"], 1)

    def test_conflicts_loops_dangling_and_modern_sniff(self) -> None:
        secret_pwd = "TopSecretSingboxPwd!42"
        secret_api = "ApiAdminSecret!88"
        buggy = {
            "experimental": {"clash_api": {"external_controller": "0.0.0.0:9090"}},
            "dns": {
                "servers": [
                    {"tag": "remote-doh", "address": "https://dns.google/dns-query", "detour": "proxy-group"},
                    {"tag": "broken-dns", "address": "8.8.8.8", "detour": "ghost-outbound"},
                ],
                "final": "remote-doh",
            },
            "inbounds": [
                {"type": "tun", "tag": "tun-in", "auto_route": True},
                {"type": "mixed", "tag": "mixed-in", "listen_port": 7890, "set_system_proxy": True},
            ],
            "outbounds": [
                {"type": "selector", "tag": "proxy-group", "outbounds": ["node-a", "missing-node"]},
                {"type": "selector", "tag": "empty-grp", "outbounds": []},
                {"type": "trojan", "tag": "node-a", "server": "tr.example.com", "password": secret_pwd, "detour": "node-a", "domain_resolver": "remote-doh"},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {
                "rules": [{"domain_suffix": ["github.com"], "outbound": "nonexistent-out"}],
                "rule_set": [{"tag": "geosite-cn", "download_detour": "missing-dl"}],
                "final": "missing-final",
            },
        }
        res = audit_singbox_json(json.dumps(buggy))
        codes = {i["code"] for i in res["issues"]}
        for expected in (
            "SINGBOX_DNS_DETOUR_LOOP",
            "SINGBOX_TUN_SYSPROXY_CONFLICT",
            "SINGBOX_MISSING_SNIFF",
            "SINGBOX_DANGLING_DETOUR",
            "SINGBOX_EMPTY_OUTBOUND_GROUP",
            "EXPOSED_CONTROLLER_NO_SECRET",
            "SINGBOX_PLAINTEXT_SECRETS",
        ):
            self.assertIn(expected, codes)
        self.assertLess(res["score"], 50)
        dumped = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(secret_pwd, dumped)
        self.assertNotIn(secret_api, dumped)
        self.assertNotIn("tr.example.com", dumped)

        # 空 outbounds 与循环引用 + sing-box 1.11 route action=sniff 免告警验证
        empty_and_cycle = {
            "inbounds": [{"type": "tun", "tag": "tun-in"}],
            "outbounds": [],
            "route": {"rules": [{"action": "sniff"}, {"domain": ["example.com"], "outbound": "direct"}]},
        }
        res_empty = audit_singbox_json(json.dumps(empty_and_cycle))
        empty_codes = {i["code"] for i in res_empty["issues"]}
        self.assertIn("SINGBOX_EMPTY_OUTBOUNDS", empty_codes)
        self.assertNotIn("SINGBOX_MISSING_SNIFF", empty_codes)

        cyclic = {
            "inbounds": [{"type": "mixed", "sniff": True}],
            "outbounds": [
                {"type": "selector", "tag": "g1", "outbounds": ["g2"]},
                {"type": "selector", "tag": "g2", "outbounds": ["g1"]},
            ],
        }
        res_cyc = audit_singbox_json(json.dumps(cyclic))
        self.assertIn("SINGBOX_CIRCULAR_OUTBOUND_REF", {i["code"] for i in res_cyc["issues"]})

    def test_malformed_dos_deep_nesting_and_mcp_compat(self) -> None:
        for bad in ("", "   ", "{bad json", "[1, 2, 3]", '{"inbounds": ['):
            with self.assertRaises(ValueError):
                audit_singbox_json(bad)

        # 超深嵌套 DoS 防护（200 层与 2500 层均应被前置扫描拦截并抛 ValueError，而非 RecursionError）
        for depth in (120, 2500):
            deep_payload = ('{"a":' * depth) + "1" + ("}" * depth)
            with self.assertRaises(ValueError):
                audit_singbox_json(deep_payload)
            with self.assertRaises(ValueError):
                audit_subscription_yaml(deep_payload)

        # 字符串字面量内含大量花括号不应误判为深层嵌套
        literal_braces = json.dumps({
            "inbounds": [{"type": "mixed", "sniff": True}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [{"domain": ["{" * 80 + "}" * 80], "outbound": "direct"}], "final": "direct"},
        })
        ok_res = audit_singbox_json(literal_braces)
        self.assertTrue(ok_res["ok"])

        # 超 2MB 上限拦截
        with self.assertRaises(ValueError):
            audit_singbox_json('{"note":"' + ("x" * (2 * 1024 * 1024 + 32)) + '"}')

        # MCP audit_clash_subscription 工具无缝兼容 sing-box JSON 并脱敏
        mcp_reply = handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 88,
                "method": "tools/call",
                "params": {
                    "name": "audit_clash_subscription",
                    "arguments": {
                        "yaml_text": json.dumps({
                            "inbounds": [{"type": "tun", "auto_route": True}],
                            "outbounds": [{"type": "vmess", "tag": "v1", "server": "198.51.100.77", "uuid": "abcd-secret-uuid"}],
                            "route": {"rules": [{"geosite": ["cn"], "outbound": "v1"}]},
                        })
                    },
                },
            }
        )
        self.assertIsNotNone(mcp_reply)
        text_out = mcp_reply["result"]["content"][0]["text"]
        self.assertIn("SINGBOX_MISSING_SNIFF", text_out)
        self.assertNotIn("abcd-secret-uuid", text_out)
        self.assertNotIn("198.51.100.77", text_out)

    def test_singbox_modern_dns_endpoints_and_controller_exposure(self) -> None:
        # 1. sing-box 1.11+ dns.rules[].outbound=["any"] 列表语法 + top-level endpoints 不应误报
        valid_modern = {
            "dns": {
                "servers": [
                    {"tag": "local", "type": "udp", "server": "223.5.5.5:53", "detour": "direct"},
                    {"tag": "fakeip", "type": "fakeip", "inet4_range": "198.18.0.0/15"},
                    {"tag": "remote", "type": "https", "server": "dns.google", "detour": "wg-ep"},
                ],
                "rules": [{"outbound": ["any"], "server": "local"}],
                "final": "remote",
            },
            "inbounds": [{"type": "tun", "tag": "tun-in", "auto_route": True, "sniff": True}],
            "endpoints": [{"type": "wireguard", "tag": "wg-ep", "address": ["10.0.0.2/32"]}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [{"geosite": ["geolocation-!cn"], "outbound": "wg-ep"}], "final": "direct"},
        }
        res_modern = audit_singbox_json(json.dumps(valid_modern))
        modern_codes = {i["code"] for i in res_modern["issues"]}
        self.assertNotIn("SINGBOX_DNS_DETOUR_LOOP", modern_codes)
        self.assertNotIn("SINGBOX_DANGLING_DETOUR", modern_codes)
        self.assertEqual(res_modern["summary"]["proxy_count"], 1)

        # 2. fakeip / rcode:// 不可充当直连引导 DNS；endpoint 悬空 detour 仍应检出
        fakeip_loop = {
            "dns": {
                "servers": [
                    {"tag": "fakeip", "type": "fakeip"},
                    {"tag": "dns-block", "address": "rcode://success"},
                    {"tag": "remote", "type": "https", "server": "dns.google", "domain_resolver": "fakeip", "detour": "select"},
                ],
                "rules": [{"outbound": ["any"], "server": "dns-block"}],
                "final": "remote",
            },
            "inbounds": [{"type": "mixed", "sniff": True}],
            "endpoints": [{"type": "wireguard", "tag": "wg-ep", "detour": "missing-hop"}],
            "outbounds": [
                {"type": "selector", "tag": "select", "outbounds": ["wg-ep", "direct"]},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"default_domain_resolver": "fakeip", "final": "select"},
        }
        res_fakeip = audit_singbox_json(json.dumps(fakeip_loop))
        fakeip_codes = {i["code"] for i in res_fakeip["issues"]}
        self.assertIn("SINGBOX_DNS_DETOUR_LOOP", fakeip_codes)
        self.assertIn("SINGBOX_DANGLING_DETOUR", fakeip_codes)

        # 3. clash_api 裸 0.0.0.0 / [::] / :9090 / LAN IP 无 secret 应检出；loopback 与有 secret 应放行
        for exposed_addr in ("0.0.0.0", "[::]", ":9090", "192.168.1.50:9090"):
            res_exp = audit_singbox_json(json.dumps({
                "experimental": {"clash_api": {"external_controller": exposed_addr}},
                "inbounds": [{"type": "mixed", "sniff": True}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            }))
            self.assertIn("EXPOSED_CONTROLLER_NO_SECRET", {i["code"] for i in res_exp["issues"]}, exposed_addr)
        for safe_ctrl in (
            {"external_controller": "127.0.0.1:9090"},
            {"external_controller": "[::1]:9090"},
            {"external_controller": "localhost:9090"},
            {"external_controller": "0.0.0.0:9090", "secret": "StrongCtrlToken!1"},
        ):
            res_safe = audit_singbox_json(json.dumps({
                "experimental": {"clash_api": safe_ctrl},
                "inbounds": [{"type": "mixed", "sniff": True}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
            }))
            self.assertNotIn("EXPOSED_CONTROLLER_NO_SECRET", {i["code"] for i in res_safe["issues"]}, safe_ctrl)

    def test_webui_and_http_api_singbox_audit_parity(self) -> None:
        import re
        import tempfile
        import httpx
        from app import ServerController
        from app_store import AppRuleStore

        html_txt = (IMPL_DIR / "static" / "index.html").read_text(encoding="utf-8")
        kernel_js = (IMPL_DIR / "static" / "js" / "kernel.mjs").read_text(encoding="utf-8")
        css_txt = (IMPL_DIR / "static" / "style.css").read_text(encoding="utf-8")
        self.assertIn('id="subYamlFileInput"', html_txt)
        m_inp = re.search(r'<input[^>]*id="subYamlFileInput"[^>]*accept="([^"]+)"', html_txt)
        self.assertIsNotNone(m_inp)
        self.assertIn(".json", m_inp.group(1))
        self.assertIn('r.format === "sing-box"', kernel_js)
        self.assertIn("sing-box JSON", kernel_js)
        self.assertIn("推荐 sing-box 修复补丁 JSON", kernel_js)
        self.assertIn(".issue-item.info", css_txt)

        secret_uuid = "11111111-2222-3333-4444-555555555555"
        secret_srv = "sb-node.private-host.example"
        sb_payload = json.dumps({
            "inbounds": [{"type": "tun", "tag": "tun-in", "auto_route": True, "sniff": True}],
            "outbounds": [
                {"type": "vless", "tag": "v1", "server": secret_srv, "uuid": secret_uuid},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"final": "v1"},
        })
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            store = AppRuleStore(db_path=tmp_p / "apps.db")
            ctrl = ServerController(host="127.0.0.1", port=0, app_store=store, backup_dir=tmp_p / "backups")
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(trust_env=False, timeout=5.0) as client:
                    page = client.get(f"{base}/")
                    self.assertEqual(page.status_code, 200)
                    tok_m = re.search(r'name="wnd-csrf"\s+content="([^"]+)"', page.text)
                    self.assertIsNotNone(tok_m)
                    resp = client.post(
                        f"{base}/api/integrations/audit-subscription",
                        json={"yaml_text": sb_payload},
                        headers={"Origin": base, "X-Wnd-Token": tok_m.group(1)},
                    )
                    self.assertEqual(resp.status_code, 200)
                    data = resp.json()
                    self.assertEqual(data.get("format"), "sing-box")
                    self.assertEqual(data.get("score"), 100)
                    self.assertEqual({i["code"] for i in data.get("issues", [])}, {"SINGBOX_PLAINTEXT_SECRETS"})
                    dumped = json.dumps(data, ensure_ascii=False)
                    self.assertNotIn(secret_uuid, dumped)
                    self.assertNotIn(secret_srv, dumped)
            finally:
                ctrl.shutdown()

    def test_singbox_dangling_ruleset_dns_tag_and_selector_default(self) -> None:
        # 1. 合法 rule_set / dns.final / dns.rules[].server / selector.default 不应误报
        valid_cfg = {
            "dns": {
                "servers": [
                    {"tag": "local", "type": "udp", "server": "223.5.5.5", "detour": "direct"},
                    {"tag": "remote", "type": "https", "server": "dns.google", "domain_resolver": "local", "detour": "select"},
                ],
                "rules": [{"rule_set": ["geosite-cn"], "server": "local"}],
                "final": "remote",
            },
            "inbounds": [{"type": "tun", "tag": "tun-in", "auto_route": True, "sniff": True}],
            "outbounds": [
                {"type": "selector", "tag": "select", "outbounds": ["hk-1", "direct"], "default": "hk-1"},
                {"type": "vless", "tag": "hk-1", "server": "198.51.100.10", "server_port": 443, "uuid": "aaaa-bbbb"},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {
                "rule_set": [{"tag": "geosite-cn", "type": "remote", "url": "https://example.invalid/cn.srs", "download_detour": "direct"}],
                "rules": [{"rule_set": ["geosite-cn"], "outbound": "direct"}],
                "final": "select",
            },
        }
        ok_res = audit_singbox_json(json.dumps(valid_cfg))
        self.assertNotIn("SINGBOX_DANGLING_DETOUR", {i["code"] for i in ok_res["issues"]})

        # 2. selector.default 不在成员中、route.rules[].rule_set 未定义、dns.final 与 dns.rules[].server 未定义均应检出
        broken_cfg = {
            "dns": {
                "servers": [{"tag": "local", "type": "udp", "server": "223.5.5.5", "detour": "direct"}],
                "rules": [{"outbound": "any", "server": "missing-dns-srv"}],
                "final": "missing-dns-final",
            },
            "inbounds": [{"type": "tun", "tag": "tun-in", "auto_route": True, "sniff": True}],
            "outbounds": [
                {"type": "selector", "tag": "select", "outbounds": ["direct"], "default": "ghost-default"},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {
                "rule_set": [{"tag": "geosite-cn", "type": "local"}],
                "rules": [{"rule_set": ["missing-rs"], "outbound": "direct"}],
                "final": "select",
            },
        }
        bad_res = audit_singbox_json(json.dumps(broken_cfg))
        dangling_iss = next((i for i in bad_res["issues"] if i["code"] == "SINGBOX_DANGLING_DETOUR"), None)
        self.assertIsNotNone(dangling_iss)
        detail = dangling_iss["detail"]
        self.assertIn("select.default->ghost-default", detail)
        self.assertIn("route.rules[0].rule_set->missing-rs", detail)
        self.assertIn("dns.final->missing-dns-final", detail)
        self.assertIn("dns.rules[0].server->missing-dns-srv", detail)


if __name__ == "__main__":
    unittest.main()
