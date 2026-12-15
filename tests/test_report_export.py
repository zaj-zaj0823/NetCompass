"""CLI 报告多格式脱敏导出单测（T13：Markdown / SARIF / JSON / Quiet 与零泄露校验）。"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from report_diff import diff_reports
from report_export import (
    EXPORT_FORMATS,
    export_diff_report,
    export_report,
    format_json_report,
    format_markdown_report,
    format_quiet_text,
    format_sarif_report,
    redact_text,
    sanitize_export_payload,
)


def _secret_fixtures() -> dict[str, str]:
    """构造仅用于脱敏断言的合成凭据与路径（避免在源码中出现真实用户或可误报密钥字面量）。"""
    home_name = Path.home().name
    return {
        "home_name": home_name,
        "win_real": f"C:\\Users\\{home_name}\\AppData\\Roaming\\mihomo\\config.yaml",
        "win_alice": r"C:\Users\alice\Documents\clash\sub.yaml",
        "unc_bob": r"\\fileserver\Users\bob_dev\proxy.log",
        "posix_alice": "/home/alice/.config/clash/config.yaml",
        "mac_bob": "/Users/bob_dev/.ssh/proxy_env",
        "openai_key": "sk-" + "demoToken1234567890abcdef",
        "github_pat": "ghp_" + "demoToken1234567890abcd",
        "google_key": "AIza" + "DemoKey1234567890abcdefghijk12345678",
        "bearer": "Bearer " + "demoBearerToken987654321",
        "basic": "Basic " + "YWxpY2U6c3VwZXJzZWNyZXQ=",
        "proxy_auth": "http://alice_u:super_pass_99@127.0.0.1:7890",
        "sub_url_1": "https://sub.example.invalid/api/v1/client/subscribe?token=secretSubToken999",
        "sub_url_2": "https://airport.example.invalid/link/secretPathCode123?clash=1",
        "sub_url_3": "https://panel.example.invalid/sub/xyz987abc",
        "sub_url_opaque": "https://private-mirror.example.invalid/opaque-feed-id-991",
        "vmess_uri": "vmess://eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6NDQzfQ==",
        "vless_uri": "vless://11111111-2222-3333-4444-555555555555@node.example.invalid:443#hk",
        "kv_secret": "clash_secret: myVeryPrivateSecret123",
    }


def _make_leaky_report() -> tuple[dict, dict[str, str]]:
    fx = _secret_fixtures()
    report = {
        "checked_at": "2026-12-11T15:00:00+00:00",
        "overall_status": "critical",
        "overall_label": f"配置异常 ({fx['win_real']})",
        "health_score": {"score": 42, "grade": "D", "verdict": "需立即修复"},
        "wininet": {
            "proxy_enable": 1,
            "proxy_server": fx["proxy_auth"],
            "port_alive": False,
            "auto_detect": True,
        },
        "layers": {
            "winhttp": {"enabled": False, "proxy_server": ""},
            "env_proxies": {"vars": {"HTTPS_PROXY": fx["proxy_auth"]}},
            "tun_adapters": {"active_count": 0},
            "network_base": {"default_gateways": [{"alias": "Wi-Fi"}], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False},
        },
        "clients": {
            "active_processes": ["Clash Verge.exe"],
            "subscription_url": fx["sub_url_opaque"],
        },
        "causal": {
            "has_root_cause": True,
            "root_cause": {
                "code": "ORPHAN_PROXY",
                "layer": "Layer 1",
                "title": "孤儿系统代理",
                "explanation": f"读取自 {fx['win_alice']} 且密钥 {fx['openai_key']}",
                "confidence": "high",
                "score": 92,
                "is_primary": True,
            },
            "root_causes": [
                {
                    "code": "ORPHAN_PROXY",
                    "layer": "Layer 1",
                    "title": "孤儿系统代理",
                    "explanation": f"读取自 {fx['win_alice']} 且密钥 {fx['openai_key']}",
                    "confidence": "high",
                    "score": 92,
                    "is_primary": True,
                },
                {
                    "code": "SUB_AUDIT_ALERT",
                    "layer": "Layer 4",
                    "title": "订阅异常",
                    "explanation": f"订阅 {fx['sub_url_1']} 含节点 {fx['vmess_uri']}",
                    "confidence": "medium",
                    "score": 68,
                    "is_primary": False,
                },
            ],
        },
        "issues": [
            {
                "severity": "critical",
                "code": "ORPHAN_PROXY",
                "title": "孤儿代理阻断联网",
                "detail": (
                    f"路径 {fx['win_real']} / {fx['unc_bob']} / {fx['posix_alice']} / {fx['mac_bob']}; "
                    f"Token={fx['github_pat']}, {fx['google_key']}, {fx['bearer']}, {fx['basic']}, {fx['kv_secret']}"
                ),
                "suggestion": f"检查 {fx['sub_url_2']} 与 {fx['sub_url_3']} 或节点 {fx['vless_uri']}",
            },
            {
                "severity": "info",
                "code": "AUDIT_HINT",
                "title": "一般提示",
                "detail": "保留公网诊断目标 https://store.steampowered.com/ 与 https://api.github.com/zen",
            },
        ],
        "endpoints": [
            {
                "id": "steam",
                "name": "Steam Store",
                "category": "game",
                "expected_route": "proxy",
                "effective_route": "direct",
                "route_matches_expectation": False,
                "direct": {"ok": False, "error": "timeout"},
                "proxy": {"ok": False, "error": "dead"},
            },
            {
                "id": "github_dev",
                "name": "GitHub",
                "category": "dev",
                "expected_route": "proxy",
                "effective_route": "direct",
                "route_matches_expectation": False,
                "direct": {"ok": True, "latency_ms": 80.0},
                "proxy": None,
            },
        ],
    }
    return report, fx


class TestReportExport(unittest.TestCase):
    def test_zero_sensitive_leaks_across_all_formats_and_non_mutation(self) -> None:
        raw_report, fx = _make_leaky_report()
        snapshot = copy.deepcopy(raw_report)
        forbidden_tokens = [
            fx["win_alice"],
            fx["unc_bob"],
            fx["posix_alice"],
            fx["mac_bob"],
            "alice",
            "bob_dev",
            fx["openai_key"],
            fx["github_pat"],
            fx["google_key"],
            "demoBearerToken987654321",
            "YWxpY2U6c3VwZXJzZWNyZXQ=",
            "super_pass_99",
            "alice_u",
            "secretSubToken999",
            "secretPathCode123",
            "xyz987abc",
            "opaque-feed-id-991",
            "sub.example.invalid",
            "airport.example.invalid",
            "panel.example.invalid",
            "eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6NDQzfQ==",
            "11111111-2222-3333-4444-555555555555",
            "myVeryPrivateSecret123",
        ]
        if len(fx["home_name"]) >= 2:
            forbidden_tokens.append(f"Users\\{fx['home_name']}")
            forbidden_tokens.append(f"Users/{fx['home_name']}")

        for fmt in EXPORT_FORMATS:
            for quiet in (False, True):
                out = export_report(raw_report, fmt=fmt, quiet=quiet)
                self.assertTrue(out.strip(), f"empty output for {fmt} quiet={quiet}")
                for secret in forbidden_tokens:
                    self.assertNotIn(secret, out, f"leaked {secret!r} in fmt={fmt} quiet={quiet}")
                if not quiet and fmt in ("markdown", "sarif", "json"):
                    self.assertIn("https://store.steampowered.com/", out)
                    self.assertIn("https://api.github.com/zen", out)

        # 确保未原地修改调用方传入字典
        self.assertEqual(raw_report, snapshot)
        # 单独验证 redact_text 对订阅 URL 与公网普通 URL 的边界区分
        self.assertEqual(redact_text("https://store.steampowered.com/app/578080"), "https://store.steampowered.com/app/578080")
        self.assertNotIn("secretSubToken999", redact_text(fx["sub_url_1"]))

    def test_sarif_v210_schema_levels_and_healthy_empty_results(self) -> None:
        raw_report, _ = _make_leaky_report()
        sarif = json.loads(format_sarif_report(raw_report, quiet=False))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0.json", sarif["$schema"])
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "NetCompass")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        results = run["results"]
        self.assertTrue(results)
        for res in results:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertTrue(res["locations"])
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertTrue(uri.startswith("netcompass://"))
        levels_by_id = {r["ruleId"]: r["level"] for r in results}
        self.assertEqual(levels_by_id["ORPHAN_PROXY"], "error")
        self.assertEqual(levels_by_id["AUDIT_HINT"], "note")
        # 未覆盖的端点路由偏离也自动补齐 SARIF warning
        self.assertEqual(levels_by_id["ROUTE_MISMATCH_STEAM"], "warning")
        self.assertEqual(levels_by_id["ROUTE_MISMATCH_GITHUB_DEV"], "warning")

        # quiet=True 精简模式下剥离冗余 properties，但保持 SARIF 2.1.0 合法
        quiet_sarif = json.loads(format_sarif_report(raw_report, quiet=True))
        self.assertNotIn("properties", quiet_sarif["runs"][0]["results"][0])

        # 健康报告无异常时 results 为空
        healthy = {
            "checked_at": "2026-12-11T15:00:00+00:00",
            "overall_status": "healthy",
            "health_score": {"score": 100, "grade": "S"},
            "issues": [],
            "endpoints": [{"id": "steam", "name": "Steam", "route_matches_expectation": True}],
        }
        healthy_sarif = json.loads(format_sarif_report(healthy))
        self.assertEqual(healthy_sarif["runs"][0]["results"], [])

    def test_markdown_quiet_json_and_invalid_format(self) -> None:
        raw_report, _ = _make_leaky_report()
        md_full = format_markdown_report(raw_report, quiet=False)
        self.assertIn("## NetCompass 诊断报告", md_full)
        self.assertIn("主根因收敛", md_full)
        self.assertIn("并发独立根因", md_full)
        self.assertIn("<details><summary>", md_full)

        md_quiet = format_markdown_report(raw_report, quiet=True)
        self.assertLess(len(md_quiet.splitlines()), 10)
        self.assertIn("ORPHAN_PROXY", md_quiet)

        quiet_txt = format_quiet_text(raw_report)
        self.assertIn("[NetCompass CRITICAL]", quiet_txt)
        self.assertIn("42/100", quiet_txt)

        compact_json = json.loads(format_json_report(raw_report, quiet=True))
        self.assertEqual(compact_json["issue_count"], 2)
        self.assertEqual(compact_json["endpoint_summary"]["misrouted"], 2)
        self.assertNotIn("layers", compact_json)

        with self.assertRaises(ValueError):
            export_report(raw_report, fmt="xml")

    def test_cli_export_and_diff_formats_subprocess(self) -> None:
        # 1. --cli --format sarif
        sarif_proc = subprocess.run(
            [sys.executable, "-B", "-W", "error", "app.py", "--cli", "--profile", "generic_dev", "--format", "sarif"],
            cwd=str(IMPL_DIR),
            capture_output=True,
            timeout=35.0,
            check=False,
        )
        self.assertEqual(sarif_proc.returncode, 0, sarif_proc.stderr.decode("utf-8", errors="ignore"))
        sarif_payload = json.loads(sarif_proc.stdout.decode("utf-8"))
        self.assertEqual(sarif_payload["version"], "2.1.0")
        self.assertEqual(sarif_payload["runs"][0]["tool"]["driver"]["name"], "NetCompass")

        # 2. --cli --format markdown --quiet
        md_proc = subprocess.run(
            [sys.executable, "-B", "-W", "error", "app.py", "--cli", "--profile", "generic_dev", "--format", "markdown", "--quiet"],
            cwd=str(IMPL_DIR),
            capture_output=True,
            timeout=35.0,
            check=False,
        )
        self.assertEqual(md_proc.returncode, 0, md_proc.stderr.decode("utf-8", errors="ignore"))
        self.assertIn("NetCompass 摘要", md_proc.stdout.decode("utf-8"))

        # 3. --cli --format json --quiet
        jq_proc = subprocess.run(
            [sys.executable, "-B", "-W", "error", "app.py", "--cli", "--profile", "generic_dev", "--format", "json", "--quiet"],
            cwd=str(IMPL_DIR),
            capture_output=True,
            timeout=35.0,
            check=False,
        )
        self.assertEqual(jq_proc.returncode, 0, jq_proc.stderr.decode("utf-8", errors="ignore"))
        jq_obj = json.loads(jq_proc.stdout.decode("utf-8"))
        self.assertIn("endpoint_summary", jq_obj)
        self.assertIn("issue_count", jq_obj)

        # 4. --json 与 --format 冲突返回退出码 2
        conflict_proc = subprocess.run(
            [sys.executable, "-B", "-W", "error", "app.py", "--cli", "--json", "--format", "markdown"],
            cwd=str(IMPL_DIR),
            capture_output=True,
            timeout=20.0,
            check=False,
        )
        self.assertEqual(conflict_proc.returncode, 2)

        # 5. --diff --format markdown / sarif（全隔离临时文件）
        before_rep, fx = _make_leaky_report()
        after_rep = copy.deepcopy(before_rep)
        after_rep["overall_status"] = "warning"
        after_rep["health_score"]["score"] = 78
        after_rep["issues"].append(
            {"severity": "warning", "code": "NEW_REG", "title": "新退化", "detail": fx["sub_url_1"]}
        )
        with tempfile.TemporaryDirectory() as tmp:
            b_p = Path(tmp) / "before.json"
            a_p = Path(tmp) / "after.json"
            b_p.write_text(json.dumps(before_rep, ensure_ascii=False), encoding="utf-8")
            a_p.write_text(json.dumps(after_rep, ensure_ascii=False), encoding="utf-8")
            diff_md = subprocess.run(
                [sys.executable, "-B", "-W", "error", "app.py", "--diff", str(b_p), str(a_p), "--format", "markdown"],
                cwd=str(IMPL_DIR),
                capture_output=True,
                timeout=25.0,
                check=False,
            )
            self.assertEqual(diff_md.returncode, 0, diff_md.stderr.decode("utf-8", errors="ignore"))
            out_md = diff_md.stdout.decode("utf-8")
            self.assertIn("NetCompass 诊断前后对比", out_md)
            self.assertNotIn("secretSubToken999", out_md)

            diff_sarif_str = export_diff_report(diff_reports(before_rep, after_rep), fmt="sarif")
            diff_sarif = json.loads(diff_sarif_str)
            self.assertEqual(diff_sarif["version"], "2.1.0")
            self.assertTrue(any(r["ruleId"] == "NEW_REG" for r in diff_sarif["runs"][0]["results"]))
            self.assertNotIn("secretSubToken999", diff_sarif_str)

    def test_diff_markdown_full_sections_and_sarif_misrouted_drift(self) -> None:
        raw_report, fx = _make_leaky_report()
        md_en = format_markdown_report(raw_report, quiet=False, lang="en")
        self.assertIn("(read-only redacted export)", md_en)
        self.assertNotIn("（read-only redacted export）", md_en)

        before = copy.deepcopy(raw_report)
        before["endpoints"][1]["expected_route"] = "direct"
        before["endpoints"][1]["effective_route"] = "direct"
        before["endpoints"][1]["route_matches_expectation"] = True
        before["endpoints"][1]["direct"] = {"ok": True, "latency_ms": 40.0, "rounds": 1}

        after = copy.deepcopy(before)
        after["overall_status"] = "warning"
        after["health_score"]["score"] = 68
        after["wininet"]["proxy_server"] = "127.0.0.1:7897"
        after["clients"]["active_processes"] = ["Hiddify.exe"]
        after["issues"] = [
            {"severity": "warning", "code": "WPAD_AUTO_DETECT_ON", "title": "WPAD 开启", "detail": fx["posix_alice"]},
        ]
        after["endpoints"][1]["effective_route"] = "proxy"
        after["endpoints"][1]["route_matches_expectation"] = False
        after["endpoints"][1]["proxy"] = {"ok": True, "latency_ms": 180.0, "rounds": 1}
        after["causal"] = {
            "has_root_cause": True,
            "root_cause": {"code": "WPAD_AUTO_DETECT_ON", "layer": "Layer 3", "title": "WPAD 开启"},
            "root_causes": [{"code": "WPAD_AUTO_DETECT_ON", "layer": "Layer 3", "title": "WPAD 开启"}],
        }

        diff = diff_reports(before, after)
        diff_md_en = export_diff_report(diff, fmt="markdown", quiet=False, lang="en")
        self.assertIn("### Environment & Proxy Changes", diff_md_en)
        self.assertIn("### Root Cause Changes", diff_md_en)
        self.assertIn("### Latency Changes Top-N", diff_md_en)
        self.assertIn("WPAD_AUTO_DETECT_ON", diff_md_en)
        self.assertNotIn("alice", diff_md_en)

        diff_md_zh = export_diff_report(diff, fmt="markdown", quiet=False, lang="zh")
        self.assertIn("### 网络与代理环境变化", diff_md_zh)
        self.assertIn("### 根因变化", diff_md_zh)
        self.assertIn("### 延迟变化 Top-N", diff_md_zh)

        diff_sarif = json.loads(export_diff_report(diff, fmt="sarif", lang="en"))
        rule_ids = [r["ruleId"] for r in diff_sarif["runs"][0]["results"]]
        self.assertIn("ROUTE_MISMATCH_GITHUB_DEV", rule_ids)
        self.assertEqual(rule_ids.count("ROUTE_MISMATCH_GITHUB_DEV"), 1)

    def test_sarif_layer_classification_consistency_zh_and_en(self) -> None:
        sample = {
            "checked_at": "2026-12-12T14:20:00+09:00",
            "overall_status": "critical",
            "health_score": {"score": 40, "grade": "D"},
            "issues": [
                {"severity": "critical", "code": "NETWORK_UNREACHABLE_ALL", "title": "全网不可达", "detail": ""},
                {"severity": "warning", "code": "MTU_BLACKHOLE_RISK", "title": "MTU 黑洞", "detail": ""},
                {"severity": "warning", "code": "UWP_LOOPBACK_BLOCKED", "title": "UWP 回环受阻", "detail": ""},
                {"severity": "critical", "code": "ORPHAN_PROXY", "title": "孤儿代理", "detail": ""},
                {"severity": "critical", "code": "DANGEROUS_BYPASS", "title": "危险白名单", "detail": ""},
                {"severity": "critical", "code": "PROXY_NODE_UNREACHABLE", "title": "节点不可达", "detail": ""},
                {"severity": "warning", "code": "EMPTY_PROXY_GROUP", "title": "空策略组", "detail": ""},
                {"severity": "critical", "code": "SINGBOX_DNS_DETOUR_LOOP", "title": "sing-box DNS 回环", "detail": ""},
            ],
            "endpoints": [],
        }
        sarif_zh = json.loads(format_sarif_report(sample, lang="zh"))
        layers_zh = {r["ruleId"]: r["properties"]["layer"] for r in sarif_zh["runs"][0]["results"]}
        self.assertEqual(layers_zh["NETWORK_UNREACHABLE_ALL"], "Layer 0")
        self.assertEqual(layers_zh["MTU_BLACKHOLE_RISK"], "Layer 0")
        self.assertEqual(layers_zh["UWP_LOOPBACK_BLOCKED"], "Layer 2")
        self.assertEqual(layers_zh["ORPHAN_PROXY"], "Layer 3")
        self.assertEqual(layers_zh["DANGEROUS_BYPASS"], "Layer 3")
        self.assertEqual(layers_zh["PROXY_NODE_UNREACHABLE"], "Layer 4")
        self.assertEqual(layers_zh["EMPTY_PROXY_GROUP"], "Layer 4")
        self.assertEqual(layers_zh["SINGBOX_DNS_DETOUR_LOOP"], "Layer 4")

        sarif_en = json.loads(format_sarif_report(sample, lang="en"))
        layers_en = {r["ruleId"]: r["properties"]["layer"] for r in sarif_en["runs"][0]["results"]}
        self.assertTrue(layers_en["PROXY_NODE_UNREACHABLE"].startswith("Layer 4"))
        self.assertTrue(layers_en["ORPHAN_PROXY"].startswith("Layer 3"))
        self.assertTrue(layers_en["EMPTY_PROXY_GROUP"].startswith("Layer 4"))

    def test_markdown_unprobed_direct_and_diff_en_endpoint_sarif_layer5(self) -> None:
        rep = {
            "checked_at": "2026-12-12T15:00:00+09:00",
            "overall_status": "warning",
            "health_score": {"score": 82, "grade": "A"},
            "issues": [],
            "endpoints": [
                {
                    "id": "claude",
                    "name": "Claude",
                    "host": "api.anthropic.com",
                    "category": "ai",
                    "expected_route": "proxy",
                    "effective_route": "proxy",
                    "route_matches_expectation": True,
                    "direct": None,
                    "proxy": {"ok": True, "latency_ms": 120.0},
                },
                {
                    "id": "steam",
                    "name": "Steam",
                    "host": "store.steampowered.com",
                    "category": "game",
                    "expected_route": "proxy",
                    "effective_route": "direct",
                    "route_matches_expectation": False,
                    "direct": {"ok": False, "error": "timeout"},
                    "proxy": None,
                },
            ],
        }
        md = format_markdown_report(rep, lang="en")
        self.assertIn("| Claude | ai | proxy | proxy | YES | - | OK |", md)
        sarif_rep = json.loads(format_sarif_report(rep, lang="en"))
        by_id = {r["ruleId"]: r for r in sarif_rep["runs"][0]["results"]}
        self.assertEqual(by_id["ROUTE_MISMATCH_STEAM"]["properties"]["layer"], "Layer 5")

        after = copy.deepcopy(rep)
        after["endpoints"][0]["proxy"] = {"ok": False, "error": "tls timeout"}
        after["endpoints"][1]["effective_route"] = "proxy"
        after["endpoints"][1]["route_matches_expectation"] = True
        after["endpoints"][1]["proxy"] = {"ok": True, "latency_ms": 110.0}
        diff = diff_reports(rep, after)
        diff_md_en = export_diff_report(diff, fmt="markdown", lang="en")
        self.assertIn("primary channel proxy failed: tls timeout", diff_md_en)
        self.assertNotIn("主通道", diff_md_en)
        diff_sarif_en = json.loads(export_diff_report(diff, fmt="sarif", lang="en"))
        s_by_id = {r["ruleId"]: r for r in diff_sarif_en["runs"][0]["results"]}
        self.assertEqual(s_by_id["ENDPOINT_FAIL_CLAUDE"]["properties"]["layer"], "Layer 5")
        self.assertIn("primary channel proxy failed: tls timeout", s_by_id["ENDPOINT_FAIL_CLAUDE"]["message"]["text"])
        self.assertNotIn("主通道", s_by_id["ENDPOINT_FAIL_CLAUDE"]["message"]["text"])

    def test_extended_diagnostic_layers_in_markdown_and_ai_doctor_exports(self) -> None:
        from ai_doctor import format_dual_export_report, format_github_issue_markdown, format_plain_share_card

        home_name = Path.home().name
        rep = {
            "checked_at": "2026-12-14T22:20:00+09:00",
            "overall_status": "warning",
            "overall_label": "存在分流漂移或待优化项",
            "health_score": {"score": 74, "grade": "B", "verdict": "存在扩展环境告警"},
            "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "port_alive": True, "auto_detect": False},
            "layers": {
                "network_base": {"ok": True, "default_gateways": [{"alias": "WLAN"}], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False},
                "winhttp": {"enabled": False, "proxy_server": ""},
                "env_proxies": {"vars": {}, "dead_vars": []},
                "tun_adapters": {"active_count": 0},
                "hosts": {"conflicts": []},
                "dev_env_audit": {
                    "checked_tools": ["uv", "pip"],
                    "has_issues": True,
                    "findings": [{"title": f"pip 死代理 C:\\Users\\{home_name}\\pip.ini"}],
                    "summary": "死代理(1项)",
                },
                "enterprise_net": {
                    "ca_conflict": {"enterprise_vendors": ["Zscaler"]},
                    "vpn_tunnels": {"active_vpn_families": ["WireGuard"]},
                    "uwp_firewall": {"uwp_loopback_blocked": True, "firewall": {"has_blocking_risk": True}},
                    "portal_bypass": {"detected": False},
                },
                "advanced_udp_mtu": {"summary": "PMTU黑洞风险 · STUN语音 阻断"},
            },
            "clients": {"active_processes": ["ShadowsocksR.exe"]},
            "issues": [{"severity": "warning", "code": "UDP_QUIC_BLOCKED", "title": "UDP/QUIC 受阻"}],
            "endpoints": [],
        }

        md_zh = format_markdown_report(rep, lang="zh")
        self.assertIn("扩展诊断层", md_zh)
        self.assertIn("VPN=WireGuard", md_zh)
        self.assertIn("Zscaler", md_zh)
        self.assertIn("PMTU黑洞风险", md_zh)
        if len(home_name) >= 2:
            self.assertNotIn(f"Users\\{home_name}", md_zh)

        md_en = format_markdown_report(rep, lang="en")
        self.assertIn("Extended Layers", md_en)
        self.assertIn("DevTools=1 findings", md_en)
        self.assertIn("Firewall=blocking", md_en)
        self.assertIn("UWP_Loopback=blocked", md_en)

        share = format_plain_share_card(rep)
        self.assertIn("74/100 (B)", share)
        self.assertIn("Zscaler", share)
        self.assertIn("WireGuard", share)

        issue_md = format_github_issue_markdown(rep)
        self.assertIn("74/100 (B)", issue_md)
        self.assertIn("扩展环境诊断", issue_md)
        self.assertIn("Zscaler", issue_md)

        dual_txt = format_dual_export_report(rep)
        self.assertIn("Layer 0 (Gateway/DNS)", dual_txt)
        self.assertIn("Extended (Dev/Ent/UDP)", dual_txt)
        self.assertIn("WireGuard", dual_txt)
        if len(home_name) >= 2:
            self.assertNotIn(f"Users\\{home_name}", dual_txt)

    def test_python311_fstring_ast_compatibility_across_repo(self) -> None:
        """守卫全仓源码禁用 PEP 701（Python 3.12+ 专属）f-string 表达式反斜杠与同引号嵌套。"""
        import ast

        for py_path in sorted(IMPL_DIR.rglob("*.py")):
            if any(part in {"__pycache__", ".git", "backups", "data"} for part in py_path.parts):
                continue
            src = py_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py_path))
            if sys.version_info < (3, 12):
                continue  # Python 3.11 本身在 ast.parse 阶段已拦截 PEP 701 写法，无需受其 FormattedValue 源码跨度偏移误伤
            for node in ast.walk(tree):
                if not isinstance(node, ast.JoinedStr):
                    continue
                seg = ast.get_source_segment(src, node) or ""
                for val in node.values:
                    if not isinstance(val, ast.FormattedValue):
                        continue
                    esrc = ast.get_source_segment(src, val.value) or ""
                    self.assertNotIn("\\", esrc, f"{py_path.name}:{val.lineno} f-string expr contains backslash: {seg}")


if __name__ == "__main__":
    unittest.main()
