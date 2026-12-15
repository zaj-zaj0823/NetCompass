"""诊断报告前后对比与漂移分析引擎单测（T12，全隔离临时目录与 CLI/MCP 集成验证）。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from mcp_server import handle_mcp_message
from report_diff import diff_report_files, diff_reports, format_diff_text, load_report_json


def _make_sample_report(
    *,
    checked_at: str,
    status: str,
    score: int,
    issues: list[dict],
    endpoints: list[dict],
    root_causes: list[dict] | None = None,
    proxy_enable: int = 1,
    proxy_server: str = "127.0.0.1:7890",
    gateway_alias: str = "Wi-Fi",
    dns: list[str] | None = None,
) -> dict:
    return {
        "checked_at": checked_at,
        "overall_status": status,
        "overall_label": status,
        "health_score": {"score": score, "grade": "A" if score >= 80 else "C"},
        "wininet": {"proxy_enable": proxy_enable, "proxy_server": proxy_server, "port_alive": True},
        "layers": {
            "network_base": {
                "default_gateways": [{"alias": gateway_alias, "next_hop": "192.168.1.1"}],
                "dns_servers": dns or ["223.5.5.5"],
                "has_ipv6_gateway": False,
            },
            "tun_adapters": {"active_count": 0},
        },
        "clients": {"active_processes": ["Clash Verge.exe"]},
        "issues": issues,
        "endpoints": endpoints,
        "causal": {
            "has_root_cause": bool(root_causes),
            "root_cause": root_causes[0] if root_causes else None,
            "root_causes": root_causes or [],
        },
    }


class TestReportDiff(unittest.TestCase):
    def test_before_after_recovery_multi_instance_and_escalation(self) -> None:
        before = _make_sample_report(
            checked_at="2026-12-11T01:00:00Z",
            status="critical",
            score=48,
            issues=[
                {"code": "ORPHAN_PROXY", "severity": "critical", "title": "孤儿系统代理", "detail": r"C:\Users\alice\proxy.log"},
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "Clash A 漂移", "detail": "a"},
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "Clash B 漂移", "detail": "b"},
                {"code": "ENDPOINT_UNSTABLE", "severity": "warning", "title": "线路波动", "detail": "jitter"},
            ],
            endpoints=[
                {
                    "id": "steam",
                    "name": "Steam Store",
                    "host": "store.steampowered.com",
                    "category": "game",
                    "expected_route": "proxy",
                    "effective_route": "direct",
                    "route_matches_expectation": False,
                    "matched_override": "steampowered.com",
                    "direct": {"ok": False, "error": "timeout"},
                    "proxy": {"ok": True, "latency_ms": 210.0},
                },
            ],
            root_causes=[
                {"code": "ORPHAN_PROXY", "title": "孤儿系统代理", "layer": "Layer 3"},
                {"code": "CLIENT_CONFIG_DRIFT", "title": "Clash A 漂移", "layer": "Layer 4"},
            ],
        )
        after = _make_sample_report(
            checked_at="2026-12-11T01:05:00Z",
            status="warning",
            score=76,
            issues=[
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "Clash B 漂移", "detail": "b"},
                {"code": "ENDPOINT_UNSTABLE", "severity": "critical", "title": "线路波动", "detail": "high loss"},
            ],
            endpoints=[
                {
                    "id": "steam",
                    "name": "Steam Store",
                    "host": "store.steampowered.com",
                    "category": "game",
                    "expected_route": "proxy",
                    "effective_route": "proxy",
                    "route_matches_expectation": True,
                    "matched_override": None,
                    "direct": {"ok": False, "error": "timeout"},
                    "proxy": {"ok": True, "latency_ms": 140.0},
                },
            ],
            root_causes=[
                {"code": "CLIENT_CONFIG_DRIFT", "title": "Clash B 漂移", "layer": "Layer 4"},
            ],
        )
        diff = diff_reports(before, after)
        self.assertEqual(diff["summary"]["health_score_delta"], 28.0)
        rec_codes = [x["code"] for x in diff["recovered"]]
        self.assertIn("ORPHAN_PROXY", rec_codes)
        self.assertIn("CLIENT_CONFIG_DRIFT", rec_codes)
        self.assertIn("ENDPOINT_OK_STEAM", rec_codes)
        # Clash A 恢复、Clash B 保留，精确 title 配对不错位
        self.assertEqual([x["title"] for x in diff["persistent_issues"] if x["code"] == "CLIENT_CONFIG_DRIFT"], ["Clash B 漂移"])
        # ENDPOINT_UNSTABLE 从 warning 升级为 critical，必须被退化捕获
        self.assertTrue(any(r["kind"] == "severity_escalated" and r["code"] == "ENDPOINT_UNSTABLE" for r in diff["regressions"]))
        self.assertEqual(diff["route_drifts"][0]["drift_type"], "aligned")
        self.assertIn("ORPHAN_PROXY", [r["code"] for r in diff["root_cause_changes"]["resolved"]])
        # 用户名路径脱敏
        dumped = json.dumps(diff, ensure_ascii=False)
        self.assertNotIn("alice", dumped)

    def test_cross_network_latency_top_n_and_endpoint_regression(self) -> None:
        before = _make_sample_report(
            checked_at="2026-12-11T02:00:00Z",
            status="healthy",
            score=96,
            gateway_alias="Wi-Fi",
            dns=["223.5.5.5"],
            proxy_server="http://user:secretpass@127.0.0.1:7890",
            issues=[],
            endpoints=[
                {"id": "a", "name": "EpA", "host": "a.example", "expected_route": "direct", "effective_route": "direct", "route_matches_expectation": True, "direct": {"ok": True, "latency_ms": 50.0}},
                {"id": "b", "name": "EpB", "host": "b.example", "expected_route": "proxy", "effective_route": "proxy", "route_matches_expectation": True, "proxy": {"ok": True, "rounds": 3, "avg_ms": 120.0}},
                {"id": "c", "name": "EpC", "host": "c.example", "expected_route": "proxy", "effective_route": "proxy", "route_matches_expectation": True, "proxy": {"ok": True, "latency_ms": 80.0}},
                {"id": "d", "name": "EpD", "host": "d.example", "expected_route": "direct", "effective_route": "direct", "route_matches_expectation": True, "direct": {"ok": True, "latency_ms": 30.0}},
            ],
        )
        after = _make_sample_report(
            checked_at="2026-12-11T02:10:00Z",
            status="warning",
            score=72,
            gateway_alias="Ethernet",
            dns=["10.0.0.1"],
            proxy_server="127.0.0.1:7897",
            issues=[{"code": "CAPTIVE_PORTAL_DETECTED", "severity": "warning", "title": "认证门户", "detail": "sk-" + "testsecretkey1234567890"}],
            endpoints=[
                {"id": "a", "name": "EpA", "host": "a.example", "expected_route": "direct", "effective_route": "direct", "route_matches_expectation": True, "direct": {"ok": True, "latency_ms": 65.0}},
                {"id": "b", "name": "EpB", "host": "b.example", "expected_route": "proxy", "effective_route": "proxy", "route_matches_expectation": True, "proxy": {"ok": True, "rounds": 3, "avg_ms": 320.0}},
                {"id": "c", "name": "EpC", "host": "c.example", "expected_route": "proxy", "effective_route": "direct", "route_matches_expectation": False, "direct": {"ok": False, "error": "blocked"}},
                {"id": "e", "name": "EpE", "host": "e.example", "expected_route": "direct", "effective_route": "direct", "route_matches_expectation": True, "direct": {"ok": True, "latency_ms": 20.0}},
            ],
        )
        diff = diff_reports(before, after, top_n=1)
        self.assertEqual(diff["verdict"], "degraded")
        self.assertEqual(len(diff["latency_changes_top_n"]), 1)
        self.assertEqual(diff["latency_changes_top_n"][0]["endpoint_id"], "b")
        self.assertEqual(diff["latency_changes_top_n"][0]["delta_ms"], 200.0)
        self.assertEqual(diff["latency_changes_top_n"][0]["direction"], "slower")
        self.assertEqual(diff["route_drifts"][0]["drift_type"], "misrouted")
        self.assertTrue(any(r["kind"] == "endpoint" and r["code"] == "ENDPOINT_FAIL_C" for r in diff["regressions"]))
        self.assertEqual([x["endpoint_id"] for x in diff["endpoint_inventory_changes"]["added"]], ["e"])
        self.assertEqual([x["endpoint_id"] for x in diff["endpoint_inventory_changes"]["removed"]], ["d"])
        shift_fields = {s["field"] for s in diff["environment_shifts"]}
        self.assertIn("network_base.default_gateways", shift_fields)
        self.assertIn("wininet.proxy_server", shift_fields)
        txt = format_diff_text(diff)
        self.assertIn("EpB", txt)
        self.assertNotIn("secretpass", txt)
        self.assertNotIn("sk-testsecretkey", txt)

    def test_full_chain_redaction_for_posix_nodes_subscriptions_and_kv_secrets(self) -> None:
        before = _make_sample_report(
            checked_at="2026-12-11T04:00:00Z",
            status="warning",
            score=70,
            issues=[{
                "code": "ORPHAN_PROXY",
                "severity": "warning",
                "title": "旧问题",
                "detail": r"from /home/alice/.config/clash/config.yaml and \\fileserver\Users\bob_dev\log.txt",
            }],
            endpoints=[],
        )
        after = _make_sample_report(
            checked_at="2026-12-11T04:05:00Z",
            status="critical",
            score=45,
            issues=[{
                "code": "DEV_ENV_PROXY_CONFLICT",
                "severity": "critical",
                "title": "新问题",
                "detail": "mac=/Users/bob_dev/.npmrc node=vmess://eyJhZGQiOiIxLjIuMy40In0= sub=https://sub.example.invalid/api/v1/client/subscribe?token=secretSub999 clash_secret: TopSecretCtrl999",
            }],
            endpoints=[],
        )
        after["clients"]["subscription_url"] = "https://private.example.invalid/opaque-feed-991"
        diff = diff_reports(before, after)
        dumped = json.dumps(diff, ensure_ascii=False)
        txt_zh = format_diff_text(diff, lang="zh")
        txt_en = format_diff_text(diff, lang="en")
        for out in (dumped, txt_zh, txt_en):
            for secret in ("alice", "bob_dev", "eyJhZGQiOiIxLjIuMy40In0=", "secretSub999", "TopSecretCtrl999"):
                self.assertNotIn(secret, out)

    def test_file_loading_bounds_cli_diff_and_mcp_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            b_file = td / "before.json"
            a_file = td / "after.json"
            bad_file = td / "bad.json"
            list_file = td / "arr.json"

            b_rep = _make_sample_report(
                checked_at="2026-12-11T03:00:00Z",
                status="warning",
                score=78,
                issues=[{"code": "WPAD_AUTO_DETECT_ON", "severity": "warning", "title": "WPAD 开启", "detail": "on"}],
                endpoints=[],
            )
            a_rep = _make_sample_report(
                checked_at="2026-12-11T03:02:00Z",
                status="healthy",
                score=98,
                issues=[],
                endpoints=[],
            )
            # 验证 BOM + export.json / {"report": ...} 包装兼容
            b_file.write_bytes(b"\xef\xbb\xbf" + json.dumps({"report": b_rep}, ensure_ascii=False).encode("utf-8"))
            a_file.write_text(json.dumps({"plain_summary": {"grade": "S"}, **a_rep}, ensure_ascii=False), encoding="utf-8")
            bad_file.write_text("{not-json", encoding="utf-8")
            list_file.write_text("[1, 2]", encoding="utf-8")

            with self.assertRaises(ValueError):
                load_report_json(td / "missing.json")
            with self.assertRaises(ValueError):
                load_report_json(bad_file)
            with self.assertRaises(ValueError):
                load_report_json(list_file)
            with self.assertRaises(ValueError):
                load_report_json(a_file, max_bytes=10)

            res = diff_report_files(b_file, a_file)
            self.assertEqual(res["verdict"], "improved")

            # CLI --diff --json --exit-code（恢复场景退出码 0；严重退化场景退出码 2）
            cli_ok = subprocess.run(
                [sys.executable, "-B", "-W", "error", "app.py", "--diff", str(b_file), str(a_file), "--json", "--exit-code"],
                cwd=str(IMPL_DIR),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15.0,
                check=False,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
            self.assertEqual(json.loads(cli_ok.stdout)["verdict"], "improved")

            crit_file = td / "crit.json"
            crit_file.write_text(
                json.dumps(
                    _make_sample_report(
                        checked_at="2026-12-11T03:05:00Z",
                        status="critical",
                        score=30,
                        issues=[{"code": "ORPHAN_PROXY", "severity": "critical", "title": "死端口", "detail": "dead"}],
                        endpoints=[],
                    ),
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cli_crit = subprocess.run(
                [sys.executable, "-B", "-W", "error", "app.py", "--diff", str(a_file), str(crit_file), "--exit-code"],
                cwd=str(IMPL_DIR),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15.0,
                check=False,
            )
            self.assertEqual(cli_crit.returncode, 2)
            self.assertIn("ORPHAN_PROXY", cli_crit.stdout)

            # MCP diff_diagnostic_reports 支持文件与内联对象及边界校验
            mcp_file = handle_mcp_message({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {"name": "diff_diagnostic_reports", "arguments": {"before_path": str(b_file), "after_path": str(a_file)}},
            })
            self.assertFalse(mcp_file["result"]["isError"])
            self.assertEqual(json.loads(mcp_file["result"]["content"][0]["text"])["verdict"], "improved")

            mcp_bad = handle_mcp_message({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {"name": "diff_diagnostic_reports", "arguments": {"before_report": b_rep, "after_report": a_rep, "top_n": True}},
            })
            self.assertTrue(mcp_bad["result"]["isError"])

    def test_score_drop_verdict_symmetry_and_empty_host_endpoint_detail(self) -> None:
        b = _make_sample_report(
            checked_at="2026-12-12T10:00:00Z",
            status="healthy",
            score=98,
            issues=[],
            endpoints=[{"id": "ep1", "name": "CustomEndpoint", "host": "", "expected_route": "direct", "effective_route": "direct", "route_matches_expectation": True, "direct": {"ok": False, "error": "refused"}}],
        )
        a = _make_sample_report(
            checked_at="2026-12-12T10:05:00Z",
            status="healthy",
            score=82,
            issues=[],
            endpoints=[{"id": "ep1", "name": "CustomEndpoint", "host": "", "expected_route": "direct", "effective_route": "direct", "route_matches_expectation": True, "direct": {"ok": True, "latency_ms": 40.0}}],
        )
        b_no_ep = _make_sample_report(checked_at="2026-12-12T10:00:00Z", status="healthy", score=98, issues=[], endpoints=[])
        a_no_ep = _make_sample_report(checked_at="2026-12-12T10:05:00Z", status="healthy", score=82, issues=[], endpoints=[])
        self.assertEqual(diff_reports(b_no_ep, a_no_ep)["verdict"], "degraded")
        rec_diff = diff_reports(b, a)
        self.assertEqual(rec_diff["recovered"][0]["detail"], "CustomEndpoint 主通道 direct 已恢复连通")
        from i18n_cli import localize_diff
        loc = localize_diff(rec_diff, "en")
        self.assertEqual(loc["recovered"][0]["detail"], "CustomEndpoint primary channel direct recovered")


if __name__ == "__main__":
    unittest.main()
