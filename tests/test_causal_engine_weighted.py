"""多根因并发加权推理引擎属性与组合单测（T11，纯内存边界与排列不变性验证）。"""

from __future__ import annotations

import itertools
import sys
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from ai_doctor import format_github_issue_markdown
from causal_engine import analyze_causal_chain


class TestCausalEngineWeighted(unittest.TestCase):
    def test_concurrent_multi_root_cause_ranking_and_greedy_cover(self) -> None:
        # 典型并发组合：企业 CA 冲突 + 校园网认证门户 + 客户端端口漂移 + 下游衍生告警
        issues = [
            {"code": "MISSING_BYPASS", "severity": "warning", "title": "缺直连白名单", "detail": "*.cn"},
            {"code": "ENTERPRISE_CA_CONFLICT", "severity": "warning", "title": "企业 SSL 审查根证书冲突", "detail": "zscaler"},
            {"code": "ENDPOINT_UNSTABLE", "severity": "warning", "title": "Steam 端点丢包", "detail": "flaky"},
            {"code": "PROXY_PORT_MISMATCH", "severity": "critical", "title": "系统代理端口漂移 (7890->7897)", "detail": "mismatch"},
            {"code": "CAPTIVE_PORTAL_DETECTED", "severity": "critical", "title": "校园网认证门户拦截", "detail": "portal"},
        ]
        res = analyze_causal_chain({"issues": issues})
        self.assertTrue(res["has_root_cause"])
        self.assertEqual(res["root_cause"]["code"], "CAPTIVE_PORTAL_DETECTED")
        self.assertTrue(res["root_cause"]["is_primary"])
        self.assertEqual(res["root_cause"]["confidence"], "high")

        # 3 个独立并发根因按加权分降序并存；MISSING_BYPASS 已被 #2 PROXY_PORT_MISMATCH 解释，不再冗余上榜
        codes = [r["code"] for r in res["root_causes"]]
        self.assertEqual(codes, ["CAPTIVE_PORTAL_DETECTED", "PROXY_PORT_MISMATCH", "ENTERPRISE_CA_CONFLICT"])
        self.assertEqual(res["concurrent_count"], 3)
        scores = [r["score"] for r in res["root_causes"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertFalse(res["root_causes"][1]["is_primary"])
        self.assertFalse(res["root_causes"][2]["is_primary"])
        self.assertIn("并发独立根因", res["summary_text"])

    def test_confidence_tiers_and_endpoint_corroboration(self) -> None:
        # 1. 空告警向后兼容字段
        empty = analyze_causal_chain({"issues": []})
        self.assertFalse(empty["has_root_cause"])
        self.assertEqual(empty["root_causes"], [])
        self.assertEqual(empty["concurrent_count"], 0)

        # 2. 单一 warning 根因 -> medium 置信度
        warn_only = analyze_causal_chain({
            "issues": [{"code": "WPAD_AUTO_DETECT_ON", "severity": "warning", "title": "WPAD 开启", "detail": "wpad"}]
        })
        self.assertEqual(warn_only["root_cause"]["confidence"], "medium")
        self.assertEqual(warn_only["concurrent_count"], 1)

        # 3. 未知应用层 info 症状回退 -> low 置信度
        fallback = analyze_causal_chain({
            "issues": [{"code": "ROUTE_MISMATCH_CUSTOM", "severity": "info", "title": "自定义应用分流偏离", "detail": "custom"}]
        })
        self.assertEqual(fallback["root_cause"]["confidence"], "low")
        self.assertIn("Layer 5", fallback["root_cause"]["layer"])
        self.assertTrue(fallback["root_cause"]["evidence_factors"])

        # 4. 端点实测异常佐证应提高评分且严格封顶 100.0
        base_rep = {"issues": [{"code": "ORPHAN_PROXY", "severity": "critical", "title": "孤儿代理", "detail": "dead"}]}
        corr_rep = {
            **base_rep,
            "endpoints": [
                {"route_matches_expectation": False, "proxy": {"ok": False}, "direct": {"ok": True}},
                {"route_matches_expectation": False, "proxy": {"ok": False}, "direct": {"ok": False}},
            ],
        }
        s_base = analyze_causal_chain(base_rep)["root_cause"]["score"]
        s_corr = analyze_causal_chain(corr_rep)["root_cause"]["score"]
        self.assertGreater(s_corr, s_base)
        self.assertLessEqual(s_corr, 100.0)

    def test_permutation_invariance_and_duplicate_titles(self) -> None:
        base_items = [
            {"code": "DEAD_ENV_PROXY", "severity": "critical", "title": "死环境变量代理", "detail": "HTTP_PROXY"},
            {"code": "ENTERPRISE_CA_CONFLICT", "severity": "warning", "title": "企业根证书冲突", "detail": "ca"},
            {"code": "MTU_BLACKHOLE_RISK", "severity": "warning", "title": "MTU 黑洞", "detail": "df"},
            {"code": "UDP_QUIC_BLOCKED", "severity": "warning", "title": "UDP 受阻", "detail": "udp"},
        ]
        ref = analyze_causal_chain({"issues": base_items})
        ref_order = [r["code"] for r in ref["root_causes"]]
        ref_scores = [r["score"] for r in ref["root_causes"]]

        for perm in itertools.permutations(base_items):
            cur = analyze_causal_chain({"issues": list(perm)})
            self.assertEqual(cur["root_cause"]["code"], ref["root_cause"]["code"])
            self.assertEqual([r["code"] for r in cur["root_causes"]], ref_order)
            self.assertEqual([r["score"] for r in cur["root_causes"]], ref_scores)

        # 同 code 不同 title 保留多份漂移记录；完全重复的同 code+title 去重不膨胀
        dup_titles = analyze_causal_chain({
            "issues": [
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "Clash A 漂移", "detail": "a"},
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "Clash B 漂移", "detail": "b"},
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "Clash B 漂移", "detail": "b"},
            ]
        })
        self.assertEqual(dup_titles["concurrent_count"], 2)
        self.assertEqual([r["title"] for r in dup_titles["root_causes"]], ["Clash A 漂移", "Clash B 漂移"])

    def test_markdown_export_includes_concurrent_roots(self) -> None:
        rep = {
            "checked_at": "2026-12-11T04:00:00Z",
            "overall_status": "critical",
            "overall_label": "存在并发故障",
            "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "port_alive": False, "auto_detect": 0},
            "layers": {"network_base": {"default_gateways": [{"alias": "Wi-Fi"}], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False}},
            "clients": {"active_processes": ["Clash Verge.exe"]},
            "issues": [
                {"code": "CAPTIVE_PORTAL_DETECTED", "severity": "critical", "title": "校园网认证门户", "detail": "302"},
                {"code": "ENTERPRISE_CA_CONFLICT", "severity": "warning", "title": "企业证书冲突", "detail": r"C:\Users\alice\corp.pem"},
            ],
            "endpoints": [],
        }
        rep["causal"] = analyze_causal_chain(rep)
        md = format_github_issue_markdown(rep)
        self.assertIn("置信度:", md)
        self.assertIn("并发独立根因", md)
        self.assertIn("ENTERPRISE_CA_CONFLICT", md)
        self.assertNotIn("alice", md)


if __name__ == "__main__":
    unittest.main()
