"""CLI 与多格式导出双语支持单测（T15：zh/en 切换、根因全覆盖、cp1252 编码安全与 CLI 子进程）。"""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from causal_engine import ROOT_CAUSE_PRIORITY, analyze_causal_chain
from i18n_cli import (
    SUPPORTED_LANGS,
    format_cli_report_text,
    localize_diff,
    localize_report,
    normalize_lang,
    safe_console_text,
    safe_print,
)
from report_diff import diff_reports, format_diff_text
from report_export import EXPORT_FORMATS, export_diff_report, export_report
from sub_audit_rules import audit_singbox_json


def _sample_report() -> dict:
    issues = [
        {
            "severity": "critical",
            "code": "ORPHAN_PROXY",
            "title": "孤儿系统代理",
            "detail": r"WinINet points to 127.0.0.1:7890 (from C:\Users\alice\proxy.yaml)",
            "suggestion": "Clear orphan proxy or start client",
        },
        {
            "severity": "warning",
            "code": "WPAD_AUTO_DETECT_ON",
            "title": "WPAD 开启",
            "detail": "AutoDetect=1",
            "suggestion": "Disable WPAD",
        },
        {
            "severity": "warning",
            "code": "ENTERPRISE_CA_CONFLICT",
            "title": "企业证书冲突",
            "detail": "SSL_CERT_FILE conflict",
        },
    ]
    report = {
        "checked_at": "2026-12-11T17:10:00+00:00",
        "overall_status": "critical",
        "overall_label": "存在断网/死端口/误伤高危故障",
        "selected_apps": [{"id": "steam", "name": "Steam"}, {"id": "github_dev", "name": "GitHub"}],
        "health_score": {
            "score": 45,
            "grade": "D",
            "verdict": "高危断网风险，请按主根因优先处理",
            "dimensions": {"system_stack": 40, "routing_accuracy": 50, "link_quality": 60, "dev_env": 30},
        },
        "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "port_alive": False, "orphan_proxy": True, "auto_detect": True},
        "layers": {
            "winhttp": {"enabled": False, "proxy_server": ""},
            "env_proxies": {"vars": {"HTTPS_PROXY": "http://127.0.0.1:7890"}},
            "tun_adapters": {"active_count": 0},
            "hosts": {"conflicts": []},
            "network_base": {"default_gateways": [{"alias": "Wi-Fi"}], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False},
        },
        "clients": {"active_processes": [], "discovered_proxy_ports": [{"address": "127.0.0.1:7897", "hint": "mihomo"}]},
        "issues": issues,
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
                "dns": {"doh": {"checked": True, "mismatch": True}},
            },
            {
                "id": "bilibili",
                "name": "Bilibili",
                "category": "cn_video",
                "expected_route": "direct",
                "effective_route": "direct",
                "route_matches_expectation": True,
                "direct": {"ok": True, "latency_ms": 22.4, "rounds": 1},
                "proxy": None,
            },
        ],
    }
    report["causal"] = analyze_causal_chain(report)
    return report


class TestI18nCli(unittest.TestCase):
    def test_normalize_lang_and_root_cause_coverage(self) -> None:
        self.assertEqual(SUPPORTED_LANGS, ("zh", "en"))
        self.assertEqual(normalize_lang(None), "zh")
        self.assertEqual(normalize_lang(""), "zh")
        self.assertEqual(normalize_lang("zh-CN"), "zh")
        self.assertEqual(normalize_lang("EN"), "en")
        self.assertEqual(normalize_lang("en_US"), "en")
        with self.assertRaises(ValueError):
            normalize_lang("fr")

        raw = _sample_report()
        snap = copy.deepcopy(raw)
        self.assertIs(localize_report(raw, "zh"), raw)
        en_rep = localize_report(raw, "en")
        self.assertEqual(raw, snap)
        self.assertIn("Critical connectivity", en_rep["overall_label"])
        self.assertIn("High disconnection risk", en_rep["health_score"]["verdict"])
        self.assertIn("Orphan system proxy enabled", en_rep["causal"]["root_cause"]["title"])
        self.assertIn("concurrent root causes", en_rep["causal"]["summary_text"])

        # 验证 causal_engine 全部 32 条根因码均有英文映射且无残余非 ASCII 字符
        for code, _layer, _fix, _exp, _why in ROOT_CAUSE_PRIORITY:
            probe_rep = {
                "overall_status": "warning",
                "overall_label": "存在分流漂移或待优化项",
                "issues": [{"severity": "warning", "code": code, "title": "中文标题", "detail": "detail"}],
                "endpoints": [],
            }
            probe_rep["causal"] = analyze_causal_chain(probe_rep)
            loc = localize_report(probe_rep, "en")
            rc = loc["causal"]["root_cause"]
            self.assertTrue(rc["title"].isascii(), f"non-ASCII title for {code}: {rc['title']}")
            self.assertTrue(rc["layer"].isascii(), f"non-ASCII layer for {code}: {rc['layer']}")
            self.assertTrue(rc["explanation"].isascii(), f"non-ASCII explanation for {code}: {rc['explanation']}")

    def test_cp1252_safe_console_and_bilingual_exports(self) -> None:
        raw = _sample_report()
        zh_cli = format_cli_report_text(raw, lang="zh")
        en_cli = format_cli_report_text(raw, lang="en")
        self.assertIn("NetCompass 五层网络体检报告", zh_cli)
        self.assertIn("NetCompass 5-Layer Network Diagnostics", en_cli)
        self.assertIn("Primary Root Cause", en_cli)
        self.assertIn("Issues Detected", en_cli)
        self.assertIn("App Routing & Connectivity Probes", en_cli)
        self.assertNotIn("健康评分", en_cli)
        self.assertNotIn("孤儿系统代理", en_cli)
        self.assertNotIn("alice", zh_cli)
        self.assertNotIn("alice", en_cli)

        # cp1252 TextIOWrapper 下打印中文或英文均不抛出 UnicodeEncodeError
        buf = io.BytesIO()
        cp_stream = io.TextIOWrapper(buf, encoding="cp1252", errors="strict")
        safe_print(zh_cli, file=cp_stream)
        safe_print(en_cli, file=cp_stream)
        cp_stream.flush()
        self.assertTrue(safe_console_text(en_cli, cp_stream))

        # 导出全格式英文模式（含敏感路径脱敏校验）
        for fmt in EXPORT_FORMATS:
            for quiet in (False, True):
                out = export_report(raw, fmt=fmt, quiet=quiet, lang="en")
                self.assertTrue(out.strip())
                self.assertNotIn("alice", out)
        md_en = export_report(raw, fmt="markdown", quiet=False, lang="en")
        self.assertIn("## NetCompass Diagnostic Report", md_en)
        self.assertIn("### Issues Detected", md_en)
        self.assertIn("| App | Category | Expected | Actual | Match | Direct | Proxy |", md_en)
        sarif_en = json.loads(export_report(raw, fmt="sarif", quiet=False, lang="en"))
        self.assertEqual(sarif_en["runs"][0]["properties"]["lang"], "en")
        self.assertTrue(any(r["ruleId"] == "ORPHAN_PROXY" for r in sarif_en["runs"][0]["results"]))
        with self.assertRaises(ValueError):
            export_report(raw, fmt="markdown", lang="de")

    def test_bilingual_diff_localization_and_exports(self) -> None:
        before = _sample_report()
        after = copy.deepcopy(before)
        after["overall_status"] = "healthy"
        after["overall_label"] = "系统网络栈与已选 App 分流健康"
        after["health_score"]["score"] = 96
        after["issues"] = []
        after["endpoints"][0]["effective_route"] = "proxy"
        after["endpoints"][0]["route_matches_expectation"] = True
        after["endpoints"][0]["proxy"] = {"ok": True, "latency_ms": 95.0, "rounds": 1}
        after["causal"] = analyze_causal_chain(after)

        diff = diff_reports(before, after)
        en_diff = localize_diff(diff, "en")
        self.assertIn("Verdict[IMPROVED]", en_diff["summary_text"])
        self.assertIn("Aligned with expectation", en_diff["route_drifts"][0]["drift_label"])

        diff_txt_en = format_diff_text(diff, lang="en")
        self.assertIn("NetCompass Diagnostic Report Diff [IMPROVED]", diff_txt_en)
        self.assertIn("[Recovered]", diff_txt_en)
        self.assertIn("[Route Drifts]", diff_txt_en)

        diff_md_en = export_diff_report(diff, fmt="markdown", lang="en")
        self.assertIn("## NetCompass Diagnostic Diff", diff_md_en)
        self.assertIn("### Recovered", diff_md_en)
        self.assertIn("### Route Drifts", diff_md_en)

        # persistent_issues、ROUTE_MISMATCH_* 与 root_cause_changes 也同步本地化为英文
        diff["recovered"].append({"kind": "issue", "code": "ROUTE_MISMATCH_STEAM", "severity": "warning", "title": "Steam 路由偏离"})
        diff["persistent_issues"] = [{"code": "WPAD_AUTO_DETECT_ON", "title": "WPAD 开启", "before_severity": "warning", "after_severity": "warning", "escalated": False}]
        diff["root_cause_changes"] = {
            "resolved": [{"code": "ORPHAN_PROXY", "title": "孤儿系统代理", "layer": "Layer 3"}],
            "new": [],
            "persistent": [{"code": "ENTERPRISE_CA_CONFLICT", "title": "企业证书冲突", "layer": "Layer 2"}],
        }
        loc_full = localize_diff(diff, "en")
        self.assertEqual(loc_full["recovered"][-1]["title"], "Route mismatch (steam)")
        self.assertEqual(loc_full["persistent_issues"][0]["title"], "WPAD auto-detect enabled")
        self.assertEqual(loc_full["root_cause_changes"]["resolved"][0]["title"], "Orphan system proxy enabled")
        self.assertNotIn("explanation", loc_full["root_cause_changes"]["resolved"][0])
        self.assertEqual(loc_full["root_cause_changes"]["persistent"][0]["title"], "Enterprise/proxy CA conflict")

    def test_cli_lang_subprocess_utf8_and_cp1252(self) -> None:
        before = _sample_report()
        after = copy.deepcopy(before)
        after["overall_status"] = "warning"
        after["issues"] = [before["issues"][1]]
        with tempfile.TemporaryDirectory() as tmp:
            b_p = Path(tmp) / "b.json"
            a_p = Path(tmp) / "a.json"
            b_p.write_text(json.dumps(before, ensure_ascii=False), encoding="utf-8")
            a_p.write_text(json.dumps(after, ensure_ascii=False), encoding="utf-8")

            for enc in ("utf-8", "cp1252"):
                env = {**os.environ, "PYTHONIOENCODING": enc}
                p_cli = subprocess.run(
                    [sys.executable, "-B", "-W", "error", "app.py", "--cli", "--profile", "generic_dev", "--lang", "en"],
                    cwd=str(IMPL_DIR),
                    env=env,
                    capture_output=True,
                    timeout=35.0,
                    check=False,
                )
                self.assertEqual(p_cli.returncode, 0, p_cli.stderr.decode("utf-8", errors="ignore"))
                self.assertIn("NetCompass 5-Layer Network Diagnostics", p_cli.stdout.decode("utf-8", errors="replace"))

                p_md = subprocess.run(
                    [sys.executable, "-B", "-W", "error", "app.py", "--cli", "--profile", "generic_dev", "--format", "markdown", "--quiet", "--lang", "en"],
                    cwd=str(IMPL_DIR),
                    env=env,
                    capture_output=True,
                    timeout=35.0,
                    check=False,
                )
                self.assertEqual(p_md.returncode, 0, p_md.stderr.decode("utf-8", errors="ignore"))
                self.assertIn("### NetCompass Summary", p_md.stdout.decode("utf-8", errors="replace"))

                p_diff = subprocess.run(
                    [sys.executable, "-B", "-W", "error", "app.py", "--diff", str(b_p), str(a_p), "--format", "markdown", "--lang", "en"],
                    cwd=str(IMPL_DIR),
                    env=env,
                    capture_output=True,
                    timeout=25.0,
                    check=False,
                )
                self.assertEqual(p_diff.returncode, 0, p_diff.stderr.decode("utf-8", errors="ignore"))
                self.assertIn("## NetCompass Diagnostic Diff", p_diff.stdout.decode("utf-8", errors="replace"))

            bad_lang = subprocess.run(
                [sys.executable, "-B", "-W", "error", "app.py", "--list-apps", "--lang", "fr"],
                cwd=str(IMPL_DIR),
                capture_output=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(bad_lang.returncode, 2)

            # 区域别名 --lang en-US 在 CLI 同样生效，且括号包裹路径脱敏不吞掉右括号
            alias_lang = subprocess.run(
                [sys.executable, "-B", "-W", "error", "app.py", "--list-apps", "--lang", "en-US"],
                cwd=str(IMPL_DIR),
                capture_output=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(alias_lang.returncode, 0, alias_lang.stderr.decode("utf-8", errors="ignore"))
            self.assertIn("builtin", alias_lang.stdout.decode("utf-8", errors="replace"))

        from report_export import redact_text
        self.assertEqual(redact_text("(/home/alice)"), "(/home/***)")
        self.assertEqual(redact_text("(/Users/bob_dev)"), "(/Users/***)")

    def test_singbox_and_subscription_audit_i18n_and_sarif_export(self) -> None:
        audit_codes = (
            "SINGBOX_EMPTY_OUTBOUNDS",
            "SINGBOX_EMPTY_OUTBOUND_GROUP",
            "SINGBOX_DANGLING_DETOUR",
            "SINGBOX_CIRCULAR_OUTBOUND_REF",
            "SINGBOX_DNS_DETOUR_LOOP",
            "SINGBOX_TUN_SYSPROXY_CONFLICT",
            "SINGBOX_MISSING_SNIFF",
            "SINGBOX_PLAINTEXT_SECRETS",
            "EXPOSED_CONTROLLER_NO_SECRET",
            "DNS_BOOTSTRAP_DEADLOCK",
            "MISSING_FAKE_IP_FILTER",
            "TUN_WITHOUT_DNS",
        )
        for code in audit_codes:
            rep = {
                "overall_status": "warning",
                "overall_label": "存在分流漂移或待优化项",
                "issues": [{"severity": "warning", "code": code, "title": "中文审计标题", "detail": "d"}],
                "causal": {"has_root_cause": True, "root_cause": {"code": code, "layer": "Layer 4", "title": "中文审计标题", "explanation": "中文解释"}},
            }
            loc = localize_report(rep, "en")
            self.assertTrue(loc["issues"][0]["title"].isascii(), f"non-ASCII title for {code}")
            self.assertIn("Layer 4", loc["issues"][0]["layer"])
            self.assertTrue(loc["causal"]["root_cause"]["explanation"].isascii(), f"non-ASCII explanation for {code}")

        sb_res = audit_singbox_json(json.dumps({
            "experimental": {"clash_api": {"external_controller": "0.0.0.0:9090"}},
            "inbounds": [{"type": "tun", "auto_route": True}, {"type": "mixed", "set_system_proxy": True}],
            "outbounds": [{"type": "trojan", "tag": "t1", "server": "sb-secret.example.invalid", "password": "sbSecretPwd!99"}],
            "route": {"rules": [{"domain": ["github.com"], "outbound": "missing-tag"}]},
        }))
        md_en = export_report(sb_res, fmt="markdown", lang="en")
        self.assertIn("sing-box TUN and system proxy conflict", md_en)
        self.assertIn("Suggestion:", md_en)
        self.assertNotIn("sbSecretPwd!99", md_en)
        self.assertNotIn("sb-secret.example.invalid", md_en)

        sarif_en = json.loads(export_report(sb_res, fmt="sarif", lang="en"))
        results = sarif_en["runs"][0]["results"]
        self.assertTrue(results)
        for res in results:
            layer_prop = res["properties"]["layer"]
            self.assertIn("Layer 4", layer_prop)
            self.assertNotEqual(layer_prop, "Network")
            self.assertIn("Suggestion:", res["message"]["text"])


if __name__ == "__main__":
    unittest.main()
