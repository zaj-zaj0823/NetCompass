"""NetCompass 完整单元测试与 HTTP 集成测试（隔离真实注册表、环境变量与磁盘）。"""

from __future__ import annotations

import io
import json
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import httpx

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from ai_doctor import (
    build_local_fallback_diagnosis,
    build_plain_export_summary,
    compute_auto_fix_plan,
    diagnose_screenshot_with_api_key,
    diagnose_with_api_key,
    extract_recommended_app,
    format_dual_export_report,
    format_github_issue_markdown,
    format_plain_share_card,
    iter_diagnose_with_api_key,
    lookup_app_endpoints_with_api_key,
    mask_secret,
    match_error_text,
    simplify_and_normalize_question,
    validate_ai_base_url,
)
from app import ServerController, create_server, start_controller_with_fallback
from app_catalog import extract_urls_from_text, recognize_app_by_name, sanitize_dropped_filename
from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from config import (
    AI_PROVIDER_PRESETS,
    CAMPUS_INTRANET_BYPASS_DOMAINS,
    decode_subprocess_bytes,
    list_profiles,
    load_profile,
    load_server_port,
)
from mcp_server import handle_mcp_message, run_mcp_stdio
from net_probe import (
    _classify_probe_error,
    benchmark_endpoint,
    classify_ip_anomalies,
    compare_dns_with_doh,
    evaluate_pac_script_for_hosts,
    fetch_pac_preview,
    inspect_ca_env_conflicts,
    inspect_dev_tool_proxies,
    inspect_flutter_clash_config,
    inspect_hosts_file,
    inspect_mihomo_runtime,
    inspect_network_adapters_and_dns,
    inspect_process_routing,
    inspect_uwp_loopback,
    inspect_v2rayn_config,
    inspect_yaml_proxy_config,
    iter_diagnostics_events,
    mask_user_path,
    match_proxy_override,
    parse_proxy_host_port,
    parse_proxy_scheme_host_port,
    parse_tun_adapters_output,
    parse_winhttp_output,
    probe_endpoint_with_confirm,
    run_full_diagnostics,
    split_proxy_override,
    summarize_probe_samples,
)
from repair import (
    apply_campus_intranet_bypass,
    clear_dead_ca_env_vars,
    clear_dead_dev_tool_proxies,
    clear_dead_env_proxies,
    clear_orphan_proxy,
    create_desktop_shortcut,
    flush_dns_cache,
    generate_rule_snippets,
    generate_scoped_launcher,
    list_audit_logs,
    list_backups,
    merge_proxy_override,
    preview_repair_diff,
    restore_backup,
    run_safe_auto_fix,
    sync_proxy_override,
    wipe_backups_and_audit,
)
from tray import OrphanProxySentinel, is_interactive_desktop, start_tray_async


class TestAppStoreAndProfiles(unittest.TestCase):
    def test_app_store_crud_and_combine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            apps = store.list_apps()
            ids = {a["id"] for a in apps}
            self.assertIn("steam", ids)
            self.assertNotIn("pubg", ids)
            self.assertIn("github_dev", ids)
            self.assertIn("ai_agents_ide", ids)
            self.assertIn("overseas_services", ids)
            default_enabled = {a["id"] for a in apps if a["enabled"]}
            self.assertEqual(default_enabled, {"steam", "github_dev", "domestic_base"})

            with self.assertRaises(ValueError):
                store.delete_custom_app("steam")

            toggled = store.set_app_enabled("ai_apis", True)
            self.assertTrue(toggled["enabled"])

            custom = store.upsert_custom_app(
                {
                    "name": "Notion",
                    "category": "效率",
                    "required_bypass": ["cdn.notion.so"],
                    "endpoints": [{"url": "https://www.notion.so/", "expected_route": "proxy"}],
                }
            )
            self.assertFalse(custom["is_builtin"])
            combined = store.get_combined_rules()
            self.assertIn("cdn.notion.so", combined["required_bypass_domains"])
            self.assertTrue(any(ep["host"] == "www.notion.so" for ep in combined["endpoints"]))
            self.assertTrue(store.delete_custom_app(custom["id"]))

            store.set_app_enabled("github_dev", False)
            store.upsert_custom_app({"name": "TempCustom", "endpoints": [{"url": "https://example.com/", "expected_route": "proxy"}]})
            reset_apps = store.reset_to_defaults(keep_custom=False)
            self.assertEqual({a["id"] for a in reset_apps if a["enabled"]}, {"steam", "github_dev", "domestic_base"})
            self.assertFalse(any(not a["is_builtin"] for a in reset_apps))

    def test_profiles_and_mask_path(self) -> None:
        profiles = list_profiles()
        self.assertGreaterEqual(len(profiles), 2)
        p = load_profile("steam_pubg")
        self.assertIn("country-code.playbattlegrounds.com", p["required_bypass_domains"])
        masked = mask_user_path(Path.home() / "AppData" / "Roaming" / "test.json")
        self.assertNotIn(str(Path.home()), masked)


class TestFiveLayerProbes(unittest.TestCase):
    def test_dns_anomaly_classification(self) -> None:
        fake = classify_ip_anomalies(["198.18.0.42"])
        self.assertTrue(fake["fake_ip"])
        self.assertFalse(fake["loopback"])

        loop = classify_ip_anomalies(["127.0.0.1"])
        self.assertTrue(loop["loopback"])

        v6 = classify_ip_anomalies(["2400:da00::6666"])
        self.assertTrue(v6["has_ipv6"])

        cmp_ok = compare_dns_with_doh({"ok": True, "ips": ["104.16.1.1"], "fake_ip": False, "loopback": False}, {"ok": True, "ips": ["104.16.1.2"]})
        self.assertFalse(cmp_ok["mismatch"])

        cmp_bad = compare_dns_with_doh({"ok": True, "ips": ["198.18.0.5"], "fake_ip": True, "loopback": False}, {"ok": True, "ips": ["1.2.3.4"]})
        self.assertTrue(cmp_bad["mismatch"])

    def test_benchmark_endpoint_jitter_and_loss(self) -> None:
        seq = iter([
            {"ok": True, "status_code": 200, "latency_ms": 100.0, "error": None},
            {"ok": True, "status_code": 200, "latency_ms": 160.0, "error": None},
            {"ok": False, "status_code": None, "latency_ms": 4000.0, "error": "超时"},
        ])
        res = benchmark_endpoint("https://example.com/", None, lambda u, p: next(seq), rounds=3)
        self.assertEqual(res["rounds"], 3)
        self.assertEqual(res["avg_ms"], 130.0)
        self.assertEqual(res["jitter_ms"], 60.0)
        self.assertEqual(res["loss_pct"], 33.3)

    def test_winhttp_tun_hosts_and_client_parsers(self) -> None:
        self.assertFalse(parse_winhttp_output("Direct access (no proxy server).")["enabled"])
        wh = parse_winhttp_output("Proxy Server(s) :  127.0.0.1:7890\nBypass List     :  localhost")
        self.assertTrue(wh["enabled"])
        self.assertEqual(wh["proxy_server"], "127.0.0.1:7890")

        tuns = parse_tun_adapters_output(
            "Enabled        Connected      Dedicated        Clash\n"
            "Enabled        Disconnected   Dedicated        Wintun Userspace Tunnel\n"
        )
        self.assertEqual(len(tuns), 2)
        self.assertEqual(tuns[0]["connected"], "true")
        self.assertEqual(tuns[1]["connected"], "false")

        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / "hosts"
            hosts.write_text("# 127.0.0.1 github.com\n127.0.0.1 store.steampowered.com\n", encoding="utf-8")
            h_res = inspect_hosts_file(["store.steampowered.com", "github.com"], hosts_path=hosts)
            self.assertEqual(h_res["total_active_lines"], 1)
            self.assertEqual(h_res["conflicts"][0]["domain"], "store.steampowered.com")

            verge = Path(tmp) / "verge.yaml"
            verge.write_text(
                "enable_tun_mode: true\nenable_system_proxy: true\nsystem_proxy_bypass: localhost;api.steampowered.com\n",
                encoding="utf-8",
            )
            v_res = inspect_yaml_proxy_config(
                verge, ["api.steampowered.com", "cn.pubg.com"], ["*.steampowered.com"], "Clash Verge Rev"
            )
            self.assertTrue(v_res["tun_enabled"])
            self.assertIn("cn.pubg.com", v_res["missing_required"])

            v2 = Path(tmp) / "guiNConfig.json"
            v2.write_text(
                json.dumps({"sysProxyType": 1, "systemProxyExceptions": "localhost,*.steampowered.com"}),
                encoding="utf-8",
            )
            v2_res = inspect_v2rayn_config(v2, ["api.steampowered.com"], ["*.steampowered.com"])
            self.assertIn("*.steampowered.com", v2_res["dangerous_bypass"])

    def test_multi_layer_issues_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            report = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {
                    "proxy_enable": 1,
                    "proxy_server": "127.0.0.1:7890",
                    "proxy_override": "*.steampowered.com;<local>",
                },
                winhttp_inspector=lambda: {"enabled": True, "proxy_server": "127.0.0.1:8888", "orphan": True},
                env_inspector=lambda: {"vars": {"HTTP_PROXY": "http://127.0.0.1:9999"}, "dead_vars": ["HTTP_PROXY=http://127.0.0.1:9999"]},
                tun_inspector=lambda: {"detected": [{"name": "Clash", "connected": "true"}], "active_count": 1},
                hosts_inspector=lambda hosts: {"found": True, "total_active_lines": 1, "conflicts": [{"ip": "1.2.3.4", "domain": "github.com"}]},
                tcp_checker=lambda h, p: True,
                process_checker=lambda names: {"Clash Verge.exe": True},
                client_configs_inspector=lambda req, forb: [],
                skip_network_probe=True,
            )
            codes = {i["code"] for i in report["issues"]}
            self.assertIn("ORPHAN_WINHTTP", codes)
            self.assertIn("DEAD_ENV_PROXY", codes)
            self.assertIn("TUN_AND_SYSPROXY_BOTH_ACTIVE", codes)
            self.assertIn("HOSTS_OVERRIDE_CONFLICT", codes)
            self.assertIn("DANGEROUS_BYPASS", codes)


class TestRepairEnvSnippetsAndAiDoctor(unittest.TestCase):
    def test_backup_and_restore(self) -> None:
        writes: list[tuple[str, object, str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp)
            res = clear_orphan_proxy(
                force=False,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                tcp_checker=lambda h, p: False,
                reg_writer=lambda n, v, t: writes.append((n, v, t)),
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(res["changed"])
            backups = list_backups(bdir)
            self.assertEqual(len(backups), 1)

            restored = restore_backup(
                backups[0]["filename"],
                backup_dir=bdir,
                reg_writer=lambda n, v, t: writes.append((n, v, t)),
                notifier=lambda: True,
            )
            self.assertTrue(restored["ok"])
            self.assertEqual(
                writes[-3:],
                [("ProxyEnable", 1, "dword"), ("ProxyServer", "127.0.0.1:7890", "sz"), ("ProxyOverride", "localhost", "sz")],
            )
            with self.assertRaises(ValueError):
                restore_backup("../evil.json", backup_dir=bdir)

    def test_clear_dead_env_proxies_and_snippets(self) -> None:
        deleted: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            # 存活端口 -> 保护跳过
            alive = clear_dead_env_proxies(
                env_reader=lambda: {"HTTP_PROXY": "http://127.0.0.1:7890"},
                env_deleter=lambda k: deleted.append(k),
                tcp_checker=lambda h, p: True,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertFalse(alive["changed"])
            self.assertEqual(deleted, [])

            # 混合存活与死端口 -> 只删死端口并备份
            mixed = clear_dead_env_proxies(
                env_reader=lambda: {
                    "HTTP_PROXY": "http://127.0.0.1:9999",
                    "HTTPS_PROXY": "http://127.0.0.1:7890",
                },
                env_deleter=lambda k: deleted.append(k),
                tcp_checker=lambda h, p: p == 7890,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(mixed["changed"])
            self.assertEqual(deleted, ["HTTP_PROXY"])
            self.assertTrue(Path(mixed["backup_path"]).exists())

            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            snips = generate_rule_snippets(proxy_server="127.0.0.1:7890", app_store=store)
            self.assertIn("DOMAIN,api.steampowered.com,DIRECT", snips["clash_yaml"])
            self.assertIn("DOMAIN,github.com,PROXY", snips["clash_yaml"])
            self.assertIn("git config --global http.proxy http://127.0.0.1:7890", snips["git_set_cmd"])

    def test_ai_doctor_byok_and_masking(self) -> None:
        self.assertNotIn("secret123456", mask_secret("error with sk-secret1234567890 and Bearer tok12345678"))
        fake_report = {
            "overall_status": "warning",
            "overall_label": "存在漂移",
            "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "port_alive": True},
            "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
            "issues": [{"severity": "warning", "code": "MISSING_BYPASS", "title": "缺白名单", "detail": "详情"}],
            "endpoints": [],
        }
        fb = build_local_fallback_diagnosis(fake_report, "Steam 打不开")
        self.assertIn("直连白名单", fb)
        self.assertIn("一键自动解决", fb)

        def handler(req: httpx.Request) -> httpx.Response:
            if "bad" in req.headers.get("Authorization", ""):
                return httpx.Response(401, json={"error": "invalid"})
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": "## AI 诊断结论\n请检查代理开关\n```json\n"
                                '{"recommended_app": {"name": "Notion", "url": "https://www.notion.so/", "expected_route": "proxy", "required_bypass": []}}\n'
                                "```"
                            }
                        }
                    ]
                },
            )

        with httpx.Client(transport=httpx.MockTransport(handler)) as hc:
            ok = diagnose_with_api_key(
                report=fake_report,
                base_url="https://api.deepseek.com/v1",
                model="deepseek-chat",
                api_key="sk-test-good-key-12345678",
                http_client=hc,
            )
            self.assertTrue(ok["ok"])
            self.assertIsNotNone(ok["suggested_app"])
            self.assertEqual(ok["suggested_app"]["name"], "Notion")
            self.assertIsNone(extract_recommended_app("普通文本无 JSON"))
            bad = diagnose_with_api_key(
                report=fake_report,
                base_url="https://api.deepseek.com/v1",
                model="deepseek-chat",
                api_key="sk-bad-key-12345678",
                http_client=hc,
            )
            self.assertFalse(bad["ok"])
            self.assertIn("401", bad["error"])


class TestHttpServerV2(unittest.TestCase):
    def _csrf_token(self, client: httpx.Client, base: str) -> str:
        home = client.get(f"{base}/")
        self.assertEqual(home.status_code, 200)
        m = re.search(r'<meta\s+name="wnd-csrf"\s+content="([^"]+)"', home.text)
        self.assertIsNotNone(m)
        assert m is not None
        return m.group(1)

    def test_full_v2_api_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            fake_report = {
                "checked_at": "2026-12-03T12:00:00+00:00",
                "selected_apps": [{"id": "steam", "name": "Steam"}],
                "available_profiles": [],
                "overall_status": "healthy",
                "overall_label": "系统网络栈健康",
                "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_host": "127.0.0.1", "proxy_port": 7890, "port_alive": True, "orphan_proxy": False, "override_health": {"total_rules": 10, "missing_required": [], "dangerous_bypass": []}},
                "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}, "dead_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"total_active_lines": 0, "conflicts": []}},
                "clients": {"active_processes": [], "detected_configs": []},
                "issues": [],
                "endpoints": [],
            }
            server = create_server(
                port=0,
                app_store=store,
                diag_fn=lambda pid, aids: fake_report,
                clear_fn=lambda f: {"ok": False, "blocked": True, "message": "拦截"},
                sync_fn=lambda pid, aids: {"ok": True, "changed": False, "message": "ok"},
                ai_fn=lambda **kw: {"ok": True, "model": kw["model"], "diagnosis_markdown": "mocked ai ok"},
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    self.assertEqual(c.get(f"{base}/").status_code, 200)
                    self.assertEqual(c.get(f"{base}/static/style.css").status_code, 200)
                    self.assertEqual(c.get(f"{base}/static/bg.js").status_code, 200)
                    self.assertEqual(c.get(f"{base}/static/js/main.mjs").status_code, 200)
                    self.assertEqual(c.get(f"{base}/static/js/kernel.mjs").status_code, 200)
                    self.assertEqual(c.get(f"{base}/static/../app.py").status_code, 404)
                    boot = c.get(f"{base}/api/bootstrap").json()
                    self.assertGreaterEqual(len(boot["apps"]), 6)

                    snips = c.get(f"{base}/api/snippets?proxy=127.0.0.1:7890").json()
                    self.assertIn("rules:", snips["clash_yaml"])

                    created = c.post(
                        f"{base}/api/apps",
                        json={"name": "Discord Test", "endpoints": [{"url": "https://discord.com/", "expected_route": "proxy"}]},
                    ).json()
                    cid = created["app"]["id"]
                    self.assertFalse(c.post(f"{base}/api/apps/{cid}/toggle", json={"enabled": False}).json()["app"]["enabled"])
                    self.assertEqual(c.delete(f"{base}/api/apps/{cid}").status_code, 200)

                    loc = c.post(f"{base}/api/ai/local-summary", json={}).json()
                    self.assertIn("用大白话给你总结一下", loc["diagnosis_markdown"])
                    self.assertIsInstance(loc.get("auto_fixes"), list)
                    ai_res = c.post(
                        f"{base}/api/ai/diagnose",
                        json={"base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat", "api_key": "sk-mock12345678"},
                    ).json()
                    self.assertTrue(ai_res["ok"])
            finally:
                server.shutdown()
                server.server_close()

    def test_live_port_hot_switch_and_persistence(self) -> None:
        def _free_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return int(s.getsockname()[1])

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            cfg_path = Path(tmp) / "server_config.json"
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda pid, aids: {"overall_status": "healthy"},
                clear_env_fn=lambda: {"ok": True, "changed": False, "message": "none"},
                server_config_path=cfg_path,
            )
            ctrl.start_background()
            p1 = ctrl.port
            p2 = _free_port()
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            occupied_port = int(blocker.getsockname()[1])
            try:
                with httpx.Client(timeout=5.0) as c:
                    tok = self._csrf_token(c, f"http://127.0.0.1:{p1}")
                    c.headers.update({"X-Wnd-Token": tok})
                    self.assertEqual(c.post(f"http://127.0.0.1:{p1}/api/server/port", json={"port": 80}).status_code, 400)
                    self.assertEqual(c.post(f"http://127.0.0.1:{p1}/api/server/port", json={"port": occupied_port}).status_code, 409)

                    sw = c.post(f"http://127.0.0.1:{p1}/api/server/port", json={"port": p2})
                    self.assertEqual(sw.status_code, 200)
                    self.assertEqual(sw.json()["port"], p2)
                    self.assertEqual(load_server_port(config_path=cfg_path), p2)
                    self.assertEqual(c.get(f"http://127.0.0.1:{p2}/api/bootstrap").json()["server_port"], p2)
                    self.assertTrue(c.post(f"http://127.0.0.1:{p2}/api/repair/clear-dead-env", json={}).json()["ok"])
                    time.sleep(0.5)
            finally:
                blocker.close()
                ctrl.shutdown()

    def test_tray_module_safe_in_headless_or_sandbox(self) -> None:
        flag = is_interactive_desktop()
        self.assertIsInstance(flag, bool)
        if not flag:
            ok, notify = start_tray_async(on_open=lambda: None, on_exit=lambda: None)
            self.assertFalse(ok)
            notify("t", "m")

    def test_error_matcher_share_card_and_custom_port(self) -> None:
        # 1. 报错秒查
        m1 = match_error_text("ERR_PROXY_CONNECTION_FAILED")
        self.assertTrue(m1["matched"])
        self.assertEqual(m1["matches"][0]["action_type"], "clear_orphan")

        m2 = match_error_text("fatal: unable to access 'https://github.com/a/b.git/': Recv failure: Connection was reset")
        self.assertTrue(m2["matched"])
        self.assertEqual(m2["matches"][0]["action_type"], "snippets")

        m_none = match_error_text("some completely unrelated log 12345")
        self.assertFalse(m_none["matched"])
        with self.assertRaises(ValueError):
            match_error_text("   ")

        # 2. 纯文本求助卡 & 临时端口对比测速
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: p == 10808,
                process_checker=lambda names: {},
                client_configs_inspector=lambda req, forb: [],
                dns_resolver=lambda host: {"ok": True, "ips": ["1.1.1.1"], "fake_ip": False, "loopback": False},
                http_prober=lambda url, proxy: {"ok": proxy == "socks5h://127.0.0.1:10808", "status_code": 200 if proxy else None, "latency_ms": 120.0, "error": None if proxy else "超时"},
                custom_proxy_port=10808,
            )
            self.assertEqual(rep["custom_proxy"], {"port": 10808, "alive": True, "protocol": "socks5h"})
            self.assertTrue(rep["endpoints"][0]["custom_proxy"]["ok"])
            card = format_plain_share_card(rep)
            self.assertIn("NetCompass 网络体检求助卡", card)
            self.assertIn("召剑3280", card)

    def test_desktop_shortcut_sentinel_and_new_http_endpoints(self) -> None:
        # 1. 桌面快捷方式（注入 runner 避免在测试中向桌面写文件）
        cmds: list[list[str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            res = create_desktop_shortcut(
                desktop_dir=Path(tmp),
                runner=lambda cmd: (cmds.append(cmd), 0)[1],
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(cmds), 1)
            self.assertIn("NetCompass 网罗盘.lnk", res["shortcut_path"])

        # 2. 孤儿代理哨兵双次确认与仅预警一次
        alerts: list[tuple[str, str]] = []
        state = {"enable": 1, "alive": False}
        sentinel = OrphanProxySentinel(
            interval_sec=10.0,
            wininet_reader=lambda: {"proxy_enable": state["enable"], "proxy_server": "127.0.0.1:7890"},
            tcp_checker=lambda h, p: state["alive"],
            on_alert=lambda t, m: alerts.append((t, m)),
        )
        self.assertTrue(sentinel.check_once(grace_sleep_sec=0.0))
        self.assertTrue(sentinel.check_once(grace_sleep_sec=0.0))  # 连续两次同一次故障只告警一次
        self.assertEqual(len(alerts), 1)
        state["alive"] = True
        self.assertFalse(sentinel.check_once(grace_sleep_sec=0.0))
        self.assertFalse(sentinel.status()["alert_active"])

        # 3. 新 API 端到端联调
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {"checked_at": "2026-12-03T12:00:00Z", "overall_label": "健康", "wininet": {"proxy_enable": 0}, "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}, "dead_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}}, "clients": {"active_processes": []}, "issues": [], "endpoints": []},
                shortcut_fn=lambda: {"ok": True, "message": "mocked shortcut ok"},
                sentinel=sentinel,
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    self.assertEqual(c.get(f"{base}/api/diagnostics?custom_port=80").status_code, 400)
                    em = c.post(f"{base}/api/error-match", json={"error_text": "ProxyError"}).json()
                    self.assertTrue(em["matched"])
                    sc = c.post(f"{base}/api/share-card", json={}).json()
                    self.assertIn("NetCompass", sc["text"])
                    ds = c.post(f"{base}/api/desktop-shortcut", json={}).json()
                    self.assertTrue(ds["ok"])
                    st = c.get(f"{base}/api/sentinel/status").json()
                    self.assertFalse(st["enabled"])
                    tog = c.post(f"{base}/api/sentinel/toggle", json={"enabled": True}).json()
                    self.assertTrue(tog["enabled"])
                    c.post(f"{base}/api/sentinel/toggle", json={"enabled": False})
            finally:
                ctrl.shutdown()

    def test_plain_diagnosis_and_safe_auto_fix(self):
        broken_report = {
            "checked_at": "2026-12-03T12:00:00Z",
            "overall_label": "异常",
            "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "<local>"},
            "layers": {
                "winhttp": {"enabled": False},
                "env_proxies": {"vars": {"HTTP_PROXY": "http://127.0.0.1:7890"}, "dead_vars": ["HTTP_PROXY"]},
                "tun_adapters": {"active_count": 0},
                "hosts": {"conflicts": []},
            },
            "clients": {"active_processes": []},
            "issues": [
                {"severity": "error", "code": "ORPHAN_PROXY", "title": "系统开启了代理但本地端口无监听", "detail": "mock"},
                {"severity": "warning", "code": "MISSING_BYPASS", "title": "直连列表缺失", "detail": "mock"},
                {"severity": "warning", "code": "DEAD_ENV_PROXY", "title": "残留环境变量", "detail": "mock"},
            ],
            "endpoints": [],
        }

        plan = compute_auto_fix_plan(broken_report)
        self.assertEqual([x["id"] for x in plan], ["clear_orphan", "sync_override", "clear_dead_env"])

        plain_md = build_local_fallback_diagnosis(broken_report, user_question="为啥打不开网页")
        self.assertIn("用大白话给你总结一下", plain_md)
        self.assertIn("一键自动解决", plain_md)
        for jargon in ("WinINet", "ProxyOverride", "Fake-IP"):
            self.assertNotIn(jargon, plain_md)

        healthy_report = {
            "checked_at": "2026-12-03T12:00:00Z",
            "overall_label": "健康",
            "wininet": {"proxy_enable": 0},
            "layers": {
                "winhttp": {"enabled": False},
                "env_proxies": {"vars": {}, "dead_vars": []},
                "tun_adapters": {"active_count": 0},
                "hosts": {"conflicts": []},
            },
            "clients": {"active_processes": []},
            "issues": [],
            "endpoints": [],
        }
        noop = run_safe_auto_fix(healthy_report)
        self.assertTrue(noop["ok"])
        self.assertFalse(noop["changed"])

        called: list[str] = []
        res = run_safe_auto_fix(
            broken_report,
            clear_orphan_fn=lambda: called.append("clear_orphan") or {"ok": True, "changed": True, "message": "清理完成"},
            sync_override_fn=lambda: called.append("sync_override") or {"ok": True, "changed": True, "message": "同步完成"},
            clear_env_fn=lambda: called.append("clear_dead_env") or {"ok": True, "changed": True, "message": "环境清理完成"},
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["changed"])
        self.assertEqual(called, ["clear_orphan", "sync_override", "clear_dead_env"])
        self.assertEqual(len(res["done_steps"]), 3)
        self.assertIn("自动处理完成", res["message"])

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.json")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: broken_report,
                clear_fn=lambda f: {"ok": True, "changed": True, "message": "清理完成"},
                sync_fn=lambda pid, aids: {"ok": True, "changed": True, "message": "同步完成"},
                clear_env_fn=lambda: {"ok": True, "changed": True, "message": "环境清理完成"},
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    diag = c.get(f"{base}/api/diagnostics").json()
                    self.assertEqual(len(diag["auto_fixes"]), 3)
                    af = c.post(f"{base}/api/repair/auto-fix", json={"report": broken_report}).json()
                    self.assertTrue(af["ok"])
                    self.assertTrue(af["changed"])
                    self.assertEqual(len(af["done_steps"]), 3)
                    self.assertIn("已安全关闭失效的电脑代理总开关", af["done_steps"])
            finally:
                ctrl.shutdown()

    def test_dual_export_plain_top_and_pro_bottom(self):
        rep = {
            "checked_at": "2026-12-03T12:00:00Z",
            "overall_status": "warning",
            "overall_label": "存在漂移",
            "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "<local>", "port_alive": True},
            "layers": {
                "winhttp": {"enabled": False, "proxy_server": ""},
                "env_proxies": {"vars": {}, "dead_vars": []},
                "tun_adapters": {"active_count": 0},
                "hosts": {"conflicts": []},
            },
            "clients": {"active_processes": ["Clash Verge"]},
            "issues": [
                {"severity": "warning", "code": "MISSING_BYPASS", "title": "直连列表缺失", "detail": "mock"}
            ],
            "endpoints": [
                {
                    "name": "Steam 商店",
                    "host": "store.steampowered.com",
                    "expected_route": "proxy",
                    "effective_route": "proxy",
                    "route_matches_expectation": True,
                    "direct": {"ok": False, "latency_ms": None},
                    "proxy": {"ok": True, "latency_ms": 145},
                },
                {
                    "name": "PUBG 测区",
                    "host": "country-code.playbattlegrounds.com",
                    "expected_route": "direct",
                    "effective_route": "proxy",
                    "route_matches_expectation": False,
                    "direct": {"ok": True, "latency_ms": 22},
                    "proxy": {"ok": True, "latency_ms": 120},
                },
            ],
        }

        plain = build_plain_export_summary(rep)
        self.assertIn("大白话精简版体检单", plain["title"])
        joined_plain = "\n".join(plain["app_status"] + plain["problems"] + plain["next_steps"])
        for jargon in ("WinINet", "ProxyOverride", "Fake-IP"):
            self.assertNotIn(jargon, joined_plain)

        txt = format_dual_export_report(rep)
        idx_plain = txt.find("【一、大白话精简版体检单】")
        idx_pro = txt.find("【二、专业详细版体检单】")
        idx_json = txt.find("[3. 完整脱敏 JSON 原始体检报告]")
        self.assertNotEqual(idx_plain, -1)
        self.assertLess(idx_plain, idx_pro)
        self.assertLess(idx_pro, idx_json)
        self.assertIn('"overall_status": "warning"', txt)

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.json")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: rep,
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    r_txt = c.get(f"{base}/api/export.txt")
                    self.assertEqual(r_txt.status_code, 200)
                    self.assertIn("netcompass-report.txt", r_txt.headers.get("Content-Disposition", ""))
                    self.assertLess(r_txt.text.find("【一、大白话精简版体检单】"), r_txt.text.find("【二、专业详细版体检单】"))

                    r_post = c.post(f"{base}/api/export.txt", json={"report": rep})
                    self.assertEqual(r_post.status_code, 200)
                    self.assertIn("PUBG 测区", r_post.text)

                    r_json = c.get(f"{base}/api/export.json")
                    self.assertEqual(r_json.status_code, 200)
                    data = r_json.json()
                    self.assertEqual(list(data.keys())[0], "plain_summary")
                    self.assertIn("大白话精简版体检单", data["plain_summary"]["title"])
                    self.assertIn("召剑3280", data["plain_summary"]["author"])
                    self.assertIn("召剑3280", r_txt.text)
            finally:
                ctrl.shutdown()

    def test_question_normalization_and_memory_history(self):
        messy = "请问一下大佬，为什么我开了加速器之后 steam 商店还是打不开啊？？急死我了！！"
        res = simplify_and_normalize_question(messy)
        self.assertIn("Steam", res["normalized_question"])
        self.assertTrue(res["normalized_question"].endswith("？"))
        self.assertNotIn("请问", res["normalized_question"])
        self.assertNotIn("急死我了", res["normalized_question"])
        self.assertLessEqual(len(res["short_label"]), 16)
        self.assertTrue(res["fingerprint"])

        sec = simplify_and_normalize_question("为啥报 sk-secret1234567890 错误")
        self.assertNotIn("secret1234567890", sec["normalized_question"])

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.json")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {
                    "checked_at": "2026-12-03T12:00:00Z",
                    "overall_status": "healthy",
                    "overall_label": "健康",
                    "wininet": {"proxy_enable": 0},
                    "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}, "dead_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
                    "clients": {"active_processes": []},
                    "issues": [],
                    "endpoints": [],
                },
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    n1 = c.post(f"{base}/api/ai/questions/normalize", json={"question": messy, "save": True}).json()
                    self.assertTrue(n1["ok"])
                    self.assertEqual(len(n1["questions"]), 1)
                    self.assertEqual(n1["questions"][0]["use_count"], 1)

                    loc = c.post(f"{base}/api/ai/local-summary", json={"user_question": messy}).json()
                    self.assertEqual(loc["normalized_question"], n1["normalized_question"])
                    self.assertEqual(loc["question_history"][0]["use_count"], 2)

                    boot = c.get(f"{base}/api/bootstrap").json()
                    self.assertEqual(len(boot["question_history"]), 1)

                    qid = boot["question_history"][0]["id"]
                    c.post(f"{base}/api/ai/local-summary", json={"user_question": "discord 打不开"})
                    self.assertEqual(len(c.get(f"{base}/api/ai/questions").json()["questions"]), 2)

                    d1 = c.delete(f"{base}/api/ai/questions/{qid}").json()
                    self.assertTrue(d1["deleted"])
                    self.assertEqual(len(d1["questions"]), 1)

                    clr = c.delete(f"{base}/api/ai/questions").json()
                    self.assertEqual(clr["cleared"], 1)
                    self.assertEqual(clr["questions"], [])
            finally:
                ctrl.shutdown()

    def test_security_compliance_csrf_host_sanitization_and_audit(self):
        # 1) 凭据与 URL 参数强化脱敏 + 代理账密解析保护
        self.assertNotIn("secretpass", mask_secret("http://alice:secretpass@127.0.0.1:7890"))
        self.assertNotIn("tok123", mask_secret("https://api.example.com/v1?token=tok123&a=1"))
        self.assertNotIn("ghp_abcdef123456", mask_secret("ghp_abcdef123456"))
        h, p = parse_proxy_host_port("http://alice:secretpass@127.0.0.1:7890")
        self.assertEqual((h, p), ("127.0.0.1", 7890))

        # 2) 非本机 AI Base URL 强制 HTTPS，本机 Ollama 允许 HTTP
        with self.assertRaises(ValueError):
            validate_ai_base_url("http://api.deepseek.com/v1")
        local_url, is_loc = validate_ai_base_url("http://127.0.0.1:11434/v1")
        self.assertTrue(is_loc)
        self.assertEqual(local_url, "http://127.0.0.1:11434/v1")

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.db")
            # 3) 拒绝非法自定义 App 探测协议
            with self.assertRaises(ValueError):
                store.upsert_custom_app(
                    {"name": "BadScheme", "endpoints": [{"url": "file:///etc/passwd", "expected_route": "direct"}]}
                )

            # 4) 审计日志写入（使用临时备份目录）
            bdir = Path(tmp) / "backups"
            res_orphan = clear_orphan_proxy(
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "<local>"},
                tcp_checker=lambda hh, pp: False,
                reg_writer=lambda n, v, t: None,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(res_orphan["changed"])
            logs = list_audit_logs(backup_dir=bdir)
            self.assertGreaterEqual(len(logs), 1)
            self.assertIn("clear_orphan_proxy", logs[0])

            # 5) Web 安全测试：Host 校验 + Origin/Sec-Fetch-Site/CSRF + AI payload 透明预览 + 安全响应头
            dirty_report = {
                "checked_at": "2026-12-03T12:00:00Z",
                "overall_status": "healthy",
                "overall_label": "健康",
                "wininet": {"proxy_enable": 1, "proxy_server": "http://u:mypass@127.0.0.1:7890", "port_alive": True},
                "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {"HTTP_PROXY": "http://u:mypass@127.0.0.1:7890"}, "dead_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
                "clients": {"active_processes": []},
                "issues": [],
                "endpoints": [],
            }
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: dirty_report,
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    # 非法 Host (DNS Rebinding)
                    bad_host = c.get(f"{base}/api/health", headers={"Host": f"evil.com:{ctrl.port}"})
                    self.assertEqual(bad_host.status_code, 403)

                    # HTML 注入随机 CSRF 令牌与安全响应头
                    home = c.get(f"{base}/")
                    self.assertEqual(home.status_code, 200)
                    self.assertEqual(home.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(home.headers.get("X-Frame-Options"), "DENY")
                    m = re.search(r'<meta\s+name="wnd-csrf"\s+content="([^"]+)"', home.text)
                    self.assertIsNotNone(m)
                    assert m is not None
                    csrf = m.group(1)
                    self.assertNotEqual(csrf, "__WND_CSRF_TOKEN__")

                    # 跨源 Origin / Sec-Fetch-Site / 缺失 CSRF Token（含无 Origin 的裸 POST）全拦 403
                    self.assertEqual(
                        c.post(f"{base}/api/error-match", json={"error_text": "ProxyError"}).status_code,
                        403,
                    )
                    self.assertEqual(
                        c.post(f"{base}/api/error-match", json={"error_text": "ProxyError"}, headers={"Origin": "https://evil.com"}).status_code,
                        403,
                    )
                    self.assertEqual(
                        c.post(f"{base}/api/error-match", json={"error_text": "ProxyError"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code,
                        403,
                    )
                    self.assertEqual(
                        c.post(f"{base}/api/error-match", json={"error_text": "ProxyError"}, headers={"Origin": base}).status_code,
                        403,
                    )

                    # 携带同源头与正确 CSRF Token 放行 200
                    ok_post = c.post(
                        f"{base}/api/error-match",
                        json={"error_text": "ProxyError"},
                        headers={"Origin": base, "Sec-Fetch-Site": "same-origin", "X-Wnd-Token": csrf},
                    )
                    self.assertEqual(ok_post.status_code, 200)

                    # 导出与 AI 预览均脱敏内嵌账密，并携带安全头
                    self.assertIn("default-src 'self'", home.headers.get("Content-Security-Policy", ""))
                    js_resp = c.get(f"{base}/static/js/main.mjs")
                    self.assertEqual(js_resp.status_code, 200)
                    self.assertEqual(js_resp.headers.get("X-Content-Type-Options"), "nosniff")
                    prev = c.post(
                        f"{base}/api/ai/preview-payload",
                        json={"report": dirty_report},
                        headers={"X-Wnd-Token": csrf},
                    ).json()
                    self.assertTrue(prev["ok"])
                    self.assertNotIn("mypass", prev["preview_text"])
                    exp_json = c.get(f"{base}/api/export.json").text
                    self.assertNotIn("mypass", exp_json)
                    self.assertEqual(c.get(f"{base}/api/security/audit").status_code, 200)
            finally:
                ctrl.shutdown()

    def test_selective_repair_plan_port_disclosure_and_snippets(self):
        broken = {
            "checked_at": "2026-12-03T12:00:00Z",
            "overall_status": "critical",
            "overall_label": "异常",
            "wininet": {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7897",
                "proxy_port": 7897,
                "override_health": {"missing_required": ["baidu.com"], "dangerous_bypass": ["*.steampowered.com"]},
            },
            "layers": {
                "winhttp": {"enabled": False},
                "env_proxies": {"vars": {"HTTP_PROXY": "http://127.0.0.1:7891"}, "dead_vars": ["HTTP_PROXY=http://127.0.0.1:7891"]},
                "tun_adapters": {"active_count": 0},
                "hosts": {"conflicts": []},
            },
            "clients": {"active_processes": []},
            "issues": [
                {"severity": "critical", "code": "ORPHAN_PROXY", "title": "孤儿代理", "detail": "m"},
                {"severity": "warning", "code": "MISSING_BYPASS", "title": "缺白名单", "detail": "m"},
                {"severity": "critical", "code": "DEAD_ENV_PROXY", "title": "死环境", "detail": "m"},
            ],
            "endpoints": [],
        }

        plan = compute_auto_fix_plan(broken)
        self.assertEqual(len(plan), 3)
        self.assertIn("127.0.0.1:7897", plan[0]["target_summary"])
        self.assertIn("127.0.0.1:7897", plan[0]["ports"])
        self.assertIn("修改对象", plan[0]["impact"])
        self.assertTrue(plan[0]["default_checked"])

        # 用户取消全部勾选 (actions=[]) 时不得执行任何修改
        called: list[str] = []
        skip_all = run_safe_auto_fix(
            broken,
            actions=[],
            clear_orphan_fn=lambda: called.append("c") or {"changed": True},
            sync_override_fn=lambda: called.append("s") or {"changed": True},
            clear_env_fn=lambda: called.append("e") or {"changed": True},
        )
        self.assertFalse(skip_all["changed"])
        self.assertEqual(called, [])

        # 用户仅勾选 sync_override 时只执行该项
        only_sync = run_safe_auto_fix(
            broken,
            actions=["sync_override"],
            clear_orphan_fn=lambda: called.append("c") or {"changed": True},
            sync_override_fn=lambda: called.append("s") or {"changed": True},
            clear_env_fn=lambda: called.append("e") or {"changed": True},
        )
        self.assertTrue(only_sync["changed"])
        self.assertEqual(called, ["s"])

        # 多协议 ProxyServer 格式生成 Git 命令时不出现 http://http= 错误格式
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.db")
            snips = generate_rule_snippets(proxy_server="http=127.0.0.1:7897;https=127.0.0.1:7897", app_store=store)
            self.assertIn("http://127.0.0.1:7897", snips["git_set_cmd"])
            self.assertNotIn("http://http=", snips["git_set_cmd"])

    def test_round10_ipv6_empty_proxy_reset_history_and_mask_windows_user(self):
        # 1) IPv6 回环代理地址解析与 Windows 用户名路径脱敏
        h6, p6 = parse_proxy_host_port("http://alice:pass123@[::1]:7890")
        self.assertEqual((h6, p6), ("::1", 7890))
        self.assertNotIn("alice_secret", mask_secret(r"C:\Users\alice_secret\AppData\Local\x"))

        # 2) ProxyEnable=1 但 ProxyServer="" 时触发 EMPTY_PROXY_SERVER 且纳入 clear_orphan 计划
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.db")
            rep_empty = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "", "proxy_override": "<local>"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda tracked: {"found": False, "conflicts": [], "total_active_lines": 0},
                tcp_checker=lambda hh, pp: False,
                process_checker=lambda names: {},
                client_configs_inspector=lambda req, forb: [],
                skip_network_probe=True,
            )
            codes = [i["code"] for i in rep_empty["issues"]]
            self.assertIn("EMPTY_PROXY_SERVER", codes)
            plan = compute_auto_fix_plan(rep_empty)
            self.assertIn("clear_orphan", [x["id"] for x in plan])

            # 3) reset-history 二次确认门禁 + 清理问题记忆验证
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: rep_empty,
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    c.post(f"{base}/api/ai/local-summary", json={"user_question": "steam 为啥打不开"})
                    self.assertEqual(len(c.get(f"{base}/api/ai/questions").json()["questions"]), 1)
                    self.assertEqual(c.post(f"{base}/api/security/reset-history", json={}).status_code, 400)
                    ok_rst = c.post(f"{base}/api/security/reset-history", json={"confirm": True})
                    self.assertEqual(ok_rst.status_code, 200)
                    self.assertTrue(ok_rst.json()["ok"])
                    self.assertEqual(c.get(f"{base}/api/ai/questions").json()["questions"], [])
            finally:
                ctrl.shutdown()

    def test_overseas_agents_and_screenshot_vision_diagnosis(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.db")
            app_ids = {a["id"] for a in store.list_apps()}
            self.assertIn("ai_agents_ide", app_ids)
            self.assertIn("overseas_services", app_ids)

            agent_app = store.get_app("ai_agents_ide")
            assert agent_app is not None
            hosts = {ep["host"] for ep in agent_app["endpoints"]}
            self.assertIn("api.anthropic.com", hosts)
            self.assertIn("generativelanguage.googleapis.com", hosts)
            self.assertIn("api2.cursor.sh", hosts)

            # 报错秒查覆盖 Agent CLI 与地区受限
            m_cli = match_error_text("APIConnectionError: failed connecting to api.anthropic.com")
            self.assertTrue(m_cli["matched"])
            self.assertEqual(m_cli["matches"][0]["id"], "err_agent_cli_no_proxy")
            m_reg = match_error_text("403 User location is not supported for the API use")
            self.assertTrue(m_reg["matched"])
            self.assertEqual(m_reg["matches"][0]["id"], "err_agent_region_blocked")

            tiny_png_b64 = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
            fake_report = {
                "checked_at": "2026-12-03T12:00:00Z",
                "overall_status": "warning",
                "overall_label": "存在漂移",
                "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "port_alive": True},
                "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}, "dead_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
                "clients": {"active_processes": ["CuteCloud.exe"]},
                "issues": [{"severity": "warning", "code": "MISSING_BYPASS", "title": "缺白名单", "detail": "d"}],
                "endpoints": [],
            }

            with self.assertRaises(ValueError):
                diagnose_screenshot_with_api_key(
                    report=fake_report,
                    image_data_url="https://evil.com/x.png",
                    base_url="https://api.openai.com/v1",
                    model="gpt-4o-mini",
                    api_key="sk-test-12345678",
                )

            def vision_handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                if body.get("model") == "deepseek-chat":
                    return httpx.Response(400, json={"error": "unknown variant `image_url`, expected `text`"})
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "content": (
                                        "### 【截图提取出的关键报错】\nProxyError connecting to api.anthropic.com\n"
                                        "### 【真实原因】\n命令行未配置代理。"
                                    )
                                }
                            }
                        ]
                    },
                )

            with httpx.Client(transport=httpx.MockTransport(vision_handler)) as hc:
                bad_mod = diagnose_screenshot_with_api_key(
                    report=fake_report,
                    image_data_url=tiny_png_b64,
                    base_url="https://api.deepseek.com/v1",
                    model="deepseek-chat",
                    api_key="sk-test-12345678",
                    http_client=hc,
                )
                self.assertFalse(bad_mod["ok"])
                self.assertIn("暂不支持看图", bad_mod["error"])

                ok_vis = diagnose_screenshot_with_api_key(
                    report=fake_report,
                    image_data_url=tiny_png_b64,
                    base_url="https://api.openai.com/v1",
                    model="gpt-4o-mini",
                    api_key="sk-test-12345678",
                    http_client=hc,
                )
                self.assertTrue(ok_vis["ok"])
                self.assertIn("ProxyError", ok_vis["diagnosis_markdown"])
                self.assertTrue(len(ok_vis["local_matches"]) >= 1)

            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: fake_report,
                ai_image_fn=lambda **kw: {"ok": True, "model": kw["model"], "diagnosis_markdown": "mock screenshot ok", "local_matches": [], "auto_fixes": []},
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    vis_http = c.post(
                        f"{base}/api/ai/diagnose-image",
                        json={
                            "image_data_url": tiny_png_b64,
                            "base_url": "https://api.openai.com/v1",
                            "model": "gpt-4o-mini",
                            "api_key": "sk-test-12345678",
                            "user_question": "请问截图为啥连不上 claude？？",
                        },
                    )
                    self.assertEqual(vis_http.status_code, 200)
                    vj = vis_http.json()
                    self.assertTrue(vj["ok"])
                    self.assertEqual(vj["diagnosis_markdown"], "mock screenshot ok")
                    self.assertEqual(len(vj["question_history"]), 1)

                    reset_http = c.post(f"{base}/api/apps/reset", json={"keep_custom": False})
                    self.assertEqual(reset_http.status_code, 200)
                    rj = reset_http.json()
                    self.assertEqual({a["id"] for a in rj["apps"] if a["enabled"]}, {"steam", "github_dev", "domestic_base"})
            finally:
                ctrl.shutdown()

    def test_app_catalog_drop_filename_recognition_and_http(self) -> None:
        self.assertEqual(
            sanitize_dropped_filename(r"C:\Users\alice\Desktop\Cursor - 快捷方式 (2).lnk"),
            "Cursor",
        )
        self.assertEqual(sanitize_dropped_filename("Discord - Shortcut.exe"), "Discord")

        cur = recognize_app_by_name(r"C:\Users\alice\Desktop\Cursor - 快捷方式.lnk")
        self.assertTrue(cur["matched"])
        self.assertEqual(cur["query"], "Cursor")
        self.assertEqual(cur["match_confidence"], "exact")
        self.assertEqual(cur["matches"][0]["category"], "AI Agent")
        self.assertEqual(cur["matches"][0]["endpoints"][0]["url"], "https://api2.cursor.sh/")

        # 短别名整词边界保护：MaxApp 不应误匹配到 X (Twitter)
        max_res = recognize_app_by_name("MaxApp.exe")
        self.assertFalse(max_res["matched"])
        self.assertEqual(max_res["fallback_draft"]["name"], "MaxApp")
        self.assertNotIn("endpoints", max_res["fallback_draft"])

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {
                    "overall_status": "healthy",
                    "overall_label": "正常",
                    "wininet": {"proxy_enable": 0, "proxy_server": "", "port_alive": False},
                    "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}, "dead_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
                    "clients": {"active_processes": []},
                    "issues": [],
                    "endpoints": [],
                },
                server_config_path=Path(tmp) / "server_config.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    c.headers.update({"X-Wnd-Token": self._csrf_token(c, base)})
                    r = c.post(f"{base}/api/apps/recognize", json={"name": "Telegram Desktop - 快捷方式.lnk"})
                    self.assertEqual(r.status_code, 200)
                    rj = r.json()
                    self.assertTrue(rj["matched"])
                    self.assertEqual(rj["matches"][0]["catalog_id"], "telegram")
            finally:
                ctrl.shutdown()

    def test_pac_socks5_env_restore_port_fallback_and_ssrf_guards(self) -> None:
        # 1) SOCKS5 与多协议优先级解析 + GBK 子进程解码 + SSL 错误分类
        self.assertEqual(parse_proxy_scheme_host_port("socks=127.0.0.1:10808"), ("socks5", "127.0.0.1", 10808))
        self.assertEqual(parse_proxy_scheme_host_port("socks5://127.0.0.1:10808"), ("socks5", "127.0.0.1", 10808))
        self.assertEqual(
            parse_proxy_scheme_host_port("socks=127.0.0.1:10808;http=127.0.0.1:7890"),
            ("http", "127.0.0.1", 7890),
        )
        self.assertEqual(decode_subprocess_bytes("已连接".encode("gbk")), "已连接")
        import ssl

        generic_msg = _classify_probe_error(httpx.ConnectError("socket failed", request=None))
        self.assertEqual(generic_msg, "ConnectError")
        ssl_msg = _classify_probe_error(ssl.SSLError("certificate verify failed"))
        self.assertIn("TLS/证书异常", ssl_msg)

        # 2) SSRF 防护：拦截非本机私网/元数据 AI URL 与自定义 App 回环探测
        with self.assertRaises(ValueError):
            validate_ai_base_url("https://169.254.169.254/v1")
        with self.assertRaises(ValueError):
            validate_ai_base_url("https://192.168.1.10/v1")

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            with self.assertRaises(ValueError):
                store.upsert_custom_app(
                    {"name": "LocalSSRF", "endpoints": [{"url": "http://127.0.0.1:8766/api/bootstrap", "expected_route": "direct"}]}
                )

            # 3) PAC (AutoConfigURL) 孤儿脚本检测 + 清理 + 持久化复验 + 全断网检测
            reg_state = {
                "proxy_enable": 0,
                "proxy_server": "",
                "proxy_override": "<local>",
                "auto_config_url": "http://127.0.0.1:19999/pac.js",
                "auto_detect": 0,
            }
            rep_pac = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: dict(reg_state),
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda tracked: {"found": False, "conflicts": [], "total_active_lines": 0},
                tcp_checker=lambda hh, pp: False,
                process_checker=lambda names: {},
                client_configs_inspector=lambda req, forb: [],
                dns_resolver=lambda host: {"ok": False, "ips": [], "fake_ip": False, "loopback": False},
                http_prober=lambda url, proxy: {"ok": False, "status_code": None, "latency_ms": 10.0, "error": "超时"},
            )
            pac_codes = [i["code"] for i in rep_pac["issues"]]
            self.assertIn("ORPHAN_PAC", pac_codes)
            self.assertIn("NETWORK_UNREACHABLE_ALL", pac_codes)
            self.assertIn("clear_orphan", [x["id"] for x in compute_auto_fix_plan(rep_pac)])

            bdir = Path(tmp) / "backups"

            def _mock_reg_writer(name: str, val: object, typ: str) -> None:
                if name == "AutoConfigURL":
                    reg_state["auto_config_url"] = str(val)
                elif name == "ProxyEnable":
                    reg_state["proxy_enable"] = int(val)  # type: ignore[arg-type]

            clr_pac = clear_orphan_proxy(
                wininet_reader=lambda: dict(reg_state),
                tcp_checker=lambda hh, pp: False,
                reg_writer=_mock_reg_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(clr_pac["changed"])
            self.assertTrue(clr_pac["verified_persisted"])
            self.assertEqual(reg_state["auto_config_url"], "")

            # 4) 环境变量备份列出与一键还原闭环
            env_store = {"HTTP_PROXY": "http://127.0.0.1:9999"}
            clr_env = clear_dead_env_proxies(
                env_reader=lambda: dict(env_store),
                env_deleter=lambda k: env_store.pop(k, None),
                tcp_checker=lambda hh, pp: False,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(clr_env["changed"])
            bks = list_backups(backup_dir=bdir)
            env_bks = [b for b in bks if b.get("kind") == "env"]
            self.assertEqual(len(env_bks), 1)
            restored_env_res = restore_backup(
                env_bks[0]["filename"],
                backup_dir=bdir,
                env_writer=lambda k, v: env_store.__setitem__(k, v),
                env_notifier=lambda: True,
            )
            self.assertTrue(restored_env_res["ok"])
            self.assertEqual(env_store["HTTP_PROXY"], "http://127.0.0.1:9999")

            # 5) 端口占用自动顺延启动（防止 --noconsole 静默崩溃）
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = int(blocker.getsockname()[1])
            ctrl2 = None
            try:
                ctrl2 = start_controller_with_fallback(
                    host="127.0.0.1",
                    preferred_port=busy_port,
                    allow_port_fallback=True,
                    controller_cls=lambda host, port: ServerController(
                        host=host,
                        port=port,
                        app_store=store,
                        server_config_path=Path(tmp) / "sc2.json",
                    ),
                )
                self.assertNotEqual(ctrl2.port, busy_port)
            finally:
                blocker.close()
                if ctrl2 is not None:
                    ctrl2.shutdown()

    def test_url_extraction_from_logs_and_byok_ai_app_lookup(self) -> None:
        raw_log = (
            "[TCP] MyApp.exe 127.0.0.1:7890 -> api.raycast.com:443 match Proxy\n"
            "GET http://192.168.1.5:8080/local failed; fallback cdn.raycast.cn/assets/pkg.zip"
        )
        ex = extract_urls_from_text(raw_log)
        self.assertTrue(ex["ok"])
        hosts = [c["host"] for c in ex["candidates"]]
        self.assertEqual(hosts[0], "api.raycast.com")
        self.assertIn("cdn.raycast.cn", hosts)
        self.assertNotIn("myapp.exe", hosts)
        self.assertNotIn("127.0.0.1", hosts)
        self.assertNotIn("192.168.1.5", hosts)
        self.assertIn("cdn.raycast.cn", ex["bypass_suggestion"])

        def ai_lookup_handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            msg_txt = body["messages"][1]["content"]
            if "EvilLocal" in msg_txt:
                return httpx.Response(
                    200,
                    json={"choices": [{"message": {"content": '{"name":"EvilLocal","url":"http://127.0.0.1:8766/","expected_route":"direct"}'}}]},
                )
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    '```json\n{"name":"Raycast","category":"海外效率",'
                                    '"url":"https://www.raycast.com/","expected_route":"proxy",'
                                    '"required_bypass":[],"reason":"海外效率工具，账号与扩展同步建议走代理。"}\n```'
                                )
                            }
                        }
                    ]
                },
            )

        with httpx.Client(transport=httpx.MockTransport(ai_lookup_handler)) as hc:
            ok_ai = lookup_app_endpoints_with_api_key(
                app_name="Raycast",
                base_url="https://api.openai.com/v1",
                model="gpt-4o-mini",
                api_key="sk-test-12345678",
                http_client=hc,
            )
            self.assertTrue(ok_ai["ok"])
            self.assertEqual(ok_ai["draft"]["url"], "https://www.raycast.com/")
            self.assertEqual(ok_ai["draft"]["expected_route"], "proxy")

            ssrf_ai = lookup_app_endpoints_with_api_key(
                app_name="EvilLocal",
                base_url="https://api.openai.com/v1",
                model="gpt-4o-mini",
                api_key="sk-test-12345678",
                http_client=hc,
            )
            self.assertTrue(ssrf_ai["ok"])
            self.assertEqual(ssrf_ai["draft"]["url"], "")

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {"overall_status": "healthy"},
                ai_lookup_fn=lambda **kw: {
                    "ok": True,
                    "model": kw["model"],
                    "draft": {
                        "name": kw["app_name"],
                        "category": "海外效率",
                        "url": "https://www.raycast.com/",
                        "expected_route": "proxy",
                        "required_bypass": [],
                        "reason": "mocked lookup ok",
                    },
                },
                server_config_path=Path(tmp) / "sc.json",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    tok = self._csrf_token(c, base)
                    self.assertEqual(c.post(f"{base}/api/apps/extract-urls", json={"text": "api.raycast.com"}).status_code, 403)
                    r1 = c.post(f"{base}/api/apps/extract-urls", json={"text": raw_log}, headers={"X-Wnd-Token": tok})
                    self.assertEqual(r1.status_code, 200)
                    self.assertEqual(r1.json()["candidates"][0]["host"], "api.raycast.com")

                    r2 = c.post(
                        f"{base}/api/apps/ai-lookup",
                        json={"app_name": "Raycast", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "api_key": "sk-test-12345678"},
                        headers={"X-Wnd-Token": tok},
                    )
                    self.assertEqual(r2.status_code, 200)
                    self.assertEqual(r2.json()["draft"]["url"], "https://www.raycast.com/")
            finally:
                ctrl.shutdown()

    def test_dev_tool_proxy_watt_conflict_pac_and_multishell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            npmrc = Path(tmp) / ".npmrc"
            npmrc.write_text("proxy=http://user:secret@127.0.0.1:7899\nregistry=https://registry.npmmirror.com/\n", encoding="utf-8")
            dev_res = inspect_dev_tool_proxies(
                tcp_checker=lambda h, p: False,
                git_reader=lambda k: "http://127.0.0.1:17890" if k == "http.proxy" else "",
                npmrc_path=npmrc,
            )
            self.assertEqual(len(dev_res["entries"]), 2)
            self.assertEqual(len(dev_res["dead_entries"]), 2)
            self.assertNotIn("secret", json.dumps(dev_res, ensure_ascii=False))
            self.assertIn("***:***", json.dumps(dev_res, ensure_ascii=False))

            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {
                    "proxy_enable": 1,
                    "proxy_server": "127.0.0.1:7890",
                    "proxy_override": "localhost",
                    "auto_config_url": "http://127.0.0.1:7890/proxy.pac",
                },
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: dev_res,
                pac_fetcher=lambda url: ["function FindProxyForURL(url, host) {", "  return 'PROXY 127.0.0.1:7890';", "}"],
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: p == 7890,
                process_checker=lambda names: {"WattToolkit.exe": True, "clash-verge.exe": True},
                client_configs_inspector=lambda req, forb: [],
                dns_resolver=lambda host: {"ok": True, "ips": ["198.18.0.12"], "fake_ip": True, "loopback": False},
                doh_resolver=lambda host: {"ok": True, "ips": ["1.1.1.1"]},
                http_prober=lambda url, proxy: {"ok": True, "status_code": 200, "latency_ms": 20.0, "error": None},
            )
            issue_codes = {i["code"] for i in rep["issues"]}
            self.assertIn("DEAD_DEV_TOOL_PROXY", issue_codes)
            self.assertIn("WATT_TOOLKIT_CONFLICT", issue_codes)
            self.assertIn("STALE_FAKE_IP_DNS", issue_codes)
            self.assertEqual(len(rep["wininet"]["pac_preview"]), 3)
            self.assertEqual(fetch_pac_preview("file:///C:/secret.pac"), [])

            fix_plan = compute_auto_fix_plan(rep)
            self.assertIn("flush_dns", {x["id"] for x in fix_plan})

            snips = generate_rule_snippets(proxy_server="http://127.0.0.1:7890", app_store=store)
            self.assertIn("$env:HTTP_PROXY", snips["cli_env_ps"])
            self.assertIn("set HTTP_PROXY=", snips["cli_env_cmd_shell"])
            self.assertIn("export HTTP_PROXY=", snips["cli_env_bash"])
        presets_by_id = {p["id"]: p for p in AI_PROVIDER_PRESETS}
        self.assertTrue(presets_by_id["openai"]["supports_vision"])
        self.assertFalse(presets_by_id["deepseek"]["supports_vision"])

    def test_dns_flush_campus_bypass_apps_bundle_wipe_strict_csp_and_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            cmds: list[list[str]] = []
            dns_res = flush_dns_cache(runner=lambda cmd: (cmds.append(cmd), 0)[1], backup_dir=bdir)
            self.assertTrue(dns_res["ok"])
            self.assertEqual(cmds, [["ipconfig", "/flushdns"]])

            reg = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890", "ProxyOverride": "localhost"}
            b1 = apply_campus_intranet_bypass(
                wininet_reader=lambda: {
                    "proxy_enable": reg["ProxyEnable"],
                    "proxy_server": reg["ProxyServer"],
                    "proxy_override": reg["ProxyOverride"],
                },
                reg_writer=lambda name, val, kind: reg.__setitem__(name, val),
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(b1["changed"])
            for dom in CAMPUS_INTRANET_BYPASS_DOMAINS:
                self.assertIn(dom, reg["ProxyOverride"])
            b2 = apply_campus_intranet_bypass(
                wininet_reader=lambda: {
                    "proxy_enable": reg["ProxyEnable"],
                    "proxy_server": reg["ProxyServer"],
                    "proxy_override": reg["ProxyOverride"],
                },
                reg_writer=lambda name, val, kind: reg.__setitem__(name, val),
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertFalse(b2["changed"])
            self.assertGreater(wipe_backups_and_audit(backup_dir=bdir), 0)
            self.assertEqual(list_backups(backup_dir=bdir), [])

            # 自定义规则包导出/导入校验 + HTTP 全接口 & 严格 CSP
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            store.upsert_custom_app({
                "id": "custom_obsidian",
                "name": "Obsidian Sync",
                "category": "效率工具",
                "required_bypass": [],
                "forbidden_bypass": ["obsidian.md"],
                "endpoints": [{"name": "Sync", "url": "https://obsidian.md/", "expected_route": "proxy"}],
            })
            bundle = store.export_apps_bundle()
            self.assertEqual(bundle["schema"], "netcompass-apps-v1")
            self.assertEqual(len(bundle["custom_apps"]), 1)

            store2 = AppRuleStore(db_path=Path(tmp) / "apps2.db")
            imp = store2.import_apps_bundle(bundle)
            self.assertEqual(imp["imported_custom"], 1)
            self.assertIsNotNone(store2.get_app("custom_obsidian"))

            with self.assertRaises(ValueError):
                store2.import_apps_bundle({
                    "custom_apps": [{"id": "bad", "name": "Bad", "endpoints": [{"url": "http://169.254.169.254/", "expected_route": "direct"}]}]
                })

            cfg_path = Path(tmp) / "server_config.json"
            ctrl = ServerController(
                port=0,
                app_store=store2,
                diag_fn=lambda p, a: {"overall_status": "healthy", "issues": [], "endpoints": [], "summary": {}},
                flush_dns_fn=lambda: {"ok": True, "changed": True, "detail": "ok", "message": "flushed"},
                intranet_bypass_fn=lambda: {"ok": True, "changed": True, "added": ["*.edu.cn"], "message": "added"},
                server_config_path=cfg_path,
                backup_dir=bdir,
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    html_resp = c.get(f"{base}/")
                    self.assertEqual(html_resp.status_code, 200)
                    csp = html_resp.headers.get("Content-Security-Policy", "")
                    self.assertIn("script-src 'self'", csp)
                    self.assertNotIn("'unsafe-inline'", csp.split("script-src", 1)[1].split(";", 1)[0])
                    self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html_resp.text, flags=re.I), [])
                    self.assertEqual(re.findall(r"\bon(?:click|change|keydown|input|submit)=", html_resp.text, flags=re.I), [])

                    tok = self._csrf_token(c, base)
                    exp_r = c.get(f"{base}/api/apps/export")
                    self.assertEqual(exp_r.status_code, 200)
                    self.assertEqual(len(exp_r.json()["custom_apps"]), 1)

                    imp_r = c.post(f"{base}/api/apps/import", json=exp_r.json(), headers={"X-Wnd-Token": tok})
                    self.assertEqual(imp_r.status_code, 200)

                    self.assertTrue(c.post(f"{base}/api/repair/flush-dns", json={}, headers={"X-Wnd-Token": tok}).json()["ok"])
                    self.assertTrue(c.post(f"{base}/api/repair/apply-intranet-bypass", json={}, headers={"X-Wnd-Token": tok}).json()["ok"])

                    self.assertEqual(c.post(f"{base}/api/security/wipe-all", json={"confirm": False}, headers={"X-Wnd-Token": tok}).status_code, 400)
                    wipe_r = c.post(f"{base}/api/security/wipe-all", json={"confirm": True}, headers={"X-Wnd-Token": tok})
                    self.assertEqual(wipe_r.status_code, 200)
                    self.assertIsNone(store2.get_app("custom_obsidian"))
                    self.assertFalse(cfg_path.exists())
            finally:
                ctrl.shutdown()

        # --cli --json 子进程验证
        cli_proc = subprocess.run(
            [sys.executable, "-W", "error", "app.py", "--cli", "--profile", "generic_dev", "--json"],
            cwd=str(IMPL_DIR),
            capture_output=True,
            timeout=35.0,
            check=False,
        )
        self.assertEqual(cli_proc.returncode, 0, cli_proc.stderr.decode("utf-8", errors="ignore"))
        cli_payload = json.loads(cli_proc.stdout.decode("utf-8"))
        self.assertIn("overall_status", cli_payload)
        self.assertIn("issues", cli_payload)
        self.assertIn("endpoints", cli_payload)

    def test_causal_engine_and_deep_windows_probes(self) -> None:
        # 1. 有向因果收敛引擎：ORPHAN_PROXY 折叠下游 ROUTE_MISMATCH / MISSING_BYPASS，但保留独立 DEAD_ENV_PROXY
        causal = analyze_causal_chain(
            {
                "issues": [
                    {"severity": "warning", "code": "ROUTE_MISMATCH_STEAM", "title": "Steam 路由偏移", "detail": "test"},
                    {"severity": "critical", "code": "DEAD_ENV_PROXY", "title": "环境变量死端口", "detail": "HTTP_PROXY"},
                    {"severity": "critical", "code": "ORPHAN_PROXY", "title": "孤儿系统代理", "detail": "7890 dead"},
                    {"severity": "warning", "code": "MISSING_BYPASS", "title": "缺直连白名单", "detail": "*.cn"},
                ]
            }
        )
        self.assertTrue(causal["has_root_cause"])
        self.assertEqual(causal["root_cause"]["code"], "ORPHAN_PROXY")
        self.assertEqual({i["code"] for i in causal["cascading_symptoms"]}, {"ROUTE_MISMATCH_STEAM", "MISSING_BYPASS"})
        self.assertEqual([i["code"] for i in causal["independent_issues"]], ["DEAD_ENV_PROXY"])

        # 2. 安全静态 PAC 求值（无 eval）
        pac_src = """
        function FindProxyForURL(url, host) {
            if (shExpMatch(host, "*.cn") || dnsDomainIs(host, "tsinghua.edu.cn")) {
                return "DIRECT";
            }
            return "PROXY 127.0.0.1:7890; DIRECT";
        }
        """
        pac_routes = evaluate_pac_script_for_hosts(pac_src, ["pypi.tuna.tsinghua.edu.cn", "github.com"])
        self.assertEqual(pac_routes["pypi.tuna.tsinghua.edu.cn"], "direct")
        self.assertEqual(pac_routes["github.com"], "proxy")

        # 3. 命令行 CA 证书路径失效检查
        ca_res = inspect_ca_env_conflicts(
            env_vars={"SSL_CERT_FILE": r"C:\missing\cacert.pem", "NODE_EXTRA_CA_CERTS": r"C:\ok\root.pem"},
            path_exists=lambda p: p.endswith("root.pem"),
        )
        self.assertEqual(len(ca_res["broken_ca_vars"]), 1)
        self.assertEqual(ca_res["broken_ca_vars"][0]["key"], "SSL_CERT_FILE")

        # 4. Mihomo 内存运行态只读核验（校验回环、Bearer secret 不泄露）与运行中全局模式冲突检测
        with tempfile.TemporaryDirectory() as tmp:
            yaml_p = Path(tmp) / "clash.yaml"
            yaml_p.write_text("external-controller: 127.0.0.1:9097\nsecret: super-secret-tok\n", encoding="utf-8")
            seen_headers: list[dict[str, str]] = []

            def fake_mihomo_get(url: str, headers: dict[str, str]):
                seen_headers.append(headers)
                return 200, {"mode": "global", "tun": {"enable": False}, "mixed-port": 7897}

            rt = inspect_mihomo_runtime(
                configs=[{"kind": "clash_verge_yaml", "path": yaml_p}],
                http_get=fake_mihomo_get,
            )
            self.assertTrue(rt["found"])
            self.assertEqual(rt["mode"], "global")
            self.assertEqual(seen_headers[0]["Authorization"], "Bearer super-secret-tok")
            self.assertNotIn("super-secret-tok", json.dumps(rt))

            # UWP & Process TCP routing (mocked read-only outputs)
            uwp = inspect_uwp_loopback(runner=lambda: "名称: microsoft.windowscommunicationsapps_123\nName: CanonicalGroupLimited.Ubuntu\n")
            self.assertEqual(uwp["exempt_count"], 2)

            pr = inspect_process_routing(
                "steam",
                proxy_port=7890,
                runner=lambda name: json.dumps([
                    {"LocalAddress": "127.0.0.1", "LocalPort": 51234, "RemoteAddress": "127.0.0.1", "RemotePort": 7890, "State": "Established"},
                    {"LocalAddress": "192.168.1.2", "LocalPort": 51235, "RemoteAddress": "23.63.226.116", "RemotePort": 443, "State": "Established"},
                ]),
            )
            self.assertEqual(pr["via_proxy_count"], 1)
            self.assertEqual(pr["direct_remote_count"], 1)
            with self.assertRaises(ValueError):
                inspect_process_routing("bad; rm -rf /")

            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: ca_res,
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: p == 7890,
                process_checker=lambda names: {"clash-verge.exe": True},
                client_configs_inspector=lambda req, forb: [],
                mihomo_runtime_inspector=lambda procs: rt,
                uwp_inspector=lambda: uwp,
                dns_resolver=lambda host: {"ok": True, "ips": ["1.1.1.1"], "fake_ip": False, "loopback": False},
                http_prober=lambda url, proxy: {"ok": True, "status_code": 200, "latency_ms": 20.0, "error": None},
            )
            codes = {i["code"] for i in rep["issues"]}
            self.assertIn("CLIENT_RUNTIME_MODE_MISMATCH", codes)
            self.assertIn("CA_ENV_CONFLICT", codes)
            self.assertIn("causal", rep)
            self.assertTrue(rep["causal"]["has_root_cause"])

    def test_sse_stream_diff_preview_multi_patch_scoped_launcher_and_mcp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            # 1. 多格式规则补丁与单进程启动器
            snips = generate_rule_snippets(proxy_server="127.0.0.1:7890", app_store=store)
            sb = json.loads(snips["singbox_json"])
            v2 = json.loads(snips["v2rayn_json"])
            self.assertIn("route", sb)
            self.assertEqual(v2[0]["outboundTag"], "direct")

            scoped = generate_scoped_launcher(proxy_server="127.0.0.1:7890", target_cmd="git pull")
            self.assertIn("127.0.0.1:7890", scoped["ps_command"])
            self.assertIn("setlocal", scoped["bat_script"])
            with self.assertRaises(ValueError):
                generate_scoped_launcher(proxy_server="127.0.0.1:7890", target_cmd="git pull\nwhoami")

            # 2. 修复前 Diff 预演（只读不改写系统）
            diff_res = preview_repair_diff(
                report={"issues": [{"code": "ORPHAN_PROXY"}, {"code": "MISSING_BYPASS"}, {"code": "STALE_FAKE_IP_DNS"}]},
                actions=["clear_orphan", "sync_override", "flush_dns"],
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:17890", "proxy_override": "localhost"},
                env_reader=lambda: {},
                tcp_checker=lambda h, p: False,
            )
            self.assertTrue(diff_res["ok"])
            self.assertTrue(diff_res["has_changes"])
            self.assertEqual({d["action"] for d in diff_res["diffs"]}, {"clear_orphan", "sync_override", "flush_dns"})

            # 3. 真实流式事件流 + SSE / Diff / Scoped / ProcessRoute HTTP 接口
            mock_rep = {
                "checked_at": "2026-12-04T02:00:00+00:00",
                "deep_mode": False,
                "custom_proxy": None,
                "selected_apps": [{"id": "steam", "name": "Steam"}],
                "overall_status": "warning",
                "wininet": {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "port_alive": True, "orphan_proxy": False, "override_health": {"missing_required": ["*.cn"], "dangerous_bypass": []}},
                "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}, "dead_vars": []}, "dev_tool_proxies": {"entries": [], "dead_entries": []}, "ca_env": {"broken_ca_vars": []}, "tun_adapters": {"active_count": 0}, "hosts": {"total_active_lines": 0, "conflicts": []}},
                "clients": {"active_processes": ["Clash.exe"], "detected_configs": []},
                "issues": [{"severity": "warning", "code": "MISSING_BYPASS", "title": "缺失直连", "detail": "*.cn"}],
                "endpoints": [{"id": "cn_mirror", "category": "国内源", "name": "清华 PyPI", "host": "pypi.tuna.tsinghua.edu.cn", "url": "https://pypi.tuna.tsinghua.edu.cn/simple/", "expected_route": "direct", "note": "test", "effective_route": "proxy", "route_matches_expectation": False, "dns": {"ok": True, "ips": ["101.6.15.130"]}, "direct": {"ok": True, "status_code": 200, "latency_ms": 15.0}, "proxy": {"ok": True, "status_code": 200, "latency_ms": 80.0}}],
                "causal": {"has_root_cause": True, "root_cause": {"code": "MISSING_BYPASS", "layer": "Layer 3"}, "cascading_symptoms": [], "independent_issues": [], "summary_text": "test"},
            }
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: dict(mock_rep),
                process_route_fn=lambda name, port: {"ok": True, "process": name, "proxy_port": port, "via_proxy_count": 2, "direct_remote_count": 0, "remote_samples": [], "verdict": "ok"},
                server_config_path=Path(tmp) / "sc.json",
                backup_dir=Path(tmp) / "bk",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=8.0) as c:
                    tok = self._csrf_token(c, base)
                    sse_r = c.get(f"{base}/api/diagnostics/stream")
                    self.assertEqual(sse_r.status_code, 200)
                    self.assertIn("text/event-stream", sse_r.headers.get("Content-Type", ""))
                    self.assertIn("event: wininet_winhttp", sse_r.text)
                    self.assertIn("event: endpoint_probe", sse_r.text)
                    self.assertIn("event: causal_summary", sse_r.text)

                    pr_r = c.get(f"{base}/api/diagnostics/process-route?name=steam&port=7890")
                    self.assertEqual(pr_r.status_code, 200)
                    self.assertEqual(pr_r.json()["via_proxy_count"], 2)

                    sc_r = c.post(f"{base}/api/repair/scoped-launcher", json={"proxy_server": "127.0.0.1:7890", "target_cmd": "git status"}, headers={"X-Wnd-Token": tok})
                    self.assertEqual(sc_r.status_code, 200)
                    self.assertIn("git status", sc_r.json()["ps_command"])

                    df_r = c.post(f"{base}/api/repair/preview-diff", json={"actions": ["flush_dns"], "report": mock_rep}, headers={"X-Wnd-Token": tok})
                    self.assertEqual(df_r.status_code, 200)
                    self.assertEqual(df_r.json()["diffs"][0]["action"], "flush_dns")
            finally:
                ctrl.shutdown()

            # 4. 纯标准库只读 MCP JSON-RPC 2.0 闭环 & --mcp CLI 子进程验证
            reqs = "\n".join([
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "match_network_error", "arguments": {"error_text": "ERR_PROXY_CONNECTION_FAILED"}}}),
                json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "generate_bypass_patch", "arguments": {"client_format": "singbox", "proxy_server": "127.0.0.1:7890"}}}),
            ]) + "\n"
            mcp_proc = subprocess.run(
                [sys.executable, "-W", "error", "app.py", "--mcp"],
                input=reqs.encode("utf-8"),
                cwd=str(IMPL_DIR),
                capture_output=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(mcp_proc.returncode, 0, mcp_proc.stderr.decode("utf-8", errors="ignore"))
            mcp_lines = [json.loads(ln) for ln in mcp_proc.stdout.decode("utf-8").splitlines() if ln.strip()]
            self.assertEqual([m["id"] for m in mcp_lines], [1, 2, 3, 4])
            tool_names = [t["name"] for t in mcp_lines[1]["result"]["tools"]]
            self.assertEqual(
                tool_names,
                [
                    "diagnose_windows_network",
                    "match_network_error",
                    "generate_bypass_patch",
                    "inspect_process_route",
                    "inspect_clash_kernel",
                    "inspect_clash_rule_hits",
                    "audit_clash_subscription",
                    "diff_diagnostic_reports",
                    "inspect_dev_env_proxies",
                    "audit_singbox_config",
                    "explain_network_symptom",
                ],
            )
            err_call = json.loads(mcp_lines[2]["result"]["content"][0]["text"])
            self.assertTrue(err_call["matched"])
            sb_call = json.loads(mcp_lines[3]["result"]["content"][0]["text"])
            self.assertIn("route", json.loads(sb_call["patch"]))

    def test_p0_p1_layer0_readonly_ca_devtool_repair_single_app_issue_md_and_ai_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. AppRuleStore(read_only=True) 零磁盘副作用
            ro_db = Path(tmp) / "never_created" / "apps.db"
            ro_store = AppRuleStore(db_path=ro_db, read_only=True)
            self.assertGreaterEqual(len(ro_store.list_apps()), 7)
            self.assertIsNotNone(ro_store.get_app("steam"))
            self.assertFalse(ro_db.parent.exists())

            # 2. Layer 0 网关/DNS + 多网关冲突 + WPAD + IPv6 黑洞探测
            nb = inspect_network_adapters_and_dns(
                runner=lambda: json.dumps({
                    "ifaces": [{"Name": "Wi-Fi"}, {"Name": "Ethernet"}],
                    "routes4": [{"InterfaceAlias": "Wi-Fi", "NextHop": "192.168.1.1"}, {"InterfaceAlias": "Ethernet", "NextHop": "10.0.0.1"}],
                    "routes6": [],
                    "dns": [{"InterfaceAlias": "Wi-Fi", "ServerAddresses": ["223.5.5.5"]}],
                })
            )
            self.assertTrue(nb["ok"])
            self.assertTrue(nb["multi_gateway_conflict"])
            self.assertFalse(nb["has_ipv6_gateway"])
            self.assertEqual(nb["dns_servers"], ["223.5.5.5"])

            store = AppRuleStore(db_path=Path(tmp) / "rw_apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "proxy_override": "localhost", "auto_detect": 1},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [{"tool": "git", "key": "http.proxy", "value": "http://127.0.0.1:17890", "alive": False}], "dead_entries": ["git http.proxy=http://127.0.0.1:17890"]},
                ca_env_inspector=lambda: {"checked": 1, "broken_ca_vars": [{"key": "SSL_CERT_FILE", "path": r"C:\missing.pem"}], "valid_ca_vars": []},
                network_base_inspector=lambda: nb,
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: False,
                process_checker=lambda names: {},
                client_configs_inspector=lambda req, forb: [],
                dns_resolver=lambda host: {"ok": True, "ips": ["104.18.0.1", "2606:4700::1"], "fake_ip": False, "loopback": False, "has_ipv6": True},
                http_prober=lambda url, proxy: {"ok": True, "status_code": 200, "latency_ms": 20.0, "error": None},
            )
            codes = {i["code"] for i in rep["issues"]}
            self.assertIn("MULTI_GATEWAY_CONFLICT", codes)
            self.assertIn("WPAD_AUTO_DETECT_ON", codes)
            self.assertIn("IPV6_BLACKHOLE_RISK", codes)
            plan_ids = {p["id"] for p in compute_auto_fix_plan(rep)}
            self.assertIn("clear_ca_env", plan_ids)
            self.assertIn("clear_dev_tool", plan_ids)

            # 3. CA 与 Git/npm 安全清理（带备份）+ 多协议单进程启动器
            bdir = Path(tmp) / "backups"
            deleted_env: list[str] = []
            ca_res = clear_dead_ca_env_vars(
                env_reader=lambda: {"SSL_CERT_FILE": r"C:\missing.pem"},
                env_deleter=lambda k: deleted_env.append(k),
                notifier=lambda: True,
                ca_inspector=lambda: {"broken_ca_vars": [{"key": "SSL_CERT_FILE", "path": r"C:\missing.pem"}]},
                backup_dir=bdir,
            )
            self.assertTrue(ca_res["changed"])
            self.assertEqual(deleted_env, ["SSL_CERT_FILE"])

            npmrc = Path(tmp) / ".npmrc"
            npmrc.write_text("proxy=http://127.0.0.1:17890\nregistry=https://registry.npmmirror.com/\n", encoding="utf-8")
            unset_calls: list[str] = []
            dt_res = clear_dead_dev_tool_proxies(
                tcp_checker=lambda h, p: False,
                dev_inspector=lambda: {
                    "entries": [
                        {"tool": "git", "key": "http.proxy", "alive": False},
                        {"tool": "npm", "key": "proxy", "alive": False},
                    ]
                },
                git_unset_runner=lambda k: (unset_calls.append(k), 0)[1],
                npmrc_path=npmrc,
                backup_dir=bdir,
            )
            self.assertTrue(dt_res["changed"])
            self.assertEqual(unset_calls, ["http.proxy"])
            self.assertNotIn("17890", npmrc.read_text(encoding="utf-8"))
            self.assertIn("npmmirror", npmrc.read_text(encoding="utf-8"))

            s5 = generate_scoped_launcher("127.0.0.1:10808", target_cmd="git pull", protocol="socks5h")
            self.assertIn("socks5h://127.0.0.1:10808", s5["ps_command"])

            # 4. 强化脱敏正则 + GitHub Issue Markdown + 多轮 AI 流式问答
            masked = mask_secret("Cookie: sid=xyz999\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234\nX-Api-Key: abcdef123456")
            self.assertNotIn("xyz999", masked)
            self.assertNotIn("sig1234", masked)
            self.assertNotIn("abcdef123456", masked)

            issue_md = format_github_issue_markdown(rep)
            self.assertIn("NetCompass 匿名诊断摘要", issue_md)
            self.assertIn("<details>", issue_md)

            def ai_stream_handler(request: httpx.Request) -> httpx.Response:
                body_obj = json.loads(request.content.decode("utf-8"))
                self.assertGreaterEqual(len(body_obj["messages"]), 4)
                sse_bytes = (
                    b'data: {"choices":[{"delta":{"content":"First "}}]}\n\n'
                    b'data: {"choices":[{"delta":{"content":"Answer"}}]}\n\n'
                    b"data: [DONE]\n\n"
                )
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_bytes)

            with httpx.Client(transport=httpx.MockTransport(ai_stream_handler)) as hc:
                evs = list(
                    iter_diagnose_with_api_key(
                        report=rep,
                        base_url="https://api.openai.com/v1",
                        model="gpt-4o-mini",
                        api_key="sk-test-12345678",
                        user_question="follow up question",
                        history=[{"role": "user", "content": "q1"}, {"role": "assistant", "content": "a1"}],
                        http_client=hc,
                    )
                )
            self.assertEqual([e[0] for e in evs], ["delta", "delta", "done"])
            self.assertEqual(evs[-1][1]["diagnosis_markdown"], "First Answer")

            # 5. 新增 HTTP 接口联调 (/diagnostics/single, /clear-ca-env, /clear-dev-tool, /issue-markdown, /ai/diagnose-stream)
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: dict(rep),
                clear_ca_fn=lambda: {"ok": True, "changed": True, "removed": ["SSL_CERT_FILE"], "message": "ca cleared"},
                clear_dev_tool_fn=lambda: {"ok": True, "changed": True, "removed": ["git http.proxy"], "message": "dev cleared"},
                ai_stream_fn=lambda **kw: iter([("delta", {"text": "Streamed "}), ("done", {"ok": True, "model": "mock", "diagnosis_markdown": "Streamed OK"})]),
                server_config_path=Path(tmp) / "sc.json",
                backup_dir=bdir,
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=6.0) as c:
                    tok = self._csrf_token(c, base)
                    sg = c.get(f"{base}/api/diagnostics/single?app_id=steam")
                    self.assertEqual(sg.status_code, 200)
                    self.assertEqual(sg.json()["app"]["id"], "steam")
                    self.assertEqual(c.get(f"{base}/api/diagnostics/single?app_id=missing_xyz").status_code, 404)

                    self.assertTrue(c.post(f"{base}/api/repair/clear-ca-env", json={}, headers={"X-Wnd-Token": tok}).json()["changed"])
                    self.assertTrue(c.post(f"{base}/api/repair/clear-dev-tool", json={}, headers={"X-Wnd-Token": tok}).json()["changed"])
                    im = c.post(f"{base}/api/issue-markdown", json={"report": rep}, headers={"X-Wnd-Token": tok})
                    self.assertEqual(im.status_code, 200)
                    self.assertIn("<details>", im.json()["markdown"])

                    ais = c.post(
                        f"{base}/api/ai/diagnose-stream",
                        json={"report": rep, "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "api_key": "sk-12345678", "user_question": "hi"},
                        headers={"X-Wnd-Token": tok},
                    )
                    self.assertEqual(ais.status_code, 200)
                    self.assertIn("text/event-stream", ais.headers.get("Content-Type", ""))
                    self.assertIn("event: delta", ais.text)
                    self.assertIn("event: done", ais.text)
            finally:
                ctrl.shutdown()

    def test_probe_confirm_on_fail_and_stability_grading(self) -> None:
        # 1. 快速顺畅：单次成功且 <2200ms 不做额外重试，stability == "stable"
        calls_fast = {"n": 0}
        def _fast_probe(u: str, px: object) -> dict[str, object]:
            calls_fast["n"] += 1
            return {"ok": True, "status_code": 200, "latency_ms": 92.0, "error": None}
        fast_res = probe_endpoint_with_confirm("https://store.steampowered.com/", "http://127.0.0.1:7890", _fast_probe, deep=False)
        self.assertEqual(calls_fast["n"], 1)
        self.assertEqual(fast_res["stability"], "stable")
        self.assertEqual(fast_res["ok_count"], 1)
        self.assertEqual(fast_res["attempts"], 1)

        # 2. 瞬时波动（第1次超时、第2次复核通过）：不判为死节点，标为 flaky（1/2 可达）
        seq_flaky = [
            {"ok": False, "status_code": None, "latency_ms": 3500.0, "error": "超时"},
            {"ok": True, "status_code": 200, "latency_ms": 480.0, "error": None},
        ]
        idx_flaky = {"i": 0}
        def _flaky_probe(u: str, px: object) -> dict[str, object]:
            cur = seq_flaky[min(idx_flaky["i"], len(seq_flaky) - 1)]
            idx_flaky["i"] += 1
            return cur
        flaky_res = probe_endpoint_with_confirm("https://steamcommunity.com/", "http://127.0.0.1:7890", _flaky_probe, deep=False)
        self.assertEqual(idx_flaky["i"], 2)
        self.assertTrue(flaky_res["ok"])
        self.assertEqual(flaky_res["attempts"], 2)
        self.assertEqual(flaky_res["ok_count"], 1)
        self.assertEqual(flaky_res["loss_pct"], 50.0)
        self.assertEqual(flaky_res["stability"], "flaky")
        self.assertEqual(flaky_res["last_error"], "超时")

        # 3. 确认不可达：两次复核均失败 -> stability == "down"
        down_res = probe_endpoint_with_confirm(
            "https://steamcommunity.com/",
            "http://127.0.0.1:7890",
            lambda u, px: {"ok": False, "status_code": None, "latency_ms": 3500.0, "error": "超时"},
            deep=False,
        )
        self.assertFalse(down_res["ok"])
        self.assertEqual(down_res["attempts"], 2)
        self.assertEqual(down_res["ok_count"], 0)
        self.assertEqual(down_res["loss_pct"], 100.0)
        self.assertEqual(down_res["stability"], "down")

        # 4. 超高延迟（>= 4000ms）：严禁归为 stable/顺畅，必须降级为 congested
        congested_res = summarize_probe_samples([{"ok": True, "status_code": 200, "latency_ms": 19256.2, "error": None}])
        self.assertEqual(congested_res["stability"], "congested")


if __name__ == "__main__":
    unittest.main(verbosity=2)
