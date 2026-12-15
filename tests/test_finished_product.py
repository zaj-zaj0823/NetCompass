"""NetCompass v0.2.0 完成品全链路回归与边界测试集。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import httpx

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ai_doctor import compute_auto_fix_plan, list_ai_models, match_error_text, test_ai_connection
from app import build_mcp_client_configs, make_handler
from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from config import APP_VERSION
from net_probe import compute_health_score, discover_local_proxy_ports, probe_single_url
from repair import (
    add_custom_bypass_domains,
    disable_wpad_autodetect,
    generate_rule_snippets,
    list_backups,
    open_client_config_folder,
    preview_client_bypass_sync,
    preview_repair_diff,
    read_backup_detail,
    repoint_proxy_to_alive_port,
    restore_backup,
    run_safe_auto_fix,
    sync_client_bypass_config,
)


class TestFinishedProductV02(unittest.TestCase):
    def test_01_wpad_disable_backup_restore_and_autofix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            reg_state: dict[str, Any] = {
                "supported": True,
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7890",
                "proxy_override": "localhost;<local>",
                "auto_config_url": "",
                "auto_detect": 1,
            }

            def _reader() -> dict[str, Any]:
                return dict(reg_state)

            def _writer(name: str, val: Any, _vtype: str) -> None:
                mapping = {
                    "ProxyEnable": "proxy_enable",
                    "ProxyServer": "proxy_server",
                    "ProxyOverride": "proxy_override",
                    "AutoConfigURL": "auto_config_url",
                    "AutoDetect": "auto_detect",
                }
                reg_state[mapping[name]] = val

            res = disable_wpad_autodetect(
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["changed"])
            self.assertTrue(res["verified_persisted"])
            self.assertEqual(reg_state["auto_detect"], 0)

            # 再次调用幂等
            res2 = disable_wpad_autodetect(
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertFalse(res2["changed"])

            # 还原备份应同时恢复 AutoDetect=1
            bk_name = Path(res["backup_path"]).name
            restored = restore_backup(
                bk_name,
                backup_dir=bdir,
                reg_writer=_writer,
                notifier=lambda: True,
            )
            self.assertTrue(restored["ok"])
            self.assertEqual(reg_state["auto_detect"], 1)

            # 联动检查：causal / auto_fix_plan / preview_diff / run_safe_auto_fix
            rep = {
                "wininet": _reader(),
                "layers": {},
                "issues": [{"code": "WPAD_AUTO_DETECT_ON", "severity": "warning", "title": "WPAD 开启", "detail": "AutoDetect=1"}],
            }
            causal = analyze_causal_chain(rep)
            self.assertTrue(causal["has_root_cause"])
            self.assertEqual(causal["root_cause"]["fix_action"], "disable_wpad")

            plan = compute_auto_fix_plan(rep)
            self.assertTrue(any(p["id"] == "disable_wpad" for p in plan))

            diff = preview_repair_diff(rep, actions=["disable_wpad"], wininet_reader=_reader)
            self.assertTrue(diff["has_changes"])
            self.assertEqual(diff["diffs"][0]["action"], "disable_wpad")

            fix_res = run_safe_auto_fix(
                rep,
                actions=["disable_wpad"],
                disable_wpad_fn=lambda: disable_wpad_autodetect(
                    wininet_reader=_reader,
                    reg_writer=_writer,
                    notifier=lambda: True,
                    backup_dir=bdir,
                ),
            )
            self.assertTrue(fix_res["changed"])
            self.assertEqual(reg_state["auto_detect"], 0)

    def test_02_custom_bypass_domains_validation_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            reg_state: dict[str, Any] = {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7890",
                "proxy_override": "localhost;*.cn;<local>",
                "auto_config_url": "",
                "auto_detect": 0,
            }

            def _writer(name: str, val: Any, _vtype: str) -> None:
                if name == "ProxyOverride":
                    reg_state["proxy_override"] = val

            for bad in ("", "   ", "*", "*.*", "*.*.*.*", "**.com", "*.com", "a.com; rm -rf /", "bad space.local"):
                with self.assertRaises(ValueError):
                    add_custom_bypass_domains(
                        bad,
                        wininet_reader=lambda: dict(reg_state),
                        reg_writer=_writer,
                        notifier=lambda: True,
                        backup_dir=bdir,
                    )

            ok_res = add_custom_bypass_domains(
                "*.corp.local, *.pku.edu.cn\n*.CORP.LOCAL",
                wininet_reader=lambda: dict(reg_state),
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(ok_res["ok"])
            self.assertTrue(ok_res["changed"])
            self.assertEqual(ok_res["added"], ["*.corp.local", "*.pku.edu.cn"])
            self.assertIn("*.corp.local", reg_state["proxy_override"])
            self.assertTrue(reg_state["proxy_override"].endswith("<local>"))

            # 重复追加不产生无谓写盘
            dup_res = add_custom_bypass_domains(
                ["*.corp.local"],
                wininet_reader=lambda: dict(reg_state),
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertFalse(dup_res["changed"])

    def test_03_backup_detail_reader_and_traversal_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            (bdir / "wininet-backup-20261204-120000-aa11.json").write_text(
                json.dumps({"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "<local>", "auto_detect": 1}),
                encoding="utf-8",
            )
            (bdir / "env-backup-20261204-120001-bb22.json").write_text(
                json.dumps({"HTTP_PROXY": "http://127.0.0.1:7890"}),
                encoding="utf-8",
            )
            (bdir / "devtool-backup-20261204-120002-cc33.json").write_text(
                json.dumps({"kind": "dev_tool_proxy_snapshot", "dead_entries": [{"tool": "git", "key": "http.proxy"}]}),
                encoding="utf-8",
            )

            w_det = read_backup_detail("wininet-backup-20261204-120000-aa11.json", backup_dir=bdir)
            self.assertTrue(w_det["ok"] and w_det["restorable"] and w_det["kind"] == "wininet")

            e_det = read_backup_detail("env-backup-20261204-120001-bb22.json", backup_dir=bdir)
            self.assertTrue(e_det["ok"] and e_det["restorable"] and e_det["kind"] == "env")

            d_det = read_backup_detail("devtool-backup-20261204-120002-cc33.json", backup_dir=bdir)
            self.assertTrue(d_det["ok"] and (not d_det["restorable"]) and d_det["kind"] == "devtool")

            for bad_name in ("../wininet-backup-1.json", "other.json", "a/b.json", ""):
                with self.assertRaises(ValueError):
                    read_backup_detail(bad_name, backup_dir=bdir)
            with self.assertRaises(FileNotFoundError):
                read_backup_detail("wininet-backup-nonexistent.json", backup_dir=bdir)

    def test_04_ai_connection_quick_test_and_ssrf(self) -> None:
        synthetic_token = "tok" + "_unit_test_dummy_999999"

        # SSRF 与明文协议拦截
        with self.assertRaises(ValueError):
            test_ai_connection("http://api.openai.com/v1", "gpt-4o-mini", synthetic_token)
        with self.assertRaises(ValueError):
            test_ai_connection("https://169.254.169.254/v1", "gpt-4o-mini", synthetic_token)

        # 200 OK
        def _ok_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})

        with httpx.Client(transport=httpx.MockTransport(_ok_handler)) as cli:
            res = test_ai_connection(
                "http://127.0.0.1:11434/v1",
                "qwen2.5:7b",
                "",
                proxy_mode="direct",
                http_client=cli,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["reply_preview"], "OK")

        # 401 / 404 明确中文提示
        for code, kw in ((401, "401"), (404, "404"), (429, "429")):
            def _err_handler(_req: httpx.Request, c: int = code) -> httpx.Response:
                return httpx.Response(c, text="error")

            with httpx.Client(transport=httpx.MockTransport(_err_handler)) as cli:
                res = test_ai_connection(
                    "http://127.0.0.1:11434/v1",
                    "test-model",
                    synthetic_token,
                    http_client=cli,
                )
                self.assertFalse(res["ok"])
                self.assertIn(kw, res["error"])

        # 非 OpenAI HTML 200 与畸形 message 必须判为失败而非假阳性 ok
        with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="<html>login</html>"))) as cli:
            html_res = test_ai_connection("http://127.0.0.1:11434/v1", "m", "", http_client=cli)
            self.assertFalse(html_res["ok"])
            self.assertIn("JSON", html_res["error"])

        with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"choices": [{"message": "bad"}]}))) as cli:
            bad_msg_res = test_ai_connection("http://127.0.0.1:11434/v1", "m", "", http_client=cli)
            self.assertFalse(bad_msg_res["ok"])

    def test_05_probe_single_url_and_ssrf_guard(self) -> None:
        for bad in (
            "http://127.0.0.1:8766/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://167772161/",
            "https://user:pass@example.com/",
            "ftp://example.com",
        ):
            with self.assertRaises(ValueError):
                probe_single_url(bad)

        # DNS 解析到内网 IP 必须拦截
        with self.assertRaises(ValueError):
            probe_single_url(
                "https://lan.example.com/",
                dns_resolver=lambda _h: {"ok": True, "ips": ["10.0.0.5"]},
                http_prober=lambda _u, _p: {"ok": True, "status_code": 200, "latency_ms": 10.0},
            )

        # Clash/TUN Fake-IP 198.18.0.0/15 允许放行
        fakeip_res = probe_single_url(
            "https://github.com/",
            wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": ""},
            dns_resolver=lambda _h: {"ok": True, "ips": ["198.18.0.12"]},
            http_prober=lambda _u, _p: {"ok": True, "status_code": 200, "latency_ms": 80.0},
        )
        self.assertTrue(fakeip_res["ok"])

        def _fake_http(url: str, proxy_url: str | None) -> dict[str, Any]:
            if proxy_url:
                return {"ok": True, "status_code": 200, "latency_ms": 180.0}
            return {"ok": False, "error": "timeout"}

        res = probe_single_url(
            "example.com/status",
            wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890"},
            tcp_checker=lambda _h, _p: True,
            dns_resolver=lambda _h: {"ok": True, "ips": ["93.184.216.34"]},
            http_prober=_fake_http,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["url"], "https://example.com/status")
        self.assertEqual(res["recommended_route"], "proxy")

    def test_06_http_v02_endpoints_edit_app_and_mcp_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            store = AppRuleStore(db_path=td_path / "test.db")
            bdir = td_path / "backups"
            bdir.mkdir()
            (bdir / "wininet-backup-20261204-120000-test.json").write_text(
                json.dumps({"proxy_enable": 0, "proxy_server": "", "proxy_override": "<local>", "auto_detect": 1}),
                encoding="utf-8",
            )
            csrf = "test-csrf-token-v02"

            handler = make_handler(
                app_store=store,
                diag_fn=lambda _p, _a: {
                    "checked_at": "2026-12-04T00:00:00Z",
                    "overall_status": "healthy",
                    "overall_label": "正常",
                    "selected_apps": [],
                    "wininet": {"proxy_enable": 0, "proxy_server": "", "proxy_override": "<local>", "port_alive": False, "orphan_proxy": False},
                    "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
                    "clients": {"active_processes": [], "detected_configs": []},
                    "issues": [],
                    "endpoints": [],
                },
                disable_wpad_fn=lambda: {"ok": True, "changed": True, "message": "WPAD disabled"},
                add_bypass_fn=lambda d: {"ok": True, "changed": True, "added": [str(d)], "message": "added"},
                probe_url_fn=lambda u: {"ok": True, "url": u, "recommended_route": "proxy", "summary": "ok"},
                open_client_folder_fn=lambda c: {"ok": True, "client": c or "FlClash", "message": "opened"},
                ai_test_fn=lambda **_kw: {"ok": True, "latency_ms": 42.0, "route": "直连", "message": "ok"},
                csrf_token=csrf,
                backup_dir=bdir,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_port
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"

                def _get(path: str) -> Any:
                    with urlopen(Request(base + path, headers={"Host": f"127.0.0.1:{port}"}), timeout=5) as r:
                        return json.loads(r.read().decode("utf-8"))

                def _post(path: str, data: dict[str, Any]) -> Any:
                    raw = json.dumps(data).encode("utf-8")
                    req = Request(
                        base + path,
                        data=raw,
                        method="POST",
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": base,
                            "Content-Type": "application/json",
                            "X-Wnd-Token": csrf,
                        },
                    )
                    with urlopen(req, timeout=5) as r:
                        return json.loads(r.read().decode("utf-8"))

                health = _get("/api/health")
                self.assertEqual(health["version"], APP_VERSION)

                boot = _get("/api/bootstrap")
                self.assertEqual(boot["version"], APP_VERSION)

                mcp_cfg = _get("/api/mcp/config")
                self.assertTrue(mcp_cfg["ok"])
                parsed_cursor = json.loads(mcp_cfg["cursor_json"])
                self.assertIn("netcompass", parsed_cursor["mcpServers"])
                self.assertIn("mcp_servers.netcompass", mcp_cfg["codex_toml"])
                self.assertIn("claude mcp add", mcp_cfg["claude_cli"])

                det = _get("/api/backups/detail?filename=wininet-backup-20261204-120000-test.json")
                self.assertTrue(det["ok"] and det["restorable"])

                with self.assertRaises(HTTPError) as ctx_400:
                    _get("/api/backups/detail?filename=../evil.json")
                self.assertEqual(ctx_400.exception.code, 400)
                ctx_400.exception.close()

                # 自定义 App 新建与原地编辑
                created = _post("/api/apps", {
                    "name": "MyTool",
                    "category": "自定义",
                    "endpoints": [{"name": "MyTool", "url": "https://example.com/", "expected_route": "proxy"}],
                })
                cid = created["app"]["id"]
                updated = _post("/api/apps", {
                    "id": cid,
                    "name": "MyTool Edited",
                    "category": "办公",
                    "required_bypass": ["*.example.cn"],
                    "endpoints": [{"name": "MyTool Edited", "url": "https://example.org/", "expected_route": "direct"}],
                })
                self.assertEqual(updated["app"]["id"], cid)
                self.assertEqual(updated["app"]["name"], "MyTool Edited")
                self.assertEqual(updated["app"]["endpoints"][0]["expected_route"], "direct")

                self.assertTrue(_post("/api/repair/disable-wpad", {})["changed"])
                self.assertTrue(_post("/api/repair/add-bypass", {"domains": "*.corp.local"})["changed"])
                self.assertTrue(_post("/api/apps/probe-url", {"url": "https://example.com/"})["ok"])
                self.assertTrue(_post("/api/clients/open-folder", {"client": "FlClash"})["ok"])
                self.assertTrue(_post("/api/ai/test-connection", {"base_url": "http://127.0.0.1:11434/v1", "model": "m"})["ok"])

                exported = _post("/api/export.json", {"report": {"overall_status": "healthy", "issues": [], "endpoints": [], "wininet": {}}})
                self.assertIn("plain_summary", exported)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_07_cli_version_and_list_apps_subprocess(self) -> None:
        p_ver = subprocess.run(
            [sys.executable, str(ROOT_DIR / "app.py"), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        self.assertEqual(p_ver.returncode, 0)
        self.assertIn(APP_VERSION, p_ver.stdout)

        p_list = subprocess.run(
            [sys.executable, str(ROOT_DIR / "app.py"), "--list-apps"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        self.assertEqual(p_list.returncode, 0)
        self.assertIn("steam", p_list.stdout)
        self.assertIn("github_dev", p_list.stdout)

        # 实测批处理启动脚本语法与参数透传（防未转义括号导致 cmd 语法崩溃）
        bat_path = ROOT_DIR / "启动NetCompass.bat"
        p_bat = subprocess.run(
            ["cmd", "/c", str(bat_path), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        self.assertEqual(p_bat.returncode, 0, msg=f"bat stderr={p_bat.stderr}")
        self.assertIn(APP_VERSION, p_bat.stdout)

        cfg = build_mcp_client_configs()
        self.assertTrue(cfg["ok"])

    def test_08_app_store_self_heals_if_db_truncated_at_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "live.db"
            store = AppRuleStore(db_path=db)
            self.assertGreater(len(store.list_apps()), 0)
            # 模拟服务运行期间数据库文件被清空为 0 字节
            db.write_bytes(b"")
            self.assertEqual(db.stat().st_size, 0)
            apps_after = store.list_apps()
            self.assertGreater(len(apps_after), 0)
            self.assertGreater(db.stat().st_size, 0)

    def test_09_safe_override_snippets_and_open_client_folder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            store = AppRuleStore(db_path=td_path / "sn.db")
            sn = generate_rule_snippets(proxy_server="127.0.0.1:7890", app_store=store)
            self.assertIn("prepend-rules:", sn["clash_prepend_yaml"])
            self.assertIn("function main(config)", sn["clash_js_script"])
            self.assertTrue(len(sn["bypass_domains_text"]) > 0)
            self.assertNotIn("DOMAIN-SUFFIX,", sn["bypass_domains_text"])
            self.assertIn("rules:", sn["clash_yaml"])

            # 只读定位配置文件目录：白名单匹配 + 未知客户端拦截 + JSON 状态文件提醒
            yaml_f = td_path / "verge.yaml"
            yaml_f.write_text("enable_system_proxy: true\n", encoding="utf-8")
            json_f = td_path / "shared_preferences.json"
            json_f.write_text("{}", encoding="utf-8")
            opened: list[list[str]] = []

            def _mock_cfgs() -> list[dict[str, Any]]:
                return [
                    {"name": "Clash Verge Rev", "path": str(yaml_f)},
                    {"name": "CuteCloud / FlClash", "path": str(json_f)},
                ]

            r1 = open_client_config_folder(
                "Clash Verge Rev",
                configs_provider=_mock_cfgs,
                explorer_runner=lambda cmd: (opened.append(cmd) or 0),
            )
            self.assertTrue(r1["ok"])
            self.assertFalse(r1["is_internal_json"])
            self.assertEqual(opened[0][0], "explorer.exe")
            self.assertIn("verge.yaml", opened[0][1])

            r2 = open_client_config_folder(
                "CuteCloud",
                configs_provider=_mock_cfgs,
                explorer_runner=lambda cmd: (opened.append(cmd) or 0),
            )
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["is_internal_json"])

            with self.assertRaises(FileNotFoundError):
                open_client_config_folder(
                    "NonExistentClient",
                    configs_provider=_mock_cfgs,
                    explorer_runner=lambda _cmd: 0,
                )

    def test_10_port_discovery_repoint_health_score_and_context_symptom(self) -> None:
        # HTTP/Mixed 端口应优先排在 SOCKS-only 端口（如 10808）前面，且携带 protocol 标记
        found = discover_local_proxy_ports(
            tcp_checker=lambda _h, p: p in (7897, 10808, 10809),
            exclude_port=7890,
        )
        self.assertEqual([x["port"] for x in found], [7897, 10809, 10808])
        self.assertEqual([x["protocol"] for x in found], ["http", "http", "socks5"])

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            reg: dict[str, Any] = {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7890",
                "proxy_override": "<local>",
                "auto_config_url": "",
                "auto_detect": 0,
            }

            def _writer(name: str, val: Any, _t: str) -> None:
                m = {"ProxyEnable": "proxy_enable", "ProxyServer": "proxy_server"}
                reg[m[name]] = val

            blocked = repoint_proxy_to_alive_port(
                7890,
                wininet_reader=lambda: dict(reg),
                tcp_checker=lambda _h, p: p == 7897,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertFalse(blocked["ok"])
            self.assertTrue(blocked["blocked"])

            ok_res = repoint_proxy_to_alive_port(
                7897,
                wininet_reader=lambda: dict(reg),
                tcp_checker=lambda _h, p: p == 7897,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(ok_res["ok"] and ok_res["changed"] and ok_res["verified_persisted"])
            self.assertEqual(reg["proxy_server"], "127.0.0.1:7897")

            # SOCKS-only 端口（10808）必须自动写入 WinINet socks= 前缀，避免裸写导致 HTTP 断网
            ok_socks = repoint_proxy_to_alive_port(
                10808,
                wininet_reader=lambda: dict(reg),
                tcp_checker=lambda _h, p: p == 10808,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(ok_socks["ok"] and ok_socks["changed"] and ok_socks["verified_persisted"])
            self.assertEqual(reg["proxy_server"], "socks=127.0.0.1:10808")

        # 健康评分边界检验
        s_ok = compute_health_score({"issues": [], "endpoints": [{"effective_route": "direct", "direct": {"ok": True, "stability": "stable"}}]})
        self.assertGreaterEqual(s_ok["score"], 95)
        self.assertEqual(s_ok["grade"], "S")

        # 端点实测失败但 issues 为空时，不得被错误钳位到 95 分
        s_ep_fail = compute_health_score({
            "issues": [],
            "endpoints": [
                {"effective_route": "direct", "direct": {"ok": False, "stability": "down"}},
                {"effective_route": "direct", "direct": {"ok": False, "stability": "down"}},
            ],
        })
        self.assertLess(s_ep_fail["score"], 95)

        s_crit = compute_health_score({
            "issues": [{"code": "PROXY_PORT_MISMATCH", "severity": "critical", "title": "错配"}],
            "endpoints": [],
        })
        self.assertLessEqual(s_crit["score"], 62)

        # PROXY_PORT_MISMATCH 与 ORPHAN_PROXY 共存时不得双重重复扣分
        s_mismatch_orphan = compute_health_score({
            "issues": [
                {"code": "PROXY_PORT_MISMATCH", "severity": "critical", "title": "错配"},
                {"code": "ORPHAN_PROXY", "severity": "critical", "title": "孤儿代理"},
            ],
            "endpoints": [],
        })
        self.assertEqual(s_mismatch_orphan["score"], s_crit["score"])

        s_all_down = compute_health_score({
            "issues": [{"code": "NETWORK_UNREACHABLE_ALL", "severity": "critical", "title": "断网"}],
            "endpoints": [],
        })
        self.assertLessEqual(s_all_down["score"], 20)

        s_captive = compute_health_score({
            "issues": [{"code": "CAPTIVE_PORTAL_DETECTED", "severity": "critical", "title": "校园网认证门户"}],
            "endpoints": [],
        })
        self.assertLessEqual(s_captive["score"], 62)
        self.assertLessEqual(s_captive["dimensions"]["system_stack"], 50)
        self.assertLessEqual(s_captive["dimensions"]["link_quality"], 60)

        # 上下文自然语言症状诊断
        ctx_res = match_error_text(
            "Steam 商店黑屏打不开",
            report={
                "issues": [{"code": "PROXY_PORT_MISMATCH", "severity": "critical", "suggested_port": 7897}],
                "clients": {"discovered_proxy_ports": [{"port": 7897, "address": "127.0.0.1:7897", "hint": "Clash Verge", "protocol": "http"}]},
            },
        )
        self.assertTrue(ctx_res["matched"])
        self.assertIsNotNone(ctx_res["context_diagnosis"])
        self.assertEqual(ctx_res["context_diagnosis"]["action_type"], "repoint_proxy")
        self.assertEqual(ctx_res["context_diagnosis"]["action_arg"], "7897")

    def test_11_list_ai_models_and_v03_http_routes(self) -> None:
        with self.assertRaises(ValueError):
            list_ai_models("http://169.254.169.254/v1", "")

        def _models_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}, {"id": "deepseek-chat"}, {"id": "gpt-4o-mini"}]})

        with httpx.Client(transport=httpx.MockTransport(_models_handler)) as cli:
            res = list_ai_models("http://127.0.0.1:11434/v1", "", http_client=cli)
            self.assertTrue(res["ok"])
            self.assertEqual(res["models"], ["deepseek-chat", "gpt-4o-mini"])

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            store = AppRuleStore(db_path=td_path / "v03.db")
            bdir = td_path / "backups"
            bdir.mkdir()
            csrf = "csrf-v03-test"
            handler = make_handler(
                app_store=store,
                repoint_proxy_fn=lambda p: {"ok": True, "changed": True, "proxy_server": f"127.0.0.1:{p}", "message": "ok"},
                ai_models_fn=lambda **_kw: {"ok": True, "models": ["deepseek-chat"], "count": 1, "message": "ok"},
                csrf_token=csrf,
                backup_dir=bdir,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_port
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urlopen(Request(base + "/favicon.ico", headers={"Host": f"127.0.0.1:{port}"}), timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertGreater(len(r.read()), 100)

                def _post(path: str, data: dict[str, Any]) -> Any:
                    req = Request(
                        base + path,
                        data=json.dumps(data).encode("utf-8"),
                        method="POST",
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": base,
                            "Content-Type": "application/json",
                            "X-Wnd-Token": csrf,
                        },
                    )
                    with urlopen(req, timeout=5) as r:
                        return json.loads(r.read().decode("utf-8"))

                self.assertTrue(_post("/api/repair/repoint-proxy", {"port": 7897})["changed"])
                self.assertEqual(_post("/api/ai/list-models", {"base_url": "http://127.0.0.1:11434/v1"})["models"], ["deepseek-chat"])
                em = _post("/api/error-match", {
                    "error_text": "退出代理后断网",
                    "report": {"issues": [{"code": "ORPHAN_PROXY", "severity": "critical", "title": "孤儿代理"}]},
                })
                self.assertTrue(em["matched"])
                self.assertIsNotNone(em["context_diagnosis"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_12_two_hour_soak_and_endurance_hardening(self) -> None:
        import ctypes
        import sqlite3
        from unittest.mock import patch

        import ai_doctor
        import config
        import net_probe
        import repair
        from tray import OrphanProxySentinel

        # 1. 共享 SSLContext 单例一致性（消除 OpenSSL C 堆缓慢增长）
        self.assertIs(config.shared_ssl_context(), net_probe._shared_ssl_context())

        # 2. 64 位 Windows SendMessageTimeoutW 第 7 参数必须是 POINTER(c_size_t) 而非 4 字节 c_ulong
        if sys.platform == "win32":
            u32 = repair._get_user32_dll()
            self.assertEqual(u32.SendMessageTimeoutW.argtypes[-1], ctypes.POINTER(ctypes.c_size_t))

        # 3. TUN Fake-IP (198.18.0.0/15) 域名解析豁免，但字面量 IP 仍严格拦截
        with self.assertRaises(ValueError):
            ai_doctor.validate_ai_base_url("https://198.18.0.1/v1")
        fake_addr = [(2, 1, 6, "", ("198.18.0.23", 443))]
        with patch.object(ai_doctor.socket, "getaddrinfo", return_value=fake_addr):
            clean_u, is_loc = ai_doctor.validate_ai_base_url("https://api.deepseek.com/v1")
            self.assertEqual(clean_u, "https://api.deepseek.com/v1")
            self.assertFalse(is_loc)

        # 4. audit.log 自动截断有界与尾部读取
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            log_p = bdir / "audit.log"
            # 预先写入超 256KB 内容
            log_p.write_text("\n".join(f"[2026-12-04 00:00:00] act: {'x' * 300} #{i}" for i in range(950)) + "\n", encoding="utf-8")
            self.assertGreater(log_p.stat().st_size, repair._AUDIT_LOG_MAX_BYTES)
            repair._append_audit_log("test_trim", "final_marker", backup_dir=bdir)
            trimmed_lines = [x for x in log_p.read_text(encoding="utf-8").splitlines() if x.strip()]
            self.assertLessEqual(len(trimmed_lines), repair._AUDIT_LOG_KEEP_LINES)
            tail = repair.list_audit_logs(backup_dir=bdir, limit=5)
            self.assertIn("final_marker", tail[0])

        # 5. SQLite WAL 模式 + 原子校验内置不可覆盖 + 端点数上限 (<=10)
        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "wal_test.db"
            st = AppRuleStore(db_path=dbp)
            con = sqlite3.connect(dbp)
            try:
                mode = con.execute("PRAGMA journal_mode").fetchone()[0]
            finally:
                con.close()
            self.assertEqual(str(mode).lower(), "wal")
            with self.assertRaises(ValueError):
                st.upsert_custom_app({
                    "name": "TooManyEps",
                    "endpoints": [{"url": f"https://ep{i}.example.com/"} for i in range(11)],
                })
            with self.assertRaises(ValueError):
                st.upsert_custom_app({"id": "steam", "name": "FakeSteam"})

        # 6. OrphanProxySentinel stop() 后重新 set_enabled(True) + 原子 toggle()
        sent = OrphanProxySentinel(
            interval_sec=5.0,
            wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "auto_config_url": ""},
            tcp_checker=lambda _h, _p: False,
        )
        sent.set_enabled(True)
        sent.stop()
        st2 = sent.set_enabled(True)
        self.assertTrue(st2["enabled"])
        self.assertTrue(sent._thread is not None and sent._thread.is_alive())
        st3 = sent.toggle()
        self.assertFalse(st3["enabled"])
        sent.stop()

        # 7. 单端点异常隔离 + SOCKS5 自动升级 socks5h:// 代理 URL
        seen_proxies: list[Optional[str]] = []

        def _flaky_prober(url: str, proxy: Optional[str]) -> dict[str, Any]:
            if proxy:
                seen_proxies.append(proxy)
            if "boom.example" in url:
                raise RuntimeError("simulated boom")
            return {"ok": True, "status_code": 200, "latency_ms": 20.0, "snippet": "", "error": None}

        with tempfile.TemporaryDirectory() as td:
            st = AppRuleStore(db_path=Path(td) / "iso.db")
            st.upsert_custom_app({
                "id": "custom_boom",
                "name": "BoomApp",
                "endpoints": [
                    {"id": "ep_boom", "name": "Boom", "url": "https://boom.example/", "expected_route": "proxy"},
                    {"id": "ep_ok", "name": "Good", "url": "https://ok.example/", "expected_route": "proxy"},
                ],
            })
            rep = net_probe.run_full_diagnostics(
                app_ids=["custom_boom"],
                app_store=st,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "socks=127.0.0.1:10808", "proxy_override": "<local>"},
                tcp_checker=lambda _h, p: p == 10808,
                dns_resolver=lambda _h: {"ok": True, "ips": ["1.1.1.1"], "fake_ip": False, "loopback": False, "has_ipv6": False},
                http_prober=_flaky_prober,
                process_checker=lambda names: {n: False for n in names},
                winhttp_inspector=lambda: {"enabled": False, "proxy_server": "", "bypass_list": "", "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "conflicts": [], "total_active_lines": 0},
                client_configs_inspector=lambda _r, _f: [],
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Eth"], "default_gateways": [], "dns_servers": [], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
            )
            self.assertEqual(len(rep["endpoints"]), 2)
            self.assertTrue(any(p.startswith("socks5h://127.0.0.1:10808") for p in seen_proxies))

    def test_13_client_bypass_auto_sync_skeleton_and_rollback(self) -> None:
        """方案 A：验证 Flutter(骨架逐字节保真+浮点不破坏+重启门禁)、Clash Verge YAML、Mihomo YAML、v2rayN JSON 与 HTTP 安全写入及一键回滚。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            bdir = td_path / "backups"
            bdir.mkdir()
            store = AppRuleStore(db_path=td_path / "sync.db")

            # 1. Flutter shared_preferences.json（嵌套 JSON 字符串 + Dart 浮点 1.0 / 570.0 保真）
            flutter_inner = (
                '{"windowProps":{"width":920.0,"height":570.0,"scale":1.0},'
                '"networkProps":{"systemProxy":true,"bypassDomain":["localhost","*.mycustom.local","*.steampowered.com"]}}'
            )
            flutter_orig = json.dumps({"flutter.config": flutter_inner, "flutter.zoom": 1.0}, ensure_ascii=False)
            flutter_file = td_path / "shared_preferences.json"
            flutter_file.write_text(flutter_orig, encoding="utf-8")

            verge_file = td_path / "verge.yaml"
            verge_file.write_text(
                "enable_system_proxy: true\nsystem_proxy_bypass: localhost;*.steampowered.com;<local>\n",
                encoding="utf-8",
            )
            mihomo_file = td_path / "config.yaml"
            mihomo_file.write_text(
                "enable_system_proxy: true\nbypass:\n  - localhost\n  - '*.steampowered.com'\n",
                encoding="utf-8",
            )
            v2_orig = '{\n  "sysProxyType": 1,\n  "scaleFactor": 1.0,\n  "systemProxyExceptions": "localhost;*.steampowered.com;<local>"\n}\n'
            v2_file = td_path / "guiNConfig.json"
            v2_file.write_text(v2_orig, encoding="utf-8")

            fake_exe = td_path / "CuteCloud.exe"
            fake_exe.write_bytes(b"MZ")

            configs = [
                {"client": "CuteCloud / FlClash", "kind": "flutter_shared_prefs", "path": flutter_file},
                {"client": "Clash Verge Rev", "kind": "clash_verge_yaml", "path": verge_file},
                {"client": "Mihomo Party", "kind": "mihomo_party_yaml", "path": mihomo_file},
                {"client": "v2rayN", "kind": "v2rayn_json", "path": v2_file},
            ]
            stopped: list[list[str]] = []
            launched: list[Path] = []

            # 1a. Flutter 预览检测到进程运行 -> requires_restart=True
            prev_fl = preview_client_bypass_sync(
                "CuteCloud / FlClash",
                app_store=store,
                configs_provider=lambda: configs,
                process_checker=lambda names: {n: True for n in names},
            )
            self.assertTrue(prev_fl["ok"] and prev_fl["changed"] and prev_fl["requires_restart"])
            self.assertIn("*.steampowered.com", prev_fl["removed"])
            self.assertIn("api.steampowered.com", prev_fl["added"])

            # 1b. 运行期未允许重启必须安全拦截
            with self.assertRaises(ValueError):
                sync_client_bypass_config(
                    "CuteCloud / FlClash",
                    allow_restart=False,
                    app_store=store,
                    backup_dir=bdir,
                    configs_provider=lambda: configs,
                    process_checker=lambda names: {n: True for n in names},
                )

            # 1c. 允许重启后无损写入：Dart 浮点 570.0/1.0 逐字节保留、用户自定义域名保留、误伤域名移除
            res_fl = sync_client_bypass_config(
                "CuteCloud / FlClash",
                allow_restart=True,
                app_store=store,
                backup_dir=bdir,
                configs_provider=lambda: configs,
                process_checker=lambda names: {n: True for n in names},
                exe_path_finder=lambda _p: fake_exe,
                process_stopper=lambda procs: stopped.append(procs),
                process_launcher=lambda exe: launched.append(exe),
            )
            self.assertTrue(res_fl["ok"] and res_fl["changed"] and res_fl["skeleton_verified"] and res_fl["restarted"])
            self.assertEqual(len(stopped), 1)
            self.assertEqual(launched, [fake_exe])
            after_fl_text = flutter_file.read_text(encoding="utf-8")
            self.assertIn("570.0", after_fl_text)
            self.assertIn("920.0", after_fl_text)
            self.assertIn("*.mycustom.local", after_fl_text)
            self.assertNotIn("*.steampowered.com", after_fl_text)
            self.assertIn("api.steampowered.com", after_fl_text)

            # 1d. 再次调用幂等不重复写盘
            res_fl2 = sync_client_bypass_config(
                "CuteCloud / FlClash",
                allow_restart=True,
                app_store=store,
                backup_dir=bdir,
                configs_provider=lambda: configs,
                process_checker=lambda names: {n: False for n in names},
            )
            self.assertFalse(res_fl2["changed"])

            # 1e. 备份列表、详情脱敏与一键逐字节回滚
            bks = list_backups(backup_dir=bdir)
            self.assertTrue(any(b["kind"] == "client" and b["filename"] == res_fl["backup_filename"] for b in bks))
            det = read_backup_detail(res_fl["backup_filename"], backup_dir=bdir)
            self.assertTrue(det["ok"] and det["restorable"] and det["kind"] == "client")

            restored = restore_backup(
                res_fl["backup_filename"],
                backup_dir=bdir,
                configs_provider=lambda: configs,
                process_checker=lambda names: {n: True for n in names},
                exe_path_finder=lambda _p: fake_exe,
                process_stopper=lambda procs: stopped.append(procs),
                process_launcher=lambda exe: launched.append(exe),
            )
            self.assertTrue(restored["ok"] and restored["kind"] == "client" and restored["restarted"])
            self.assertEqual(flutter_file.read_text(encoding="utf-8"), flutter_orig)

            # 1f. 篡改目标路径逃逸白名单必须被拒绝
            evil_bk = bdir / "client-backup-20261204-235959-dead.json"
            evil_bk.write_text(
                json.dumps({"client": "Evil", "target_path": str(td_path / "outside.txt"), "original_content": "pwn"}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                restore_backup(evil_bk.name, backup_dir=bdir, configs_provider=lambda: configs)

            # 2. Clash Verge Rev YAML（字符串模式保留 <local> 末尾）与 Mihomo Party YAML（列表模式）
            res_cv = sync_client_bypass_config("Clash Verge Rev", app_store=store, backup_dir=bdir, configs_provider=lambda: configs)
            self.assertTrue(res_cv["ok"] and res_cv["changed"] and not res_cv["restarted"])
            self.assertTrue(verge_file.read_text(encoding="utf-8").strip().endswith("<local>"))
            self.assertNotIn("*.steampowered.com", verge_file.read_text(encoding="utf-8"))

            res_mp = sync_client_bypass_config("Mihomo Party", app_store=store, backup_dir=bdir, configs_provider=lambda: configs)
            self.assertTrue(res_mp["ok"] and res_mp["changed"])
            self.assertIn("api.steampowered.com", mihomo_file.read_text(encoding="utf-8"))

            # 3. v2rayN JSON（骨架校验保留 1.0 与 <local> 末尾，且支持一键还原）
            res_v2 = sync_client_bypass_config("v2rayN", app_store=store, backup_dir=bdir, configs_provider=lambda: configs)
            self.assertTrue(res_v2["ok"] and res_v2["changed"] and res_v2["skeleton_verified"])
            v2_after = v2_file.read_text(encoding="utf-8")
            self.assertIn('"scaleFactor": 1.0', v2_after)
            self.assertIn("api.steampowered.com", v2_after)
            self.assertTrue(json.loads(v2_after)["systemProxyExceptions"].endswith("<local>"))
            restore_backup(res_v2["backup_filename"], backup_dir=bdir, configs_provider=lambda: configs)
            self.assertEqual(v2_file.read_text(encoding="utf-8"), v2_orig)

            # 4. HTTP 端到端接口：preview + 未确认 400 + 确认写入返回 backups
            csrf = "test-csrf-client-sync"
            handler = make_handler(
                app_store=store,
                preview_client_sync_fn=lambda c: preview_client_bypass_sync(
                    c, app_store=store, configs_provider=lambda: configs, process_checker=lambda names: {n: False for n in names}
                ),
                sync_client_bypass_fn=lambda c, r: sync_client_bypass_config(
                    c, allow_restart=r, app_store=store, backup_dir=bdir, configs_provider=lambda: configs, process_checker=lambda names: {n: False for n in names}
                ),
                csrf_token=csrf,
                backup_dir=bdir,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_port
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"

                def _post(path: str, payload: dict[str, Any]) -> Any:
                    req = Request(
                        base + path,
                        data=json.dumps(payload).encode("utf-8"),
                        method="POST",
                        headers={
                            "Host": f"127.0.0.1:{port}",
                            "Origin": base,
                            "Content-Type": "application/json",
                            "X-Wnd-Token": csrf,
                        },
                    )
                    with urlopen(req, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                p_http = _post("/api/clients/sync-bypass/preview", {"client": "v2rayN"})
                self.assertTrue(p_http["ok"] and p_http["changed"])

                with self.assertRaises(HTTPError) as ctx_400:
                    _post("/api/clients/sync-bypass", {"client": "v2rayN", "confirm": False})
                self.assertEqual(ctx_400.exception.code, 400)
                ctx_400.exception.close()

                s_http = _post("/api/clients/sync-bypass", {"client": "v2rayN", "confirm": True})
                self.assertTrue(s_http["ok"] and s_http["changed"] and isinstance(s_http["backups"], list))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_14_p0_p3_speedups_and_bug_fixes(self) -> None:
        """回归验证 Win32 原生加速、10808 SOCKS5 对比端口、HTTP 407、bulk-toggle、Flutter [::1]/LF、因果独立项与提问前缀修复。"""
        import ai_doctor
        import net_probe
        import win32_net

        # 1. Win32 原生探测接口零异常返回
        if sys.platform == "win32":
            self.assertIsInstance(win32_net.get_process_table(), list)
            self.assertIsInstance(win32_net.get_listening_tcp_ports(), set)
            self.assertIsInstance(win32_net.get_winhttp_proxy(), dict)
            self.assertIsInstance(win32_net.get_adapters_snapshot(), list)

        # 2. custom_proxy_port=10808 必须使用 socks5h:// 而非 http://
        seen_custom_proxies: list[str] = []

        def _cap_prober(_u: str, px: str | None) -> dict[str, Any]:
            if px:
                seen_custom_proxies.append(px)
            return {"ok": True, "status_code": 200, "latency_ms": 20.0, "snippet": "", "error": None}

        with tempfile.TemporaryDirectory() as td:
            st = AppRuleStore(db_path=Path(td) / "p14.db")
            rep = net_probe.run_full_diagnostics(
                app_ids=["domestic_base"],
                app_store=st,
                custom_proxy_port=10808,
                wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "proxy_override": "<local>"},
                tcp_checker=lambda _h, p: p == 10808,
                dns_resolver=lambda _h: {"ok": True, "ips": ["223.5.5.5"], "fake_ip": False, "loopback": False, "has_ipv6": False},
                http_prober=_cap_prober,
                process_checker=lambda names: {n: False for n in names},
                winhttp_inspector=lambda: {"enabled": False, "proxy_server": "", "bypass_list": "", "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "conflicts": [], "total_active_lines": 0},
                client_configs_inspector=lambda _r, _f: [],
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Eth"], "default_gateways": [], "dns_servers": [], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
            )
            self.assertEqual(rep["custom_proxy"]["protocol"], "socks5h")
            self.assertTrue(any(p == "socks5h://127.0.0.1:10808" for p in seen_custom_proxies))

            # 3. bulk_set_enabled 单事务批量切换
            after_bulk = st.bulk_set_enabled(["steam"])
            self.assertEqual([a["id"] for a in after_bulk if a["enabled"]], ["steam"])

        # 4. HTTP 407 代理需要认证必须判为失败而非绿灯
        with httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(407))) as cli:
            res_407 = net_probe._http_probe_once("https://example.com/", None, client=cli)
            self.assertFalse(res_407["ok"])
            self.assertEqual(res_407["status_code"], 407)
            self.assertIn("407", str(res_407["error"]))

        # 5. 提问短标签不残留“的 ”前缀
        qinfo = ai_doctor.simplify_and_normalize_question("为什么我的 Steam 商店打不开但网页能上？")
        self.assertFalse(qinfo["short_label"].startswith("的"))
        self.assertTrue(qinfo["short_label"].startswith("Steam"))

        # 6. Flutter [::1] 方括号数组扫描 + 严格保留 LF 换行符不转 CRLF
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            bdir = td_path / "backups"
            bdir.mkdir()
            st = AppRuleStore(db_path=td_path / "fl.db")
            inner = '{"scale":1.0,"networkProps":{"bypassDomain":["localhost","[::1]","*.steampowered.com"]}}'
            lf_orig = (json.dumps({"flutter.config": inner}, ensure_ascii=False) + "\n").encode("utf-8")
            fl_path = td_path / "shared_preferences.json"
            fl_path.write_bytes(lf_orig)
            cfgs = [{"client": "CuteCloud / FlClash", "kind": "flutter_shared_prefs", "path": fl_path}]
            r_fl = sync_client_bypass_config(
                "CuteCloud / FlClash",
                app_store=st,
                backup_dir=bdir,
                configs_provider=lambda: cfgs,
                process_checker=lambda names: {n: False for n in names},
            )
            self.assertTrue(r_fl["ok"] and r_fl["changed"] and r_fl["skeleton_verified"])
            raw_after = fl_path.read_bytes()
            self.assertNotIn(b"\r\n", raw_after)
            self.assertIn(b"[::1]", raw_after)
            restore_backup(r_fl["backup_filename"], backup_dir=bdir, configs_provider=lambda: cfgs, process_checker=lambda names: {n: False for n in names})
            self.assertEqual(fl_path.read_bytes(), lf_orig)

        # 7. 因果引擎不把 DANGEROUS_BYPASS 与 CLIENT_CONFIG_DRIFT 隐藏进 ORPHAN_PROXY
        c_res = analyze_causal_chain({
            "issues": [
                {"code": "ORPHAN_PROXY", "severity": "critical", "title": "孤儿代理", "detail": ""},
                {"code": "DANGEROUS_BYPASS", "severity": "critical", "title": "危险绕过", "detail": ""},
                {"code": "CLIENT_CONFIG_DRIFT", "severity": "warning", "title": "配置漂移", "detail": ""},
            ]
        })
        indep_codes = {i["code"] for i in c_res["independent_issues"]}
        self.assertIn("DANGEROUS_BYPASS", indep_codes)
        self.assertIn("CLIENT_CONFIG_DRIFT", indep_codes)

        # 8. validate_ai_base_url 走代理跳过本机 DNS 污染，但仍硬拦截私网/元数据 IP
        base_ok, _ = ai_doctor.validate_ai_base_url("https://api.openai.com/v1", skip_dns_check=True)
        self.assertEqual(base_ok, "https://api.openai.com/v1")
        with self.assertRaises(ValueError):
            ai_doctor.validate_ai_base_url("https://169.254.169.254/v1", skip_dns_check=True)

        # 9. shared_ssl_context 合并加载系统根证书与 certifi CA 链并维持单例
        import certifi
        import config as _cfg

        ctx1 = _cfg.shared_ssl_context()
        ctx2 = _cfg.shared_ssl_context()
        self.assertIs(ctx1, ctx2)
        self.assertGreaterEqual(ctx1.cert_store_stats().get("x509_ca", 0), len(certifi.contents().split("-----BEGIN CERTIFICATE-----")) - 1)


if __name__ == "__main__":
    unittest.main()
