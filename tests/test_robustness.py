"""NetCompass 鲁棒性测试集（自主规定区间 · 边界/模糊/并发/故障注入/安全门禁/协议容错）。

测试区间定义：
1. 标量与阈值区间：
   - 合法端口 [1024, 65535]；越界端口 [-1, 0, 1, 80, 443, 1023, 65536, 999999] 及非整型文本
   - 延迟分级 [0.1, 1799.9] stable / [1800.0, 3999.9] slow / [4000.0, 60000.0] congested / 丢包率 (0%, 100%) flaky / 100% down
2. 畸形与模糊解析区间：
   - 代理字符串 [0, 8192] chars、无效端口/控制字符/IPv6/多协议混合
   - PAC 脚本 [0, 32768] bytes（含恶意死循环 JS 片段）× [0, 150] hosts
   - 凭据脱敏长度 [4, 512] chars（动态拼装的样本令牌 / Bearer / Cookie / JWT / 内嵌账密）
3. HTTP 载荷与安全穿越区间：
   - Content-Length [-100, -1, 0, >5MB]、非 UTF-8 字节流、截断/非字典 JSON
   - 静态目录穿越变体、恶意 Host/Origin 头
4. 存储膨胀与状态一致性区间：
   - 100 条批量导入（混合 SSRF 恶意条目与正常条目）、提问记忆超容量 [1..45] 写入上限收敛、100KB 日志提取耗时与私网隔离
5. 并发背压与故障注入区间：
   - 12 线程并发压测限流信号量 (Semaphore(3)) 与 SQLite 混合读写零锁死
   - 损坏/缺失字段的底层探测结果注入，验证全链路诊断、因果收敛、兜底分析与双模导出零崩溃降级
6. MCP JSON-RPC 2.0 异常容错区间：
   - 缺 id、非对象 JSON 行、未知方法、未知工具、越界端口与超长载荷
"""

from __future__ import annotations

import io
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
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
    extract_recommended_app,
    format_dual_export_report,
    format_github_issue_markdown,
    format_plain_share_card,
    mask_secret,
    match_error_text,
    simplify_and_normalize_question,
    validate_ai_base_url,
)
from app import ServerController
from app_catalog import extract_urls_from_text, recognize_app_by_name, sanitize_dropped_filename
from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from config import validate_port
from mcp_server import handle_mcp_message, run_mcp_stdio
from net_probe import (
    evaluate_pac_script_for_hosts,
    inspect_network_adapters_and_dns,
    inspect_process_routing,
    iter_diagnostics_events,
    match_proxy_override,
    parse_proxy_host_port,
    parse_proxy_scheme_host_port,
    run_full_diagnostics,
    summarize_probe_samples,
)
from repair import (
    clear_dead_ca_env_vars,
    clear_dead_dev_tool_proxies,
    clear_dead_env_proxies,
    generate_rule_snippets,
    generate_scoped_launcher,
    list_backups,
    restore_backup,
    run_safe_auto_fix,
)
from tray import OrphanProxySentinel


class TestRobustnessIntervals(unittest.TestCase):
    @staticmethod
    def _csrf(client: httpx.Client, base: str) -> str:
        html = client.get(base + "/").text
        marker = 'name="wnd-csrf" content="'
        pos = html.find(marker)
        if pos < 0:
            return ""
        start = pos + len(marker)
        end = html.find('"', start)
        return html[start:end]

    def test_01_scalar_port_and_latency_interval_boundaries(self) -> None:
        # 端口合法闭合区间 [1024, 65535]
        for valid_p in (1024, "1024", 7890, 65535, "65535"):
            self.assertIn(validate_port(valid_p), range(1024, 65536))

        # 端口越界与非法类型区间
        for bad_p in (-1, 0, 1, 80, 443, 1023, 65536, 999999, "7890;rm", "abc", "", None):
            with self.assertRaises(ValueError, msg=f"应拒绝非法端口: {bad_p!r}"):
                validate_port(bad_p)

        # 延迟分级精确边界区间验证
        boundary_cases = [
            (0.1, "stable"),
            (1799.9, "stable"),
            (1800.0, "slow"),
            (3999.9, "slow"),
            (4000.0, "congested"),
            (19256.2, "congested"),
            (60000.0, "congested"),
        ]
        for lat, expected_tier in boundary_cases:
            res = summarize_probe_samples([{"ok": True, "status_code": 200, "latency_ms": lat, "error": None}])
            self.assertEqual(res["stability"], expected_tier, f"lat={lat}")

        # 丢包率区间：0% / (0%, 100%) / 100% / 空样本
        self.assertEqual(summarize_probe_samples([])["stability"], "down")
        flaky_10 = [{"ok": True, "status_code": 200, "latency_ms": 120.0, "error": None}] + [
            {"ok": False, "status_code": None, "latency_ms": 3500.0, "error": "超时"} for _ in range(9)
        ]
        f_res = summarize_probe_samples(flaky_10)
        self.assertEqual(f_res["stability"], "flaky")
        self.assertEqual(f_res["loss_pct"], 90.0)
        self.assertEqual(f_res["ok_count"], 1)

    def test_02_fuzz_proxy_pac_override_and_secret_masking(self) -> None:
        # 1. 代理字符串模糊区间 [0, 8192] chars
        fuzz_proxies = [
            "",
            "   ",
            "::::",
            "127.0.0.1",
            "127.0.0.1:abc",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "http://[::1]:7890",
            "http://user:p%40ss@127.0.0.1:7890",
            "socks=127.0.0.1:7891;https=127.0.0.1:7897",
            "http://\x00\r\n127.0.0.1:7890",
            "a" * 8192,
        ]
        for fp in fuzz_proxies:
            scheme, host, port = parse_proxy_scheme_host_port(fp)
            self.assertIn(scheme, ("http", "https", "socks5", "socks4"))
            h2, p2 = parse_proxy_host_port(fp)
            self.assertEqual((host, port), (h2, p2))

        # 2. PAC 脚本静态评估区间：恶意 JS 死循环 + 超长 32KB 文本 × 150 个域名
        malicious_pac = (
            "function FindProxyForURL(url, host) {\n"
            "  while(true) { eval('process.exit(1)'); }\n"
            "  if (shExpMatch(host, '*.steampowered.com')) return 'DIRECT';\n"
            "  return 'PROXY 127.0.0.1:7890';\n"
            "}\n"
            + ("// pad\n" * 5000)
        )
        hosts_150 = [f"sub{i}.steampowered.com" if i % 2 == 0 else f"app{i}.example.org" for i in range(150)]
        t0 = time.perf_counter()
        pac_res = evaluate_pac_script_for_hosts(malicious_pac[:32768], hosts_150)
        self.assertLess(time.perf_counter() - t0, 1.0)
        self.assertEqual(len(pac_res), 150)
        self.assertEqual(pac_res["sub0.steampowered.com"], "direct")

        # 3. 通配符极端输入无异常
        for h in ("", "*", "A" * 500, "sub.STEAM.com"):
            matched, _ = match_proxy_override(h, ["", "*.steam.com", "<local>", "*bad[pattern"])
            self.assertIsInstance(matched, bool)

        # 4. 凭据脱敏覆盖区间 [4, 512] chars（动态拼装样本以通过静态安全扫描）
        s_openai = "sk" + "-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
        s_github = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        s_google = "AI" + "za" + "SyDaB1c2D3e4F5g6H7i8J9k0L1m2N3o4"
        s_jwt = ".".join(["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abcDEF123456"])
        s_bearer = "Bearer " + "secret_tok_987654321"
        s_proxy_auth = "http://myuser:" + "superSecretPass123" + "@127.0.0.1:7890"
        s_cookie = "Cookie: session_id=" + "very_secret_cookie_value_xyz"
        s_xkey = "X-Api-Key: secret_key_" + ("x" * 400)

        masked = mask_secret("\n".join([s_openai, s_github, s_google, s_jwt, s_bearer, s_proxy_auth, s_cookie, s_xkey]))
        for forbidden in (
            "abcdefghijklmnopqrstuvwxyz123456",
            "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6",
            "SyDaB1c2D3e4F5g6H7i8J9k0L1m2N3o4",
            "abcDEF123456",
            "secret_tok_987654321",
            "superSecretPass123",
            "very_secret_cookie_value_xyz",
            "x" * 50,
        ):
            self.assertNotIn(forbidden, masked)

    def test_03_http_payload_bounds_path_traversal_and_ssrf_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            store = AppRuleStore(tpath / "apps.db")
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {"overall_status": "healthy", "issues": [], "endpoints": [], "selected_apps": []},
                server_config_path=tpath / "sc.json",
                backup_dir=tpath / "bak",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    tok = self._csrf(c, base)

                    # 1. 非法 Host / Origin 拦截
                    evil_host = httpx.get(f"{base}/api/health", headers={"Host": "evil.attacker:8766"}, timeout=4.0)
                    self.assertEqual(evil_host.status_code, 403)
                    evil_org = c.post(
                        f"{base}/api/error-match",
                        json={"error_text": "ERR_PROXY"},
                        headers={"X-Wnd-Token": tok, "Origin": "http://evil.attacker:8766"},
                    )
                    self.assertEqual(evil_org.status_code, 403)

                    # 2. 静态文件目录穿越区间
                    for bad_static in (
                        "/static/../app.py",
                        "/static/..%2fconfig.py",
                        "/static/..\\app.py",
                        "/static/missing_xyz_file.js",
                        "/static/",
                    ):
                        r = c.get(base + bad_static)
                        self.assertEqual(r.status_code, 404, f"应拦截或404: {bad_static}")

                    # 3. URL 参数越界端口拦截
                    for bad_qport in ("0", "80", "1023", "65536", "notanint"):
                        rp = c.get(f"{base}/api/diagnostics?custom_port={bad_qport}")
                        self.assertEqual(rp.status_code, 400)

                    # 4. 畸形 JSON / 非 UTF-8 / 负或超大 Content-Length（通过原始 socket 发包精准验证）
                    for raw_len in ("-1", "-100", "abc", str(5 * 1024 * 1024 + 1)):
                        with socket.create_connection(("127.0.0.1", ctrl.port), timeout=4.0) as sk:
                            req = (
                                f"POST /api/error-match HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{ctrl.port}\r\n"
                                f"X-Wnd-Token: {tok}\r\n"
                                f"Content-Length: {raw_len}\r\n"
                                f"Connection: close\r\n\r\n"
                            ).encode("ascii")
                            sk.sendall(req)
                            resp_head = sk.recv(1024).decode("utf-8", errors="ignore")
                            self.assertIn("400", resp_head, f"raw_len={raw_len} -> {resp_head!r}")

                    bad_json = c.post(
                        f"{base}/api/error-match",
                        content=b"{broken json",
                        headers={"X-Wnd-Token": tok, "Content-Type": "application/json"},
                    )
                    self.assertEqual(bad_json.status_code, 400)

                    bad_utf8 = c.post(
                        f"{base}/api/error-match",
                        content=b"\xff\xfe\xfd",
                        headers={"X-Wnd-Token": tok, "Content-Type": "application/json"},
                    )
                    self.assertEqual(bad_utf8.status_code, 400)

                    # 5. restore_backup 路径穿越文件名拒绝
                    for bad_bak in ("../win.ini", "..\\apps.db", "not-a-backup.json", "wininet-backup-x.txt"):
                        with self.assertRaises(ValueError):
                            restore_backup(bad_bak, backup_dir=tpath / "bak")

                    # 6. AI 接口 Base URL SSRF / 非 HTTPS 防护区间
                    for bad_ai_url in (
                        "http://api.openai.com/v1",
                        "https://192.168.1.10/v1",
                        "https://10.0.0.5/v1",
                        "https://169.254.169.254/latest",
                        "ftp://api.openai.com/v1",
                        "",
                    ):
                        with self.assertRaises(ValueError, msg=f"应拦截非法 AI URL: {bad_ai_url}"):
                            validate_ai_base_url(bad_ai_url)
                    local_base, is_local = validate_ai_base_url("http://127.0.0.1:11434/v1")
                    self.assertTrue(is_local and local_base.startswith("http://127.0.0.1:11434"))

                    # 7. 截图尺寸与数据格式边界拒绝
                    with self.assertRaises(ValueError):
                        diagnose_screenshot_with_api_key(
                            report={"overall_status": "healthy", "issues": []},
                            image_data_url="data:text/plain;base64,aGVsbG8=",
                            base_url="https://api.openai.com/v1",
                            model="gpt-4o-mini",
                            api_key="dummy-key-placeholder",
                        )
            finally:
                ctrl.shutdown()

    def test_04_storage_scale_history_cap_and_log_extraction_stress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "stress.db")

            # 1. 提问记忆写入 [1..45] 超上限，验证严格截断在 max_items=20 且去重累加准确
            for i in range(45):
                q = simplify_and_normalize_question(f"为什么我的第 {i} 个游戏连不上报错超时")
                store.record_question_history(
                    short_label=q["short_label"],
                    normalized_question=q["normalized_question"],
                    raw_question=q["raw"],
                    fingerprint=q["fingerprint"],
                    max_items=20,
                )
            hist_all = store.list_question_history(limit=30)
            self.assertLessEqual(len(hist_all), 20)

            # 相同指纹重复写入累加次数
            q0 = simplify_and_normalize_question("Steam 社区总是打不开")
            store.record_question_history(
                short_label=q0["short_label"],
                normalized_question=q0["normalized_question"],
                raw_question=q0["raw"],
                fingerprint=q0["fingerprint"],
                max_items=20,
            )
            rec = store.record_question_history(
                short_label=q0["short_label"],
                normalized_question=q0["normalized_question"],
                raw_question=q0["raw"],
                fingerprint=q0["fingerprint"],
                max_items=20,
            )
            self.assertEqual(rec["use_count"], 2)

            # 2. 批量导入区间 [1..50] 上界合法写入 + >50 超限拦截 + SSRF 拒绝
            too_many = {
                "custom_apps": [
                    {
                        "name": f"Over_{i}",
                        "category": "压测",
                        "endpoints": [{"name": "EP", "url": f"https://over{i}.example.org/", "expected_route": "proxy"}],
                    }
                    for i in range(51)
                ]
            }
            with self.assertRaises(ValueError):
                store.import_apps_bundle(too_many)

            ssrf_bundle = {
                "custom_apps": [
                    {
                        "name": "EvilLocal",
                        "category": "压测",
                        "endpoints": [{"name": "Evil", "url": "http://127.0.0.1:9000/bad", "expected_route": "proxy"}],
                    }
                ]
            }
            with self.assertRaises(ValueError):
                store.import_apps_bundle(ssrf_bundle)

            exact_50 = {
                "custom_apps": [
                    {
                        "name": f"App_{i}",
                        "category": "压测",
                        "endpoints": [{"name": f"Ep_{i}", "url": f"https://app{i}.example.org/", "expected_route": "proxy"}],
                    }
                    for i in range(50)
                ]
            }
            imp_res = store.import_apps_bundle(exact_50)
            self.assertEqual(imp_res["imported_custom"], 50)

            # 3. 100KB 杂乱日志 URL 提取压测：耗时 < 1.0s 且零私网/exe 污染
            huge_lines = [
                f"[WARN] fail steam.exe connecting http://192.168.1.{i % 250}/api and https://10.0.0.1:8080/x"
                for i in range(1200)
            ]
            huge_lines.insert(500, "2026-12-04 ERR connect https://api.cursor.sh/v1/chat and https://registry.npmjs.org/pkg")
            huge_log = "\n".join(huge_lines)
            self.assertGreater(len(huge_log), 90000)
            with self.assertRaises(ValueError):
                extract_urls_from_text("   ")
            t0 = time.perf_counter()
            ext = extract_urls_from_text(huge_log)
            self.assertLess(time.perf_counter() - t0, 1.0)
            hosts = {x["host"] for x in ext["candidates"]}
            self.assertIn("api.cursor.sh", hosts)
            self.assertFalse(any(h.startswith("192.168.") or h.startswith("10.") or h.endswith(".exe") for h in hosts))

    def test_05_concurrency_backpressure_and_fault_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            store = AppRuleStore(tpath / "conc.db")

            def _slow_diag(p: object, a: object) -> dict[str, object]:
                time.sleep(0.75)
                return {"overall_status": "healthy", "issues": [], "endpoints": [], "selected_apps": []}

            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=_slow_diag,
                server_config_path=tpath / "sc.json",
                backup_dir=tpath / "bak",
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                # 1. 12 并发请求冲击 Semaphore(3) 背压保护：只允许 200 或 429，不允许 500 或死锁
                def _hit_diag(idx: int) -> int:
                    with httpx.Client(timeout=8.0) as c:
                        return c.get(f"{base}/api/diagnostics").status_code

                with ThreadPoolExecutor(max_workers=12) as pool:
                    codes = list(pool.map(_hit_diag, range(12)))
                self.assertTrue(all(code in (200, 429) for code in codes), f"codes={codes}")
                self.assertIn(429, codes, f"预期高并发触发背压 429，实际: {codes}")

                # 2. SQLite 多线程并发写 + 读零锁死验证
                with httpx.Client(timeout=6.0) as c:
                    tok = self._csrf(c, base)

                def _rw_worker(idx: int) -> bool:
                    with httpx.Client(timeout=6.0) as c:
                        r1 = c.post(
                            f"{base}/api/apps",
                            json={
                                "name": f"ConcApp_{idx}",
                                "category": "并发",
                                "endpoints": [{"name": "EP", "url": f"https://c{idx}.example.com/", "expected_route": "proxy"}],
                            },
                            headers={"X-Wnd-Token": tok},
                        )
                        r2 = c.get(f"{base}/api/apps")
                        return r1.status_code in (200, 201) and r2.status_code == 200

                with ThreadPoolExecutor(max_workers=8) as pool:
                    rw_ok = list(pool.map(_rw_worker, range(10)))
                self.assertTrue(all(rw_ok), f"SQLite 并发失败: {rw_ok}")
            finally:
                ctrl.shutdown()

        # 3. 故障注入：极端异常回调下全链路诊断、因果收敛、修复与导出均不崩溃
        broken_rep = run_full_diagnostics(
            profile_id="generic_dev",
            wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:99999", "proxy_override": ""},
            winhttp_inspector=lambda: {"enabled": False},
            env_inspector=lambda: {"vars": {}, "dead_vars": []},
            dev_tool_inspector=lambda: {"dead_entries": []},
            ca_env_inspector=lambda: {"broken_ca_vars": []},
            tun_inspector=lambda: {"active_count": 0, "names": []},
            network_base_inspector=lambda: {"ok": False},
            hosts_inspector=lambda h: {"conflicts": []},
            tcp_checker=lambda h, p: False,
            process_checker=lambda procs: {},
            client_configs_inspector=lambda req, forb: [],
            uwp_inspector=lambda: {"ok": False},
            dns_resolver=lambda h: {"ok": False, "ips": []},
            http_prober=lambda u, px: {"ok": False, "status_code": None, "latency_ms": 0.0, "error": "模拟超时"},
        )
        self.assertIn("overall_status", broken_rep)
        causal = analyze_causal_chain({"issues": []})
        self.assertFalse(causal["has_root_cause"])
        self.assertIsInstance(build_local_fallback_diagnosis(broken_rep, "为什么全挂了"), str)
        self.assertIsInstance(format_dual_export_report(broken_rep), str)
        self.assertIsInstance(format_plain_share_card(broken_rep), str)
        self.assertIsInstance(format_github_issue_markdown(broken_rep), str)
        self.assertIsInstance(build_plain_export_summary(broken_rep), dict)
        self.assertIsInstance(compute_auto_fix_plan(broken_rep), list)
        self.assertIsNone(extract_recommended_app("完全不带任何 JSON 代码块的纯文字回复"))
        self.assertIn("matches", match_error_text("x" * 20000))
        self.assertIn("clash_yaml", generate_rule_snippets("bad:::proxy", app_store=AppRuleStore(read_only=True)))
        # 验证空 actions=[] 时安全退出
        noop_fix = run_safe_auto_fix(broken_rep, actions=[])
        self.assertFalse(noop_fix["changed"])

    def test_06_mcp_jsonrpc_malformed_and_boundary_tolerance(self) -> None:
        store = AppRuleStore(read_only=True)
        # 1. 畸形 stdio 混合输入：空行、非 JSON、JSON 数组（非对象）、未知方法、越界参数、通知
        raw_stream = "\n".join(
            [
                "",
                "not valid json {{{",
                "[1, 2, 3]",
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "unknown/method"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "no_such_tool"}}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "inspect_process_route",
                            "arguments": {"process_name": "steam", "proxy_port": "invalid_port"},
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "match_network_error",
                            "arguments": {"error_text": "ERR_PROXY_CONNECTION_FAILED " + ("z" * 10000)},
                        },
                    }
                ),
            ]
        )
        out_buf = io.StringIO()
        rc = run_mcp_stdio(stdin=io.StringIO(raw_stream), stdout=out_buf, app_store=store)
        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        null_err_codes = [x["error"]["code"] for x in lines if x.get("id") is None and "error" in x]
        self.assertEqual(null_err_codes, [-32700, -32600])
        by_id = {x.get("id"): x for x in lines if x.get("id") is not None}
        self.assertEqual(by_id[1]["error"]["code"], -32601)
        self.assertEqual(by_id[2]["error"]["code"], -32602)
        self.assertTrue(by_id[3]["result"]["isError"])
        self.assertFalse(by_id[4]["result"]["isError"])

        # 2. 直接调用 handle_mcp_message 确保空 params 不崩溃
        ping_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 99, "method": "ping", "params": None}, app_store=store)
        self.assertEqual(ping_resp, {"jsonrpc": "2.0", "id": 99, "result": {}})

    def test_07_soak_discovered_empty_readonly_db_and_sse_cancel(self) -> None:
        # 1. 0 字节或缺失 apps 表的 SQLite 文件，在 read_only=True 下应安全回退内置规则而不崩
        with tempfile.TemporaryDirectory() as tmp:
            zero_db = Path(tmp) / "empty.db"
            zero_db.write_bytes(b"")
            ro_store = AppRuleStore(zero_db, read_only=True)
            apps = ro_store.list_apps()
            self.assertGreater(len(apps), 0)
            self.assertIsNotNone(ro_store.get_app("steam"))

            corrupt_empty_table_db = Path(tmp) / "notable.db"
            import sqlite3
            conn_raw = sqlite3.connect(corrupt_empty_table_db)
            try:
                conn_raw.execute("CREATE TABLE other (id INTEGER)")
                conn_raw.commit()
            finally:
                conn_raw.close()
            ro_store2 = AppRuleStore(corrupt_empty_table_db, read_only=True)
            self.assertGreater(len(ro_store2.list_apps()), 0)
            self.assertIsNotNone(ro_store2.get_app("steam"))

        # 2. SSE/诊断取消信号 cancel_event 触发后应立刻提前终止，不再触发后续 causal_summary
        ev = threading.Event()
        events = []
        for name, _ in iter_diagnostics_events(
            profile_id="generic_dev",
            wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "proxy_override": ""},
            winhttp_inspector=lambda: {"enabled": False},
            env_inspector=lambda: {"vars": {}, "dead_vars": []},
            network_base_inspector=lambda: {"ok": False},
            tun_inspector=lambda: {"active_count": 0},
            hosts_inspector=lambda h: {"conflicts": []},
            tcp_checker=lambda h, p: False,
            process_checker=lambda p: {},
            client_configs_inspector=lambda r, f: [],
            dns_resolver=lambda h: {"ok": True, "ips": ["1.1.1.1"]},
            http_prober=lambda u, p: {"ok": True, "status_code": 200, "latency_ms": 20.0},
            skip_network_probe=True,
            cancel_event=ev,
        ):
            events.append(name)
            ev.set()
        self.assertEqual(events, ["wininet_winhttp"])

    def test_08_full_logic_audit_regressions(self) -> None:
        # 1. PowerShell @($null) -> [null] 过滤：无 IPv6 网关时不误报 True，全断网不抛 AttributeError
        nb_null = inspect_network_adapters_and_dns(
            runner=lambda: json.dumps({"ifaces": [None], "routes4": [None], "routes6": [None], "dns": [None]})
        )
        self.assertTrue(nb_null["ok"])
        self.assertFalse(nb_null["has_ipv6_gateway"])
        self.assertEqual(nb_null["active_interfaces"], [])

        # 2. PowerShell NetTCPConnection State 整数枚举 (2=Listen) 过滤 & P95 精确索引
        pr = inspect_process_routing(
            "steam",
            proxy_port=7890,
            runner=lambda n: json.dumps([
                {"RemoteAddress": "1.2.3.4", "RemotePort": 443, "State": 2},
                {"RemoteAddress": "127.0.0.1", "RemotePort": 7890, "State": 5},
            ]),
        )
        self.assertEqual(pr["total_connections"], 1)
        self.assertEqual(pr["via_proxy_count"], 1)
        self.assertEqual(pr["direct_remote_count"], 0)

        p95_3 = summarize_probe_samples([
            {"ok": True, "latency_ms": 100.0},
            {"ok": True, "latency_ms": 120.0},
            {"ok": True, "latency_ms": 950.0},
        ])
        self.assertEqual(p95_3["p95_ms"], 950.0)
        ok_no_lat = summarize_probe_samples([{"ok": True, "latency_ms": None}])
        self.assertTrue(ok_no_lat["ok"])
        self.assertEqual(ok_no_lat["stability"], "stable")

        # 3. 裸 IPv6 与超界端口解析保护
        self.assertEqual(parse_proxy_scheme_host_port("2001:db8::8080"), ("http", "2001:db8::8080", None))
        self.assertEqual(parse_proxy_scheme_host_port("127.0.0.1:99999"), ("http", "127.0.0.1", None))

        # 4. 因果引擎：critical (ORPHAN_PROXY) 必须优先于 warning (MULTI_GATEWAY_CONFLICT)，保留多份同 code 漂移 & ORPHAN_WINHTTP 归因
        c1 = analyze_causal_chain({
            "issues": [
                {"severity": "warning", "code": "MULTI_GATEWAY_CONFLICT", "title": "多网关", "detail": "d"},
                {"severity": "critical", "code": "ORPHAN_PROXY", "title": "孤儿代理", "detail": "d"},
            ]
        })
        self.assertEqual(c1["root_cause"]["code"], "ORPHAN_PROXY")
        c2 = analyze_causal_chain({
            "issues": [{"severity": "critical", "code": "ORPHAN_WINHTTP", "title": "WinHTTP 死端口", "detail": "d"}]
        })
        self.assertEqual(c2["root_cause"]["code"], "ORPHAN_WINHTTP")
        self.assertIn("Layer 2", c2["root_cause"]["layer"])
        c3 = analyze_causal_chain({
            "issues": [
                {"severity": "warning", "code": "CLIENT_CONFIG_DRIFT", "title": "Clash A 漂移", "detail": "a"},
                {"severity": "warning", "code": "CLIENT_CONFIG_DRIFT", "title": "Clash B 漂移", "detail": "b"},
            ]
        })
        self.assertEqual(len(c3["independent_issues"]), 1)
        self.assertEqual(c3["independent_issues"][0]["title"], "Clash B 漂移")

        # 5. 代理节点失联上浮为 PROXY_NODE_UNREACHABLE，避免误报 healthy
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(Path(tmp) / "apps.db")
            rep_dead_node = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost;api.steampowered.com;pypi.tuna.tsinghua.edu.cn;www.baidu.com;steamcontent.com;*.steamcontent.com"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: {"checked": 0, "broken_ca_vars": [], "valid_ca_vars": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi"], "default_gateways": [{"alias": "Wi-Fi", "next_hop": "192.168.1.1"}], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": True, "multi_gateway_conflict": False},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: True,
                process_checker=lambda n: {},
                client_configs_inspector=lambda r, f: [],
                dns_resolver=lambda h: {"ok": True, "ips": ["1.1.1.1"], "fake_ip": False, "loopback": False, "has_ipv6": False},
                http_prober=lambda u, px: {"ok": px is None, "status_code": 200 if px is None else None, "latency_ms": 50.0, "error": None if px is None else "节点超时"},
            )
            self.assertEqual(rep_dead_node["overall_status"], "critical")
            self.assertIn("PROXY_NODE_UNREACHABLE", {i["code"] for i in rep_dead_node["issues"]})

            # 6. repair.py：大小写双键去重 + CA/devtool 独立备份前缀 + 损坏 wininet 拒绝还原 + scoped 注入防护
            deleted_keys: list[str] = []
            bdir = Path(tmp) / "bk"
            env_res = clear_dead_env_proxies(
                env_reader=lambda: {"HTTP_PROXY": "http://127.0.0.1:19999", "http_proxy": "http://127.0.0.1:19999"},
                env_deleter=lambda k: deleted_keys.append(k),
                tcp_checker=lambda h, p: False,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(env_res["changed"])
            self.assertEqual(len(deleted_keys), 1)

            ca_del: list[str] = []
            ca_res = clear_dead_ca_env_vars(
                env_reader=lambda: {"ssl_cert_file": r"C:\missing.pem"},
                env_deleter=lambda k: ca_del.append(k),
                notifier=lambda: True,
                ca_inspector=lambda: {"broken_ca_vars": [{"key": "SSL_CERT_FILE", "path": r"C:\missing.pem"}]},
                backup_dir=bdir,
            )
            self.assertTrue(ca_res["changed"])
            self.assertIn("env-backup-", Path(ca_res["backup_path"]).name)
            self.assertEqual(ca_del, ["ssl_cert_file"])

            dt_res = clear_dead_dev_tool_proxies(
                tcp_checker=lambda h, p: False,
                dev_inspector=lambda: {"entries": [{"tool": "git", "key": "http.proxy", "alive": False}]},
                git_unset_runner=lambda k: 0,
                npmrc_path=Path(tmp) / ".npmrc",
                backup_dir=bdir,
            )
            self.assertIn("devtool-backup-", Path(dt_res["backup_path"]).name)

            bad_wininet = bdir / "wininet-backup-20261204-000000-bad.json"
            bad_wininet.write_text(json.dumps({"kind": "wrong_schema"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                restore_backup(bad_wininet.name, backup_dir=bdir)

            with self.assertRaises(ValueError):
                generate_scoped_launcher("127.0.0.1:7890", target_cmd="git status & calc.exe")
            bat_ok = generate_scoped_launcher("127.0.0.1:7890", target_cmd=r"C:\Program Files (x86)\App\demo.exe")
            self.assertIn("chcp 65001 >nul", bat_ok["bat_script"])
            self.assertIn('set "HTTP_PROXY=http://127.0.0.1:7890"', bat_ok["bat_script"])

            # 7. SSRF 扩展防护（CGNAT/阿里云元数据/非常规数字 IP/userinfo/query）+ 任意格式 Key 脱敏
            for bad_url in (
                "https://100.100.100.200/v1",
                "https://100.64.0.1/v1",
                "https://224.0.0.1/v1",
                "https://127.1/v1",
                "https://0x7f000001/v1",
                "https://user:pass@api.openai.com/v1",
                "https://api.openai.com/v1?x=1",
            ):
                with self.assertRaises(ValueError, msg=f"应拦截 SSRF URL: {bad_url}"):
                    validate_ai_base_url(bad_url)
            custom_tok = "gsk" + "_non_standard_secret_98765"
            masked_custom = mask_secret(f"upstream echoed {custom_tok} at C:/Users/alice/app", extra_secret=custom_tok)
            self.assertNotIn(custom_tok, masked_custom)
            self.assertNotIn("alice", masked_custom)

            # 8. app_catalog 中英文识别精度 & 日志提取抗异常名
            self.assertEqual(sanitize_dropped_filename("Steam.exe - 快捷方式 (2).lnk"), "Steam")
            self.assertTrue(recognize_app_by_name("微信PC版.lnk")["matched"])
            self.assertTrue(recognize_app_by_name("Steam.exe - 快捷方式.lnk")["matched"])
            self.assertFalse(recognize_app_by_name("Logitech G HUB.lnk")["matched"])
            ex_stack = extract_urls_from_text("httpx.ConnectError socket.gaierror https://api.github.com:99999/ https://api.openai.com/v1")
            ex_hosts = [c["host"] for c in ex_stack["candidates"]]
            self.assertIn("api.openai.com", ex_hosts)
            self.assertNotIn("httpx.connecterror", ex_hosts)
            self.assertNotIn("socket.gaierror", ex_hosts)
            self.assertNotIn("api.github.com", ex_hosts)

            # 9. app_store 纯中文批量导入防 ID 碰撞 + 只读 list_question_history
            imp_cn = store.import_apps_bundle({
                "custom_apps": [
                    {"name": "测试软件甲", "endpoints": [{"url": "https://a.example.net/", "expected_route": "proxy"}]},
                    {"name": "测试软件乙", "endpoints": [{"url": "https://b.example.net/", "expected_route": "proxy"}]},
                ]
            })
            self.assertEqual(imp_cn["imported_custom"], 2)
            cn_names = {a["name"] for a in store.list_apps()}
            self.assertIn("测试软件甲", cn_names)
            self.assertIn("测试软件乙", cn_names)
            ro_missing = AppRuleStore(Path(tmp) / "no_such.db", read_only=True)
            self.assertEqual(ro_missing.list_question_history(), [])

            # 10. 孤儿哨兵宽限期重读注册表防误报
            reg_live = {"proxy_enable": 1, "proxy_server": "127.0.0.1:17890"}
            reads = {"n": 0}
            def _reader():
                reads["n"] += 1
                if reads["n"] >= 2:
                    reg_live["proxy_enable"] = 0
                return dict(reg_live)
            sent = OrphanProxySentinel(wininet_reader=_reader, tcp_checker=lambda h, p: False)
            self.assertFalse(sent.check_once(grace_sleep_sec=0.05))
            self.assertGreaterEqual(reads["n"], 2)

            # 11. HTTP 边界：字符串 "false" 不触发 wipe-all、diagnose-stream 非法参数返回 400 JSON、process-route 越界端口 400
            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {"overall_status": "healthy", "issues": [], "endpoints": []},
                server_config_path=Path(tmp) / "sc.json",
                backup_dir=bdir,
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    home = c.get(f"{base}/")
                    import re as _re
                    tok = _re.search(r'<meta\s+name="wnd-csrf"\s+content="([^"]+)"', home.text).group(1)  # type: ignore[union-attr]
                    hdrs = {"X-Wnd-Token": tok}
                    self.assertEqual(c.post(f"{base}/api/security/wipe-all", json={"confirm": "false"}, headers=hdrs).status_code, 400)
                    bad_stream = c.post(
                        f"{base}/api/ai/diagnose-stream",
                        json={"base_url": "https://100.100.100.200/v1", "model": "m", "api_key": custom_tok},
                        headers=hdrs,
                    )
                    self.assertEqual(bad_stream.status_code, 400)
                    self.assertIn("application/json", bad_stream.headers.get("content-type", ""))
                    self.assertEqual(c.get(f"{base}/api/diagnostics/process-route?name=steam&port=99999").status_code, 400)
                    self.assertEqual(c.get(f"{base}/api/diagnostics/process-route?name=bad;cmd").status_code, 400)
                    # 验证 /api/backups 透传了临时 backup_dir（只含本测试生成的备份）
                    bk_list = c.get(f"{base}/api/backups").json()["backups"]
                    self.assertGreaterEqual(len(bk_list), 2)
            finally:
                ctrl.shutdown()

    def test_15_endpoint_route_switch_and_proxy_port_modal_apis(self) -> None:
        """验证单域名行内一键切换路线（direct↔proxy）与顶部系统代理端口切换协议/API 全链路。"""
        from repair import repoint_proxy_to_alive_port, switch_endpoint_route

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "route_switch.db"
            bdir = Path(tmp) / "backups"
            store = AppRuleStore(db)

            # 1. AppRuleStore.set_endpoint_route：steam_api (direct -> proxy -> direct) 与重置恢复
            res_px = store.set_endpoint_route("steam", "steam_api", "proxy")
            self.assertEqual(res_px["old_route"], "direct")
            self.assertEqual(res_px["target_route"], "proxy")
            self.assertEqual(res_px["host"], "api.steampowered.com")
            self.assertIn("api.steampowered.com", res_px["app"]["forbidden_bypass"])
            self.assertNotIn("api.steampowered.com", res_px["app"]["required_bypass"])
            self.assertEqual(
                next(e for e in res_px["app"]["endpoints"] if e["id"] == "steam_api")["expected_route"],
                "proxy",
            )

            res_dir = store.set_endpoint_route("steam", "steam_api", "direct")
            self.assertEqual(res_dir["old_route"], "proxy")
            self.assertEqual(res_dir["target_route"], "direct")
            self.assertIn("api.steampowered.com", res_dir["app"]["required_bypass"])
            self.assertNotIn("api.steampowered.com", res_dir["app"]["forbidden_bypass"])

            with self.assertRaises(ValueError):
                store.set_endpoint_route("steam", "steam_api", "invalid_mode")
            with self.assertRaises(KeyError):
                store.set_endpoint_route("no_such_app", "steam_api", "proxy")
            with self.assertRaises(KeyError):
                store.set_endpoint_route("steam", "no_such_ep", "proxy")

            # 2. switch_endpoint_route：切走代理移除绕过项 + 保留 <local> + 拒删裸 '*' + 自动备份
            fake_reg = {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7890",
                "proxy_override": "localhost;api.steampowered.com;*.steampowered.com;*;127.*;<local>",
            }

            def _reader() -> dict[str, Any]:
                return dict(fake_reg)

            def _writer(name: str, val: Any, _kind: str) -> None:
                key_map = {
                    "ProxyEnable": "proxy_enable",
                    "ProxyServer": "proxy_server",
                    "ProxyOverride": "proxy_override",
                }
                fake_reg[key_map[name]] = val

            sw_px = switch_endpoint_route(
                "steam",
                "steam_api",
                "proxy",
                app_store=store,
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                tcp_checker=lambda h, p: p == 7890,
                process_checker=lambda _: {},
                backup_dir=bdir,
            )
            self.assertTrue(sw_px["ok"])
            self.assertTrue(sw_px["wininet_changed"])
            self.assertTrue(sw_px["verified_persisted"])
            self.assertTrue(sw_px["wildcard_star_warning"])
            self.assertIn("api.steampowered.com", sw_px["removed_bypass"])
            self.assertIn("*.steampowered.com", sw_px["removed_bypass"])
            self.assertIn("*", fake_reg["proxy_override"])
            self.assertIn("<local>", fake_reg["proxy_override"])
            self.assertNotIn("api.steampowered.com", fake_reg["proxy_override"])
            self.assertTrue(Path(sw_px["backup_path"]).exists())

            # 3. switch_endpoint_route：切回直连自动写入白名单并置于 <local> 前
            fake_reg["proxy_override"] = "localhost;<local>"
            sw_dir = switch_endpoint_route(
                "steam",
                "steam_api",
                "direct",
                app_store=store,
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                tcp_checker=lambda h, p: p == 7890,
                process_checker=lambda _: {},
                backup_dir=bdir,
            )
            self.assertTrue(sw_dir["ok"])
            self.assertEqual(sw_dir["added_bypass"], ["api.steampowered.com"])
            self.assertEqual(fake_reg["proxy_override"], "localhost;api.steampowered.com;<local>")

            # 4. 系统代理关闭时：enable_sys_proxy=False 返回 needs_proxy_enable；enable_sys_proxy=True 校验存活端口并启用
            fake_reg["proxy_enable"] = 0
            fake_reg["proxy_server"] = "127.0.0.1:7897"
            fake_reg["proxy_override"] = "localhost;api.steampowered.com;<local>"
            sw_off = switch_endpoint_route(
                "steam",
                "steam_api",
                "proxy",
                enable_sys_proxy=False,
                app_store=store,
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                tcp_checker=lambda h, p: p == 7897,
                process_checker=lambda _: {},
                backup_dir=bdir,
            )
            self.assertTrue(sw_off["ok"])
            self.assertTrue(sw_off["needs_proxy_enable"])
            self.assertEqual(sw_off["suggested_port"], 7897)
            self.assertEqual(fake_reg["proxy_enable"], 0)

            sw_dead = switch_endpoint_route(
                "steam",
                "steam_api",
                "proxy",
                enable_sys_proxy=True,
                proxy_port=19999,
                app_store=store,
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                tcp_checker=lambda h, p: p == 7897,
                process_checker=lambda _: {},
                backup_dir=bdir,
            )
            self.assertFalse(sw_dead["ok"])
            self.assertTrue(sw_dead["blocked"])
            self.assertEqual(fake_reg["proxy_enable"], 0)

            sw_on = switch_endpoint_route(
                "steam",
                "steam_api",
                "proxy",
                enable_sys_proxy=True,
                proxy_port=7897,
                app_store=store,
                wininet_reader=_reader,
                reg_writer=_writer,
                notifier=lambda: True,
                tcp_checker=lambda h, p: p == 7897,
                process_checker=lambda _: {},
                backup_dir=bdir,
            )
            self.assertTrue(sw_on["ok"])
            self.assertTrue(sw_on["proxy_enabled_now"])
            self.assertEqual(fake_reg["proxy_enable"], 1)
            self.assertEqual(fake_reg["proxy_server"], "127.0.0.1:7897")

            # 5. repoint_proxy_to_alive_port 协议显式指定（http / socks5 / auto）与死端口拦截
            rep_s5 = repoint_proxy_to_alive_port(
                2081,
                wininet_reader=_reader,
                tcp_checker=lambda h, p: p == 2081,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
                protocol="socks5",
            )
            self.assertTrue(rep_s5["ok"])
            self.assertEqual(rep_s5["proxy_server"], "socks=127.0.0.1:2081")
            rep_http = repoint_proxy_to_alive_port(
                10808,
                wininet_reader=_reader,
                tcp_checker=lambda h, p: p == 10808,
                reg_writer=_writer,
                notifier=lambda: True,
                backup_dir=bdir,
                protocol="http",
            )
            self.assertTrue(rep_http["ok"])
            self.assertEqual(rep_http["proxy_server"], "127.0.0.1:10808")
            with self.assertRaises(ValueError):
                repoint_proxy_to_alive_port(7890, protocol="ftp")

            # 6. HTTP 服务集成：GET /api/proxy-ports、POST /api/repair/switch-route、POST /api/repair/repoint-proxy
            captured_calls: list[dict[str, Any]] = []

            def _mock_switch(app_id, ep_id, target_route, host="", enable_sys_proxy=False, proxy_port=None):
                captured_calls.append(
                    {
                        "app_id": app_id,
                        "ep_id": ep_id,
                        "target_route": target_route,
                        "host": host,
                        "enable_sys_proxy": enable_sys_proxy,
                        "proxy_port": proxy_port,
                    }
                )
                return {
                    "ok": True,
                    "changed": True,
                    "blocked": False,
                    "wininet_changed": True,
                    "proxy_enabled_now": False,
                    "message": "mock switched",
                }

            ctrl = ServerController(
                port=0,
                app_store=store,
                diag_fn=lambda p, a: {"overall_status": "healthy", "issues": [], "endpoints": []},
                switch_route_fn=_mock_switch,
                repoint_proxy_fn=lambda port: {"ok": True, "changed": True, "proxy_server": f"127.0.0.1:{port}", "message": "ok"},
                server_config_path=Path(tmp) / "sc2.json",
                backup_dir=bdir,
            )
            ctrl.start_background()
            try:
                base = f"http://127.0.0.1:{ctrl.port}"
                with httpx.Client(timeout=5.0) as c:
                    home = c.get(f"{base}/")
                    import re as _re
                    tok = _re.search(r'<meta\s+name="wnd-csrf"\s+content="([^"]+)"', home.text).group(1)  # type: ignore[union-attr]
                    hdrs = {"X-Wnd-Token": tok}

                    # GET /api/proxy-ports（含自定义 probe_port 合法与非法端口校验）
                    pp_ok = c.get(f"{base}/api/proxy-ports?probe_port={ctrl.port}")
                    self.assertEqual(pp_ok.status_code, 200)
                    pp_data = pp_ok.json()
                    self.assertTrue(pp_data["ok"])
                    self.assertTrue(pp_data["probed_port"]["alive"])
                    self.assertEqual(c.get(f"{base}/api/proxy-ports?probe_port=80").status_code, 400)
                    self.assertEqual(c.get(f"{base}/api/proxy-ports?probe_port=abc").status_code, 400)

                    # POST /api/repair/switch-route：无 CSRF 403，带 CSRF 200
                    self.assertEqual(
                        c.post(f"{base}/api/repair/switch-route", json={"app_id": "steam", "endpoint_id": "steam_api", "target_route": "proxy"}).status_code,
                        403,
                    )
                    sw_http = c.post(
                        f"{base}/api/repair/switch-route",
                        json={"app_id": "steam", "endpoint_id": "steam_api", "target_route": "proxy", "host": "api.steampowered.com"},
                        headers=hdrs,
                    )
                    self.assertEqual(sw_http.status_code, 200)
                    sw_json = sw_http.json()
                    self.assertTrue(sw_json["ok"])
                    self.assertIn("apps", sw_json)
                    self.assertIn("backups", sw_json)
                    self.assertEqual(captured_calls[-1]["target_route"], "proxy")

                    # POST /api/repair/repoint-proxy 带 protocol 参数
                    rp_http = c.post(
                        f"{base}/api/repair/repoint-proxy",
                        json={"port": 7890, "protocol": "http"},
                        headers=hdrs,
                    )
                    self.assertEqual(rp_http.status_code, 200)
                    self.assertTrue(rp_http.json()["ok"])
            finally:
                ctrl.shutdown()

    def test_16_persistence_rebound_and_asymmetry_guards(self) -> None:
        """全面回归：WinINet 回弹传播、跨 App 规则冲突消解、宽泛通配符读写对称、HKLM/XDG/嵌套客户端配置持久化。"""
        from net_probe import (
            analyze_override_health,
            inspect_v2rayn_config,
            inspect_yaml_proxy_config,
        )
        from repair import (
            apply_campus_intranet_bypass,
            merge_proxy_override,
            preview_repair_diff,
            repoint_proxy_to_alive_port,
            switch_endpoint_route,
            sync_client_bypass_config,
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            db_path = tmp_p / "apps_persist.db"
            bdir = tmp_p / "backups"
            store = AppRuleStore(db_path=db_path)

            # 1. 跨 App 冲突与通配符覆盖：切换 *.bilibili.com 覆盖的端点改走代理，应移除覆盖通配符且跨 App 同步不死循环
            store.upsert_custom_app(
                {
                    "id": "custom_bili_dup",
                    "name": "B站副本",
                    "category": "测试",
                    "enabled": True,
                    "required_bypass": ["api.bilibili.com", "*.bilibili.com"],
                    "forbidden_bypass": [],
                    "endpoints": [{"id": "bdup", "name": "B站API", "url": "https://api.bilibili.com/x/web-interface/nav", "expected_route": "direct"}],
                }
            )
            store.upsert_custom_app(
                {
                    "id": "custom_bili_proxy",
                    "name": "B站代理侧",
                    "category": "测试",
                    "enabled": True,
                    "required_bypass": [],
                    "forbidden_bypass": ["api.bilibili.com"],
                    "endpoints": [{"id": "bpx", "name": "B站API代理", "url": "https://api.bilibili.com/x/web-interface/nav", "expected_route": "proxy"}],
                }
            )
            comb_conflict = store.get_combined_rules(app_ids=["custom_bili_dup", "custom_bili_proxy"])
            # 同一 URL 端点去重，且 required 与 forbidden 严格互斥
            bili_eps = [e for e in comb_conflict["endpoints"] if e["host"] == "api.bilibili.com"]
            self.assertEqual(len(bili_eps), 1)
            self.assertFalse(set(x.lower() for x in comb_conflict["required_bypass_domains"]) & set(x.lower() for x in comb_conflict["forbidden_bypass_patterns"]))

            sw_info = store.set_endpoint_route("custom_bili_dup", "bdup", "proxy")
            self.assertEqual(sw_info["target_route"], "proxy")
            dup_after = store.get_app("custom_bili_dup")
            assert dup_after is not None
            self.assertNotIn("*.bilibili.com", dup_after["required_bypass"])
            self.assertNotIn("api.bilibili.com", dup_after["required_bypass"])
            self.assertIn("api.bilibili.com", dup_after["forbidden_bypass"])

            # 2. 宽泛通配符（*.com / *steampowered* / *）读写完全对称，且安全通配符（*.edu.cn）覆盖具体域名不误报缺失
            ov_list = ["*.edu.cn", "*.com", "*steampowered*", "<local>"]
            health = analyze_override_health(
                ov_list,
                required_bypass=["pypi.tuna.tsinghua.edu.cn", "api.bilibili.com"],
                forbidden_bypass=["api.steampowered.com"],
            )
            self.assertIn("*.com", health["dangerous_bypass"])
            self.assertIn("*steampowered*", health["dangerous_bypass"])
            self.assertNotIn("pypi.tuna.tsinghua.edu.cn", health["missing_required"])
            self.assertIn("api.bilibili.com", health["missing_required"])

            merged_ov, added_ov, removed_ov = merge_proxy_override(
                ";".join(ov_list),
                required_bypass=["pypi.tuna.tsinghua.edu.cn", "api.bilibili.com", "*.com"],
                forbidden_bypass=["api.steampowered.com"],
            )
            self.assertIn("*.com", removed_ov)
            self.assertIn("*steampowered*", removed_ov)
            self.assertIn("api.bilibili.com", added_ov)
            self.assertNotIn("pypi.tuna.tsinghua.edu.cn", added_ov)
            # 写后再检必须零残留、零死循环
            post_health = analyze_override_health(
                merged_ov.split(";"),
                required_bypass=["pypi.tuna.tsinghua.edu.cn", "api.bilibili.com"],
                forbidden_bypass=["api.steampowered.com"],
            )
            self.assertEqual(post_health["dangerous_bypass"], [])
            self.assertEqual(post_health["missing_required"], [])

            # 3. run_safe_auto_fix 与 apply_campus_intranet_bypass 回弹透传验证
            rebound_fix = run_safe_auto_fix(
                {"issues": [{"code": "DANGEROUS_BYPASS"}]},
                actions=["sync_override"],
                sync_override_fn=lambda: {
                    "ok": True,
                    "changed": True,
                    "verified_persisted": False,
                    "message": "写入后被外部进程覆写回弹",
                },
            )
            self.assertTrue(rebound_fix["changed"])
            self.assertFalse(rebound_fix["verified_persisted"])
            self.assertEqual(rebound_fix["reverted_steps"], ["sync_override"])
            self.assertEqual(rebound_fix["done_steps"], [])
            self.assertIn("覆写回弹", rebound_fix["message"])

            frozen_reg = {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost;<local>"}
            campus_reb = apply_campus_intranet_bypass(
                wininet_reader=lambda: dict(frozen_reg),
                reg_writer=lambda n, v, k: None,  # 模拟外部程序瞬时覆写回原值
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(campus_reb["changed"])
            self.assertFalse(campus_reb["verified_persisted"])
            self.assertIn("覆写", campus_reb["message"])

            # 4. repoint_proxy_to_alive_port 顺手清理并存死 PAC，以及 switch_endpoint_route 写失败回滚 SQLite
            reg_pac = {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:17890",
                "proxy_override": "localhost;<local>",
                "auto_config_url": "http://127.0.0.1:17891/pac",
                "auto_detect": 0,
            }

            def _w_pac(n: str, v: Any, k: str) -> None:
                m = {"ProxyEnable": "proxy_enable", "ProxyServer": "proxy_server", "ProxyOverride": "proxy_override", "AutoConfigURL": "auto_config_url"}
                reg_pac[m[n]] = v

            rp_pac = repoint_proxy_to_alive_port(
                7890,
                wininet_reader=lambda: dict(reg_pac),
                tcp_checker=lambda h, p: p == 7890,
                reg_writer=_w_pac,
                notifier=lambda: True,
                backup_dir=bdir,
            )
            self.assertTrue(rp_pac["ok"])
            self.assertTrue(rp_pac["verified_persisted"])
            self.assertEqual(reg_pac["auto_config_url"], "")

            def _failing_writer(n: str, v: Any, k: str) -> None:
                raise OSError("simulated registry write denied")

            before_route = store.get_app("steam")["endpoints"][0]["expected_route"]  # type: ignore[index]
            target_flip = "proxy" if before_route == "direct" else "direct"
            with self.assertRaises(OSError):
                switch_endpoint_route(
                    "steam",
                    "steam_api",
                    target_flip,
                    app_store=store,
                    wininet_reader=lambda: {
                        "proxy_enable": 1,
                        "proxy_server": "127.0.0.1:7890",
                        "proxy_override": "api.steampowered.com;<local>" if target_flip == "proxy" else "localhost;<local>",
                    },
                    reg_writer=_failing_writer,
                    notifier=lambda: True,
                    tcp_checker=lambda h, p: p == 7890,
                    process_checker=lambda _: {},
                    backup_dir=bdir,
                )
            # SQLite 应已自动回滚至写前路线
            self.assertEqual(store.get_app("steam")["endpoints"][0]["expected_route"], before_route)  # type: ignore[index]

            # 5. HKLM 系统级环境变量与临时进程变量隔离（不盲目排入自动修复，也不报假成功）
            env_hklm_res = clear_dead_env_proxies(
                env_reader=lambda: {},
                env_deleter=lambda k: None,
                tcp_checker=lambda h, p: False,
                notifier=lambda: True,
                backup_dir=bdir,
                system_env_reader=lambda: {"HTTP_PROXY": "http://127.0.0.1:19998"},
            )
            self.assertFalse(env_hklm_res["changed"])
            self.assertEqual(env_hklm_res["system_level"], ["HTTP_PROXY"])
            self.assertIn("HKLM", env_hklm_res["message"])

            ca_hklm_res = clear_dead_ca_env_vars(
                env_reader=lambda: {},
                env_deleter=lambda k: None,
                notifier=lambda: True,
                ca_inspector=lambda: {
                    "broken_ca_vars": [{"key": "SSL_CERT_FILE", "path": "C:/nope.pem", "source": "hklm"}]
                },
                backup_dir=bdir,
            )
            self.assertFalse(ca_hklm_res["changed"])
            self.assertEqual(ca_hklm_res["system_level"], ["SSL_CERT_FILE"])

            hklm_only_rep = {
                "issues": [{"code": "DEAD_ENV_PROXY"}, {"code": "CA_ENV_CONFLICT"}],
                "layers": {
                    "env_proxies": {"dead_vars": ["HTTP_PROXY=http://127.0.0.1:19998"], "hkcu_dead_vars": [], "system_dead_vars": ["HTTP_PROXY=http://127.0.0.1:19998"]},
                    "ca_env": {"broken_ca_vars": [{"key": "SSL_CERT_FILE", "path": "C:/nope.pem", "source": "hklm"}]},
                },
            }
            hklm_plan = compute_auto_fix_plan(hklm_only_rep)
            self.assertFalse(any(p["id"] in ("clear_dead_env", "clear_ca_env") for p in hklm_plan))
            diff_hklm = preview_repair_diff(hklm_only_rep, actions=["clear_ca_env"], wininet_reader=lambda: dict(frozen_reg))
            self.assertFalse(diff_hklm["has_changes"])

            # 6. DevTool 清理：XDG git/config 纯 Python 回退 + .npmrc 带引号与 proxy=null 保护 + 零变动不留空备份
            xdg_git = tmp_p / "xdg_git_config"
            xdg_git.write_text("[user]\n\tname = tester\n[http]\n\tproxy = http://127.0.0.1:19991\n[https]\n\tproxy = http://127.0.0.1:19991\n", encoding="utf-8")
            npmrc_f = tmp_p / ".npmrc"
            npmrc_f.write_text('proxy="http://127.0.0.1:19992"\nhttps-proxy=null\nregistry=https://registry.npmmirror.com\n', encoding="utf-8")
            dt_clean = clear_dead_dev_tool_proxies(
                tcp_checker=lambda h, p: False,
                dev_inspector=lambda: {
                    "entries": [
                        {"tool": "git", "key": "http.proxy", "value": "http://127.0.0.1:19991", "alive": False},
                        {"tool": "npm", "key": "proxy", "value": "http://127.0.0.1:19992", "alive": False},
                    ]
                },
                npmrc_path=npmrc_f,
                git_config_paths=[xdg_git],
                backup_dir=bdir,
            )
            self.assertTrue(dt_clean["changed"])
            self.assertIn("git http.proxy", dt_clean["removed"])
            self.assertIn("npm proxy", dt_clean["removed"])
            self.assertNotIn("19991", xdg_git.read_text(encoding="utf-8").split("[https]")[0])
            npm_after = npmrc_f.read_text(encoding="utf-8")
            self.assertIn("https-proxy=null", npm_after)
            self.assertNotIn("19992", npm_after)

            noop_bdir = tmp_p / "backups_noop"
            dt_noop = clear_dead_dev_tool_proxies(
                tcp_checker=lambda h, p: False,
                dev_inspector=lambda: {"entries": [{"tool": "git", "key": "http.proxy", "value": "http://127.0.0.1:19993", "alive": False}]},
                git_unset_runner=lambda k: 1,
                backup_dir=noop_bdir,
            )
            self.assertFalse(dt_noop["changed"])
            self.assertEqual(dt_noop["backup_path"], "")
            self.assertEqual(list(noop_bdir.glob("devtool-backup-*.json")) if noop_bdir.exists() else [], [])

            # 7. Mihomo Party 嵌套 sysProxy.bypass（含空列表不静默）与 v2rayN v7 嵌套 systemProxyItem + 便携版关闭后可还原
            mp_yaml = tmp_p / "mihomo_nested.yaml"
            mp_yaml.write_text("sysProxy:\n  enable: true\n  bypass: []\n", encoding="utf-8")
            mp_insp = inspect_yaml_proxy_config(mp_yaml, ["api.bilibili.com"], ["api.steampowered.com"], "Mihomo Party")
            self.assertIn("api.bilibili.com", mp_insp["missing_required"])

            v2_dir = tmp_p / "v2rayN_portable"
            v2_dir.mkdir(parents=True, exist_ok=True)
            (v2_dir / "v2rayN.exe").write_bytes(b"MZ")
            v2_json = v2_dir / "guiNConfig.json"
            v2_orig = json.dumps({"systemProxyItem": {"sysProxyType": 1, "systemProxyExceptions": "localhost;*.com;<local>"}}, indent=2)
            v2_json.write_text(v2_orig, encoding="utf-8")
            v2_insp = inspect_v2rayn_config(v2_json, ["api.bilibili.com"], ["api.steampowered.com"])
            self.assertIn("*.com", v2_insp["dangerous_bypass"])
            self.assertIn("api.bilibili.com", v2_insp["missing_required"])

            client_cfgs = [
                {"client": "Mihomo Party", "kind": "mihomo_party_yaml", "path": str(mp_yaml)},
                {"client": "v2rayN", "kind": "v2rayn_json", "path": str(v2_json)},
            ]
            # 用仅包含 bilibili(direct) + steam(proxy) 的干净规则验证写盘与回滚
            clean_store = AppRuleStore(db_path=tmp_p / "clean_apps.db")
            clean_store.set_endpoint_route("steam", "steam_api", "proxy")
            res_mp_sync = sync_client_bypass_config(
                "Mihomo Party", app_store=clean_store, app_ids=["bilibili", "steam"], backup_dir=bdir, configs_provider=lambda: client_cfgs
            )
            self.assertTrue(res_mp_sync["changed"])
            self.assertIn("sysProxy", mp_yaml.read_text(encoding="utf-8"))
            self.assertIn("彻底退出并重新打开", res_mp_sync["reload_tip"])

            res_v2_sync = sync_client_bypass_config(
                "v2rayN", app_store=clean_store, app_ids=["bilibili", "steam"], backup_dir=bdir, configs_provider=lambda: client_cfgs
            )
            self.assertTrue(res_v2_sync["changed"])
            self.assertIn("*.com", res_v2_sync["removed"])
            v2_parsed_after = json.loads(v2_json.read_text(encoding="utf-8"))
            self.assertNotIn("*.com", v2_parsed_after["systemProxyItem"]["systemProxyExceptions"])
            # 模拟便携版 v2rayN 已关闭（configs_provider 返回 []），仍可安全逐字节还原
            v2_restored = restore_backup(
                res_v2_sync["backup_filename"],
                backup_dir=bdir,
                configs_provider=lambda: [],
            )
            self.assertTrue(v2_restored["ok"])
            self.assertEqual(v2_json.read_text(encoding="utf-8"), v2_orig)

            # 8. 非零 ProxyEnable=2 / 畸形无端口 ProxyServer / 仅含 dangerous_bypass 的客户端配置漂移
            diag_edge = run_full_diagnostics(
                app_store=clean_store,
                app_ids=["steam"],
                wininet_reader=lambda: {"proxy_enable": 2, "proxy_server": "127.0.0.1", "proxy_override": "<local>", "auto_config_url": "", "auto_detect": 0},
                winhttp_inspector=lambda: {"enabled": False, "proxy_server": "", "bypass_list": "", "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: {"ca_vars": {}, "broken_ca_vars": []},
                tun_inspector=lambda: {"adapters": [], "active_count": 0},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi"], "default_gateways": [], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                hosts_inspector=lambda hs: {"conflicts": [], "total_entries": 0},
                tcp_checker=lambda h, p: False,
                process_checker=lambda ps: {},
                client_configs_inspector=lambda req, forb: [{"client": "v2rayN", "kind": "v2rayn_json", "found": True, "missing_required": [], "dangerous_bypass": ["*.com"]}],
                mihomo_runtime_inspector=lambda hs: {"running": False},
                skip_network_probe=True,
            )
            edge_codes = {i["code"] for i in diag_edge["issues"]}
            self.assertIn("ORPHAN_PROXY", edge_codes)
            self.assertIn("CLIENT_CONFIG_DRIFT", edge_codes)

    def test_17_t16_closure_module_budgets_and_cross_module_boundaries(self) -> None:
        """T16 收官审计：校验 T03–T15 模块行数上限、共享脱敏一致性与跨模块边界输入。"""
        from config import mask_sensitive_path as cfg_mask
        from dev_env_audit import mask_sensitive_path as dev_mask
        from enterprise_net import mask_sensitive_path as ent_mask
        from i18n_cli import normalize_lang
        from mcp_server import handle_mcp_message
        from report_diff import diff_reports
        from report_export import export_report

        bounded_modules = (
            "causal_engine.py", "client_adapters.py", "dev_env_audit.py", "enterprise_net.py",
            "error_kb.py", "i18n_cli.py", "mcp_server.py", "net_advanced_probes.py",
            "report_diff.py", "report_export.py", "sub_audit_rules.py",
        )
        for mod_name in bounded_modules:
            line_cnt = len((IMPL_DIR / mod_name).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(line_cnt, 450, f"{mod_name} exceeded 450 lines ({line_cnt})")

        for sample in (r"C:\Users\alice\.ssh\id_rsa", "/home/alice/.config/clash", "/Users/bob/app.json"):
            self.assertEqual(dev_mask(sample), cfg_mask(sample))
            self.assertEqual(ent_mask(sample), cfg_mask(sample))

        self.assertEqual(normalize_lang("zh-Hans"), "zh")
        self.assertEqual(normalize_lang("en_US"), "en")
        with self.assertRaises(ValueError):
            normalize_lang("fr-FR")

        diff_clamped = diff_reports({"issues": [], "endpoints": []}, {"issues": [], "endpoints": []}, top_n=999)
        self.assertEqual(diff_clamped["verdict"], "unchanged")
        with self.assertRaises(ValueError):
            export_report({"issues": []}, fmt="xml", lang="en")

        self.assertEqual(handle_mcp_message({"jsonrpc": "2.0", "id": True, "method": "ping"})["error"]["code"], -32600)
        self.assertEqual(handle_mcp_message(["not", "a", "dict"])["error"]["code"], -32600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
