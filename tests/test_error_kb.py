"""模块化报错特征知识库与全类别匹配单测（T03）。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from ai_doctor import (
    build_local_fallback_diagnosis,
    build_plain_export_summary,
    match_error_text as doctor_match_error_text,
)
from config import list_profiles
from error_kb import (
    ERROR_KB_RULES,
    get_error_rule,
    list_error_categories,
    match_error_rules,
    match_error_text,
)


class TestErrorKnowledgeBase(unittest.TestCase):
    def test_kb_schema_bounded_patterns_and_profile_isolation(self) -> None:
        kb_path = IMPL_DIR / "catalog" / "error_kb_rules.json"
        self.assertTrue(kb_path.is_file())
        raw_kb = json.loads(kb_path.read_text(encoding="utf-8"))
        self.assertIn("rules", raw_kb)

        profile_ids = {p["id"] for p in list_profiles()}
        self.assertNotIn("error_kb_rules", profile_ids)

        valid_actions = {"clear_orphan", "sync_override", "snippets", "clear_dead_env", "deep_scan", "overview"}
        valid_tabs = {"repair", "overview", "ai", "apps"}
        seen_ids: set[str] = set()
        for rule in ERROR_KB_RULES:
            self.assertNotIn(rule["id"], seen_ids)
            seen_ids.add(rule["id"])
            self.assertTrue(rule["patterns"], f"{rule['id']} missing patterns")
            self.assertIn(rule["action_type"], valid_actions)
            self.assertIn(rule["target_tab"], valid_tabs)
            for pat in rule["patterns"]:
                self.assertNotIn(".*", pat, f"{rule['id']} has unbounded .* pattern: {pat}")

        cats = list_error_categories()
        self.assertGreaterEqual(len(cats), 10)
        rule_detail = get_error_rule("err_ms_store_uwp")
        self.assertIsNotNone(rule_detail)
        assert rule_detail is not None
        self.assertIn("netsh winhttp show proxy", rule_detail["commands"])
        self.assertIsNone(get_error_rule("nonexistent_rule_id"))

    def test_t03_new_error_categories_coverage(self) -> None:
        cases = [
            (
                "wsl: 检测到 localhost 代理配置，但未镜像到 WSL，NAT 模式下的 WSL 不支持 localhost 代理",
                "err_wsl2_docker_proxy",
                "container_wsl",
            ),
            (
                'docker: Error response from daemon: Get "https://registry-1.docker.io/v2/": proxyconnect tcp: dial tcp 127.0.0.1:7890: connect: connection refused',
                "err_wsl2_docker_proxy",
                "container_wsl",
            ),
            (
                "Microsoft Store 错误代码 0x80072EFD，请检查你的连接",
                "err_ms_store_uwp",
                "windows_uwp",
            ),
            (
                "WinStore.App 无法连接网络 0x80072EE7，需要 CheckNetIsolation LoopbackExempt",
                "err_ms_store_uwp",
                "windows_uwp",
            ),
            (
                "Xbox 网络状态: NAT 类型: 严格，服务器连接: 已阻止，Teredo is unable to qualify",
                "err_xbox_teredo_nat",
                "gaming_nat",
            ),
            (
                "pip install httpx: ValueError: check_hostname requires server_hostname (HTTPS_PROXY=https://127.0.0.1:7890)",
                "err_py_pkg_tls_proxy",
                "dev_toolchain",
            ),
            (
                "CondaHTTPError: HTTP 000 CONNECTION FAILED for url https://repo.anaconda.com",
                "err_py_pkg_tls_proxy",
                "dev_toolchain",
            ),
            (
                "error: Failed to fetch: `https://pypi.org/simple/httpx/` Caused by: uv::network error sending request for url (https://pypi.org/simple/httpx/)",
                "err_py_pkg_tls_proxy",
                "dev_toolchain",
            ),
            (
                "cargo build: spurious network error (3 tries remaining): failed to get `serde` from source `crates.io-index`",
                "err_cargo_tls_proxy",
                "dev_toolchain",
            ),
            (
                "go: example.com/mod@v1.0.0: Get \"https://proxy.golang.org/...\": dial tcp 142.250.1.141:443: connectex: A connection attempt failed",
                "err_go_goproxy_tls",
                "dev_toolchain",
            ),
            (
                "Execution failed for task ':compileJava'. Could not GET 'https://repo.maven.apache.org/maven2/...'. PKIX path building failed: SunCertPathBuilderException",
                "err_jvm_build_proxy_tls",
                "dev_toolchain",
            ),
            (
                "Failed to load URL with ERR_MANDATORY_PROXY_CONFIGURATION_FAILED or HTTP 407 Proxy Authentication Required",
                "err_enterprise_pac_auth",
                "enterprise_network",
            ),
            (
                "npm ERR! code SELF_SIGNED_CERT_IN_CHAIN / unable to get local issuer certificate (Zscaler root CA)",
                "err_ssl_mitm_ca",
                "tls_certificate",
            ),
        ]
        for text, expected_id, expected_cat in cases:
            with self.subTest(expected_id=expected_id, text=text[:48]):
                res = match_error_text(text)
                self.assertTrue(res["matched"], f"Expected match for: {text}")
                self.assertEqual(res["matches"][0]["id"], expected_id)
                self.assertEqual(res["matches"][0]["category"], expected_cat)
                self.assertEqual(doctor_match_error_text(text)["matches"][0]["id"], expected_id)

    def test_specificity_ranking_category_filter_and_false_positives(self) -> None:
        # Specific MITM CA rule must outrank generic SSL EOF rule even when CERTIFICATE_VERIFY_FAILED is present
        mitm_log = (
            "ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] "
            "certificate verify failed: self signed certificate in certificate chain"
        )
        ranked = match_error_rules(mitm_log, limit=5)
        self.assertGreaterEqual(len(ranked), 2)
        self.assertEqual(ranked[0]["id"], "err_ssl_mitm_ca")

        # Category filter and limit clamping
        dev_only = match_error_rules(
            "pip SSLCertVerificationError and PKIX path building failed",
            category="dev_toolchain",
            limit=1,
        )
        self.assertEqual(len(dev_only), 1)
        self.assertEqual(dev_only[0]["category"], "dev_toolchain")

        # No false positive on benign text containing substrings like 'go' or 'uv'
        benign = match_error_text("good package running on uvula model without issues 12345")
        self.assertFalse(benign["matched"], f"Unexpected match: {benign['matches']}")

        # Bounded large input & zero secret echo
        secret_probe = r"C:\Users\alice\demo.txt token=demo_secret_val " + ("x" * 35000)
        res_large = match_error_text(secret_probe)
        self.assertFalse(res_large["matched"])
        self.assertNotIn("alice", json.dumps(res_large, ensure_ascii=False))

        with self.assertRaises(ValueError):
            match_error_text("   \t\n ")

    def test_context_diagnosis_action_mapping_and_redaction(self) -> None:
        dev_rep = {
            "issues": [
                {
                    "code": "DEAD_DEV_TOOL_PROXY",
                    "severity": "warning",
                    "title": "Git / npm 残留死代理",
                    "detail": r"配置文件 C:\Users\alice\.npmrc 包含 http://alice:pw123456@127.0.0.1:7899",
                }
            ]
        }
        res_dev = match_error_text("npm install ProxyError", report=dev_rep)
        ctx_dev = res_dev["context_diagnosis"]
        self.assertIsNotNone(ctx_dev)
        assert ctx_dev is not None
        self.assertEqual(ctx_dev["action_type"], "clear_dev_tool")
        self.assertEqual(ctx_dev["action_arg"], "DEAD_DEV_TOOL_PROXY")
        dump_dev = json.dumps(res_dev, ensure_ascii=False)
        self.assertNotIn("alice", dump_dev.lower())
        self.assertNotIn("pw123456", dump_dev)

        ca_rep = {"issues": [{"code": "CA_ENV_CONFLICT", "severity": "warning", "title": "CA 失效", "detail": "/home/bob/ca.pem?token=abc999"}]}
        ctx_ca = match_error_text("CERTIFICATE_VERIFY_FAILED", report=ca_rep)["context_diagnosis"]
        assert ctx_ca is not None
        self.assertEqual(ctx_ca["action_type"], "clear_ca_env")
        self.assertNotIn("bob", json.dumps(ctx_ca, ensure_ascii=False).lower())
        self.assertNotIn("abc999", json.dumps(ctx_ca, ensure_ascii=False))

        # Minimal report without precomputed causal dict should still surface top issue safely
        uwp_rep = {
            "issues": [
                {
                    "code": "UWP_LOOPBACK_BLOCKED",
                    "severity": "warning",
                    "title": "UWP 回环受阻",
                    "detail": r"C:\Users\alice\AppData\Local 配置 sk-proj-secret1234567890",
                }
            ]
        }
        ctx_uwp = match_error_text("0x80072EFD", report=uwp_rep)["context_diagnosis"]
        assert ctx_uwp is not None
        self.assertEqual(ctx_uwp["action_arg"], "UWP_LOOPBACK_BLOCKED")
        self.assertNotIn("alice", json.dumps(ctx_uwp, ensure_ascii=False).lower())
        self.assertNotIn("secret1234567890", json.dumps(ctx_uwp, ensure_ascii=False))

    def test_plain_fallback_and_export_cover_t04_t10_codes_without_leaks(self) -> None:
        codes = [
            "CAPTIVE_PORTAL_DETECTED",
            "DEV_ENV_PROXY_CONFLICT",
            "DEV_ENV_MIRROR_CERT_CONFLICT",
            "ENTERPRISE_CA_CONFLICT",
            "VPN_TUNNEL_SPLIT_CONFLICT",
            "WINDOWS_FIREWALL_BLOCK_RISK",
            "UWP_LOOPBACK_BLOCKED",
            "MTU_BLACKHOLE_RISK",
            "UDP_QUIC_BLOCKED",
        ]
        rep = {
            "checked_at": "2026-12-12T10:00:00Z",
            "overall_status": "warning",
            "overall_label": "存在多项异常",
            "wininet": {"proxy_enable": 1, "proxy_server": "http://alice:pw999@127.0.0.1:7890", "port_alive": True},
            "layers": {"winhttp": {"enabled": False}, "env_proxies": {"vars": {}}, "tun_adapters": {"active_count": 0}, "hosts": {"conflicts": []}},
            "clients": {"active_processes": ["Clash Verge"]},
            "issues": [{"code": c, "severity": "warning", "title": f"RAW_{c}", "detail": r"C:\Users\alice\cfg.toml"} for c in codes],
            "endpoints": [],
        }
        fb = build_local_fallback_diagnosis(rep, r"为什么 C:\Users\alice\test sk-secret1234567890 连不上")
        self.assertIn("uv / pip / conda", fb)
        self.assertIn("微软商店 / Xbox", fb)
        self.assertIn("MTU", fb)
        self.assertIn("UDP", fb)
        for c in codes:
            self.assertNotIn(f"RAW_{c}", fb)
        for jargon in ("WinINet", "ProxyOverride", "Fake-IP"):
            self.assertNotIn(jargon, fb)
        self.assertNotIn("alice", fb.lower())
        self.assertNotIn("pw999", fb)
        self.assertNotIn("secret1234567890", fb)

        plain = build_plain_export_summary(rep)
        joined = "\n".join(plain["problems"] + plain["next_steps"])
        for c in codes:
            self.assertNotIn(f"RAW_{c}", joined)
        for jargon in ("WinINet", "ProxyOverride", "Fake-IP"):
            self.assertNotIn(jargon, joined)
        self.assertGreaterEqual(len(plain["next_steps"]), 7)
        self.assertNotIn("alice", json.dumps(plain, ensure_ascii=False).lower())

    def test_webui_error_match_commands_and_snippets_routing(self) -> None:
        """验证 ai.mjs 与 repair.mjs 正确渲染只读排查命令、精确路由 snippets/readOnlyGuides 且防 XSS。"""
        import shutil
        import subprocess

        if not shutil.which("node"):
            self.skipTest("node not installed")
        wsl_res = match_error_text("wsl: 检测到 localhost 代理配置，但未镜像到 WSL")
        git_res = match_error_text("Failed to connect to github.com port 443")
        wsl_res["context_diagnosis"] = {
            "badge": "已关联",
            "title": "节点不可达",
            "detail": "请切换节点后复测",
            "action_type": "overview",
            "action_arg": "",
            "action_label": "回首页查看",
            "target_tab": "overview",
        }
        wsl_res["matches"][0]["commands"] = [*wsl_res["matches"][0]["commands"], "echo <script>xss</script>"]

        impl_dir = Path(__file__).resolve().parents[1]
        ai_uri = (impl_dir / "static" / "js" / "ai.mjs").as_uri()
        rep_uri = (impl_dir / "static" / "js" / "repair.mjs").as_uri()
        st_uri = (impl_dir / "static" / "js" / "state.mjs").as_uri()
        script = f"""
const elems = {{}};
const makeEl = id => (elems[id] = elems[id] || {{
  id, innerHTML: "", textContent: "", value: "", style: {{}}, dataset: {{}},
  classList: {{ toggle: () => {{}}, add: () => {{}}, remove: () => {{}} }},
  querySelectorAll: () => [],
  insertAdjacentElement: () => {{}},
  scrollIntoView: () => {{}},
}});
makeEl("errMatcherInput").value = "wsl localhost";
globalThis.document = {{
  documentElement: {{ dataset: {{}} }},
  getElementById: id => makeEl(id),
  querySelector: sel => (sel === 'meta[name="wnd-csrf"]' ? {{ getAttribute: () => "tok" }} : null),
  querySelectorAll: () => [],
  addEventListener: () => {{}},
}};
globalThis.window = {{ location: {{ search: "" }}, addEventListener: () => {{}} }};
globalThis.sessionStorage = {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }};
globalThis.localStorage = globalThis.sessionStorage;
globalThis.getComputedStyle = () => ({{ getPropertyValue: () => "" }});
let nextPayload = {json.dumps(wsl_res, ensure_ascii=False)};
globalThis.fetch = async () => ({{ ok: true, status: 200, json: async () => nextPayload, text: async () => JSON.stringify(nextPayload) }});

const st = await import({json.dumps(st_uri)});
const ai = await import({json.dumps(ai_uri)});
const rep = await import({json.dumps(rep_uri)});

await ai.runErrorMatch();
const wslHtml = elems.errMatcherResult.innerHTML;
if (wslHtml.includes("<script>")) throw new Error("XSS unescaped in errMatcherResult");
if (!wslHtml.includes("&lt;script&gt;")) throw new Error("escaped script marker missing");
if (!wslHtml.includes('data-act="copy-raw-arg"') || !wslHtml.includes("wsl --status")) throw new Error("missing copyable command pill");
if (!wslHtml.includes('data-act="go-repair" data-arg="snippets:wsl2"')) throw new Error("missing snippets:wsl2 go-repair arg");
if (!wslHtml.includes('data-act="switch-tab" data-arg="overview"')) throw new Error("context overview target_tab broken");

nextPayload = {json.dumps(git_res, ensure_ascii=False)};
await ai.runErrorMatch();
const gitHtml = elems.errMatcherResult.innerHTML;
if (!gitHtml.includes('data-act="go-repair" data-arg="snippets:git"')) throw new Error("missing snippets:git go-repair arg");

const reportWithFixes = {{
  auto_fixes: [{{ id: "disable_wpad", title: "close wpad" }}],
  issues: [{{ code: "WPAD_AUTO_DETECT_ON" }}, {{ code: "DEV_ENV_PROXY_CONFLICT" }}],
  clients: {{ discovered_proxy_ports: [] }},
}};
const gDefault = rep.resolveRecommendedRepairTarget(reportWithFixes);
const gWsl = rep.resolveRecommendedRepairTarget(reportWithFixes, "snippets:wsl2");
const gGit = rep.resolveRecommendedRepairTarget(reportWithFixes, "snippets:git");
const gDev = rep.resolveRecommendedRepairTarget(reportWithFixes, "DEV_ENV_PROXY_CONFLICT");
if (gDefault.cardId !== "repairChecklistCard") throw new Error("default target should still prefer auto_fixes");
if (gWsl.cardId !== "cardCmdSnippets" || gWsl.shellMode !== "wsl2") throw new Error("snippets:wsl2 target mismatch");
if (gGit.cardId !== "cardCmdSnippets" || !gGit.btnSelector.includes("gitCmdBox")) throw new Error("snippets:git target mismatch");
if (gDev.cardId !== "cardCmdSnippets") throw new Error("explicit DEV_ENV_PROXY_CONFLICT hijacked by auto_fixes");

st.state.report = reportWithFixes;
st.state.snippets = {{ shell_ide_templates: {{ templates: {{ wsl2: {{ target: "~/.wslconfig", snippet: "[wsl2]\\nautoProxy=true" }} }} }} }};
rep.goToRecommendedRepair("snippets:wsl2");
if (st.state.cliShellMode !== "wsl2") throw new Error("goToRecommendedRepair did not switch shell tab to wsl2");
console.log("OK");
"""
        proc = subprocess.run(["node", "--input-type=module"], input=script, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
