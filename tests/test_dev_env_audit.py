"""Layer 3 开发工具代理、镜像源与证书只读审计单测（T06，全临时目录 fixture，不触碰宿主配置）。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from ai_doctor import compute_auto_fix_plan
from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from config import list_profiles
from dev_env_audit import audit_dev_environment, mask_proxy_creds, mask_sensitive_path
from net_probe import compute_health_score, run_full_diagnostics
from repair import preview_repair_diff


class TestDevEnvAudit(unittest.TestCase):
    def test_isolated_no_host_probe_and_masking(self) -> None:
        res = audit_dev_environment(allow_host_probe=False)
        self.assertTrue(res["read_only"])
        self.assertFalse(res["auto_write_expanded"])
        self.assertEqual(res["scanned_files"], [])
        self.assertFalse(res["has_issues"])
        self.assertEqual(mask_sensitive_path(r"C:\Users\alice\.cargo\config.toml"), r"%USERPROFILE%\.cargo\config.toml")
        self.assertEqual(mask_sensitive_path("/home/alice/.condarc"), "~/.condarc")
        self.assertEqual(mask_proxy_creds("http://alice:s3cr3t@127.0.0.1:7890"), "http://***:***@127.0.0.1:7890")
        self.assertNotIn("dev_env_audit_rules", {p["id"] for p in list_profiles()})

    def test_python_rust_go_node_temp_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "Users" / "alice"
            app = home / "AppData" / "Roaming"
            lapp = home / "AppData" / "Local"
            for d in (app / "uv", app / "pip", home / ".cargo", home / ".config" / "pnpm", app / "go"):
                d.mkdir(parents=True, exist_ok=True)

            (app / "uv" / "uv.toml").write_text(
                'proxy = "http://alice:pw1@127.0.0.1:17890"\n'
                'index-url = "https://mirrors.aliyun.com/pypi/simple/"\n'
                'allow-insecure-host = ["pypi.org"]\n',
                encoding="utf-8",
            )
            (app / "pip" / "pip.ini").write_text(
                "[global]\n"
                "proxy = http://127.0.0.1:17891\n"
                "index-url = https://pypi.tuna.tsinghua.edu.cn/simple\n"
                "extra-index-url = https://pypi.org/simple\n"
                "cert = ~/certs/missing-corp.pem\n",
                encoding="utf-8",
            )
            (home / ".condarc").write_text(
                "proxy_servers:\n  https: http://127.0.0.1:17892\n"
                "channels:\n  - https://mirrors.tuna.tsinghua.edu.cn/anaconda/pkgs/main\n"
                "  - https://mirrors.ustc.edu.cn/anaconda/pkgs/main\n"
                "ssl_verify: false\n",
                encoding="utf-8",
            )
            (home / ".cargo" / "config.toml").write_text(
                '[http]\nproxy = "socks5://127.0.0.1:17893"\ncainfo = "~/missing-ca.crt"\ncheck-revoke = false\n'
                '[source.crates-io]\nreplace-with = "missing-mirror"\n',
                encoding="utf-8",
            )
            (app / "go" / "env").write_text("GOPROXY=https://goproxy.cn,https://goproxy.io,direct\n", encoding="utf-8")
            (home / ".npmrc").write_text("registry=https://registry.npm.taobao.org/\n", encoding="utf-8")
            (home / ".yarnrc.yml").write_text(
                'httpProxy: "http://127.0.0.1:17894"\nnpmRegistryServer: "https://registry.npmjs.org"\nenableStrictSsl: false\n',
                encoding="utf-8",
            )
            (home / ".config" / "pnpm" / "rc").write_text("proxy=http://127.0.0.1:17895\nstrict-ssl=false\n", encoding="utf-8")

            res = audit_dev_environment(
                tcp_checker=lambda _h, _p: False,
                home=home,
                appdata=app,
                localappdata=lapp,
                env_vars={"UV_INDEX_URL": "https://pypi.org/simple"},
                go_env_reader=lambda: {"HTTP_PROXY": "http://127.0.0.1:17896"},
                allow_host_probe=False,
            )
            self.assertTrue(res["read_only"])
            self.assertFalse(res["auto_write_expanded"])
            self.assertTrue(res["has_issues"])
            dead_tools = {p["tool"] for p in res["dead_proxies"]}
            self.assertEqual(dead_tools, {"uv", "pip", "conda", "cargo", "go", "yarn", "pnpm"})
            conflict_kinds = {c["kind"] for c in res["mirror_conflicts"]}
            self.assertIn("env_vs_config_mirror_conflict", conflict_kinds)
            self.assertIn("pip_dual_index_mix", conflict_kinds)
            self.assertIn("conda_multi_mirror_channels", conflict_kinds)
            self.assertIn("cargo_missing_mirror_target", conflict_kinds)
            self.assertIn("goproxy_redundant_mirrors", conflict_kinds)
            self.assertIn("deprecated_mirror", conflict_kinds)
            self.assertIn("python_cross_tool_mirror_mismatch", conflict_kinds)
            self.assertIn("nodejs_cross_tool_mirror_mismatch", conflict_kinds)
            cert_kinds = {c["kind"] for c in res["cert_issues"]}
            self.assertEqual(cert_kinds, {"tls_verify_disabled", "broken_cert_path"})
            self.assertTrue(res["cleanup_commands"])
            self.assertTrue(res["rollback_steps"])
            dump = json.dumps(res, ensure_ascii=False)
            self.assertNotIn("pw1", dump)
            self.assertNotIn("alice", dump.lower())

    def test_gradle_maven_xxe_and_healthy_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            (home / ".gradle" / "init.d").mkdir(parents=True, exist_ok=True)
            (home / ".m2").mkdir(parents=True, exist_ok=True)
            (home / ".gradle" / "gradle.properties").write_text(
                "systemProp.http.proxyHost=127.0.0.1\nsystemProp.http.proxyPort=18888\n"
                "systemProp.socksProxyHost=127.0.0.1\nsystemProp.javax.net.ssl.trustStore=~/missing.jks\n",
                encoding="utf-8",
            )
            (home / ".gradle" / "init.d" / "repo.gradle").write_text(
                'allprojects { repositories { jcenter(); maven { url "http://insecure.repo.example/maven2" } } }\n',
                encoding="utf-8",
            )
            (home / ".m2" / "settings.xml").write_text(
                "<settings><proxies>"
                "<proxy><id>dead1</id><active>true</active><protocol>http</protocol><host>127.0.0.1</host><port>18889</port>"
                "<username>alice</username><password>supersecret_maven_pw</password></proxy>"
                "<proxy><id>off1</id><active>false</active><host>127.0.0.1</host><port>18890</port></proxy>"
                "</proxies><mirrors>"
                "<mirror><id>m1</id><mirrorOf>*</mirrorOf><url>http://mirror1.example.com/mvn</url></mirror>"
                "<mirror><id>m2</id><mirrorOf>*</mirrorOf><url>https://maven.aliyun.com/repository/public</url></mirror>"
                "</mirrors></settings>",
                encoding="utf-8",
            )
            res = audit_dev_environment(tcp_checker=lambda _h, _p: False, home=home, allow_host_probe=False)
            self.assertEqual({p["tool"] for p in res["dead_proxies"]}, {"gradle", "maven"})
            self.assertEqual(sum(1 for p in res["dead_proxies"] if p["tool"] == "maven"), 1)
            kinds = {c["kind"] for c in res["mirror_conflicts"]}
            self.assertIn("deprecated_mirror", kinds)
            self.assertIn("insecure_http_mirror", kinds)
            self.assertIn("maven_multi_wildcard_mirrors", kinds)
            self.assertNotIn("supersecret_maven_pw", json.dumps(res, ensure_ascii=False))

            # XXE / DOCTYPE 拒绝 + GOPROXY=off + 畸形 TOML 容错
            (home / ".m2" / "settings.xml").write_text("<!DOCTYPE foo [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><settings/>", encoding="utf-8")
            (home / ".cargo").mkdir(parents=True, exist_ok=True)
            (home / ".cargo" / "config.toml").write_text("broken = [unclosed", encoding="utf-8")
            res_warn = audit_dev_environment(
                home=home, env_vars={"GOPROXY": "off"}, tcp_checker=lambda _h, _p: True, allow_host_probe=False,
            )
            self.assertEqual({w["tool"] for w in res_warn["parse_warnings"]}, {"maven", "cargo"})
            self.assertTrue(any(c["kind"] == "goproxy_disabled" for c in res_warn["mirror_conflicts"]))

        # 全绿健康夹具
        with tempfile.TemporaryDirectory() as tmp2:
            home2 = Path(tmp2) / "home"
            (home2 / ".cargo").mkdir(parents=True, exist_ok=True)
            cert_f = home2 / "corp-ca.pem"
            cert_f.write_text("-----BEGIN CERTIFICATE-----\nOK\n-----END CERTIFICATE-----\n", encoding="utf-8")
            (home2 / ".cargo" / "config.toml").write_text(
                '[http]\nproxy = "http://127.0.0.1:7890"\ncainfo = "~/corp-ca.pem"\n'
                '[source.crates-io]\nreplace-with = "rsproxy"\n'
                '[source.rsproxy]\nregistry = "sparse+https://rsproxy.cn/index/"\n',
                encoding="utf-8",
            )
            ok_res = audit_dev_environment(
                home=home2, env_vars={"GOPROXY": "https://goproxy.cn,direct"},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7890, allow_host_probe=False,
            )
            self.assertFalse(ok_res["has_issues"])
            self.assertEqual(ok_res["dead_proxies"], [])

    def test_diagnostics_integration_without_expanding_auto_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            (home / ".m2").mkdir(parents=True, exist_ok=True)
            (home / ".m2" / "settings.xml").write_text(
                "<settings><proxies><proxy><active>true</active><host>127.0.0.1</host><port>19999</port></proxy></proxies>"
                "<mirrors><mirror><id>bad</id><mirrorOf>*</mirrorOf><url>http://repo.example.com/m2</url></mirror></mirrors></settings>",
                encoding="utf-8",
            )
            audit_res = audit_dev_environment(home=home, tcp_checker=lambda _h, _p: False, allow_host_probe=False)
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                dev_env_inspector=lambda: audit_res,
                ca_env_inspector=lambda: {"checked": 0, "broken_ca_vars": [], "valid_ca_vars": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi"], "default_gateways": [], "dns_servers": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7890,
                process_checker=lambda _names: {"Clash Verge.exe": True},
                client_configs_inspector=lambda _r, _f: [],
                skip_network_probe=True,
            )
            layer = (rep.get("layers") or {}).get("dev_env_audit") or {}
            self.assertTrue(layer.get("read_only"))
            self.assertFalse(layer.get("auto_write_expanded"))
            codes = {i["code"] for i in rep["issues"]}
            self.assertIn("DEV_ENV_PROXY_CONFLICT", codes)
            self.assertIn("DEV_ENV_MIRROR_CERT_CONFLICT", codes)
            self.assertLess(rep["health_score"]["score"], 100)
            causal = analyze_causal_chain(rep)
            self.assertEqual(causal["root_cause"]["code"], "DEV_ENV_PROXY_CONFLICT")
            self.assertEqual(causal["root_cause"]["fix_action"], "dev_env_check")
            # 确认未扩大自动写入白名单
            plan_ids = {p["id"] for p in compute_auto_fix_plan(rep)}
            self.assertNotIn("dev_env_check", plan_ids)
            self.assertNotIn("clear_dev_tool", plan_ids)
            diff_res = preview_repair_diff(
                rep,
                actions=["dev_env_check", "clear_dev_tool"],
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                env_reader=lambda: {},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7890,
            )
            self.assertEqual(diff_res["diffs"], [])
            self.assertEqual(compute_health_score({"issues": [], "endpoints": []})["score"], 100)

    def test_pip_env_goproxy_custom_port_and_maven_external_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            app = home / "AppData" / "Roaming"
            (app / "pip").mkdir(parents=True, exist_ok=True)
            (home / ".m2").mkdir(parents=True, exist_ok=True)
            (app / "pip" / "pip.ini").write_text("[global]\nindex-url = https://pypi.org/simple\n", encoding="utf-8")
            (home / ".npmrc").write_text("registry=https://registry.npmmirror.com/\nstrict-ssl=false\n", encoding="utf-8")
            (home / ".m2" / "settings.xml").write_text(
                "<settings><mirrors>"
                "<mirror><id>m1</id><mirrorOf>external:*</mirrorOf><url>https://maven.aliyun.com/repository/public</url></mirror>"
                "<mirror><id>m2</id><mirrorOf>external:*</mirrorOf><url>https://repo.maven.apache.org/maven2</url></mirror>"
                "</mirrors></settings>",
                encoding="utf-8",
            )
            res = audit_dev_environment(
                home=home,
                appdata=app,
                localappdata=home / "AppData" / "Local",
                env_vars={
                    "PIP_EXTRA_INDEX_URL": "http://pypi.douban.com/simple",
                    "PIP_CERT": str(home / "missing-pip-ca.pem"),
                    "GOPROXY": "https://nexus.corp.local:8443/repository/go/,direct",
                },
                tcp_checker=lambda _h, _p: False,
                allow_host_probe=False,
            )
            self.assertIn("npm", res["checked_tools"])
            self.assertEqual(res["dead_proxies"], [])
            self.assertTrue(any(m["tool"] == "go" and m["host"] == "nexus.corp.local" for m in res["mirrors"]))
            self.assertTrue(any(c["kind"] == "deprecated_mirror" and c["tool"] == "pip" for c in res["mirror_conflicts"]))
            self.assertFalse(any(c["kind"] == "env_vs_config_mirror_conflict" for c in res["mirror_conflicts"]))
            self.assertTrue(any(c["kind"] == "maven_multi_wildcard_mirrors" for c in res["mirror_conflicts"]))
            self.assertEqual({(c["tool"], c["kind"]) for c in res["cert_issues"]}, {("pip", "broken_cert_path"), ("npm", "tls_verify_disabled")})

            # external:*,!corp 不应误报多通配冲突；loopback GOPROXY 应识别为死代理
            (home / ".m2" / "settings.xml").write_text(
                "<settings><mirrors>"
                "<mirror><id>m1</id><mirrorOf>external:*,!corp</mirrorOf><url>https://maven.aliyun.com/repository/public</url></mirror>"
                "<mirror><id>m2</id><mirrorOf>external:*,!other</mirrorOf><url>https://repo.maven.apache.org/maven2</url></mirror>"
                "</mirrors></settings>",
                encoding="utf-8",
            )
            res2 = audit_dev_environment(
                home=home,
                appdata=app,
                localappdata=home / "AppData" / "Local",
                env_vars={"GOPROXY": "http://127.0.0.1:17899/go,direct"},
                tcp_checker=lambda _h, _p: False,
                allow_host_probe=False,
            )
            self.assertFalse(any(c["kind"] == "maven_multi_wildcard_mirrors" for c in res2["mirror_conflicts"]))
            self.assertEqual([(p["tool"], p["key"]) for p in res2["dead_proxies"]], [("go", "GOPROXY")])

    def test_custom_config_env_overrides_and_hidden_go_subprocess(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Users" / "alice" / "custom_cfg"
            cargo_home = root / "cargo_home"
            gradle_home = root / "gradle_home"
            for d in (root, cargo_home, gradle_home / "init.d"):
                d.mkdir(parents=True, exist_ok=True)
            uv_f = root / "uv-custom.toml"
            pip_f = root / "pip-custom.ini"
            npm_f = root / "npmrc-custom"
            uv_f.write_text('proxy = "http://127.0.0.1:19101"\n', encoding="utf-8")
            pip_f.write_text("[global]\nproxy = http://127.0.0.1:19102\n", encoding="utf-8")
            (cargo_home / "config.toml").write_text('[http]\nproxy = "http://127.0.0.1:19103"\n', encoding="utf-8")
            npm_f.write_text("registry=https://registry.npm.taobao.org/\n", encoding="utf-8")
            (gradle_home / "init.d" / "custom.gradle").write_text(
                'allprojects { repositories { maven { url "http://insecure.custom.local/repo" } } }\n',
                encoding="utf-8",
            )
            res = audit_dev_environment(
                home=Path(tmp) / "Users" / "alice" / "empty_home",
                appdata=Path(tmp) / "Users" / "alice" / "empty_app",
                localappdata=Path(tmp) / "Users" / "alice" / "empty_lapp",
                env_vars={
                    "UV_CONFIG_FILE": str(uv_f),
                    "PIP_CONFIG_FILE": str(pip_f),
                    "CARGO_HOME": str(cargo_home),
                    "NPM_CONFIG_USERCONFIG": str(npm_f),
                    "GRADLE_USER_HOME": str(gradle_home),
                },
                tcp_checker=lambda _h, _p: False,
                allow_host_probe=False,
            )
            self.assertEqual({p["tool"] for p in res["dead_proxies"]}, {"uv", "pip", "cargo"})
            self.assertEqual({c["tool"] for c in res["mirror_conflicts"]}, {"npm", "gradle"})
            self.assertNotIn("alice", json.dumps(res, ensure_ascii=False).lower())

            # 验证 allow_host_probe=True 调用 go env 时走 run_hidden_subprocess（防黑框 + 字节解码）
            fake_proc = mock.Mock(returncode=0, stdout=b'{"GOPROXY":"https://goproxy.cn,direct"}')
            with (
                mock.patch("dev_env_audit.shutil.which", return_value="go"),
                mock.patch("dev_env_audit.run_hidden_subprocess", return_value=fake_proc) as m_run,
            ):
                res_go = audit_dev_environment(
                    home=Path(tmp) / "Users" / "alice" / "empty_home",
                    appdata=Path(tmp) / "Users" / "alice" / "empty_app",
                    localappdata=Path(tmp) / "Users" / "alice" / "empty_lapp",
                    env_vars={},
                    tcp_checker=lambda _h, _p: False,
                    allow_host_probe=True,
                )
            m_run.assert_called_once()
            self.assertTrue(any(m["tool"] == "go" and m["host"] == "goproxy.cn" for m in res_go["mirrors"]))

    def test_webui_surfaces_dev_env_and_enterprise_findings(self) -> None:
        """验证 scan.mjs 与 repair.mjs 正确展示 dev_env_audit / enterprise_net 结论与修复引导并完成 HTML 转义。"""
        import shutil
        import subprocess

        if not shutil.which("node"):
            self.skipTest("node not installed")
        impl_dir = Path(__file__).resolve().parents[1]
        scan_uri = (impl_dir / "static" / "js" / "scan.mjs").as_uri()
        repair_uri = (impl_dir / "static" / "js" / "repair.mjs").as_uri()
        script = f"""
const elems = {{}};
const makeEl = id => (elems[id] = elems[id] || {{ id, innerHTML: "", textContent: "" }});
globalThis.document = {{
  documentElement: {{ dataset: {{}} }},
  getElementById: id => makeEl(id),
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: () => {{}},
}};
globalThis.window = {{ location: {{ search: "" }}, addEventListener: () => {{}} }};
globalThis.sessionStorage = {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }};
globalThis.localStorage = globalThis.sessionStorage;
globalThis.getComputedStyle = () => ({{ getPropertyValue: () => "" }});

const scan = await import({json.dumps(scan_uri)});
const rep = await import({json.dumps(repair_uri)});

scan.renderKpiEnv(
  {{ vars: {{}}, dead_vars: [] }},
  {{ dead_entries: [] }},
  {{ broken_ca_vars: [] }},
  {{ dead_proxies: [{{ tool: "uv", key: "proxy", value: "http://127.0.0.1:19999" }}], mirror_conflicts: [], cert_issues: [] }},
  {{ has_conflict: false }}
);
if (!elems.kEnv.innerHTML.includes("b-warn")) throw new Error("kEnv badge missing warn");
if (!elems.kEnvSub.textContent.includes("uv/pip/cargo/go")) throw new Error("kEnvSub missing dev_env_audit detail");
if (!elems.tEnv.textContent.includes("DevDead=1")) throw new Error("tEnv DevDead mismatch");

const fakeReport = {{
  wininet: {{ proxy_enable: 1, port_alive: true, proxy_server: "127.0.0.1:7890", override_patterns: ["localhost"] }},
  endpoints: [],
  issues: [{{ code: "DEV_ENV_PROXY_CONFLICT", severity: "warning", title: "uv dead proxy" }}],
  layers: {{
    network_base: {{ ok: true, active_interfaces: ["WLAN"], default_gateways: [], dns_servers: ["223.5.5.5"], has_ipv6_gateway: false, captive_portal: {{ detected: false }} }},
    hosts: {{ conflicts: [] }},
    tun_adapters: {{ active_count: 0 }},
    dev_env_audit: {{
      has_issues: true,
      summary: "死代理(1项)",
      findings: [{{ title: "uv 残留死代理 <script>", config_path: "%USERPROFILE%/uv.toml" }}],
      cleanup_commands: ['Copy-Item "%USERPROFILE%/uv.toml" "%USERPROFILE%/uv.toml.bak"'],
    }},
    enterprise_net: {{
      vpn_tunnels: {{ active_vpn_families: ["Tailscale"], has_conflict: true }},
      ca_conflict: {{ has_conflict: true, enterprise_vendors: ["CorpProxy"] }},
      uwp_firewall: {{
        uwp_loopback_blocked: true,
        missing_core_uwp: ["Microsoft.WindowsStore"],
        copyable_commands: ['CheckNetIsolation LoopbackExempt -a -n="Microsoft.WindowsStore_8wekyb3d8bbwe"'],
        firewall: {{ has_blocking_risk: true, outbound_blocked_profiles: ["专用"], inbound_block_all_profiles: [] }},
      }},
    }},
  }},
}};
scan.renderSystemDetailInspector(fakeReport);
const sysHtml = elems.sysDetailBody.innerHTML;
if (sysHtml.includes("<script>")) throw new Error("XSS unescaped in sysDetailBody");
if (!sysHtml.includes("&lt;script&gt;") || !sysHtml.includes('data-act="copy-raw-arg"')) throw new Error("missing dev_env cleanup button");
if (!sysHtml.includes("Tailscale") || !sysHtml.includes("CheckNetIsolation")) throw new Error("missing enterprise/UWP block");

scan.renderTopology(fakeReport, {{ animate: false }});
if (!elems.topoSvg.innerHTML.includes("防火墙/UWP 回环受限")) throw new Error("topology missing firewall/UWP state");

const gDev = rep.resolveRecommendedRepairTarget(fakeReport, "DEV_ENV_PROXY_CONFLICT");
const gVpn = rep.resolveRecommendedRepairTarget(fakeReport, "VPN_TUNNEL_SPLIT_CONFLICT");
const gMtu = rep.resolveRecommendedRepairTarget(fakeReport, "MTU_BLACKHOLE_RISK");
if (gDev.cardId !== "cardCmdSnippets" || gVpn.btnSelector !== "#btnIntranetBypass" || gMtu.cardId !== "cardClashYaml") {{
  throw new Error("unexpected repair targets: " + JSON.stringify({{ gDev, gVpn, gMtu }}));
}}
console.log("OK");
"""
        proc = subprocess.run(["node", "--input-type=module"], input=script, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_uv_pip_section_npm_env_and_docker_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "Users" / "alice"
            app = home / "AppData" / "Roaming"
            docker_custom = Path(tmp) / "Users" / "alice" / "custom_docker"
            (app / "uv").mkdir(parents=True, exist_ok=True)
            (home / ".docker").mkdir(parents=True, exist_ok=True)
            docker_custom.mkdir(parents=True, exist_ok=True)

            # uv.toml [pip] 嵌套节 + extra-index-url 列表 + Docker ~/.docker/config.json 死代理与凭据脱敏
            (app / "uv" / "uv.toml").write_text(
                '[pip]\nindex-url = "https://pypi.tuna.tsinghua.edu.cn/simple"\n'
                'extra-index-url = ["http://pypi.douban.com/simple"]\n'
                'allow-insecure-host = ["pypi.org"]\n',
                encoding="utf-8",
            )
            (home / ".npmrc").write_text("registry=https://registry.npmmirror.com/\n", encoding="utf-8")
            (home / ".docker" / "config.json").write_text(
                json.dumps({"proxies": {"default": {"httpProxy": "http://alice:dockerSecret!9@127.0.0.1:17880"}}}),
                encoding="utf-8",
            )
            (docker_custom / "config.json").write_text("{broken-json", encoding="utf-8")

            res = audit_dev_environment(
                home=home,
                appdata=app,
                localappdata=home / "AppData" / "Local",
                env_vars={
                    "npm_config_proxy": "http://127.0.0.1:17881",
                    "NPM_CONFIG_REGISTRY": "https://registry.npmjs.org/",
                    "DOCKER_CONFIG": str(docker_custom),
                },
                tcp_checker=lambda _h, _p: False,
                allow_host_probe=False,
            )
            self.assertIn("docker", res["checked_tools"])
            dead_tools = {p["tool"] for p in res["dead_proxies"]}
            self.assertEqual(dead_tools, {"docker", "npm"})
            conflict_kinds = {(c["tool"], c["kind"]) for c in res["mirror_conflicts"]}
            self.assertIn(("uv", "deprecated_mirror"), conflict_kinds)
            self.assertIn(("npm", "env_vs_config_mirror_conflict"), conflict_kinds)
            self.assertTrue(any(c["tool"] == "uv" and c["kind"] == "tls_verify_disabled" for c in res["cert_issues"]))
            self.assertTrue(any(w["tool"] == "docker" for w in res["parse_warnings"]))
            dumped = json.dumps(res, ensure_ascii=False)
            self.assertNotIn("dockerSecret!9", dumped)
            self.assertNotIn("alice", dumped.lower())


if __name__ == "__main__":
    unittest.main()
