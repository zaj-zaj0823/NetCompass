"""多代理客户端只读识别与安全直连分流片段单测（T05）。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app_store import AppRuleStore
from client_adapters import (
    build_all_client_direct_snippets,
    generate_client_direct_snippet,
    generate_shell_ide_proxy_templates,
    inspect_client_adapters,
    mask_sensitive_path,
    resolve_client_id,
    validate_proxy_endpoint,
)
from config import COMMON_PROXY_PROCESSES, list_profiles, load_catalog_json, mask_sensitive_path as cfg_mask_sensitive_path
from net_probe import run_full_diagnostics
from repair import generate_rule_snippets


class TestClientAdapters(unittest.TestCase):
    def test_detect_five_new_clients_and_mask_paths(self) -> None:
        mock_appdata = r"C:\Users\alice\AppData\Roaming"
        mock_local = r"C:\Users\alice\AppData\Local"
        mock_home = r"C:\Users\alice"
        existing_paths = {
            rf"{mock_appdata}\Hiddify\data\current-config.json",
            rf"{mock_appdata}\GUI.for.SingBox\data\sing-box\config.json",
            r"D:\Tools\NekoBox\config\routes_box.json",
            rf"{mock_appdata}\Shadowsocks\user-rule.txt",
            rf"{mock_appdata}\Karing\karing_routing.json",
        }
        res = inspect_client_adapters(
            active_processes=["Hiddify.exe", "GUI.for.SingBox.exe", "nekobox.exe", "Shadowsocks.exe", "Karing.exe"],
            appdata=mock_appdata,
            localappdata=mock_local,
            home=mock_home,
            path_exists=lambda p: p in existing_paths,
            exe_dir_resolver=lambda stem: Path(r"D:\Tools\NekoBox") if "neko" in stem.lower() else None,
            allow_host_probe=False,
        )
        self.assertTrue(res["read_only"])
        found_ids = {c["id"] for c in res["detected_clients"]}
        self.assertEqual(found_ids, {"hiddify", "gui_for_singbox", "nekoray", "shadowsocks_windows", "karing"})
        for item in res["detected_clients"]:
            self.assertTrue(item["read_only"])
            self.assertFalse(item["supports_auto_write"])
            self.assertTrue(item["detected_paths"])
            for p_txt in item["detected_paths"]:
                self.assertNotIn("alice", p_txt.lower())
        self.assertIn("Hiddify.exe", COMMON_PROXY_PROCESSES)
        self.assertIn("Karing.exe", COMMON_PROXY_PROCESSES)
        self.assertIn("Shadowsocks.exe", COMMON_PROXY_PROCESSES)
        self.assertIn("GUI.for.SingBox.exe", COMMON_PROXY_PROCESSES)
        self.assertIn("Clash Party.exe", COMMON_PROXY_PROCESSES)
        self.assertIn("Clash Nyanpasu.exe", COMMON_PROXY_PROCESSES)
        party_res = inspect_client_adapters(active_processes=["Clash Party.exe"], allow_host_probe=False)
        self.assertEqual([c["id"] for c in party_res["detected_clients"]], ["mihomo_party"])
        self.assertEqual(mask_sensitive_path("/home/alice/.config/hiddify/config.json"), "~/.config/hiddify/config.json")

    def test_readonly_direct_snippets_and_sanitization(self) -> None:
        req = ["*.edu.cn", "api.steampowered.com", "bad domain;rm -rf /", "localhost"]
        eps = [
            {"host": "pypi.tuna.tsinghua.edu.cn", "expected_route": "direct"},
            {"host": "store.steampowered.com", "expected_route": "proxy"},
            {"host": "invalid host\nwhoami", "expected_route": "direct"},
        ]
        self.assertEqual(resolve_client_id("sing-box"), "gui_for_singbox")
        self.assertEqual(resolve_client_id("ss"), "shadowsocks_windows")
        with self.assertRaises(ValueError):
            resolve_client_id("unknown_client_xyz")

        ss = generate_client_direct_snippet(
            "Shadowsocks-Windows",
            proxy_server="http://alice:supersecret@127.0.0.1:1080",
            required_bypass=req,
            endpoints=eps,
        )
        self.assertTrue(ss["read_only"])
        self.assertFalse(ss["auto_write_supported"])
        self.assertEqual(ss["proxy_server"], "127.0.0.1:1080")
        self.assertNotIn("supersecret", ss["snippet"])
        self.assertNotIn("alice", ss["snippet"])
        self.assertIn("@@||edu.cn", ss["snippet"])
        self.assertIn("@@||pypi.tuna.tsinghua.edu.cn", ss["snippet"])
        self.assertNotIn("bad domain", ss["snippet"])

        kar = generate_client_direct_snippet("karing", required_bypass=req, endpoints=eps)
        kar_obj = json.loads(kar["snippet"])
        self.assertEqual(kar_obj["rules"][0]["outbound"], "direct")
        self.assertIn("edu.cn", kar_obj["rules"][0]["domain_suffix"])
        self.assertIn("store.steampowered.com", kar_obj["rules"][1]["domain_suffix"])

        hid = generate_client_direct_snippet("hiddify", required_bypass=req, endpoints=eps)
        hid_obj = json.loads(hid["snippet"])
        self.assertIn("route", hid_obj)
        self.assertEqual(hid_obj["route"]["rules"][0]["outbound"], "direct")

        all_snips = build_all_client_direct_snippets(required_bypass=req, endpoints=eps)
        for cid in ("hiddify", "gui_for_singbox", "nekoray", "shadowsocks_windows", "karing"):
            self.assertIn(cid, all_snips)
            self.assertTrue(all_snips[cid]["read_only"])
            self.assertFalse(all_snips[cid]["auto_write_supported"])

        # 仅含单侧域名（仅直连或仅代理）时，JSON 片段绝不输出空 domain / domain_suffix 规则项
        for cid, key_path in (("hiddify", ("route", "rules")), ("karing", ("rules",)), ("v2rayn", ())):
            only_dir = generate_client_direct_snippet(cid, required_bypass=["*.edu.cn"], endpoints=[])
            obj_dir = json.loads(only_dir["snippet"])
            rules_dir = obj_dir["route"]["rules"] if cid == "hiddify" else (obj_dir["rules"] if cid == "karing" else obj_dir)
            self.assertEqual(len(rules_dir), 1)
            self.assertTrue(rules_dir[0].get("domain_suffix") or rules_dir[0].get("domain"))

            only_px = generate_client_direct_snippet(cid, required_bypass=[], endpoints=[{"host": "api.openai.com", "expected_route": "proxy"}])
            obj_px = json.loads(only_px["snippet"])
            rules_px = obj_px["route"]["rules"] if cid == "hiddify" else (obj_px["rules"] if cid == "karing" else obj_px)
            self.assertEqual(len(rules_px), 1)
            self.assertEqual(rules_px[0].get("outbound") or rules_px[0].get("outboundTag"), "proxy")

    def test_integration_with_repair_snippets_and_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            snips = generate_rule_snippets(proxy_server="127.0.0.1:12334", app_store=store)
            self.assertIn("@@||", snips["ss_user_rule_text"])
            k_obj = json.loads(snips["karing_json"])
            self.assertEqual(k_obj["rules"][0]["outbound"], "direct")
            self.assertIn("hiddify", snips["client_direct_snippets"])

            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:12334", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: {"checked": 0, "broken_ca_vars": [], "valid_ca_vars": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi"], "default_gateways": [], "dns_servers": []},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 12334,
                process_checker=lambda _names: {"Hiddify.exe": True, "Karing.exe": True},
                client_configs_inspector=lambda _r, _f: [],
                skip_network_probe=True,
            )
            adapters = (rep.get("clients") or {}).get("adapters") or {}
            self.assertTrue(adapters.get("read_only"))
            self.assertEqual({c["id"] for c in adapters.get("detected_clients") or []}, {"hiddify", "karing"})
            self.assertNotIn("client_adapters_rules", {p["id"] for p in list_profiles()})

    def test_validate_proxy_endpoint_strict_and_loopback(self) -> None:
        ep1 = validate_proxy_endpoint("http://alice:secret@127.0.0.1:7897/")
        self.assertEqual(ep1["addr"], "127.0.0.1:7897")
        self.assertEqual(ep1["http_url"], "http://127.0.0.1:7897")
        self.assertTrue(ep1["is_loopback"])

        ep2 = validate_proxy_endpoint("socks5h://[::1]:10808", require_loopback=True)
        self.assertEqual(ep2["addr"], "[::1]:10808")
        self.assertEqual(ep2["socks_url"], "socks5h://[::1]:10808")

        ep3 = validate_proxy_endpoint("http=127.0.0.1:7897;https=127.0.0.1:7897", require_loopback=True)
        self.assertEqual(ep3["port"], 7897)

        ep4 = validate_proxy_endpoint("socks=localhost:1080", require_loopback=True)
        self.assertEqual(ep4["scheme"], "socks5")
        self.assertEqual(ep4["host"], "localhost")

        ep5 = validate_proxy_endpoint("http=127.0.0.1:7897;", require_loopback=True)
        self.assertEqual(ep5["addr"], "127.0.0.1:7897")
        self.assertEqual(mask_sensitive_path(r"C:\Users\alice\a.txt"), cfg_mask_sensitive_path(r"C:\Users\alice\a.txt"))
        self.assertIn("clients", load_catalog_json("client_adapters_rules.json"))

        with self.assertRaises(ValueError):
            validate_proxy_endpoint("192.168.1.50:7890", require_loopback=True)

        bad_inputs = [
            "", "   ", ";", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:abc",
            "127.0.0.1:٧٨٩٠", "127.0.0.1:²",
            "0.0.0.0:7890", "[::]:7890", "999.999.999.999:7890", "::1:7890",
            "127.0.0.1:7890;whoami", "http://127.0.0.1:7890/$(calc)", "http://127.0.0.1:7890/pac",
            "file://127.0.0.1:7890", "127.0.0.1:7890\nexport X=1", "http=127.0.0.1:7890;bad=1",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_proxy_endpoint(bad)

    def test_shell_ide_proxy_templates_and_repair_integration(self) -> None:
        res = generate_shell_ide_proxy_templates(
            "http://bob:topsecret@127.0.0.1:7897",
            bypass_domains=["*.edu.cn", "<local>", "bad domain;rm -rf /", "pypi.tuna.tsinghua.edu.cn"],
            require_loopback=True,
        )
        self.assertTrue(res["read_only"])
        self.assertFalse(res["fallback_used"])
        self.assertEqual(res["proxy_server"], "127.0.0.1:7897")
        tpls = res["templates"]
        self.assertEqual(
            set(tpls.keys()),
            {"powershell7", "git_bash", "wsl2", "vscode", "jetbrains", "docker_desktop"},
        )
        for item in tpls.values():
            self.assertNotIn("topsecret", item["snippet"])
            self.assertNotIn("bob", item["snippet"])
            self.assertNotIn("bad domain", item["snippet"])
            self.assertNotIn("<local>", item["snippet"])

        self.assertIn('$env:HTTP_PROXY  = "http://127.0.0.1:7897"', tpls["powershell7"]["snippet"])
        self.assertIn('export HTTP_PROXY="http://127.0.0.1:7897"', tpls["git_bash"]["snippet"])
        self.assertIn("autoProxy=true", tpls["wsl2"]["snippet"])
        self.assertIn(".wslconfig", tpls["wsl2"]["snippet"])
        self.assertIn("~/.bashrc", tpls["wsl2"]["snippet"])

        vs_obj = json.loads(tpls["vscode"]["snippet"])
        self.assertEqual(vs_obj["http.proxy"], "http://127.0.0.1:7897")
        self.assertIn("edu.cn", vs_obj["http.noProxy"])
        self.assertNotIn("<local>", vs_obj["http.noProxy"])

        self.assertIn("Host name: 127.0.0.1", tpls["jetbrains"]["snippet"])
        self.assertIn("Port number: 7897", tpls["jetbrains"]["snippet"])
        self.assertIn("-Dhttp.proxyPort=7897", tpls["jetbrains"]["snippet"])

        dk_obj = json.loads(tpls["docker_desktop"]["config_json"])
        self.assertEqual(dk_obj["proxies"]["default"]["httpProxy"], "http://127.0.0.1:7897")
        self.assertIn("host.docker.internal:7897", tpls["docker_desktop"]["snippet"])

        with self.assertRaises(ValueError):
            generate_shell_ide_proxy_templates("127.0.0.1:99999", strict=True)
        fb = generate_shell_ide_proxy_templates("127.0.0.1:99999", strict=False)
        self.assertTrue(fb["fallback_used"])
        self.assertEqual(fb["proxy_server"], "127.0.0.1:7890")

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            snips = generate_rule_snippets(proxy_server="127.0.0.1:12334", app_store=store)
            sh_tpl = snips.get("shell_ide_templates") or {}
            self.assertEqual(sh_tpl.get("proxy_server"), "127.0.0.1:12334")
            self.assertIn("wsl2", sh_tpl.get("templates") or {})
            snips_bad = generate_rule_snippets(proxy_server="bad:::proxy", app_store=store)
            self.assertEqual((snips_bad.get("shell_ide_templates") or {}).get("proxy_server"), "127.0.0.1:7890")

        html = (IMPL_DIR / "static" / "index.html").read_text(encoding="utf-8")
        for arg in ("wsl2", "vscode", "jetbrains", "docker_desktop"):
            self.assertIn(f'data-arg="{arg}"', html)

    def test_repair_snippets_omit_empty_rules_and_override_steam_direct(self) -> None:
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            store.upsert_custom_app({
                "id": "proxy_only_test",
                "name": "ProxyOnlyApp",
                "category": "测试",
                "enabled": True,
                "required_bypass": [],
                "forbidden_bypass": ["example.org"],
                "endpoints": [{"name": "ProxyEndpoint", "url": "https://example.org/", "expected_route": "proxy"}],
            })
            store.bulk_set_enabled(["proxy_only_test"])
            snips = generate_rule_snippets(proxy_server="127.0.0.1:7890", app_store=store)
            sb_rules = json.loads(snips["singbox_json"])["route"]["rules"]
            v2_rules = json.loads(snips["v2rayn_json"])
            self.assertEqual(len(sb_rules), 1)
            self.assertEqual(sb_rules[0]["outbound"], "proxy")
            self.assertTrue(sb_rules[0]["domain_suffix"])
            self.assertEqual(len(v2_rules), 1)
            self.assertEqual(v2_rules[0]["outboundTag"], "proxy")
            self.assertTrue(v2_rules[0]["domain"])

        ov_code = (IMPL_DIR / "integrations" / "netcompass-override.js").read_text(encoding="utf-8")
        node_check = r"""
const vm = require('vm');
const assert = require('assert');
const ctx = {};
vm.createContext(ctx);
vm.runInContext(process.env.OV_CODE, ctx);
const res = ctx.main({ 'proxy-groups': [{ name: 'PROXY', type: 'select' }], rules: ['MATCH,PROXY'] });
assert(res.rules.includes('DOMAIN,api.steampowered.com,DIRECT'));
assert(!res.rules.includes('DOMAIN,api.steampowered.com,PROXY'));
assert(res.rules.includes('DOMAIN,store.steampowered.com,PROXY'));
"""
        proc = subprocess.run(
            ["node", "-e", node_check],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=dict(os.environ, OV_CODE=ov_code),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
