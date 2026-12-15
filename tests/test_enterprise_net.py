"""校园网与企业网络只读诊断模块单测（T04）。"""

from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from config import list_profiles
from enterprise_net import (
    analyze_enterprise_network,
    build_captive_portal_bypass_advice,
    inspect_enterprise_ca_env,
    inspect_vpn_tunnel_adapters,
    is_proxy_tun_adapter_name,
)
from net_probe import compute_health_score, inspect_tun_adapters, list_all_running_process_names, parse_tun_adapters_output, run_full_diagnostics


class TestEnterpriseNet(unittest.TestCase):
    def test_enterprise_ca_single_cert_mix_and_stale_mitm(self) -> None:
        single_pem = "-----BEGIN CERTIFICATE-----\nMIIB_DEMO\n-----END CERTIFICATE-----\n"
        res_single = inspect_enterprise_ca_env(
            env_vars={
                "REQUESTS_CA_BUNDLE": r"C:\Users\alice\certs\zscaler-root.pem",
                "NODE_EXTRA_CA_CERTS": r"C:\Users\alice\certs\mitmproxy-ca-cert.pem",
            },
            path_exists=lambda _: True,
            file_reader=lambda p: single_pem if "zscaler" in p else (single_pem * 2),
            active_processes=["chrome.exe"],
            proxy_active=True,
        )
        self.assertTrue(res_single["has_conflict"])
        self.assertTrue(res_single["has_enterprise_ca"])
        kinds = {c["kind"] for c in res_single["conflicts"]}
        self.assertIn("single_cert_store_override", kinds)
        self.assertIn("enterprise_and_proxy_ca_mix", kinds)
        self.assertIn("enterprise_ca_with_local_proxy", kinds)
        self.assertIn("stale_proxy_mitm_ca", kinds)
        # 确保路径脱敏，不泄露用户名
        for item in res_single["detected_cas"]:
            self.assertNotIn("alice", item["path"])
            self.assertTrue(item["path"].startswith("%USERPROFILE%"))

        res_clean = inspect_enterprise_ca_env(
            env_vars={"NODE_EXTRA_CA_CERTS": r"C:\corp\merged-bundle.pem"},
            path_exists=lambda _: True,
            file_reader=lambda _: single_pem * 3,
            active_processes=[],
            proxy_active=False,
        )
        self.assertFalse(res_clean["has_conflict"])
        self.assertFalse(res_clean["has_enterprise_ca"])

    def test_vpn_tunnel_families_and_split_conflicts(self) -> None:
        adapters = [
            {"name": "Tailscale", "description": "Tailscale Tunnel", "up": True, "gateways_v4": [], "gateways_v6": [], "dns_servers": ["100.100.100.100"]},
            {"name": "wg-office", "description": "WireGuard Tunnel", "up": True, "gateways_v4": ["10.8.0.1"], "gateways_v6": [], "dns_servers": ["10.8.0.1"]},
            {"name": "ZeroTier One [abc]", "description": "ZeroTier Virtual Port", "up": True, "gateways_v4": [], "gateways_v6": [], "dns_servers": []},
            {"name": "OpenVPN Data Channel", "description": "TAP-Windows Adapter V9", "up": False, "gateways_v4": [], "gateways_v6": [], "dns_servers": []},
            {"name": "Cisco AnyConnect", "description": "Cisco AnyConnect Secure Mobility Client", "up": True, "gateways_v4": ["172.16.0.1"], "gateways_v6": [], "dns_servers": []},
            {"name": "Sangfor SSL VPN", "description": "EasyConnect Virtual Adapter", "up": True, "gateways_v4": [], "gateways_v6": [], "dns_servers": []},
            {"name": "Mihomo", "description": "Wintun Userspace Tunnel", "up": True, "gateways_v4": [], "gateways_v6": [], "dns_servers": []},
            {"name": "WLAN", "description": "Intel Wi-Fi 6", "up": True, "gateways_v4": ["192.168.1.1"], "gateways_v6": [], "dns_servers": ["192.168.1.1"]},
        ]
        res = inspect_vpn_tunnel_adapters(
            adapters=adapters,
            sys_proxy_active=True,
        )
        self.assertTrue(res["has_conflict"])
        self.assertEqual(res["active_vpn_count"], 5)
        all_families = {v["family"] for v in res["vpn_adapters"]}
        self.assertEqual(
            all_families,
            {"tailscale", "wireguard", "zerotier", "openvpn", "cisco_anyconnect", "easyconnect"},
        )
        kinds = {c["kind"] for c in res["conflicts"]}
        self.assertEqual(
            kinds,
            {"multi_vpn_coexistence", "vpn_and_proxy_tun_conflict", "vpn_and_sysproxy_conflict", "vpn_default_gateway_overlap"},
        )
        self.assertIn("100.64.*", res["suggested_bypass_domains"])
        self.assertIn("*.ts.net", res["suggested_bypass_domains"])
        self.assertIn("*.edu.cn", res["suggested_bypass_domains"])

        # 中英文 netsh 解析 + Teredo 噪声忽略 + 纯代理 TUN 不误报 VPN 冲突
        netsh_sample = (
            "已启用          已连接            专用             Teredo Tunneling Pseudo-Interface\n"
            "Enabled        Connected       Dedicated        OpenVPN TAP-Windows\n"
            "已启用          已断开            专用             Cisco AnyConnect\n"
        )
        res_netsh = inspect_vpn_tunnel_adapters(netsh_text=netsh_sample, sys_proxy_active=False)
        self.assertEqual(res_netsh["active_vpn_count"], 1)
        self.assertEqual(res_netsh["active_vpn_families"], ["OpenVPN"])
        self.assertFalse(res_netsh["has_conflict"])

        res_proxy_tun_only = inspect_vpn_tunnel_adapters(
            tun_adapters=[{"name": "Clash (Wintun)", "connected": "true"}],
            sys_proxy_active=True,
        )
        self.assertEqual(res_proxy_tun_only["active_vpn_count"], 0)
        self.assertTrue(res_proxy_tun_only["proxy_tun_active"])
        self.assertFalse(res_proxy_tun_only["has_conflict"])

    def test_captive_portal_bypass_advice_and_sanitization(self) -> None:
        adv_blocked = build_captive_portal_bypass_advice(
            {"checked": True, "detected": True, "status_code": 302, "portal_host": "portal.univ.edu.cn:8080"},
            override_patterns=["localhost", "127.*"],
            proxy_enable=True,
            dns_servers=["10.10.0.1"],
        )
        self.assertTrue(adv_blocked["detected"])
        self.assertEqual(adv_blocked["portal_host"], "portal.univ.edu.cn")
        self.assertTrue(adv_blocked["proxy_blocking_portal"])
        self.assertIn("portal.univ.edu.cn", adv_blocked["recommended_bypass_rules"])
        self.assertIn("*.edu.cn", adv_blocked["missing_bypass_rules"])
        self.assertIn("portal.univ.edu.cn;*.edu.cn", adv_blocked["copyable_override_snippet"])
        self.assertGreaterEqual(len(adv_blocked["steps"]), 2)

        adv_covered = build_captive_portal_bypass_advice(
            {"checked": True, "detected": True, "portal_host": "auth.tsinghua.edu.cn"},
            override_patterns=["*.edu.cn", "10.*", "172.16.*", "192.168.*", "www.msftconnecttest.com", "<local>"],
            proxy_enable=True,
        )
        self.assertEqual(adv_covered["missing_bypass_rules"], [])
        self.assertFalse(adv_covered["proxy_blocking_portal"])

        adv_bad_host = build_captive_portal_bypass_advice(
            {"checked": True, "detected": True, "portal_host": "bad host;whoami"},
            override_patterns=[],
            proxy_enable=False,
        )
        self.assertEqual(adv_bad_host["portal_host"], "")

    def test_run_full_diagnostics_enterprise_integration_and_causal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: {
                    "checked": 1,
                    "broken_ca_vars": [],
                    "valid_ca_vars": [{"key": "SSL_CERT_FILE", "path": r"C:\corp\zscaler-root.pem", "source": "hkcu"}],
                },
                network_base_inspector=lambda: {
                    "ok": True,
                    "active_interfaces": ["Wi-Fi", "EasyConnect"],
                    "default_gateways": [{"alias": "Wi-Fi", "next_hop": "10.1.0.1"}],
                    "dns_servers": ["10.1.0.2"],
                    "has_ipv6_gateway": False,
                    "multi_gateway_conflict": False,
                    "captive_portal": {"checked": True, "detected": False},
                },
                tun_inspector=lambda: {"detected": [{"name": "Clash", "connected": "true"}], "active_count": 1},
                hosts_inspector=lambda h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7890,
                process_checker=lambda names: {"Clash Verge.exe": True},
                client_configs_inspector=lambda req, forb: [],
                skip_network_probe=True,
            )
            ent = (rep.get("layers") or {}).get("enterprise_net") or {}
            self.assertTrue(ent.get("ca_conflict", {}).get("has_enterprise_ca"))
            self.assertIn("EasyConnect / 深信服 VPN", ent.get("vpn_tunnels", {}).get("active_vpn_families", []))
            codes = {i["code"] for i in rep["issues"]}
            self.assertIn("ENTERPRISE_CA_CONFLICT", codes)
            self.assertIn("VPN_TUNNEL_SPLIT_CONFLICT", codes)
            self.assertLess(rep["health_score"]["score"], 100)

            causal = analyze_causal_chain(rep)
            self.assertTrue(causal["has_root_cause"])
            self.assertEqual(causal["root_cause"]["code"], "ENTERPRISE_CA_CONFLICT")
            self.assertEqual(compute_health_score({"issues": [], "endpoints": []})["score"], 100)

            # 组合场景：多网卡VPN + 企业证书 + 认证门户拦截同时存在
            combined = analyze_enterprise_network(
                env_vars={"SSL_CERT_FILE": r"C:\corp\sangfor-ca.pem"},
                path_exists=lambda _: True,
                file_reader=lambda _: "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n",
                adapters=[
                    {"name": "Tailscale", "description": "Tailscale Tunnel", "up": True, "gateways_v4": [], "gateways_v6": []},
                    {"name": "Cisco AnyConnect", "description": "Cisco Secure Client", "up": True, "gateways_v4": ["10.20.0.1"], "gateways_v6": []},
                    {"name": "Wi-Fi", "description": "Intel Wi-Fi", "up": True, "gateways_v4": ["192.168.1.1"], "gateways_v6": []},
                ],
                proxy_enable=True,
                override_patterns=["localhost"],
                captive_info={"checked": True, "detected": True, "portal_host": "auth.campus.edu.cn"},
            )
            self.assertEqual({i["code"] for i in combined["issues"]}, {"ENTERPRISE_CA_CONFLICT", "VPN_TUNNEL_SPLIT_CONFLICT"})
            self.assertTrue(combined["portal_bypass"]["proxy_blocking_portal"])
            self.assertIn("auth.campus.edu.cn", combined["portal_bypass"]["copyable_override_snippet"])
            self.assertIn("企业CA", combined["summary"])
            self.assertIn("活跃VPN", combined["summary"])
            self.assertIn("认证门户", combined["summary"])
            self.assertNotIn("enterprise_net_rules", {p["id"] for p in list_profiles()})

    def test_base64_pem_der_classification_tail_bundle_and_home_expansion(self) -> None:
        # 构造模拟 X.509 DER 主体字段的 Base64 PEM（文件名本身不含厂商词）
        zscaler_b64 = base64.b64encode(b"\x30\x1f\x06\x03U\x04\x03\x0c\x0fZscaler Root CA").decode("ascii")
        charles_b64 = base64.b64encode(b"\x30\x1e\x06\x03U\x04\x03\x0c\x10Charles Proxy CA").decode("ascii")
        sangfor_b64 = base64.b64encode(b"\x30\x1d\x06\x03U\x04\x03\x0c\x0eSangfor RootCA").decode("ascii")
        filler_b64 = base64.b64encode(b"\x30\x10\x0c\x0cGeneric Root").decode("ascii")

        z_pem = f"-----BEGIN CERTIFICATE-----\n{zscaler_b64}\n-----END CERTIFICATE-----\n"
        c_pem = f"-----BEGIN CERTIFICATE-----\n{charles_b64}\n-----END CERTIFICATE-----\n"
        res_der = inspect_enterprise_ca_env(
            env_vars={"REQUESTS_CA_BUNDLE": r"C:\certs\custom.pem"},
            path_exists=lambda _: True,
            file_reader=lambda _: z_pem,
            active_processes=[],
            proxy_active=True,
        )
        self.assertTrue(res_der["has_enterprise_ca"])
        self.assertEqual(res_der["detected_cas"][0]["vendor"], "zscaler")
        self.assertEqual({c["kind"] for c in res_der["conflicts"]}, {"single_cert_store_override", "enterprise_ca_with_local_proxy"})

        # charles.exe 运行时不应误报 stale_proxy_mitm_ca
        res_charles_live = inspect_enterprise_ca_env(
            env_vars={"NODE_EXTRA_CA_CERTS": r"C:\certs\debug.pem"},
            path_exists=lambda _: True,
            file_reader=lambda _: c_pem,
            active_processes=["charles.exe"],
            proxy_active=False,
        )
        self.assertEqual(res_charles_live["proxy_mitm_vendors"], ["Charles Proxy CA"])
        self.assertNotIn("stale_proxy_mitm_ca", {c["kind"] for c in res_charles_live["conflicts"]})

        # 超过 64KB 的合并 cacert.pem 尾部追加企业根证书应被检出且不误判单证书覆盖
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "merged-cacert.pem"
            filler_block = f"-----BEGIN CERTIFICATE-----\n{filler_b64}\n-----END CERTIFICATE-----\n"
            tail_block = f"-----BEGIN CERTIFICATE-----\n{sangfor_b64}\n-----END CERTIFICATE-----\n"
            bundle.write_text((filler_block * 1200) + tail_block, encoding="utf-8")
            with mock.patch("enterprise_net.os.path.expandvars", side_effect=lambda s: s), mock.patch.object(Path, "home", return_value=Path(tmp)):
                res_tail = inspect_enterprise_ca_env(
                    ca_env_info={"valid_ca_vars": [{"key": "SSL_CERT_FILE", "path": "%USERPROFILE%/merged-cacert.pem", "source": "hkcu"}]},
                    proxy_active=True,
                )
            self.assertTrue(res_tail["has_enterprise_ca"])
            self.assertEqual(res_tail["detected_cas"][0]["vendor"], "sangfor")
            self.assertFalse(res_tail["detected_cas"][0]["single_cert_override"])
            self.assertNotIn("single_cert_store_override", {c["kind"] for c in res_tail["conflicts"]})

    def test_disconnected_vpn_not_overridden_by_daemon_and_live_process_table(self) -> None:
        # 显式已断开的适配器不应被后台常驻服务进程覆盖为 connected=True
        res_disc = inspect_vpn_tunnel_adapters(
            adapters=[{"name": "Tailscale", "description": "Tailscale Tunnel", "up": False}],
            active_processes=["tailscaled.exe", "tailscale-ipn.exe"],
            sys_proxy_active=True,
        )
        self.assertEqual(res_disc["active_vpn_count"], 0)
        self.assertFalse(res_disc["has_conflict"])

        # 无适配器记录时，进程兜底仍应生效
        res_proc = inspect_vpn_tunnel_adapters(adapters=[], active_processes=["wireguard.exe"], sys_proxy_active=False)
        self.assertEqual(res_proc["active_vpn_count"], 1)
        self.assertEqual(res_proc["vpn_adapters"][0]["family"], "wireguard")

        # 实机非隔离模式下通过 win32_net.get_process_table() 注入 charles.exe，避免误报 stale_proxy_mitm_ca
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            ca_path = Path(tmp) / "charles-debug.pem"
            ca_path.write_text("-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", encoding="utf-8")
            with mock.patch("net_probe.win32_net.get_process_table", return_value=[(101, "Clash Verge.exe"), (202, "charles.exe")]):
                self.assertEqual(list_all_running_process_names(), ["Clash Verge.exe", "charles.exe"])
                rep = run_full_diagnostics(
                    app_store=store,
                    wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7897", "proxy_override": "localhost"},
                    winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                    env_inspector=lambda: {"vars": {}, "dead_vars": []},
                    dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                    ca_env_inspector=lambda: {"checked": 1, "broken_ca_vars": [], "valid_ca_vars": [{"key": "NODE_EXTRA_CA_CERTS", "path": str(ca_path), "source": "hkcu"}]},
                    network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi"], "default_gateways": [], "dns_servers": [], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                    tun_inspector=lambda: {"detected": [], "active_count": 0},
                    hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                    tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7897,
                    client_configs_inspector=lambda _r, _f: [],
                    dns_resolver=lambda host: {"ok": True, "ips": ["1.1.1.1"], "ms": 5},
                    doh_resolver=lambda host: {"ok": True, "ips": ["1.1.1.1"], "ms": 5},
                    http_prober=lambda url, proxy: {"ok": True, "status": 200, "ms": 10},
                    skip_network_probe=False,
                )
            ca_conflicts = (rep.get("layers") or {}).get("enterprise_net", {}).get("ca_conflict", {}).get("conflicts", [])
            self.assertNotIn("stale_proxy_mitm_ca", {c["kind"] for c in ca_conflicts})

    def test_vpn_wintun_not_misclassified_as_proxy_tun(self) -> None:
        self.assertFalse(is_proxy_tun_adapter_name("Tailscale (Wintun Userspace Tunnel)"))
        self.assertFalse(is_proxy_tun_adapter_name("wg-office (WireGuard Tunnel)"))
        self.assertFalse(is_proxy_tun_adapter_name("OpenVPN Wintun"))
        self.assertFalse(is_proxy_tun_adapter_name("Teredo Tunneling Pseudo-Interface"))
        self.assertTrue(is_proxy_tun_adapter_name("Clash (Wintun Userspace Tunnel)"))
        self.assertTrue(is_proxy_tun_adapter_name("Hiddify (Wintun)"))
        self.assertTrue(is_proxy_tun_adapter_name("Karing"))
        self.assertTrue(is_proxy_tun_adapter_name("utun4"))

        netsh_out = (
            "Enabled        Connected       Dedicated        Tailscale (Wintun Userspace Tunnel)\n"
            "Enabled        Connected       Dedicated        WireGuard Tunnel\n"
            "Enabled        Connected       Dedicated        Hiddify\n"
            "Enabled        Disconnected    Dedicated        Karing\n"
        )
        parsed = parse_tun_adapters_output(netsh_out)
        self.assertEqual(len(parsed), 2)
        self.assertIn("Hiddify", parsed[0]["name"])
        self.assertEqual(parsed[0]["connected"], "true")
        self.assertEqual(parsed[1]["connected"], "false")

        with mock.patch("net_probe.win32_net.get_adapters_snapshot", return_value=[
            {"name": "Tailscale", "description": "Wintun Userspace Tunnel", "up": True},
            {"name": "OpenVPN", "description": "Wintun", "up": True},
        ]):
            tun_vpn_only = inspect_tun_adapters()
            self.assertEqual(tun_vpn_only["active_count"], 0)
            self.assertEqual(tun_vpn_only["detected"], [])

        with mock.patch("net_probe.win32_net.get_adapters_snapshot", return_value=[
            {"name": "Tailscale", "description": "Wintun Userspace Tunnel", "up": True},
            {"name": "Hiddify", "description": "Wintun Userspace Tunnel", "up": True},
        ]):
            tun_mixed = inspect_tun_adapters()
            self.assertEqual(tun_mixed["active_count"], 1)
            self.assertEqual(len(tun_mixed["detected"]), 1)
            self.assertIn("Hiddify", tun_mixed["detected"][0]["name"])

        ent = analyze_enterprise_network(
            adapters=[{"name": "Tailscale", "description": "Wintun Userspace Tunnel", "up": True, "gateways_v4": [], "gateways_v6": []}],
            tun_info={"detected": [{"name": "Tailscale (Wintun Userspace Tunnel)", "connected": "true"}], "active_count": 1},
            proxy_enable=True,
            proxy_host="127.0.0.1:7890",
            uwp_info={"ok": True, "checked": True, "exempt_count": 0, "exempt_apps": []},
        )
        self.assertFalse(ent["vpn_tunnels"]["proxy_tun_active"])
        self.assertEqual({c["kind"] for c in ent["vpn_tunnels"]["conflicts"]}, {"vpn_and_sysproxy_conflict"})
        self.assertTrue(ent["uwp_firewall"]["uwp_loopback_blocked"])

        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep_sys = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: {"checked": 0, "broken_ca_vars": [], "valid_ca_vars": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi", "Tailscale"], "default_gateways": [{"alias": "Wi-Fi", "next_hop": "192.168.1.1"}], "dns_servers": ["192.168.1.1"], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                tun_inspector=lambda: {"detected": [{"name": "Tailscale (Wintun Userspace Tunnel)", "connected": "true"}], "active_count": 1},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7890,
                process_checker=lambda _n: {"Clash Verge.exe": True},
                client_configs_inspector=lambda _r, _f: [],
                skip_network_probe=True,
            )
            codes_sys = {i["code"] for i in rep_sys["issues"]}
            self.assertNotIn("TUN_AND_SYSPROXY_BOTH_ACTIVE", codes_sys)
            self.assertIn("VPN_TUNNEL_SPLIT_CONFLICT", codes_sys)

            rep_fake = run_full_diagnostics(
                app_store=store,
                app_ids=["github_dev"],
                wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "proxy_override": ""},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                ca_env_inspector=lambda: {"checked": 0, "broken_ca_vars": [], "valid_ca_vars": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["Wi-Fi", "Tailscale"], "default_gateways": [{"alias": "Wi-Fi", "next_hop": "192.168.1.1"}], "dns_servers": ["192.168.1.1"], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                tun_inspector=lambda: {"detected": [{"name": "Tailscale (Wintun Userspace Tunnel)", "connected": "true"}], "active_count": 1},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda _h, _p: False,
                process_checker=lambda _n: {},
                client_configs_inspector=lambda _r, _f: [],
                dns_resolver=lambda host: {"ok": True, "ips": ["198.18.0.12"], "fake_ip": True, "has_ipv6": False},
                doh_resolver=lambda host: {"ok": True, "ips": ["1.1.1.1"], "ms": 5},
                http_prober=lambda url, proxy: {"ok": False, "error": "timeout"},
                skip_network_probe=False,
            )
            self.assertTrue(all(ep["effective_route"] == "direct" for ep in rep_fake["endpoints"]))
            self.assertIn("STALE_FAKE_IP_DNS", {i["code"] for i in rep_fake["issues"]})


if __name__ == "__main__":
    unittest.main()
