"""Windows 防火墙配置档与 UWP/Store/Xbox 回环豁免只读诊断单测（T10，全纯函数与可注入 mock）。"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from enterprise_net import (
    analyze_uwp_and_firewall,
    inspect_windows_firewall,
    parse_checknetisolation_output,
    parse_windows_firewall_profiles,
)
from net_probe import compute_health_score, inspect_uwp_loopback, run_full_diagnostics

EN_NETSH_HEALTHY = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
InboundUserNotification               Enable

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
"""

ZH_NETSH_BLOCKING = """
域配置文件设置:
----------------------------------------------------------------------
状态                                  启用
防火墙策略                            阻止入站，允许出站

专用配置文件设置:
----------------------------------------------------------------------
状态                                  启用
防火墙策略                            始终阻止入站，允许出站
入站用户通知                          禁用

公用配置文件设置:
----------------------------------------------------------------------
状态                                  启用
防火墙策略                            阻止入站，阻止出站
"""

ZH_NETSH_ALL_OFF = """
域配置文件设置:
----------------------------------------------------------------------
状态                                  关闭
防火墙策略                            阻止入站，允许出站

专用配置文件设置:
----------------------------------------------------------------------
状态                                  关闭

公用配置文件设置:
----------------------------------------------------------------------
状态                                  关闭
"""


class TestFirewallAndUwpLoopback(unittest.TestCase):
    def test_parse_windows_firewall_en_zh_powershell_and_empty(self) -> None:
        ok_res = parse_windows_firewall_profiles(EN_NETSH_HEALTHY)
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["parsed_count"], 3)
        self.assertFalse(ok_res["has_blocking_risk"])
        self.assertEqual(ok_res["outbound_blocked_profiles"], [])

        zh_res = parse_windows_firewall_profiles(ZH_NETSH_BLOCKING)
        self.assertTrue(zh_res["ok"])
        self.assertEqual(zh_res["parsed_count"], 3)
        self.assertTrue(zh_res["has_blocking_risk"])
        self.assertEqual(zh_res["outbound_blocked_profiles"], ["公用网络 (Public)"])
        self.assertEqual(zh_res["inbound_block_all_profiles"], ["专用网络 (Private)"])
        self.assertEqual({f["kind"] for f in zh_res["findings"]}, {"firewall_outbound_blocked", "firewall_inbound_always_blocked"})

        off_res = parse_windows_firewall_profiles(ZH_NETSH_ALL_OFF)
        self.assertTrue(off_res["all_disabled"])
        self.assertFalse(off_res["has_blocking_risk"])

        ps_txt = (
            "Name : Domain\nEnabled : True\nDefaultInboundAction : Block\nDefaultOutboundAction : Allow\n\n"
            "Name : Public\nEnabled : True\nDefaultInboundAction : Block\nDefaultOutboundAction : Block\n"
        )
        ps_res = parse_windows_firewall_profiles(ps_txt)
        self.assertEqual(ps_res["parsed_count"], 2)
        self.assertTrue(ps_res["has_blocking_risk"])
        self.assertEqual(ps_res["outbound_blocked_profiles"], ["公用网络 (Public)"])

        empty_res = parse_windows_firewall_profiles("unexpected garbage")
        self.assertFalse(empty_res["ok"])
        self.assertEqual(empty_res["parsed_count"], 0)
        self.assertFalse(empty_res["has_blocking_risk"])

        annot_zh = (
            "域配置文件设置:\n状态 启用\n"
            "状态: 启用\n"
            "防火墙策略: 阻止入站(默认),允许出站\n\n"
            "公用配置文件设置:\n状态: 启用\n"
            "防火墙策略: 始终阻止入站（默认）, 阻止出站(默认)\n"
        )
        annot_res = parse_windows_firewall_profiles(annot_zh)
        self.assertTrue(annot_res["has_blocking_risk"])
        self.assertEqual(annot_res["outbound_blocked_profiles"], ["公用网络 (Public)"])
        self.assertEqual(annot_res["inbound_block_all_profiles"], ["公用网络 (Public)"])

    def test_inspect_windows_firewall_runner_and_error_handling(self) -> None:
        res = inspect_windows_firewall(raw_text=ZH_NETSH_BLOCKING)
        self.assertTrue(res["has_blocking_risk"])

        def fail_runner() -> str:
            raise subprocess.SubprocessError("netsh unavailable")

        err_res = inspect_windows_firewall(runner=fail_runner)
        self.assertFalse(err_res["ok"])
        self.assertFalse(err_res["has_blocking_risk"])
        self.assertIn("netsh unavailable", err_res["error"])

    def test_parse_checknetisolation_bilingual_and_store_xbox_flags(self) -> None:
        empty = parse_checknetisolation_output("No AppContainers are exempted from loopback.")
        self.assertTrue(empty["ok"])
        self.assertEqual(empty["exempt_count"], 0)
        self.assertFalse(empty["store_exempt"])
        self.assertFalse(empty["xbox_exempt"])
        self.assertIn("Microsoft.WindowsStore", empty["missing_core_uwp"])

        mixed = inspect_uwp_loopback(
            runner=lambda: (
                "名称: Microsoft.WindowsStore_8wekyb3d8bbwe\n"
                "SID: S-1-15-2-1\n"
                "Name: Microsoft.GamingApp_8wekyb3d8bbwe\n"
                "Name: microsoft.windowsstore_8wekyb3d8bbwe\n"
            )
        )
        self.assertTrue(mixed["ok"])
        self.assertEqual(mixed["exempt_count"], 2)
        self.assertTrue(mixed["store_exempt"])
        self.assertTrue(mixed["xbox_exempt"])

    def test_analyze_uwp_and_firewall_causes_and_tun_bypass(self) -> None:
        fw_blk = parse_windows_firewall_profiles(ZH_NETSH_BLOCKING)
        uwp_none = parse_checknetisolation_output("没有为任何 AppContainer 提供环回豁免")
        diag = analyze_uwp_and_firewall(
            uwp_info=uwp_none,
            firewall_info=fw_blk,
            proxy_enable=True,
            proxy_host="127.0.0.1",
            proxy_tun_active=False,
            winhttp_info={"orphan": True},
            selected_apps=[{"id": "xbox_msstore", "name": "Xbox / Microsoft Store"}],
        )
        self.assertTrue(diag["uwp_loopback_blocked"])
        self.assertEqual({i["code"] for i in diag["issues"]}, {"WINDOWS_FIREWALL_BLOCK_RISK", "UWP_LOOPBACK_BLOCKED"})
        self.assertGreaterEqual(len(diag["causes"]), 4)
        self.assertTrue(any("Microsoft.WindowsStore_8wekyb3d8bbwe" in cmd for cmd in diag["copyable_commands"]))

        # 开启代理 TUN 后不再误报 UWP 回环阻断
        diag_tun = analyze_uwp_and_firewall(
            uwp_info=uwp_none,
            firewall_info=parse_windows_firewall_profiles(EN_NETSH_HEALTHY),
            proxy_enable=True,
            proxy_host="127.0.0.1",
            proxy_tun_active=True,
            selected_apps=[{"id": "xbox_msstore", "name": "Xbox / Microsoft Store"}],
        )
        self.assertFalse(diag_tun["uwp_loopback_blocked"])
        self.assertEqual(diag_tun["issues"], [])

        # 已放行一部分非商店应用，但显式选了 Xbox/Store 且未放行商店时应命中告警（含多协议/非标准回环归一化）
        uwp_other = parse_checknetisolation_output("Name: CanonicalGroupLimited.Ubuntu\n")
        for host_val in ("localhost", "127.0.0.1:7890", "[::1]:7890", "http=127.0.0.1:7890;https=127.0.0.1:7890", "socks=127.0.0.2:7891", "localhost.:7890"):
            diag_sel = analyze_uwp_and_firewall(
                uwp_info=uwp_other,
                proxy_enable=True,
                proxy_host=host_val,
                selected_apps=[{"id": "xbox_msstore", "name": "Xbox / Microsoft Store"}],
            )
            self.assertTrue(diag_sel["uwp_loopback_blocked"], host_val)

        # 非回环代理与 CheckNetIsolation 拒绝访问报错不得误报 UWP 回环阻断
        diag_lan = analyze_uwp_and_firewall(
            uwp_info=uwp_none,
            proxy_enable=True,
            proxy_host="10.0.0.5:8080",
            selected_apps=[{"id": "xbox_msstore", "name": "Xbox / Microsoft Store"}],
        )
        self.assertFalse(diag_lan["loopback_proxy_active"])
        self.assertFalse(diag_lan["uwp_loopback_blocked"])

        denied_uwp = parse_checknetisolation_output("Access is denied.\n拒绝访问。\n")
        self.assertFalse(denied_uwp["ok"])
        self.assertFalse(parse_checknetisolation_output("Failed to open isolation store.\n")["ok"])
        self.assertFalse(parse_checknetisolation_output("无法获取 AppContainer 环回列表。\n")["ok"])
        diag_denied = analyze_uwp_and_firewall(
            uwp_info=denied_uwp,
            proxy_enable=True,
            proxy_host="127.0.0.1:7890",
            selected_apps=[{"id": "xbox_msstore", "name": "Xbox / Microsoft Store"}],
        )
        self.assertFalse(diag_denied["uwp_loopback_blocked"])

        # 同时传入物理 adapters 与 tun_info 时，应正确识别代理 TUN 激活并免除 UWP 误报
        from enterprise_net import analyze_enterprise_network
        ent_with_tun = analyze_enterprise_network(
            adapters=[{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "gateways_v4": ["192.168.1.1"]}],
            tun_info={"detected": [{"name": "Mihomo (Wintun)", "connected": "true"}], "active_count": 1},
            uwp_info=uwp_none,
            proxy_enable=True,
            proxy_host="127.0.0.1:7890",
            selected_apps=[{"id": "xbox_msstore", "name": "Xbox / Microsoft Store"}],
        )
        self.assertTrue(ent_with_tun["vpn_tunnels"]["proxy_tun_active"])
        self.assertFalse(ent_with_tun["uwp_firewall"]["uwp_loopback_blocked"])

    def test_full_diagnostics_firewall_uwp_and_causal_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 1, "proxy_server": "127.0.0.1:7890", "proxy_override": "localhost"},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["WLAN"], "default_gateways": [], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda h, p: h == "127.0.0.1" and p == 7890,
                process_checker=lambda _names: {"Clash Verge.exe": True},
                client_configs_inspector=lambda _req, _forb: [],
                uwp_inspector=lambda: parse_checknetisolation_output(""),
                firewall_inspector=lambda: parse_windows_firewall_profiles(ZH_NETSH_BLOCKING),
                skip_network_probe=True,
                deep=True,
            )
            codes = {i["code"] for i in rep["issues"]}
            self.assertIn("WINDOWS_FIREWALL_BLOCK_RISK", codes)
            self.assertIn("UWP_LOOPBACK_BLOCKED", codes)
            self.assertTrue(rep["layers"]["windows_firewall"]["has_blocking_risk"])
            self.assertLess(rep["health_score"]["score"], 100)
            self.assertEqual(compute_health_score({"issues": [], "endpoints": []})["score"], 100)

            causal = analyze_causal_chain(rep)
            self.assertEqual(causal["root_cause"]["code"], "WINDOWS_FIREWALL_BLOCK_RISK")
            self.assertTrue(any(i["code"] == "UWP_LOOPBACK_BLOCKED" for i in causal["cascading_symptoms"]))

            uwp_only_causal = analyze_causal_chain({
                "issues": [
                    {"code": "UWP_LOOPBACK_BLOCKED", "severity": "warning", "title": "UWP 回环阻断"},
                    {"code": "ROUTE_MISMATCH_XBOX", "severity": "warning", "title": "Xbox 商店异常"},
                    {"code": "ENDPOINT_UNSTABLE", "severity": "warning", "title": "端点波动"},
                ]
            })
            self.assertEqual(uwp_only_causal["root_cause"]["code"], "UWP_LOOPBACK_BLOCKED")
            self.assertEqual({i["code"] for i in uwp_only_causal["cascading_symptoms"]}, {"ROUTE_MISMATCH_XBOX", "ENDPOINT_UNSTABLE"})


if __name__ == "__main__":
    unittest.main()
