"""轻量 MTU 黑洞与 UDP/QUIC 可达性只读探测单测（T09，全可注入传输层 mock，不发真实外网包）。"""

from __future__ import annotations

import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from net_advanced_probes import (
    MAX_TOTAL_BUDGET_SEC,
    build_quic_version_probe_packet,
    clamp_budget,
    inspect_adapter_mtu_anomalies,
    parse_dns_udp_response,
    parse_quic_version_response,
    parse_stun_binding_response,
    probe_dns_over_udp,
    probe_mtu_blackhole,
    probe_quic_udp_443,
    probe_socks5_udp_associate,
    probe_udp_stun_voice,
    run_advanced_udp_mtu_probes,
)
from net_probe import compute_health_score, run_full_diagnostics


def _make_dns_reply(txid: int, ip_str: str = "1.2.3.4", *, flags: int = 0x8180, qname: bytes = b"\x03www\x04test\x00") -> bytes:
    hdr = struct.pack("!HHHHHH", txid, flags, 1, 1 if ip_str else 0, 0, 0)
    qsec = qname + struct.pack("!HH", 1, 1)
    if not ip_str:
        return hdr + qsec
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip_str)
    return hdr + qsec + ans


def _make_stun_success(txn_id: bytes) -> bytes:
    # XOR-MAPPED-ADDRESS (0x0020), len=8, family IPv4, masked port & IP (203.0.113.5 must not leak)
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, 0x1234, 0xCB007105 ^ 0x2112A442)
    return struct.pack("!HHI12s", 0x0101, len(attr), 0x2112A442, txn_id) + attr


def _make_quic_vn(dcid: bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08") -> bytes:
    return bytes([0x80]) + struct.pack("!I", 0) + bytes([len(dcid)]) + dcid + b"\x00" + struct.pack("!II", 0x00000001, 0x6B3343CF)


class TestNetAdvancedProbes(unittest.TestCase):
    def test_wire_parsers_dns_stun_quic_and_malformed_guards(self) -> None:
        ok_dns = parse_dns_udp_response(_make_dns_reply(0x1234, "198.18.0.55"), 0x1234)
        self.assertTrue(ok_dns["ok"])
        self.assertTrue(ok_dns["fake_ip"])
        self.assertEqual(ok_dns["answer_count"], 1)

        tc_dns = parse_dns_udp_response(_make_dns_reply(0x2222, "", flags=0x8380), 0x2222)
        self.assertTrue(tc_dns["ok"])
        self.assertTrue(tc_dns["truncated"])

        bad_txid = parse_dns_udp_response(_make_dns_reply(0x9999), 0x1111)
        self.assertFalse(bad_txid["ok"])
        self.assertFalse(parse_dns_udp_response(b"\x00\x01", 1)["ok"])

        tid = b"0123456789ab"
        stun_pkt = _make_stun_success(tid)
        stun_res = parse_stun_binding_response(stun_pkt, tid)
        self.assertTrue(stun_res["ok"])
        self.assertTrue(stun_res["nat_mapped"])
        self.assertNotIn("203.0.113.5", str(stun_res))
        self.assertFalse(parse_stun_binding_response(stun_pkt, b"wrongtxn1234")["ok"])

        probe_pkt = build_quic_version_probe_packet(b"\xaa\xbb\xcc\xdd")
        self.assertEqual(len(probe_pkt), 1200)
        vn_res = parse_quic_version_response(_make_quic_vn())
        self.assertTrue(vn_res["ok"])
        self.assertEqual(vn_res["versions"], ["0x00000001", "0x6b3343cf"])
        self.assertFalse(parse_quic_version_response(b"\x40\x00\x00")["ok"])

    def test_injectable_udp_quic_socks5_and_timeout_budget(self) -> None:
        def fake_udp(host: str, port: int, payload: bytes, _timeout: float) -> bytes:
            if port == 53:
                txid = struct.unpack("!H", payload[:2])[0]
                return _make_dns_reply(txid, "223.5.5.5")
            if port == 3478:
                return _make_stun_success(payload[8:20])
            if port == 443:
                return _make_quic_vn(payload[6:14])
            raise TimeoutError("unexpected port")

        self.assertTrue(probe_dns_over_udp(udp_exchange=fake_udp)["ok"])
        stun_ok = probe_udp_stun_voice(udp_exchange=fake_udp)
        self.assertTrue(stun_ok["ok"])
        self.assertTrue(stun_ok["nat_mapped"])
        quic_ok = probe_quic_udp_443(udp_exchange=fake_udp)
        self.assertTrue(quic_ok["ok"])

        # SOCKS5 UDP ASSOCIATE: 支持 vs 拒绝 vs 非回环安全护栏
        s_ok = probe_socks5_udp_associate("127.0.0.1", 10808, tcp_exchange=lambda _h, _p, _r, _t: b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x00")
        self.assertTrue(s_ok["supported"])
        s_no = probe_socks5_udp_associate("127.0.0.1", 10808, tcp_exchange=lambda _h, _p, _r, _t: b"\x05\x00\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertFalse(s_no["supported"])
        s_remote = probe_socks5_udp_associate("8.8.8.8", 1080)
        self.assertFalse(s_remote["checked"])

        # 总超时硬限 <= 3.0s，且慢传输 mock 不会把主调用卡过预算
        self.assertEqual(clamp_budget(9.9), MAX_TOTAL_BUDGET_SEC)

        def slow_udp(_h: str, _p: int, _payload: bytes, _t: float) -> bytes:
            time.sleep(1.5)
            return b""

        t0 = time.monotonic()
        bounded = run_advanced_udp_mtu_probes(
            allow_network_probe=True,
            timeout_budget_sec=0.35,
            udp_exchange=slow_udp,
            pmtu_prober=lambda _h, _sz, _t: (time.sleep(1.5), (False, ""))[1],
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.0)
        self.assertTrue(bounded["read_only"])
        self.assertFalse(bounded["admin_required"])
        codes = {i["code"] for i in bounded["issues"]}
        self.assertIn("UDP_QUIC_BLOCKED", codes)

    def test_partial_udp_channel_blocking_and_socks5_summary(self) -> None:
        def stun_only_blocked(_h: str, port: int, payload: bytes, _t: float) -> bytes:
            if port == 53:
                return _make_dns_reply(struct.unpack("!H", payload[:2])[0], "223.5.5.5")
            if port == 443:
                return _make_quic_vn(payload[6:14])
            raise TimeoutError("udp 3478 dropped")

        res_stun = run_advanced_udp_mtu_probes(
            adapters=[{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500}],
            local_socks_port=7890,
            allow_network_probe=True,
            udp_exchange=stun_only_blocked,
            tcp_exchange=lambda _h, _p, _r, _t: b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x00",
            pmtu_prober=lambda _h, _sz, _t: (True, "Reply"),
        )
        self.assertEqual([i["code"] for i in res_stun["issues"]], ["UDP_QUIC_BLOCKED"])
        self.assertIn("STUN", res_stun["issues"][0]["detail"])
        self.assertIn("SOCKS5-UDP 支持", res_stun["summary"])

        def quic_only_blocked(_h: str, port: int, payload: bytes, _t: float) -> bytes:
            if port == 53:
                raise TimeoutError("dns udp blocked")
            if port == 3478:
                return _make_stun_success(payload[8:20])
            raise TimeoutError("quic 443 dropped")

        res_quic = run_advanced_udp_mtu_probes(
            adapters=[{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500}],
            allow_network_probe=True,
            udp_exchange=quic_only_blocked,
            pmtu_prober=lambda _h, _sz, _t: (True, "Reply"),
        )
        self.assertEqual([i["code"] for i in res_quic["issues"]], ["UDP_QUIC_BLOCKED"])
        self.assertIn("QUIC (UDP 443)", res_quic["issues"][0]["detail"])
        self.assertIn("DNS over UDP", res_quic["issues"][0]["detail"])

    def test_mtu_blackhole_vs_icmp_blocked_and_adapter_anomalies(self) -> None:
        adapters = [
            {"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500},
            {"name": "Clash", "description": "Wintun Tunnel", "up": True, "mtu": 1500},
            {"name": "wg-game", "description": "WireGuard", "up": True, "mtu": 1200},
        ]
        anom = inspect_adapter_mtu_anomalies(adapters)
        self.assertTrue(anom["has_anomaly"])
        self.assertEqual({a["kind"] for a in anom["anomalies"]}, {"tunnel_mtu_unclamped", "cramped_mtu"})

        # 1372 通 + 1472 丢 -> 精确判定 PMTU 黑洞
        blackhole = probe_mtu_blackhole(
            [{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500}],
            allow_network_probe=True,
            pmtu_prober=lambda _h, sz, _t: (sz <= 1372, "Packet needs to be fragmented but DF set." if sz > 1372 else "Reply"),
        )
        self.assertTrue(blackhole["pmtu_blackhole"])
        self.assertTrue(blackhole["has_issue"])

        # 1372 与 1472 双双失败 -> 判定 ICMP 被屏蔽而非 PMTU 黑洞
        icmp_drop = probe_mtu_blackhole(
            [{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500}],
            allow_network_probe=True,
            pmtu_prober=lambda _h, _sz, _t: (False, "Request timed out."),
        )
        self.assertFalse(icmp_drop["pmtu_blackhole"])
        self.assertTrue(icmp_drop["icmp_blocked"])
        self.assertFalse(icmp_drop["has_issue"])

    def test_quick_scan_nonblocking_and_full_diagnostics_causal_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AppRuleStore(db_path=Path(tmp) / "apps.db")
            # 默认快速扫描：仅返回 0ms 本地网卡体检，不触发阻塞外网 UDP/MTU 探测
            quick_rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "proxy_override": ""},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["WLAN"], "default_gateways": [], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda _h, _p: False,
                process_checker=lambda _names: {},
                client_configs_inspector=lambda _req, _forb: [],
                skip_network_probe=True,
                deep=False,
            )
            adv_quick = (quick_rep.get("layers") or {}).get("advanced_udp_mtu") or {}
            self.assertFalse(adv_quick.get("network_probed"))
            quick_codes = {i["code"] for i in quick_rep["issues"]}
            self.assertNotIn("MTU_BLACKHOLE_RISK", quick_codes)
            self.assertNotIn("UDP_QUIC_BLOCKED", quick_codes)

            # 注入并发 MTU 黑洞 + UDP/QUIC 受阻信号，校验因果收敛顺序
            adv_fail = run_advanced_udp_mtu_probes(
                adapters=[{"name": "Mihomo", "description": "Wintun", "up": True, "mtu": 1500}],
                local_socks_port=7890,
                allow_network_probe=True,
                udp_exchange=lambda _h, _p, _d, _t: (_ for _ in ()).throw(TimeoutError("udp drop")),
                tcp_exchange=lambda _h, _p, _d, _t: b"\x05\x00\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00",
                pmtu_prober=lambda _h, sz, _t: (sz <= 1372, "需要拆分数据包但是设置了 DF。"),
            )
            rep = run_full_diagnostics(
                app_store=store,
                wininet_reader=lambda: {"proxy_enable": 0, "proxy_server": "", "proxy_override": ""},
                winhttp_inspector=lambda: {"enabled": False, "orphan": False},
                env_inspector=lambda: {"vars": {}, "dead_vars": []},
                dev_tool_inspector=lambda: {"entries": [], "dead_entries": []},
                network_base_inspector=lambda: {"ok": True, "active_interfaces": ["WLAN"], "default_gateways": [], "dns_servers": ["223.5.5.5"], "has_ipv6_gateway": False, "multi_gateway_conflict": False},
                tun_inspector=lambda: {"detected": [], "active_count": 0},
                hosts_inspector=lambda _h: {"found": True, "total_active_lines": 0, "conflicts": []},
                tcp_checker=lambda _h, _p: False,
                process_checker=lambda _names: {},
                client_configs_inspector=lambda _req, _forb: [],
                advanced_probes_inspector=lambda: adv_fail,
                skip_network_probe=True,
                deep=True,
            )
            codes = {i["code"] for i in rep["issues"]}
            self.assertIn("MTU_BLACKHOLE_RISK", codes)
            self.assertIn("UDP_QUIC_BLOCKED", codes)
            self.assertLess(rep["health_score"]["score"], 100)
            self.assertEqual(compute_health_score({"issues": [], "endpoints": []})["score"], 100)
            causal = analyze_causal_chain(rep)
            self.assertEqual(causal["root_cause"]["code"], "MTU_BLACKHOLE_RISK")
            self.assertTrue(any(i["code"] == "UDP_QUIC_BLOCKED" for i in causal["cascading_symptoms"]))

    def test_private_fakeip_dns_uses_public_pmtu_target_and_new_tun_keywords(self) -> None:
        # 1. Fake-IP / 内网路由器 / 回环 DNS：DNS-over-UDP 探测该 DNS，但 PMTU 黑洞必须打向公网 IPv4
        for non_public_dns in ("198.18.0.2", "192.168.1.1", "127.0.0.1", "invalid-dns"):
            dns_hosts: list[str] = []
            pmtu_hosts: list[str] = []

            def fake_udp(host: str, port: int, payload: bytes, _t: float) -> bytes:
                if port == 53:
                    dns_hosts.append(host)
                    return _make_dns_reply(struct.unpack("!H", payload[:2])[0], "198.18.0.99" if non_public_dns == "198.18.0.2" else "223.5.5.5")
                if port == 3478:
                    return _make_stun_success(payload[8:20])
                return _make_quic_vn(payload[6:14])

            def fake_pmtu(host: str, sz: int, _t: float) -> tuple[bool, str]:
                pmtu_hosts.append(host)
                return sz <= 1372, "DF set" if sz > 1372 else "Reply"

            res = run_advanced_udp_mtu_probes(
                adapters=[
                    {"name": "Hiddify", "description": "Hiddify Tunnel", "up": True, "mtu": 1500},
                    {"name": "Karing", "description": "Karing TUN", "up": True, "mtu": 1500},
                ],
                dns_server=non_public_dns,
                allow_network_probe=True,
                udp_exchange=fake_udp,
                pmtu_prober=fake_pmtu,
            )
            self.assertEqual(dns_hosts, ["223.5.5.5" if non_public_dns == "invalid-dns" else non_public_dns])
            self.assertTrue(pmtu_hosts and all(h == "223.5.5.5" for h in pmtu_hosts))
            self.assertTrue(res["mtu"]["pmtu_blackhole"])
            self.assertEqual(len(res["mtu"]["anomalies"]), 2)
            self.assertTrue(all(a["kind"] == "tunnel_mtu_unclamped" for a in res["mtu"]["anomalies"]))

    def test_dns_nxdomain_marks_udp_reachable_and_servfail_triggers_warning(self) -> None:
        def nxdomain_udp(_h: str, port: int, payload: bytes, _t: float) -> bytes:
            if port == 53:
                return _make_dns_reply(struct.unpack("!H", payload[:2])[0], "", flags=0x8183)
            if port == 3478:
                return _make_stun_success(payload[8:20])
            return _make_quic_vn(payload[6:14])

        res_nx = run_advanced_udp_mtu_probes(
            adapters=[{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500}],
            allow_network_probe=True,
            udp_exchange=nxdomain_udp,
            pmtu_prober=lambda _h, _sz, _t: (True, "Reply"),
        )
        self.assertFalse(res_nx["dns_udp"]["ok"])
        self.assertTrue(res_nx["dns_udp"]["udp_reachable"])
        self.assertEqual(res_nx["dns_udp"]["domain"], "www.msftconnecttest.com")
        self.assertNotIn("UDP_QUIC_BLOCKED", [i["code"] for i in res_nx["issues"]])
        self.assertIn("DNS-UDP 通", res_nx["summary"])

        def servfail_udp(_h: str, port: int, payload: bytes, _t: float) -> bytes:
            if port == 53:
                return _make_dns_reply(struct.unpack("!H", payload[:2])[0], "", flags=0x8182)
            if port == 3478:
                return _make_stun_success(payload[8:20])
            return _make_quic_vn(payload[6:14])

        res_sf = run_advanced_udp_mtu_probes(
            adapters=[{"name": "WLAN", "description": "Intel Wi-Fi", "up": True, "mtu": 1500}],
            allow_network_probe=True,
            udp_exchange=servfail_udp,
            pmtu_prober=lambda _h, _sz, _t: (True, "Reply"),
        )
        self.assertFalse(res_sf["dns_udp"]["udp_reachable"])
        self.assertEqual([i["code"] for i in res_sf["issues"]], ["UDP_QUIC_BLOCKED"])
        self.assertIn("DNS-UDP 阻断", res_sf["summary"])


if __name__ == "__main__":
    unittest.main()
