"""轻量只读 UDP/QUIC 可达性与 MTU 黑洞探测模块（非管理员可用、严格限时 <= 3s）。"""
from __future__ import annotations
import ipaddress, os, re, socket, struct, subprocess, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Optional, Sequence
from config import decode_subprocess_bytes, run_hidden_subprocess

MAX_TOTAL_BUDGET_SEC = 3.0
DEFAULT_DNS_UDP_TARGET = ("223.5.5.5", 53)
DEFAULT_STUN_TARGETS: tuple[tuple[str, int], ...] = (("stun.qq.com", 3478), ("stun.cloudflare.com", 3478))
DEFAULT_QUIC_TARGET = ("www.cloudflare.com", 443)
_STUN_MAGIC_COOKIE = 0x2112A442
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
_TUN_VPN_KW = ("wintun", "clash", "mihomo", "sing-box", "singbox", "flclash", "nekobox", "hiddify", "karing",
               "wireguard", "tailscale", "zerotier", "openvpn", "anyconnect", "easyconnect", "tun", "tap")
_IGNORE_IFACE_KW = ("loopback", "teredo", "6to4", "isatap", "kernel debug", "qos")
_DF_FRAG_HINTS = ("fragmented", "df set", "too long", "message too long", "拆分数据包", "需要分段")

def clamp_budget(budget_sec: float) -> float:
    """将总探测预算钳位在 [0.2, 3.0] 秒，防止阻塞扫描主流程。"""
    return min(MAX_TOTAL_BUDGET_SEC, max(0.2, float(budget_sec)))

def _is_fake_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False

def _is_public_ipv4(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.IPv4Address(ip_str.strip())
        return ip_obj.is_global and not _is_fake_ip(str(ip_obj))
    except ValueError:
        return False

def default_udp_exchange(host: str, port: int, payload: bytes, timeout_sec: float) -> bytes:
    """只读单次 UDP 报文收发（IPv4），严格受限于 timeout_sec。"""
    bounded, target_ip = min(MAX_TOTAL_BUDGET_SEC, max(0.05, float(timeout_sec))), host.strip()
    try:
        ipaddress.IPv4Address(target_ip)
    except ValueError:
        infos = socket.getaddrinfo(target_ip, port, socket.AF_INET, socket.SOCK_DGRAM)
        if not infos: raise OSError(f"无法解析 IPv4 地址: {host}")
        target_ip = infos[0][4][0]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(bounded); sock.sendto(payload, (target_ip, int(port))); return sock.recvfrom(2048)[0]
    finally:
        sock.close()

def _timed_udp_probe(
    host: str, port: int, payload: bytes, timeout_sec: float, parser: Callable[[bytes], dict[str, Any]],
    udp_exchange: Optional[Callable[[str, int, bytes, float], bytes]], fallback_fields: dict[str, Any],
) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        resp = (udp_exchange or default_udp_exchange)(host, port, payload, clamp_budget(timeout_sec))
        return {"rtt_ms": round((time.monotonic() - t0) * 1000, 1), **parser(resp)}
    except (OSError, TimeoutError) as exc:
        return {"ok": False, "rtt_ms": None, **fallback_fields, "error": str(exc)}

def build_dns_query_packet(domain: str, txid: Optional[int] = None) -> tuple[int, bytes]:
    """构造最小 RFC 1035 A 记录 UDP 查询报文。"""
    qid = int(os.urandom(2).hex(), 16) if txid is None else (int(txid) & 0xFFFF)
    qname = b"".join(bytes([len(lb)]) + lb for lb in (p.encode("ascii", errors="ignore")[:63] for p in domain.strip(".").split(".") if p)) + b"\x00"
    return qid, struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

def _skip_dns_name(buf: bytes, offset: int) -> int:
    pos, steps = offset, 0
    while pos < len(buf) and steps < 64:
        ln = buf[pos]
        if ln == 0: return pos + 1
        if (ln & 0xC0) == 0xC0: return pos + 2 if pos + 1 < len(buf) else len(buf)
        pos, steps = pos + 1 + ln, steps + 1
    return len(buf)

def parse_dns_udp_response(data: bytes, expected_txid: int) -> dict[str, Any]:
    """解析 DNS over UDP 响应，识别截断(TC)、错误码与 Fake-IP。"""
    fail = {"ok": False, "udp_reachable": False, "truncated": False, "fake_ip": False, "answer_count": 0}
    if len(data) < 12: return {**fail, "error": "DNS UDP 响应报文过短"}
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if txid != expected_txid: return {**fail, "error": "DNS 事务 ID 不匹配"}
    if (flags & 0x8000) == 0: return {**fail, "error": "非 DNS 响应帧"}
    truncated, rcode, pos, ips = bool(flags & 0x0200), flags & 0x000F, 12, []
    for _ in range(min(qdcount, 4)): pos = _skip_dns_name(data, pos) + 4
    for _ in range(min(ancount, 16)):
        if pos >= len(data): break
        pos = _skip_dns_name(data, pos)
        if pos + 10 > len(data): break
        rtype, rclass, _, rdlen = struct.unpack("!HHIH", data[pos:pos + 10]); pos += 10
        if rtype == 1 and rclass == 1 and rdlen == 4 and pos + 4 <= len(data): ips.append(socket.inet_ntoa(data[pos:pos + 4]))
        pos += rdlen
    ok = rcode == 0 and (bool(ips) or truncated)
    udp_reachable = ok or rcode in (3, 5)
    err = "" if ok else (f"DNS RCODE={rcode}" if rcode != 0 else "未返回有效 A 记录")
    return {"ok": ok, "udp_reachable": udp_reachable, "rcode": rcode, "truncated": truncated, "answer_count": len(ips), "fake_ip": any(_is_fake_ip(ip) for ip in ips), "error": err}

def probe_dns_over_udp(
    server_ip: str = DEFAULT_DNS_UDP_TARGET[0], domain: str = "www.msftconnecttest.com",
    *, timeout_sec: float = 0.8, udp_exchange: Optional[Callable[[str, int, bytes, float], bytes]] = None,
) -> dict[str, Any]:
    """探测直连 DNS over UDP (53) 可达性、延迟与截断状态。"""
    txid, pkt = build_dns_query_packet(domain)
    return {"checked": True, "server": server_ip, "domain": domain, **_timed_udp_probe(server_ip, 53, pkt, timeout_sec, lambda d: parse_dns_udp_response(d, txid), udp_exchange, {"udp_reachable": False, "truncated": False, "fake_ip": False, "answer_count": 0})}

def build_stun_binding_request(txn_id: Optional[bytes] = None) -> tuple[bytes, bytes]:
    """构造 20 字节 RFC 5389 STUN Binding Request 报文。"""
    tid = txn_id if (txn_id is not None and len(txn_id) == 12) else os.urandom(12)
    return tid, struct.pack("!HHI12s", 0x0001, 0, _STUN_MAGIC_COOKIE, tid)

def parse_stun_binding_response(data: bytes, expected_txn_id: bytes) -> dict[str, Any]:
    """校验 STUN Binding 响应（不输出公网 IP，仅报告 NAT 映射可达性）。"""
    if len(data) < 20: return {"ok": False, "nat_mapped": False, "error": "STUN 响应过短"}
    msg_type, msg_len, cookie, tid = struct.unpack("!HHI12s", data[:20])
    if cookie != _STUN_MAGIC_COOKIE or tid != expected_txn_id: return {"ok": False, "nat_mapped": False, "error": "STUN Magic/TxnID 不匹配"}
    if msg_type != 0x0101: return {"ok": False, "nat_mapped": False, "error": f"STUN 返回非成功类型 0x{msg_type:04x}"}
    pos, end, nat_mapped = 20, min(len(data), 20 + msg_len), False
    while pos + 4 <= end:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4]); pos += 4
        if pos + alen > end: break
        if atype in (0x0001, 0x0020) and alen >= 8: nat_mapped = True
        pos += (alen + 3) & ~3
    return {"ok": True, "nat_mapped": nat_mapped, "error": ""}

def probe_udp_stun_voice(
    targets: Sequence[tuple[str, int]] = DEFAULT_STUN_TARGETS,
    *, timeout_sec: float = 1.0, udp_exchange: Optional[Callable[[str, int, bytes, float], bytes]] = None,
) -> dict[str, Any]:
    """面向游戏语音与 Discord/Teams RTC，探测 UDP STUN 双向打洞可达性。"""
    deadline, results = time.monotonic() + clamp_budget(timeout_sec), []
    for host, port in targets:
        rem = deadline - time.monotonic()
        if rem <= 0.05: break
        tid, req = build_stun_binding_request()
        results.append({"host": host, "port": port, **_timed_udp_probe(host, port, req, min(rem, 0.7), lambda d, t=tid: parse_stun_binding_response(d, t), udp_exchange, {"nat_mapped": False})})
    ok_rows = [r for r in results if r.get("ok")]
    return {"checked": True, "ok": bool(ok_rows), "reachable_count": len(ok_rows), "nat_mapped": any(r.get("nat_mapped") for r in ok_rows), "results": results, "error": "" if ok_rows else (results[0]["error"] if results else "STUN 探测超时")}

def build_quic_version_probe_packet(dcid: Optional[bytes] = None, payload_size: int = 1200) -> bytes:
    """构造 1200 字节 RFC 9000 Version Negotiation 触发包（GREASE 版本 0x1a2a3a4a）。"""
    cid = dcid if dcid is not None else os.urandom(8)
    hdr = bytes([0xC0]) + struct.pack("!I", 0x1A2A3A4A) + bytes([len(cid)]) + cid + b"\x00"
    return hdr + (b"\x00" * max(0, int(payload_size) - len(hdr)))

def parse_quic_version_response(data: bytes) -> dict[str, Any]:
    """解析 QUIC Version Negotiation / 响应头，判断 UDP 443 是否放行。"""
    if len(data) < 7 or (data[0] & 0x80) == 0: return {"ok": False, "versions": [], "error": "非有效 QUIC 长包头响应"}
    ver, pos = struct.unpack("!I", data[1:5])[0], 6 + data[5]
    if pos >= len(data): return {"ok": False, "versions": [], "error": "QUIC CID 长度越界"}
    pos += 1 + data[pos]
    versions: list[str] = []
    if ver == 0:
        while pos + 4 <= len(data) and len(versions) < 8:
            versions.append(f"0x{struct.unpack('!I', data[pos:pos + 4])[0]:08x}"); pos += 4
    else:
        versions.append(f"0x{ver:08x}")
    return {"ok": bool(versions or ver == 0), "versions": versions, "error": ""}

def probe_quic_udp_443(
    host: str = DEFAULT_QUIC_TARGET[0], port: int = DEFAULT_QUIC_TARGET[1],
    *, timeout_sec: float = 1.0, udp_exchange: Optional[Callable[[str, int, bytes, float], bytes]] = None,
) -> dict[str, Any]:
    """探测 UDP 443 (QUIC / HTTP3) 是否被本地防火墙、代理或运营商丢弃。"""
    return {"checked": True, "host": host, "port": port, **_timed_udp_probe(host, port, build_quic_version_probe_packet(), timeout_sec, parse_quic_version_response, udp_exchange, {"versions": []})}

def probe_socks5_udp_associate(
    host: str, port: int, *, timeout_sec: float = 0.3, tcp_exchange: Optional[Callable[[str, int, bytes, float], bytes]] = None,
) -> dict[str, Any]:
    """仅限本机回环：探测本地 SOCKS5 端口是否支持 UDP ASSOCIATE (CMD=0x03)。"""
    if host.strip().lower() not in ("127.0.0.1", "localhost", "::1") or int(port) <= 0:
        return {"checked": False, "supported": None, "error": "仅允许探测本机回环 SOCKS5 端口"}
    req, bounded = b"\x05\x01\x00\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00", min(0.8, max(0.05, float(timeout_sec)))
    try:
        if tcp_exchange is not None:
            resp = tcp_exchange(host, int(port), req, bounded)
        else:
            with socket.create_connection((host, int(port)), timeout=bounded) as s:
                s.settimeout(bounded); s.sendall(b"\x05\x01\x00"); greet = s.recv(2)
                if len(greet) < 2 or greet[:2] != b"\x05\x00": return {"checked": True, "supported": False, "reply_code": None, "error": "SOCKS5 无认证握手被拒"}
                s.sendall(req[3:]); resp = greet + s.recv(16)
        if len(resp) >= 4 and resp[0] == 5 and resp[2] == 5:
            rep = resp[3]
            return {"checked": True, "supported": rep == 0, "reply_code": rep, "error": "" if rep == 0 else f"SOCKS5 UDP ASSOCIATE 被拒(REP=0x{rep:02x})"}
        return {"checked": True, "supported": False, "reply_code": None, "error": "SOCKS5 响应格式异常"}
    except (OSError, TimeoutError) as exc:
        return {"checked": True, "supported": False, "reply_code": None, "error": str(exc)}

def inspect_adapter_mtu_anomalies(adapters: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    """纯内存检查活动网卡 MTU 异常（隧道未降 MTU、超小 MTU、巨帧混用）。"""
    rows, findings, phys_mtus, tun_mtus = [], [], [], []
    for a in adapters or []:
        if not a.get("up"): continue
        name, desc, mtu = str(a.get("name") or "").strip(), str(a.get("description") or "").strip(), int(a.get("mtu") or 0)
        low = f"{name} {desc}".lower()
        if not name or mtu <= 0 or any(ig in low for ig in _IGNORE_IFACE_KW): continue
        is_tun = any(k in low for k in _TUN_VPN_KW)
        rows.append({"name": name, "mtu": mtu, "is_tunnel": is_tun}); (tun_mtus if is_tun else phys_mtus).append((name, mtu))
        if mtu < 1280: findings.append({"kind": "cramped_mtu", "adapter": name, "mtu": mtu, "detail": f"{name} MTU={mtu} 低于 1280，会导致 QUIC/IPv6 分片丢包。"})
        elif is_tun and mtu >= 1500: findings.append({"kind": "tunnel_mtu_unclamped", "adapter": name, "mtu": mtu, "detail": f"虚拟隧道网卡 {name} MTU={mtu} (>=1500)，外层封包易触发 PMTU 黑洞掉线。"})
    if any(m > 1500 for _, m in phys_mtus) and any(m <= 1500 for _, m in [*phys_mtus, *tun_mtus]):
        findings.append({"kind": "jumbo_mtu_mismatch", "adapter": phys_mtus[0][0], "mtu": max(m for _, m in phys_mtus), "detail": "物理网卡启用了巨帧 (>1500) 但外网/隧道路径仅支持标准 MTU，易触发大包卡死。"})
    return {"adapter_mtus": rows[:8], "anomalies": findings, "has_anomaly": bool(findings)}

def default_pmtu_ping_probe(host: str, payload_size: int, timeout_sec: float) -> tuple[bool, str]:
    """非管理员执行单次 DF 位 ping 探测（仅限安全域名/IP）。"""
    if not _SAFE_HOST_RE.match(host.strip()): return False, "非法探测目标"
    bounded = min(1.5, max(0.3, float(timeout_sec)))
    if os.name == "nt":
        res = run_hidden_subprocess(["ping", "-n", "1", "-w", str(int(bounded * 1000)), "-f", "-l", str(int(payload_size)), host.strip()], timeout=bounded + 0.4)
    else:
        res = subprocess.run(["ping", "-c", "1", "-W", str(max(1, int(round(bounded)))), "-s", str(int(payload_size)), host.strip()], capture_output=True, timeout=bounded + 0.4)
    return res.returncode == 0, decode_subprocess_bytes((res.stdout or b"") + b"\n" + (res.stderr or b"")).strip()[:200]

def probe_mtu_blackhole(
    adapters: Optional[list[dict[str, Any]]] = None, *, target_host: str = DEFAULT_DNS_UDP_TARGET[0],
    allow_network_probe: bool = False, timeout_sec: float = 1.2, pmtu_prober: Optional[Callable[[str, int, float], tuple[bool, str]]] = None,
) -> dict[str, Any]:
    """结合本机网卡 MTU 与 DF-1372/1472 对照探测，识别 PMTU 黑洞（不因禁 Ping 误报）。"""
    adapter_res, pmtu_blackhole, icmp_blocked, path_probes = inspect_adapter_mtu_anomalies(adapters), False, False, {}
    if allow_network_probe:
        prober, half = pmtu_prober or default_pmtu_ping_probe, min(0.7, clamp_budget(timeout_sec) / 2.0)
        ok_small, out_small = prober(target_host, 1372, half); ok_full, out_full = prober(target_host, 1472, half)
        path_probes = {"1372": ok_small, "1472": ok_full}
        if any(k in f"{out_small}\n{out_full}".lower() for k in _DF_FRAG_HINTS) or (ok_small and not ok_full): pmtu_blackhole = True
        elif not ok_small and not ok_full: icmp_blocked = True
    return {**adapter_res, "network_probed": allow_network_probe, "pmtu_blackhole": pmtu_blackhole, "icmp_blocked": icmp_blocked, "path_probes": path_probes, "has_issue": bool(adapter_res["has_anomaly"] or pmtu_blackhole)}

def _build_issues(mtu_res: dict[str, Any], dns_res: Optional[dict[str, Any]], stun_res: Optional[dict[str, Any]], quic_res: Optional[dict[str, Any]], socks_res: Optional[dict[str, Any]]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if mtu_res.get("pmtu_blackhole") or mtu_res.get("has_anomaly"):
        reasons = [a["detail"] for a in (mtu_res.get("anomalies") or [])[:2]]
        if mtu_res.get("pmtu_blackhole"): reasons.insert(0, "DF=1 分片探测 1372B 可达但 1472B 丢弃，路径存在 PMTU 黑洞")
        issues.append({"severity": "warning", "code": "MTU_BLACKHOLE_RISK", "title": "检测到路径 MTU 黑洞或虚拟网卡 MTU 配置过高", "detail": "；".join(reasons) + "。建议将 TUN/VPN MTU 调低至 1380~1420，避免游戏或语音大包断流。"})
    udp_reasons: list[str] = []
    stun_fail = bool(stun_res and stun_res.get("checked") and not stun_res.get("ok"))
    quic_fail = bool(quic_res and quic_res.get("checked") and not quic_res.get("ok"))
    if stun_fail and quic_fail: udp_reasons.append("STUN 语音打洞 (UDP 3478) 与 QUIC (UDP 443) 均不可达")
    elif stun_fail: udp_reasons.append("STUN 语音打洞 (UDP 3478) 不可达（可能影响游戏语音 / Discord / Teams 通话）")
    elif quic_fail: udp_reasons.append("QUIC (UDP 443) 不可达（HTTP/3 与部分游戏加速通道受阻）")
    if dns_res and dns_res.get("checked") and not dns_res.get("ok") and not dns_res.get("udp_reachable") and dns_res.get("rcode") not in (3, 5):
        udp_reasons.append(f"DNS over UDP (53) 探测失败 ({dns_res.get('error', '超时')})")
    if socks_res and socks_res.get("checked") and socks_res.get("supported") is False:
        udp_reasons.append(f"本机 SOCKS5 端口不支持 UDP ASSOCIATE ({socks_res.get('error', '')})")
    if udp_reasons:
        issues.append({"severity": "warning", "code": "UDP_QUIC_BLOCKED", "title": "检测到 UDP / QUIC 语音或游戏实时通道受阻", "detail": "；".join(udp_reasons) + "。HTTP 系统代理不转发 UDP，联机/Discord/Teams 语音需开启代理客户端 TUN 或 UDP 转发。"})
    return issues

def _build_summary(mtu_res: dict[str, Any], dns_res: Optional[dict[str, Any]], stun_res: Optional[dict[str, Any]], quic_res: Optional[dict[str, Any]], socks_res: Optional[dict[str, Any]] = None) -> str:
    parts = ["PMTU黑洞风险" if mtu_res.get("has_issue") else "网卡MTU正常"]
    for label, res in (("DNS-UDP", dns_res), ("STUN语音", stun_res), ("QUIC-443", quic_res)):
        if res and res.get("checked"):
            ok_flag = bool(res.get("ok") or (label == "DNS-UDP" and (res.get("udp_reachable") or res.get("rcode") in (3, 5))))
            parts.append(f"{label} {'通' if ok_flag else '阻断'}")
    if socks_res and socks_res.get("checked"):
        parts.append(f"SOCKS5-UDP {'支持' if socks_res.get('supported') else '不支持'}")
    return " · ".join(parts)

def run_advanced_udp_mtu_probes(
    *, adapters: Optional[list[dict[str, Any]]] = None, dns_server: Optional[str] = None,
    local_socks_port: Optional[int] = None, allow_network_probe: bool = False, timeout_budget_sec: float = 2.6,
    udp_exchange: Optional[Callable[[str, int, bytes, float], bytes]] = None,
    tcp_exchange: Optional[Callable[[str, int, bytes, float], bytes]] = None,
    pmtu_prober: Optional[Callable[[str, int, float], tuple[bool, str]]] = None,
) -> dict[str, Any]:
    """统一执行只读 UDP/QUIC/MTU 探针；默认快速扫描仅做 0ms 网卡 MTU 体检。"""
    t0, budget = time.monotonic(), clamp_budget(timeout_budget_sec)
    raw_dns = str(dns_server or "").strip()
    try:
        ipaddress.IPv4Address(raw_dns)
        target_dns = raw_dns
    except ValueError:
        target_dns = DEFAULT_DNS_UDP_TARGET[0]
    pmtu_target = target_dns if _is_public_ipv4(target_dns) else DEFAULT_DNS_UDP_TARGET[0]
    deadline = t0 + budget
    if not allow_network_probe:
        mtu_res = probe_mtu_blackhole(adapters, allow_network_probe=False)
        return {"read_only": True, "admin_required": False, "network_probed": False, "budget_sec": budget, "elapsed_ms": round((time.monotonic() - t0) * 1000, 1), "mtu": mtu_res, "dns_udp": {"checked": False}, "stun_voice": {"checked": False}, "quic_443": {"checked": False}, "socks5_udp": {"checked": False}, "issues": _build_issues(mtu_res, None, None, None, None), "summary": _build_summary(mtu_res, None, None, None)}

    res_map: dict[str, dict[str, Any]] = {
        "dns": {"checked": True, "ok": False, "error": "总预算超时"}, "stun": {"checked": True, "ok": False, "error": "总预算超时"},
        "quic": {"checked": True, "ok": False, "error": "总预算超时"}, "socks": {"checked": False},
        "mtu": {**inspect_adapter_mtu_anomalies(adapters), "network_probed": True, "pmtu_blackhole": False, "icmp_blocked": False, "path_probes": {}},
    }
    res_map["mtu"]["has_issue"] = res_map["mtu"]["has_anomaly"]
    pool = ThreadPoolExecutor(max_workers=5)
    try:
        sub_t = min(1.0, max(0.2, budget * 0.45))
        futs = {
            pool.submit(probe_dns_over_udp, target_dns, timeout_sec=sub_t, udp_exchange=udp_exchange): "dns",
            pool.submit(probe_udp_stun_voice, timeout_sec=min(1.2, budget * 0.55), udp_exchange=udp_exchange): "stun",
            pool.submit(probe_quic_udp_443, timeout_sec=sub_t, udp_exchange=udp_exchange): "quic",
            pool.submit(probe_mtu_blackhole, adapters, target_host=pmtu_target, allow_network_probe=True, timeout_sec=min(1.3, budget * 0.55), pmtu_prober=pmtu_prober): "mtu",
        }
        if local_socks_port:
            futs[pool.submit(probe_socks5_udp_associate, "127.0.0.1", int(local_socks_port), timeout_sec=0.35, tcp_exchange=tcp_exchange)] = "socks"
        try:
            for fut in as_completed(futs, timeout=max(0.05, deadline - time.monotonic())):
                tag = futs[fut]
                try: res_map[tag] = fut.result(timeout=0)
                except Exception as exc: res_map[tag] = {"checked": True, "ok": False, "error": str(exc)}
        except TimeoutError:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    issues = _build_issues(res_map["mtu"], res_map["dns"], res_map["stun"], res_map["quic"], res_map["socks"])
    return {"read_only": True, "admin_required": False, "network_probed": True, "budget_sec": budget, "elapsed_ms": round((time.monotonic() - t0) * 1000, 1), "mtu": res_map["mtu"], "dns_udp": res_map["dns"], "stun_voice": res_map["stun"], "quic_443": res_map["quic"], "socks5_udp": res_map["socks"], "issues": issues, "summary": _build_summary(res_map["mtu"], res_map["dns"], res_map["stun"], res_map["quic"], res_map["socks"])}
