"""五层 Windows 网络只读诊断引擎：WinINet / WinHTTP / 环境变量 / TUN与Hosts / 多客户端与多App实测。"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import math
import os
import re
import select
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlparse

import httpx

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

import win32_net
from app_store import AppRuleStore
from causal_engine import analyze_causal_chain
from client_adapters import inspect_client_adapters
from dev_env_audit import audit_dev_environment
from enterprise_net import (
    analyze_enterprise_network,
    inspect_windows_firewall,
    is_proxy_tun_adapter_name,
    parse_checknetisolation_output,
)
from net_advanced_probes import run_advanced_udp_mtu_probes
from config import (
    COMMON_LOCAL_PROXY_PORTS,
    COMMON_PROXY_PROCESSES,
    ENV_REG_PATH,
    HOSTS_FILE_PATH,
    SOCKS_ONLY_PROXY_PORTS,
    WININET_REG_PATH,
    decode_subprocess_bytes,
    detect_known_client_configs,
    list_profiles,
    load_profile,
    run_hidden_subprocess,
    safe_env_copy,
    shared_ssl_context,
)

_CRED_MASK_RE = re.compile(r"((?:https?|socks5h?)://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)
_VIRTUAL_ADAPTER_KW = (
    "wintun", "clash", "mihomo", "sing-box", "singbox", "flclash", "nekobox",
    "utun", "wireguard", "tun", "vethernet", "wsl", "vmware", "virtualbox",
    "tailscale", "zerotier", "tap", "openvpn", "nordlynx",
)
_DOH_CLIENT_LOCK = threading.Lock()
_DOH_CLIENT: Optional[httpx.Client] = None


def _get_doh_client() -> httpx.Client:
    """复用单份阿里 DoH 持久连接池，避免深度扫描 N 端点重复做 N 次 TLS 握手。"""
    global _DOH_CLIENT
    cli = _DOH_CLIENT
    if cli is not None and not cli.is_closed:
        return cli
    with _DOH_CLIENT_LOCK:
        if _DOH_CLIENT is None or _DOH_CLIENT.is_closed:
            _DOH_CLIENT = httpx.Client(
                timeout=2.5,
                trust_env=False,
                verify=_shared_ssl_context(),
                limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
            )
        return _DOH_CLIENT


def _happy_eyeballs_connect(
    host: str,
    port: int,
    timeout: Optional[float] = 2.0,
    local_address: Optional[str] = None,
) -> socket.socket:
    """RFC 8305 Happy Eyeballs 并发多 IP 建连：在单一总超时预算内竞速多条 A/AAAA 记录，彻底消除 4 IP 串行 8 秒卡顿。"""
    eff_timeout = float(timeout) if (timeout is not None and timeout > 0) else 2.5
    deadline = time.monotonic() + eff_timeout
    family = socket.AF_INET if (local_address and ":" not in local_address) else socket.AF_UNSPEC
    infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"无法解析目标主机: {host}")

    # 交替排布 IPv4 / IPv6 候选地址，最多取前 4 个不重复 IP
    v4_list = [i for i in infos if i[0] == socket.AF_INET]
    v6_list = [i for i in infos if i[0] == socket.AF_INET6]
    ordered: list[Any] = []
    seen_sa: set[Any] = set()
    for idx in range(max(len(v4_list), len(v6_list))):
        for bucket in (v4_list, v6_list):
            if idx < len(bucket):
                item = bucket[idx]
                if item[4] not in seen_sa:
                    seen_sa.add(item[4])
                    ordered.append(item)
                if len(ordered) >= 4:
                    break
        if len(ordered) >= 4:
            break

    pending: list[socket.socket] = []
    winner: Optional[socket.socket] = None
    last_err: Optional[OSError] = None
    next_idx = 0
    next_launch = 0.0
    stagger_sec = 0.12

    try:
        while True:
            now = time.monotonic()
            rem = deadline - now
            if rem <= 0.0:
                break

            # 按 120ms 错峰拉起后续候选 IP，首个直连不通时秒切备用 IP
            if next_idx < len(ordered) and (not pending or now >= next_launch):
                af, socktype, proto, _, sa = ordered[next_idx]
                next_idx += 1
                next_launch = now + stagger_sec
                s: Optional[socket.socket] = None
                try:
                    s = socket.socket(af, socktype, proto)
                    if local_address:
                        s.bind((local_address, 0))
                    s.setblocking(False)
                    err_code = s.connect_ex(sa)
                    if err_code == 0:
                        winner = s
                        break
                    # Windows non-blocking connect 返回 WSAEWOULDBLOCK(10035) / EINPROGRESS(115) / EWOULDBLOCK
                    if err_code in (10035, 115, 36, 11):
                        pending.append(s)
                    else:
                        last_err = OSError(err_code, f"connect_ex failed ({err_code})")
                        s.close()
                except OSError as exc:
                    last_err = exc
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass

            if not pending:
                if next_idx >= len(ordered):
                    break
                continue

            wait_slice = min(rem, max(0.02, next_launch - time.monotonic()) if next_idx < len(ordered) else rem)
            try:
                _, writable, errored = select.select([], pending, pending, wait_slice)
            except (OSError, ValueError) as exc:
                last_err = OSError(str(exc))
                break

            done_set = set(writable) | set(errored)
            for s in done_set:
                if s not in pending:
                    continue
                pending.remove(s)
                err_code = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err_code == 0 and winner is None:
                    winner = s
                    break
                last_err = OSError(err_code, f"TCP connect error ({err_code})")
                try:
                    s.close()
                except OSError:
                    pass
            if winner is not None:
                break

        if winner is not None:
            winner.setblocking(True)
            winner.settimeout(eff_timeout)
            try:
                winner.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            return winner
        if time.monotonic() >= deadline:
            raise socket.timeout("timed out")
        raise last_err or OSError("connect failed")
    finally:
        for s in pending:
            if s is not winner:
                try:
                    s.close()
                except OSError:
                    pass


def _build_happy_eyeballs_transport(
    *,
    local_address: Optional[str] = None,
    limits: Optional[httpx.Limits] = None,
) -> httpx.HTTPTransport:
    """构建带 RFC 8305 Happy Eyeballs 总超时约束的直连 Transport（失败自动回退标准 HTTPTransport）。"""
    eff_limits = limits or httpx.Limits(max_connections=32, max_keepalive_connections=16)
    transport = httpx.HTTPTransport(
        verify=_shared_ssl_context(),
        local_address=local_address,
        limits=eff_limits,
    )
    try:
        import httpcore
        from httpcore._backends.sync import SyncBackend, SyncStream
        from httpcore._exceptions import ConnectError, ConnectTimeout, map_exceptions

        class _HappyEyeballsBackend(SyncBackend):
            def connect_tcp(
                self,
                host: str,
                port: int,
                timeout: Optional[float] = None,
                local_address: Optional[str] = None,
                socket_options: Any = None,
            ) -> Any:
                exc_map = {
                    socket.timeout: ConnectTimeout,
                    TimeoutError: ConnectTimeout,
                    OSError: ConnectError,
                }
                with map_exceptions(exc_map):
                    sock = _happy_eyeballs_connect(host, port, timeout=timeout, local_address=local_address)
                    if socket_options:
                        for opt in socket_options:
                            sock.setsockopt(*opt)
                return SyncStream(sock)

        if hasattr(transport, "_pool") and hasattr(transport._pool, "_network_backend"):
            transport._pool._network_backend = _HappyEyeballsBackend()
    except Exception:
        pass
    return transport


def _shared_ssl_context() -> ssl.SSLContext:
    """复用单份已加载系统根证书的 SSLContext，避免频繁探测引发 OpenSSL C 堆膨胀。"""
    return shared_ssl_context()


_NET_BASE_CACHE_LOCK = threading.Lock()
_NET_BASE_CACHE_TS: float = 0.0
_NET_BASE_CACHE_VAL: Optional[dict[str, Any]] = None
_NET_BASE_CACHE_TTL_SEC: float = 2.0


def mask_user_path(path: Path | str) -> str:
    """将本机用户目录路径脱敏为 %APPDATA% / %USERPROFILE%，便于安全导出与分享。"""
    s = str(path)
    appdata = os.environ.get("APPDATA")
    home = str(Path.home())
    if appdata and s.lower().startswith(appdata.lower()):
        return "%APPDATA%" + s[len(appdata):]
    if home and s.lower().startswith(home.lower()):
        return "%USERPROFILE%" + s[len(home):]
    return s


def parse_proxy_scheme_host_port(proxy_server: str) -> tuple[str, Optional[str], Optional[int]]:
    """解析代理字符串，提取协议（http / socks5）、主机与端口；多协议串优先 HTTP/HTTPS 通道。"""
    raw = (proxy_server or "").strip()
    if not raw:
        return "http", None, None

    parts = [p.strip() for p in raw.split(";") if p.strip()]
    chosen = parts[0]
    if len(parts) > 1:
        for pref in ("https=", "http="):
            matched = next((p for p in parts if p.lower().startswith(pref)), None)
            if matched:
                chosen = matched
                break

    scheme = "http"
    item = chosen
    if "=" in item:
        proto_prefix, item = item.split("=", 1)
        p_low = proto_prefix.strip().lower()
        if p_low.startswith("socks"):
            scheme = "socks5"

    low_item = item.lower()
    if low_item.startswith(("socks5h://", "socks5://", "socks4://", "socks://")):
        scheme = "socks5"
        item = item.split("://", 1)[1]
    elif low_item.startswith(("http://", "https://")):
        item = item.split("://", 1)[1]

    item = item.strip()
    if "@" in item:
        item = item.rsplit("@", 1)[1].strip()
    item = item.rstrip("/")
    if not item:
        return scheme, None, None
    # 区分 [::1]:7890、裸 IPv6 (::1 / 2001:db8::8080) 与 host:port
    if item.startswith("["):
        if "]:" in item:
            host_part, port_str = item.rsplit("]:", 1)
            host_clean = host_part[1:].strip()
            try:
                p_num = int(port_str.strip())
                if 1 <= p_num <= 65535:
                    return scheme, (host_clean or None), p_num
            except ValueError:
                pass
            return scheme, (host_clean or None), None
        return scheme, (item.strip("[]") or None), None
    if item.count(":") > 1:
        # 裸 IPv6 地址（不含方括号与端口）
        return scheme, item, None
    if ":" not in item:
        return scheme, (item or None), None
    host, port_str = item.rsplit(":", 1)
    host_clean = host.strip()
    try:
        p_num = int(port_str.strip())
        if 1 <= p_num <= 65535:
            return scheme, (host_clean or None), p_num
        return scheme, (host_clean or None), None
    except ValueError:
        return scheme, (item or None), None


def parse_proxy_host_port(proxy_server: str) -> tuple[Optional[str], Optional[int]]:
    """解析 '127.0.0.1:7890' 或 'http://127.0.0.1:7890' 或 'http=127.0.0.1:7890;...'。"""
    _, host, port = parse_proxy_scheme_host_port(proxy_server)
    return host, port


def split_proxy_override(override_str: str) -> list[str]:
    return [tok.strip() for tok in (override_str or "").split(";") if tok.strip()]


def _normalize_override_host(raw: str) -> str:
    """规范化 ProxyOverride 条目或待匹配主机名（剥离协议前缀、端口与 IPv6 方括号）。"""
    s = str(raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    if "/" in s:
        # 保留 CIDR（如 10.0.0.0/8 或 fe80::/10），其它 URL 路径截断
        head, tail = s.split("/", 1)
        if not tail.isdigit():
            s = head
    if s.startswith("["):
        end = s.find("]")
        if end > 1:
            return s[1:end]
        return s.strip("[]")
    # 剥离单冒号主机端口（如 example.com:443），但保留 IPv6 地址（多个冒号）
    if s.count(":") == 1:
        h_part, p_part = s.rsplit(":", 1)
        if p_part.isdigit() or p_part == "*":
            s = h_part
    return s.strip()


def _compile_safe_glob(pattern: str) -> Optional[re.Pattern[str]]:
    """把含 * / ? 的规则编译为安全字面正则（不会把 [::1] 等方括号误当字符类）。"""
    parts: list[str] = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    try:
        return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)
    except re.error:
        return None


class OverrideMatcher:
    """借鉴 Mihomo 倒序域名 Trie + CIDR 索引的高性能 WinINet ProxyOverride 匹配器。"""

    def __init__(self, override_patterns: list[str]) -> None:
        self.has_local = False
        self.local_raw: str = "<local>"
        self.exact: dict[str, str] = {}
        self.suffix_trie: dict[str, Any] = {}
        self.cidr_nets: list[tuple[Any, str]] = []
        self.globs: list[tuple[re.Pattern[str], str]] = []

        for raw_pat in override_patterns or []:
            raw_s = str(raw_pat or "").strip()
            if not raw_s:
                continue
            low = raw_s.lower()
            if low == "<local>":
                self.has_local = True
                self.local_raw = raw_pat
                continue
            norm = _normalize_override_host(low)
            if not norm:
                continue
            # 1. IPv4 / IPv6 CIDR（如 10.0.0.0/8、192.168.0.0/16、fe80::/10）
            if "/" in norm and "*" not in norm and "?" not in norm:
                try:
                    net = ipaddress.ip_network(norm, strict=False)
                    self.cidr_nets.append((net, raw_pat))
                    continue
                except ValueError:
                    pass
            # 2. 纯后缀通配（*.example.com 或 .example.com）写入倒序标签 Trie
            if (norm.startswith("*.") or norm.startswith(".")) and "*" not in norm.lstrip("*.") and "?" not in norm:
                bare = norm.lstrip("*.").strip(".")
                if bare:
                    node = self.suffix_trie
                    for lbl in reversed(bare.split(".")):
                        node = node.setdefault(lbl, {})
                    node.setdefault("$pat", raw_pat)
                    continue
            # 3. 其它通配规则（如 10.* / *steampowered* / *）
            if "*" in norm or "?" in norm:
                rx = _compile_safe_glob(norm)
                if rx is not None:
                    self.globs.append((rx, raw_pat))
                continue
            # 4. 精确域名 / IP 字面量（含 [::1] 归一化为 ::1）
            try:
                ip_norm = str(ipaddress.ip_address(norm))
                self.exact.setdefault(ip_norm, raw_pat)
            except ValueError:
                self.exact.setdefault(norm, raw_pat)

    def match(self, host: str) -> tuple[bool, Optional[str]]:
        h = _normalize_override_host(host)
        if not h:
            return False, None
        # <local> 仅匹配无点号且非 IPv6（不含冒号）的内网短主机名
        if self.has_local and "." not in h and ":" not in h:
            return True, self.local_raw
        # 1. 精确匹配（O(1)）
        ip_obj = None
        if h in self.exact:
            return True, self.exact[h]
        try:
            ip_obj = ipaddress.ip_address(h)
            canon_ip = str(ip_obj)
            if canon_ip in self.exact:
                return True, self.exact[canon_ip]
        except ValueError:
            ip_obj = None
        # 2. CIDR 匹配（仅对合法 IP）
        if ip_obj is not None and self.cidr_nets:
            for net, raw_pat in self.cidr_nets:
                if ip_obj.version == net.version and ip_obj in net:
                    return True, raw_pat
        # 3. 倒序域名标签 Trie 后缀匹配（O(labels)，*.foo.com 严格匹配子域，不误匹配 bare foo.com，与 WinINet 一致）
        if ip_obj is None and self.suffix_trie and "." in h:
            labels = h.strip(".").split(".")
            node = self.suffix_trie
            # 至少保留 1 个子域前缀标签，因此从最右遍历到 index 1
            for idx in range(len(labels) - 1, 0, -1):
                lbl = labels[idx]
                node = node.get(lbl)
                if node is None:
                    break
                if "$pat" in node:
                    return True, node["$pat"]
        # 4. 兜底通配正则
        for rx, raw_pat in self.globs:
            if rx.match(h):
                return True, raw_pat
        return False, None


def match_proxy_override(host: str, override_patterns: list[str]) -> tuple[bool, Optional[str]]:
    """模拟 Windows WinINet ProxyOverride 匹配规则（支持倒序后缀 Trie、IPv4/IPv6 CIDR、[ipv6] 与安全 <local>）。"""
    return OverrideMatcher(override_patterns).match(host)


def read_wininet_registry() -> dict[str, Any]:
    """第 1 层：只读读取 WinINet 注册表代理设置（含 AutoConfigURL / AutoDetect）。"""
    if winreg is None:
        return {
            "supported": False,
            "proxy_enable": 0,
            "proxy_server": "",
            "proxy_override": "",
            "auto_config_url": "",
            "auto_detect": 0,
        }
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WININET_REG_PATH, 0, winreg.KEY_READ) as key:
            def _get(name: str, default: Any) -> Any:
                try:
                    val, _ = winreg.QueryValueEx(key, name)
                    return val
                except FileNotFoundError:
                    return default

            auto_detect_val = int(_get("AutoDetect", 0) or 0)
            # Windows 10/11 真正的「自动检测设置(WPAD)」开关保存在 Connections\DefaultConnectionSettings 的 flags 位 0x08
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    rf"{WININET_REG_PATH}\Connections",
                    0,
                    winreg.KEY_READ,
                ) as conn_key:
                    dcs_blob, _ = winreg.QueryValueEx(conn_key, "DefaultConnectionSettings")
                    if isinstance(dcs_blob, (bytes, bytearray)) and len(dcs_blob) >= 12:
                        flags = int.from_bytes(dcs_blob[8:12], "little")
                        auto_detect_val = 1 if (flags & 0x08) else 0
            except OSError:
                pass

            return {
                "supported": True,
                "proxy_enable": 1 if int(_get("ProxyEnable", 0) or 0) != 0 else 0,
                "proxy_server": str(_get("ProxyServer", "") or ""),
                "proxy_override": str(_get("ProxyOverride", "") or ""),
                "auto_config_url": str(_get("AutoConfigURL", "") or ""),
                "auto_detect": auto_detect_val,
            }
    except OSError as exc:
        return {
            "supported": False,
            "error": str(exc),
            "proxy_enable": 0,
            "proxy_server": "",
            "proxy_override": "",
            "auto_config_url": "",
            "auto_detect": 0,
        }


def check_tcp_listen(host: str, port: int, timeout_sec: float = 0.6) -> bool:
    if not host or isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return False
    low_host = host.strip().lower().strip("[]")
    if low_host in ("127.0.0.1", "localhost", "::1"):
        listening = win32_net.get_listening_tcp_ports()
        if listening is not None and port not in listening:
            return False
    try:
        with socket.create_connection((host, port), timeout=timeout_sec):
            return True
    except (OSError, OverflowError, ValueError):
        return False


def sniff_local_proxy_protocol(host: str, port: int, timeout_sec: float = 0.08) -> Optional[str]:
    """轻量非破坏性主动协议握手嗅探（借鉴 Proxy-Checker / RFC 1928），区分 mixed / http / socks5 / non_proxy。

    返回:
    - "mixed": 同时响应 SOCKS5 握手与 HTTP CONNECT 代理协议
    - "http": 仅响应 HTTP 代理协议
    - "socks5": 仅响应 SOCKS5 协议
    - "non_proxy": TCP 连通但实为普通 Web/数据库等非代理服务
    - None: TCP 不可达或握手超时未回包
    """
    is_socks5 = False
    is_http = False
    connected_any = False

    # 1. SOCKS5 握手探测 (RFC 1928: VER=5, NMETHODS=1, METHOD=NO_AUTH)
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as s:
            connected_any = True
            s.settimeout(timeout_sec)
            s.sendall(b"\x05\x01\x00")
            rep = s.recv(16)
            if len(rep) >= 2 and rep[0] == 0x05 and rep[1] in (0x00, 0x02, 0xFF):
                is_socks5 = True
    except OSError:
        pass

    # 2. HTTP 代理探测（向 127.0.0.1:0 发 CONNECT 不会连出任何外网，合法 HTTP 代理会返回 400/403/407/502/503，普通 Web 服务端返回 501/405 HTML）
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as s:
            connected_any = True
            s.settimeout(timeout_sec)
            s.sendall(b"CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\nConnection: close\r\n\r\n")
            rep = s.recv(512)
            if rep.startswith(b"HTTP/1.") or rep.startswith(b"HTTP/2"):
                head_txt = rep.decode("latin-1", errors="ignore")
                first_line = head_txt.splitlines()[0] if head_txt else ""
                m_code = re.search(r"\s(\d{3})\b", first_line)
                code = int(m_code.group(1)) if m_code else 0
                low_head = head_txt.lower()
                has_proxy_hdr = ("proxy-authenticate:" in low_head) or ("proxy-agent:" in low_head)
                is_html_origin = ("<html" in low_head or "<!doctype html" in low_head) and not has_proxy_hdr
                if has_proxy_hdr or code in (200, 400, 403, 407, 502, 503):
                    if not (code == 400 and is_html_origin):
                        is_http = True
    except OSError:
        pass

    if is_socks5 and is_http:
        return "mixed"
    if is_socks5:
        return "socks5"
    if is_http:
        return "http"
    return "non_proxy" if connected_any else None


def discover_local_proxy_ports(
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    exclude_port: Optional[int] = None,
) -> list[dict[str, Any]]:
    """毫秒级只读发现本机 127.0.0.1 存活代理端口（单次 GetExtendedTcpTable 取 PID + 主动协议握手嗅探防误报）。"""
    candidates = [(p, hint) for p, hint in COMMON_LOCAL_PROXY_PORTS if p != exclude_port]
    if not candidates:
        return []

    if tcp_checker is check_tcp_listen:
        port_pids = win32_net.get_listening_tcp_ports_with_pid()
        if port_pids is not None:
            active_cands = [(p, hint, port_pids[p]) for p, hint in candidates if p in port_pids]
            if not active_cands:
                return []
            raw_procs = win32_net.get_process_table() or []
            proc_table = {int(pid): str(name) for pid, name in raw_procs}
            known_proc_low = {p.lower() for p in COMMON_PROXY_PROCESSES}

            def _sniff_one(item: tuple[int, str, int]) -> Optional[dict[str, Any]]:
                port_num, hint, pid = item
                proc_name = proc_table.get(pid, "")
                sniffed = sniff_local_proxy_protocol("127.0.0.1", port_num, timeout_sec=0.07)
                if sniffed == "non_proxy" and proc_name.lower() not in known_proc_low:
                    return None
                if sniffed is None:
                    if proc_name.lower() not in known_proc_low:
                        return None
                    proto = "socks5" if port_num in SOCKS_ONLY_PROXY_PORTS else "http"
                    mixed = False
                elif sniffed == "mixed":
                    proto = "http"
                    mixed = True
                elif sniffed == "socks5":
                    proto = "socks5"
                    mixed = False
                else:
                    proto = "http"
                    mixed = False
                return {
                    "port": port_num,
                    "hint": f"{proc_name} ({hint})" if proc_name else hint,
                    "protocol": proto,
                    "sniffed_protocol": sniffed or proto,
                    "mixed": mixed,
                    "process": proc_name,
                    "pid": pid,
                    "address": f"127.0.0.1:{port_num}",
                }

            found_fast: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=min(6, len(active_cands))) as pool:
                for res in pool.map(_sniff_one, active_cands):
                    if res is not None:
                        found_fast.append(res)
            return found_fast

    def _probe(item: tuple[int, str]) -> Optional[dict[str, Any]]:
        port_num, hint = item
        try:
            alive = (
                check_tcp_listen("127.0.0.1", port_num, timeout_sec=0.12)
                if tcp_checker is check_tcp_listen
                else bool(tcp_checker("127.0.0.1", port_num))
            )
        except Exception:
            alive = False
        if alive:
            proto = "socks5" if port_num in SOCKS_ONLY_PROXY_PORTS else "http"
            return {"port": port_num, "hint": hint, "protocol": proto, "address": f"127.0.0.1:{port_num}"}
        return None

    found: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as pool:
        for res in pool.map(_probe, candidates):
            if res is not None:
                found.append(res)
    return found


def compute_health_score(report: dict[str, Any]) -> dict[str, Any]:
    """根据五层体检报告计算 0~100 综合健康分、等级与 4 维分项得分。"""
    issues = list(report.get("issues") or [])
    endpoints = list(report.get("endpoints") or [])
    codes = {str(i.get("code") or "") for i in issues}

    sys_score = 100
    route_score = 100
    link_score = 100
    env_score = 100

    has_port_mismatch = "PROXY_PORT_MISMATCH" in codes
    for iss in issues:
        code = str(iss.get("code") or "")
        sev = str(iss.get("severity") or "warning")
        if code in ("NETWORK_UNREACHABLE_ALL",):
            sys_score -= 60
            link_score -= 60
        elif code == "CAPTIVE_PORTAL_DETECTED":
            sys_score -= 50
            link_score -= 40
        elif code == "PROXY_PORT_MISMATCH":
            sys_score -= 40
        elif code in ("ORPHAN_PROXY", "EMPTY_PROXY_SERVER"):
            if not has_port_mismatch:
                sys_score -= 45
        elif code == "ORPHAN_PAC":
            sys_score -= 45
        elif code in ("ORPHAN_WINHTTP",):
            sys_score -= 22
        elif code in ("MULTI_GATEWAY_CONFLICT", "IPV6_BLACKHOLE_RISK", "MTU_BLACKHOLE_RISK", "WPAD_AUTO_DETECT_ON", "PAC_CONFIGURED"):
            sys_score -= 12
        elif code == "UDP_QUIC_BLOCKED":
            link_score -= 14
        elif code in ("TUN_AND_SYSPROXY_BOTH_ACTIVE", "WATT_TOOLKIT_CONFLICT"):
            sys_score -= 15
            route_score -= 10
        elif code in ("DANGEROUS_BYPASS",):
            route_score -= 38
        elif code in ("CLIENT_RUNTIME_MODE_MISMATCH",):
            route_score -= 30
        elif code in ("MISSING_BYPASS", "CLIENT_CONFIG_DRIFT"):
            route_score -= 14
        elif code.startswith("ROUTE_MISMATCH_"):
            route_score -= 15 if sev == "critical" else 8
        elif code in ("PROXY_NODE_UNREACHABLE",):
            link_score -= 42
        elif code in ("ENDPOINT_UNSTABLE",):
            link_score -= 18
        elif code in ("DEAD_ENV_PROXY",):
            env_score -= 38
        elif code in ("DEAD_DEV_TOOL_PROXY", "CA_ENV_CONFLICT", "STALE_FAKE_IP_DNS", "HOSTS_OVERRIDE_CONFLICT"):
            env_score -= 18
        elif code in ("ENTERPRISE_CA_CONFLICT", "DEV_ENV_PROXY_CONFLICT", "DEV_ENV_MIRROR_CERT_CONFLICT"):
            env_score -= 12
        elif code in ("VPN_TUNNEL_SPLIT_CONFLICT", "UWP_LOOPBACK_BLOCKED"):
            sys_score -= 10
            route_score -= 10
        elif code == "WINDOWS_FIREWALL_BLOCK_RISK":
            sys_score -= 22
            link_score -= 15

    if endpoints:
        ok_cnt = 0
        slow_cnt = 0
        congested_cnt = 0
        for ep in endpoints:
            prim = (
                ep.get("proxy")
                if (ep.get("effective_route") == "proxy" and ep.get("proxy") is not None)
                else ep.get("direct")
            ) or {}
            if prim.get("ok"):
                ok_cnt += 1
                st = prim.get("stability")
                if st == "congested":
                    congested_cnt += 1
                elif st in ("slow", "flaky"):
                    slow_cnt += 1
        fail_ratio = (len(endpoints) - ok_cnt) / max(1, len(endpoints))
        link_score -= int(round(fail_ratio * 45))
        link_score -= congested_cnt * 10 + slow_cnt * 4

    sys_score = max(0, min(100, sys_score))
    route_score = max(0, min(100, route_score))
    link_score = max(0, min(100, link_score))
    env_score = max(0, min(100, env_score))

    overall = int(round(sys_score * 0.30 + route_score * 0.25 + link_score * 0.30 + env_score * 0.15))
    if any(i.get("severity") == "critical" for i in issues):
        overall = min(overall, 62)
    elif not issues and link_score >= 92 and overall < 95:
        overall = max(overall, 95)
    if "NETWORK_UNREACHABLE_ALL" in codes:
        overall = min(overall, 20)
    overall = max(0, min(100, overall))

    if overall >= 92:
        grade, verdict = "S", "网络通道极佳，分流精准且低延迟"
    elif overall >= 80:
        grade, verdict = "A", "整体顺畅，仅有少量可优化细节"
    elif overall >= 65:
        grade, verdict = "B", "基本可用，存在绕路、漂移或线路波动"
    elif overall >= 45:
        grade, verdict = "C", "存在明显阻断或死端口，建议立即一键修复"
    else:
        grade, verdict = "D", "高危断网风险，请按主根因优先处理"

    return {
        "score": overall,
        "grade": grade,
        "verdict": verdict,
        "dimensions": {
            "system_stack": sys_score,
            "routing_accuracy": route_score,
            "link_quality": link_score,
            "dev_env": env_score,
        },
    }


def parse_winhttp_output(text: str) -> dict[str, Any]:
    """解析 `netsh winhttp show proxy` 输出。"""
    lower = text.lower()
    if "direct access" in lower or "直接访问" in text:
        return {"enabled": False, "proxy_server": "", "bypass_list": ""}
    m_srv = re.search(r"(?:Proxy Server\(s\)|代理服务器)\s*:\s*(.+)", text)
    m_byp = re.search(r"(?:Bypass List|绕过列表)\s*:\s*(.+)", text)
    server = m_srv.group(1).strip() if m_srv else ""
    bypass = m_byp.group(1).strip() if m_byp else ""
    return {
        "enabled": bool(server and "(none)" not in server.lower() and "无" not in server),
        "proxy_server": server,
        "bypass_list": bypass,
    }


def inspect_winhttp_proxy(tcp_checker: Callable[[str, int], bool] = check_tcp_listen) -> dict[str, Any]:
    """第 2 层：检查 Windows WinHTTP 服务级代理（优先 WinHttpGetDefaultProxyConfiguration <1ms）。"""
    native = win32_net.get_winhttp_proxy()
    if native is not None:
        orphan = False
        if native["enabled"]:
            h, p = parse_proxy_host_port(native["proxy_server"])
            if h and p and not tcp_checker(h, p):
                orphan = True
        return {**native, "orphan": orphan, "ok": True}
    try:
        res = run_hidden_subprocess(["netsh", "winhttp", "show", "proxy"], timeout=3.0)
        parsed = parse_winhttp_output(decode_subprocess_bytes(res.stdout))
        orphan = False
        if parsed["enabled"]:
            h, p = parse_proxy_host_port(parsed["proxy_server"])
            if h and p and not tcp_checker(h, p):
                orphan = True
        return {**parsed, "orphan": orphan, "ok": res.returncode == 0}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"enabled": False, "proxy_server": "", "bypass_list": "", "orphan": False, "error": str(exc)}


def _read_system_env_vars(target_keys: Iterable[str]) -> dict[str, str]:
    """只读读取 HKLM 系统级环境变量（免管理员权限），区分用户级/系统级/当前进程来源。"""
    if winreg is None:
        return {}
    wanted_upper = {str(k).upper() for k in target_keys}
    found: dict[str, str] = {}
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            0,
            winreg.KEY_READ,
        ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                except OSError:
                    break
                up = str(name).upper()
                if up in wanted_upper and str(val or "").strip() and up not in found:
                    found[up] = str(val).strip()
    except OSError:
        pass
    return found


def inspect_env_proxies(tcp_checker: Callable[[str, int], bool] = check_tcp_listen) -> dict[str, Any]:
    """第 3 层：检查终端与开发工具依赖的环境变量代理（区分 HKCU 用户级 / HKLM 系统级 / 当前进程环境）。"""
    keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
    found: dict[str, str] = {}
    sources: dict[str, str] = {}

    if winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_REG_PATH, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        idx += 1
                    except OSError:
                        break
                    up = str(name).upper()
                    if up in keys and str(val or "").strip() and up not in found:
                        found[up] = str(val).strip()
                        sources[up] = "hkcu"
        except OSError:
            pass

    sys_env = _read_system_env_vars(keys)
    for k, v in sys_env.items():
        if k not in found:
            found[k] = v
            sources[k] = "hklm"

    for k in keys:
        if k not in found:
            val = os.environ.get(k) or os.environ.get(k.lower())
            if val:
                found[k] = val
                sources[k] = "process"

    cred_re = re.compile(r"((?:https?|socks5h?)://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)
    dead_vars: list[str] = []
    hkcu_dead_vars: list[str] = []
    system_dead_vars: list[str] = []
    process_dead_vars: list[str] = []
    safe_vars: dict[str, str] = {}
    for k, raw_val in found.items():
        safe_val = cred_re.sub(r"\1***:***@", str(raw_val))
        safe_vars[k] = safe_val
        if k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            h, p = parse_proxy_host_port(raw_val)
            if h and p and not tcp_checker(h, p):
                label = f"{k}={safe_val}"
                dead_vars.append(label)
                src = sources.get(k, "process")
                if src == "hkcu":
                    hkcu_dead_vars.append(label)
                elif src == "hklm":
                    system_dead_vars.append(label)
                else:
                    process_dead_vars.append(label)

    return {
        "vars": safe_vars,
        "sources": sources,
        "dead_vars": dead_vars,
        "hkcu_dead_vars": hkcu_dead_vars,
        "system_dead_vars": system_dead_vars,
        "process_dead_vars": process_dead_vars,
    }


def _read_global_git_proxies_fast() -> Optional[dict[str, str]]:
    """纯 Python 解析 ~/.gitconfig 与 XDG git/config 中的 [http]/[https] proxy，无 [include] 时免拉起 git 子进程（~0.3ms）。"""
    candidates = [Path.home() / ".gitconfig"]
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        candidates.append(Path(xdg) / "git" / "config")
    else:
        candidates.append(Path.home() / ".config" / "git" / "config")
    existing = [p for p in candidates if p.exists() and p.is_file()]
    if not existing:
        return {}
    result: dict[str, str] = {}
    for cfg_path in existing:
        section = ""
        try:
            text = cfg_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                sec_body = line[1:-1].strip().lower()
                if sec_body.startswith("include"):
                    return None  # 存在 include/includeIf 时安全回退 git 命令解析
                section = sec_body
                continue
            if section in ("http", "https") and "=" in line:
                k, v = line.split("=", 1)
                if k.strip().lower() == "proxy":
                    val = v.strip().strip('"').strip("'")
                    if val:
                        result[f"{section}.proxy"] = val
    return result


def inspect_dev_tool_proxies(
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    git_reader: Optional[Callable[[str], str]] = None,
    npmrc_path: Optional[Path] = None,
) -> dict[str, Any]:
    """只读检查 Git 全局代理 (.gitconfig) 与 npm (.npmrc) 是否残留死端口。"""
    git_bulk: dict[str, str] = {}
    if git_reader is None:
        fast_git = _read_global_git_proxies_fast()
        if fast_git is not None:
            git_bulk = fast_git
        else:
            try:
                res = run_hidden_subprocess(
                    ["git", "config", "--global", "--get-regexp", r"^(http|https)\.proxy$"],
                    timeout=2.0,
                )
                if res.returncode == 0:
                    for line in decode_subprocess_bytes(res.stdout).splitlines():
                        parts = line.strip().split(None, 1)
                        if len(parts) == 2:
                            git_bulk[parts[0].lower()] = parts[1].strip()
            except (OSError, subprocess.SubprocessError):
                pass

    def _default_git_get(key: str) -> str:
        return git_bulk.get(key.lower(), "")

    reader = git_reader or _default_git_get
    entries: list[dict[str, Any]] = []
    dead_entries: list[str] = []

    for gkey in ("http.proxy", "https.proxy"):
        raw_val = reader(gkey).strip()
        if not raw_val:
            continue
        safe_val = _CRED_MASK_RE.sub(r"\1***:***@", raw_val)
        h, p = parse_proxy_host_port(raw_val)
        alive = bool(not (h and p) or tcp_checker(h, p))
        entries.append({"tool": "git", "key": gkey, "value": safe_val, "alive": alive, "unset_cmd": f"git config --global --unset {gkey}"})
        if not alive:
            dead_entries.append(f"git {gkey}={safe_val}")

    target_npmrc = npmrc_path if npmrc_path is not None else (Path.home() / ".npmrc")
    if target_npmrc.exists():
        try:
            for line in target_npmrc.read_text(encoding="utf-8", errors="ignore").splitlines():
                clean = line.strip()
                if not clean or clean.startswith(("#", ";")) or "=" not in clean:
                    continue
                k, v = [x.strip() for x in clean.split("=", 1)]
                v = v.strip().strip('"').strip("'")
                if k.lower() in ("proxy", "https-proxy") and v and v.lower() != "null":
                    safe_val = _CRED_MASK_RE.sub(r"\1***:***@", v)
                    h, p = parse_proxy_host_port(v)
                    alive = bool(not (h and p) or tcp_checker(h, p))
                    entries.append({"tool": "npm", "key": k, "value": safe_val, "alive": alive, "unset_cmd": f"npm config delete {k}"})
                    if not alive:
                        dead_entries.append(f"npm {k}={safe_val}")
        except OSError:
            pass

    return {"entries": entries, "dead_entries": dead_entries}


def fetch_pac_text(auto_config_url: str, timeout_sec: float = 1.5, max_bytes: int = 131072) -> str:
    """只读流式拉取激活 PAC 脚本文本（上限 128KB，仅允许 http/https，绝不执行脚本）。"""
    try:
        parsed = urlparse(auto_config_url.strip())
        _ = parsed.port
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        return ""
    try:
        with httpx.Client(
            timeout=timeout_sec,
            trust_env=False,
            follow_redirects=False,
            verify=_shared_ssl_context(),
        ) as client:
            with client.stream("GET", auto_config_url.strip(), headers={"User-Agent": "NetCompass/2.0"}) as resp:
                if resp.status_code != 200:
                    return ""
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    need = max_bytes - len(buf)
                    if need <= 0:
                        break
                    buf.extend(chunk[:need])
                    if len(buf) >= max_bytes:
                        break
                return buf.decode("utf-8", errors="replace")
    except Exception:
        return ""


def fetch_pac_preview(auto_config_url: str, timeout_sec: float = 1.5) -> list[str]:
    """只读拉取激活 PAC 脚本的前 15 行非空规则供排查预览（仅允许 http/https）。"""
    raw = fetch_pac_text(auto_config_url, timeout_sec=timeout_sec)[:2048]
    if not raw:
        return []
    return [ln.strip()[:120] for ln in raw.splitlines() if ln.strip()][:15]


def evaluate_pac_script_for_hosts(pac_text: str, hosts: list[str]) -> dict[str, str]:
    """无 eval 风险的受限静态 PAC 规则匹配器：预估各域名命中 DIRECT / PROXY / SOCKS。"""
    text = (pac_text or "")[:131072]
    if not text.strip() or not hosts:
        return {}

    # 提取形如 "domain" 或 "*.domain" 与对应 return "DIRECT" / "PROXY ..." 的局部上下文
    token_re = re.compile(
        r"""(?:shExpMatch|dnsDomainIs|localHostOrDomainIs)\s*\([^,]+,\s*['"]([^'"]+)['"]\s*\)"""
        r"""|host\s*===?\s*['"]([^'"]+)['"]""",
        re.IGNORECASE,
    )
    return_re = re.compile(r"""return\s+['"](DIRECT|PROXY[^'"]*|SOCKS5?[^'"]*)['"]""", re.IGNORECASE)

    rules: list[tuple[str, str]] = []
    lines = text.splitlines()
    for idx, ln in enumerate(lines):
        matches = list(token_re.finditer(ln))
        if not matches:
            continue
        window = "\n".join(lines[idx : min(idx + 4, len(lines))])
        m_ret = return_re.search(window)
        if not m_ret:
            continue
        action = m_ret.group(1).strip().upper()
        route = "direct" if action.startswith("DIRECT") else "proxy"
        for m_tok in matches:
            pattern = (m_tok.group(1) or m_tok.group(2) or "").strip().lower()
            if pattern:
                rules.append((pattern, route))

    default_route = "unknown"
    all_returns = return_re.findall(text)
    if all_returns:
        last_act = all_returns[-1].strip().upper()
        default_route = "direct" if last_act.startswith("DIRECT") else "proxy"

    result: dict[str, str] = {}
    for host in hosts:
        h = (host or "").strip().lower()
        if not h:
            continue
        matched = default_route
        for pat, r_val in rules:
            clean_pat = pat.lstrip(".")
            if fnmatch.fnmatch(h, pat) or h == clean_pat or h.endswith("." + clean_pat):
                matched = r_val
                break
        result[host] = matched
    return result


def inspect_ca_env_conflicts(
    env_vars: Optional[dict[str, str]] = None,
    path_exists: Callable[[str], bool] = os.path.exists,
) -> dict[str, Any]:
    """第 2b 层：检查命令行 TLS/CA 证书环境变量是否指向已删除或失效的证书文件（标注 HKCU/HKLM/进程来源）。"""
    target_keys = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE")
    merged: dict[str, str] = {}
    sources: dict[str, str] = {}
    if env_vars is not None:
        for k, v in env_vars.items():
            if k.upper() in target_keys and str(v or "").strip():
                merged[k.upper()] = str(v).strip()
                sources[k.upper()] = "hkcu"
    else:
        if winreg is not None:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_REG_PATH, 0, winreg.KEY_READ) as key:
                    idx = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                        except OSError:
                            break
                        up = str(name).upper()
                        if up in target_keys and str(val or "").strip() and up not in merged:
                            merged[up] = str(val).strip()
                            sources[up] = "hkcu"
            except OSError:
                pass
        sys_ca = _read_system_env_vars(target_keys)
        for k, v in sys_ca.items():
            if k not in merged:
                merged[k] = v
                sources[k] = "hklm"
        for k in target_keys:
            if k not in merged:
                pv = (os.environ.get(k) or os.environ.get(k.lower()) or "").strip()
                if pv:
                    merged[k] = pv
                    sources[k] = "process"

    broken: list[dict[str, str]] = []
    valid: list[dict[str, str]] = []
    for k, raw_path in merged.items():
        expanded = os.path.expandvars(raw_path)
        item = {"key": k, "path": mask_user_path(raw_path), "source": sources.get(k, "process")}
        if not path_exists(expanded):
            broken.append(item)
        else:
            valid.append(item)
    return {"checked": len(merged), "broken_ca_vars": broken, "valid_ca_vars": valid}


def _extract_loopback_controller_targets(configs: Optional[list[dict[str, Any]]] = None) -> list[tuple[str, str]]:
    """从已知本地客户端配置及同级内核配置提取回环 external-controller 地址与本地内存 secret（绝不外传或回显）。"""
    targets: list[tuple[str, str]] = []
    seen_paths: set[str] = set()
    raw_items = configs if configs is not None else detect_known_client_configs()
    for item in raw_items:
        p = item.get("path")
        if not isinstance(p, Path) or not p.exists():
            continue
        kind = item.get("kind", "")
        if kind in ("clash_verge_yaml", "mihomo_party_yaml", "clash_core_yaml", "clash_nyanpasu_yaml"):
            cand_files = [p]
            # Clash Verge Rev / Clash Nyanpasu / Clash Party 的 external-controller 与 secret 往往位于同级运行时配置
            for sibling in ("clash-verge.yaml", "clash-config.yaml", "mihomo.yaml", "config.yaml"):
                sp = p.parent / sibling
                if sp.exists():
                    cand_files.append(sp)
            for cf in cand_files:
                key = str(cf).lower()
                if key in seen_paths:
                    continue
                seen_paths.add(key)
                try:
                    txt = cf.read_text(encoding="utf-8", errors="replace")
                    parsed: Any = yaml.safe_load(txt) if yaml else None
                    if isinstance(parsed, dict):
                        ec = str(parsed.get("external-controller") or "").strip()
                        sec = str(parsed.get("secret") or "").strip()
                        if ec:
                            targets.append((ec, sec))
                except Exception:
                    pass
    return targets


def _normalize_loopback_ctrl_url(raw_addr: str) -> Optional[str]:
    addr = (raw_addr or "").strip()
    if not addr:
        return None
    if addr.startswith(":"):
        addr = f"127.0.0.1{addr}"
    if not addr.lower().startswith(("http://", "https://")):
        addr = f"http://{addr}"
    try:
        parsed = urlparse(addr)
        port = parsed.port
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::"):
        return None
    if not port or not (1024 <= int(port) <= 65535):
        return None
    safe_host = "127.0.0.1" if host == "0.0.0.0" else ("[::1]" if host in ("::1", "::") else host)
    return f"{parsed.scheme.lower()}://{safe_host}:{port}"


def inspect_mihomo_runtime(
    configs: Optional[list[dict[str, Any]]] = None,
    active_clients: Optional[list[str]] = None,
    http_get: Optional[Callable[[str, dict[str, str]], tuple[int, dict[str, Any]]]] = None,
    allow_named_pipe: Optional[bool] = None,
) -> dict[str, Any]:
    """第 4c 层：只读查询本机 Clash/Mihomo 内核实时内存模式（优先 Win32 命名管道 IPC，其次严格回环 HTTP，secret 绝不外泄）。"""
    use_pipe = (http_get is None and configs is None) if allow_named_pipe is None else bool(allow_named_pipe and http_get is None)
    if use_pipe:
        try:
            from kernel_bridge import list_active_mihomo_pipes, named_pipe_http_request

            for pipe in list_active_mihomo_pipes():
                try:
                    code, payload = named_pipe_http_request(pipe, "GET", "/configs", timeout_sec=0.9)
                    if code == 200 and isinstance(payload, dict) and (
                        "mode" in payload or "mixed-port" in payload or "port" in payload or "tun" in payload
                    ):
                        tun_obj = payload.get("tun") if isinstance(payload.get("tun"), dict) else {}
                        return {
                            "found": True,
                            "transport": "named_pipe",
                            "controller": pipe,
                            "mode": str(payload.get("mode") or "").lower(),
                            "tun_enable": bool(tun_obj.get("enable", False)),
                            "mixed_port": payload.get("mixed-port") or payload.get("port"),
                            "auth_required": False,
                        }
                    if code == 401:
                        return {
                            "found": True,
                            "transport": "named_pipe",
                            "controller": pipe,
                            "mode": "",
                            "tun_enable": False,
                            "auth_required": True,
                        }
                except Exception:
                    continue
        except Exception:
            pass

    candidates: list[tuple[str, str]] = []
    seen_urls: set[str] = set()
    for ec, sec in _extract_loopback_controller_targets(configs):
        base = _normalize_loopback_ctrl_url(ec)
        if base and base not in seen_urls:
            seen_urls.add(base)
            candidates.append((base, sec))

    if active_clients and any(
        any(k in c.lower() for k in ("clash", "mihomo", "flclash", "cutecloud"))
        for c in active_clients
    ):
        for fallback in ("http://127.0.0.1:9097", "http://127.0.0.1:9090"):
            if fallback not in seen_urls:
                seen_urls.add(fallback)
                candidates.append((fallback, ""))

    if not candidates:
        return {"found": False}

    def _default_get(url: str, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
        with httpx.Client(timeout=0.9, trust_env=False, follow_redirects=False, verify=_shared_ssl_context()) as client:
            r = client.get(url, headers=headers)
            data = r.json() if r.status_code == 200 else {}
            return r.status_code, data if isinstance(data, dict) else {}

    getter = http_get or _default_get
    for base, secret in candidates:
        if http_get is None:
            bp = urlparse(base)
            if bp.hostname and bp.port and not check_tcp_listen(bp.hostname, int(bp.port), timeout_sec=0.18):
                continue
        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
        try:
            code, payload = getter(f"{base}/configs", headers)
            if code == 200 and isinstance(payload, dict) and (
                "mode" in payload or "mixed-port" in payload or "port" in payload or "tun" in payload
            ):
                tun_obj = payload.get("tun") if isinstance(payload.get("tun"), dict) else {}
                disp = base.replace("http://", "").replace("https://", "")
                return {
                    "found": True,
                    "controller": disp,
                    "mode": str(payload.get("mode") or "").lower(),
                    "tun_enable": bool(tun_obj.get("enable", False)),
                    "mixed_port": payload.get("mixed-port") or payload.get("port"),
                    "auth_required": False,
                }
            if code == 401:
                return {
                    "found": True,
                    "controller": base.replace("http://", "").replace("https://", ""),
                    "mode": "",
                    "tun_enable": False,
                    "auth_required": True,
                }
        except Exception:
            continue
    return {"found": False}


def inspect_uwp_loopback(runner: Optional[Callable[[], str]] = None) -> dict[str, Any]:
    """只读检查 Windows UWP/Microsoft Store 应用回环豁免状态（免管理员权限）。"""
    try:
        if runner is not None:
            raw = runner()
        else:
            proc = run_hidden_subprocess(
                ["CheckNetIsolation.exe", "LoopbackExempt", "-s"],
                timeout=3.0,
            )
            raw = decode_subprocess_bytes(proc.stdout)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "checked": True, "exempt_count": 0, "exempt_apps": [], "error": str(exc)}
    return parse_checknetisolation_output(raw)


def inspect_process_routing(
    process_name: str,
    proxy_port: Optional[int] = None,
    runner: Optional[Callable[[str], str]] = None,
) -> dict[str, Any]:
    """只读追踪指定进程当前活跃 TCP 连接：核实是否真正命中本地代理端口或直接出网（免管理员）。"""
    clean = Path((process_name or "").strip()).stem
    if not clean or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", clean):
        raise ValueError("请输入合法的进程名称（如 chrome、git、python、steam）")

    conns: list[dict[str, Any]] = []
    used_native = False
    if runner is None:
        procs = win32_net.get_process_table()
        if procs is not None:
            low_clean = clean.lower()
            matched_pids = {pid for pid, name in procs if name.lower().removesuffix(".exe") == low_clean}
            native_conns = win32_net.get_tcp_connections_for_pids(matched_pids)
            if native_conns is not None:
                conns = [c for c in native_conns if str(c.get("State", "")) in ("Established", "SynSent", "Listen")]
                used_native = True

    if not used_native:
        ps_script = (
            "$p = Get-Process -Name $env:WND_PROC -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id; "
            "if (-not $p) { '[]'; exit 0 }; "
            "$c = Get-NetTCPConnection -OwningProcess $p -ErrorAction SilentlyContinue | "
            "Where-Object { $_.State -in 'Established','SynSent','Listen' } | "
            "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State; "
            "$c | ConvertTo-Json -Compress"
        )
        try:
            if runner is not None:
                raw = runner(clean)
            else:
                env = safe_env_copy({"WND_PROC": clean})
                res = run_hidden_subprocess(
                    ["powershell", "-NoProfile", "-Command", ps_script],
                    timeout=4.0,
                    env=env,
                )
                raw = decode_subprocess_bytes(res.stdout).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "process": clean, "error": str(exc), "via_proxy_count": 0, "direct_remote_count": 0}

        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    conns = [parsed]
                elif isinstance(parsed, list):
                    conns = [x for x in parsed if isinstance(x, dict)]
            except json.JSONDecodeError:
                conns = []

    via_proxy = 0
    direct_remote = 0
    loopback_conns = 0
    active_conns = 0
    remote_samples: list[str] = []
    loopbacks = {"127.0.0.1", "::1", "localhost"}
    for row in conns:
        raw_state = row.get("State")
        state_str = str(raw_state if raw_state is not None else "").strip().lower()
        # PowerShell ConvertTo-Json 会把 NetTCPConnection.State 序列化为整数枚举（2=Listen）或字符串 "Listen"
        if state_str in ("listen", "2"):
            continue
        raddr = str(row.get("RemoteAddress") or "").strip()
        rport = row.get("RemotePort")
        if not raddr or raddr in ("0.0.0.0", "::"):
            continue
        active_conns += 1
        if raddr in loopbacks:
            if proxy_port and int(rport or 0) == int(proxy_port):
                via_proxy += 1
            else:
                loopback_conns += 1
        else:
            direct_remote += 1
            ep = f"{raddr}:{rport}"
            if ep not in remote_samples and len(remote_samples) < 8:
                remote_samples.append(ep)

    if via_proxy > 0 and direct_remote == 0:
        verdict = f"进程 {clean} 当前已完整通过本地代理端口 {proxy_port} 转发"
    elif via_proxy > 0 and direct_remote > 0:
        verdict = f"进程 {clean} 同时存在本地代理（{via_proxy} 条）与直连外部 IP（{direct_remote} 条）"
    elif direct_remote > 0:
        verdict = f"进程 {clean} 全部 {direct_remote} 条连接均直接外连，未经过本地代理端口（可能不支持系统代理或已被规则直连）"
    elif loopback_conns > 0:
        verdict = f"进程 {clean} 当前仅有 {loopback_conns} 条本机回环内部连接，未检测到直连外部 IP"
    else:
        verdict = f"未检测到 {clean} 当前有活跃外部连接（可能未启动或正处于空闲状态）"

    return {
        "ok": True,
        "process": clean,
        "proxy_port": proxy_port,
        "total_connections": active_conns,
        "via_proxy_count": via_proxy,
        "direct_remote_count": direct_remote,
        "remote_samples": remote_samples,
        "verdict": verdict,
    }


def inspect_network_adapters_and_dns(
    runner: Optional[Callable[[], str]] = None,
    *,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Layer 0 只读探测：采集活动网卡、默认网关与本机 DNS 服务器（优先 GetAdaptersAddresses ~8ms）。"""
    global _NET_BASE_CACHE_TS, _NET_BASE_CACHE_VAL
    if runner is None and use_cache:
        with _NET_BASE_CACHE_LOCK:
            if _NET_BASE_CACHE_VAL is not None and (time.monotonic() - _NET_BASE_CACHE_TS) < _NET_BASE_CACHE_TTL_SEC:
                return dict(_NET_BASE_CACHE_VAL)

    if runner is None:
        native_adapters = win32_net.get_adapters_snapshot()
        if native_adapters is not None:
            active_names: list[str] = []
            gateways: list[dict[str, str]] = []
            phys_gateway_aliases: set[str] = set()
            dns_servers: list[str] = []
            has_v6_gw = False
            for a in native_adapters:
                if not a.get("up"):
                    continue
                alias = str(a.get("name") or "").strip()
                desc = str(a.get("description") or "").strip()
                low_all = f"{alias} {desc}".lower()
                is_virtual = any(k in low_all for k in _VIRTUAL_ADAPTER_KW)
                if alias:
                    active_names.append(alias)
                for gw in a.get("gateways_v4") or []:
                    gateways.append({"alias": alias, "next_hop": gw})
                    if alias and not is_virtual:
                        phys_gateway_aliases.add(alias.lower())
                if a.get("gateways_v6"):
                    has_v6_gw = True
                for dns_ip in a.get("dns_servers") or []:
                    if ":" not in dns_ip and dns_ip not in dns_servers:
                        dns_servers.append(dns_ip)
            result_obj = {
                "ok": True,
                "active_interfaces": active_names[:8],
                "default_gateways": gateways[:6],
                "dns_servers": dns_servers[:6],
                "has_ipv6_gateway": has_v6_gw,
                "multi_gateway_conflict": len(phys_gateway_aliases) > 1,
            }
            if use_cache:
                with _NET_BASE_CACHE_LOCK:
                    _NET_BASE_CACHE_TS = time.monotonic()
                    _NET_BASE_CACHE_VAL = dict(result_obj)
            return result_obj

    ps_script = (
        "$ifaces = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | "
        "Select-Object Name,InterfaceDescription,InterfaceIndex; "
        "$routes4 = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "Select-Object InterfaceAlias,NextHop,RouteMetric,InterfaceIndex; "
        "$routes6 = Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | "
        "Select-Object InterfaceAlias,NextHop,RouteMetric; "
        "$dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object InterfaceAlias,ServerAddresses; "
        "@{ ifaces=@($ifaces); routes4=@($routes4); routes6=@($routes6); dns=@($dns) } | ConvertTo-Json -Compress -Depth 4"
    )
    try:
        if runner is not None:
            raw = runner()
        else:
            res = run_hidden_subprocess(
                ["powershell", "-NoProfile", "-Command", ps_script],
                timeout=5.0,
            )
            raw = decode_subprocess_bytes(res.stdout).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "ok": False,
            "active_interfaces": [],
            "default_gateways": [],
            "dns_servers": [],
            "has_ipv6_gateway": False,
            "multi_gateway_conflict": False,
            "error": str(exc),
        }

    data: dict[str, Any] = {}
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = {}

    def _as_dict_list(val: Any) -> list[dict[str, Any]]:
        if isinstance(val, dict):
            return [val]
        if isinstance(val, list):
            # PowerShell `@($null) | ConvertTo-Json` 会序列化为 `[null]`，必须过滤非 dict 元素
            return [x for x in val if isinstance(x, dict)]
        return []

    ifaces = _as_dict_list(data.get("ifaces"))
    routes4 = _as_dict_list(data.get("routes4"))
    routes6 = _as_dict_list(data.get("routes6"))
    dns_rows = _as_dict_list(data.get("dns"))

    active_names = [str(i.get("Name") or "").strip() for i in ifaces if str(i.get("Name") or "").strip()]
    active_low = {a.lower() for a in active_names}
    gateways = []
    phys_gateway_aliases: set[str] = set()
    for r in routes4:
        alias = str(r.get("InterfaceAlias") or "").strip()
        hop = str(r.get("NextHop") or "").strip()
        if not alias and not hop:
            continue
        gateways.append({"alias": alias, "next_hop": hop})
        if alias and (not active_low or alias.lower() in active_low) and not any(k in alias.lower() for k in _VIRTUAL_ADAPTER_KW):
            phys_gateway_aliases.add(alias.lower())

    dns_servers = []
    for row in dns_rows:
        alias = str(row.get("InterfaceAlias") or "").strip()
        if active_low and alias and alias.lower() not in active_low:
            continue
        addrs = row.get("ServerAddresses") or []
        if isinstance(addrs, str):
            addrs = [addrs]
        for a in addrs:
            sa = str(a).strip()
            if sa and sa not in dns_servers:
                dns_servers.append(sa)

    has_v6_gw = any(str(r.get("NextHop") or r.get("InterfaceAlias") or "").strip() for r in routes6)
    result_obj = {
        "ok": True,
        "active_interfaces": active_names[:8],
        "default_gateways": gateways[:6],
        "dns_servers": dns_servers[:6],
        "has_ipv6_gateway": has_v6_gw,
        "multi_gateway_conflict": len(phys_gateway_aliases) > 1,
    }
    if runner is None and use_cache:
        with _NET_BASE_CACHE_LOCK:
            _NET_BASE_CACHE_TS = time.monotonic()
            _NET_BASE_CACHE_VAL = dict(result_obj)
    return result_obj


def _proxy_tun_active_count(tun_info: dict[str, Any]) -> int:
    detected = tun_info.get("detected")
    if isinstance(detected, list) and detected:
        return sum(
            1
            for t in detected
            if isinstance(t, dict)
            and str(t.get("connected")).lower() == "true"
            and is_proxy_tun_adapter_name(str(t.get("name") or ""))
        )
    return int(tun_info.get("active_count", 0) or 0)


def parse_tun_adapters_output(text: str) -> list[dict[str, str]]:
    """从 `netsh interface show interface` 或 `ipconfig` 输出中识别代理虚拟 TUN 网卡（排除 VPN 隧道）。"""
    adapters: list[dict[str, str]] = []
    for line in text.splitlines():
        cleaned = line.strip()
        if not cleaned or not is_proxy_tun_adapter_name(cleaned):
            continue
        low = cleaned.lower()
        connected = ("connected" in low or "已连接" in cleaned) and "disconnected" not in low and "已断开" not in cleaned
        adapters.append({"name": cleaned, "connected": "true" if connected else "false"})
    return adapters


def inspect_tun_adapters() -> dict[str, Any]:
    """第 4a 层：检测是否存在激活状态的代理虚拟 TUN 网卡（优先 Win32 GetAdaptersAddresses，排除 VPN）。"""
    native_adapters = win32_net.get_adapters_snapshot()
    if native_adapters is not None:
        detected: list[dict[str, str]] = []
        for a in native_adapters:
            name = str(a.get("name") or "").strip()
            desc = str(a.get("description") or "").strip()
            combined = f"{name} ({desc})" if desc else name
            if is_proxy_tun_adapter_name(combined):
                detected.append({"name": combined, "connected": "true" if a.get("up") else "false"})
        active = [x for x in detected if x["connected"] == "true"]
        return {"detected": detected, "active_count": len(active)}
    try:
        res = run_hidden_subprocess(["netsh", "interface", "show", "interface"], timeout=3.0)
        adapters = parse_tun_adapters_output(decode_subprocess_bytes(res.stdout))
        active = [a for a in adapters if a["connected"] == "true"]
        return {"detected": adapters, "active_count": len(active)}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"detected": [], "active_count": 0, "error": str(exc)}


def inspect_hosts_file(
    tracked_hosts: list[str],
    hosts_path: Path = HOSTS_FILE_PATH,
) -> dict[str, Any]:
    """第 4b 层：O(L) 只读审计系统 hosts 文件是否残留目标应用相关的域名劫持条目。"""
    if not hosts_path.exists():
        return {"found": False, "conflicts": [], "total_active_lines": 0}
    try:
        lines = hosts_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        return {"found": True, "conflicts": [], "total_active_lines": 0, "error": str(exc)}

    tracked_lower = {h.lower().rstrip(".") for h in tracked_hosts if h}
    # 预计算全部目标域名的父级后缀集合，将每行判断从 O(T) 降至 O(域名层级 <= 4) 哈希查表
    tracked_ancestors: set[str] = set()
    for th in tracked_lower:
        dot = th.find(".")
        while dot != -1:
            tracked_ancestors.add(th[dot + 1 :])
            dot = th.find(".", dot + 1)

    active_lines = 0
    conflicts: list[dict[str, str]] = []
    for line in lines:
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        active_lines += 1
        ip = parts[0]
        for domain in parts[1:]:
            d_low = domain.lower().rstrip(".")
            if "." not in d_low:
                continue
            matched = (d_low in tracked_lower) or (d_low in tracked_ancestors)
            if not matched:
                dot = d_low.find(".")
                while dot != -1:
                    if d_low[dot + 1 :] in tracked_lower:
                        matched = True
                        break
                    dot = d_low.find(".", dot + 1)
            if matched:
                conflicts.append({"ip": ip, "domain": domain})
    return {"found": True, "total_active_lines": active_lines, "conflicts": conflicts}


def check_running_processes(names: list[str] = COMMON_PROXY_PROCESSES) -> dict[str, bool]:
    status = {n: False for n in names}
    native_procs = win32_net.get_process_table()
    if native_procs is not None:
        running_set = {exe.lower() for _, exe in native_procs}
        for n in names:
            if n.lower() in running_set:
                status[n] = True
        return status
    try:
        res = run_hidden_subprocess(["tasklist", "/FO", "CSV", "/NH"], timeout=3.0)
        lower_out = decode_subprocess_bytes(res.stdout).lower()
        for n in names:
            if f'"{n.lower()}"' in lower_out:
                status[n] = True
    except (OSError, subprocess.SubprocessError):
        pass
    return status


def list_all_running_process_names() -> list[str]:
    """只读返回当前系统全部运行中进程名（去重），供企业 CA/VPN 归因避免遗漏抓包工具与隧道进程。"""
    native_procs = win32_net.get_process_table()
    if native_procs is not None:
        return sorted({exe for _, exe in native_procs if exe})
    try:
        res = run_hidden_subprocess(["tasklist", "/FO", "CSV", "/NH"], timeout=3.0)
        names = {m.group(1) for ln in decode_subprocess_bytes(res.stdout).splitlines() if (m := re.match(r'^"([^"]+)"', ln.strip()))}
        return sorted(names)
    except (OSError, subprocess.SubprocessError):
        return []


def inspect_flutter_clash_config(
    prefs_path: Path,
    required_bypass: list[str],
    forbidden_bypass: list[str],
    client_name: str = "CuteCloud / FlClash",
) -> dict[str, Any]:
    if not prefs_path.exists():
        return {"found": False, "client": client_name, "path": mask_user_path(prefs_path)}
    try:
        data = json.loads(prefs_path.read_text(encoding="utf-8", errors="replace"))
        net_props = None
        if isinstance(data, dict):
            fc = data.get("flutter.config") or data.get("config")
            if isinstance(fc, str):
                fc = json.loads(fc)
            if isinstance(fc, dict):
                net_props = fc.get("networkProps")
            if net_props is None:
                net_props = data.get("flutter.networkProps") or data.get("networkProps")
                if isinstance(net_props, str):
                    net_props = json.loads(net_props)

        bypass_list: list[str] = []
        has_bypass_field = False
        if isinstance(net_props, dict) and isinstance(net_props.get("bypassDomain"), list):
            has_bypass_field = True
            bypass_list = [str(x) for x in net_props["bypassDomain"]]
        ov_health = analyze_override_health(bypass_list, required_bypass, forbidden_bypass)
        missing = ov_health["missing_required"] if has_bypass_field else []
        dangerous = ov_health["dangerous_bypass"] if has_bypass_field else []
        return {
            "found": True,
            "client": client_name,
            "path": mask_user_path(prefs_path),
            "bypass_count": len(bypass_list),
            "missing_required": missing,
            "dangerous_bypass": dangerous,
        }
    except (OSError, json.JSONDecodeError) as exc:
        return {"found": True, "client": client_name, "path": mask_user_path(prefs_path), "error": str(exc)}


def inspect_yaml_proxy_config(
    yaml_path: Path,
    required_bypass: list[str],
    forbidden_bypass: list[str],
    client_name: str,
) -> dict[str, Any]:
    """只读检查 Clash Verge Rev (verge.yaml) 或 Mihomo Party 配置里的系统代理绕过与 TUN 状态。"""
    if not yaml_path.exists():
        return {"found": False, "client": client_name, "path": mask_user_path(yaml_path)}
    try:
        raw = yaml_path.read_text(encoding="utf-8", errors="replace")
        parsed: dict[str, Any] = {}
        if yaml is not None:
            loaded = yaml.safe_load(raw)
            if isinstance(loaded, dict):
                parsed = loaded
        sys_proxy_sec = parsed.get("sysProxy") if isinstance(parsed.get("sysProxy"), dict) else None
        has_bypass_field = (
            "system_proxy_bypass" in parsed
            or "bypass" in parsed
            or (sys_proxy_sec is not None and "bypass" in sys_proxy_sec)
        )
        if "system_proxy_bypass" in parsed:
            bypass_raw = parsed.get("system_proxy_bypass")
        elif sys_proxy_sec is not None and "bypass" in sys_proxy_sec:
            bypass_raw = sys_proxy_sec.get("bypass")
        else:
            bypass_raw = parsed.get("bypass") or ""
        if isinstance(bypass_raw, list):
            bypass_list = [str(x) for x in bypass_raw]
        else:
            bypass_list = split_proxy_override(str(bypass_raw or ""))
        ov_health = analyze_override_health(bypass_list, required_bypass, forbidden_bypass)
        missing = ov_health["missing_required"] if has_bypass_field else []
        dangerous = ov_health["dangerous_bypass"] if has_bypass_field else []
        tun_section = parsed.get("tun")
        tun_sub_enable = bool(tun_section.get("enable", False)) if isinstance(tun_section, dict) else False
        sys_proxy_enabled = bool(
            parsed.get("enable_system_proxy")
            or (sys_proxy_sec.get("enable", False) if sys_proxy_sec is not None else False)
        )
        return {
            "found": True,
            "client": client_name,
            "path": mask_user_path(yaml_path),
            "tun_enabled": bool(parsed.get("enable_tun_mode") or tun_sub_enable),
            "system_proxy_enabled": sys_proxy_enabled,
            "bypass_count": len(bypass_list),
            "missing_required": missing,
            "dangerous_bypass": dangerous,
        }
    except Exception as exc:
        return {"found": True, "client": client_name, "path": mask_user_path(yaml_path), "error": str(exc)}


def inspect_v2rayn_config(
    json_path: Path,
    required_bypass: list[str],
    forbidden_bypass: list[str],
    client_name: str = "v2rayN",
) -> dict[str, Any]:
    if not json_path.exists():
        return {"found": False, "client": client_name, "path": mask_user_path(json_path)}
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict):
            return {"found": True, "client": client_name, "path": mask_user_path(json_path), "error": "配置 JSON 顶层非对象"}
        sys_proxy_item = data.get("systemProxyItem") if isinstance(data.get("systemProxyItem"), dict) else None
        sys_proxy_type = data.get("sysProxyType")
        if sys_proxy_type is None and sys_proxy_item is not None:
            sys_proxy_type = sys_proxy_item.get("sysProxyType")
        has_exc = ("systemProxyExceptions" in data) or (sys_proxy_item is not None and "systemProxyExceptions" in sys_proxy_item)
        if "systemProxyExceptions" in data:
            exceptions = str(data.get("systemProxyExceptions") or "")
        elif sys_proxy_item is not None and "systemProxyExceptions" in sys_proxy_item:
            exceptions = str(sys_proxy_item.get("systemProxyExceptions") or "")
        else:
            exceptions = ""
        bypass_list = [x.strip() for x in exceptions.replace(",", ";").split(";") if x.strip()]
        ov_health = analyze_override_health(bypass_list, required_bypass, forbidden_bypass)
        missing = ov_health["missing_required"] if has_exc else []
        dangerous = ov_health["dangerous_bypass"] if has_exc else []
        return {
            "found": True,
            "client": client_name,
            "path": mask_user_path(json_path),
            "sys_proxy_type": sys_proxy_type,
            "bypass_count": len(bypass_list),
            "missing_required": missing,
            "dangerous_bypass": dangerous,
        }
    except (OSError, json.JSONDecodeError) as exc:
        return {"found": True, "client": client_name, "path": mask_user_path(json_path), "error": str(exc)}


def inspect_all_client_configs(
    required_bypass: list[str],
    forbidden_bypass: list[str],
    active_processes: Optional[list[str]] = None,
    detected_configs: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    results = []
    items = detected_configs if detected_configs is not None else detect_known_client_configs(active_processes=active_processes)
    for item in items:
        kind = item["kind"]
        if kind == "flutter_shared_prefs":
            results.append(
                inspect_flutter_clash_config(item["path"], required_bypass, forbidden_bypass, item["client"])
            )
        elif kind in ("clash_verge_yaml", "mihomo_party_yaml", "clash_core_yaml", "clash_nyanpasu_yaml"):
            results.append(
                inspect_yaml_proxy_config(item["path"], required_bypass, forbidden_bypass, item["client"])
            )
        elif kind == "v2rayn_json":
            results.append(
                inspect_v2rayn_config(item["path"], required_bypass, forbidden_bypass, item["client"])
            )
    return results


def _classify_probe_error(exc: Exception) -> str:
    """细化网络探测异常原因（区分 TLS 证书/时间偏差、缺少 socksio、DNS/连接失败）。"""
    parts: list[str] = []
    cur: Optional[BaseException] = exc
    for _ in range(5):
        if cur is None:
            break
        parts.append(f"{type(cur).__name__} {cur}")
        if isinstance(cur, ssl.SSLError):
            return "TLS/证书异常（可能系统时间偏差、代理中间人证书或节点 TLS 阻断）"
        cur = cur.__cause__ or cur.__context__
    joined = " ".join(parts).lower()
    if "socksio" in joined:
        return "缺少 socksio 依赖，请安装 httpx[socks] 以支持 SOCKS5 代理探测"
    if any(k in joined for k in ("ssl", "certificate", "cert", "tls")):
        return "TLS/证书异常（可能系统时间偏差或节点 TLS 握手失败）"
    if any(k in joined for k in ("getaddrinfo", "name or service not known", "nodename nor servname")):
        return "DNS 解析失败"
    if any(k in joined for k in ("connection refused", "积极拒绝", "refused")):
        return "端口/连接被拒绝"
    return type(exc).__name__


def _http_probe_once(
    url: str,
    proxy_url: Optional[str],
    timeout_sec: float = 2.6,
    read_body: bool = False,
    *,
    connect_timeout_sec: Optional[float] = None,
    client: Optional[httpx.Client] = None,
    force_close: bool = False,
) -> dict[str, Any]:
    start = time.perf_counter()
    c_to = connect_timeout_sec if connect_timeout_sec is not None else min(timeout_sec, 2.2)
    timeout_cfg = httpx.Timeout(connect=c_to, read=timeout_sec, write=timeout_sec, pool=timeout_sec)
    headers = {"User-Agent": "NetCompass/2.0"}
    if force_close:
        headers["Connection"] = "close"
    try:
        if client is not None:
            with client.stream("GET", url, headers=headers, timeout=timeout_cfg) as resp:
                status_code = resp.status_code
                snippet = ""
                if read_body and status_code == 200:
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= 8192:
                            break
                    snippet = b"".join(chunks).decode("utf-8", errors="ignore").strip()[:160]
        else:
            kwargs: dict[str, Any] = {
                "timeout": timeout_cfg,
                "trust_env": False,
                "follow_redirects": False,
                "verify": _shared_ssl_context(),
            }
            if proxy_url:
                kwargs["proxy"] = proxy_url
            with httpx.Client(**kwargs) as local_client:
                with local_client.stream("GET", url, headers=headers) as resp:
                    status_code = resp.status_code
                    snippet = ""
                    if read_body and status_code == 200:
                        chunks = []
                        total = 0
                        for chunk in resp.iter_bytes():
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= 8192:
                                break
                        snippet = b"".join(chunks).decode("utf-8", errors="ignore").strip()[:160]
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
        if status_code == 407:
            return {
                "ok": False,
                "status_code": 407,
                "latency_ms": elapsed_ms,
                "snippet": "",
                "error": "代理需要身份认证 (HTTP 407)",
            }
        return {
            "ok": status_code < 500,
            "status_code": status_code,
            "latency_ms": elapsed_ms,
            "snippet": snippet,
            "error": None,
        }
    except httpx.TimeoutException:
        return {
            "ok": False,
            "status_code": None,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 1),
            "snippet": "",
            "error": "超时",
        }
    except (httpx.RequestError, ImportError, RuntimeError, OSError) as exc:
        return {
            "ok": False,
            "status_code": None,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 1),
            "snippet": "",
            "error": _classify_probe_error(exc),
        }


def classify_ip_anomalies(ips: list[str]) -> dict[str, Any]:
    """检测 IP 列表是否落入 Clash Fake-IP (198.18.0.0/15) 或本机回环劫持。"""
    fake_ip = any(ip.startswith("198.18.") or ip.startswith("198.19.") for ip in ips)
    loopback = any(ip.startswith("127.") or ip == "::1" for ip in ips)
    has_ipv6 = any(":" in ip for ip in ips)
    return {"fake_ip": fake_ip, "loopback": loopback, "has_ipv6": has_ipv6}


def resolve_dns(host: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        all_ips = sorted({str(info[4][0]) for info in infos})
        ips = all_ips[:4]
        flags = classify_ip_anomalies(all_ips)
        return {
            "ok": True,
            "ips": ips,
            "all_ips": all_ips,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 1),
            **flags,
        }
    except OSError as exc:
        return {"ok": False, "ips": [], "all_ips": [], "fake_ip": False, "loopback": False, "has_ipv6": False, "error": str(exc)}


def query_doh_alidns(host: str, timeout_sec: float = 2.5) -> dict[str, Any]:
    """查询阿里公共 DoH (223.5.5.5) 对照结果（复用持久连接池消除重复 TLS 握手）。"""
    try:
        client = _get_doh_client()
        resp = client.get(
            "https://dns.alidns.com/resolve",
            params={"name": host, "type": "A"},
            headers={"Accept": "application/dns-json"},
            timeout=timeout_sec,
        )
        if resp.status_code != 200:
            return {"ok": False, "ips": [], "error": f"HTTP {resp.status_code}"}
        data = resp.json()
        ips = sorted(
            {
                str(ans.get("data"))
                for ans in data.get("Answer", [])
                if ans.get("type") == 1 and ans.get("data")
            }
        )[:4]
        return {"ok": True, "ips": ips}
    except Exception as exc:
        return {"ok": False, "ips": [], "error": type(exc).__name__}


def compare_dns_with_doh(local_dns: dict[str, Any], doh_dns: dict[str, Any]) -> dict[str, Any]:
    """对比本地 DNS 与公共 DoH 返回 IP，识别明显不一致或 Fake-IP。"""
    if not local_dns.get("ok") or not doh_dns.get("ok"):
        return {"checked": False, "mismatch": False}
    local_v4 = {ip for ip in local_dns.get("ips", []) if ":" not in ip}
    doh_v4 = set(doh_dns.get("ips", []))
    if not local_v4 or not doh_v4:
        return {"checked": True, "mismatch": False, "doh_ips": list(doh_v4)}
    overlap = bool(local_v4 & doh_v4)
    # 同一网段前两段相同（CDN 就近调度）视为正常，不同网段且为 Fake-IP/回环或完全跨段才提示差异
    same_prefix = any(a.split(".")[:2] == b.split(".")[:2] for a in local_v4 for b in doh_v4)
    mismatch = (not overlap and not same_prefix) or bool(local_dns.get("fake_ip") or local_dns.get("loopback"))
    return {"checked": True, "mismatch": mismatch, "doh_ips": sorted(doh_v4)}


def detect_captive_portal(timeout_sec: float = 1.6) -> dict[str, Any]:
    """借鉴 Tailscale netcheck 的轻量直连认证门户检测（识别校园网/酒店 Wi-Fi 强制登录重定向或劫持页）。"""
    if httpx is None:
        return {"checked": False, "detected": False}
    canary_url = "http://www.msftconnecttest.com/connecttest.txt"
    try:
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=timeout_sec) as c:
            resp = c.get(canary_url, headers={"User-Agent": "Microsoft NCSI"})
            code = int(resp.status_code)
            if code == 200:
                body = (resp.text or "")[:1024]
                if "Microsoft Connect Test" in body:
                    return {"checked": True, "detected": False, "status_code": 200}
                low = body.lower()
                if any(tok in low for tok in ("<html", "<script", "window.location", "portal", "login", "auth")):
                    return {
                        "checked": True,
                        "detected": True,
                        "status_code": 200,
                        "portal_host": "",
                        "reason": "直连连通性测试被替换为网页认证/登录页面",
                    }
                return {"checked": True, "detected": False, "status_code": 200}
            if code in (301, 302, 303, 307, 308):
                loc = str(resp.headers.get("location") or "").strip()
                loc_host = ""
                try:
                    loc_host = (urlparse(loc).hostname or "").strip()
                except ValueError:
                    loc_host = ""
                if loc_host and loc_host.lower() not in ("www.msftconnecttest.com", "msftconnecttest.com"):
                    return {
                        "checked": True,
                        "detected": True,
                        "status_code": code,
                        "portal_host": loc_host,
                        "reason": f"直连请求被强制 30x 重定向至认证门户 ({loc_host})",
                    }
            return {"checked": True, "detected": False, "status_code": code}
    except Exception:
        return {"checked": False, "detected": False}


def _is_deterministic_probe_error(sample: dict[str, Any]) -> bool:
    """判断探测失败是否属于确定性错误（无需在多轮采集中白白重复等待超时）。"""
    if sample.get("ok"):
        return False
    if sample.get("status_code") == 407:
        return True
    err = str(sample.get("error") or "")
    return any(
        tok in err
        for tok in (
            "代理端口拒绝连接",
            "目标拒绝连接",
            "代理需账号密码认证",
            "DNS 解析失败",
            "socksio",
        )
    )


def summarize_probe_samples(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """汇总多次或单次探测结果，计算 RFC 3550 连续差均值抖动、P95、丢包率与稳定性分级。"""
    attempts = len(samples)
    ok_samples = [s for s in samples if s.get("ok")]
    ok_count = len(ok_samples)
    fail_samples = [s for s in samples if not s.get("ok")]
    raw_latencies = [float(s["latency_ms"]) for s in ok_samples if s.get("latency_ms") is not None]
    latencies = sorted(raw_latencies)
    loss_pct = round((attempts - ok_count) / max(1, attempts) * 100.0, 1)
    first = samples[0] if samples else {"ok": False, "latency_ms": None, "error": "未知"}
    last_error = (fail_samples[-1].get("error") if fail_samples else None) or first.get("error")

    if ok_count == 0:
        return {
            **first,
            "ok": False,
            "attempts": attempts,
            "ok_count": 0,
            "rounds": attempts,
            "loss_pct": loss_pct,
            "jitter_ms": None,
            "avg_ms": None,
            "p95_ms": None,
            "stability": "down",
            "last_error": last_error,
        }

    base = ok_samples[0]
    if not latencies:
        stability = "flaky" if ok_count < attempts else "stable"
        return {
            **base,
            "ok": True,
            "attempts": attempts,
            "ok_count": ok_count,
            "rounds": attempts,
            "loss_pct": loss_pct,
            "jitter_ms": None,
            "avg_ms": None,
            "p95_ms": None,
            "stability": stability,
            "last_error": last_error if ok_count < attempts else None,
        }

    avg_ms = round(sum(latencies) / len(latencies), 1)
    # RFC 3550 风格相邻样本绝对差均值（2 样本时等价 |r1-r0|，3+ 样本时真实反映连续抖动而非极差）
    if len(raw_latencies) > 1:
        diffs = [abs(raw_latencies[i] - raw_latencies[i - 1]) for i in range(1, len(raw_latencies))]
        jitter_ms = round(sum(diffs) / len(diffs), 1)
    else:
        jitter_ms = 0.0
    p95_idx = min(len(latencies) - 1, max(0, math.ceil(len(latencies) * 0.95) - 1))
    p95_ms = round(latencies[p95_idx], 1)

    if ok_count < attempts:
        stability = "flaky"
    elif avg_ms >= 4000.0:
        stability = "congested"
    elif avg_ms >= 1800.0:
        stability = "slow"
    else:
        stability = "stable"

    return {
        **base,
        "ok": True,
        "latency_ms": avg_ms if ok_count > 1 else base.get("latency_ms"),
        "attempts": attempts,
        "ok_count": ok_count,
        "rounds": attempts,
        "loss_pct": loss_pct,
        "avg_ms": avg_ms,
        "p95_ms": p95_ms,
        "jitter_ms": jitter_ms,
        "stability": stability,
        "last_error": last_error if ok_count < attempts else None,
    }


def benchmark_endpoint(
    url: str,
    proxy_url: Optional[str],
    prober: Callable[[str, Optional[str]], dict[str, Any]],
    rounds: int = 3,
    cancel_event: Optional[threading.Event] = None,
) -> dict[str, Any]:
    """执行多轮采样（遇确定性拒绝/407/DNS失败立即快败止损），计算平均耗时、RFC 3550 抖动、P95 与丢包率。"""
    samples: list[dict[str, Any]] = []
    for _ in range(max(1, rounds)):
        if cancel_event is not None and cancel_event.is_set():
            break
        s = prober(url, proxy_url)
        samples.append(s)
        if _is_deterministic_probe_error(s):
            break
    return summarize_probe_samples(samples)


def probe_endpoint_with_confirm(
    url: str,
    proxy_url: Optional[str],
    prober: Callable[[str, Optional[str]], dict[str, Any]],
    deep: bool = False,
    allow_confirm: bool = True,
    cancel_event: Optional[threading.Event] = None,
    retry_prober: Optional[Callable[[str, Optional[str]], dict[str, Any]]] = None,
) -> dict[str, Any]:
    """普通模式下对关键通道失败/高延迟自动以独立冷连接复核，确定性错误立即快败。"""
    if deep:
        rounds = 3 if allow_confirm else 1
        return benchmark_endpoint(url, proxy_url, prober, rounds=rounds, cancel_event=cancel_event)
    if cancel_event is not None and cancel_event.is_set():
        return summarize_probe_samples([])
    first = prober(url, proxy_url)
    if _is_deterministic_probe_error(first):
        return summarize_probe_samples([first])
    long_timeout = (not first.get("ok")) and first.get("error") == "超时" and float(first.get("latency_ms") or 0.0) >= 4500.0
    need_confirm = allow_confirm and (not long_timeout) and (
        (not first.get("ok")) or float(first.get("latency_ms") or 0.0) >= 2200.0
    )
    if not need_confirm:
        return summarize_probe_samples([first])
    if cancel_event is not None:
        if cancel_event.wait(0.10):
            return summarize_probe_samples([first])
    else:
        time.sleep(0.10)
    second = (retry_prober or prober)(url, proxy_url)
    return summarize_probe_samples([first, second])


def analyze_override_health(
    override_patterns: list[str],
    required_bypass: list[str],
    forbidden_bypass: list[str],
) -> dict[str, Any]:
    lower_set = {p.lower() for p in override_patterns}
    forbidden_lower = {d.lower() for d in forbidden_bypass}

    dangerous: list[str] = []
    seen_danger: set[str] = set()
    for d in forbidden_bypass:
        dl = d.lower()
        if dl in lower_set and dl not in seen_danger:
            seen_danger.add(dl)
            dangerous.append(d)
    # 捕获宽泛通配符（如 *.com / *steampowered* / *）覆盖禁止绕过的具体海外域名
    concrete_forbidden = [d.lower() for d in forbidden_bypass if "*" not in d]
    for tok in override_patterns:
        tl = tok.lower()
        if tl == "<local>" or tl in seen_danger or "*" not in tl:
            continue
        tok_matcher = OverrideMatcher([tok])
        if any(tok_matcher.match(f)[0] for f in concrete_forbidden):
            seen_danger.add(tl)
            dangerous.append(tok)

    # 预编译一次安全规则 Trie（O(labels) 查找并支持通配符包含关系，如 *.qq.com 覆盖 *.weixin.qq.com）
    safe_patterns = [p for p in override_patterns if p.lower() not in seen_danger]
    safe_matcher = OverrideMatcher(safe_patterns)
    missing: list[str] = []
    for d in required_bypass:
        dl = d.lower()
        if dl in forbidden_lower or dl in lower_set:
            continue
        if "*" not in dl:
            if safe_matcher.match(dl)[0]:
                continue
        elif dl.startswith("*."):
            bare = dl[2:]
            if bare and safe_matcher.match(f"__sub__.{bare}")[0]:
                continue
        missing.append(d)
    return {
        "total_rules": len(override_patterns),
        "missing_required": missing,
        "dangerous_bypass": dangerous,
    }


def iter_diagnostics_events(
    profile_id: Optional[str] = None,
    app_ids: Optional[list[str]] = None,
    app_store: Optional[AppRuleStore] = None,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    winhttp_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    env_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    dev_tool_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    dev_env_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    ca_env_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    pac_fetcher: Optional[Callable[[str], Any]] = None,
    tun_inspector: Callable[[], dict[str, Any]] = inspect_tun_adapters,
    network_base_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    hosts_inspector: Optional[Callable[[list[str]], dict[str, Any]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    process_checker: Callable[[list[str]], dict[str, bool]] = check_running_processes,
    client_configs_inspector: Optional[Callable[[list[str], list[str]], list[dict[str, Any]]]] = None,
    mihomo_runtime_inspector: Optional[Callable[[list[str]], dict[str, Any]]] = None,
    uwp_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    firewall_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    enterprise_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    advanced_probes_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    dns_resolver: Callable[[str], dict[str, Any]] = resolve_dns,
    doh_resolver: Callable[[str], dict[str, Any]] = query_doh_alidns,
    http_prober: Callable[[str, Optional[str]], dict[str, Any]] = _http_probe_once,
    skip_network_probe: bool = False,
    deep: bool = False,
    custom_proxy_port: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """流式生成五层网络与多客户端全链路只读体检事件：(event_name, payload)。"""
    def _cancelled() -> bool:
        return bool(cancel_event and cancel_event.is_set())

    if profile_id:
        profile = load_profile(profile_id)
        required_bypass = list(profile.get("required_bypass_domains", []))
        forbidden_bypass = list(profile.get("forbidden_bypass_patterns", []))
        endpoints = list(profile.get("endpoints", []))
        selected_apps = [{"id": profile["id"], "name": profile["name"]}]
    else:
        store = app_store or AppRuleStore(read_only=True)
        combined = store.get_combined_rules(app_ids=app_ids)
        required_bypass = combined["required_bypass_domains"]
        forbidden_bypass = combined["forbidden_bypass_patterns"]
        endpoints = combined["endpoints"]
        selected_apps = combined["selected_apps"]

    # 单次扫描内对同一 (host, port) 做内存去重，避免死端口在多层被重复探测
    _tcp_memo: dict[tuple[str, int], bool] = {}
    _tcp_memo_lock = threading.Lock()

    def _memo_tcp_checker(h: str, p: int) -> bool:
        key = (str(h or "").strip().lower(), int(p))
        with _tcp_memo_lock:
            if key in _tcp_memo:
                return _tcp_memo[key]
        alive = bool(tcp_checker(h, p))
        with _tcp_memo_lock:
            _tcp_memo[key] = alive
        return alive

    eff_tcp_checker = _memo_tcp_checker

    isolated_mock_mode = bool(skip_network_probe and (winhttp_inspector or env_inspector))
    pre_pool = ThreadPoolExecutor(max_workers=3) if not isolated_mock_mode else None
    try:
        net_base_fut = (
            pre_pool.submit(inspect_network_adapters_and_dns)
            if (pre_pool is not None and network_base_inspector is None)
            else None
        )
        tun_fut = (
            pre_pool.submit(inspect_tun_adapters)
            if (pre_pool is not None and tun_inspector is inspect_tun_adapters)
            else None
        )
        proc_fut = (
            pre_pool.submit(process_checker, COMMON_PROXY_PROCESSES)
            if pre_pool is not None
            else None
        )

        wininet = wininet_reader()
        proxy_enable = 1 if int(wininet.get("proxy_enable", 0) or 0) != 0 else 0
        raw_proxy_server = str(wininet.get("proxy_server", ""))
        proxy_server = _CRED_MASK_RE.sub(r"\1***:***@", raw_proxy_server)
        override_patterns = split_proxy_override(str(wininet.get("proxy_override", "")))
        auto_config_url = str(wininet.get("auto_config_url", "") or "").strip()
        auto_detect = int(wininet.get("auto_detect", 0) or 0)

        proxy_scheme, host, port = parse_proxy_scheme_host_port(raw_proxy_server)
        port_alive = False
        proxy_url: Optional[str] = None
        if host and port:
            port_alive = eff_tcp_checker(host, port)
            if port_alive:
                fmt_host = f"[{host}]" if ":" in host else host
                eff_scheme = "socks5h" if proxy_scheme == "socks5" else proxy_scheme
                proxy_url = f"{eff_scheme}://{fmt_host}:{port}"

        orphan_proxy = bool(proxy_enable == 1 and raw_proxy_server.strip() and not port_alive)
        empty_proxy_server = bool(proxy_enable == 1 and not raw_proxy_server.strip())

        orphan_pac = False
        if auto_config_url:
            try:
                pac_parsed = urlparse(auto_config_url)
                pac_host = (pac_parsed.hostname or "").lower()
                pac_port = pac_parsed.port or (443 if pac_parsed.scheme == "https" else (80 if pac_parsed.scheme == "http" else None))
                if pac_host in ("127.0.0.1", "localhost", "::1") and pac_port:
                    if not eff_tcp_checker(pac_host, pac_port):
                        orphan_pac = True
            except ValueError:
                orphan_pac = False

        custom_proxy_info: Optional[dict[str, Any]] = None
        custom_proxy_url: Optional[str] = None
        if custom_proxy_port is not None:
            if custom_proxy_port < 1024 or custom_proxy_port > 65535:
                raise ValueError("临时对比端口必须在 1024 ~ 65535 之间")
            c_alive = eff_tcp_checker("127.0.0.1", custom_proxy_port)
            c_proto = "socks5h" if custom_proxy_port in SOCKS_ONLY_PROXY_PORTS else "http"
            custom_proxy_info = {"port": custom_proxy_port, "alive": c_alive, "protocol": c_proto}
            if c_alive:
                custom_proxy_url = f"{c_proto}://127.0.0.1:{custom_proxy_port}"

        override_health = analyze_override_health(override_patterns, required_bypass, forbidden_bypass)
        winhttp_info = winhttp_inspector() if winhttp_inspector else inspect_winhttp_proxy(eff_tcp_checker)

        tracked_hosts = [ep["host"] for ep in endpoints if ep.get("host")]
        pac_preview: list[str] = []
        pac_eval: dict[str, str] = {}
        if auto_config_url and not orphan_pac and not skip_network_probe:
            fetcher = pac_fetcher or fetch_pac_text
            fetched = fetcher(auto_config_url)
            pac_raw = "\n".join(fetched) if isinstance(fetched, list) else str(fetched or "")
            if pac_raw:
                pac_preview = [ln.strip()[:120] for ln in pac_raw[:2048].splitlines() if ln.strip()][:15]
                pac_eval = evaluate_pac_script_for_hosts(pac_raw, tracked_hosts)

        if _cancelled():
            return

        wininet_block = {
            "proxy_enable": proxy_enable,
            "proxy_server": proxy_server,
            "proxy_override": ";".join(override_patterns),
            "proxy_scheme": proxy_scheme,
            "proxy_host": host,
            "proxy_port": port,
            "port_alive": port_alive,
            "orphan_proxy": orphan_proxy,
            "auto_config_url": auto_config_url,
            "auto_detect": auto_detect,
            "orphan_pac": orphan_pac,
            "pac_preview": pac_preview,
            "pac_eval": pac_eval,
            "override_health": override_health,
            "override_patterns": override_patterns,
        }
        # 立即推送第一阶段（<50ms），不等待 PowerShell Layer-0 阻塞首包渲染
        yield (
            "wininet_winhttp",
            {
                "selected_apps": selected_apps,
                "endpoint_count": len(endpoints),
                "wininet": wininet_block,
                "winhttp": winhttp_info,
                "custom_proxy": custom_proxy_info,
            },
        )
        if _cancelled():
            return

        env_info = env_inspector() if env_inspector else inspect_env_proxies(eff_tcp_checker)
        dev_tool_info = dev_tool_inspector() if dev_tool_inspector else (
            {"entries": [], "dead_entries": []} if isolated_mock_mode else inspect_dev_tool_proxies(eff_tcp_checker)
        )
        dev_env_audit_info = dev_env_inspector() if dev_env_inspector else (
            {"read_only": True, "auto_write_expanded": False, "dead_proxies": [], "mirror_conflicts": [], "cert_issues": [], "findings": [], "cleanup_commands": [], "rollback_steps": [], "has_issues": False, "summary": ""}
            if (isolated_mock_mode or env_inspector is not None or dev_tool_inspector is not None)
            else audit_dev_environment(tcp_checker=eff_tcp_checker, allow_host_probe=True)
        )
        ca_env_info = ca_env_inspector() if ca_env_inspector else (
            {"checked": 0, "broken_ca_vars": [], "valid_ca_vars": []} if isolated_mock_mode else inspect_ca_env_conflicts()
        )
        yield (
            "env_devtools",
            {
                "env_proxies": env_info,
                "dev_tool_proxies": dev_tool_info,
                "dev_env_audit": dev_env_audit_info,
                "ca_env": ca_env_info,
            },
        )
        if _cancelled():
            return

        network_base = (
            network_base_inspector()
            if network_base_inspector
            else (
                net_base_fut.result()
                if net_base_fut is not None
                else {"ok": False, "active_interfaces": [], "default_gateways": [], "dns_servers": [], "has_ipv6_gateway": False, "multi_gateway_conflict": False}
            )
        )
        tun_info = tun_fut.result() if tun_fut is not None else tun_inspector()
        procs = proc_fut.result() if proc_fut is not None else process_checker(COMMON_PROXY_PROCESSES)
    finally:
        if pre_pool is not None:
            pre_pool.shutdown(wait=False, cancel_futures=True)

    hosts_info = hosts_inspector(tracked_hosts) if hosts_inspector else inspect_hosts_file(tracked_hosts)
    active_clients = [name for name, running in procs.items() if running]
    detected_raw_configs: Optional[list[dict[str, Any]]] = None
    if client_configs_inspector is not None:
        client_configs = client_configs_inspector(required_bypass, forbidden_bypass)
    else:
        detected_raw_configs = detect_known_client_configs(active_processes=active_clients)
        client_configs = inspect_all_client_configs(
            required_bypass,
            forbidden_bypass,
            active_processes=active_clients,
            detected_configs=detected_raw_configs,
        )
    client_adapters_info = inspect_client_adapters(
        active_processes=active_clients,
        detected_configs=client_configs,
        allow_host_probe=(not isolated_mock_mode and client_configs_inspector is None),
    )
    if mihomo_runtime_inspector is not None:
        mihomo_runtime = mihomo_runtime_inspector(active_clients)
    elif isolated_mock_mode or skip_network_probe:
        mihomo_runtime = {"found": False}
    else:
        if detected_raw_configs is None:
            detected_raw_configs = detect_known_client_configs(active_processes=active_clients)
        mihomo_runtime = inspect_mihomo_runtime(
            configs=detected_raw_configs,
            active_clients=active_clients,
            allow_named_pipe=(not isolated_mock_mode),
        )
    uwp_info = uwp_inspector() if uwp_inspector else (
        {"ok": True, "checked": False, "exempt_count": 0, "exempt_apps": []} if (isolated_mock_mode or not deep) else inspect_uwp_loopback()
    )
    firewall_info = firewall_inspector() if firewall_inspector else (
        {"ok": True, "checked": False, "parsed_count": 0, "profiles": {}, "has_blocking_risk": False, "findings": []}
        if (isolated_mock_mode or not deep)
        else inspect_windows_firewall()
    )

    issues: list[dict[str, str]] = []
    if network_base.get("multi_gateway_conflict"):
        gw_names = ", ".join(g.get("alias", "") for g in (network_base.get("default_gateways") or []) if g.get("alias"))
        issues.append(
            {
                "severity": "warning",
                "code": "MULTI_GATEWAY_CONFLICT",
                "title": "检测到多个活动物理默认网关并存",
                "detail": f"涉及网卡: {gw_names}。双网关并发易导致登录校验跳变或间歇卡顿。",
            }
        )
    if auto_detect == 1 and proxy_enable == 0 and not auto_config_url:
        issues.append(
            {
                "severity": "warning",
                "code": "WPAD_AUTO_DETECT_ON",
                "title": "Windows「自动检测代理设置 (WPAD)」长期处于开启状态",
                "detail": "普通家庭或公共网络并无 WPAD 服务，开启该项常导致浏览器首次打开延迟数秒。",
            }
        )
    if orphan_proxy:
        issues.append(
            {
                "severity": "critical",
                "code": "ORPHAN_PROXY",
                "title": f"检测到孤儿 WinINet 系统代理 ({proxy_server})",
                "detail": "ProxyEnable=1 但本地代理端口未监听，将导致浏览器、Steam 等客户端断网。",
            }
        )
    elif empty_proxy_server:
        issues.append(
            {
                "severity": "critical",
                "code": "EMPTY_PROXY_SERVER",
                "title": "系统代理开关已开启但代理地址为空",
                "detail": "ProxyEnable=1 但 ProxyServer 为空字符串，可能造成部分应用连接异常。",
            }
        )
    discovered_proxy_ports = (
        []
        if (isolated_mock_mode and tcp_checker is check_tcp_listen)
        else discover_local_proxy_ports(
            tcp_checker=tcp_checker,
            exclude_port=port if (proxy_enable == 1 and port_alive) else None,
        )
    )
    if (orphan_proxy or empty_proxy_server) and discovered_proxy_ports:
        cand = next((x for x in discovered_proxy_ports if x.get("protocol") != "socks5"), discovered_proxy_ports[0])
        issues.insert(
            0,
            {
                "severity": "critical",
                "code": "PROXY_PORT_MISMATCH",
                "title": f"系统代理端口错配（原 {proxy_server or '空'} 已死，但本机 {cand['address']} 正在运行）",
                "detail": f"检测到 {cand['address']}（{cand['hint']}）正在活跃监听，可一键改指到该存活端口恢复上网，而无需盲目关掉代理。",
                "suggested_port": cand["port"],
            },
        )
    if orphan_pac:
        issues.append(
            {
                "severity": "critical",
                "code": "ORPHAN_PAC",
                "title": f"检测到失效的 PAC 自动代理脚本 ({auto_config_url})",
                "detail": "AutoConfigURL 指向已关闭的本机端口，即使关闭常规代理开关仍会导致网页断网或卡顿。",
            }
        )
    elif auto_config_url:
        issues.append(
            {
                "severity": "warning",
                "code": "PAC_CONFIGURED",
                "title": f"系统启用了 PAC 自动代理脚本 ({auto_config_url[:64]})",
                "detail": "PAC 脚本优先级独立于固定端口开关，排障时请确认该规则与当前代理软件一致。",
            }
        )
    if winhttp_info.get("orphan"):
        issues.append(
            {
                "severity": "critical",
                "code": "ORPHAN_WINHTTP",
                "title": f"检测到孤儿 WinHTTP 服务代理 ({winhttp_info.get('proxy_server')})",
                "detail": "Windows 系统服务或更新通道可能因 WinHTTP 死端口无法联网。",
            }
        )
    if env_info.get("dead_vars"):
        issues.append(
            {
                "severity": "critical",
                "code": "DEAD_ENV_PROXY",
                "title": "发现指向死端口的代理环境变量",
                "detail": f"Git / pip / uv / curl 将直接报错失败: {', '.join(env_info['dead_vars'])}",
            }
        )
    if dev_tool_info.get("dead_entries"):
        issues.append(
            {
                "severity": "warning",
                "code": "DEAD_DEV_TOOL_PROXY",
                "title": f"发现 Git / npm 全局配置残留死代理端口（{len(dev_tool_info['dead_entries'])} 项）",
                "detail": f"即使清理环境变量，Git/npm 仍会优先使用自身配置并报错: {', '.join(dev_tool_info['dead_entries'])}",
            }
        )
    if dev_env_audit_info.get("dead_proxies"):
        dlist = [f"{p.get('tool')} {p.get('key')}={p.get('value')}" for p in dev_env_audit_info["dead_proxies"][:4]]
        cmd_hint = f" 清理建议: {dev_env_audit_info['dead_proxies'][0].get('cleanup_cmd', '')}" if dev_env_audit_info["dead_proxies"] else ""
        issues.append({"severity": "warning", "code": "DEV_ENV_PROXY_CONFLICT",
                       "title": f"发现扩展开发工具残留死代理端口（{len(dev_env_audit_info['dead_proxies'])} 项）",
                       "detail": f"uv/pip/conda/cargo/go/yarn/pnpm/Gradle/Maven 配置失效代理: {', '.join(dlist)}。{cmd_hint}"})
    mc_ci = list(dev_env_audit_info.get("mirror_conflicts") or []) + list(dev_env_audit_info.get("cert_issues") or [])
    if mc_ci:
        titles = "；".join(str(x.get("title") or "") for x in mc_ci[:3])
        issues.append({"severity": "warning", "code": "DEV_ENV_MIRROR_CERT_CONFLICT",
                       "title": f"发现开发工具镜像源或证书配置异常（{len(mc_ci)} 项）",
                       "detail": f"{titles}（只读审计提示，可按建议备份后手动清理）"})
    if ca_env_info.get("broken_ca_vars"):
        broken_names = ", ".join(x["key"] for x in ca_env_info["broken_ca_vars"])
        issues.append(
            {
                "severity": "warning",
                "code": "CA_ENV_CONFLICT",
                "title": f"检测到失效的命令行 TLS/CA 证书环境变量（{broken_names}）",
                "detail": "指向的证书文件已不存在，常导致网页可打开但 Python/Node/Git 报 CERTIFICATE_VERIFY_FAILED。",
            }
        )
    watt_active = any(p in active_clients for p in ("WattToolkit.exe", "Steam++.exe"))
    other_proxy_active = any(p not in ("WattToolkit.exe", "Steam++.exe") for p in active_clients)
    if watt_active and (other_proxy_active or (proxy_enable == 1 and port_alive)):
        issues.append(
            {
                "severity": "warning",
                "code": "WATT_TOOLKIT_CONFLICT",
                "title": "检测到 Watt Toolkit (Steam++) 与其它代理同时运行",
                "detail": "两者同时开启本地反代/Hosts 改写易导致 443 端口冲突或 Steam/GitHub 证书错乱，建议只保留其中一个进行加速。",
            }
        )
    proxy_tun_active_cnt = _proxy_tun_active_count(tun_info)
    if proxy_enable == 1 and port_alive and proxy_tun_active_cnt > 0:
        issues.append(
            {
                "severity": "warning",
                "code": "TUN_AND_SYSPROXY_BOTH_ACTIVE",
                "title": "检测到 System Proxy 与 TUN 虚拟网卡同时开启",
                "detail": "部分游戏/P2P 联机或 DNS 规则可能受双重代理影响，建议二选一。",
            }
        )
    if mihomo_runtime.get("found") and mihomo_runtime.get("mode") in ("global", "direct"):
        has_mixed_expect = any(e.get("expected_route") == "direct" for e in endpoints) and any(
            e.get("expected_route") == "proxy" for e in endpoints
        )
        if has_mixed_expect or mihomo_runtime.get("mode") == "direct":
            rt_mode = mihomo_runtime.get("mode", "")
            issues.append(
                {
                    "severity": "warning",
                    "code": "CLIENT_RUNTIME_MODE_MISMATCH",
                    "title": f"代理客户端内存实际运行模式为「{rt_mode.upper()}」而非规则分流(Rule)",
                    "detail": "这会直接覆盖普通白名单/分流预期，建议在代理软件内切回 Rule（规则模式）后复检。",
                }
            )
    if hosts_info.get("conflicts"):
        domains = sorted({c["domain"] for c in hosts_info["conflicts"]})
        issues.append(
            {
                "severity": "warning",
                "code": "HOSTS_OVERRIDE_CONFLICT",
                "title": f"系统 hosts 文件存在 {len(domains)} 个相关域名映射",
                "detail": f"涉及: {', '.join(domains)}（若曾使用过旧版加速工具请核对是否过期）。",
            }
        )
    if override_health["dangerous_bypass"]:
        issues.append(
            {
                "severity": "critical",
                "code": "DANGEROUS_BYPASS",
                "title": "发现禁止绕过的核心海外域名被加入直连白名单",
                "detail": f"危险条目: {', '.join(override_health['dangerous_bypass'])}",
            }
        )
    if override_health["missing_required"]:
        issues.append(
            {
                "severity": "warning",
                "code": "MISSING_BYPASS",
                "title": f"ProxyOverride 缺失已选 App 所需的 {len(override_health['missing_required'])} 项直连域名",
                "detail": "可能导致地区识别偏移或国内直连域名误走代理。",
            }
        )
    for cfg in client_configs:
        if cfg.get("found") and (cfg.get("missing_required") or cfg.get("dangerous_bypass")):
            miss_n = len(cfg.get("missing_required") or [])
            dang_n = len(cfg.get("dangerous_bypass") or [])
            parts_c: list[str] = []
            if miss_n:
                parts_c.append(f"缺失 {miss_n} 项直连域名")
            if dang_n:
                parts_c.append(f"含 {dang_n} 项误伤绕过")
            issues.append(
                {
                    "severity": "warning",
                    "code": "CLIENT_CONFIG_DRIFT",
                    "title": f"{cfg['client']} 磁盘配置{'且'.join(parts_c)}",
                    "detail": "代理客户端重启或切换代理模式时可能再次覆盖系统 ProxyOverride。",
                }
            )

    yield (
        "proxy_runtime",
        {
            "tun_adapters": tun_info,
            "hosts": hosts_info,
            "clients": {
                "active_processes": active_clients,
                "detected_configs": client_configs,
                "mihomo_runtime": mihomo_runtime,
            },
            "uwp_loopback": uwp_info,
            "issues_so_far": list(issues),
        },
    )

    endpoint_results: list[dict[str, Any]] = []
    captive_info: dict[str, Any] = {}
    if not skip_network_probe and endpoints:
        # 复用单次扫描级联连接池：若当前网卡无 IPv6 网关，直连池直绑 IPv4 避免无谓 IPv6 黑洞超时
        use_pooled_http = http_prober is _http_probe_once
        prefer_ipv4_direct = bool(network_base.get("ok") and not network_base.get("has_ipv6_gateway"))
        direct_client: Optional[httpx.Client] = None
        proxy_client: Optional[httpx.Client] = None
        custom_client: Optional[httpx.Client] = None
        if use_pooled_http:
            pool_limits = httpx.Limits(max_connections=32, max_keepalive_connections=16)
            direct_transport = _build_happy_eyeballs_transport(
                local_address="0.0.0.0" if prefer_ipv4_direct else None,
                limits=pool_limits,
            )
            direct_client = httpx.Client(
                trust_env=False,
                follow_redirects=False,
                transport=direct_transport,
            )
            if proxy_url:
                proxy_client = httpx.Client(
                    trust_env=False,
                    follow_redirects=False,
                    verify=_shared_ssl_context(),
                    proxy=proxy_url,
                    limits=pool_limits,
                )
            if custom_proxy_url:
                custom_client = httpx.Client(
                    trust_env=False,
                    follow_redirects=False,
                    verify=_shared_ssl_context(),
                    proxy=custom_proxy_url,
                    limits=pool_limits,
                )

        # 使用扁平 I/O 线程池替代 4x3 嵌套池，避免被慢直连通道堵死代理探测队列
        flat_workers = min(24, max(8, len(endpoints) * 3))
        flat_pool = ThreadPoolExecutor(max_workers=flat_workers)

        def _make_channel_prober(
            route_client: Optional[httpx.Client],
            read_timeout: float,
            connect_timeout: float,
            need_body: bool,
            force_close: bool,
        ) -> Callable[[str, Optional[str]], dict[str, Any]]:
            if not use_pooled_http:
                return http_prober
            return lambda u, px: _http_probe_once(
                u,
                px,
                timeout_sec=read_timeout,
                read_body=need_body,
                connect_timeout_sec=connect_timeout,
                client=route_client,
                force_close=force_close,
            )

        override_matcher = OverrideMatcher(override_patterns)
        captive_fut = (
            flat_pool.submit(detect_captive_portal, 1.6)
            if (not isolated_mock_mode and not skip_network_probe and use_pooled_http)
            else None
        )

        def _probe_item(ep: dict[str, Any]) -> Optional[dict[str, Any]]:
            if _cancelled():
                return None
            bypassed, matched_rule = override_matcher.match(ep["host"])
            pac_r = pac_eval.get(ep["host"])
            if auto_config_url and pac_r in ("direct", "proxy") and proxy_enable == 0:
                effective_route = pac_r
            elif proxy_enable == 0 or not port_alive:
                effective_route = "tun_or_direct" if proxy_tun_active_cnt > 0 else "direct"
            else:
                effective_route = "direct" if bypassed else "proxy"

            need_body = bool(ep.get("expect_json_contains"))
            expected = ep.get("expected_route", "any")
            is_dir_primary = expected != "proxy"
            dir_connect = (2.4 if deep else 1.9) if is_dir_primary else 1.5
            dir_read = (3.0 if deep else 2.5) if is_dir_primary else 2.0
            px_connect = 2.6 if deep else 2.1
            px_read = 3.2 if deep else 2.6

            dir_prober = _make_channel_prober(direct_client, dir_read, dir_connect, need_body, deep)
            dir_retry_prober = _make_channel_prober(direct_client, dir_read, dir_connect, need_body, True)
            px_prober = _make_channel_prober(proxy_client, px_read, px_connect, need_body, deep)
            px_retry_prober = _make_channel_prober(proxy_client, px_read, px_connect, need_body, True)
            cx_prober = _make_channel_prober(custom_client, px_read, px_connect, need_body, deep)
            cx_retry_prober = _make_channel_prober(custom_client, px_read, px_connect, need_body, True)

            dns_fut = flat_pool.submit(dns_resolver, ep["host"])
            doh_fut = flat_pool.submit(doh_resolver, ep["host"]) if deep else None
            dir_fut = flat_pool.submit(
                probe_endpoint_with_confirm,
                ep["url"],
                None,
                dir_prober,
                deep,
                is_dir_primary,
                cancel_event,
                dir_retry_prober,
            )
            px_fut = (
                flat_pool.submit(
                    probe_endpoint_with_confirm,
                    ep["url"],
                    proxy_url,
                    px_prober,
                    deep,
                    expected == "proxy",
                    cancel_event,
                    px_retry_prober,
                )
                if proxy_url
                else None
            )
            cx_fut = (
                flat_pool.submit(
                    probe_endpoint_with_confirm,
                    ep["url"],
                    custom_proxy_url,
                    cx_prober,
                    deep,
                    expected == "proxy",
                    cancel_event,
                    cx_retry_prober,
                )
                if custom_proxy_url
                else None
            )
            if _cancelled():
                return None
            dns_info = dns_fut.result()
            if doh_fut is not None and not _cancelled():
                dns_info["doh"] = compare_dns_with_doh(dns_info, doh_fut.result())
            direct_res = dir_fut.result()
            proxy_res = px_fut.result() if px_fut is not None else None
            custom_res = cx_fut.result() if cx_fut is not None else None

            if _cancelled():
                return None

            route_matches_expectation = (
                True
                if expected == "any"
                else (effective_route == expected or (effective_route == "tun_or_direct" and expected == "proxy"))
            )

            content_match_ok = None
            expect_token = ep.get("expect_json_contains")
            primary_res = proxy_res if effective_route == "proxy" else direct_res
            if expect_token and primary_res and primary_res.get("ok"):
                content_match_ok = expect_token in primary_res.get("snippet", "")

            return {
                **ep,
                "matched_override": matched_rule,
                "pac_route": pac_r,
                "effective_route": effective_route,
                "route_matches_expectation": route_matches_expectation,
                "dns": dns_info,
                "direct": {k: v for k, v in direct_res.items() if k != "snippet"},
                "proxy": {k: v for k, v in proxy_res.items() if k != "snippet"} if proxy_res else None,
                "custom_proxy": {k: v for k, v in custom_res.items() if k != "snippet"} if custom_res else None,
                "content_match_ok": content_match_ok,
            }

        coord_pool = ThreadPoolExecutor(max_workers=min(12, len(endpoints)))
        try:
            future_to_idx = {coord_pool.submit(_probe_item, ep): idx for idx, ep in enumerate(endpoints)}
            ordered: list[Optional[dict[str, Any]]] = [None] * len(endpoints)
            for fut in as_completed(future_to_idx):
                if _cancelled():
                    break
                idx = future_to_idx[fut]
                try:
                    item_res = fut.result()
                except Exception as exc:
                    ep_fail = endpoints[idx]
                    item_res = {
                        **ep_fail,
                        "matched_override": None,
                        "pac_route": "",
                        "effective_route": "direct",
                        "route_matches_expectation": False,
                        "dns": {"ok": False, "ips": [], "fake_ip": False, "loopback": False, "has_ipv6": False, "error": type(exc).__name__},
                        "direct": {"ok": False, "status_code": None, "latency_ms": 0.0, "error": type(exc).__name__},
                        "proxy": None,
                        "custom_proxy": None,
                        "content_match_ok": None,
                    }
                if item_res is None:
                    continue
                ordered[idx] = item_res
                yield (
                    "endpoint_probe",
                    {
                        "index": idx,
                        "total": len(endpoints),
                        "endpoint": item_res,
                        "custom_proxy": custom_proxy_info,
                    },
                )
            endpoint_results = [r for r in ordered if r is not None]
        finally:
            coord_pool.shutdown(wait=not _cancelled(), cancel_futures=_cancelled())
            flat_pool.shutdown(wait=not _cancelled(), cancel_futures=_cancelled())
            for cli in (direct_client, proxy_client, custom_client):
                if cli is not None:
                    try:
                        cli.close()
                    except Exception:
                        pass

        if _cancelled():
            return

        for r in endpoint_results:
            if not r["route_matches_expectation"] and proxy_enable == 1 and port_alive:
                issues.append(
                    {
                        "severity": "warning",
                        "code": f"ROUTE_MISMATCH_{r['id'].upper()}",
                        "title": f"{r['name']} 路由不符合预期",
                        "detail": f"期望 {r['expected_route']}，当前为 {r['effective_route']}",
                    }
                )
        fake_ip_hosts = [r["host"] for r in endpoint_results if r.get("dns", {}).get("fake_ip")]
        if fake_ip_hosts and proxy_tun_active_cnt == 0:
            issues.append(
                {
                    "severity": "warning",
                    "code": "STALE_FAKE_IP_DNS",
                    "title": f"发现 {len(fake_ip_hosts)} 个域名解析为 Fake-IP (198.18.x.x)",
                    "detail": f"涉及: {', '.join(fake_ip_hosts[:4])}。若当前未开启 TUN，可能是 DNS 缓存残留，建议执行 ipconfig /flushdns 刷新缓存。",
                }
            )
        ipv6_dns_hosts = [r["host"] for r in endpoint_results if r.get("dns", {}).get("has_ipv6")]
        if ipv6_dns_hosts and network_base.get("ok") and not network_base.get("has_ipv6_gateway"):
            issues.append(
                {
                    "severity": "warning",
                    "code": "IPV6_BLACKHOLE_RISK",
                    "title": f"检测到 {len(ipv6_dns_hosts)} 个域名返回了 IPv6 地址，但当前网卡缺少 IPv6 默认网关",
                    "detail": f"涉及: {', '.join(ipv6_dns_hosts[:3])}。这常引发 Windows 等待 IPv6 超时后才回退 IPv4 的 3~5 秒卡顿。",
                }
            )

        if captive_fut is not None and not _cancelled():
            try:
                captive_info = captive_fut.result(timeout=1.8)
            except Exception:
                captive_info = {"checked": False, "detected": False}
            if captive_info.get("detected"):
                network_base["captive_portal"] = captive_info
                issues.append(
                    {
                        "severity": "critical",
                        "code": "CAPTIVE_PORTAL_DETECTED",
                        "title": "检测到校园网 / 公共 Wi-Fi 强制登录门户拦截（Captive Portal）",
                        "detail": str(captive_info.get("reason") or "直连请求被重定向至认证页面") + "。请先在浏览器完成校园网/Wi-Fi 网页登录认证，再使用代理或访问外网。",
                    }
                )

        all_failed = bool(
            endpoint_results
            and all(
                not (r.get("direct") or {}).get("ok") and not ((r.get("proxy") or {}).get("ok"))
                for r in endpoint_results
            )
        )
        has_direct_baseline = any(r.get("expected_route") in ("direct", "any") for r in endpoint_results)
        if all_failed and (has_direct_baseline or (proxy_enable == 1 and port_alive) or orphan_proxy or orphan_pac):
            issues.append(
                {
                    "severity": "critical",
                    "code": "NETWORK_UNREACHABLE_ALL",
                    "title": "全部检测端点均无法连通（疑为本机断网 / DNS 或时间严重异常）",
                    "detail": "直连与代理通道均全灭，请先排查网线/Wi-Fi 物理连接、系统时间是否准确，或本机防火墙拦截。",
                }
            )
        elif not all_failed:
            # 代理通道已开且端口存活，但预期走代理的端点经代理实测不可达 -> 明确上浮为 PROXY_NODE_UNREACHABLE
            proxy_expected_eps = [r for r in endpoint_results if r.get("expected_route") == "proxy"]
            proxy_dead_eps = [
                r
                for r in proxy_expected_eps
                if r.get("effective_route") == "proxy"
                and r.get("proxy") is not None
                and not r["proxy"].get("ok")
            ]
            if proxy_dead_eps and proxy_enable == 1 and port_alive:
                all_proxy_dead = len(proxy_dead_eps) == len(proxy_expected_eps)
                names = "、".join(r.get("name", r.get("host", "")) for r in proxy_dead_eps[:4])
                issues.append(
                    {
                        "severity": "critical" if all_proxy_dead else "warning",
                        "code": "PROXY_NODE_UNREACHABLE",
                        "title": (
                            f"代理上游节点不可用（{len(proxy_dead_eps)}/{len(proxy_expected_eps)} 个代理端点无法连通）"
                            if all_proxy_dead
                            else f"部分代理端点经当前节点不可达（{len(proxy_dead_eps)} 项）"
                        ),
                        "detail": f"受影响端点: {names}。本地代理端口存活，但上游出口节点可能失效或被阻断，建议切换节点后复测。",
                    }
                )

            # 检测主通道出现偶发丢包 (flaky) 或严重拥堵 (congested)，避免 overall_status 误报 healthy
            unstable_names: list[str] = []
            for r in endpoint_results:
                primary = (
                    r.get("proxy")
                    if (r.get("effective_route") == "proxy" and r.get("proxy") is not None)
                    else r.get("direct")
                ) or {}
                st = primary.get("stability")
                if st in ("flaky", "congested"):
                    lbl = "偶发丢包" if st == "flaky" else "高延迟拥堵"
                    unstable_names.append(f"{r.get('name', r.get('host', ''))}({lbl})")
            if unstable_names:
                issues.append(
                    {
                        "severity": "warning",
                        "code": "ENDPOINT_UNSTABLE",
                        "title": f"检测到 {len(unstable_names)} 个端点线路波动或高延迟拥堵",
                        "detail": f"涉及: {'、'.join(unstable_names[:4])}。线路存在瞬时丢包或高延迟，建议稍后点击单项复测或切换代理节点。",
                    }
                )

    adapters_snapshot = None if (isolated_mock_mode or network_base_inspector is not None) else win32_net.get_adapters_snapshot()
    enterprise_procs = (
        (list_all_running_process_names() or active_clients)
        if (process_checker is check_running_processes and not isolated_mock_mode)
        else active_clients
    )
    enterprise_info = enterprise_inspector() if enterprise_inspector else analyze_enterprise_network(
        ca_env_info=ca_env_info,
        network_base=network_base,
        tun_info=tun_info,
        active_processes=enterprise_procs,
        proxy_enable=bool(proxy_enable == 1 and port_alive),
        override_patterns=override_patterns,
        captive_info=captive_info,
        adapters=adapters_snapshot,
        uwp_info=uwp_info,
        firewall_info=firewall_info,
        selected_apps=selected_apps,
        winhttp_info=winhttp_info,
        proxy_host=host or "",
    )
    first_dns = next((d for d in (network_base.get("dns_servers") or []) if ":" not in str(d)), None)
    allow_live_adv = bool(deep and not skip_network_probe and not isolated_mock_mode)
    adv_socks = (
        port
        if (
            proxy_enable == 1
            and port_alive
            and port
            and (
                proxy_scheme == "socks5"
                or (allow_live_adv and tcp_checker is check_tcp_listen and sniff_local_proxy_protocol(host or "127.0.0.1", port, timeout_sec=0.08) in ("socks5", "mixed"))
            )
        )
        else None
    )
    advanced_udp_mtu = advanced_probes_inspector() if advanced_probes_inspector else run_advanced_udp_mtu_probes(
        adapters=adapters_snapshot,
        dns_server=first_dns,
        local_socks_port=adv_socks,
        allow_network_probe=allow_live_adv,
    )
    seen_codes = {i.get("code") for i in issues}
    for extra_issue in [*(enterprise_info.get("issues") or []), *(advanced_udp_mtu.get("issues") or [])]:
        if extra_issue.get("code") not in seen_codes:
            issues.append(extra_issue)
            seen_codes.add(extra_issue.get("code"))
    portal_adv = enterprise_info.get("portal_bypass") or {}
    if portal_adv.get("proxy_blocking_portal"):
        for iss in issues:
            if iss.get("code") == "CAPTIVE_PORTAL_DETECTED":
                iss["detail"] = f"{iss['detail']} 建议直连白名单: {portal_adv.get('copyable_override_snippet', '')}"

    has_critical = any(i["severity"] == "critical" for i in issues)
    has_warning = any(i["severity"] == "warning" for i in issues)
    overall_status = "critical" if has_critical else ("warning" if has_warning else "healthy")
    overall_label = (
        "存在断网/死端口/误伤高危故障"
        if has_critical
        else ("存在分流漂移或待优化项" if has_warning else "系统网络栈与已选 App 分流健康")
    )

    report: dict[str, Any] = {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "deep_mode": deep,
        "custom_proxy": custom_proxy_info,
        "selected_apps": selected_apps,
        "available_profiles": list_profiles(),
        "overall_status": overall_status,
        "overall_label": overall_label,
        "wininet": wininet_block,
        "layers": {
            "network_base": network_base,
            "winhttp": winhttp_info,
            "env_proxies": env_info,
            "dev_tool_proxies": dev_tool_info,
            "dev_env_audit": dev_env_audit_info,
            "ca_env": ca_env_info,
            "tun_adapters": tun_info,
            "hosts": hosts_info,
            "uwp_loopback": uwp_info,
            "windows_firewall": firewall_info,
            "enterprise_net": enterprise_info,
            "advanced_udp_mtu": advanced_udp_mtu,
        },
        "clients": {
            "active_processes": active_clients,
            "detected_configs": client_configs,
            "adapters": client_adapters_info,
            "mihomo_runtime": mihomo_runtime,
            "discovered_proxy_ports": discovered_proxy_ports,
        },
        "issues": issues,
        "endpoints": endpoint_results,
    }
    report["causal"] = analyze_causal_chain(report)
    report["health_score"] = compute_health_score(report)
    yield ("causal_summary", report)


def run_full_diagnostics(
    profile_id: Optional[str] = None,
    app_ids: Optional[list[str]] = None,
    app_store: Optional[AppRuleStore] = None,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    winhttp_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    env_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    dev_tool_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    dev_env_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    ca_env_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    pac_fetcher: Optional[Callable[[str], Any]] = None,
    tun_inspector: Callable[[], dict[str, Any]] = inspect_tun_adapters,
    network_base_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    hosts_inspector: Optional[Callable[[list[str]], dict[str, Any]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    process_checker: Callable[[list[str]], dict[str, bool]] = check_running_processes,
    client_configs_inspector: Optional[Callable[[list[str], list[str]], list[dict[str, Any]]]] = None,
    mihomo_runtime_inspector: Optional[Callable[[list[str]], dict[str, Any]]] = None,
    uwp_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    firewall_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    enterprise_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    advanced_probes_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    dns_resolver: Callable[[str], dict[str, Any]] = resolve_dns,
    doh_resolver: Callable[[str], dict[str, Any]] = query_doh_alidns,
    http_prober: Callable[[str, Optional[str]], dict[str, Any]] = _http_probe_once,
    skip_network_probe: bool = False,
    deep: bool = False,
    custom_proxy_port: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
) -> dict[str, Any]:
    """执行五层网络底座 + 多客户端 + 多 App 全链路只读体检。"""
    final_report: dict[str, Any] = {}
    for ev_name, payload in iter_diagnostics_events(
        profile_id=profile_id,
        app_ids=app_ids,
        app_store=app_store,
        wininet_reader=wininet_reader,
        winhttp_inspector=winhttp_inspector,
        env_inspector=env_inspector,
        dev_tool_inspector=dev_tool_inspector,
        dev_env_inspector=dev_env_inspector,
        ca_env_inspector=ca_env_inspector,
        pac_fetcher=pac_fetcher,
        tun_inspector=tun_inspector,
        network_base_inspector=network_base_inspector,
        hosts_inspector=hosts_inspector,
        tcp_checker=tcp_checker,
        process_checker=process_checker,
        client_configs_inspector=client_configs_inspector,
        mihomo_runtime_inspector=mihomo_runtime_inspector,
        uwp_inspector=uwp_inspector,
        firewall_inspector=firewall_inspector,
        enterprise_inspector=enterprise_inspector,
        advanced_probes_inspector=advanced_probes_inspector,
        dns_resolver=dns_resolver,
        doh_resolver=doh_resolver,
        http_prober=http_prober,
        skip_network_probe=skip_network_probe,
        deep=deep,
        custom_proxy_port=custom_proxy_port,
        cancel_event=cancel_event,
    ):
        if ev_name == "causal_summary":
            final_report = payload
    return final_report


def _is_non_public_probe_ip(raw_ip: str, *, allow_fake_ip: bool = False) -> bool:
    import ipaddress

    ip_obj = ipaddress.ip_address(raw_ip.strip("[]"))
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if allow_fake_ip and isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("198.18.0.0/15"):
        return False
    return bool(
        (not ip_obj.is_global)
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


_PROBE_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)


def probe_single_url(
    url: str,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    dns_resolver: Callable[[str], dict[str, Any]] = resolve_dns,
    http_prober: Callable[[str, Optional[str]], dict[str, Any]] = _http_probe_once,
) -> dict[str, Any]:
    """保存自定义 App 前的单 URL 即时预探测（含严格 SSRF 护栏、DNS、直连与系统代理双通道实测）。"""
    raw_url = str(url or "").strip()
    if not raw_url:
        raise ValueError("请先填写要测试的网址（例如 https://store.steampowered.com/）")
    if "://" not in raw_url:
        raw_url = f"https://{raw_url}"
    try:
        parsed = urlparse(raw_url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"网址格式无效：{raw_url}") from exc
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in ("http", "https") or not host:
        raise ValueError("仅支持 http:// 或 https:// 协议的有效网址")
    if parsed.username or parsed.password:
        raise ValueError("探测网址不允许包含用户名或密码")
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        raise ValueError("为防止回环探测风险，不允许测试本机回环地址")
    if _PROBE_NUMERIC_HOST_RE.fullmatch(host):
        try:
            if _is_non_public_probe_ip(host, allow_fake_ip=False):
                raise ValueError("为防止内网扫描风险，单 URL 预探测仅允许公网域名或公网地址")
        except ValueError as exc:
            if "内网扫描风险" in str(exc):
                raise
            raise ValueError("为防止内网扫描风险，不允许使用非常规数字 IP 写法") from exc
    else:
        try:
            if _is_non_public_probe_ip(host, allow_fake_ip=False):
                raise ValueError("为防止内网扫描风险，单 URL 预探测仅允许公网域名或公网地址")
        except ValueError as exc:
            if "内网扫描风险" in str(exc):
                raise

    dns_info = dns_resolver(host)
    all_resolved_ips: list[str] = [str(x) for x in (dns_info.get("all_ips") or dns_info.get("ips") or [])]
    if dns_resolver is resolve_dns and not all_resolved_ips and dns_info.get("ok"):
        try:
            infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                ip_s = str(info[4][0])
                if ip_s not in all_resolved_ips:
                    all_resolved_ips.append(ip_s)
        except OSError:
            pass
    for resolved_ip in all_resolved_ips:
        try:
            if _is_non_public_probe_ip(resolved_ip, allow_fake_ip=True):
                raise ValueError("目标域名解析到内网、回环或保留地址，已拦截探测")
        except ValueError as exc:
            if "已拦截探测" in str(exc):
                raise

    wininet = wininet_reader()
    proxy_url: Optional[str] = None
    if int(wininet.get("proxy_enable", 0) or 0) == 1:
        pscheme, ph, pp = parse_proxy_scheme_host_port(str(wininet.get("proxy_server") or ""))
        if ph and pp and tcp_checker(ph, pp):
            fmt_h = f"[{ph}]" if ":" in ph else ph
            proxy_url = f"{'socks5h' if pscheme == 'socks5' else 'http'}://{fmt_h}:{pp}"

    if proxy_url:
        with ThreadPoolExecutor(max_workers=2) as probe_pool:
            f_dir = probe_pool.submit(http_prober, raw_url, None)
            f_px = probe_pool.submit(http_prober, raw_url, proxy_url)
            direct_res = f_dir.result()
            proxy_res = f_px.result()
    else:
        direct_res = http_prober(raw_url, None)
        proxy_res = None

    d_ok = bool(direct_res and direct_res.get("ok"))
    p_ok = bool(proxy_res and proxy_res.get("ok"))
    d_ms = direct_res.get("latency_ms") if d_ok else None
    p_ms = proxy_res.get("latency_ms") if p_ok else None

    if d_ok and (not p_ok or (isinstance(d_ms, (int, float)) and d_ms <= 650)):
        rec_route = "direct"
        summary = f"直连顺畅（{d_ms}ms），推荐设为「直接联网（不走代理）」。"
    elif p_ok and not d_ok:
        rec_route = "proxy"
        summary = f"直连不通但走代理畅通（{p_ms}ms），推荐设为「需要加速（走代理）」。"
    elif d_ok and p_ok:
        rec_route = "proxy" if (isinstance(p_ms, (int, float)) and isinstance(d_ms, (int, float)) and p_ms + 300 < d_ms) else "direct"
        summary = f"直连（{d_ms}ms）与代理（{p_ms}ms）均可达，建议优先选「{'需要加速（走代理）' if rec_route == 'proxy' else '直接联网'}」。"
    else:
        rec_route = "proxy"
        summary = "当前直连与代理均未响应（可能是网址拼写有误、仅支持专用客户端协议或代理节点异常）。"

    return {
        "ok": True,
        "url": raw_url,
        "host": host,
        "dns": dns_info,
        "direct": direct_res,
        "proxy": proxy_res,
        "proxy_active": bool(proxy_url),
        "recommended_route": rec_route,
        "summary": summary,
    }
