"""零依赖 Windows 原生 ctypes 网络与进程加速层。

直接调用 iphlpapi.dll / kernel32.dll / winhttp.dll / shell32.dll，
用 1~15ms 内核态查询替代 PowerShell / tasklist / netsh / 回环端口慢超时扫描。
非 Windows 平台或调用失败时均安全返回 None，由调用方平滑回退至原有实现。
"""

from __future__ import annotations

import ctypes
import ipaddress
import socket
import sys
import threading
from pathlib import Path
from typing import Any, Optional

IS_WIN32 = sys.platform == "win32"

_INIT_LOCK = threading.Lock()
_DLLS_READY = False
_KERNEL32: Any = None
_IPHLPAPI: Any = None
_WINHTTP: Any = None
_SHELL32: Any = None
_OLE32: Any = None

if IS_WIN32:
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _WINHTTP_PROXY_INFO(ctypes.Structure):
        _fields_ = [
            ("dwAccessType", wintypes.DWORD),
            ("lpszProxy", wintypes.LPWSTR),
            ("lpszProxyBypass", wintypes.LPWSTR),
        ]

    class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwState", wintypes.DWORD),
            ("dwLocalAddr", wintypes.DWORD),
            ("dwLocalPort", wintypes.DWORD),
            ("dwRemoteAddr", wintypes.DWORD),
            ("dwRemotePort", wintypes.DWORD),
            ("dwOwningPid", wintypes.DWORD),
        ]

    class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("ucLocalAddr", ctypes.c_ubyte * 16),
            ("dwLocalScopeId", wintypes.DWORD),
            ("dwLocalPort", wintypes.DWORD),
            ("ucRemoteAddr", ctypes.c_ubyte * 16),
            ("dwRemoteScopeId", wintypes.DWORD),
            ("dwRemotePort", wintypes.DWORD),
            ("dwState", wintypes.DWORD),
            ("dwOwningPid", wintypes.DWORD),
        ]

    class _SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("lpSockaddr", ctypes.c_void_p),
            ("iSockaddrLength", ctypes.c_int),
        ]

    class _IP_ADAPTER_DNS_SERVER_ADDRESS_XP(ctypes.Structure):
        pass

    _IP_ADAPTER_DNS_SERVER_ADDRESS_XP._fields_ = [
        ("Length", wintypes.ULONG),
        ("Reserved", wintypes.DWORD),
        ("Next", ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
        ("Address", _SOCKET_ADDRESS),
    ]

    class _IP_ADAPTER_GATEWAY_ADDRESS_LH(ctypes.Structure):
        pass

    _IP_ADAPTER_GATEWAY_ADDRESS_LH._fields_ = [
        ("Length", wintypes.ULONG),
        ("Reserved", wintypes.DWORD),
        ("Next", ctypes.POINTER(_IP_ADAPTER_GATEWAY_ADDRESS_LH)),
        ("Address", _SOCKET_ADDRESS),
    ]

    class _IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
        pass

    _IP_ADAPTER_ADDRESSES_LH._fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH)),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
        ("DnsSuffix", wintypes.LPWSTR),
        ("Description", wintypes.LPWSTR),
        ("FriendlyName", wintypes.LPWSTR),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("Mtu", wintypes.DWORD),
        ("IfType", wintypes.DWORD),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", wintypes.DWORD),
        ("ZoneIndices", wintypes.DWORD * 16),
        ("FirstPrefix", ctypes.c_void_p),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("FirstWinsServerAddress", ctypes.c_void_p),
        ("FirstGatewayAddress", ctypes.POINTER(_IP_ADAPTER_GATEWAY_ADDRESS_LH)),
    ]


def _ensure_dlls() -> bool:
    global _DLLS_READY, _KERNEL32, _IPHLPAPI, _WINHTTP, _SHELL32, _OLE32
    if not IS_WIN32:
        return False
    if _DLLS_READY:
        return True
    with _INIT_LOCK:
        if _DLLS_READY:
            return True
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.QueryFullProcessImageNameW.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD),
            ]
            k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            k32.GlobalFree.argtypes = [ctypes.c_void_p]
            k32.GlobalFree.restype = ctypes.c_void_p

            iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
            iphlp.GetExtendedTcpTable.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD),
                wintypes.BOOL,
                wintypes.ULONG,
                ctypes.c_int,
                wintypes.ULONG,
            ]
            iphlp.GetExtendedTcpTable.restype = wintypes.DWORD
            iphlp.GetAdaptersAddresses.argtypes = [
                wintypes.ULONG,
                wintypes.ULONG,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.ULONG),
            ]
            iphlp.GetAdaptersAddresses.restype = wintypes.ULONG

            whttp = ctypes.WinDLL("winhttp", use_last_error=True)
            whttp.WinHttpGetDefaultProxyConfiguration.argtypes = [ctypes.POINTER(_WINHTTP_PROXY_INFO)]
            whttp.WinHttpGetDefaultProxyConfiguration.restype = wintypes.BOOL

            sh32 = ctypes.WinDLL("shell32", use_last_error=True)
            sh32.SHGetKnownFolderPath.argtypes = [
                ctypes.POINTER(_GUID),
                wintypes.DWORD,
                wintypes.HANDLE,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            sh32.SHGetKnownFolderPath.restype = ctypes.c_long

            ole32 = ctypes.WinDLL("ole32", use_last_error=True)
            ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole32.CoTaskMemFree.restype = None

            _KERNEL32 = k32
            _IPHLPAPI = iphlp
            _WINHTTP = whttp
            _SHELL32 = sh32
            _OLE32 = ole32
            _DLLS_READY = True
            return True
        except Exception:
            return False


def _sockaddr_to_ip(sa: _SOCKET_ADDRESS) -> Optional[str]:
    ptr = sa.lpSockaddr
    length = sa.iSockaddrLength
    if not ptr or length < 8:
        return None
    raw = ctypes.string_at(ptr, length)
    family = int.from_bytes(raw[0:2], "little")
    if family == socket.AF_INET and length >= 8:
        return str(ipaddress.IPv4Address(raw[4:8]))
    if family == socket.AF_INET6 and length >= 24:
        return str(ipaddress.IPv6Address(raw[8:24]))
    return None


def _ntohs_port(raw_port: int) -> int:
    return ((raw_port & 0xFF) << 8) | ((raw_port >> 8) & 0xFF)


def get_process_table() -> Optional[list[tuple[int, str]]]:
    """通过 CreateToolhelp32Snapshot 列出全部 (pid, exe_name)，耗时 ~5-15ms。"""
    if not _ensure_dlls():
        return None
    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    snap = _KERNEL32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return None
    try:
        out: list[tuple[int, str]] = []
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if _KERNEL32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                out.append((int(entry.th32ProcessID), str(entry.szExeFile)))
                if not _KERNEL32.Process32NextW(snap, ctypes.byref(entry)):
                    break
        return out
    finally:
        _KERNEL32.CloseHandle(snap)


def get_process_image_path(pid: int) -> Optional[Path]:
    """根据 PID 读取进程完整可执行路径（免 PowerShell）。"""
    if not _ensure_dlls() or pid <= 0:
        return None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    hproc = _KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not hproc:
        return None
    try:
        size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if _KERNEL32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            p = Path(buf.value)
            if p.exists():
                return p.resolve()
        return None
    finally:
        _KERNEL32.CloseHandle(hproc)


def find_process_exe_path(stem: str) -> Optional[Path]:
    """按进程名（带或不带 .exe）快速查找首个运行中进程的可执行文件路径。"""
    clean = str(stem or "").strip().lower()
    if not clean:
        return None
    target_exe = clean if clean.endswith(".exe") else f"{clean}.exe"
    procs = get_process_table()
    if procs is None:
        return None
    for pid, name in procs:
        if name.lower() == target_exe:
            p = get_process_image_path(pid)
            if p is not None:
                return p
    return None


def _query_tcp_table(af: int, table_class: int) -> Optional[bytes]:
    size = wintypes.DWORD(0)
    ERROR_INSUFFICIENT_BUFFER = 122
    NO_ERROR = 0
    for _ in range(3):
        buf = (ctypes.c_ubyte * size.value)() if size.value > 0 else None
        rc = _IPHLPAPI.GetExtendedTcpTable(
            ctypes.byref(buf) if buf is not None else None,
            ctypes.byref(size),
            False,
            af,
            table_class,
            0,
        )
        if rc == NO_ERROR and buf is not None:
            return bytes(buf)
        if rc != ERROR_INSUFFICIENT_BUFFER:
            return None
        size.value += 4096
    return None


def get_listening_tcp_ports_with_pid() -> Optional[dict[int, int]]:
    """通过单次 GetExtendedTcpTable 毫秒级读取本机回环/通配 TCP 监听端口及所属 PID（AF_INET + AF_INET6）。"""
    if not _ensure_dlls():
        return None
    TCP_TABLE_OWNER_PID_LISTENER = 3
    MIB_TCP_STATE_LISTEN = 2
    port_pids: dict[int, int] = {}
    any_ok = False

    raw4 = _query_tcp_table(socket.AF_INET, TCP_TABLE_OWNER_PID_LISTENER)
    if raw4 is not None and len(raw4) >= 4:
        any_ok = True
        count = int.from_bytes(raw4[0:4], "little")
        row_sz = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
        offset = 4
        for _ in range(count):
            if offset + row_sz > len(raw4):
                break
            row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(raw4, offset)
            offset += row_sz
            if row.dwState == MIB_TCP_STATE_LISTEN:
                # 0.0.0.0 (0) 或 127.x.x.x (低字节 127)
                if row.dwLocalAddr == 0 or (row.dwLocalAddr & 0xFF) == 127:
                    p = _ntohs_port(row.dwLocalPort)
                    if p > 0 and p not in port_pids:
                        port_pids[p] = int(row.dwOwningPid)

    raw6 = _query_tcp_table(socket.AF_INET6, TCP_TABLE_OWNER_PID_LISTENER)
    if raw6 is not None and len(raw6) >= 4:
        any_ok = True
        count = int.from_bytes(raw6[0:4], "little")
        row_sz = ctypes.sizeof(_MIB_TCP6ROW_OWNER_PID)
        offset = 4
        zero16 = b"\x00" * 16
        loop16 = b"\x00" * 15 + b"\x01"
        for _ in range(count):
            if offset + row_sz > len(raw6):
                break
            row = _MIB_TCP6ROW_OWNER_PID.from_buffer_copy(raw6, offset)
            offset += row_sz
            if row.dwState == MIB_TCP_STATE_LISTEN:
                addr_b = bytes(row.ucLocalAddr)
                if addr_b in (zero16, loop16):
                    p = _ntohs_port(row.dwLocalPort)
                    if p > 0 and p not in port_pids:
                        port_pids[p] = int(row.dwOwningPid)

    return port_pids if any_ok else None


def get_listening_tcp_ports() -> Optional[set[int]]:
    """通过 GetExtendedTcpTable 毫秒级读取本机所有回环/通配 TCP 监听端口（AF_INET + AF_INET6）。"""
    port_pids = get_listening_tcp_ports_with_pid()
    return set(port_pids.keys()) if port_pids is not None else None


def get_tcp_connections_for_pids(pids: set[int]) -> Optional[list[dict[str, Any]]]:
    """按 PID 集合直接读取全部 TCP 连接（AF_INET + AF_INET6），替代 PowerShell Get-NetTCPConnection。"""
    if not _ensure_dlls():
        return None
    if not pids:
        return []
    TCP_TABLE_OWNER_PID_ALL = 5
    STATE_MAP = {
        1: "Closed",
        2: "Listen",
        3: "SynSent",
        4: "SynReceived",
        5: "Established",
        6: "FinWait1",
        7: "FinWait2",
        8: "CloseWait",
        9: "Closing",
        10: "LastAck",
        11: "TimeWait",
        12: "DeleteTcb",
    }
    conns: list[dict[str, Any]] = []
    any_ok = False

    raw4 = _query_tcp_table(socket.AF_INET, TCP_TABLE_OWNER_PID_ALL)
    if raw4 is not None and len(raw4) >= 4:
        any_ok = True
        count = int.from_bytes(raw4[0:4], "little")
        row_sz = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
        offset = 4
        for _ in range(count):
            if offset + row_sz > len(raw4):
                break
            row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(raw4, offset)
            offset += row_sz
            if int(row.dwOwningPid) not in pids:
                continue
            rem_ip = str(ipaddress.IPv4Address(int(row.dwRemoteAddr).to_bytes(4, "little")))
            conns.append(
                {
                    "RemoteAddress": rem_ip,
                    "RemotePort": _ntohs_port(row.dwRemotePort),
                    "State": STATE_MAP.get(int(row.dwState), str(row.dwState)),
                    "OwningProcess": int(row.dwOwningPid),
                }
            )

    raw6 = _query_tcp_table(socket.AF_INET6, TCP_TABLE_OWNER_PID_ALL)
    if raw6 is not None and len(raw6) >= 4:
        any_ok = True
        count = int.from_bytes(raw6[0:4], "little")
        row_sz = ctypes.sizeof(_MIB_TCP6ROW_OWNER_PID)
        offset = 4
        for _ in range(count):
            if offset + row_sz > len(raw6):
                break
            row = _MIB_TCP6ROW_OWNER_PID.from_buffer_copy(raw6, offset)
            offset += row_sz
            if int(row.dwOwningPid) not in pids:
                continue
            rem_ip = str(ipaddress.IPv6Address(bytes(row.ucRemoteAddr)))
            conns.append(
                {
                    "RemoteAddress": rem_ip,
                    "RemotePort": _ntohs_port(row.dwRemotePort),
                    "State": STATE_MAP.get(int(row.dwState), str(row.dwState)),
                    "OwningProcess": int(row.dwOwningPid),
                }
            )

    return conns if any_ok else None


def get_winhttp_proxy() -> Optional[dict[str, Any]]:
    """通过 WinHttpGetDefaultProxyConfiguration 直接读取 WinHTTP 代理，耗时 ~1ms 且语言无关。"""
    if not _ensure_dlls():
        return None
    WINHTTP_ACCESS_TYPE_NAMED_PROXY = 3
    info = _WINHTTP_PROXY_INFO()
    if not _WINHTTP.WinHttpGetDefaultProxyConfiguration(ctypes.byref(info)):
        return None
    try:
        proxy_srv = str(info.lpszProxy or "").strip()
        bypass = str(info.lpszProxyBypass or "").strip()
        enabled = (info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY) and bool(proxy_srv)
        return {
            "enabled": enabled,
            "proxy_server": proxy_srv if enabled else "",
            "bypass_list": bypass if enabled else "",
        }
    finally:
        if info.lpszProxy:
            _KERNEL32.GlobalFree(ctypes.cast(info.lpszProxy, ctypes.c_void_p))
        if info.lpszProxyBypass:
            _KERNEL32.GlobalFree(ctypes.cast(info.lpszProxyBypass, ctypes.c_void_p))


def get_adapters_snapshot() -> Optional[list[dict[str, Any]]]:
    """通过 GetAdaptersAddresses 一次读取全部活动/非活动网卡、网关、DNS 与虚拟网卡描述（耗时 ~8-12ms）。"""
    if not _ensure_dlls():
        return None
    AF_UNSPEC = 0
    GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
    GAA_FLAG_SKIP_ANYCAST = 0x0002
    GAA_FLAG_SKIP_MULTICAST = 0x0004
    GAA_FLAG_SKIP_UNICAST = 0x0001
    ERROR_BUFFER_OVERFLOW = 111
    NO_ERROR = 0
    IF_TYPE_SOFTWARE_LOOPBACK = 24
    IF_OPER_STATUS_UP = 1

    flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST
    size = wintypes.ULONG(32768)
    buf = None
    for _ in range(4):
        buf = (ctypes.c_ubyte * size.value)()
        rc = _IPHLPAPI.GetAdaptersAddresses(AF_UNSPEC, flags, None, ctypes.byref(buf), ctypes.byref(size))
        if rc == NO_ERROR:
            break
        if rc != ERROR_BUFFER_OVERFLOW:
            return None
        size.value += 16384
    else:
        return None

    adapters: list[dict[str, Any]] = []
    ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH))
    while ptr:
        a = ptr.contents
        if a.IfType != IF_TYPE_SOFTWARE_LOOPBACK:
            dns_servers: list[str] = []
            dptr = a.FirstDnsServerAddress
            while dptr:
                ip_s = _sockaddr_to_ip(dptr.contents.Address)
                if ip_s and not ip_s.startswith("fec0:0:0:ffff::") and ip_s not in dns_servers:
                    dns_servers.append(ip_s)
                dptr = dptr.contents.Next

            gw4: list[str] = []
            gw6: list[str] = []
            gptr = a.FirstGatewayAddress
            while gptr:
                ip_s = _sockaddr_to_ip(gptr.contents.Address)
                if ip_s:
                    if ":" in ip_s:
                        if ip_s not in gw6:
                            gw6.append(ip_s)
                    elif ip_s != "0.0.0.0" and ip_s not in gw4:
                        gw4.append(ip_s)
                gptr = gptr.contents.Next

            adapters.append(
                {
                    "if_index": int(a.IfIndex),
                    "name": str(a.FriendlyName or ""),
                    "description": str(a.Description or ""),
                    "up": int(a.OperStatus) == IF_OPER_STATUS_UP,
                    "if_type": int(a.IfType),
                    "mtu": int(a.Mtu),
                    "gateways_v4": gw4,
                    "gateways_v6": gw6,
                    "dns_servers": dns_servers,
                }
            )
        ptr = a.Next
    return adapters


def get_desktop_dir() -> Optional[Path]:
    """通过 SHGetKnownFolderPath(FOLDERID_Desktop) 读取桌面路径（免 PowerShell）。"""
    if not _ensure_dlls():
        return None
    # FOLDERID_Desktop = {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
    desktop_guid = _GUID(
        0xB4BFCC3A,
        0xDB2C,
        0x424C,
        (ctypes.c_ubyte * 8)(0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41),
    )
    path_ptr = ctypes.c_void_p()
    hr = _SHELL32.SHGetKnownFolderPath(ctypes.byref(desktop_guid), 0, None, ctypes.byref(path_ptr))
    if hr != 0 or not path_ptr.value:
        return None
    try:
        p = Path(ctypes.wstring_at(path_ptr.value))
        return p if p.exists() else None
    finally:
        _OLE32.CoTaskMemFree(path_ptr)
