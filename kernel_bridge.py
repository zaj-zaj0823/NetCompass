"""Clash / Mihomo 本地内核双向控制桥接模块（Win32 命名管道 + 本机回环 HTTP）。

设计原则：
1. 严格本地边界：仅允许白名单本机 Mihomo 命名管道与回环地址（127.0.0.1 / localhost / ::1），严禁访问任意远端或非白名单路径；
2. 零外部依赖：基于 Python 标准库 + Win32 ctypes 实现 Named Pipe HTTP/1.1 通信（免疫中文用户名编码问题），无防火墙弹窗；
3. 凭据隔离：从本机配置自动读取或会话临时传入的 secret 仅驻留内存，绝不回显到 JSON 响应、日志或导出报告。
"""

from __future__ import annotations

import ctypes
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote, urlencode, urlparse

import httpx

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore

from config import BACKUP_DIR, detect_known_client_configs
from net_probe import _shared_ssl_context, check_tcp_listen

# 严格白名单命名管道正则：仅允许已知 Clash / Mihomo 桌面客户端本地 IPC 管道，拒绝任何任意路径
_SAFE_PIPE_RE = re.compile(
    r"^\\\\\.\\pipe\\(?:"
    r"verge-mihomo(?:-[A-Za-z0-9._-]+)?|"
    r"mihomo[-_ ]?party[^\x00*?\"<>|]*|"
    r"clash[-_ ]?party[^\x00*?\"<>|]*|"
    r"flclash[^\x00*?\"<>|]*|"
    r"clash[-_ ]?nyanpasu[^\x00*?\"<>|]*|"
    r"mihomo(?:-[A-Za-z0-9._-]+)?"
    r")$",
    re.IGNORECASE,
)

_PIPE_CLIENT_HINTS: tuple[tuple[str, str], ...] = (
    ("verge-mihomo", "Clash Verge Rev"),
    ("mihomoparty", "Clash Party (Mihomo Party)"),
    ("mihomo-party", "Clash Party (Mihomo Party)"),
    ("clashparty", "Clash Party"),
    ("clash-party", "Clash Party"),
    ("flclash", "FlClash"),
    ("nyanpasu", "Clash Nyanpasu"),
    ("mihomo", "Mihomo Core"),
)

_DEFAULT_DELAY_TEST_URL = "https://www.gstatic.com/generate_204"
_GROUP_TYPES = {"Selector", "URLTest", "Fallback", "LoadBalance", "Relay"}
_META_NODES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}

_KERNEL32_LOCK = threading.Lock()
_KERNEL32_DLL: Any = None


def _get_kernel32() -> Any:
    global _KERNEL32_DLL
    if _KERNEL32_DLL is not None:
        return _KERNEL32_DLL
    with _KERNEL32_LOCK:
        if _KERNEL32_DLL is None:
            from ctypes import wintypes

            dll = ctypes.WinDLL("kernel32", use_last_error=True)
            dll.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
            dll.FindFirstFileW.restype = wintypes.HANDLE
            dll.FindNextFileW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            dll.FindNextFileW.restype = wintypes.BOOL
            dll.FindClose.argtypes = [wintypes.HANDLE]
            dll.FindClose.restype = wintypes.BOOL
            dll.CreateFileW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ]
            dll.CreateFileW.restype = wintypes.HANDLE
            dll.WriteFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
            ]
            dll.WriteFile.restype = wintypes.BOOL
            dll.ReadFile.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
            ]
            dll.ReadFile.restype = wintypes.BOOL
            dll.PeekNamedPipe.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
            ]
            dll.PeekNamedPipe.restype = wintypes.BOOL
            dll.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
            dll.WaitNamedPipeW.restype = wintypes.BOOL
            dll.CloseHandle.argtypes = [wintypes.HANDLE]
            dll.CloseHandle.restype = wintypes.BOOL
            _KERNEL32_DLL = dll
        return _KERNEL32_DLL


def is_safe_mihomo_pipe(pipe_path: str) -> bool:
    """校验管道路径是否严格属于白名单 Clash/Mihomo 本地 IPC 命名管道。"""
    raw = str(pipe_path or "").strip()
    if not raw or ".." in raw or "\r" in raw or "\n" in raw or len(raw) > 240:
        return False
    return bool(_SAFE_PIPE_RE.fullmatch(raw))


def _infer_pipe_client(pipe_path: str) -> str:
    low = str(pipe_path or "").lower()
    for needle, label in _PIPE_CLIENT_HINTS:
        if needle in low:
            return label
    return "Mihomo Core"


def normalize_loopback_controller_url(raw_addr: str) -> Optional[str]:
    """严格规范化并校验仅限本机回环的 External-Controller HTTP URL。"""
    addr = str(raw_addr or "").strip()
    if not addr or "\r" in addr or "\n" in addr:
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
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::"):
        return None
    if not port or not (1024 <= int(port) <= 65535):
        return None
    safe_host = "127.0.0.1" if host == "0.0.0.0" else ("[::1]" if host in ("::1", "::") else host)
    return f"{parsed.scheme.lower()}://{safe_host}:{int(port)}"


def list_active_mihomo_pipes() -> list[str]:
    """通过 Win32 FindFirstFileW(\\\\.\\pipe\\*) 原生 UTF-16 枚举当前活跃的 Clash/Mihomo 命名管道（<1ms）。"""
    if sys.platform != "win32":
        return []
    try:
        from ctypes import wintypes

        class _FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        class _WIN32_FIND_DATAW(ctypes.Structure):
            _fields_ = [
                ("dwFileAttributes", wintypes.DWORD),
                ("ftCreationTime", _FILETIME),
                ("ftLastAccessTime", _FILETIME),
                ("ftLastWriteTime", _FILETIME),
                ("nFileSizeHigh", wintypes.DWORD),
                ("nFileSizeLow", wintypes.DWORD),
                ("dwReserved0", wintypes.DWORD),
                ("dwReserved1", wintypes.DWORD),
                ("cFileName", wintypes.WCHAR * 260),
                ("cAlternateFileName", wintypes.WCHAR * 14),
            ]

        k32 = _get_kernel32()
        invalid_handle = ctypes.c_void_p(-1).value
        data = _WIN32_FIND_DATAW()
        h = k32.FindFirstFileW(r"\\.\pipe\*", ctypes.byref(data))
        if not h or h == invalid_handle:
            return []
        found: list[str] = []
        seen: set[str] = set()
        try:
            while True:
                name = str(data.cFileName or "").strip()
                if name:
                    full = f"\\\\.\\pipe\\{name}"
                    if is_safe_mihomo_pipe(full) and full.lower() not in seen:
                        seen.add(full.lower())
                        found.append(full)
                if not k32.FindNextFileW(h, ctypes.byref(data)):
                    break
        finally:
            k32.FindClose(h)
        # 优先把最常见主管道排在前面
        found.sort(key=lambda p: (0 if "verge-mihomo" in p.lower() else (1 if "party" in p.lower() else 2), p.lower()))
        return found
    except Exception:
        return []


_MAX_PIPE_BODY_BYTES = 16 * 1024 * 1024


def _is_chunked_complete(body_bytes: bytes) -> bool:
    """准确判断 HTTP/1.1 chunked 响应是否已收到结束 0-chunk（兼容空 chunked 体、chunk 扩展与尾部 Trailer）。"""
    pos = 0
    n = len(body_bytes)
    while pos < n:
        crlf = body_bytes.find(b"\r\n", pos)
        if crlf == -1:
            return False
        size_line = body_bytes[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            return False
        pos = crlf + 2
        if chunk_len == 0:
            # 零块后可能直接是 \r\n（无 Trailer），或若干 Trailer 行后接 \r\n\r\n
            if body_bytes[pos : pos + 2] == b"\r\n":
                return True
            return body_bytes.find(b"\r\n\r\n", pos) != -1
        if pos + chunk_len + 2 > n:
            return False
        pos += chunk_len + 2
    return False


def _decode_chunked_body(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos < n:
        crlf = raw.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = raw[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            break
        pos = crlf + 2
        if chunk_len <= 0:
            break
        if pos + chunk_len > n:
            out.extend(raw[pos:n])
            break
        out.extend(raw[pos : pos + chunk_len])
        pos += chunk_len + 2
    return bytes(out)


def parse_http1_response(raw_bytes: bytes) -> tuple[int, dict[str, str], bytes]:
    """解析标准 HTTP/1.1 原始字节响应（支持 Content-Length 与 Transfer-Encoding: chunked）。"""
    if not raw_bytes:
        raise RuntimeError("命名管道未返回任何 HTTP 数据")
    sep = raw_bytes.find(b"\r\n\r\n")
    if sep == -1:
        sep = raw_bytes.find(b"\n\n")
        if sep == -1:
            raise RuntimeError("命名管道响应格式非有效 HTTP/1.1 报文")
        head_raw = raw_bytes[:sep]
        body_raw = raw_bytes[sep + 2 :]
    else:
        head_raw = raw_bytes[:sep]
        body_raw = raw_bytes[sep + 4 :]

    lines = head_raw.decode("iso-8859-1", errors="replace").splitlines()
    if not lines:
        raise RuntimeError("HTTP 响应缺少状态行")
    parts = lines[0].strip().split(None, 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise RuntimeError(f"无法解析 HTTP 状态行: {lines[0][:60]}")
    status_code = int(parts[1])
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _decode_chunked_body(body_raw)
    elif "content-length" in headers:
        try:
            clen = max(0, int(headers["content-length"]))
            body = body_raw[:clen]
        except ValueError:
            body = body_raw
    else:
        body = body_raw
    return status_code, headers, body


def _win32_named_pipe_exchange(pipe_path: str, req_bytes: bytes, timeout_sec: float = 3.5) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("命名管道仅在 Windows 环境下受支持")
    from ctypes import wintypes

    k32 = _get_kernel32()
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    invalid_handle = ctypes.c_void_p(-1).value

    handle = invalid_handle
    last_err = 0
    for _attempt in range(6):
        handle = k32.CreateFileW(
            pipe_path,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if handle and handle != invalid_handle:
            break
        last_err = ctypes.get_last_error()
        # ERROR_PIPE_BUSY (231)：并发连接瞬时占满，调用 WaitNamedPipeW 退避重试
        if last_err == 231:
            k32.WaitNamedPipeW(pipe_path, 250)
            time.sleep(0.015)
            continue
        break
    if not handle or handle == invalid_handle:
        raise OSError(f"无法打开命名管道 {pipe_path} (WinError {last_err})")

    try:
        total_written = 0
        req_len = len(req_bytes)
        while total_written < req_len:
            chunk = req_bytes[total_written:]
            written = wintypes.DWORD(0)
            ok = k32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None)
            if not ok or written.value == 0:
                err = ctypes.get_last_error()
                raise OSError(f"向命名管道写入失败 (WinError {err})")
            total_written += int(written.value)

        buf = bytearray()
        deadline = time.monotonic() + max(0.4, float(timeout_sec))
        read_chunk_sz = 65536
        read_buf = ctypes.create_string_buffer(read_chunk_sz)
        headers_parsed = False
        expected_total: Optional[int] = None
        is_chunked = False
        no_body_status = False
        body_start = 0
        idle_polls = 0

        while time.monotonic() < deadline and len(buf) < _MAX_PIPE_BODY_BYTES:
            avail = wintypes.DWORD(0)
            peek_ok = k32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(avail), None)
            if not peek_ok:
                err = ctypes.get_last_error()
                # ERROR_BROKEN_PIPE (109) 表示服务端写完关闭管道，正常结束
                if err == 109:
                    break
                if buf:
                    break
                raise OSError(f"探测命名管道数据失败 (WinError {err})")
            if avail.value == 0:
                if headers_parsed:
                    if no_body_status:
                        break
                    if expected_total is not None and len(buf) >= expected_total:
                        break
                    if is_chunked and _is_chunked_complete(bytes(buf[body_start:])):
                        break
                idle_polls += 1
                time.sleep(0.002 if idle_polls < 10 else 0.008)
                continue

            idle_polls = 0
            to_read = min(read_chunk_sz, int(avail.value))
            n_read = wintypes.DWORD(0)
            ok_r = k32.ReadFile(handle, read_buf, to_read, ctypes.byref(n_read), None)
            if not ok_r:
                err = ctypes.get_last_error()
                if err == 109:
                    break
                if buf:
                    break
                raise OSError(f"读取命名管道失败 (WinError {err})")
            if n_read.value == 0:
                break
            buf.extend(read_buf.raw[: int(n_read.value)])

            if not headers_parsed:
                sep = buf.find(b"\r\n\r\n")
                if sep != -1:
                    headers_parsed = True
                    body_start = sep + 4
                    head_lines = bytes(buf[:sep]).decode("iso-8859-1", errors="replace").splitlines()
                    if head_lines:
                        st_parts = head_lines[0].strip().split(None, 2)
                        if len(st_parts) >= 2 and st_parts[1] in ("204", "304"):
                            no_body_status = True
                    for ln in head_lines[1:]:
                        low_ln = ln.lower()
                        if low_ln.startswith("content-length:"):
                            try:
                                expected_total = body_start + int(low_ln.split(":", 1)[1].strip())
                            except ValueError:
                                expected_total = None
                        elif low_ln.startswith("transfer-encoding:") and "chunked" in low_ln:
                            is_chunked = True
            if headers_parsed:
                if no_body_status:
                    break
                if expected_total is not None and len(buf) >= expected_total:
                    break
                if is_chunked and _is_chunked_complete(bytes(buf[body_start:])):
                    break
        return bytes(buf)
    finally:
        k32.CloseHandle(handle)


def named_pipe_http_request(
    pipe_path: str,
    method: str,
    api_path: str,
    *,
    headers: Optional[dict[str, str]] = None,
    body: bytes = b"",
    timeout_sec: float = 3.5,
    exchange_fn: Optional[Callable[[str, bytes, float], bytes]] = None,
) -> tuple[int, Any]:
    """经由白名单 Win32 命名管道向本机 Mihomo 内核发送单次 HTTP/1.1 请求并返回 (status, json_or_dict)。"""
    if not is_safe_mihomo_pipe(pipe_path):
        raise ValueError("安全拦截：拒绝访问非白名单命名管道路径")
    clean_method = str(method or "GET").strip().upper()
    if clean_method not in ("GET", "PUT", "PATCH", "POST", "DELETE"):
        raise ValueError(f"不支持的 HTTP 方法: {method}")
    clean_path = str(api_path or "/").strip()
    if not clean_path.startswith("/") or "\r" in clean_path or "\n" in clean_path:
        raise ValueError("非法的内核 API 路径")

    req_lines = [
        f"{clean_method} {clean_path} HTTP/1.1",
        "Host: localhost",
        "User-Agent: NetCompass/0.3.0",
        "Connection: close",
    ]
    if body:
        req_lines.append("Content-Type: application/json")
        req_lines.append(f"Content-Length: {len(body)}")
    for hk, hv in (headers or {}).items():
        if "\r" in str(hk) or "\n" in str(hk) or "\r" in str(hv) or "\n" in str(hv):
            continue
        req_lines.append(f"{hk}: {hv}")
    req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8") + body

    exchanger = exchange_fn or _win32_named_pipe_exchange
    raw_resp = exchanger(pipe_path, req_bytes, timeout_sec)
    status_code, _, resp_body = parse_http1_response(raw_resp)
    if not resp_body.strip():
        return status_code, {}
    try:
        return status_code, json.loads(resp_body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return status_code, {"raw": resp_body.decode("utf-8", errors="replace")[:400]}


def _tcp_http_request(
    base_url: str,
    method: str,
    api_path: str,
    *,
    headers: Optional[dict[str, str]] = None,
    body: bytes = b"",
    timeout_sec: float = 3.5,
) -> tuple[int, Any]:
    norm = normalize_loopback_controller_url(base_url)
    if not norm:
        raise ValueError("安全拦截：内核控制地址仅允许本机回环地址（127.0.0.1 / localhost / ::1）")
    url = f"{norm}{api_path}"
    req_headers = dict(headers or {})
    if body:
        req_headers.setdefault("Content-Type", "application/json")
    with httpx.Client(timeout=timeout_sec, trust_env=False, follow_redirects=False, verify=_shared_ssl_context()) as client:
        resp = client.request(method.upper(), url, headers=req_headers, content=body if body else None)
        if not resp.content:
            return resp.status_code, {}
        try:
            return resp.status_code, resp.json()
        except ValueError:
            return resp.status_code, {"raw": resp.text[:400]}


def _send_kernel_request(
    target: dict[str, Any],
    method: str,
    api_path: str,
    *,
    payload: Optional[dict[str, Any]] = None,
    timeout_sec: float = 3.5,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
) -> tuple[int, Any]:
    if request_fn is not None:
        return request_fn(target, method.upper(), api_path, payload, timeout_sec)
    secret = str(target.get("secret") or "").strip()
    headers = {"Authorization": f"Bearer {secret}"} if secret else {}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    transport = str(target.get("transport") or "tcp")
    if transport == "named_pipe":
        return named_pipe_http_request(
            str(target.get("endpoint") or ""),
            method,
            api_path,
            headers=headers,
            body=body,
            timeout_sec=timeout_sec,
        )
    return _tcp_http_request(
        str(target.get("endpoint") or ""),
        method,
        api_path,
        headers=headers,
        body=body,
        timeout_sec=timeout_sec,
    )


def _extract_yaml_controllers(configs: Optional[list[dict[str, Any]]] = None) -> list[dict[str, Any]]:
    """从已知 Clash 生态客户端配置文件中提取回环 external-controller 与本地内存 secret。"""
    results: list[dict[str, Any]] = []
    raw_items = configs if configs is not None else detect_known_client_configs()
    for item in raw_items:
        p = item.get("path")
        if not isinstance(p, Path):
            try:
                p = Path(str(p))
            except Exception:
                continue
        if not p.exists():
            continue
        kind = str(item.get("kind") or "")
        cname = str(item.get("client") or "Clash / Mihomo")
        candidate_files = [p]
        if kind in ("clash_verge_yaml", "mihomo_party_yaml", "clash_core_yaml", "clash_nyanpasu_yaml"):
            for sib_name in ("clash-verge.yaml", "clash-config.yaml", "mihomo.yaml", "config.yaml"):
                sib = p.parent / sib_name
                if sib.exists() and sib not in candidate_files:
                    candidate_files.append(sib)

        for cfg_f in candidate_files:
            if cfg_f.suffix.lower() not in (".yaml", ".yml"):
                continue
            try:
                txt = cfg_f.read_text(encoding="utf-8", errors="replace")
                parsed: Any = yaml.safe_load(txt) if yaml else None
                if not isinstance(parsed, dict):
                    continue
                ec = str(parsed.get("external-controller") or "").strip()
                sec = str(parsed.get("secret") or "").strip()
                if ec:
                    norm = normalize_loopback_controller_url(ec)
                    if norm:
                        results.append(
                            {
                                "transport": "tcp",
                                "endpoint": norm,
                                "display": norm.replace("http://", "").replace("https://", ""),
                                "client": cname,
                                "secret": sec,
                                "has_secret": bool(sec),
                            }
                        )
            except Exception:
                continue
    return results


def _public_target_view(t: dict[str, Any]) -> dict[str, Any]:
    """对外展示的脱敏内核通道描述（严格不含 secret）。"""
    return {
        "transport": str(t.get("transport") or "tcp"),
        "endpoint": str(t.get("endpoint") or ""),
        "display": str(t.get("display") or t.get("endpoint") or ""),
        "client": str(t.get("client") or "Mihomo Core"),
        "has_secret": bool(t.get("has_secret") or t.get("secret")),
    }


def discover_kernel_targets(
    *,
    configs: Optional[list[dict[str, Any]]] = None,
    active_clients: Optional[list[str]] = None,
    custom_controller: str = "",
    custom_secret: str = "",
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
) -> list[dict[str, Any]]:
    """自动发现本机可用 Clash / Mihomo 内核控制通道（优先零配置 Named Pipe，其次配置/回环 TCP）。"""
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(item: dict[str, Any]) -> None:
        key = f"{item['transport']}:{str(item['endpoint']).lower()}"
        if key not in seen:
            seen.add(key)
            targets.append(item)

    # 0. 用户本次会话显式指定的回环控制端口优先级最高
    if str(custom_controller or "").strip():
        raw_c = str(custom_controller).strip()
        if raw_c.startswith("\\\\.\\pipe\\"):
            if not is_safe_mihomo_pipe(raw_c):
                raise ValueError("安全拦截：自定义管道路径不在白名单 Clash/Mihomo 命名管道范围内")
            _add(
                {
                    "transport": "named_pipe",
                    "endpoint": raw_c,
                    "display": raw_c,
                    "client": _infer_pipe_client(raw_c),
                    "secret": str(custom_secret or "").strip(),
                    "has_secret": bool(str(custom_secret or "").strip()),
                }
            )
        else:
            norm = normalize_loopback_controller_url(raw_c)
            if not norm:
                raise ValueError("自定义内核控制地址必须是本机回环地址与合法端口（如 127.0.0.1:9097 或 127.0.0.1:9090）")
            _add(
                {
                    "transport": "tcp",
                    "endpoint": norm,
                    "display": norm.replace("http://", "").replace("https://", ""),
                    "client": "自定义本机 Controller",
                    "secret": str(custom_secret or "").strip(),
                    "has_secret": bool(str(custom_secret or "").strip()),
                }
            )

    # 1. 原生 Win32 命名管道发现（免配置直连 Clash Verge Rev / Clash Party）
    pipes = pipes_provider() if pipes_provider is not None else list_active_mihomo_pipes()
    for pipe in pipes:
        if is_safe_mihomo_pipe(pipe):
            _add(
                {
                    "transport": "named_pipe",
                    "endpoint": pipe,
                    "display": pipe,
                    "client": _infer_pipe_client(pipe),
                    "secret": str(custom_secret or "").strip(),
                    "has_secret": bool(str(custom_secret or "").strip()),
                }
            )

    # 2. 客户端 YAML 提取的回环 Controller
    for item in _extract_yaml_controllers(configs=configs):
        if custom_secret and not item.get("secret"):
            item["secret"] = str(custom_secret).strip()
            item["has_secret"] = True
        bp = urlparse(item["endpoint"])
        if bp.hostname and bp.port and tcp_checker(bp.hostname, int(bp.port)):
            _add(item)

    # 3. 常见默认回环端口兜底（9097 = Clash Verge Rev / 9090 = Mihomo·Clash 默认）
    has_clash_hint = (
        active_clients is None
        or any(
            any(k in str(c).lower() for k in ("clash", "mihomo", "flclash", "cutecloud", "verge", "party", "nyanpasu"))
            for c in active_clients
        )
    )
    if has_clash_hint:
        for port, label in ((9097, "Clash Verge / Mihomo (9097)"), (9090, "Mihomo / Clash (9090)")):
            if tcp_checker("127.0.0.1", port):
                _add(
                    {
                        "transport": "tcp",
                        "endpoint": f"http://127.0.0.1:{port}",
                        "display": f"127.0.0.1:{port}",
                        "client": label,
                        "secret": str(custom_secret or "").strip(),
                        "has_secret": bool(str(custom_secret or "").strip()),
                    }
                )

    return targets


def _resolve_active_target(
    *,
    custom_controller: str = "",
    custom_secret: str = "",
    configs: Optional[list[dict[str, Any]]] = None,
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
) -> tuple[Optional[dict[str, Any]], list[dict[str, Any]], Optional[dict[str, Any]]]:
    """选出首个成功响应 /configs 的活跃内核通道，返回 (target, all_targets, configs_payload_or_auth_err)。"""
    all_targets = discover_kernel_targets(
        configs=configs,
        custom_controller=custom_controller,
        custom_secret=custom_secret,
        pipes_provider=pipes_provider,
        tcp_checker=tcp_checker,
    )
    auth_target: Optional[dict[str, Any]] = None
    for t in all_targets:
        try:
            code, payload = _send_kernel_request(t, "GET", "/configs", timeout_sec=1.5, request_fn=request_fn)
            if code == 200 and isinstance(payload, dict) and (
                "mode" in payload or "mixed-port" in payload or "port" in payload or "tun" in payload
            ):
                return t, all_targets, payload
            if code == 401 and auth_target is None:
                auth_target = t
        except Exception:
            continue
    if auth_target is not None:
        return auth_target, all_targets, {"_auth_required": True}
    return None, all_targets, None


def _extract_latest_delay(node_obj: dict[str, Any]) -> Optional[int]:
    hist = node_obj.get("history")
    if isinstance(hist, list) and hist:
        last = hist[-1]
        if isinstance(last, dict):
            try:
                d = int(last.get("delay", 0) or 0)
                return d if d > 0 else None
            except (TypeError, ValueError):
                return None
    return None


def get_kernel_overview(
    *,
    custom_controller: str = "",
    custom_secret: str = "",
    configs: Optional[list[dict[str, Any]]] = None,
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
) -> dict[str, Any]:
    """只读读取本机活跃 Clash / Mihomo 内核总览：版本、模式、TUN、策略组与当前节点。"""
    target, all_targets, cfg_payload = _resolve_active_target(
        custom_controller=custom_controller,
        custom_secret=custom_secret,
        configs=configs,
        pipes_provider=pipes_provider,
        tcp_checker=tcp_checker,
        request_fn=request_fn,
    )
    pub_targets = [_public_target_view(t) for t in all_targets]

    if target is None or cfg_payload is None:
        return {
            "ok": True,
            "connected": False,
            "auth_required": False,
            "discovered_targets": pub_targets,
            "groups": [],
            "message": (
                "未检测到运行中的 Clash / Mihomo 内核控制通道（已自动排查 Win32 命名管道与 9097/9090 回环端口）。"
                "若你正在使用 Clash Verge Rev / Clash Party / FlClash，请先启动客户端或在设置中开启「外部控制 (External Controller)」。"
            ),
        }

    if cfg_payload.get("_auth_required"):
        return {
            "ok": True,
            "connected": False,
            "auth_required": True,
            "active_target": _public_target_view(target),
            "discovered_targets": pub_targets,
            "groups": [],
            "message": f"已发现内核控制通道 {target['display']}，但设置了访问密钥 (secret)。请在上方临时填入密钥即可连接（仅驻留当前页面内存，绝不落盘）。",
        }

    version_str = ""
    try:
        vcode, vdata = _send_kernel_request(target, "GET", "/version", timeout_sec=1.5, request_fn=request_fn)
        if vcode == 200 and isinstance(vdata, dict):
            version_str = str(vdata.get("version") or "")
            if vdata.get("meta") and "mihomo" not in version_str.lower():
                version_str = f"Mihomo {version_str}".strip()
    except Exception:
        pass

    proxies_map: dict[str, Any] = {}
    try:
        pcode, pdata = _send_kernel_request(target, "GET", "/proxies", timeout_sec=2.5, request_fn=request_fn)
        if pcode == 200 and isinstance(pdata, dict) and isinstance(pdata.get("proxies"), dict):
            proxies_map = pdata["proxies"]
    except Exception:
        proxies_map = {}

    cur_mode_low = str(cfg_payload.get("mode") or "rule").lower()
    groups: list[dict[str, Any]] = []
    for gname, gobj in proxies_map.items():
        if not isinstance(gobj, dict):
            continue
        gtype = str(gobj.get("type") or "")
        if gtype not in _GROUP_TYPES:
            continue
        # 仅在 Global 模式下展示 GLOBAL 组（供用户切换全局出口），Rule/Direct 模式隐藏保持清爽
        if gname.upper() == "GLOBAL" and cur_mode_low != "global":
            continue
        members = [str(m) for m in (gobj.get("all") or []) if str(m).strip()]
        now_node = str(gobj.get("now") or "")
        member_details: list[dict[str, Any]] = []
        for m in members[:80]:
            m_obj = proxies_map.get(m) if isinstance(proxies_map.get(m), dict) else {}
            member_details.append(
                {
                    "name": m,
                    "type": str(m_obj.get("type") or ""),
                    "delay_ms": _extract_latest_delay(m_obj),
                    "alive": bool(m_obj.get("alive", True)),
                    "is_meta": m.upper() in _META_NODES,
                }
            )
        groups.append(
            {
                "name": gname,
                "type": gtype,
                "selectable": gtype == "Selector",
                "now": now_node,
                "now_delay_ms": _extract_latest_delay(proxies_map.get(now_node, {}) if isinstance(proxies_map.get(now_node), dict) else {}),
                "total_nodes": len(members),
                "nodes": member_details,
            }
        )
    # Global 模式下把 GLOBAL 置顶，其余按 Selector 优先与节点数排序
    groups.sort(
        key=lambda g: (
            0 if (cur_mode_low == "global" and g["name"].upper() == "GLOBAL") else 1,
            0 if g["selectable"] else 1,
            -g["total_nodes"],
            g["name"].lower(),
        )
    )

    tun_obj = cfg_payload.get("tun") if isinstance(cfg_payload.get("tun"), dict) else {}
    return {
        "ok": True,
        "connected": True,
        "auth_required": False,
        "active_target": _public_target_view(target),
        "discovered_targets": pub_targets,
        "version": version_str or "Clash / Mihomo",
        "mode": str(cfg_payload.get("mode") or "rule").lower(),
        "tun_enable": bool(tun_obj.get("enable", False)),
        "mixed_port": cfg_payload.get("mixed-port") or cfg_payload.get("port") or None,
        "allow_lan": bool(cfg_payload.get("allow-lan", False)),
        "groups": groups[:30],
        "total_proxies": len(proxies_map),
        "message": f"已连接本机内核 {target['client']}（{target['display']} · {str(cfg_payload.get('mode') or 'rule').upper()} 模式）。",
    }


def _validate_delay_test_url(test_url: str) -> str:
    clean = str(test_url or "").strip() or _DEFAULT_DELAY_TEST_URL
    if len(clean) > 256 or any(ch in clean for ch in ("\r", "\n", " ", "\t")):
        raise ValueError("测速目标 URL 格式不合法")
    parsed = urlparse(clean)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("测速目标 URL 必须是合法的 http:// 或 https:// 网址")
    return clean


def test_group_delays(
    group_name: str,
    *,
    test_url: str = _DEFAULT_DELAY_TEST_URL,
    timeout_ms: int = 3500,
    max_nodes: int = 40,
    custom_controller: str = "",
    custom_secret: str = "",
    configs: Optional[list[dict[str, Any]]] = None,
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
) -> dict[str, Any]:
    """对指定策略组内的代理节点并发执行延迟测速，返回排序榜单与最优存活节点推荐。"""
    gname = str(group_name or "").strip()
    if not gname:
        raise ValueError("请指定要测速的策略组名称")
    clean_url = _validate_delay_test_url(test_url)
    clamped_ms = max(500, min(10000, int(timeout_ms)))
    clamped_max = max(1, min(60, int(max_nodes)))

    target, _, cfg_payload = _resolve_active_target(
        custom_controller=custom_controller,
        custom_secret=custom_secret,
        configs=configs,
        pipes_provider=pipes_provider,
        tcp_checker=tcp_checker,
        request_fn=request_fn,
    )
    if target is None or cfg_payload is None:
        raise RuntimeError("未检测到活跃的本机 Clash / Mihomo 内核控制通道")
    if cfg_payload.get("_auth_required"):
        raise PermissionError("本机内核需要访问密钥 (secret)，请先填入密钥")

    pcode, pdata = _send_kernel_request(target, "GET", "/proxies", timeout_sec=2.5, request_fn=request_fn)
    if pcode != 200 or not isinstance(pdata, dict) or not isinstance(pdata.get("proxies"), dict):
        raise RuntimeError("读取内核策略组列表失败")
    proxies_map = pdata["proxies"]
    gobj = proxies_map.get(gname)
    if not isinstance(gobj, dict):
        raise KeyError(f"未在内核中找到策略组: {gname}")

    all_members = [str(m) for m in (gobj.get("all") or []) if str(m).strip()]
    non_meta_members = [m for m in all_members if m.upper() not in _META_NODES]
    qs = urlencode({"timeout": str(clamped_ms), "url": clean_url})
    http_timeout = max(2.0, clamped_ms / 1000.0 + 1.5)

    results: list[dict[str, Any]] = []
    truncated_count = 0
    used_native_group_api = False

    # 优先尝试 Mihomo 原生单请求全组并发测速 API：GET /group/{group}/delay（零管道并发拥塞、突破 40 节点上限）
    if non_meta_members:
        try:
            enc_group = quote(gname, safe="")
            gcode, gres = _send_kernel_request(
                target,
                "GET",
                f"/group/{enc_group}/delay?{qs}",
                timeout_sec=max(http_timeout, clamped_ms / 1000.0 + 2.5),
                request_fn=request_fn,
            )
            if gcode == 200 and isinstance(gres, dict) and gres and "message" not in gres and "raw" not in gres:
                used_native_group_api = True
                for node_name in non_meta_members:
                    node_obj = proxies_map.get(node_name) if isinstance(proxies_map.get(node_name), dict) else {}
                    ntype = str(node_obj.get("type") or "")
                    raw_d = gres.get(node_name)
                    try:
                        d_int = int(raw_d) if raw_d is not None else 0
                    except (TypeError, ValueError):
                        d_int = 0
                    if d_int > 0:
                        results.append({"name": node_name, "type": ntype, "ok": True, "delay_ms": d_int, "error": ""})
                    else:
                        results.append({"name": node_name, "type": ntype, "ok": False, "delay_ms": None, "error": "超时或不可达"})
        except Exception:
            used_native_group_api = False

    # 兼容旧版 Clash 内核（/group/{g}/delay 返回 404 时平滑回退逐节点并发测速）
    if not used_native_group_api and non_meta_members:
        test_candidates = non_meta_members[:clamped_max]
        truncated_count = max(0, len(non_meta_members) - len(test_candidates))

        def _probe_node(node_name: str) -> dict[str, Any]:
            node_obj = proxies_map.get(node_name) if isinstance(proxies_map.get(node_name), dict) else {}
            ntype = str(node_obj.get("type") or "")
            encoded_name = quote(node_name, safe="")
            try:
                code, res = _send_kernel_request(
                    target,
                    "GET",
                    f"/proxies/{encoded_name}/delay?{qs}",
                    timeout_sec=http_timeout,
                    request_fn=request_fn,
                )
                if code == 200 and isinstance(res, dict) and int(res.get("delay", 0) or 0) > 0:
                    return {
                        "name": node_name,
                        "type": ntype,
                        "ok": True,
                        "delay_ms": int(res["delay"]),
                        "error": "",
                    }
                err_msg = str(res.get("message") or f"HTTP {code}") if isinstance(res, dict) else f"HTTP {code}"
                return {"name": node_name, "type": ntype, "ok": False, "delay_ms": None, "error": err_msg[:80]}
            except Exception as exc:
                return {"name": node_name, "type": ntype, "ok": False, "delay_ms": None, "error": str(exc)[:80]}

        workers = min(8, len(test_candidates))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_probe_node, test_candidates))

    results.sort(key=lambda r: (0 if r["ok"] else 1, r["delay_ms"] if r["delay_ms"] is not None else 999999, r["name"].lower()))
    alive_items = [r for r in results if r["ok"]]
    best = alive_items[0] if alive_items else None
    cur_now = str(gobj.get("now") or "")
    trunc_tip = f"（已测前 {len(results)} 项，余 {truncated_count} 项未测）" if truncated_count else ""
    return {
        "ok": True,
        "group": gname,
        "selectable": str(gobj.get("type") or "") == "Selector",
        "current_node": cur_now,
        "test_url": clean_url,
        "tested_count": len(results),
        "truncated_count": truncated_count,
        "used_native_group_api": used_native_group_api,
        "alive_count": len(alive_items),
        "best_node": best,
        "results": results,
        "message": (
            f"策略组「{gname}」测速完成：{len(alive_items)}/{len(results)} 个节点可用{trunc_tip}，最优推荐「{best['name']}」({best['delay_ms']}ms)。"
            if best
            else f"策略组「{gname}」测速完成：所测 {len(results)} 个节点均超时不可达{trunc_tip}，请检查订阅有效期或本地网络。"
        ),
    }


def _append_kernel_audit(action: str, detail: str, backup_dir: Path = BACKUP_DIR) -> None:
    try:
        from repair import _append_audit_log

        _append_audit_log(action, detail, backup_dir=backup_dir)
    except Exception:
        pass


def switch_group_node(
    group_name: str,
    node_name: str,
    *,
    custom_controller: str = "",
    custom_secret: str = "",
    configs: Optional[list[dict[str, Any]]] = None,
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """切换指定 Selector 策略组的出口节点，并回读确认是否持久生效。"""
    gname = str(group_name or "").strip()
    nname = str(node_name or "").strip()
    if not gname or not nname:
        raise ValueError("策略组名称与目标节点名称均不能为空")

    target, _, cfg_payload = _resolve_active_target(
        custom_controller=custom_controller,
        custom_secret=custom_secret,
        configs=configs,
        pipes_provider=pipes_provider,
        tcp_checker=tcp_checker,
        request_fn=request_fn,
    )
    if target is None or cfg_payload is None:
        raise RuntimeError("未检测到活跃的本机 Clash / Mihomo 内核控制通道")
    if cfg_payload.get("_auth_required"):
        raise PermissionError("本机内核需要访问密钥 (secret)，请先填入密钥")

    enc_group = quote(gname, safe="")
    code, res = _send_kernel_request(
        target,
        "PUT",
        f"/proxies/{enc_group}",
        payload={"name": nname},
        timeout_sec=2.5,
        request_fn=request_fn,
    )
    if code not in (200, 204):
        err_msg = str(res.get("message") or f"HTTP {code}") if isinstance(res, dict) else f"HTTP {code}"
        raise RuntimeError(f"切换节点失败（{err_msg}）：请确认「{gname}」为可手动切换的 Selector 策略组")

    # 回读确认是否生效
    persisted = True
    actual_now = nname
    try:
        vcode, vobj = _send_kernel_request(target, "GET", f"/proxies/{enc_group}", timeout_sec=1.8, request_fn=request_fn)
        if vcode == 200 and isinstance(vobj, dict) and "now" in vobj:
            actual_now = str(vobj.get("now") or "")
            persisted = actual_now == nname
    except Exception:
        pass

    _append_kernel_audit("kernel_switch_node", f"group={gname} node={nname} persisted={persisted}", backup_dir=backup_dir)
    msg = f"已将策略组「{gname}」切换至节点「{nname}」。"
    if not persisted:
        msg += f" 注意：回读当前节点为「{actual_now}」，该组可能为自动测速组或被客户端覆盖。"
    return {
        "ok": True,
        "changed": True,
        "verified_persisted": persisted,
        "group": gname,
        "node": actual_now,
        "requested_node": nname,
        "message": msg,
    }


def switch_kernel_mode(
    mode: str,
    *,
    custom_controller: str = "",
    custom_secret: str = "",
    configs: Optional[list[dict[str, Any]]] = None,
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """安全切换本机 Clash / Mihomo 内核运行模式（rule / global / direct）并回读验证。"""
    clean_mode = str(mode or "").strip().lower()
    if clean_mode not in ("rule", "global", "direct"):
        raise ValueError(f"内核模式仅支持 rule / global / direct，收到: {mode}")

    target, _, cfg_payload = _resolve_active_target(
        custom_controller=custom_controller,
        custom_secret=custom_secret,
        configs=configs,
        pipes_provider=pipes_provider,
        tcp_checker=tcp_checker,
        request_fn=request_fn,
    )
    if target is None or cfg_payload is None:
        raise RuntimeError("未检测到活跃的本机 Clash / Mihomo 内核控制通道")
    if cfg_payload.get("_auth_required"):
        raise PermissionError("本机内核需要访问密钥 (secret)，请先填入密钥")

    old_mode = str(cfg_payload.get("mode") or "").lower()
    if old_mode == clean_mode:
        return {
            "ok": True,
            "changed": False,
            "verified_persisted": True,
            "mode": clean_mode,
            "message": f"内核当前已处于 {clean_mode.upper()} 模式，无需切换。",
        }

    code, res = _send_kernel_request(
        target,
        "PATCH",
        "/configs",
        payload={"mode": clean_mode},
        timeout_sec=2.0,
        request_fn=request_fn,
    )
    if code not in (200, 204):
        err_msg = str(res.get("message") or f"HTTP {code}") if isinstance(res, dict) else f"HTTP {code}"
        raise RuntimeError(f"切换内核模式失败: {err_msg}")

    persisted = True
    actual_mode = clean_mode
    try:
        vcode, vcfg = _send_kernel_request(target, "GET", "/configs", timeout_sec=1.5, request_fn=request_fn)
        if vcode == 200 and isinstance(vcfg, dict):
            actual_mode = str(vcfg.get("mode") or "").lower()
            persisted = actual_mode == clean_mode
    except Exception:
        pass

    _append_kernel_audit("kernel_switch_mode", f"{old_mode}->{clean_mode} persisted={persisted}", backup_dir=backup_dir)
    mode_cn = {"rule": "规则分流 (Rule)", "global": "全局代理 (Global)", "direct": "全局直连 (Direct)"}[clean_mode]
    msg = f"已将本机内核运行模式切换为 {mode_cn}。"
    if not persisted:
        msg += f" 注意：回读仍为 {actual_mode.upper()}，请确认客户端未锁定模式。"
    return {
        "ok": True,
        "changed": True,
        "verified_persisted": persisted,
        "old_mode": old_mode,
        "mode": actual_mode or clean_mode,
        "message": msg,
    }


def inspect_live_rule_hits(
    *,
    host_filter: str = "",
    limit: int = 80,
    custom_controller: str = "",
    custom_secret: str = "",
    configs: Optional[list[dict[str, Any]]] = None,
    pipes_provider: Optional[Callable[[], list[str]]] = None,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    request_fn: Optional[Callable[[dict[str, Any], str, str, Optional[dict[str, Any]], float], tuple[int, Any]]] = None,
) -> dict[str, Any]:
    """只读透视内核实时连接与规则命中记录（/connections + /rules），定位任意域名实际走了哪条订阅规则与节点。"""
    q = str(host_filter or "").strip().lower()
    cap = max(1, min(150, int(limit)))

    target, _, cfg_payload = _resolve_active_target(
        custom_controller=custom_controller,
        custom_secret=custom_secret,
        configs=configs,
        pipes_provider=pipes_provider,
        tcp_checker=tcp_checker,
        request_fn=request_fn,
    )
    if target is None or cfg_payload is None:
        return {
            "ok": True,
            "connected": False,
            "connections": [],
            "matched_rules": [],
            "total_rules": 0,
            "message": "未检测到活跃的本机 Clash / Mihomo 内核控制通道。",
        }
    if cfg_payload.get("_auth_required"):
        return {
            "ok": True,
            "connected": False,
            "auth_required": True,
            "connections": [],
            "matched_rules": [],
            "total_rules": 0,
            "message": "本机内核需要访问密钥 (secret)。",
        }

    conns_out: list[dict[str, Any]] = []
    try:
        ccode, cdata = _send_kernel_request(target, "GET", "/connections", timeout_sec=2.0, request_fn=request_fn)
        raw_conns = (cdata.get("connections") or []) if (ccode == 200 and isinstance(cdata, dict)) else []
        for c in raw_conns:
            if not isinstance(c, dict):
                continue
            meta = c.get("metadata") if isinstance(c.get("metadata"), dict) else {}
            host = str(meta.get("host") or meta.get("sniffHost") or meta.get("destinationIP") or "").strip()
            dst_ip = str(meta.get("destinationIP") or "").strip()
            proc = str(meta.get("process") or "").strip()
            rule = str(c.get("rule") or "").strip()
            rule_payload = str(c.get("rulePayload") or "").strip()
            raw_chains = [str(x) for x in (c.get("chains") or []) if str(x).strip()]
            # Mihomo /connections 语义：chains[0] 为最终出口节点，chains[-1] 为入口策略组；反转为「策略组 → 出口节点」直观展示
            chains = list(reversed(raw_chains))
            if q and q not in host.lower() and q not in proc.lower() and q not in rule_payload.lower() and q not in " ".join(chains).lower():
                continue
            is_fake = dst_ip.startswith("198.18.") or dst_ip.startswith("198.19.")
            conns_out.append(
                {
                    "host": host or dst_ip,
                    "destination_ip": dst_ip,
                    "destination_port": str(meta.get("destinationPort") or ""),
                    "network": str(meta.get("network") or "").upper(),
                    "process": proc,
                    "rule": f"{rule}({rule_payload})" if rule_payload else (rule or "MATCH"),
                    "chains": chains,
                    "outbound": chains[0] if chains else "",
                    "final_node": chains[-1] if chains else "",
                    "is_fake_ip": is_fake,
                    "upload": int(c.get("upload", 0) or 0),
                    "download": int(c.get("download", 0) or 0),
                }
            )
            if len(conns_out) >= cap:
                break
    except Exception:
        conns_out = []

    total_rules = 0
    rules_truncated = False
    matched_rules: list[dict[str, str]] = []
    try:
        rcode, rdata = _send_kernel_request(target, "GET", "/rules", timeout_sec=4.5, request_fn=request_fn)
        if rcode == 200 and isinstance(rdata, dict) and "raw" in rdata and "rules" not in rdata:
            rules_truncated = True
        raw_rules = (rdata.get("rules") or []) if (rcode == 200 and isinstance(rdata, dict)) else []
        total_rules = len(raw_rules)
        for r in raw_rules:
            if not isinstance(r, dict):
                continue
            rtype = str(r.get("type") or "")
            rpay = str(r.get("payload") or "")
            rprox = str(r.get("proxy") or "")
            if q:
                rpay_low = rpay.lower().strip()
                rprox_low = rprox.lower().strip()
                # 严禁空 payload（如 MATCH）匹配任意筛选词，并对反向后缀匹配施加域名标签边界防误伤
                hit_pay = bool(rpay_low) and (
                    q in rpay_low
                    or (len(rpay_low) >= 4 and (q == rpay_low or q.endswith("." + rpay_low)))
                )
                hit_prox = bool(rprox_low) and q in rprox_low
                if hit_pay or hit_prox:
                    matched_rules.append({"type": rtype, "payload": rpay, "proxy": rprox})
            else:
                matched_rules.append({"type": rtype, "payload": rpay, "proxy": rprox})
            if len(matched_rules) >= 25:
                break
    except Exception:
        pass

    return {
        "ok": True,
        "connected": True,
        "active_target": _public_target_view(target),
        "host_filter": host_filter,
        "connections": conns_out,
        "total_rules": total_rules,
        "rules_truncated": rules_truncated,
        "matched_rules": matched_rules,
        "message": (
            f"已抓取 {len(conns_out)} 条实时连接命中记录（/rules 规则集过大未能完整加载，仅展示活跃连接）。"
            if rules_truncated
            else f"已抓取 {len(conns_out)} 条实时连接命中记录（内核共加载 {total_rules} 条分流规则）。"
        ),
    }
