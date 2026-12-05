"""零依赖 Windows 原生系统托盘与可选孤儿代理哨兵（无头/沙盒环境自动安全降级）。"""

from __future__ import annotations

import ctypes
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from urllib.parse import urlparse

from config import STATIC_DIR
from net_probe import check_tcp_listen, parse_proxy_host_port, read_wininet_registry


def _configure_win32_apis(user32: Any, kernel32: Any, shell32: Any = None) -> None:
    """为 64 位 Windows 显式声明 Win32 API 的 argtypes/restype，防止句柄高位截断。"""
    from ctypes import wintypes

    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL

    user32.GetThreadDesktop.argtypes = [wintypes.DWORD]
    user32.GetThreadDesktop.restype = wintypes.HANDLE
    user32.GetUserObjectInformationW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    user32.GetUserObjectInformationW.restype = wintypes.BOOL
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.RegisterClassExW.argtypes = [ctypes.c_void_p]
    user32.RegisterClassExW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindow.restype = wintypes.BOOL
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    user32.LoadIconW.restype = wintypes.HICON
    user32.LoadImageW.argtypes = [
        wintypes.HINSTANCE,
        wintypes.LPCWSTR,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        ctypes.c_void_p,
    ]
    user32.TrackPopupMenu.restype = wintypes.BOOL
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t

    if shell32 is not None:
        shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.c_void_p]
        shell32.Shell_NotifyIconW.restype = wintypes.BOOL


_WIN32_DLL_LOCK = threading.Lock()
_WIN32_DLLS: Optional[tuple[Any, Any, Any]] = None
_ACTIVE_TRAY_STOP_LOCK = threading.Lock()
_ACTIVE_TRAY_STOP_FN: Optional[Callable[[], None]] = None


def _get_win32_dlls() -> tuple[Any, Any, Any]:
    """懒加载并缓存 user32 / kernel32 / shell32，避免高频调用 ctypes.WinDLL 泄漏模块引用计数。"""
    global _WIN32_DLLS
    if _WIN32_DLLS is not None:
        return _WIN32_DLLS
    with _WIN32_DLL_LOCK:
        if _WIN32_DLLS is None:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            _configure_win32_apis(user32, kernel32, shell32)
            _WIN32_DLLS = (user32, kernel32, shell32)
        return _WIN32_DLLS


def stop_active_tray() -> None:
    """优雅销毁当前活跃的系统托盘图标与消息窗口，消除 Ctrl+C/进程退出时的幽灵托盘图标。"""
    with _ACTIVE_TRAY_STOP_LOCK:
        fn = _ACTIVE_TRAY_STOP_FN
    if fn is not None:
        try:
            fn()
        except Exception:
            pass


def copy_text_to_clipboard(text: str) -> bool:
    """使用纯 Win32 API 将 UTF-16 文本写入 Windows 剪贴板（零子进程依赖，兼容 --noconsole EXE）。"""
    if sys.platform != "win32":
        return False
    raw = (str(text or "") + "\0").encode("utf-16-le")
    GMEM_MOVEABLE = 0x0002
    CF_UNICODETEXT = 13
    try:
        user32, kernel32, _ = _get_win32_dlls()
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(raw))
        if not hmem:
            return False
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            return False
        try:
            ctypes.memmove(ptr, raw, len(raw))
        finally:
            kernel32.GlobalUnlock(hmem)

        opened = False
        for _ in range(5):
            if user32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.02)
        if not opened:
            kernel32.GlobalFree(hmem)
            return False
        try:
            user32.EmptyClipboard()
            if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
                kernel32.GlobalFree(hmem)
                return False
            return True
        finally:
            user32.CloseClipboard()
    except Exception:
        return False


def is_interactive_desktop() -> bool:
    """检查当前线程是否运行在带桌面任务栏的交互式会话（避开 exebox-* 隔离桌面）。"""
    if sys.platform != "win32":
        return False
    try:
        from ctypes import wintypes

        user32, kernel32, _ = _get_win32_dlls()
        hdesk = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
        if not hdesk:
            return False
        buf = ctypes.create_unicode_buffer(256)
        needed = wintypes.DWORD()
        if user32.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
            if "exebox" in buf.value.lower():
                return False
        return bool(user32.FindWindowW("Shell_TrayWnd", None))
    except Exception:
        return False


class OrphanProxySentinel:
    """可选只读哨兵：每隔一段间隔巡检是否出现“ProxyEnable=1 但端口连续两次不可达”。"""

    def __init__(
        self,
        interval_sec: float = 30.0,
        wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
        tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
        on_alert: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.interval_sec = max(5.0, float(interval_sec))
        self.wininet_reader = wininet_reader
        self.tcp_checker = tcp_checker
        self.on_alert = on_alert
        self._lock = threading.Lock()
        self._enabled = False
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.last_checked_at: Optional[str] = None
        self.alert_active = False
        self.alert_message = ""
        self._notified_for_current = False

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "interval_sec": self.interval_sec,
                "last_checked_at": self.last_checked_at,
                "alert_active": self.alert_active,
                "alert_message": self.alert_message,
            }

    def _probe_orphan_once(self) -> tuple[bool, str]:
        """单次只读探测是否存在孤儿系统代理、空代理地址或失效本机 PAC。"""
        wininet = self.wininet_reader()
        enable = int(wininet.get("proxy_enable", 0))
        server = str(wininet.get("proxy_server", "") or "").strip()
        pac_url = str(wininet.get("auto_config_url", "") or "").strip()

        if enable == 1 and not server:
            return True, "检测到系统代理总开关已开启但代理地址为空，建议立即清理以恢复上网。"
        if enable == 1 and server:
            host, port = parse_proxy_host_port(server)
            if host and port and not self.tcp_checker(host, port):
                return True, f"检测到孤儿系统代理残留（{server} 未监听），建议立即清理以恢复上网。"
        if pac_url:
            try:
                parsed = urlparse(pac_url)
                p_host = (parsed.hostname or "").lower()
                p_port = parsed.port or (443 if parsed.scheme == "https" else (80 if parsed.scheme == "http" else None))
                if p_host in ("127.0.0.1", "localhost", "::1") and p_port and not self.tcp_checker(p_host, p_port):
                    return True, f"检测到失效的本地 PAC 自动代理脚本（{pac_url}），建议立即清理以恢复上网。"
            except ValueError:
                pass
        return False, ""

    def check_once(self, grace_sleep_sec: float = 1.5, require_enabled: bool = False) -> bool:
        """执行一次带双次确认宽限期的只读孤儿代理探测；返回是否发现孤儿代理。"""
        is_orphan, reason = self._probe_orphan_once()
        if is_orphan and grace_sleep_sec > 0:
            if self._stop.wait(grace_sleep_sec):
                return False
            # 宽限期后重新读取注册表并复测，避免代理正常退出时误报
            is_orphan, reason = self._probe_orphan_once()

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        fire_title = ""
        fire_msg = ""
        with self._lock:
            if require_enabled and not self._enabled:
                return False
            self.last_checked_at = now
            self.alert_active = is_orphan
            if is_orphan:
                self.alert_message = reason
                if not self._notified_for_current:
                    self._notified_for_current = True
                    fire_title = "NetCompass · 网罗盘 孤儿代理预警"
                    fire_msg = self.alert_message
            else:
                self.alert_message = ""
                self._notified_for_current = False

        if fire_msg and self.on_alert is not None:
            try:
                self.on_alert(fire_title, fire_msg)
            except Exception:
                pass
        return is_orphan

    def acknowledge_cleaned(self) -> None:
        """外部执行清理后立即复位活跃告警状态。"""
        with self._lock:
            self.alert_active = False
            self.alert_message = ""
            self._notified_for_current = False

    def _set_enabled_locked(self, enabled: bool) -> bool:
        self._enabled = bool(enabled)
        if not self._enabled:
            self.alert_active = False
            self.alert_message = ""
            self._notified_for_current = False
            return False
        if self._stop.is_set() or self._thread is None or not self._thread.is_alive():
            self._stop = threading.Event()
            stop_ev = self._stop
            self._thread = threading.Thread(target=self._loop, args=(stop_ev,), daemon=True)
            self._thread.start()
        return True

    def toggle(self) -> dict[str, Any]:
        """原子切换哨兵启用状态，消除菜单连点 TOCTOU 竞态。"""
        with self._lock:
            ran = self._set_enabled_locked(not self._enabled)
        if ran:
            self.check_once(grace_sleep_sec=0.0, require_enabled=True)
        return self.status()

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            ran = self._set_enabled_locked(bool(enabled))
        if ran:
            self.check_once(grace_sleep_sec=0.0, require_enabled=True)
        return self.status()

    def _loop(self, stop_ev: Optional[threading.Event] = None) -> None:
        ev = stop_ev if stop_ev is not None else self._stop
        while not ev.wait(self.interval_sec):
            with self._lock:
                active = self._enabled and (ev is self._stop)
            if active:
                try:
                    self.check_once(grace_sleep_sec=1.5, require_enabled=True)
                except Exception:
                    pass

    def stop(self) -> None:
        with self._lock:
            self._enabled = False
            self._stop.set()


def start_tray_async(
    on_open: Callable[[], None],
    on_exit: Callable[[], None],
    sentinel: Optional[OrphanProxySentinel] = None,
    on_shortcut: Optional[Callable[[], None]] = None,
    on_clean_orphan: Optional[Callable[[], str]] = None,
    on_quick_scan: Optional[Callable[[], str]] = None,
    on_flush_dns: Optional[Callable[[], str]] = None,
    on_copy_embed: Optional[Callable[[], str]] = None,
    tooltip: str = "NetCompass · 网罗盘",
) -> tuple[bool, Callable[[str, str], None]]:
    """启动系统托盘图标并返回 (是否成功, 气泡提醒函数)。"""
    noop_notify: Callable[[str, str], None] = lambda t, m: None
    if not is_interactive_desktop():
        return False, noop_notify

    ready_event = threading.Event()
    result_flag = {"ok": False}
    balloon_ref: dict[str, Callable[[str, str], None]] = {"fn": noop_notify}

    def _run() -> None:
        from ctypes import wintypes

        user32, kernel32, shell32 = _get_win32_dlls()
        notify_lock = threading.Lock()
        WM_CLOSE = 0x0010

        WM_NULL = 0x0000
        WM_DESTROY = 0x0002
        WM_COMMAND = 0x0111
        WM_USER = 0x0400
        WM_TRAYICON = WM_USER + 20
        WM_LBUTTONDBLCLK = 0x0203
        WM_RBUTTONUP = 0x0205
        NIM_ADD = 0x00000000
        NIM_MODIFY = 0x00000001
        NIM_DELETE = 0x00000002
        NIF_MESSAGE = 0x00000001
        NIF_ICON = 0x00000002
        NIF_TIP = 0x00000004
        NIF_INFO = 0x00000010
        NIIF_INFO = 0x00000001
        NIIF_WARNING = 0x00000002
        MF_SEPARATOR = 0x0800
        TPM_LEFTALIGN = 0x0000
        TPM_BOTTOMALIGN = 0x0020
        IDI_APPLICATION = 32512

        ID_OPEN = 1001
        ID_EXIT = 1002
        ID_SENTINEL = 1003
        ID_SHORTCUT = 1004
        ID_CLEAN_ORPHAN = 1005
        ID_QUICK_SCAN = 1006
        ID_FLUSH_DNS = 1007
        ID_COPY_EMBED = 1008
        quick_scan_lock = threading.Lock()
        quick_scan_busy = {"running": False}

        WNDPROC = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
        )

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD),
                ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256),
                ("uVersion", wintypes.UINT),
                ("szInfoTitle", wintypes.WCHAR * 64),
                ("dwInfoFlags", wintypes.DWORD),
            ]

        nid_ref: dict[str, NOTIFYICONDATAW] = {}
        destroyed_flag = {"done": False}

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_TRAYICON:
                if lparam == WM_LBUTTONDBLCLK:
                    threading.Thread(target=on_open, daemon=True).start()
                    return 0
                if lparam == WM_RBUTTONUP:
                    pt = wintypes.POINT()
                    user32.GetCursorPos(ctypes.byref(pt))
                    menu = user32.CreatePopupMenu()
                    if menu:
                        user32.AppendMenuW(menu, 0, ID_OPEN, "打开 NetCompass · 网罗盘")
                        if on_quick_scan is not None:
                            scan_lbl = "后台快速体检中..." if quick_scan_busy["running"] else "⚡ 后台快速体检（播报健康分）"
                            user32.AppendMenuW(menu, 0, ID_QUICK_SCAN, scan_lbl)
                        if on_clean_orphan is not None or on_flush_dns is not None:
                            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
                        if on_clean_orphan is not None:
                            user32.AppendMenuW(menu, 0, ID_CLEAN_ORPHAN, "一键安全清理孤儿代理")
                        if on_flush_dns is not None:
                            user32.AppendMenuW(menu, 0, ID_FLUSH_DNS, "🧹 一键刷新 DNS 缓存（免管理员）")
                        if on_copy_embed is not None:
                            user32.AppendMenuW(menu, 0, ID_COPY_EMBED, "🌐 复制 /embed 客户端内嵌地址")
                        if sentinel is not None or on_shortcut is not None:
                            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
                        if sentinel is not None:
                            s_txt = "关闭孤儿代理哨兵" if sentinel.status()["enabled"] else "开启孤儿代理哨兵 (30s)"
                            user32.AppendMenuW(menu, 0, ID_SENTINEL, s_txt)
                        if on_shortcut is not None:
                            user32.AppendMenuW(menu, 0, ID_SHORTCUT, "创建桌面快捷方式")
                        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
                        user32.AppendMenuW(menu, 0, ID_EXIT, "退出服务")
                        user32.SetForegroundWindow(hwnd)
                        user32.TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, None)
                        user32.PostMessageW(hwnd, WM_NULL, 0, 0)
                        user32.DestroyMenu(menu)
                    return 0
            elif msg == WM_COMMAND:
                cmd = wparam & 0xFFFF
                if cmd == ID_OPEN:
                    threading.Thread(target=on_open, daemon=True).start()
                    return 0
                if cmd == ID_QUICK_SCAN and on_quick_scan is not None:
                    def _do_quick_scan() -> None:
                        with quick_scan_lock:
                            if quick_scan_busy["running"]:
                                return
                            quick_scan_busy["running"] = True
                        try:
                            msg_txt = on_quick_scan()
                            balloon_ref["fn"]("NetCompass 快速体检结果", str(msg_txt or "体检完成"))
                        except Exception as exc:
                            balloon_ref["fn"]("NetCompass 体检失败", str(exc)[:200])
                        finally:
                            with quick_scan_lock:
                                quick_scan_busy["running"] = False
                    threading.Thread(target=_do_quick_scan, daemon=True).start()
                    return 0
                if cmd == ID_FLUSH_DNS and on_flush_dns is not None:
                    def _do_flush() -> None:
                        try:
                            msg_txt = on_flush_dns()
                            balloon_ref["fn"]("NetCompass DNS 刷新", str(msg_txt or "已刷新本机 DNS 缓存"))
                        except Exception as exc:
                            balloon_ref["fn"]("NetCompass DNS 刷新失败", str(exc)[:200])
                    threading.Thread(target=_do_flush, daemon=True).start()
                    return 0
                if cmd == ID_COPY_EMBED and on_copy_embed is not None:
                    def _do_copy() -> None:
                        try:
                            msg_txt = on_copy_embed()
                            balloon_ref["fn"]("NetCompass 客户端内嵌地址", str(msg_txt or "已复制到剪贴板"))
                        except Exception as exc:
                            balloon_ref["fn"]("NetCompass 复制失败", str(exc)[:200])
                    threading.Thread(target=_do_copy, daemon=True).start()
                    return 0
                if cmd == ID_CLEAN_ORPHAN and on_clean_orphan is not None:
                    def _do_clean() -> None:
                        try:
                            msg_txt = on_clean_orphan()
                            if sentinel is not None:
                                sentinel.acknowledge_cleaned()
                            balloon_ref["fn"]("NetCompass 安全清理结果", str(msg_txt or "已完成检查"))
                        except Exception:
                            pass
                    threading.Thread(target=_do_clean, daemon=True).start()
                    return 0
                if cmd == ID_SENTINEL and sentinel is not None:
                    threading.Thread(target=sentinel.toggle, daemon=True).start()
                    return 0
                if cmd == ID_SHORTCUT and on_shortcut is not None:
                    threading.Thread(target=on_shortcut, daemon=True).start()
                    return 0
                if cmd == ID_EXIT:
                    destroyed_flag["done"] = True
                    if "nid" in nid_ref:
                        shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid_ref["nid"]))
                    user32.DestroyWindow(hwnd)
                    threading.Thread(target=on_exit, daemon=True).start()
                    return 0
            elif msg == WM_DESTROY:
                destroyed_flag["done"] = True
                if "nid" in nid_ref:
                    shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid_ref["nid"]))
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        cb = WNDPROC(_wnd_proc)
        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"NetCompassTrayWindow_{id(cb)}"
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = cb
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        if not user32.RegisterClassExW(ctypes.byref(wc)):
            ready_event.set()
            return

        hwnd = user32.CreateWindowExW(0, cls_name, "NetCompassTray", 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            user32.UnregisterClassW(cls_name, hinst)
            ready_event.set()
            return

        custom_hicon = 0
        ico_path = STATIC_DIR / "netcompass.ico"
        if ico_path.exists():
            try:
                IMAGE_ICON = 1
                LR_LOADFROMFILE = 0x0010
                LR_DEFAULTSIZE = 0x0040
                custom_hicon = user32.LoadImageW(
                    None,
                    str(ico_path),
                    IMAGE_ICON,
                    0,
                    0,
                    LR_LOADFROMFILE | LR_DEFAULTSIZE,
                )
            except Exception:
                custom_hicon = 0
        hicon = custom_hicon or user32.LoadIconW(None, ctypes.c_wchar_p(IDI_APPLICATION))
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = hicon
        nid.szTip = tooltip[:127]
        nid_ref["nid"] = nid

        if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
            if custom_hicon:
                user32.DestroyIcon(custom_hicon)
            user32.DestroyWindow(hwnd)
            user32.UnregisterClassW(cls_name, hinst)
            ready_event.set()
            return

        def _notify_balloon(title: str, message: str) -> None:
            with notify_lock:
                if destroyed_flag["done"] or not user32.IsWindow(hwnd):
                    return
                info = NOTIFYICONDATAW()
                info.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
                info.hWnd = hwnd
                info.uID = 1
                info.uFlags = NIF_INFO
                info.szInfoTitle = title[:63]
                info.szInfo = message[:255]
                is_warn = any(k in title for k in ("预警", "失败", "异常", "警告"))
                info.dwInfoFlags = NIIF_WARNING if is_warn else NIIF_INFO
                shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(info))

        def _stop_this_tray() -> None:
            with notify_lock:
                if destroyed_flag["done"]:
                    return
                destroyed_flag["done"] = True
                if user32.IsWindow(hwnd):
                    user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)

        with _ACTIVE_TRAY_STOP_LOCK:
            global _ACTIVE_TRAY_STOP_FN
            _ACTIVE_TRAY_STOP_FN = _stop_this_tray

        balloon_ref["fn"] = _notify_balloon
        result_flag["ok"] = True
        ready_event.set()

        msg = wintypes.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            with notify_lock:
                destroyed_flag["done"] = True
                if "nid" in nid_ref:
                    shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid_ref["nid"]))
            if custom_hicon:
                user32.DestroyIcon(custom_hicon)
            user32.UnregisterClassW(cls_name, hinst)
            with _ACTIVE_TRAY_STOP_LOCK:
                if _ACTIVE_TRAY_STOP_FN is _stop_this_tray:
                    _ACTIVE_TRAY_STOP_FN = None

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    ready_event.wait(timeout=2.0)
    return result_flag["ok"], balloon_ref["fn"]
