"""安全修复与备份回滚模块：带门禁校验、备份管理与 WinINet 热刷新。"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlparse

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore

from app_store import AppRuleStore
from config import (
    BACKUP_DIR,
    BASE_DIR,
    CAMPUS_INTRANET_BYPASS_DOMAINS,
    COMMON_PROXY_PROCESSES,
    ENV_LOCK,
    ENV_REG_PATH,
    SOCKS_ONLY_PROXY_PORTS,
    SUBPROCESS_NO_WINDOW,
    WININET_REG_PATH,
    decode_subprocess_bytes,
    detect_known_client_configs,
    load_profile,
    run_hidden_subprocess,
    safe_env_copy,
)
from net_probe import (
    _read_system_env_vars,
    check_running_processes,
    check_tcp_listen,
    discover_local_proxy_ports,
    inspect_ca_env_conflicts,
    inspect_dev_tool_proxies,
    mask_user_path,
    match_proxy_override,
    parse_proxy_host_port,
    parse_proxy_scheme_host_port,
    read_wininet_registry,
    split_proxy_override,
)


_DLL_LOCK = threading.Lock()
_WININET_DLL: Any = None
_USER32_DLL: Any = None
_AUDIT_LOG_MAX_BYTES = 256 * 1024
_AUDIT_LOG_KEEP_LINES = 500


def _get_wininet_dll() -> Any:
    global _WININET_DLL
    if _WININET_DLL is not None:
        return _WININET_DLL
    with _DLL_LOCK:
        if _WININET_DLL is None:
            from ctypes import wintypes

            dll = ctypes.WinDLL("wininet", use_last_error=True)
            dll.InternetSetOptionW.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            dll.InternetSetOptionW.restype = wintypes.BOOL
            _WININET_DLL = dll
        return _WININET_DLL


def _get_user32_dll() -> Any:
    global _USER32_DLL
    if _USER32_DLL is not None:
        return _USER32_DLL
    with _DLL_LOCK:
        if _USER32_DLL is None:
            from ctypes import wintypes

            dll = ctypes.WinDLL("user32", use_last_error=True)
            # 64 位 Windows 上 SendMessageTimeoutW 第 7 参数为 PDWORD_PTR (8 字节)，必须使用 c_size_t 防止 4 字节越界写堆
            dll.SendMessageTimeoutW.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPCWSTR,
                wintypes.UINT,
                wintypes.UINT,
                ctypes.POINTER(ctypes.c_size_t),
            ]
            dll.SendMessageTimeoutW.restype = ctypes.c_ssize_t
            _USER32_DLL = dll
        return _USER32_DLL


def _sync_wininet_per_connection_options() -> bool:
    """调用 Windows 官方 WinINet INTERNET_OPTION_PER_CONNECTION_OPTION(75) 原子同步 Connections\\DefaultConnectionSettings。"""
    if sys.platform != "win32" or winreg is None:
        return False
    try:
        from ctypes import wintypes

        class _FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        class _OPT_VAL(ctypes.Union):
            _fields_ = [
                ("dwValue", wintypes.DWORD),
                ("pszValue", wintypes.LPWSTR),
                ("ftValue", _FILETIME),
            ]

        class _PER_CONN_OPT(ctypes.Structure):
            _fields_ = [
                ("dwOption", wintypes.DWORD),
                ("Value", _OPT_VAL),
            ]

        class _PER_CONN_OPT_LIST(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("pszConnection", wintypes.LPWSTR),
                ("dwOptionCount", wintypes.DWORD),
                ("dwOptionError", wintypes.DWORD),
                ("pOptions", ctypes.POINTER(_PER_CONN_OPT)),
            ]

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WININET_REG_PATH, 0, winreg.KEY_READ) as key:
            def _q(name: str, default: Any = None) -> Any:
                try:
                    val, _ = winreg.QueryValueEx(key, name)
                    return val
                except FileNotFoundError:
                    return default

            proxy_enable = 1 if int(_q("ProxyEnable", 0) or 0) != 0 else 0
            proxy_server = str(_q("ProxyServer", "") or "")
            proxy_override = str(_q("ProxyOverride", "") or "")
            auto_config_url = str(_q("AutoConfigURL", "") or "").strip()
            flat_auto_detect = _q("AutoDetect", None)

        # 与 net_probe.read_wininet_registry 保持同一权威优先级：Windows 10/11 以 DefaultConnectionSettings 位 0x08 为准
        auto_detect = 1 if int(flat_auto_detect or 0) != 0 else 0
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                rf"{WININET_REG_PATH}\Connections",
                0,
                winreg.KEY_READ,
            ) as ck:
                dcs, _ = winreg.QueryValueEx(ck, "DefaultConnectionSettings")
                if isinstance(dcs, (bytes, bytearray)) and len(dcs) >= 12:
                    auto_detect = 1 if (int.from_bytes(dcs[8:12], "little") & 0x08) else 0
        except OSError:
            pass

        # PROXY_TYPE_DIRECT(1) | PROXY_TYPE_PROXY(2) | PROXY_TYPE_AUTO_PROXY_URL(4) | PROXY_TYPE_AUTO_DETECT(8)
        flags = 0x01
        if proxy_enable and proxy_server.strip():
            flags |= 0x02
        if auto_config_url:
            flags |= 0x04
        if auto_detect:
            flags |= 0x08

        opts = (_PER_CONN_OPT * 4)()
        opts[0].dwOption = 1  # INTERNET_PER_CONNECTION_FLAGS
        opts[0].Value.dwValue = flags
        opts[1].dwOption = 2  # INTERNET_PER_CONNECTION_PROXY_SERVER
        opts[1].Value.pszValue = proxy_server if proxy_server else ""
        opts[2].dwOption = 3  # INTERNET_PER_CONNECTION_PROXY_BYPASS
        opts[2].Value.pszValue = proxy_override if proxy_override else ""
        opts[3].dwOption = 4  # INTERNET_PER_CONNECTION_AUTOCONFIG_URL
        opts[3].Value.pszValue = auto_config_url if auto_config_url else ""

        opt_list = _PER_CONN_OPT_LIST()
        opt_list.dwSize = ctypes.sizeof(_PER_CONN_OPT_LIST)
        opt_list.pszConnection = None
        opt_list.dwOptionCount = 4
        opt_list.dwOptionError = 0
        opt_list.pOptions = opts

        wininet = _get_wininet_dll()
        return bool(wininet.InternetSetOptionW(None, 75, ctypes.byref(opt_list), ctypes.sizeof(opt_list)))
    except Exception:
        return False


def notify_wininet_changed() -> bool:
    """同步 WinINet Per-Connection 二进制配置并广播通知刷新（OPTION 75 + 39 + 37）。"""
    try:
        _sync_wininet_per_connection_options()
        wininet = _get_wininet_dll()
        ok1 = bool(wininet.InternetSetOptionW(None, 39, None, 0))
        ok2 = bool(wininet.InternetSetOptionW(None, 37, None, 0))
        return bool(ok1 and ok2)
    except (AttributeError, OSError):
        return False


def write_wininet_value(name: str, value: Any, value_type: str = "dword") -> None:
    if winreg is None:
        raise RuntimeError("当前非 Windows 环境，无法写入 WinINet 注册表")
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, WININET_REG_PATH, 0, winreg.KEY_SET_VALUE
    ) as key:
        if name == "AutoConfigURL" and str(value or "") == "":
            try:
                winreg.DeleteValue(key, name)
            except FileNotFoundError:
                pass
            return
        reg_type = winreg.REG_DWORD if value_type == "dword" else winreg.REG_SZ
        winreg.SetValueEx(key, name, 0, reg_type, value)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    try:
        # 使用二进制写盘保留原文件的 LF/CRLF 换行字节，避免把 Unix/Flutter 配置文件静默改写为 CRLF
        tmp_path.write_bytes(text.encode("utf-8"))
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _read_text_preserve_newlines(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="replace")


_BACKUP_LIST_CACHE_LOCK = threading.Lock()
_BACKUP_LIST_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}


def _save_backup_kind(
    snapshot: dict[str, Any],
    *,
    prefix: str = "wininet-backup",
    backup_dir: Path = BACKUP_DIR,
    keep_latest: int = 50,
) -> str:
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:19]
    suffix = uuid.uuid4().hex[:4]
    path = backup_dir / f"{prefix}-{ts}-{suffix}.json"
    _atomic_write_text(path, json.dumps(snapshot, ensure_ascii=False, indent=2))
    try:
        old_files = sorted(backup_dir.glob(f"{prefix}-*.json"), reverse=True)[max(10, keep_latest):]
        for old_f in old_files:
            old_f.unlink(missing_ok=True)
    except OSError:
        pass
    return str(path)


def _save_backup(snapshot: dict[str, Any], backup_dir: Path = BACKUP_DIR, keep_latest: int = 50) -> str:
    return _save_backup_kind(snapshot, prefix="wininet-backup", backup_dir=backup_dir, keep_latest=keep_latest)


def clear_audit_logs(backup_dir: Path = BACKUP_DIR) -> bool:
    log_path = backup_dir / "audit.log"
    if not log_path.exists():
        return False
    try:
        log_path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _append_audit_log(action: str, detail: str, backup_dir: Path = BACKUP_DIR) -> None:
    """在本地备份目录追加只读审计摘要行（不含密钥/密码），并在超出 256 KB 时自动截断保留最近 500 行。"""
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        safe_detail = str(detail or "").replace("\r", " ").replace("\n", " ")[:240]
        log_path = backup_dir / "audit.log"
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {action}: {safe_detail}\n")
        try:
            if log_path.stat().st_size > _AUDIT_LOG_MAX_BYTES:
                tail_lines = [x for x in log_path.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]
                _atomic_write_text(log_path, "\n".join(tail_lines[-_AUDIT_LOG_KEEP_LINES:]) + "\n")
        except OSError:
            pass
    except OSError:
        pass


def list_audit_logs(backup_dir: Path = BACKUP_DIR, limit: int = 30) -> list[str]:
    log_path = backup_dir / "audit.log"
    if not log_path.exists():
        return []
    try:
        size = log_path.stat().st_size
        # 仅读取文件尾部最多 64 KB，避免长期运行后全量读盘
        read_bytes = min(size, 65536)
        with log_path.open("rb") as fh:
            if size > read_bytes:
                fh.seek(size - read_bytes)
                raw = fh.read()
                nl = raw.find(b"\n")
                if nl >= 0:
                    raw = raw[nl + 1:]
            else:
                raw = fh.read()
        lines = [x.strip() for x in raw.decode("utf-8", errors="replace").splitlines() if x.strip()]
        return lines[-max(1, limit):][::-1]
    except OSError:
        return []


def list_backups(backup_dir: Path = BACKUP_DIR) -> list[dict[str, Any]]:
    if not backup_dir.exists():
        return []
    wininet_files = list(backup_dir.glob("wininet-backup-*.json"))
    env_files = list(backup_dir.glob("env-backup-*.json"))
    devtool_files = list(backup_dir.glob("devtool-backup-*.json"))
    client_files = list(backup_dir.glob("client-backup-*.json"))
    files = sorted(
        wininet_files + env_files + devtool_files + client_files,
        key=lambda p: p.name.split("-backup-", 1)[-1],
        reverse=True,
    )
    items: list[dict[str, Any]] = []
    for f in files[:25]:
        try:
            st = f.stat()
            cache_key = (str(f), st.st_mtime_ns, st.st_size)
            with _BACKUP_LIST_CACHE_LOCK:
                cached = _BACKUP_LIST_CACHE.get(cache_key)
            if cached is not None:
                items.append(dict(cached))
                continue
            data = json.loads(f.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            entry: Optional[dict[str, Any]] = None
            if f.name.startswith("env-backup-"):
                keys = sorted(str(k) for k in data.keys())
                entry = {
                    "filename": f.name,
                    "kind": "env",
                    "proxy_enable": None,
                    "proxy_server": ", ".join(keys) or "环境变量",
                    "override_count": len(keys),
                }
            elif f.name.startswith("devtool-backup-"):
                entries = data.get("dead_entries") if isinstance(data.get("dead_entries"), list) else []
                labels = [f"{e.get('tool', '')} {e.get('key', '')}".strip() for e in entries if isinstance(e, dict)]
                entry = {
                    "filename": f.name,
                    "kind": "devtool",
                    "proxy_enable": None,
                    "proxy_server": ", ".join(labels) or "Git / npm 代理快照",
                    "override_count": len(labels),
                }
            elif f.name.startswith("client-backup-"):
                added = data.get("added_domains") if isinstance(data.get("added_domains"), list) else []
                removed = data.get("removed_domains") if isinstance(data.get("removed_domains"), list) else []
                entry = {
                    "filename": f.name,
                    "kind": "client",
                    "proxy_enable": None,
                    "proxy_server": str(data.get("client") or "代理客户端配置"),
                    "override_count": len(added) + len(removed),
                }
            else:
                if not any(k in data for k in ("proxy_enable", "proxy_server", "proxy_override")):
                    continue
                entry = {
                    "filename": f.name,
                    "kind": "wininet",
                    "proxy_enable": data.get("proxy_enable", 0),
                    "proxy_server": data.get("proxy_server", ""),
                    "override_count": len(split_proxy_override(str(data.get("proxy_override", "")))),
                }
            with _BACKUP_LIST_CACHE_LOCK:
                if len(_BACKUP_LIST_CACHE) > 128:
                    _BACKUP_LIST_CACHE.clear()
                _BACKUP_LIST_CACHE[cache_key] = dict(entry)
            items.append(entry)
        except (OSError, json.JSONDecodeError):
            continue
    return items


def read_backup_detail(filename: str, backup_dir: Path = BACKUP_DIR) -> dict[str, Any]:
    """只读读取指定备份快照详情（严格防路径穿越），供前端恢复前预览确认。"""
    raw_name = str(filename or "").strip()
    safe_name = Path(raw_name).name
    if not raw_name or safe_name != raw_name or "/" in raw_name or "\\" in raw_name:
        raise ValueError("非法的备份文件名")
    is_wininet = safe_name.startswith("wininet-backup-") and safe_name.endswith(".json")
    is_env = safe_name.startswith("env-backup-") and safe_name.endswith(".json")
    is_devtool = safe_name.startswith("devtool-backup-") and safe_name.endswith(".json")
    is_client = safe_name.startswith("client-backup-") and safe_name.endswith(".json")
    if not (is_wininet or is_env or is_devtool or is_client):
        raise ValueError("非法的备份文件名")
    target = (backup_dir / safe_name).resolve()
    base_resolved = backup_dir.resolve()
    if not target.is_relative_to(base_resolved):
        raise ValueError("非法的备份文件路径")
    if not target.exists():
        raise FileNotFoundError(f"未找到备份文件: {safe_name}")

    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"备份文件已损坏，无法解析 JSON: {safe_name}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"备份文件格式无效（非 JSON 对象）: {safe_name}")

    preview_data: dict[str, Any] = data
    if is_env:
        kind = "env"
        restorable = bool(data)
        summary = f"用户环境变量快照（共 {len(data)} 项：{', '.join(sorted(str(k) for k in data.keys())) or '空'}）"
    elif is_devtool:
        kind = "devtool"
        restorable = False
        entries = data.get("dead_entries") if isinstance(data.get("dead_entries"), list) else []
        summary = f"Git / npm 清理审计快照（记录 {len(entries)} 项失效配置，仅支持查看）"
    elif is_client:
        kind = "client"
        restorable = bool(data.get("target_path") and isinstance(data.get("original_content"), str))
        cname = str(data.get("client") or "代理客户端")
        added = data.get("added_domains") if isinstance(data.get("added_domains"), list) else []
        removed = data.get("removed_domains") if isinstance(data.get("removed_domains"), list) else []
        summary = f"代理客户端配置快照（{cname} | 变更 +{len(added)} / -{len(removed)} 条直连域名，支持一键无损回滚）"
        orig_text = str(data.get("original_content") or "")
        preview_data = {
            "client": cname,
            "config_kind": data.get("config_kind", ""),
            "target_path": data.get("target_path_masked") or mask_user_path(Path(str(data.get("target_path") or ""))),
            "sha256_before": data.get("sha256_before", ""),
            "added_domains": added,
            "removed_domains": removed,
            "original_size_bytes": len(orig_text.encode("utf-8")),
            "original_preview": orig_text[:2500] + ("\n...（内容较长，仅预览前 2500 字符）" if len(orig_text) > 2500 else ""),
        }
    else:
        kind = "wininet"
        restorable = all(k in data for k in ("proxy_enable", "proxy_server", "proxy_override"))
        ov_count = len(split_proxy_override(str(data.get("proxy_override", ""))))
        summary = (
            f"WinINet 系统代理快照（开关={'开' if data.get('proxy_enable') else '关'} | "
            f"地址={data.get('proxy_server') or '空'} | AutoDetect={data.get('auto_detect', 0)} | "
            f"白名单 {ov_count} 条）"
        )
    return {
        "ok": True,
        "filename": safe_name,
        "kind": kind,
        "restorable": restorable,
        "summary": summary,
        "data": preview_data,
    }


def write_user_env_var(name: str, value: str) -> None:
    if winreg is None:
        raise RuntimeError("当前非 Windows 环境，无法写入用户环境变量")
    # 含 %VAR% 占位符时按 REG_EXPAND_SZ 写入，防止还原证书/路径变量后环境变量不展开
    reg_type = winreg.REG_EXPAND_SZ if ("%" in str(value) and str(value).count("%") >= 2) else winreg.REG_SZ
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, reg_type, value)


def restore_backup(
    filename: str,
    backup_dir: Path = BACKUP_DIR,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    env_writer: Optional[Callable[[str, str], None]] = None,
    env_notifier: Optional[Callable[[], bool]] = None,
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
    process_checker: Optional[Callable[[list[str]], dict[str, bool]]] = None,
    exe_path_finder: Optional[Callable[[str], Optional[Path]]] = None,
    process_stopper: Optional[Callable[[list[str]], None]] = None,
    process_launcher: Optional[Callable[[Path], None]] = None,
) -> dict[str, Any]:
    raw_name = str(filename or "").strip()
    safe_name = Path(raw_name).name
    if not raw_name or safe_name != raw_name or "/" in raw_name or "\\" in raw_name:
        raise ValueError("非法的备份文件名")
    is_wininet = safe_name.startswith("wininet-backup-") and safe_name.endswith(".json")
    is_env = safe_name.startswith("env-backup-") and safe_name.endswith(".json")
    is_devtool = safe_name.startswith("devtool-backup-") and safe_name.endswith(".json")
    is_client = safe_name.startswith("client-backup-") and safe_name.endswith(".json")
    if not (is_wininet or is_env or is_devtool or is_client):
        raise ValueError("非法的备份文件名")
    target = (backup_dir / safe_name).resolve()
    base_resolved = backup_dir.resolve()
    if not target.is_relative_to(base_resolved):
        raise ValueError("非法的备份文件路径")
    if not target.exists():
        raise FileNotFoundError(f"未找到备份文件: {safe_name}")

    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"备份文件已损坏，无法解析 JSON: {safe_name}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"备份文件格式无效（非 JSON 对象）: {safe_name}")

    if is_devtool:
        raise ValueError("Git / npm 清理快照仅供审计查看，请在代码片区重新配置或手动恢复 .gitconfig / .npmrc")

    if is_client:
        raw_target = str(data.get("target_path") or "").strip()
        orig_content = data.get("original_content")
        config_kind = str(data.get("config_kind") or "").strip()
        cname = str(data.get("client") or "代理客户端")
        if not raw_target or not isinstance(orig_content, str):
            raise ValueError(f"客户端备份文件缺少原始路径或正文，已拒绝还原: {safe_name}")
        target_cfg = Path(raw_target).resolve()
        detected = configs_provider() if configs_provider is not None else detect_known_client_configs()
        allowed_paths = {Path(str(item["path"])).resolve() for item in detected if item.get("path")}
        # Tab 5 白名单客户端覆写脚本（netcompass-override.js）备份也纳入受控还原白名单
        if config_kind == "override_js":
            try:
                from subscription_audit import _detect_clash_override_targets

                ov_targets = _detect_clash_override_targets(configs_provider=lambda: detected)
                for ot in ov_targets:
                    sp = ot.get("script_path")
                    if sp:
                        allowed_paths.add(Path(str(sp)).resolve())
            except Exception:
                pass
        # 便携版 v2rayN 在用户关闭后无法通过运行进程反查，若同目录存在 v2rayN.exe 且目标为 guiNConfig.json 允许安全还原
        is_portable_v2rayn = (
            config_kind == "v2rayn_json"
            and target_cfg.name.lower() == "guinconfig.json"
            and target_cfg.parent.exists()
            and (target_cfg.parent / "v2rayN.exe").exists()
        )
        if target_cfg not in allowed_paths and not is_portable_v2rayn:
            raise ValueError(f"安全拦截：备份目标路径不在本机已识别代理客户端白名单内，已拒绝还原: {safe_name}")

        restarted = False
        relaunch_exe: Optional[Path] = None
        if config_kind == "flutter_shared_prefs":
            running_procs = _find_running_flutter_processes(cname, process_checker=process_checker)
            if running_procs:
                relaunch_exe = _locate_flutter_gui_exe(cname, running_procs, exe_path_finder=exe_path_finder)
                _stop_client_processes(running_procs, process_stopper=process_stopper, process_checker=process_checker)
                restarted = True

        _atomic_write_text(target_cfg, orig_content)
        expected_sha = str(data.get("sha256_before") or "").strip()
        actual_sha = hashlib.sha256(_read_text_preserve_newlines(target_cfg).encode("utf-8")).hexdigest()
        if expected_sha and actual_sha != expected_sha:
            raise RuntimeError("客户端配置还原后哈希校验不一致，请检查文件是否被其他进程锁定")

        if restarted and relaunch_exe is not None:
            _launch_client_exe(relaunch_exe, process_launcher=process_launcher)

        _append_audit_log("restore_client_backup", f"restored={safe_name} client={cname}", backup_dir=backup_dir)
        extra_tip = "（已自动重启客户端使其加载原配置）" if restarted else "（请在代理软件内重载配置或重开一次系统代理使其生效）"
        return {
            "ok": True,
            "kind": "client",
            "client": cname,
            "restored": safe_name,
            "restarted": restarted,
            "message": f"已将「{cname}」配置文件逐字节还原为备份 {safe_name}{extra_tip}",
        }

    if is_env:
        writer = env_writer or write_user_env_var
        enotify = env_notifier or notify_env_changed
        restored_keys: list[str] = []
        for k, v in data.items():
            if not isinstance(k, str) or not k.strip():
                continue
            writer(str(k), str(v))
            restored_keys.append(str(k))
        if not restored_keys:
            raise ValueError(f"环境变量备份中未包含可还原的键值: {safe_name}")
        refreshed = enotify()
        _append_audit_log("restore_env_backup", f"restored={safe_name} keys={len(restored_keys)}", backup_dir=backup_dir)
        return {
            "ok": True,
            "kind": "env",
            "restored": safe_name,
            "env_refreshed": refreshed,
            "message": f"已从备份 {safe_name} 还原用户环境变量（{', '.join(restored_keys)}，新开终端生效）。",
        }

    # 强制校验 WinINet 备份 schema，避免误将其他快照或损坏 JSON 写入注册表清空系统代理
    if not all(k in data for k in ("proxy_enable", "proxy_server", "proxy_override")):
        raise ValueError(f"该备份文件缺少必需的 WinINet 字段，已拒绝还原以防清空系统代理: {safe_name}")

    reg_writer("ProxyEnable", int(data.get("proxy_enable", 0)), "dword")
    reg_writer("ProxyServer", str(data.get("proxy_server", "")), "sz")
    reg_writer("ProxyOverride", str(data.get("proxy_override", "")), "sz")
    if "auto_config_url" in data:
        reg_writer("AutoConfigURL", str(data.get("auto_config_url", "")), "sz")
    if "auto_detect" in data:
        reg_writer("AutoDetect", int(data.get("auto_detect", 0) or 0), "dword")
    refreshed = notifier()
    _append_audit_log("restore_backup", f"restored={safe_name}", backup_dir=backup_dir)
    return {
        "ok": True,
        "kind": "wininet",
        "restored": safe_name,
        "wininet_refreshed": refreshed,
        "message": f"已从备份 {safe_name} 还原 WinINet 设置并刷新系统缓存。",
    }


def _is_orphan_pac_url(auto_config_url: str, tcp_checker: Callable[[str, int], bool]) -> bool:
    if not auto_config_url:
        return False
    try:
        parsed = urlparse(auto_config_url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else (80 if parsed.scheme == "http" else None))
    except ValueError:
        return False
    return bool(host in ("127.0.0.1", "localhost", "::1") and port and not tcp_checker(host, port))


def clear_orphan_proxy(
    force: bool = False,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """仅当确认代理端口未监听时清理孤儿 ProxyEnable=1 / 失效本机 PAC，防止误关正常代理。"""
    current = wininet_reader()
    enable = 1 if int(current.get("proxy_enable", 0) or 0) != 0 else 0
    server = str(current.get("proxy_server", ""))
    auto_config_url = str(current.get("auto_config_url", "") or "").strip()
    orphan_pac = _is_orphan_pac_url(auto_config_url, tcp_checker)

    if enable == 0 and not orphan_pac:
        return {"ok": True, "changed": False, "blocked": False, "message": "ProxyEnable 本身已为 0 且无失效 PAC，无需清理"}

    host, port = parse_proxy_host_port(server)
    alive = bool(enable == 1 and host and port and tcp_checker(host, port))
    if alive and not force and not orphan_pac:
        return {
            "ok": False,
            "changed": False,
            "blocked": True,
            "message": f"安全门禁拦截：代理 {server} 正在监听中，不是孤儿代理，拒绝自动关闭。",
        }

    backup_path = _save_backup(current, backup_dir=backup_dir)
    did_disable_proxy = False
    did_clear_pac = False
    if enable == 1 and (not alive or force):
        reg_writer("ProxyEnable", 0, "dword")
        did_disable_proxy = True
    if orphan_pac:
        reg_writer("AutoConfigURL", "", "sz")
        did_clear_pac = True
    refreshed = notifier()

    # 若使用真实 WinINet，留出短暂异步回写窗口再复验持久化状态
    if wininet_reader is read_wininet_registry:
        time.sleep(0.18)
    after = wininet_reader()
    reverted = (
        (did_disable_proxy and int(after.get("proxy_enable", 0) or 0) != 0)
        or (did_clear_pac and bool(str(after.get("auto_config_url", "") or "").strip()))
    )
    _append_audit_log(
        "clear_orphan_proxy",
        f"proxy_enable={0 if did_disable_proxy else enable} pac_cleared={did_clear_pac} force={force} persisted={not reverted}",
        backup_dir=backup_dir,
    )
    parts: list[str] = []
    if did_disable_proxy:
        parts.append(f"清理孤儿 ProxyEnable=0（原代理 {server or '空'}）")
    if did_clear_pac:
        parts.append(f"清空失效 PAC 脚本（{auto_config_url}）")
    msg = f"已备份配置并{'、'.join(parts)}。"
    if reverted:
        msg += " 注意：检测到写入后立即被运行中代理软件覆写回原状态，请先退出对应代理软件后再清理。"
    return {
        "ok": True,
        "changed": did_disable_proxy or did_clear_pac,
        "blocked": False,
        "verified_persisted": not reverted,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "message": msg,
    }


def repoint_proxy_to_alive_port(
    target_port: Any,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    backup_dir: Path = BACKUP_DIR,
    protocol: str = "auto",
) -> dict[str, Any]:
    """安全门禁改指系统代理：仅允许指向经实时确认处于本机存活监听的 127.0.0.1 端口（改前自动备份）。"""
    if isinstance(target_port, bool):
        raise ValueError("端口号必须是 1024 ~ 65535 之间的整数")
    try:
        port_num = int(str(target_port).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError("端口号必须是 1024 ~ 65535 之间的整数") from exc
    if not (1024 <= port_num <= 65535):
        raise ValueError("目标代理端口必须在 1024 ~ 65535 之间")

    proto = str(protocol or "auto").strip().lower()
    if proto not in ("auto", "http", "socks5"):
        raise ValueError(f"代理协议仅支持 auto / http / socks5，收到: {protocol}")

    if not tcp_checker("127.0.0.1", port_num):
        return {
            "ok": False,
            "changed": False,
            "blocked": True,
            "message": f"安全门禁拦截：127.0.0.1:{port_num} 当前未在监听，拒绝指向死端口。",
        }

    current = wininet_reader()
    use_socks = (proto == "socks5") or (proto == "auto" and port_num in SOCKS_ONLY_PROXY_PORTS)
    new_server = f"socks=127.0.0.1:{port_num}" if use_socks else f"127.0.0.1:{port_num}"
    cur_en = 1 if int(current.get("proxy_enable", 0) or 0) != 0 else 0
    cur_srv = str(current.get("proxy_server", "") or "").strip()
    cur_pac = str(current.get("auto_config_url", "") or "").strip()
    orphan_pac = _is_orphan_pac_url(cur_pac, tcp_checker)
    if cur_en == 1 and cur_srv == new_server and not orphan_pac:
        return {
            "ok": True,
            "changed": False,
            "blocked": False,
            "proxy_server": new_server,
            "message": f"系统代理已经指向存活端口 {new_server}，无需修改。",
        }

    backup_path = _save_backup(current, backup_dir=backup_dir)
    reg_writer("ProxyServer", new_server, "sz")
    reg_writer("ProxyEnable", 1, "dword")
    if orphan_pac:
        reg_writer("AutoConfigURL", "", "sz")
    refreshed = notifier()
    if wininet_reader is read_wininet_registry:
        time.sleep(0.18)
    after = wininet_reader()
    persisted = (
        int(after.get("proxy_enable", 0) or 0) != 0
        and str(after.get("proxy_server", "") or "").strip() == new_server
        and (not orphan_pac or not str(after.get("auto_config_url", "") or "").strip())
    )
    _append_audit_log(
        "repoint_proxy_to_alive_port",
        f"from={cur_srv or '(empty)'} to={new_server} proto={proto} pac_cleared={orphan_pac} persisted={persisted}",
        backup_dir=backup_dir,
    )
    pac_note = "并同步清理了残留失效 PAC 脚本" if orphan_pac else ""
    msg = f"已自动备份并将系统代理切换至本机存活端口 {new_server}{pac_note}。"
    if not persisted:
        msg += " 注意：检测到写入后被运行中代理软件覆写，请在对应代理软件内确认端口设置。"
    return {
        "ok": True,
        "changed": True,
        "blocked": False,
        "verified_persisted": persisted,
        "proxy_server": new_server,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "message": msg,
    }


def switch_endpoint_route(
    app_id: str,
    endpoint_id: str,
    target_route: str,
    *,
    host: str = "",
    enable_sys_proxy: bool = False,
    proxy_port: Any = None,
    app_store: Optional[AppRuleStore] = None,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    process_checker: Callable[[list[str]], dict[str, bool]] = check_running_processes,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """一键切换单个检测端点的分流路线（direct ↔ proxy），同步规则库与 WinINet 绕过名单（改前自动备份）。"""
    route = str(target_route or "").strip().lower()
    if route not in ("direct", "proxy"):
        raise ValueError(f"目标路线仅支持 direct 或 proxy，收到: {target_route}")

    store = app_store or AppRuleStore()
    existing_app = store.get_app(str(app_id or "").strip())
    if existing_app is None:
        raise KeyError(f"未找到 App: {app_id}")

    current = wininet_reader()
    cur_en = 1 if int(current.get("proxy_enable", 0) or 0) != 0 else 0
    cur_srv = str(current.get("proxy_server", "") or "").strip()
    old_override = str(current.get("proxy_override", "") or "")
    _, cur_host, cur_port = parse_proxy_scheme_host_port(cur_srv)
    cur_port_alive = bool(cur_host and cur_port and tcp_checker(cur_host, cur_port))

    # 若用户请求“改走代理”且同时允许启用系统代理，先校验目标存活端口，防止写入死端口
    target_enable_srv: Optional[str] = None
    if route == "proxy" and enable_sys_proxy and (cur_en == 0 or not cur_port_alive):
        if proxy_port is not None and str(proxy_port).strip() != "":
            if isinstance(proxy_port, bool):
                raise ValueError("端口号必须是 1024 ~ 65535 之间的整数")
            try:
                pnum = int(str(proxy_port).strip())
            except (TypeError, ValueError) as exc:
                raise ValueError("端口号必须是 1024 ~ 65535 之间的整数") from exc
            if not (1024 <= pnum <= 65535):
                raise ValueError("目标代理端口必须在 1024 ~ 65535 之间")
            if not tcp_checker("127.0.0.1", pnum):
                return {
                    "ok": False,
                    "changed": False,
                    "blocked": True,
                    "message": f"安全门禁拦截：127.0.0.1:{pnum} 当前未在监听，无法启用代理通道。",
                }
            target_enable_srv = f"socks=127.0.0.1:{pnum}" if pnum in SOCKS_ONLY_PROXY_PORTS else f"127.0.0.1:{pnum}"
        elif cur_port_alive and cur_srv:
            target_enable_srv = cur_srv
        else:
            disc = discover_local_proxy_ports(tcp_checker=tcp_checker)
            if not disc:
                return {
                    "ok": False,
                    "changed": False,
                    "blocked": True,
                    "message": "本机未检测到正在监听的代理端口，请先启动代理软件后再切换为走代理。",
                }
            cand = next((x for x in disc if x.get("protocol") != "socks5"), disc[0])
            cport = int(cand["port"])
            target_enable_srv = f"socks=127.0.0.1:{cport}" if cport in SOCKS_ONLY_PROXY_PORTS else f"127.0.0.1:{cport}"

    updated_info = store.set_endpoint_route(app_id, endpoint_id, route, host=host)
    ep_host = updated_info["host"]
    old_route = updated_info["old_route"]
    ep_name = str(updated_info["endpoint"].get("name") or ep_host)

    tokens = split_proxy_override(old_override)
    added_bypass: list[str] = []
    removed_bypass: list[str] = []
    wildcard_star_warning = False
    new_override = old_override

    if route == "direct":
        already_bypassed, _ = match_proxy_override(ep_host, tokens)
        if not already_bypassed:
            new_tokens: list[str] = []
            has_local = False
            for tok in tokens:
                if tok.lower() == "<local>":
                    has_local = True
                    continue
                new_tokens.append(tok)
            new_tokens.append(ep_host)
            if has_local or "<local>" not in {t.lower() for t in new_tokens}:
                new_tokens.append("<local>")
            new_override = ";".join(new_tokens)
            added_bypass = [ep_host]
    else:
        kept_tokens: list[str] = []
        for tok in tokens:
            low = tok.lower()
            if low == "<local>":
                kept_tokens.append(tok)
                continue
            if low == "*":
                wildcard_star_warning = True
                kept_tokens.append(tok)
                continue
            matched, _ = match_proxy_override(ep_host, [tok])
            if matched:
                removed_bypass.append(tok)
            else:
                kept_tokens.append(tok)
        if removed_bypass:
            new_override = ";".join(kept_tokens)

    override_changed = bool(added_bypass or removed_bypass)
    enable_proxy_now = bool(target_enable_srv is not None)
    wininet_changed = override_changed or enable_proxy_now
    backup_path: Optional[str] = None
    refreshed = False
    persisted = True
    after_en = cur_en
    after_srv = cur_srv
    after_port_alive = cur_port_alive

    if wininet_changed:
        try:
            backup_path = _save_backup(current, backup_dir=backup_dir)
            if override_changed:
                reg_writer("ProxyOverride", new_override, "sz")
            if enable_proxy_now and target_enable_srv:
                if target_enable_srv != cur_srv:
                    reg_writer("ProxyServer", target_enable_srv, "sz")
                if cur_en != 1:
                    reg_writer("ProxyEnable", 1, "dword")
            refreshed = notifier()
        except Exception:
            if old_route in ("direct", "proxy") and old_route != route:
                try:
                    store.set_endpoint_route(app_id, endpoint_id, old_route, host=ep_host)
                except Exception:
                    pass
            raise
        if wininet_reader is read_wininet_registry:
            time.sleep(0.18)
        after = wininet_reader()
        after_en = 1 if int(after.get("proxy_enable", 0) or 0) != 0 else 0
        after_srv = str(after.get("proxy_server", "") or "").strip()
        after_ov = str(after.get("proxy_override", "") or "")
        _, ah, ap = parse_proxy_scheme_host_port(after_srv)
        after_port_alive = bool(ah and ap and tcp_checker(ah, ap))
        ov_ok = (not override_changed) or (after_ov.strip().lower() == new_override.strip().lower())
        px_ok = (not enable_proxy_now) or (after_en == 1 and after_srv == target_enable_srv)
        persisted = bool(ov_ok and px_ok)

    procs = process_checker(COMMON_PROXY_PROCESSES)
    active_clients = [k for k, v in procs.items() if v]

    needs_proxy_enable = False
    suggested_port: Optional[int] = None
    if route == "proxy" and (after_en == 0 or not after_port_alive):
        needs_proxy_enable = True
        if cur_port_alive and cur_port:
            suggested_port = cur_port
        else:
            disc = discover_local_proxy_ports(tcp_checker=tcp_checker)
            if disc:
                cand = next((x for x in disc if x.get("protocol") != "socks5"), disc[0])
                suggested_port = int(cand["port"])

    _append_audit_log(
        "switch_endpoint_route",
        (
            f"app={app_id} ep={endpoint_id} host={ep_host} "
            f"{old_route}->{route} added={len(added_bypass)} removed={len(removed_bypass)} "
            f"enable_px={enable_proxy_now} persisted={persisted}"
        ),
        backup_dir=backup_dir,
    )

    route_cn = "走代理加速" if route == "proxy" else "直接联网（不走代理）"
    parts = [f"已将「{ep_name}」({ep_host}) 切换为「{route_cn}」"]
    if added_bypass:
        parts.append(f"并已自动备份且写入系统直连白名单（+{', '.join(added_bypass)}）")
    elif removed_bypass:
        parts.append(f"并已自动备份且从系统绕过名单移除 {', '.join(removed_bypass)}")
    if enable_proxy_now and target_enable_srv:
        parts.append(f"同时已开启系统代理 {target_enable_srv}")
    msg = "，".join(parts) + "。"
    if wildcard_star_warning:
        msg += " 注意：系统 ProxyOverride 中存在全局通配符 `*`，请手动确认是否误配。"
    if needs_proxy_enable:
        tip_port = f"（检测到存活端口 127.0.0.1:{suggested_port}）" if suggested_port else ""
        msg += f" 注意：当前系统代理开关未启用{tip_port}，请先在顶部「浏览器与游戏登录开关」一键启用代理端口。"
    elif wininet_changed and not persisted:
        msg += " 注意：检测到写入后被运行中代理软件覆写，请在「3. 一键安全修复」同步客户端内部绕过名单。"
    elif wininet_changed and active_clients:
        msg += f" 提示：检测到运行中代理客户端（{', '.join(active_clients)}），如需长期防止重启被覆盖可顺手点「同步客户端配置」。"

    return {
        "ok": True,
        "changed": bool(wininet_changed or old_route != route),
        "blocked": False,
        "app_id": app_id,
        "endpoint_id": str(updated_info["endpoint"].get("id") or endpoint_id),
        "host": ep_host,
        "old_route": old_route,
        "target_route": route,
        "wininet_changed": wininet_changed,
        "added_bypass": added_bypass,
        "removed_bypass": removed_bypass,
        "proxy_enabled_now": enable_proxy_now,
        "proxy_server": after_srv,
        "needs_proxy_enable": needs_proxy_enable,
        "suggested_port": suggested_port,
        "wildcard_star_warning": wildcard_star_warning,
        "verified_persisted": persisted,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "active_clients": active_clients,
        "message": msg,
    }


def _is_forbidden_bypass_token(
    tok: str,
    forbidden_lower: set[str],
    concrete_forbidden: list[str],
) -> bool:
    """判定单条绕过规则是否命中禁止项，或作为宽泛通配符误覆盖禁止绕过的具体海外域名。"""
    low = str(tok or "").strip().lower()
    if not low or low == "<local>":
        return False
    if low in forbidden_lower:
        return True
    if "*" in low and concrete_forbidden:
        return any(match_proxy_override(f, [tok])[0] for f in concrete_forbidden)
    return False


def merge_proxy_override(
    existing_override: str,
    required_bypass: list[str],
    forbidden_bypass: list[str],
) -> tuple[str, list[str], list[str]]:
    """按规则集合并直连白名单并剔除危险通配符，保持 <local> 位于末尾。"""
    tokens = split_proxy_override(existing_override)
    forbidden_lower = {str(x).strip().lower() for x in forbidden_bypass if str(x).strip()}
    concrete_forbidden = [x for x in forbidden_lower if "*" not in x]
    removed: list[str] = []
    cleaned: list[str] = []
    existing_lower: set[str] = set()
    has_local = False

    for tok in tokens:
        low = tok.lower()
        if low == "<local>":
            has_local = True
            continue
        if _is_forbidden_bypass_token(tok, forbidden_lower, concrete_forbidden):
            removed.append(tok)
            continue
        if low not in existing_lower:
            cleaned.append(tok)
            existing_lower.add(low)

    added: list[str] = []
    for req in required_bypass:
        r = str(req).strip()
        rl = r.lower()
        if not rl or _is_forbidden_bypass_token(r, forbidden_lower, concrete_forbidden) or rl in existing_lower:
            continue
        if "*" not in rl and match_proxy_override(rl, cleaned)[0]:
            continue
        cleaned.append(r)
        existing_lower.add(rl)
        added.append(r)

    if has_local or "<local>" not in existing_lower:
        cleaned.append("<local>")
    return ";".join(cleaned), added, removed


def sync_proxy_override(
    profile_id: Optional[str] = None,
    app_ids: Optional[list[str]] = None,
    app_store: Optional[AppRuleStore] = None,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    process_checker: Callable[[list[str]], dict[str, bool]] = check_running_processes,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """按已选 App 或指定规则集备份并补全 WinINet ProxyOverride 直连白名单。"""
    if profile_id:
        profile = load_profile(profile_id)
        label = profile["name"]
        required = list(profile.get("required_bypass_domains", []))
        forbidden = list(profile.get("forbidden_bypass_patterns", []))
    else:
        store = app_store or AppRuleStore()
        combined = store.get_combined_rules(app_ids=app_ids)
        label = "已选多 App 合集"
        required = combined["required_bypass_domains"]
        forbidden = combined["forbidden_bypass_patterns"]

    current = wininet_reader()
    old_override = str(current.get("proxy_override", ""))
    new_override, added, removed = merge_proxy_override(old_override, required, forbidden)
    if not added and not removed:
        return {
            "ok": True,
            "changed": False,
            "added": [],
            "removed": [],
            "message": f"ProxyOverride 已满足 [{label}] 全部要求，无需修改。",
        }

    backup_path = _save_backup(current, backup_dir=backup_dir)
    reg_writer("ProxyOverride", new_override, "sz")
    refreshed = notifier()
    if wininet_reader is read_wininet_registry:
        time.sleep(0.18)
    after_override = str(wininet_reader().get("proxy_override", ""))
    persisted = after_override.strip().lower() == new_override.strip().lower()
    _append_audit_log(
        "sync_proxy_override",
        f"label={label} added={len(added)} removed={len(removed)} persisted={persisted}",
        backup_dir=backup_dir,
    )
    procs = process_checker(COMMON_PROXY_PROCESSES)
    active_clients = [k for k, v in procs.items() if v]

    msg_parts: list[str] = []
    if added:
        msg_parts.append(f"新增 {len(added)} 项直连")
    if removed:
        msg_parts.append(f"移除误伤项 {len(removed)} 项（{', '.join(removed[:3])}{' 等' if len(removed) > 3 else ''}）")
    msg = f"已按 [{label}] 更新 ProxyOverride（{'，'.join(msg_parts) or '已整理'}）。"
    if not persisted:
        msg += " 注意：写入后立即被系统或代理客户端还原，请配合下方 YAML 规则在客户端内同步修改。"
    elif active_clients:
        msg += f" 注意：检测到运行中的代理客户端（{', '.join(active_clients)}），切换代理时可能覆盖注册表。"
    return {
        "ok": True,
        "changed": True,
        "verified_persisted": persisted,
        "added": added,
        "removed": removed,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "active_clients": active_clients,
        "message": msg,
    }


_SAFE_PROXY_HOST_RE = re.compile(r"^[A-Za-z0-9._:\-]+$")
_PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
_CA_ENV_KEYS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE")


def read_user_env_vars(target_keys: Iterable[str]) -> dict[str, str]:
    """只读枚举 HKCU\\Environment 下目标变量（按大小写不敏感去重，保留注册表原始键名防双删崩溃）。"""
    if winreg is None:
        return {}
    wanted_upper = {str(k).upper() for k in target_keys}
    found: dict[str, str] = {}
    seen_upper: set[str] = set()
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
                if up in wanted_upper and up not in seen_upper and str(val or "").strip():
                    seen_upper.add(up)
                    found[str(name)] = str(val)
    except OSError:
        pass
    return found


def read_user_env_proxies() -> dict[str, str]:
    """只读获取 HKCU\\Environment 下的代理环境变量。"""
    return read_user_env_vars(_PROXY_ENV_KEYS)


def read_user_env_ca_vars() -> dict[str, str]:
    """只读获取 HKCU\\Environment 下的 TLS/CA 证书环境变量。"""
    return read_user_env_vars(_CA_ENV_KEYS)


def delete_user_env_var(name: str) -> None:
    if winreg is None:
        raise RuntimeError("当前非 Windows 环境，无法修改用户环境变量")
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
        try:
            winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass
    # 若 HKLM 系统级变量仍定义该项，不强清 os.environ 以避免产生已清除的假象
    if name.upper() not in _read_system_env_vars([name]):
        # 同步清理当前运行进程环境，避免修后立即复检误报假阳性（加锁防并发 dict(os.environ) 迭代冲突）
        with ENV_LOCK:
            for variant in (name, name.upper(), name.lower()):
                os.environ.pop(variant, None)


def notify_env_changed() -> bool:
    try:
        user32 = _get_user32_dll()
        res = ctypes.c_size_t()
        user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 2000, ctypes.byref(res))
        return True
    except (AttributeError, OSError):
        return False


def clear_dead_env_proxies(
    env_reader: Callable[[], dict[str, str]] = read_user_env_proxies,
    env_deleter: Callable[[str], None] = delete_user_env_var,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    notifier: Callable[[], bool] = notify_env_changed,
    backup_dir: Path = BACKUP_DIR,
    system_env_reader: Optional[Callable[[], dict[str, str]]] = None,
) -> dict[str, Any]:
    """仅清理用户级环境变量中指向死端口的代理变量（保留存活端口，修改前先备份，并明确提示 HKLM/临时进程残留）。"""
    env_vars = env_reader()
    hkcu_upper = {k.upper() for k in env_vars}

    hklm_dead: list[str] = []
    proc_dead: list[str] = []
    if system_env_reader is not None or env_reader is read_user_env_proxies:
        sys_vars = system_env_reader() if system_env_reader is not None else _read_system_env_vars(_PROXY_ENV_KEYS)
        sys_upper = {k.upper() for k in sys_vars}
        for k, v in sys_vars.items():
            if k.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                h, p = parse_proxy_host_port(v)
                if h and p and not tcp_checker(h, p):
                    hklm_dead.append(k.upper())
        if env_reader is read_user_env_proxies:
            for k in _PROXY_ENV_KEYS:
                if k in hkcu_upper or k in sys_upper:
                    continue
                val = os.environ.get(k) or os.environ.get(k.lower())
                if val:
                    h, p = parse_proxy_host_port(val)
                    if h and p and not tcp_checker(h, p):
                        proc_dead.append(k)

    dead_keys: list[str] = []
    alive_keys: list[str] = []
    seen_dead_upper: set[str] = set()
    for k, v in env_vars.items():
        if k.upper() in seen_dead_upper:
            continue
        h, p = parse_proxy_host_port(v)
        if h and p and not tcp_checker(h, p):
            dead_keys.append(k)
            seen_dead_upper.add(k.upper())
        else:
            alive_keys.append(k)

    if not dead_keys:
        if hklm_dead:
            return {
                "ok": True,
                "changed": False,
                "removed": [],
                "system_level": hklm_dead,
                "process_only": proc_dead,
                "message": (
                    f"未在当前用户变量发现可自动清理项，但检测到系统级（HKLM）环境变量存在死端口残留：{', '.join(hklm_dead)}。"
                    "普通权限无法直接修改系统变量，请打开「系统属性 → 环境变量 → 系统变量」手动删除后重开终端。"
                ),
            }
        if proc_dead:
            return {
                "ok": True,
                "changed": False,
                "removed": [],
                "system_level": [],
                "process_only": proc_dead,
                "message": (
                    f"未在系统永久环境变量发现残留，但检测到当前启动终端进程内存中存在失效变量 ({', '.join(proc_dead)})。"
                    "请关闭旧终端窗口重开，或在命令行运行 Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY, Env:ALL_PROXY。"
                ),
            }
        if alive_keys:
            return {
                "ok": True,
                "changed": False,
                "removed": [],
                "message": f"当前环境变量（{', '.join(alive_keys)}）指向的代理端口仍处于存活状态，已跳过保护。",
            }
        return {"ok": True, "changed": False, "removed": [], "message": "未在用户环境变量发现残留代理设置，无需清理。"}

    bpath = _save_backup_kind(env_vars, prefix="env-backup", backup_dir=backup_dir)

    for k in dead_keys:
        env_deleter(k)
    refreshed = notifier()
    _append_audit_log("clear_dead_env_proxies", f"removed={','.join(dead_keys)}", backup_dir=backup_dir)
    msg = f"已备份并清理指向死端口的用户环境变量：{', '.join(dead_keys)}（新开终端生效）。"
    if hklm_dead:
        msg += f" 注意：系统级（HKLM）仍存在 {', '.join(hklm_dead)}，需在「系统属性 → 系统变量」中手动移除。"
    elif proc_dead:
        msg += f" 注意：当前临时终端进程仍存在 {', '.join(proc_dead)}，重开终端后消失。"
    return {
        "ok": True,
        "changed": True,
        "removed": dead_keys,
        "system_level": hklm_dead,
        "process_only": proc_dead,
        "backup_path": str(bpath),
        "env_refreshed": refreshed,
        "message": msg,
    }


def _safe_proxy_endpoint(proxy_server: str) -> tuple[str, int]:
    """严格解析并校验代理 host:port，拒绝任何 shell 元字符，无效时回退 127.0.0.1:7890。"""
    raw_srv = re.sub(r"((?:https?|socks5h?)://)([^:@/\s]+):([^@/\s]+)@", r"\1***:***@", (proxy_server or "").strip())
    ph, pp = parse_proxy_host_port(raw_srv)
    if ph and pp and 1 <= pp <= 65535 and _SAFE_PROXY_HOST_RE.fullmatch(ph):
        return ph, pp
    return "127.0.0.1", 7890


def generate_rule_snippets(
    proxy_server: str = "127.0.0.1:7890",
    app_store: Optional[AppRuleStore] = None,
) -> dict[str, Any]:
    """根据当前已启用 App 自动生成 Clash/Mihomo 覆写规则与 Git/pip/npm 一键命令。"""
    store = app_store or AppRuleStore(read_only=True)
    combined = store.get_combined_rules()
    ph, pp = _safe_proxy_endpoint(proxy_server)
    fmt_h = f"[{ph}]" if ":" in ph else ph
    proxy_addr = f"{fmt_h}:{pp}"
    http_proxy = f"http://{proxy_addr}"

    rule_entries: list[str] = []
    clash_lines = ["rules:"]
    seen: set[str] = set()
    for pat in combined["required_bypass_domains"]:
        clean = pat.lstrip("*.").strip()
        if not clean or clean in ("localhost", "127.*") or "*" in clean:
            continue
        rule_type = "DOMAIN-SUFFIX" if pat.startswith("*.") else "DOMAIN"
        entry = f"{rule_type},{clean},DIRECT"
        line = f"  - {entry}"
        if line not in seen:
            seen.add(line)
            rule_entries.append(entry)
            clash_lines.append(line)

    for ep in combined["endpoints"]:
        host = ep.get("host", "").strip()
        if not host:
            continue
        target = "DIRECT" if ep.get("expected_route") == "direct" else "PROXY"
        if ep.get("expected_route") in ("direct", "proxy"):
            entry = f"DOMAIN,{host},{target}"
            line = f"  - {entry}"
            if line not in seen:
                seen.add(line)
                rule_entries.append(entry)
                clash_lines.append(line)

    clash_prepend_lines = [
        "# 安全前置追加规则（不覆盖订阅原有规则 · 适用于 Clash Verge Rev / Mihomo Party / FlClash 覆写）",
        "prepend-rules:",
        *[f"  - {e}" for e in rule_entries],
    ]
    clash_js_script = (
        "// 安全前置追加 JS 覆写脚本（不覆盖原订阅规则 · 适用于 Clash Verge Rev / Mihomo Party / FlClash）\n"
        "function main(config) {\n"
        f"  const extraRules = {json.dumps(rule_entries, ensure_ascii=False, indent=4)};\n"
        "  const existing = Array.isArray(config.rules) ? config.rules : [];\n"
        "  const existingSet = new Set(existing);\n"
        "  const toAdd = extraRules.filter(r => !existingSet.has(r));\n"
        "  config.rules = [...toAdd, ...existing];\n"
        "  return config;\n"
        "}"
    )
    bypass_domains_list: list[str] = []
    seen_byp: set[str] = set()
    for pat in combined["required_bypass_domains"]:
        t = str(pat or "").strip()
        if t and t.lower() not in seen_byp:
            seen_byp.add(t.lower())
            bypass_domains_list.append(t)
    bypass_domains_text = "\n".join(bypass_domains_list)

    git_set_cmd = (
        f"git config --global http.proxy {http_proxy}\n"
        f"git config --global https.proxy {http_proxy}"
    )
    git_unset_cmd = (
        "git config --global --unset http.proxy\n"
        "git config --global --unset https.proxy"
    )
    pip_npm_cmd = (
        f"# 临时让当前 PowerShell 走代理\n"
        f"$env:HTTP_PROXY=\"{http_proxy}\"; $env:HTTPS_PROXY=\"{http_proxy}\"\n\n"
        f"# 彻底清掉当前终端代理环境变量\n"
        f"Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY, Env:ALL_PROXY -ErrorAction SilentlyContinue"
    )
    cmd_shell_env = (
        f":: 临时让当前 CMD 走代理\n"
        f"set HTTP_PROXY={http_proxy}\n"
        f"set HTTPS_PROXY={http_proxy}\n\n"
        f":: 取消当前 CMD 代理环境变量\n"
        f"set HTTP_PROXY=\n"
        f"set HTTPS_PROXY="
    )
    bash_shell_env = (
        f"# 临时让当前 Git Bash / WSL 走代理\n"
        f"export HTTP_PROXY=\"{http_proxy}\" HTTPS_PROXY=\"{http_proxy}\"\n\n"
        f"# 取消当前终端代理环境变量\n"
        f"unset HTTP_PROXY HTTPS_PROXY ALL_PROXY"
    )
    dns_flush_cmd = (
        "# 刷新 Windows 本地 DNS 缓存（解决 Fake-IP 或域名缓存残留）\n"
        "ipconfig /flushdns\n\n"
        "# 若检测到 hosts 文件冲突，请以管理员身份用记事本打开检查：\n"
        r"# notepad C:\Windows\System32\drivers\etc\hosts"
    )

    direct_domains: list[str] = []
    proxy_domains: list[str] = []
    seen_dd: set[str] = set()
    seen_pd: set[str] = set()
    for pat in combined["required_bypass_domains"]:
        clean = pat.lstrip("*.").strip().lower()
        if clean and clean not in ("localhost", "127.*") and "*" not in clean and clean not in seen_dd:
            seen_dd.add(clean)
            direct_domains.append(clean)
    for ep in combined["endpoints"]:
        h = (ep.get("host") or "").strip().lower()
        if not h:
            continue
        if ep.get("expected_route") == "direct" and h not in seen_dd:
            seen_dd.add(h)
            direct_domains.append(h)
        elif ep.get("expected_route") == "proxy" and h not in seen_pd:
            seen_pd.add(h)
            proxy_domains.append(h)

    from client_adapters import build_all_client_direct_snippets, generate_shell_ide_proxy_templates
    adapter_snips = build_all_client_direct_snippets(
        proxy_server=proxy_addr, required_bypass=combined["required_bypass_domains"], endpoints=combined["endpoints"]
    )
    shell_ide_templates = generate_shell_ide_proxy_templates(
        proxy_server=proxy_addr, bypass_domains=direct_domains, strict=False
    )
    singbox_json_text = (adapter_snips.get("gui_for_singbox") or {}).get("snippet") or json.dumps(
        {"route": {"rules": [
            *([{"domain_suffix": direct_domains, "outbound": "direct"}] if direct_domains else []),
            *([{"domain_suffix": proxy_domains, "outbound": "proxy"}] if proxy_domains else []),
        ]}},
        ensure_ascii=False,
        indent=2,
    )
    v2rayn_json_text = (adapter_snips.get("v2rayn") or {}).get("snippet") or json.dumps(
        [
            *([{"remarks": "NetCompass Direct", "outboundTag": "direct", "domain": [f"domain:{d}" for d in direct_domains]}] if direct_domains else []),
            *([{"remarks": "NetCompass Proxy", "outboundTag": "proxy", "domain": [f"domain:{d}" for d in proxy_domains]}] if proxy_domains else []),
        ],
        ensure_ascii=False,
        indent=2,
    )

    return {
        "proxy_server": proxy_addr,
        "selected_apps": combined["selected_apps"],
        "clash_yaml": "\n".join(clash_lines),
        "clash_prepend_yaml": "\n".join(clash_prepend_lines),
        "clash_js_script": clash_js_script,
        "bypass_domains_text": bypass_domains_text,
        "singbox_json": singbox_json_text,
        "v2rayn_json": v2rayn_json_text,
        "ss_user_rule_text": (adapter_snips.get("shadowsocks_windows") or {}).get("snippet", ""),
        "karing_json": (adapter_snips.get("karing") or {}).get("snippet", ""),
        "client_direct_snippets": adapter_snips,
        "shell_ide_templates": shell_ide_templates,
        "git_set_cmd": git_set_cmd,
        "git_unset_cmd": git_unset_cmd,
        "cli_env_cmd": pip_npm_cmd,
        "cli_env_ps": pip_npm_cmd,
        "cli_env_cmd_shell": cmd_shell_env,
        "cli_env_bash": bash_shell_env,
        "dns_flush_cmd": dns_flush_cmd,
    }


def open_client_config_folder(
    client_name: str = "",
    *,
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
    explorer_runner: Optional[Callable[[list[str]], int]] = None,
) -> dict[str, Any]:
    """只读在 Windows 资源管理器中定位已检测到的代理客户端配置文件（严格白名单，绝不修改或接受任意路径）。"""
    wanted = str(client_name or "").strip().lower()
    detected = configs_provider() if configs_provider is not None else detect_known_client_configs()
    chosen: Optional[dict[str, Any]] = None
    existing_items: list[tuple[str, Path]] = []
    for item in detected:
        raw_path = item.get("path")
        if not raw_path:
            continue
        p = Path(str(raw_path))
        if not p.exists():
            continue
        existing_items.append((str(item.get("name") or item.get("client") or "代理客户端"), p.resolve()))
    for display_name, resolved_p in existing_items:
        cname = display_name.lower()
        if not wanted or cname == wanted:
            chosen = {"name": display_name, "path": resolved_p}
            break
    if chosen is None:
        for display_name, resolved_p in existing_items:
            cname = display_name.lower()
            if wanted in cname or cname in wanted:
                chosen = {"name": display_name, "path": resolved_p}
                break
    if chosen is None:
        raise FileNotFoundError("未在本机检测到匹配该代理软件的配置文件目录，请直接在代理软件设置界面内操作。")

    target_path: Path = chosen["path"]
    cmd = ["explorer.exe", f"/select,{target_path}"]
    if explorer_runner is not None:
        explorer_runner(cmd)
    else:
        if sys.platform != "win32":
            raise RuntimeError("仅 Windows 环境支持打开资源管理器")
        detached = getattr(subprocess, "DETACHED_PROCESS", 0)
        subprocess.Popen(cmd, close_fds=True, creationflags=detached)

    is_json_state = target_path.name.lower() == "shared_preferences.json"
    tip = (
        "（提示：该文件为客户端内部状态 JSON，优先建议在软件界面「设置 → 网络 → 绕过域名」中粘贴，不建议直接手改 JSON）"
        if is_json_state
        else "（已仅只读打开目录，不会自动修改文件；如需调整覆写规则，建议在代理软件内操作并重载）"
    )
    return {
        "ok": True,
        "client": chosen["name"],
        "is_internal_json": is_json_state,
        "message": f"已在资源管理器中定位「{chosen['name']}」配置文件所在位置{tip}",
    }


_SUPPORTED_CLIENT_SYNC_KINDS = {
    "flutter_shared_prefs",
    "clash_verge_yaml",
    "mihomo_party_yaml",
    "v2rayn_json",
}


def _find_running_flutter_processes(
    client_name: str,
    process_checker: Optional[Callable[[list[str]], dict[str, bool]]] = None,
) -> list[str]:
    low = (client_name or "").lower()
    if "cutecloud" in low:
        candidates = ["CuteCloud.exe", "FlClashCore.exe"]
    else:
        candidates = ["FlClash.exe", "FlClashCore.exe"]
    checker = process_checker or check_running_processes
    running_map = checker(candidates)
    return [p for p in candidates if running_map.get(p)]


def _default_find_exe_path(proc_name: str) -> Optional[Path]:
    stem = Path(proc_name).stem
    if not stem or not all(ch.isalnum() or ch in ("_", "-", ".") for ch in stem):
        return None
    try:
        import win32_net

        native_p = win32_net.find_process_exe_path(stem)
        if native_p is not None and native_p.exists():
            return native_p
        if win32_net.get_process_table() is not None:
            return None
    except Exception:
        pass
    try:
        env = safe_env_copy({"WND_PROC_STEM": stem})
        res = run_hidden_subprocess(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-Process -Name $env:WND_PROC_STEM -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path)",
            ],
            timeout=2.5,
            env=env,
        )
        raw = decode_subprocess_bytes(res.stdout).strip()
        if raw:
            p = Path(raw)
            if p.exists():
                return p.resolve()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _locate_flutter_gui_exe(
    client_name: str,
    running_procs: list[str],
    exe_path_finder: Optional[Callable[[str], Optional[Path]]] = None,
) -> Optional[Path]:
    finder = exe_path_finder or _default_find_exe_path
    gui_candidates = [p for p in running_procs if "core" not in p.lower()]
    if not gui_candidates:
        gui_candidates = ["CuteCloud.exe"] if "cutecloud" in (client_name or "").lower() else ["FlClash.exe"]
    for proc in gui_candidates:
        found = finder(proc)
        if found is not None and found.exists():
            return found
    return None


def _stop_client_processes(
    procs: list[str],
    process_stopper: Optional[Callable[[list[str]], None]] = None,
    process_checker: Optional[Callable[[list[str]], dict[str, bool]]] = None,
) -> None:
    if not procs:
        return
    if process_stopper is not None:
        process_stopper(list(procs))
        return
    valid_procs = [p for p in procs if re.fullmatch(r"[A-Za-z0-9._-]+\.exe", p)]
    for proc in valid_procs:
        try:
            run_hidden_subprocess(["taskkill", "/IM", proc, "/T", "/F"], timeout=4.0)
        except (OSError, subprocess.SubprocessError):
            pass
    checker = process_checker or check_running_processes
    # 轮询确认进程确实已退出（最长 2.4s），拦截因客户端以管理员权限运行导致 taskkill 拒绝访问的静默覆写隐患
    deadline = time.monotonic() + 2.4
    still_alive: list[str] = []
    while True:
        status = checker(valid_procs)
        still_alive = [p for p in valid_procs if status.get(p)]
        if not still_alive:
            break
        if time.monotonic() >= deadline:
            raise PermissionError(
                f"无法关闭正在运行的 {', '.join(still_alive)}（可能以管理员权限运行，普通权限无权终止）。"
                "为防止客户端内存写盘覆盖配置，请先手动退出该代理软件后再试。"
            )
        time.sleep(0.3)


def _launch_client_exe(
    exe_path: Path,
    process_launcher: Optional[Callable[[Path], None]] = None,
) -> None:
    if process_launcher is not None:
        process_launcher(exe_path)
        return
    if sys.platform != "win32" or not exe_path.exists():
        return
    detached = getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen([str(exe_path)], cwd=str(exe_path.parent), close_fds=True, creationflags=detached)


def _resolve_detected_client_config(
    client_name: str = "",
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    """严格按白名单定位本机已检测到的代理客户端配置文件，绝不接受任意外部路径。"""
    wanted = str(client_name or "").strip().lower()
    detected = configs_provider() if configs_provider is not None else detect_known_client_configs()
    valid_items: list[dict[str, Any]] = []
    for item in detected:
        kind = str(item.get("kind") or "").strip()
        raw_path = item.get("path")
        if kind not in _SUPPORTED_CLIENT_SYNC_KINDS or not raw_path:
            continue
        p = Path(str(raw_path))
        if not p.exists():
            continue
        valid_items.append(
            {
                "client": str(item.get("client") or item.get("name") or "代理客户端"),
                "kind": kind,
                "path": p.resolve(),
            }
        )
    for item in valid_items:
        cname = item["client"].lower()
        if not wanted or cname == wanted:
            return item
    for item in valid_items:
        cname = item["client"].lower()
        if wanted in cname or cname in wanted:
            return item
    raise FileNotFoundError("未在本机检测到匹配该代理客户端的配置文件，仅支持已自动识别的主流客户端（Clash Verge Rev / Mihomo Party / FlClash·CuteCloud / v2rayN）。")


def _extract_flutter_bypass_list(data: dict[str, Any]) -> tuple[list[str], bool]:
    """返回 (当前 bypassDomain 列表, 是否嵌套在字符串化的 JSON 字段中)。"""
    fc = data.get("flutter.config") or data.get("config")
    if isinstance(fc, str):
        parsed_fc = json.loads(fc)
        if isinstance(parsed_fc, dict):
            np = parsed_fc.get("networkProps")
            if isinstance(np, dict) and isinstance(np.get("bypassDomain"), list):
                return [str(x) for x in np["bypassDomain"]], True
    elif isinstance(fc, dict):
        np = fc.get("networkProps")
        if isinstance(np, dict) and isinstance(np.get("bypassDomain"), list):
            return [str(x) for x in np["bypassDomain"]], False

    np_top = data.get("flutter.networkProps") or data.get("networkProps")
    if isinstance(np_top, str):
        parsed_np = json.loads(np_top)
        if isinstance(parsed_np, dict) and isinstance(parsed_np.get("bypassDomain"), list):
            return [str(x) for x in parsed_np["bypassDomain"]], True
    elif isinstance(np_top, dict) and isinstance(np_top.get("bypassDomain"), list):
        return [str(x) for x in np_top["bypassDomain"]], False

    raise ValueError("未在该 Flutter 客户端配置中找到 networkProps.bypassDomain 字段，请先在软件内保存一次网络设置。")


def _extract_client_bypass_list(kind: str, raw_text: str) -> tuple[list[str], dict[str, Any]]:
    if kind == "flutter_shared_prefs":
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("客户端 JSON 配置顶层非对象")
        cur_list, is_nested_str = _extract_flutter_bypass_list(data)
        return cur_list, {"is_nested_str": is_nested_str, "preserve_local_tail": False}

    if kind in ("clash_verge_yaml", "mihomo_party_yaml"):
        if yaml is None:
            raise RuntimeError("当前环境缺少 PyYAML，无法安全读写 YAML 代理配置")
        parsed = yaml.safe_load(raw_text)
        if not isinstance(parsed, dict):
            raise ValueError("代理 YAML 配置顶层非字典对象")
        yaml_parent: Optional[str] = None
        if "system_proxy_bypass" in parsed:
            key_name = "system_proxy_bypass"
            raw_val = parsed.get(key_name)
        elif "bypass" in parsed:
            key_name = "bypass"
            raw_val = parsed.get(key_name)
        elif isinstance(parsed.get("sysProxy"), dict):
            yaml_parent = "sysProxy"
            key_name = "bypass"
            raw_val = parsed["sysProxy"].get("bypass")
        else:
            key_name = "system_proxy_bypass"
            raw_val = parsed.get(key_name)
        if isinstance(raw_val, list):
            return [str(x).strip() for x in raw_val if str(x).strip()], {
                "yaml_parent": yaml_parent,
                "yaml_key": key_name,
                "is_list": True,
                "preserve_local_tail": False,
            }
        cur_list = split_proxy_override(str(raw_val or ""))
        return cur_list, {
            "yaml_parent": yaml_parent,
            "yaml_key": key_name,
            "is_list": False,
            "preserve_local_tail": any(x.lower() == "<local>" for x in cur_list),
        }

    if kind == "v2rayn_json":
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("v2rayN 配置 JSON 顶层非对象")
        nested_parent: Optional[str] = None
        if "systemProxyExceptions" in data:
            raw_exc = str(data.get("systemProxyExceptions") or "")
        elif isinstance(data.get("systemProxyItem"), dict):
            nested_parent = "systemProxyItem"
            raw_exc = str(data["systemProxyItem"].get("systemProxyExceptions") or "")
        else:
            raw_exc = ""
        cur_list = [x.strip() for x in raw_exc.replace(",", ";").split(";") if x.strip()]
        return cur_list, {
            "nested_parent": nested_parent,
            "preserve_local_tail": any(x.lower() == "<local>" for x in cur_list),
        }

    raise ValueError(f"暂不支持自动写入该配置类型: {kind}")


def _merge_client_bypass_domains(
    current: list[str],
    required_bypass: list[str],
    forbidden_bypass: list[str],
    *,
    preserve_local_tail: bool = False,
) -> tuple[list[str], list[str], list[str]]:
    forbidden_lower = {str(x).strip().lower() for x in forbidden_bypass if str(x).strip()}
    concrete_forbidden = [x for x in forbidden_lower if "*" not in x]
    kept: list[str] = []
    seen_lower: set[str] = set()
    removed: list[str] = []
    has_local = False

    for entry in current:
        val = str(entry).strip()
        if not val:
            continue
        low = val.lower()
        if _is_forbidden_bypass_token(val, forbidden_lower, concrete_forbidden):
            removed.append(val)
            continue
        if preserve_local_tail and low == "<local>":
            has_local = True
            continue
        if low not in seen_lower:
            kept.append(val)
            seen_lower.add(low)

    added: list[str] = []
    for req in required_bypass:
        val = str(req).strip()
        if not val:
            continue
        low = val.lower()
        if _is_forbidden_bypass_token(val, forbidden_lower, concrete_forbidden) or low in seen_lower:
            continue
        if "*" not in low and match_proxy_override(low, kept)[0]:
            continue
        kept.append(val)
        seen_lower.add(low)
        added.append(val)

    if preserve_local_tail and has_local:
        kept.append("<local>")

    return kept, added, removed


def _scan_json_array_end(text: str, open_bracket_idx: int, *, escaped_quotes: bool) -> int:
    """字符串感知的 JSON 数组括号匹配扫描器，支持数组中包含 IPv6 [::1] 等嵌套方括号字面量。"""
    n = len(text)
    if open_bracket_idx < 0 or open_bracket_idx >= n or text[open_bracket_idx] != "[":
        return -1
    depth = 0
    in_str = False
    i = open_bracket_idx
    while i < n:
        ch = text[i]
        if escaped_quotes:
            # 在嵌套 JSON 字符串内，\" 表示字符串起止，\\\" 表示字符串内转义引号
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt == '"':
                    in_str = not in_str
                    i += 2
                    continue
                if nxt == "\\":
                    i += 2
                    continue
                i += 2
                continue
        else:
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                i += 1
                continue

        if not in_str:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return -1


def _patch_flutter_shared_prefs_text(
    raw_text: str,
    orig_list: list[str],
    merged_list: list[str],
    is_nested_str: bool,
) -> tuple[str, bool]:
    """定点替换 Flutter shared_preferences.json 中的 bypassDomain 数组（支持 [::1] 与骨架逐字节校验保护 Dart 浮点）。"""
    new_raw: Optional[str] = None
    orig_skeleton = ""
    new_skeleton = ""

    key_re = re.compile(r'\\"bypassDomain\\"\s*:\s*\[') if is_nested_str else re.compile(r'"bypassDomain"\s*:\s*\[')
    for m in key_re.finditer(raw_text):
        arr_start = m.end() - 1
        arr_end = _scan_json_array_end(raw_text, arr_start, escaped_quotes=is_nested_str)
        if arr_end <= arr_start:
            continue
        arr_slice = raw_text[arr_start:arr_end]
        try:
            if is_nested_str:
                unescaped = json.loads('"' + arr_slice + '"')
                parsed_arr = json.loads(unescaped)
            else:
                parsed_arr = json.loads(arr_slice)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed_arr, list) and [str(x) for x in parsed_arr] == orig_list:
            if is_nested_str:
                new_arr_json = json.dumps(merged_list, ensure_ascii=False, separators=(",", ":"))
                replacement = json.dumps(new_arr_json, ensure_ascii=False)[1:-1]
            else:
                replacement = json.dumps(merged_list, ensure_ascii=False)
            new_raw = raw_text[:arr_start] + replacement + raw_text[arr_end:]
            orig_skeleton = raw_text[:arr_start] + raw_text[arr_end:]
            new_skeleton = new_raw[:arr_start] + new_raw[arr_start + len(replacement) :]
            break

    if new_raw is None:
        raise ValueError("未能安全精确定位 shared_preferences.json 中的 bypassDomain 片段，为保护客户端内部浮点字段已中止写入。")
    if orig_skeleton != new_skeleton:
        raise RuntimeError("配置骨架逐字节一致性校验失败，已中止写入以防损坏原配置。")

    # 二次解析回环校验，确认写盘后的 JSON 完全合法且 bypassDomain 精确一致
    verify_data = json.loads(new_raw)
    verify_list, _ = _extract_flutter_bypass_list(verify_data)
    if verify_list != merged_list:
        raise RuntimeError("写入内容 JSON 回环校验不匹配，已中止写盘。")
    return new_raw, True


def _patch_yaml_proxy_text(
    raw_text: str,
    merged_list: list[str],
    meta: dict[str, Any],
) -> tuple[str, bool]:
    if yaml is None:
        raise RuntimeError("当前环境缺少 PyYAML，无法写入 YAML 代理配置")
    parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("YAML 配置文件格式无效")
    yaml_parent = meta.get("yaml_parent")
    yaml_key = str(meta.get("yaml_key") or "system_proxy_bypass")
    is_list = bool(meta.get("is_list", False))
    new_val: Any = list(merged_list) if is_list else ";".join(merged_list)
    if yaml_parent:
        parent_obj = parsed.get(yaml_parent)
        if not isinstance(parent_obj, dict):
            parent_obj = {}
            parsed[yaml_parent] = parent_obj
        parent_obj[yaml_key] = new_val
    else:
        parsed[yaml_key] = new_val
    new_raw = yaml.safe_dump(parsed, allow_unicode=True, sort_keys=False)
    verify = yaml.safe_load(new_raw)
    if yaml_parent:
        if not isinstance(verify, dict) or not isinstance(verify.get(yaml_parent), dict) or yaml_key not in verify[yaml_parent]:
            raise RuntimeError("YAML 写入回环校验失败，已中止写盘。")
    elif not isinstance(verify, dict) or yaml_key not in verify:
        raise RuntimeError("YAML 写入回环校验失败，已中止写盘。")
    return new_raw, False


def _patch_v2rayn_json_text(
    raw_text: str,
    merged_list: list[str],
    meta: Optional[dict[str, Any]] = None,
) -> tuple[str, bool]:
    nested_parent = (meta or {}).get("nested_parent")
    new_val = ";".join(merged_list)
    new_val_lit = json.dumps(new_val, ensure_ascii=False)
    pattern = re.compile(r'("systemProxyExceptions"\s*:\s*)("(?:[^"\\]|\\.)*")')
    m = pattern.search(raw_text)
    skeleton_ok = False
    if m is not None:
        new_raw = raw_text[: m.start(2)] + new_val_lit + raw_text[m.end(2) :]
        orig_sk = raw_text[: m.start(2)] + raw_text[m.end(2) :]
        new_sk = new_raw[: m.start(2)] + new_raw[m.start(2) + len(new_val_lit) :]
        if orig_sk != new_sk:
            raise RuntimeError("v2rayN 配置骨架一致性校验失败，已中止写盘。")
        skeleton_ok = True
    else:
        data = json.loads(raw_text)
        if nested_parent and isinstance(data.get(nested_parent), dict):
            data[nested_parent]["systemProxyExceptions"] = new_val
        else:
            data["systemProxyExceptions"] = new_val
        new_raw = json.dumps(data, ensure_ascii=False, indent=2)

    verify = json.loads(new_raw)
    if nested_parent:
        actual_exc = str((verify.get(nested_parent) or {}).get("systemProxyExceptions") or "") if isinstance(verify, dict) else ""
    else:
        actual_exc = str(verify.get("systemProxyExceptions") or "") if isinstance(verify, dict) else ""
    if not isinstance(verify, dict) or actual_exc != new_val:
        raise RuntimeError("v2rayN JSON 写入回环校验失败，已中止写盘。")
    return new_raw, skeleton_ok


def preview_client_bypass_sync(
    client_name: str = "",
    *,
    app_store: Optional[AppRuleStore] = None,
    app_ids: Optional[list[str]] = None,
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
    process_checker: Optional[Callable[[list[str]], dict[str, bool]]] = None,
) -> dict[str, Any]:
    """只读预演：计算将写入指定代理客户端配置文件的精确新增/移除直连域名 Diff 与重启需求。"""
    resolved = _resolve_detected_client_config(client_name, configs_provider=configs_provider)
    cfg_path: Path = resolved["path"]
    kind: str = resolved["kind"]
    cname: str = resolved["client"]

    store = app_store or AppRuleStore()
    combined = store.get_combined_rules(app_ids=app_ids)
    raw_text = _read_text_preserve_newlines(cfg_path)
    current_list, meta = _extract_client_bypass_list(kind, raw_text)
    merged_list, added, removed = _merge_client_bypass_domains(
        current_list,
        combined.get("required_bypass_domains", []),
        combined.get("forbidden_bypass_patterns", []),
        preserve_local_tail=bool(meta.get("preserve_local_tail", False)),
    )

    running_procs: list[str] = []
    requires_restart = False
    if kind == "flutter_shared_prefs":
        running_procs = _find_running_flutter_processes(cname, process_checker=process_checker)
        requires_restart = bool(running_procs)

    changed = bool(added or removed)
    if not changed:
        msg = f"「{cname}」的直连绕过名单已与当前已选软件规则完全同步（共 {len(current_list)} 条），无需修改。"
    elif requires_restart:
        msg = (
            f"准备为「{cname}」新增 {len(added)} 条直连域名"
            + (f"、移除 {len(removed)} 条误伤规则" if removed else "")
            + f"。因检测到 {', '.join(running_procs)} 正在运行，确认后将先全量备份，短暂关闭并重启客户端（约 3~5 秒）以防内存覆写磁盘。"
        )
    else:
        msg = (
            f"准备为「{cname}」新增 {len(added)} 条直连域名"
            + (f"、移除 {len(removed)} 条误伤规则" if removed else "")
            + "。写入前自动备份原文件至 backups/，支持随时一键无损回滚。"
        )

    return {
        "ok": True,
        "client": cname,
        "config_kind": kind,
        "path_masked": mask_user_path(cfg_path),
        "changed": changed,
        "current_count": len(current_list),
        "new_count": len(merged_list),
        "added": added,
        "removed": removed,
        "requires_restart": requires_restart,
        "running_processes": running_procs,
        "backup_note": "改前自动保存完整原文与 SHA-256 备份至 backups/client-backup-*.json，支持在第 3 页「修改记录与后悔药」随时一键回滚。",
        "message": msg,
    }


def sync_client_bypass_config(
    client_name: str = "",
    *,
    allow_restart: bool = False,
    app_store: Optional[AppRuleStore] = None,
    app_ids: Optional[list[str]] = None,
    backup_dir: Path = BACKUP_DIR,
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
    process_checker: Optional[Callable[[list[str]], dict[str, bool]]] = None,
    exe_path_finder: Optional[Callable[[str], Optional[Path]]] = None,
    process_stopper: Optional[Callable[[list[str]], None]] = None,
    process_launcher: Optional[Callable[[Path], None]] = None,
) -> dict[str, Any]:
    """确定性无损写入已识别代理客户端的直连白名单（含自动备份、骨架校验、Flutter 进程安全重启与审计日志）。"""
    resolved = _resolve_detected_client_config(client_name, configs_provider=configs_provider)
    cfg_path: Path = resolved["path"]
    kind: str = resolved["kind"]
    cname: str = resolved["client"]

    store = app_store or AppRuleStore()
    combined = store.get_combined_rules(app_ids=app_ids)
    raw_text = _read_text_preserve_newlines(cfg_path)
    current_list, meta = _extract_client_bypass_list(kind, raw_text)
    merged_list, added, removed = _merge_client_bypass_domains(
        current_list,
        combined.get("required_bypass_domains", []),
        combined.get("forbidden_bypass_patterns", []),
        preserve_local_tail=bool(meta.get("preserve_local_tail", False)),
    )

    if not added and not removed:
        return {
            "ok": True,
            "changed": False,
            "client": cname,
            "config_kind": kind,
            "added": [],
            "removed": [],
            "current_count": len(current_list),
            "new_count": len(current_list),
            "backup_path": "",
            "backup_filename": "",
            "skeleton_verified": False,
            "restarted": False,
            "reload_tip": "",
            "message": f"「{cname}」的直连白名单已是最新状态（共 {len(current_list)} 条），无需改动。",
        }

    # 先在内存中完成无损补丁构建与回环校验（任何格式异常都在停进程/写盘前拦截！）
    if kind == "flutter_shared_prefs":
        new_raw, skeleton_verified = _patch_flutter_shared_prefs_text(
            raw_text, current_list, merged_list, bool(meta.get("is_nested_str", True))
        )
    elif kind in ("clash_verge_yaml", "mihomo_party_yaml"):
        new_raw, skeleton_verified = _patch_yaml_proxy_text(raw_text, merged_list, meta)
    elif kind == "v2rayn_json":
        new_raw, skeleton_verified = _patch_v2rayn_json_text(raw_text, merged_list, meta)
    else:
        raise ValueError(f"暂不支持自动写入该配置类型: {kind}")

    # Flutter 客户端在运行期会回写覆盖 shared_preferences.json，必须经用户显式允许重启后再停进程写入
    restarted = False
    relaunch_exe: Optional[Path] = None
    running_procs: list[str] = []
    if kind == "flutter_shared_prefs":
        running_procs = _find_running_flutter_processes(cname, process_checker=process_checker)
        if running_procs and not allow_restart:
            raise ValueError(
                f"检测到 {', '.join(running_procs)} 正在运行，直接写盘会被内存覆盖。请在确认弹窗中勾选允许自动重启客户端，或手动退出客户端后再试。"
            )
        if running_procs:
            relaunch_exe = _locate_flutter_gui_exe(cname, running_procs, exe_path_finder=exe_path_finder)

    # 先保存完整原文备份与 SHA-256，确保任何步骤都能一键无损回滚
    sha_before = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    backup_path = _save_backup_kind(
        {
            "kind": "client_config",
            "client": cname,
            "config_kind": kind,
            "target_path": str(cfg_path),
            "target_path_masked": mask_user_path(cfg_path),
            "sha256_before": sha_before,
            "added_domains": added,
            "removed_domains": removed,
            "original_content": raw_text,
        },
        prefix="client-backup",
        backup_dir=backup_dir,
    )

    if running_procs:
        _stop_client_processes(running_procs, process_stopper=process_stopper, process_checker=process_checker)
        restarted = True

    _atomic_write_text(cfg_path, new_raw)

    # 落盘后再读回一次校验配置可读，且新增项存在、被移除的误伤项已彻底消失
    re_read = cfg_path.read_text(encoding="utf-8", errors="replace")
    after_list, _ = _extract_client_bypass_list(kind, re_read)
    after_lower = {x.lower() for x in after_list}
    missing_after = [d for d in added if d.lower() not in after_lower]
    lingering_removed = [d for d in removed if d.lower() in after_lower]
    if missing_after or lingering_removed:
        raise RuntimeError(
            f"写盘后持久化校验未通过（缺少 {len(missing_after)} 项，残留误伤 {len(lingering_removed)} 项），"
            f"原文件已安全备份在 {Path(backup_path).name}"
        )

    if restarted and relaunch_exe is not None:
        _launch_client_exe(relaunch_exe, process_launcher=process_launcher)

    _append_audit_log(
        "sync_client_bypass",
        f"client={cname} added={len(added)} removed={len(removed)} restarted={restarted} backup={Path(backup_path).name}",
        backup_dir=backup_dir,
    )

    if restarted:
        reload_tip = (
            f"已自动重启 {cname} 使新白名单生效（若客户端未开“自动启动/自动连接”，请在托盘轻点一次开启代理后复检）。"
            if relaunch_exe is not None
            else f"已停止旧进程并无损写入配置，请手动打开 {cname} 即可生效。"
        )
    else:
        reload_tip = (
            f"已无损写入 {cname} 配置文件！请先彻底退出并重新打开 {cname}，使其从磁盘重新载入最新绕过名单"
            "（切勿直接点软件内重开系统代理，否则旧内存配置可能覆写磁盘）。"
        )

    return {
        "ok": True,
        "changed": True,
        "client": cname,
        "config_kind": kind,
        "added": added,
        "removed": removed,
        "current_count": len(current_list),
        "new_count": len(after_list),
        "backup_path": backup_path,
        "backup_filename": Path(backup_path).name,
        "skeleton_verified": skeleton_verified,
        "restarted": restarted,
        "reload_tip": reload_tip,
        "message": (
            f"已为「{cname}」安全写入 +{len(added)} 条直连域名"
            + (f"、-{len(removed)} 条误伤域名" if removed else "")
            + f"（原配置已备份为 {Path(backup_path).name}）。{reload_tip}"
        ),
    }


def generate_scoped_launcher(
    proxy_server: str = "127.0.0.1:7890",
    target_cmd: str = "",
    protocol: str = "http",
) -> dict[str, Any]:
    """生成不改写系统全局设置的单进程沙盒代理启动脚本与命令行（进程退出即回收）。"""
    ph, pp = _safe_proxy_endpoint(proxy_server)
    clean_proto = (protocol or "http").strip().lower()
    if clean_proto not in ("http", "https", "socks5", "socks5h"):
        clean_proto = "http"
    fmt_h = f"[{ph}]" if ":" in ph else ph
    proxy_url = f"{clean_proto}://{fmt_h}:{pp}"

    clean_target = (target_cmd or "").strip()
    if clean_target and any(bad in clean_target for bad in ("\n", "\r", "`", "$(", ";", "|", "&", ">", "<")):
        raise ValueError("启动目标命令不能包含换行、管道或命令串联符号（; | & > <）")
    if len(clean_target) > 260:
        raise ValueError("启动目标命令过长")

    if not clean_target:
        ps_exec = "& '你的程序路径或命令（如 git pull / steam.exe）'"
        bat_target = "%*"
    elif clean_target.lower().endswith((".exe", ".bat", ".cmd", ".lnk")) or (
        len(clean_target) >= 3 and clean_target[1:3] in (":\\", ":/")
    ):
        # 含空格或 (x86) 的可执行文件路径必须安全加引号
        unquoted = clean_target.strip('"').strip("'")
        ps_safe = unquoted.replace("'", "''")
        ps_exec = f"& '{ps_safe}'"
        bat_safe = unquoted.replace('"', "").replace("%", "%%")
        bat_target = f'"{bat_safe}" %*'
    else:
        ps_exec = clean_target
        bat_target = clean_target.replace("%", "%%")

    ps_snippet = (
        f"$env:HTTP_PROXY='{proxy_url}'; $env:HTTPS_PROXY='{proxy_url}'; "
        f"$env:ALL_PROXY='{proxy_url}'; {ps_exec}"
    )
    bat_script = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "setlocal\r\n"
        f'set "HTTP_PROXY={proxy_url}"\r\n'
        f'set "HTTPS_PROXY={proxy_url}"\r\n'
        f'set "ALL_PROXY={proxy_url}"\r\n'
        'set "NO_PROXY=localhost,127.0.0.1,::1,.cn"\r\n'
        f"{bat_target}\r\n"
        "endlocal\r\n"
    )
    return {
        "ok": True,
        "protocol": clean_proto,
        "proxy_url": proxy_url,
        "ps_command": ps_snippet,
        "bat_script": bat_script,
    }


def clear_dead_ca_env_vars(
    env_reader: Callable[[], dict[str, str]] = read_user_env_ca_vars,
    env_deleter: Callable[[str], None] = delete_user_env_var,
    notifier: Callable[[], bool] = notify_env_changed,
    ca_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """在备份用户环境变量后，安全清理指向不存在证书文件的 TLS/CA 环境变量（区分 HKCU / HKLM / 临时进程）。"""
    ca_info = ca_inspector() if ca_inspector else inspect_ca_env_conflicts()
    broken = ca_info.get("broken_ca_vars") or []
    broken_keys = [str(item.get("key") or "").upper() for item in broken if item.get("key")]
    if not broken_keys:
        return {"ok": True, "changed": False, "removed": [], "message": "未检测到指向无效路径的 TLS/CA 环境变量。"}

    source_map = {str(item.get("key") or "").upper(): str(item.get("source") or "") for item in broken if item.get("key")}
    user_env = env_reader()
    upper_to_real = {k.upper(): k for k in user_env}
    reg_broken = [upper_to_real[k] for k in broken_keys if k in upper_to_real]
    non_hkcu = [k for k in broken_keys if k not in upper_to_real]
    sys_env_upper = (
        {k.upper() for k in _read_system_env_vars(_CA_ENV_KEYS)}
        if (env_reader is read_user_env_ca_vars and ca_inspector is None)
        else set()
    )
    sys_broken = [k for k in non_hkcu if source_map.get(k) == "hklm" or k in sys_env_upper]
    proc_only = [k for k in non_hkcu if k not in sys_broken]

    if not reg_broken:
        if sys_broken:
            return {
                "ok": True,
                "changed": False,
                "removed": [],
                "system_level": sys_broken,
                "process_only": proc_only,
                "message": (
                    f"失效证书变量位于系统级（HKLM）环境变量：{', '.join(sys_broken)}。"
                    "普通权限无法直接删除系统变量，请打开「系统属性 → 环境变量 → 系统变量」手动移除后重开终端。"
                ),
            }
        return {
            "ok": True,
            "changed": False,
            "removed": [],
            "system_level": [],
            "process_only": proc_only,
            "message": f"失效证书变量仅存在于当前临时终端进程（{', '.join(proc_only)}），重开终端即可生效。",
        }

    # 使用 env-backup-* 标准扁平格式，避免混入 wininet-backup-* 并在还原时误覆盖系统代理
    ca_snapshot = {k: user_env[k] for k in reg_broken}
    bpath = _save_backup_kind(ca_snapshot, prefix="env-backup", backup_dir=backup_dir)
    for k in reg_broken:
        env_deleter(k)
    refreshed = notifier()
    _append_audit_log("clear_dead_ca_env_vars", f"removed={','.join(reg_broken)}", backup_dir=backup_dir)
    msg = f"已备份并清理指向失效证书路径的环境变量：{', '.join(reg_broken)}（新开终端生效）。"
    if sys_broken:
        msg += f" 注意：系统级（HKLM）仍存在 {', '.join(sys_broken)}，需在「系统属性 → 系统变量」手动删除。"
    elif proc_only:
        msg += f" 注意：当前临时终端进程仍存在 {', '.join(proc_only)}，重开终端后消失。"
    return {
        "ok": True,
        "changed": True,
        "removed": reg_broken,
        "system_level": sys_broken,
        "process_only": proc_only,
        "backup_path": str(bpath),
        "env_refreshed": refreshed,
        "message": msg,
    }


def _unset_git_ini_proxy_key(cfg_path: Path, gkey: str) -> bool:
    """纯 Python 兜底：从指定的 gitconfig INI 文件中原子剔除 [http]/[https] 下的 proxy = ... 行（无 git 命令时生效）。"""
    if "." not in gkey or not cfg_path.exists() or not cfg_path.is_file():
        return False
    target_sec, target_key = gkey.lower().split(".", 1)
    try:
        old_text = _read_text_preserve_newlines(cfg_path)
    except OSError:
        return False
    lines = old_text.splitlines(keepends=True)
    kept: list[str] = []
    section = ""
    removed_any = False
    for raw_ln in lines:
        stripped = raw_ln.split("#", 1)[0].split(";", 1)[0].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip().lower()
            kept.append(raw_ln)
            continue
        if section == target_sec and "=" in stripped:
            k_part = stripped.split("=", 1)[0].strip().lower()
            if k_part == target_key:
                removed_any = True
                continue
        kept.append(raw_ln)
    if removed_any:
        _atomic_write_text(cfg_path, "".join(kept))
    return removed_any


def _git_global_config_candidates() -> list[Path]:
    cands = [Path.home() / ".gitconfig"]
    xdg = os.environ.get("XDG_CONFIG_HOME")
    cands.append((Path(xdg) / "git" / "config") if xdg else (Path.home() / ".config" / "git" / "config"))
    return [p for p in cands if p.exists() and p.is_file()]


def clear_dead_dev_tool_proxies(
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
    dev_inspector: Optional[Callable[[], dict[str, Any]]] = None,
    git_unset_runner: Optional[Callable[[str], int]] = None,
    npmrc_path: Optional[Path] = None,
    git_config_paths: Optional[list[Path]] = None,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """只清理确认指向已死亡本地端口的全局 Git（含 ~/.gitconfig 与 XDG git/config）/ ~/.npmrc 代理条目（含独立快照备份）。"""
    info = dev_inspector() if dev_inspector else inspect_dev_tool_proxies(tcp_checker=tcp_checker, npmrc_path=npmrc_path)
    dead = [e for e in (info.get("entries") or []) if not e.get("alive")]
    if not dead:
        return {"ok": True, "changed": False, "removed": [], "message": "Git 与 npm 全局配置无死端口代理残留。"}

    bpath = _save_backup_kind(
        {"kind": "dev_tool_proxy_snapshot", "dead_entries": dead},
        prefix="devtool-backup",
        backup_dir=backup_dir,
    )
    removed: list[str] = []

    git_targets = [p for p in git_config_paths if p.exists() and p.is_file()] if git_config_paths is not None else _git_global_config_candidates()
    for e in [x for x in dead if x.get("tool") == "git"]:
        gkey = str(e.get("key") or "")
        if gkey not in ("http.proxy", "https.proxy"):
            continue
        cleaned_this = False
        if git_unset_runner is not None:
            if git_unset_runner(gkey) == 0:
                cleaned_this = True
        else:
            git_cmd_ok = False
            if git_config_paths is None:
                try:
                    proc = run_hidden_subprocess(
                        ["git", "config", "--global", "--unset-all", gkey],
                        timeout=3.0,
                    )
                    if proc.returncode == 0:
                        cleaned_this = True
                        git_cmd_ok = True
                except (OSError, subprocess.SubprocessError):
                    git_cmd_ok = False
            for cfg_p in git_targets:
                unset_via_cli = False
                try:
                    proc2 = run_hidden_subprocess(
                        ["git", "config", "--file", str(cfg_p), "--unset-all", gkey],
                        timeout=3.0,
                    )
                    if proc2.returncode == 0:
                        cleaned_this = True
                        unset_via_cli = True
                except (OSError, subprocess.SubprocessError):
                    unset_via_cli = False
                if not unset_via_cli and not git_cmd_ok:
                    if _unset_git_ini_proxy_key(cfg_p, gkey):
                        cleaned_this = True
        if cleaned_this:
            removed.append(f"git {gkey}")

    npm_dead_keys = {str(x.get("key") or "").lower() for x in dead if x.get("tool") == "npm"}
    target_npmrc = npmrc_path if npmrc_path is not None else (Path.home() / ".npmrc")
    if npm_dead_keys and target_npmrc.exists():
        try:
            raw_bytes = target_npmrc.read_bytes()
            old_text = decode_subprocess_bytes(raw_bytes)
            old_lines = old_text.splitlines()
            kept_lines: list[str] = []
            npm_removed_count = 0
            for ln in old_lines:
                clean = ln.strip()
                if clean and not clean.startswith(("#", ";")) and "=" in clean:
                    k, v = [x.strip() for x in clean.split("=", 1)]
                    v_clean = v.strip().strip('"').strip("'")
                    if k.lower() in npm_dead_keys and v_clean and v_clean.lower() != "null":
                        h, p = parse_proxy_host_port(v_clean)
                        if h and p and not tcp_checker(h, p):
                            removed.append(f"npm {k.lower()}")
                            npm_removed_count += 1
                            continue
                kept_lines.append(ln)
            if npm_removed_count > 0:
                _atomic_write_text(target_npmrc, "\n".join(kept_lines) + ("\n" if kept_lines else ""))
        except OSError:
            pass

    if not removed:
        try:
            Path(bpath).unlink(missing_ok=True)
        except OSError:
            pass
        return {
            "ok": True,
            "changed": False,
            "removed": [],
            "verified_persisted": False,
            "backup_path": "",
            "message": "未能清理 Git/npm 代理条目（可能由 Git [include] 子配置、系统级 /etc/gitconfig 或文件只读权限定义，请手动检查）。",
        }

    verified_persisted = True
    still_dead: list[str] = []
    if dev_inspector is None and git_unset_runner is None and git_config_paths is None:
        after_info = inspect_dev_tool_proxies(tcp_checker=tcp_checker, npmrc_path=npmrc_path)
        still_dead = list(after_info.get("dead_entries") or [])
        verified_persisted = len(still_dead) == 0

    _append_audit_log("clear_dead_dev_tool_proxies", f"removed={','.join(removed)} persisted={verified_persisted}", backup_dir=backup_dir)
    msg = f"已备份并清理失效开发工具代理配置：{', '.join(removed)}"
    if not verified_persisted:
        msg += f"；但复检仍存在残留（{', '.join(still_dead[:4])}），可能来自 Git [include] 引入文件或系统级 gitconfig，请手动排查。"
    return {
        "ok": True,
        "changed": True,
        "removed": removed,
        "verified_persisted": verified_persisted,
        "backup_path": str(bpath),
        "message": msg,
    }


def preview_repair_diff(
    report: dict[str, Any],
    actions: Optional[list[str]] = None,
    profile_id: Optional[str] = None,
    app_ids: Optional[list[str]] = None,
    app_store: Optional[AppRuleStore] = None,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    env_reader: Callable[[], dict[str, str]] = read_user_env_proxies,
    tcp_checker: Callable[[str, int], bool] = check_tcp_listen,
) -> dict[str, Any]:
    """只读预演修复操作精确键值变更 Diff（Before -> After），绝不改写系统设置。"""
    codes = {i.get("code") for i in report.get("issues", [])}
    if actions is not None:
        wanted = set(actions)
    else:
        wanted = set()
        if "ORPHAN_PROXY" in codes or "EMPTY_PROXY_SERVER" in codes or "ORPHAN_PAC" in codes:
            wanted.add("clear_orphan")
        if "MISSING_BYPASS" in codes or "DANGEROUS_BYPASS" in codes:
            wanted.add("sync_override")
        if "DEAD_ENV_PROXY" in codes:
            wanted.add("clear_dead_env")
        if "STALE_FAKE_IP_DNS" in codes:
            wanted.add("flush_dns")
        if "CA_ENV_CONFLICT" in codes:
            wanted.add("clear_ca_env")
        if "DEAD_DEV_TOOL_PROXY" in codes:
            wanted.add("clear_dev_tool")
        if "WPAD_AUTO_DETECT_ON" in codes:
            wanted.add("disable_wpad")

    diffs: list[dict[str, Any]] = []
    current = wininet_reader()

    if "clear_orphan" in wanted:
        cur_en = int(current.get("proxy_enable", 0))
        cur_srv = str(current.get("proxy_server", ""))
        cur_pac = str(current.get("auto_config_url", "") or "")
        _, h, p = parse_proxy_scheme_host_port(cur_srv)
        srv_alive = bool(h and p and tcp_checker(h, p))
        pac_dead = _is_orphan_pac_url(cur_pac, tcp_checker)
        if cur_en == 1 and not srv_alive:
            diffs.append({
                "action": "clear_orphan",
                "target": r"HKCU\Software\...\Internet Settings\ProxyEnable",
                "before": f"1 ({cur_srv or '空地址'})",
                "after": "0 (关闭死端口系统代理)",
                "will_change": True,
            })
        if pac_dead:
            diffs.append({
                "action": "clear_orphan",
                "target": r"HKCU\Software\...\Internet Settings\AutoConfigURL",
                "before": cur_pac,
                "after": '"" (清除死 PAC 脚本)',
                "will_change": True,
            })

    if "sync_override" in wanted:
        if profile_id:
            prof = load_profile(profile_id)
            req = list(prof.get("required_bypass_domains", []))
            forb = list(prof.get("forbidden_bypass_patterns", []))
        else:
            store = app_store or AppRuleStore(read_only=True)
            comb = store.get_combined_rules(app_ids=app_ids)
            req = comb["required_bypass_domains"]
            forb = comb["forbidden_bypass_patterns"]
        old_ovr = str(current.get("proxy_override", ""))
        _, added, removed = merge_proxy_override(old_ovr, req, forb)
        after_parts: list[str] = []
        if added:
            after_parts.append(f"新增 {len(added)} 条直连")
        if removed:
            after_parts.append(f"移除 {len(removed)} 条误伤")
        diffs.append({
            "action": "sync_override",
            "target": r"HKCU\Software\...\Internet Settings\ProxyOverride",
            "before": f"共 {len(split_proxy_override(old_ovr))} 条规则" + (f"（含误伤 {len(removed)} 条）" if removed else ""),
            "after": " · ".join(after_parts) if after_parts else "无需变更",
            "added": added[:12],
            "removed": removed[:12],
            "will_change": bool(added or removed),
        })

    if "clear_dead_env" in wanted:
        env_map = env_reader()
        dead_items: list[tuple[str, str]] = []
        for k, val in env_map.items():
            if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                continue
            h, p = parse_proxy_host_port(val)
            if h and p and not tcp_checker(h, p):
                dead_items.append((k, val))
        for k, val in dead_items:
            diffs.append({
                "action": "clear_dead_env",
                "target": f"HKCU\\Environment\\{k}",
                "before": val,
                "after": "(删除该失效变量)",
                "will_change": True,
            })

    if "clear_ca_env" in wanted:
        ca_vars = (report.get("layers") or {}).get("ca_env", {}).get("broken_ca_vars") or []
        hkcu_ca_keys = {k.upper() for k in read_user_env_ca_vars()} if env_reader is read_user_env_proxies else None
        for cv in ca_vars:
            k_name = str(cv.get("key", ""))
            src = str(cv.get("source") or "").lower()
            if src in ("hklm", "process"):
                is_hkcu = False
            elif src == "hkcu":
                is_hkcu = True
            elif hkcu_ca_keys is not None:
                is_hkcu = k_name.upper() in hkcu_ca_keys
            else:
                is_hkcu = True
            if is_hkcu:
                diffs.append({
                    "action": "clear_ca_env",
                    "target": f"HKCU\\Environment\\{k_name}",
                    "before": str(cv.get("path", "")),
                    "after": "(删除失效证书变量以恢复系统默认 CA)",
                    "will_change": True,
                })
            else:
                scope_label = "HKLM 系统级变量（需管理员手动删除）" if src == "hklm" else "当前临时进程变量（重开终端消失）"
                diffs.append({
                    "action": "clear_ca_env",
                    "target": f"{scope_label}: {k_name}",
                    "before": str(cv.get("path", "")),
                    "after": "(跳过：非当前用户永久变量)",
                    "will_change": False,
                })

    if "clear_dev_tool" in wanted:
        dead_dt = (report.get("layers") or {}).get("dev_tool_proxies", {}).get("dead_entries") or []
        for dt in dead_dt:
            diffs.append({
                "action": "clear_dev_tool",
                "target": "Git 全局配置 / ~/.npmrc",
                "before": str(dt),
                "after": "(取消该死端口配置)",
                "will_change": True,
            })

    if "flush_dns" in wanted:
        diffs.append({
            "action": "flush_dns",
            "target": "Windows 本地 DNS 解析缓存 (ipconfig /flushdns)",
            "before": "含残留解析缓存（可能包含 198.18.x.x Fake-IP）",
            "after": "刷新内存缓存，不修改注册表或磁盘文件",
            "will_change": True,
        })

    if "disable_wpad" in wanted:
        cur_wpad = int(current.get("auto_detect", 0) or 0)
        diffs.append({
            "action": "disable_wpad",
            "target": r"HKCU\Software\...\Internet Settings\AutoDetect",
            "before": f"{cur_wpad} ({'开启自动检测 WPAD' if cur_wpad else '已关闭'})",
            "after": "0 (关闭自动检测代理设置 WPAD)",
            "will_change": cur_wpad != 0,
        })

    has_changes = any(d.get("will_change") for d in diffs)
    return {
        "ok": True,
        "has_changes": has_changes,
        "diffs": diffs,
        "summary": f"共预演 {len(diffs)} 项变更（其中 {sum(1 for d in diffs if d.get('will_change'))} 项会实际写入）。",
    }


def flush_dns_cache(
    runner: Optional[Callable[[list[str]], int]] = None,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """免管理员权限执行 ipconfig /flushdns 刷新本机 DNS 缓存。"""
    cmd = ["ipconfig", "/flushdns"]
    if runner is not None:
        rc = runner(cmd)
        detail = ""
    else:
        proc = run_hidden_subprocess(cmd, timeout=4.0)
        rc = proc.returncode
        detail = decode_subprocess_bytes(proc.stdout).strip()
    if rc != 0:
        raise RuntimeError(f"刷新本机 DNS 缓存失败（退出码 {rc}）")
    _append_audit_log("flush_dns_cache", "ipconfig /flushdns ok", backup_dir=backup_dir)
    return {
        "ok": True,
        "changed": True,
        "detail": detail,
        "message": "已成功刷新 Windows 本地 DNS 缓存（ipconfig /flushdns）。",
    }


def disable_wpad_autodetect(
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """在备份后关闭当前用户 WinINet AutoDetect（WPAD 自动检测设置）。"""
    current = wininet_reader()
    cur_val = int(current.get("auto_detect", 0) or 0)
    if cur_val == 0:
        return {"ok": True, "changed": False, "message": "Windows 自动检测代理设置（WPAD）本身已关闭，无需修改。"}
    backup_path = _save_backup(current, backup_dir=backup_dir)
    reg_writer("AutoDetect", 0, "dword")
    refreshed = notifier()
    if wininet_reader is read_wininet_registry:
        time.sleep(0.18)
    after_val = int(wininet_reader().get("auto_detect", 0) or 0)
    persisted = after_val == 0
    _append_audit_log("disable_wpad_autodetect", f"auto_detect=0 persisted={persisted}", backup_dir=backup_dir)
    msg = "已备份配置并关闭 Windows 自动检测代理设置（WPAD AutoDetect=0）。"
    if not persisted:
        msg += " 注意：检测到写入后被系统策略或代理软件改回，请检查组策略或客户端设置。"
    return {
        "ok": True,
        "changed": True,
        "verified_persisted": persisted,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "message": msg,
    }


_CUSTOM_BYPASS_TOKEN_RE = re.compile(r"^[A-Za-z0-9.*:\[\]\-]+$")


def _is_valid_bypass_token(token: str) -> bool:
    """校验单条 WinINet ProxyOverride 规则是否合法（支持 <local>、localhost、域名/通配符、IP/CIDR）。"""
    import ipaddress

    low = token.lower()
    if low in ("<local>", "localhost"):
        return True
    if len(token) > 128:
        return False
    if "/" in token:
        try:
            ipaddress.ip_network(token, strict=False)
            return True
        except ValueError:
            return False
    if not _CUSTOM_BYPASS_TOKEN_RE.fullmatch(token):
        return False
    if token.startswith(("-", ".")) or token.endswith(("-", ".")):
        return False
    if "." not in token and ":" not in token:
        return False
    if not any(ch.isalnum() for ch in token):
        return False
    collapsed = re.sub(r"\*+", "*", low)
    if collapsed in ("*", "*.*", "http*", "https*", "*.com", "*.org", "*.net", "*.*.*", "*.*.*.*"):
        return False
    return True


def add_custom_bypass_domains(
    raw_domains: Any,
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """校验、备份并向 WinINet ProxyOverride 追加自定义内网/直连白名单规则。"""
    if isinstance(raw_domains, list):
        raw_tokens = [str(x).strip() for x in raw_domains]
    else:
        raw_tokens = re.split(r"[,，;\r\n\s]+", str(raw_domains or "").strip())

    cleaned_tokens: list[str] = []
    seen_low: set[str] = set()
    for tok in raw_tokens:
        t = tok.strip()
        if not t:
            continue
        low = t.lower()
        collapsed = re.sub(r"\*+", "*", low)
        if collapsed in ("*", "*.*", "http*", "https*", "*.com", "*.org", "*.net", "*.*.*", "*.*.*.*") or (
            "*" in t and not any(ch.isalnum() for ch in t)
        ):
            raise ValueError(f"拒绝写入过于宽泛的全局通配符规则：{t}（会导致所有海外网站失去代理加速）")
        if not _is_valid_bypass_token(t):
            raise ValueError(f"包含非法直连规则格式：{t}（仅允许域名、通配符或内网 IP/CIDR，如 *.corp.local / 10.* / 10.0.0.0/8）")
        if low not in seen_low:
            seen_low.add(low)
            cleaned_tokens.append(t)

    if not cleaned_tokens:
        raise ValueError("请至少输入一个有效的直连域名或内网 IP 前缀（例如 *.pku.edu.cn, *.corp.local, 10.*）")
    if len(cleaned_tokens) > 50:
        raise ValueError("单次最多追加 50 条自定义直连规则")

    current = wininet_reader()
    old_override = str(current.get("proxy_override", ""))
    new_override, added, _ = merge_proxy_override(old_override, cleaned_tokens, [])
    if not added:
        return {
            "ok": True,
            "changed": False,
            "added": [],
            "message": f"所填规则（{', '.join(cleaned_tokens)}）均已在系统直连白名单中，无需重复添加。",
        }
    backup_path = _save_backup(current, backup_dir=backup_dir)
    reg_writer("ProxyOverride", new_override, "sz")
    refreshed = notifier()
    if wininet_reader is read_wininet_registry:
        time.sleep(0.18)
    after_override = str(wininet_reader().get("proxy_override", ""))
    persisted = after_override.strip().lower() == new_override.strip().lower()
    _append_audit_log("add_custom_bypass_domains", f"added={','.join(added[:8])} persisted={persisted}", backup_dir=backup_dir)
    msg = f"已备份配置并追加 {len(added)} 条自定义直连规则（{', '.join(added)}）。"
    if not persisted:
        msg += " 注意：写入后立即被系统或代理客户端还原，请同时在代理软件绕过列表里同步添加。"
    return {
        "ok": True,
        "changed": True,
        "verified_persisted": persisted,
        "added": added,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "message": msg,
    }


def apply_campus_intranet_bypass(
    wininet_reader: Callable[[], dict[str, Any]] = read_wininet_registry,
    reg_writer: Callable[[str, Any, str], None] = write_wininet_value,
    notifier: Callable[[], bool] = notify_wininet_changed,
    backup_dir: Path = BACKUP_DIR,
) -> dict[str, Any]:
    """在备份后向 ProxyOverride 追加常见校园网与企业内网直连后缀。"""
    current = wininet_reader()
    old_override = str(current.get("proxy_override", ""))
    new_override, added, _ = merge_proxy_override(old_override, CAMPUS_INTRANET_BYPASS_DOMAINS, [])
    if not added:
        return {"ok": True, "changed": False, "added": [], "message": "校园网/内网直连白名单已存在，无需重复添加。"}
    backup_path = _save_backup(current, backup_dir=backup_dir)
    reg_writer("ProxyOverride", new_override, "sz")
    refreshed = notifier()
    if wininet_reader is read_wininet_registry:
        time.sleep(0.18)
    after_override = str(wininet_reader().get("proxy_override", ""))
    persisted = after_override.strip().lower() == new_override.strip().lower()
    _append_audit_log("apply_campus_intranet_bypass", f"added={len(added)} persisted={persisted}", backup_dir=backup_dir)
    msg = f"已备份配置并追加 {len(added)} 项高校/企业内网直连白名单（{', '.join(added)}）。"
    if not persisted:
        msg += " 注意：写入后立即被运行中代理软件或外部程序覆写回原状态，请检查代理客户端设置。"
    return {
        "ok": True,
        "changed": True,
        "verified_persisted": persisted,
        "added": added,
        "backup_path": backup_path,
        "wininet_refreshed": refreshed,
        "message": msg,
    }


def wipe_backups_and_audit(backup_dir: Path = BACKUP_DIR) -> int:
    """清空 backups/ 内所有代理还原点 JSON 与 audit.log（仅在用户显式确认抹除时调用）。"""
    removed = 0
    if backup_dir.exists():
        for p in backup_dir.iterdir():
            if p.is_file() and (p.name.endswith(".json") or p.name == "audit.log"):
                try:
                    p.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    pass
    return removed


def _resolve_desktop_dir() -> Path:
    try:
        import win32_net

        native_desktop = win32_net.get_desktop_dir()
        if native_desktop is not None and native_desktop.exists():
            return native_desktop
    except Exception:
        pass
    try:
        res = run_hidden_subprocess(
            ["powershell", "-NoProfile", "-Command", "[Environment]::GetFolderPath('Desktop')"],
            timeout=3.0,
        )
        p = decode_subprocess_bytes(res.stdout).strip()
        if p and Path(p).exists():
            return Path(p)
    except (OSError, subprocess.SubprocessError):
        pass
    return Path.home() / "Desktop"


def create_desktop_shortcut(
    desktop_dir: Optional[Path] = None,
    runner: Optional[Callable[[list[str]], int]] = None,
) -> dict[str, Any]:
    """在当前用户桌面创建 NetCompass · 网罗盘一键快捷方式 (.lnk)。"""
    import base64

    target_desktop = desktop_dir or _resolve_desktop_dir()
    target_desktop.mkdir(parents=True, exist_ok=True)
    lnk_path = target_desktop / "NetCompass 网罗盘.lnk"

    if getattr(sys, "frozen", False):
        target_exe = str(Path(sys.executable).resolve())
        arguments = ""
        work_dir = str(Path(sys.executable).resolve().parent)
        icon_loc = f"{target_exe},0"
    else:
        py_exe = Path(sys.executable).resolve()
        pyw = py_exe.parent / "pythonw.exe"
        target_exe = str(pyw if pyw.exists() else py_exe)
        arguments = f'"{BASE_DIR / "app.py"}"'
        work_dir = str(BASE_DIR)
        ico_file = (BASE_DIR / "static" / "netcompass.ico").resolve()
        icon_loc = str(ico_file) if ico_file.exists() else ""

    cfg_b64 = base64.b64encode(
        json.dumps(
            {
                "lnk": str(lnk_path),
                "target": target_exe,
                "args": arguments,
                "workdir": work_dir,
                "desc": "NetCompass · 网罗盘 — Windows 网络体检与智能修复工作台",
                "icon": icon_loc,
            },
            ensure_ascii=False,
        ).encode("utf-8")
    ).decode("ascii")
    ps_script = (
        "$cfg = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('"
        + cfg_b64
        + "')) | ConvertFrom-Json; "
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut($cfg.lnk); "
        "$sc.TargetPath = $cfg.target; "
        "$sc.Arguments = $cfg.args; "
        "$sc.WorkingDirectory = $cfg.workdir; "
        "$sc.Description = $cfg.desc; "
        "if ($cfg.icon) { $sc.IconLocation = $cfg.icon }; "
        "$sc.Save()"
    )
    encoded_cmd = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    cmd = ["powershell", "-NoProfile", "-EncodedCommand", encoded_cmd]
    if runner is not None:
        rc = runner(cmd)
    else:
        try:
            proc = run_hidden_subprocess(cmd, timeout=5.0)
            rc = proc.returncode
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"创建桌面快捷方式失败：{exc}") from exc
    if rc != 0:
        raise RuntimeError("创建桌面快捷方式失败，请检查系统权限或杀软拦截")

    return {
        "ok": True,
        "shortcut_path": str(lnk_path),
        "target": target_exe,
        "message": f"已在桌面创建快捷方式：{lnk_path.name}",
    }


def run_safe_auto_fix(
    report: dict[str, Any],
    actions: Optional[list[str]] = None,
    clear_orphan_fn: Callable[[], dict[str, Any]] = lambda: clear_orphan_proxy(force=False),
    sync_override_fn: Callable[[], dict[str, Any]] = lambda: sync_proxy_override(),
    clear_env_fn: Callable[[], dict[str, Any]] = clear_dead_env_proxies,
    flush_dns_fn: Callable[[], dict[str, Any]] = flush_dns_cache,
    clear_ca_fn: Callable[[], dict[str, Any]] = clear_dead_ca_env_vars,
    clear_dev_tool_fn: Callable[[], dict[str, Any]] = clear_dead_dev_tool_proxies,
    disable_wpad_fn: Callable[[], dict[str, Any]] = disable_wpad_autodetect,
) -> dict[str, Any]:
    """根据体检报告按顺序执行安全、可回滚的自动修复步骤（只处理确定性安全项）。"""
    codes = {i.get("code") for i in report.get("issues", [])}
    valid_actions = {
        "clear_orphan",
        "sync_override",
        "clear_dead_env",
        "flush_dns",
        "clear_ca_env",
        "clear_dev_tool",
        "disable_wpad",
    }
    if actions is not None:
        wanted = {str(a) for a in actions if str(a) in valid_actions}
        if not wanted:
            return {
                "ok": True,
                "changed": False,
                "verified_persisted": True,
                "reverted_steps": [],
                "done_steps": [],
                "notes": [],
                "message": "未勾选任何有效的安全修复项目，已跳过操作。",
            }
    else:
        wanted = set()
        if "ORPHAN_PROXY" in codes or "EMPTY_PROXY_SERVER" in codes or "ORPHAN_PAC" in codes:
            wanted.add("clear_orphan")
        if "MISSING_BYPASS" in codes or "DANGEROUS_BYPASS" in codes:
            wanted.add("sync_override")
        if "DEAD_ENV_PROXY" in codes:
            wanted.add("clear_dead_env")
        if "STALE_FAKE_IP_DNS" in codes:
            wanted.add("flush_dns")
        if "CA_ENV_CONFLICT" in codes:
            wanted.add("clear_ca_env")
        if "DEAD_DEV_TOOL_PROXY" in codes:
            wanted.add("clear_dev_tool")
        if "WPAD_AUTO_DETECT_ON" in codes:
            wanted.add("disable_wpad")

    if not wanted:
        return {
            "ok": True,
            "changed": False,
            "verified_persisted": True,
            "reverted_steps": [],
            "done_steps": [],
            "notes": [],
            "message": "当前没有需要通过系统设置自动修改的项目。",
        }

    done_steps: list[str] = []
    notes: list[str] = []
    reverted_steps: list[str] = []
    changed = False

    steps: list[tuple[str, Callable[[], dict[str, Any]], str, str]] = [
        ("clear_orphan", clear_orphan_fn, "已安全关闭失效的电脑代理总开关", "已跳过代理开关清理"),
        ("sync_override", sync_override_fn, "已按勾选软件更新国内直连白名单并清除误伤规则", "白名单无需更改"),
        ("clear_dead_env", clear_env_fn, "已清理命令行残留的失效代理端口记录", "环境变量无需清理"),
        ("flush_dns", flush_dns_fn, "已刷新本地 DNS 缓存（清除残留 Fake-IP）", "DNS 无需刷新"),
        ("clear_ca_env", clear_ca_fn, "已备份并清理失效的 TLS/CA 证书环境变量", "CA 证书变量无需清理"),
        ("clear_dev_tool", clear_dev_tool_fn, "已清理全局 Git / npm 失效死代理端口", "Git / npm 代理配置无需清理"),
        ("disable_wpad", disable_wpad_fn, "已备份并关闭 Windows 自动检测代理设置（WPAD）", "WPAD 已处于关闭状态"),
    ]

    for action_id, fn, ok_text, skip_text in steps:
        if action_id not in wanted:
            continue
        try:
            res = fn()
            if res.get("changed"):
                changed = True
                if res.get("verified_persisted") is False:
                    reverted_steps.append(action_id)
                    notes.append(f"⚠️ {ok_text}，但写入后立即被外部程序覆写回弹（{res.get('message') or '请排查运行中的代理客户端或第三方守护进程'}）")
                else:
                    done_steps.append(ok_text)
            else:
                notes.append(str(res.get("message") or skip_text))
        except Exception as exc:
            notes.append(f"{action_id} 执行异常（已跳过不影响其他项）：{exc}")

    persisted_all = len(reverted_steps) == 0
    if reverted_steps:
        rev_summary = "；".join(notes)
        msg = (
            f"警告：部分修复写入后被外部程序（运行中的代理客户端、第三方网络守护程序或计划任务）立即覆写回弹：{rev_summary}"
        )
    else:
        summary = "；".join(done_steps) if done_steps else ("；".join(notes) or "无需更改")
        msg = f"自动处理完成：{summary}" if done_steps else summary
    return {
        "ok": True,
        "changed": changed,
        "verified_persisted": persisted_all,
        "reverted_steps": reverted_steps,
        "done_steps": done_steps,
        "notes": notes,
        "message": msg,
    }
