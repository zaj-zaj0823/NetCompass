"""通用配置、多 App 内置适配器库、多代理客户端发现与 AI 服务商预设。"""

from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

ENV_LOCK = threading.RLock()
SUBPROCESS_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
_SSL_CTX_LOCK = threading.Lock()
_SSL_CTX_SINGLETON: ssl.SSLContext | None = None


def shared_ssl_context() -> ssl.SSLContext:
    """进程级共享默认 SSLContext，同时融合系统根证书与 certifi CA 链并避免 OpenSSL C 堆持续增长。"""
    global _SSL_CTX_SINGLETON
    ctx = _SSL_CTX_SINGLETON
    if ctx is not None:
        return ctx
    with _SSL_CTX_LOCK:
        if _SSL_CTX_SINGLETON is None:
            built = ssl.create_default_context()
            try:
                import certifi

                ca_path = certifi.where()
                if ca_path and os.path.exists(ca_path):
                    built.load_verify_locations(cafile=ca_path)
            except (ImportError, OSError, ssl.SSLError):
                pass
            _SSL_CTX_SINGLETON = built
        return _SSL_CTX_SINGLETON


def safe_env_copy(extra: dict[str, str] | None = None) -> dict[str, str]:
    """线程安全地复制进程环境变量，避免并发修改 os.environ 抛出 dictionary changed size 错误。"""
    with ENV_LOCK:
        env = dict(os.environ)
    if extra:
        env.update(extra)
    return env


def run_hidden_subprocess(
    cmd: list[str],
    *,
    timeout: float = 5.0,
    env: dict[str, str] | None = None,
    capture_output: bool = True,
    check: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    """统一执行只读/轻量系统子进程：在 Windows 上自动附带 CREATE_NO_WINDOW，避免 pythonw/打包版闪黑框。"""
    kwargs: dict[str, Any] = {
        "capture_output": capture_output,
        "timeout": timeout,
        "check": check,
    }
    if env is not None:
        kwargs["env"] = env
    if SUBPROCESS_NO_WINDOW:
        kwargs["creationflags"] = SUBPROCESS_NO_WINDOW
    return subprocess.run(cmd, **kwargs)

BASE_DIR = Path(__file__).resolve().parent
APP_VERSION = "0.3.0"
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR))
RUNTIME_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else BASE_DIR

STATIC_DIR = BUNDLE_DIR / "static"
PROFILES_DIR = BUNDLE_DIR / "profiles"
DATA_DIR = RUNTIME_DIR / "data"
DB_PATH = DATA_DIR / "netcompass.db"
SERVER_CONFIG_PATH = DATA_DIR / "server_config.json"
BACKUP_DIR = RUNTIME_DIR / "backups"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8766
DEFAULT_PROFILE_ID = "generic_dev"

WININET_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
ENV_REG_PATH = r"Environment"
HOSTS_FILE_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")

# 常见 Windows 桌面代理客户端进程名（只读检测）
COMMON_PROXY_PROCESSES = [
    "CuteCloud.exe",
    "Clash Verge.exe",
    "clash-verge.exe",
    "verge-mihomo.exe",
    "Clash for Windows.exe",
    "mihomo-party.exe",
    "Clash Party.exe",
    "clash-party.exe",
    "Clash Nyanpasu.exe",
    "clash-nyanpasu.exe",
    "FlClash.exe",
    "v2rayN.exe",
    "nekoray.exe",
    "nekobox.exe",
    "nekobox_core.exe",
    "Hiddify.exe",
    "HiddifyCli.exe",
    "GUI.for.SingBox.exe",
    "sing-box.exe",
    "Shadowsocks.exe",
    "ShadowsocksR-dotnet4.0.exe",
    "ShadowsocksR.exe",
    "Karing.exe",
    "karingService.exe",
    "WattToolkit.exe",
    "Steam++.exe",
]

# 常见本地代理软件监听端口（只读快速自动发现用：HTTP/Mixed 端口优先于纯 SOCKS 端口）
COMMON_LOCAL_PROXY_PORTS: list[tuple[int, str]] = [
    (7890, "Clash / FlClash / CuteCloud (HTTP/Mixed)"),
    (7897, "Clash Verge Rev / Mihomo (HTTP/Mixed)"),
    (7898, "Mihomo Party (HTTP/Mixed)"),
    (10809, "v2rayN (HTTP)"),
    (2080, "NekoBox / sing-box (Mixed)"),
    (17890, "FlClash / 备用端口 (Mixed)"),
    (20171, "v2rayA (HTTP)"),
    (10808, "v2rayN (SOCKS5)"),
    (7891, "Clash (SOCKS5)"),
    (1080, "通用 (SOCKS5)"),
]
SOCKS_ONLY_PROXY_PORTS: set[int] = {10808, 7891, 1080}

# 常见校园网 / 企业内网直连后缀模板（供用户手动一键追加）
CAMPUS_INTRANET_BYPASS_DOMAINS = [
    "*.edu.cn",
    "*.gov.cn",
    "*.local",
    "*.lan",
    "10.*",
    "172.16.*",
    "192.168.*",
]

# OpenAI 兼容协议常见 AI 服务商预设（绝不内置任何 API Key）
AI_PROVIDER_PRESETS = [
    {
        "id": "deepseek",
        "name": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "default_model": "deepseek-chat",
        "recommended_proxy_mode": "direct",
        "requires_key": True,
        "supports_vision": False,
        "vision_note": "deepseek-chat 仅支持文字问诊；报错截图识图请改选 OpenRouter / OpenAI。",
    },
    {
        "id": "openai",
        "name": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "recommended_proxy_mode": "system_proxy",
        "requires_key": True,
        "supports_vision": True,
        "vision_note": "默认 gpt-4o-mini 支持文字问诊与截图识图定位。",
    },
    {
        "id": "siliconflow",
        "name": "SiliconFlow (硅基流动)",
        "base_url": "https://api.siliconflow.cn/v1",
        "default_model": "Qwen/Qwen2.5-72B-Instruct",
        "recommended_proxy_mode": "direct",
        "requires_key": True,
        "supports_vision": False,
        "vision_note": "默认纯文本模型；如需截图识图请将模型名改为 Qwen/Qwen2-VL-72B-Instruct。",
    },
    {
        "id": "openrouter",
        "name": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "google/gemini-2.0-flash-001",
        "recommended_proxy_mode": "system_proxy",
        "requires_key": True,
        "supports_vision": True,
        "vision_note": "默认 gemini-2.0-flash 支持文字问诊与报错截图识图。",
    },
    {
        "id": "ollama",
        "name": "Ollama (本机离线模型)",
        "base_url": "http://127.0.0.1:11434/v1",
        "default_model": "qwen2.5:7b",
        "recommended_proxy_mode": "direct",
        "requires_key": False,
        "supports_vision": False,
        "vision_note": "默认纯文本离线模型；本机如已拉取 llava / qwen2.5vl 也可填入模型名识图。",
    },
    {
        "id": "custom",
        "name": "自定义 OpenAI 兼容接口",
        "base_url": "",
        "default_model": "",
        "recommended_proxy_mode": "auto",
        "requires_key": True,
        "supports_vision": True,
        "vision_note": "若需截图识图，请确认所填接口与模型支持 image_url 多模态输入。",
    },
]

# 内置多 App 业务适配库（用户可在 Web 界面自由勾选启用或新增自定义 App）
BUILTIN_APPS: list[dict[str, Any]] = [
    {
        "id": "steam",
        "name": "Steam 客户端与商店",
        "category": "游戏平台",
        "description": "拆分 Steam 核心 API/下载 CDN（直连）与商店/社区市场（代理），防止全量绕过导致商店打不开。",
        "enabled": True,
        "required_bypass": [
            "steamconnecttest.com",
            "*.steamconnecttest.com",
            "api.steampowered.com",
            "login.steampowered.com",
            "*.steamserver.net",
            "steamserver.net",
            "*.steamcontent.com",
            "steamcontent.com",
            "*.smogfly.com",
            "*.manlaxy.com",
            "cdn.akamai.steamstatic.com",
            "cdn.cloudflare.steamstatic.com",
            "steamcdn-a.akamaihd.net",
        ],
        "forbidden_bypass": [
            "*.steampowered.com",
            "steampowered.com",
            "store.steampowered.com",
            "steamcommunity.com",
            "*.steamcommunity.com",
        ],
        "endpoints": [
            {
                "id": "steam_api",
                "name": "Steam 核心 API",
                "host": "api.steampowered.com",
                "url": "https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/",
                "expected_route": "direct",
                "note": "国内直连可达，建议绕过代理防止梯子波动导致无网络",
            },
            {
                "id": "steam_store",
                "name": "Steam 商店主页",
                "host": "store.steampowered.com",
                "url": "https://store.steampowered.com/",
                "expected_route": "proxy",
                "note": "国内直连常超时，需保留走系统代理",
            },
            {
                "id": "steam_community",
                "name": "Steam 社区/市场",
                "host": "steamcommunity.com",
                "url": "https://steamcommunity.com/",
                "expected_route": "proxy",
                "note": "社区与饰品市场需走系统代理",
            },
        ],
    },
    {
        "id": "github_dev",
        "name": "GitHub & 国内开发镜像",
        "category": "开发工具",
        "description": "检测 GitHub 代理可达性与国内 PyPI/npm 镜像直连分流（含环境变量冲突检测）。",
        "enabled": True,
        "required_bypass": [
            "pypi.tuna.tsinghua.edu.cn",
            "mirrors.aliyun.com",
            "registry.npmmirror.com",
        ],
        "forbidden_bypass": [
            "github.com",
            "*.github.com",
            "raw.githubusercontent.com",
        ],
        "endpoints": [
            {
                "id": "github_web",
                "name": "GitHub 主站",
                "host": "github.com",
                "url": "https://github.com/",
                "expected_route": "proxy",
                "note": "建议走代理保障稳定拉取与访问",
            },
            {
                "id": "tuna_pypi",
                "name": "清华 PyPI 镜像",
                "host": "pypi.tuna.tsinghua.edu.cn",
                "url": "https://pypi.tuna.tsinghua.edu.cn/simple/",
                "expected_route": "direct",
                "note": "建议直连加速且节省代理流量",
            },
        ],
    },
    {
        "id": "ai_apis",
        "name": "主流 AI 接口与平台",
        "category": "AI 工具",
        "description": "对比国内直连模型（DeepSeek）与海外模型（OpenAI / HuggingFace）分流可达性。",
        "enabled": False,
        "required_bypass": [
            "api.deepseek.com",
            "api.siliconflow.cn",
        ],
        "forbidden_bypass": [
            "api.openai.com",
            "generativelanguage.googleapis.com",
            "huggingface.co",
        ],
        "endpoints": [
            {
                "id": "deepseek_api",
                "name": "DeepSeek API",
                "host": "api.deepseek.com",
                "url": "https://api.deepseek.com/",
                "expected_route": "direct",
                "note": "国内直连即可，无需绕远走海外代理",
            },
            {
                "id": "openai_api",
                "name": "OpenAI API",
                "host": "api.openai.com",
                "url": "https://api.openai.com/v1/models",
                "expected_route": "proxy",
                "note": "需通过海外代理访问（401 也代表网络层已握手成功）",
            },
            {
                "id": "huggingface",
                "name": "Hugging Face",
                "host": "huggingface.co",
                "url": "https://huggingface.co/",
                "expected_route": "proxy",
                "note": "模型与数据集下载需经代理或镜像",
            },
        ],
    },
    {
        "id": "gaming_social",
        "name": "Discord / Epic Games",
        "category": "游戏与社交",
        "description": "检测海外语音社交与多平台游戏商店代理连通性。",
        "enabled": False,
        "required_bypass": [],
        "forbidden_bypass": [
            "discord.com",
            "*.discord.com",
            "store.epicgames.com",
        ],
        "endpoints": [
            {
                "id": "discord_web",
                "name": "Discord 官网与网关",
                "host": "discord.com",
                "url": "https://discord.com/",
                "expected_route": "proxy",
                "note": "需走代理；语音 UDP 丢包时建议检查 TUN 模式",
            },
            {
                "id": "epic_store",
                "name": "Epic Games 商店",
                "host": "store.epicgames.com",
                "url": "https://store.epicgames.com/",
                "expected_route": "proxy",
                "note": "建议走代理提高稳定性",
            },
        ],
    },
    {
        "id": "ai_agents_ide",
        "name": "海外 AI Agent 与编程助手",
        "category": "AI Agent",
        "description": "检测需要稳定海外代理的 Claude / Gemini / Cursor / Groq 等桌面及命令行 Agent 接口连通性。",
        "enabled": False,
        "required_bypass": [],
        "forbidden_bypass": [
            "api.anthropic.com",
            "claude.ai",
            "*.anthropic.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "api2.cursor.sh",
            "cursor.com",
            "*.cursor.sh",
            "api.groq.com",
        ],
        "endpoints": [
            {
                "id": "claude_api",
                "name": "Anthropic / Claude API",
                "host": "api.anthropic.com",
                "url": "https://api.anthropic.com/v1/messages",
                "expected_route": "proxy",
                "note": "Claude Code / Agent 依赖此接口（返回 4xx 也代表 TLS 与代理握手已打通）",
            },
            {
                "id": "gemini_api",
                "name": "Google Gemini API",
                "host": "generativelanguage.googleapis.com",
                "url": "https://generativelanguage.googleapis.com/",
                "expected_route": "proxy",
                "note": "Antigravity / Gemini CLI / AI Studio 需走支持地区的海外代理节点",
            },
            {
                "id": "cursor_api",
                "name": "Cursor / AI IDE 后端",
                "host": "api2.cursor.sh",
                "url": "https://api2.cursor.sh/",
                "expected_route": "proxy",
                "note": "AI 代码编辑器对话补全核心后端，断连时建议开启 TUN 或切代理节点",
            },
            {
                "id": "groq_api",
                "name": "Groq 高速推理接口",
                "host": "api.groq.com",
                "url": "https://api.groq.com/",
                "expected_route": "proxy",
                "note": "海外常见高速 OpenAI 兼容 Agent 接口，需走代理",
            },
        ],
    },
    {
        "id": "overseas_services",
        "name": "海外技术检索与生态源",
        "category": "海外常用",
        "description": "检测 Google、YouTube、Stack Overflow、npm 官方源与 Docker Hub 等高频需代理开发/资料网站。",
        "enabled": False,
        "required_bypass": [],
        "forbidden_bypass": [
            "www.google.com",
            "www.youtube.com",
            "stackoverflow.com",
            "registry.npmjs.org",
            "registry-1.docker.io",
        ],
        "endpoints": [
            {
                "id": "google_search",
                "name": "Google 搜索",
                "host": "www.google.com",
                "url": "https://www.google.com/",
                "expected_route": "proxy",
                "note": "检验常规海外网页通道是否畅通",
            },
            {
                "id": "youtube_web",
                "name": "YouTube 视频生态",
                "host": "www.youtube.com",
                "url": "https://www.youtube.com/",
                "expected_route": "proxy",
                "note": "检验流媒体大带宽代理节点质量",
            },
            {
                "id": "npm_official",
                "name": "npm 官方源",
                "host": "registry.npmjs.org",
                "url": "https://registry.npmjs.org/",
                "expected_route": "proxy",
                "note": "Agent/Node CLI 装包超时常与直连此源被阻或无代理环境变量有关",
            },
        ],
    },
    {
        "id": "domestic_base",
        "name": "基础网络与国内连通",
        "category": "系统基准",
        "description": "提供最基础的国内 HTTP 连通性对照，判断物理网卡是否断网。",
        "enabled": True,
        "required_bypass": ["localhost", "127.*"],
        "forbidden_bypass": [],
        "endpoints": [
            {
                "id": "domestic_cn",
                "name": "国内连通性基准",
                "host": "www.baidu.com",
                "url": "https://www.baidu.com/",
                "expected_route": "any",
                "note": "仅校验基础网络是否连通（全局代理模式允许走代理）",
            }
        ],
    },
]


def decode_subprocess_bytes(raw: bytes) -> str:
    """安全解码 Windows 子进程输出：优先 UTF-8，回退系统首选代码页/GBK。"""
    if not raw:
        return ""
    import locale

    encodings: list[str] = ["utf-8"]
    pref = locale.getpreferredencoding(False)
    pref_low = (pref or "").lower().replace("_", "-")
    # 单字节西欧代码页（如英文 Windows 的 cp1252）几乎接受任意字节而不抛异常，
    # 会把合法 GBK 中文误解成乱码；因此非 UTF-8 场景下先尝试严格多字节的 gbk，再回退单字节首选编码。
    single_byte_western = {"cp1252", "windows-1252", "latin-1", "latin1", "iso-8859-1", "cp437", "cp850"}
    if pref and pref_low not in ("utf-8", "utf8") and pref_low not in single_byte_western:
        encodings.append(pref)
    if "gbk" not in [e.lower() for e in encodings]:
        encodings.append("gbk")
    if pref and pref_low in single_byte_western and pref_low not in [e.lower() for e in encodings]:
        encodings.append(pref)
    for enc in encodings:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def find_running_exe_dir(process_stem: str) -> Path | None:
    """只读反查运行中便携客户端的可执行文件所在目录（优先 Win32 原生 API，免 PowerShell 阻塞）。"""
    stem = str(process_stem or "").strip()
    if not stem or not all(ch.isalnum() or ch in ("_", "-", ".") for ch in stem):
        return None
    try:
        import win32_net

        native_exe = win32_net.find_process_exe_path(stem)
        if native_exe is not None and native_exe.exists():
            return native_exe.parent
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
            timeout=2.0,
            env=env,
        )
        raw = decode_subprocess_bytes(res.stdout).strip()
        if raw:
            p = Path(raw)
            if p.exists():
                return p.parent
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def detect_known_client_configs(active_processes: list[str] | None = None) -> list[dict[str, Any]]:
    """基于 %APPDATA% 与运行进程路径自动发现常见代理客户端配置文件。"""
    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    candidates = [
        {
            "client": "CuteCloud / FlClash",
            "kind": "flutter_shared_prefs",
            "path": appdata / "CuteCloud" / "CuteCloud" / "shared_preferences.json",
        },
        {
            "client": "FlClash",
            "kind": "flutter_shared_prefs",
            "path": appdata / "com.follow.clash" / "shared_preferences.json",
        },
        {
            "client": "Clash Verge Rev",
            "kind": "clash_verge_yaml",
            "path": appdata / "io.github.clash-verge-rev.clash-verge-rev" / "verge.yaml",
        },
        {
            "client": "Clash Party (Mihomo Party)",
            "kind": "mihomo_party_yaml",
            "path": appdata / "clash-party" / "config.yaml",
        },
        {
            "client": "Mihomo Party",
            "kind": "mihomo_party_yaml",
            "path": appdata / "mihomo-party" / "config.yaml",
        },
        {
            "client": "Clash Nyanpasu",
            "kind": "clash_verge_yaml",
            "path": appdata / "clash-nyanpasu" / "nyanpasu-config.yaml",
        },
        {
            "client": "Clash / Mihomo Core",
            "kind": "mihomo_party_yaml",
            "path": Path.home() / ".config" / "mihomo" / "config.yaml",
        },
        {
            "client": "Clash Core",
            "kind": "mihomo_party_yaml",
            "path": Path.home() / ".config" / "clash" / "config.yaml",
        },
        {
            "client": "v2rayN",
            "kind": "v2rayn_json",
            "path": appdata / "v2rayN" / "guiConfigs" / "guiNConfig.json",
        },
    ]
    should_probe_v2rayn = (
        active_processes is None
        or any(str(p).lower().startswith("v2rayn") for p in active_processes)
    )
    if should_probe_v2rayn:
        v2_dir = find_running_exe_dir("v2rayN")
        if v2_dir is not None:
            candidates.append(
                {
                    "client": "v2rayN (便携版)",
                    "kind": "v2rayn_json",
                    "path": v2_dir / "guiConfigs" / "guiNConfig.json",
                }
            )
    seen: set[str] = set()
    found: list[dict[str, Any]] = []
    for c in candidates:
        p = c["path"]
        try:
            key = str(p.resolve()).lower()
        except OSError:
            key = str(p).lower()
        if p.exists() and key not in seen:
            seen.add(key)
            found.append(c)
    return found


_PROFILES_CACHE_LOCK = threading.Lock()
_PROFILES_CACHE: dict[tuple[str, float], list[dict[str, str]]] = {}


def list_profiles(profiles_dir: Path = PROFILES_DIR) -> list[dict[str, str]]:
    """列出 profiles/ 目录下所有可用的静态规则集摘要（按目录 mtime 缓存，供 CLI/扫描复用）。"""
    if not profiles_dir.exists():
        return []
    try:
        cache_key = (str(profiles_dir.resolve()), profiles_dir.stat().st_mtime)
    except OSError:
        cache_key = (str(profiles_dir), 0.0)
    with _PROFILES_CACHE_LOCK:
        cached = _PROFILES_CACHE.get(cache_key)
        if cached is not None:
            return [dict(item) for item in cached]
    items: list[dict[str, str]] = []
    for p in sorted(profiles_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            items.append(
                {
                    "id": str(data.get("id") or p.stem),
                    "name": str(data.get("name") or p.stem),
                    "description": str(data.get("description") or ""),
                }
            )
        except (OSError, json.JSONDecodeError):
            continue
    with _PROFILES_CACHE_LOCK:
        if len(_PROFILES_CACHE) > 8:
            _PROFILES_CACHE.clear()
        _PROFILES_CACHE[cache_key] = [dict(item) for item in items]
    return items


def load_profile(
    profile_id: str | None = DEFAULT_PROFILE_ID,
    profiles_dir: Path = PROFILES_DIR,
) -> dict[str, Any]:
    """加载指定 ID 的规则集 JSON；若不存在或损坏则自动回退到首个可用规则集。"""
    raw_id = str(profile_id or DEFAULT_PROFILE_ID).strip() or DEFAULT_PROFILE_ID
    safe_id = Path(raw_id).stem
    target = profiles_dir / f"{safe_id}.json"
    candidates: list[Path] = []
    if target.exists():
        candidates.append(target)
    for f in sorted(profiles_dir.glob("*.json")):
        if f != target:
            candidates.append(f)
    if not candidates:
        raise FileNotFoundError(f"未在 {profiles_dir} 找到任何规则集 JSON 文件")

    data: dict[str, Any] | None = None
    chosen = candidates[0]
    for cand in candidates:
        try:
            parsed = json.loads(cand.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                data = parsed
                chosen = cand
                break
        except (OSError, json.JSONDecodeError):
            continue
    if data is None:
        raise ValueError(f"{profiles_dir} 中的规则集 JSON 均已损坏")

    data.setdefault("id", chosen.stem)
    data.setdefault("name", chosen.stem)
    data.setdefault("description", "")
    data.setdefault("required_bypass_domains", [])
    data.setdefault("forbidden_bypass_patterns", [])
    data.setdefault("endpoints", [])
    return data


def validate_port(raw_port: Any) -> int:
    """校验用户指定端口是否处于非特权可用区间 (1024~65535)。"""
    if isinstance(raw_port, bool) or isinstance(raw_port, float):
        raise ValueError("端口必须是 1024 ~ 65535 之间的整数")
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError("端口必须是 1024 ~ 65535 之间的整数") from exc
    if port < 1024 or port > 65535:
        raise ValueError("为了避免系统权限冲突，端口范围必须在 1024 ~ 65535 之间")
    return port


def load_server_port(
    default_port: int = DEFAULT_PORT,
    config_path: Path = SERVER_CONFIG_PATH,
) -> int:
    if not config_path.exists():
        return default_port
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default_port
        return validate_port(data.get("port"))
    except (OSError, ValueError, json.JSONDecodeError):
        return default_port


def save_server_port(
    port: int,
    config_path: Path = SERVER_CONFIG_PATH,
) -> int:
    valid = validate_port(port)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = config_path.with_name(f".{config_path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    try:
        tmp_path.write_text(json.dumps({"port": valid}, indent=2), encoding="utf-8")
        os.replace(tmp_path, config_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return valid


_USER_WIN_PATH_RE = re.compile(r"(?i)(?:[A-Za-z]:)?[\\/]+Users[\\/][^\\/]+")
_USER_POSIX_PATH_RE = re.compile(r"/(?:Users|home)/[^/]+")


def mask_sensitive_path(raw_path: str) -> str:
    """对路径中的本机用户名做脱敏替换，避免导出真实用户目录。"""
    s = str(raw_path or "").strip()
    return _USER_POSIX_PATH_RE.sub("~", _USER_WIN_PATH_RE.sub("%USERPROFILE%", s)) if s else ""


def load_catalog_json(filename: str) -> dict[str, Any]:
    """统一加载 catalog/ 下的只读声明式规则表（兼容 PyInstaller _MEIPASS 路径）。"""
    cand = BUNDLE_DIR / "catalog" / filename
    path = cand if cand.exists() else BASE_DIR / "catalog" / filename
    return json.loads(path.read_text(encoding="utf-8"))
