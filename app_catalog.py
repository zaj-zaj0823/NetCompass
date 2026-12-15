"""精选应用纯文件名识别与归类字典（零系统扫描、不读取文件二进制与磁盘路径）。"""

from __future__ import annotations

import ipaddress
import json
import ntpath
import posixpath
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# 精选高频需关注分流/直连/代理诊断的应用字典（仅收录验证过的真实端点与域名）
APP_RECOGNITION_CATALOG: list[dict[str, Any]] = [
    {
        "catalog_id": "claude",
        "name": "Claude Desktop / Claude Code",
        "category": "AI Agent",
        "aliases": ["claude", "claude desktop", "claude code", "anthropic"],
        "description": "Claude 桌面端或命令行 Agent，需走支持地区的海外代理节点。",
        "required_bypass": [],
        "forbidden_bypass": ["claude.ai", "api.anthropic.com", "*.anthropic.com"],
        "endpoints": [
            {"name": "Claude Web / 桌面端", "url": "https://claude.ai/", "expected_route": "proxy"},
            {"name": "Anthropic API", "url": "https://api.anthropic.com/v1/messages", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "cursor",
        "name": "Cursor",
        "category": "AI Agent",
        "aliases": ["cursor", "cursor ide"],
        "description": "AI 代码编辑器，补全与对话后端需稳定走代理。",
        "required_bypass": [],
        "forbidden_bypass": ["api2.cursor.sh", "cursor.com", "*.cursor.sh"],
        "endpoints": [
            {"name": "Cursor 后端接口", "url": "https://api2.cursor.sh/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "windsurf",
        "name": "Windsurf",
        "category": "AI Agent",
        "aliases": ["windsurf", "codeium"],
        "description": "Windsurf / Codeium AI 编程助手，需走代理保障稳定补全。",
        "required_bypass": [],
        "forbidden_bypass": ["windsurf.com", "codeium.com", "*.codeium.com"],
        "endpoints": [
            {"name": "Codeium / Windsurf 服务", "url": "https://codeium.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "vscode",
        "name": "VS Code (GitHub Copilot)",
        "category": "开发工具",
        "aliases": ["visual studio code", "vscode", "vs code", "code", "copilot"],
        "description": "插件市场、登录同步与 GitHub Copilot 补全需走代理，国内 CDN 可直连。",
        "required_bypass": ["vscode.cdn.azure.cn"],
        "forbidden_bypass": ["api.githubcopilot.com", "github.com"],
        "endpoints": [
            {"name": "GitHub Copilot API", "url": "https://api.githubcopilot.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "gemini_antigravity",
        "name": "Antigravity / Gemini",
        "category": "AI Agent",
        "aliases": ["antigravity", "gemini", "google gemini", "gemini cli", "ai studio"],
        "description": "Google Gemini / Antigravity 接口，需走支持地区的海外代理节点。",
        "required_bypass": [],
        "forbidden_bypass": ["generativelanguage.googleapis.com", "aistudio.google.com"],
        "endpoints": [
            {"name": "Google Gemini API", "url": "https://generativelanguage.googleapis.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "chatgpt",
        "name": "ChatGPT Desktop",
        "category": "AI 工具",
        "aliases": ["chatgpt", "openai", "codex"],
        "description": "OpenAI ChatGPT 桌面端与接口，需走支持地区的海外代理。",
        "required_bypass": [],
        "forbidden_bypass": ["chatgpt.com", "api.openai.com", "*.openai.com"],
        "endpoints": [
            {"name": "ChatGPT 主站", "url": "https://chatgpt.com/", "expected_route": "proxy"},
            {"name": "OpenAI API", "url": "https://api.openai.com/v1/models", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "ollama",
        "name": "Ollama",
        "category": "AI 工具",
        "aliases": ["ollama"],
        "description": "本地接口应保持回环直连，拉取海外模型库时走代理加速。",
        "required_bypass": ["localhost", "127.0.0.1"],
        "forbidden_bypass": ["ollama.com", "registry.ollama.ai"],
        "endpoints": [
            {"name": "Ollama 模型库官网", "url": "https://ollama.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "git",
        "name": "Git / GitHub Desktop",
        "category": "开发工具",
        "aliases": ["git", "git bash", "git gui", "github desktop", "github"],
        "description": "拉取 GitHub 仓库建议走代理（并注意检查 Git/终端代理环境变量）。",
        "required_bypass": [],
        "forbidden_bypass": ["github.com", "*.github.com", "raw.githubusercontent.com"],
        "endpoints": [
            {"name": "GitHub 主站", "url": "https://github.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "docker",
        "name": "Docker Desktop",
        "category": "开发工具",
        "aliases": ["docker", "docker desktop"],
        "description": "Docker Hub 官方镜像与认证接口需走代理或配置国内镜像加速器。",
        "required_bypass": [],
        "forbidden_bypass": ["registry-1.docker.io", "auth.docker.io", "hub.docker.com"],
        "endpoints": [
            {"name": "Docker Hub Registry", "url": "https://registry-1.docker.io/v2/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "python_pip",
        "name": "Python / pip / uv",
        "category": "开发工具",
        "aliases": ["python", "pip", "uv", "anaconda", "miniconda", "pycharm"],
        "description": "官方 PyPI 建议走代理，清华/阿里云等国内镜像源应保持直连。",
        "required_bypass": ["pypi.tuna.tsinghua.edu.cn", "mirrors.aliyun.com"],
        "forbidden_bypass": ["pypi.org", "files.pythonhosted.org"],
        "endpoints": [
            {"name": "官方 PyPI", "url": "https://pypi.org/", "expected_route": "proxy"},
            {"name": "清华 PyPI 镜像", "url": "https://pypi.tuna.tsinghua.edu.cn/simple/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "nodejs_npm",
        "name": "Node.js / npm / pnpm",
        "category": "开发工具",
        "aliases": ["node", "nodejs", "node.js", "npm", "pnpm", "yarn"],
        "description": "npm 官方源超时通常因未配置代理或直连阻断，国内 npmmirror 镜像建议直连。",
        "required_bypass": ["registry.npmmirror.com"],
        "forbidden_bypass": ["registry.npmjs.org"],
        "endpoints": [
            {"name": "npm 官方源", "url": "https://registry.npmjs.org/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "jetbrains",
        "name": "JetBrains IDE",
        "category": "开发工具",
        "aliases": ["jetbrains", "jetbrains toolbox", "intellij", "intellij idea", "webstorm", "goland", "clion", "rider"],
        "description": "账号授权与插件市场连通性测试。",
        "required_bypass": ["*.jetbrains.com.cn"],
        "forbidden_bypass": ["account.jetbrains.com", "plugins.jetbrains.com"],
        "endpoints": [
            {"name": "JetBrains 账号与授权", "url": "https://account.jetbrains.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "postman_apifox",
        "name": "Postman / Apifox",
        "category": "开发工具",
        "aliases": ["postman", "apifox", "insomnia"],
        "description": "API 调试工具云同步接口连通性检查。",
        "required_bypass": ["apifox.com", "*.apifox.com"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "Postman 登录与同步", "url": "https://identity.getpostman.com/", "expected_route": "any"},
        ],
    },
    {
        "catalog_id": "lmstudio_hf",
        "name": "LM Studio / Hugging Face",
        "category": "AI 工具",
        "aliases": ["lm studio", "lmstudio", "huggingface", "hugging face"],
        "description": "模型权重与元数据拉取需走海外代理或镜像源。",
        "required_bypass": [],
        "forbidden_bypass": ["huggingface.co", "*.hf.co"],
        "endpoints": [
            {"name": "Hugging Face", "url": "https://huggingface.co/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "notion",
        "name": "Notion",
        "category": "海外效率",
        "aliases": ["notion"],
        "description": "Notion 桌面端同步与网页端访问，建议走代理降低断连与加载卡顿。",
        "required_bypass": [],
        "forbidden_bypass": ["www.notion.so", "notion.so", "*.notion.so"],
        "endpoints": [
            {"name": "Notion 主站", "url": "https://www.notion.so/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "figma",
        "name": "Figma",
        "category": "海外效率",
        "aliases": ["figma"],
        "description": "Figma 设计画布与团队协作同步需稳定走代理。",
        "required_bypass": [],
        "forbidden_bypass": ["www.figma.com", "*.figma.com"],
        "endpoints": [
            {"name": "Figma 官网", "url": "https://www.figma.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "obsidian",
        "name": "Obsidian",
        "category": "海外效率",
        "aliases": ["obsidian"],
        "description": "Obsidian 官方插件市场与 Sync 同步需访问海外端点。",
        "required_bypass": [],
        "forbidden_bypass": ["obsidian.md", "api.obsidian.md"],
        "endpoints": [
            {"name": "Obsidian 官网与插件源", "url": "https://obsidian.md/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "slack",
        "name": "Slack",
        "category": "海外效率",
        "aliases": ["slack"],
        "description": "Slack 团队消息与工作区连接需走海外代理。",
        "required_bypass": [],
        "forbidden_bypass": ["slack.com", "*.slack.com"],
        "endpoints": [
            {"name": "Slack 主站", "url": "https://slack.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "zoom",
        "name": "Zoom",
        "category": "海外效率",
        "aliases": ["zoom", "zoom workplace"],
        "description": "Zoom 登录与国际会议连通检查（国内节点允许直连）。",
        "required_bypass": ["*.zoom.com.cn"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "Zoom 主站", "url": "https://zoom.us/", "expected_route": "any"},
        ],
    },
    {
        "catalog_id": "chrome_google",
        "name": "Google Chrome / Google 服务",
        "category": "海外常用",
        "aliases": ["chrome", "google chrome", "google", "google drive", "gmail"],
        "description": "Google 搜索、账号同步及浏览器扩展商店需走代理。",
        "required_bypass": [],
        "forbidden_bypass": ["www.google.com", "accounts.google.com"],
        "endpoints": [
            {"name": "Google 主站", "url": "https://www.google.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "discord",
        "name": "Discord",
        "category": "游戏与社交",
        "aliases": ["discord"],
        "description": "Discord 文字/语音频道需走代理，语音丢包时建议检查 TUN 模式。",
        "required_bypass": [],
        "forbidden_bypass": ["discord.com", "*.discord.com", "gateway.discord.gg"],
        "endpoints": [
            {"name": "Discord 主站", "url": "https://discord.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "telegram",
        "name": "Telegram",
        "category": "游戏与社交",
        "aliases": ["telegram", "telegram desktop", "tg"],
        "description": "Telegram 桌面端或网页端需走代理或配置软件内置 SOCKS5/HTTP 代理。",
        "required_bypass": [],
        "forbidden_bypass": ["telegram.org", "*.telegram.org", "t.me"],
        "endpoints": [
            {"name": "Telegram Web", "url": "https://web.telegram.org/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "spotify",
        "name": "Spotify",
        "category": "海外常用",
        "aliases": ["spotify"],
        "description": "Spotify 客户端登录与流媒体接口需走对应地区代理。",
        "required_bypass": [],
        "forbidden_bypass": ["open.spotify.com", "*.spotify.com"],
        "endpoints": [
            {"name": "Spotify Web", "url": "https://open.spotify.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "youtube",
        "name": "YouTube",
        "category": "海外常用",
        "aliases": ["youtube", "yt"],
        "description": "验证代理节点大带宽流媒体播放与 DNS 解析表现。",
        "required_bypass": [],
        "forbidden_bypass": ["www.youtube.com", "*.youtube.com"],
        "endpoints": [
            {"name": "YouTube 主站", "url": "https://www.youtube.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "x_reddit",
        "name": "X (Twitter) / Reddit",
        "category": "海外常用",
        "aliases": ["twitter", "x", "reddit"],
        "description": "常见海外资讯社区访问连通检查。",
        "required_bypass": [],
        "forbidden_bypass": ["x.com", "twitter.com", "www.reddit.com"],
        "endpoints": [
            {"name": "X 主站", "url": "https://x.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "epic_games",
        "name": "Epic Games Launcher",
        "category": "游戏平台",
        "aliases": ["epic", "epic games", "epic games launcher"],
        "description": "Epic 商店登录与领游戏入口建议走代理提升稳定性。",
        "required_bypass": [],
        "forbidden_bypass": ["store.epicgames.com"],
        "endpoints": [
            {"name": "Epic Games 商店", "url": "https://store.epicgames.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "battlenet",
        "name": "Battle.net (暴雪战网)",
        "category": "游戏平台",
        "aliases": ["battle.net", "battlenet", "战网", "暴雪战网", "blizzard"],
        "description": "区分国服战网（直连）与国际服商店入口（代理）。",
        "required_bypass": ["cn.battle.net", "battlenet.com.cn"],
        "forbidden_bypass": ["us.shop.battle.net"],
        "endpoints": [
            {"name": "Battle.net 国际商店", "url": "https://us.shop.battle.net/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "riot",
        "name": "Riot Client (拳头客户端)",
        "category": "游戏平台",
        "aliases": ["riot", "riot client", "valorant", "league of legends"],
        "description": "国际服拳头账号登录与校验服务需走代理。",
        "required_bypass": [],
        "forbidden_bypass": ["auth.riotgames.com"],
        "endpoints": [
            {"name": "Riot 登录认证", "url": "https://auth.riotgames.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "minecraft",
        "name": "Minecraft Launcher",
        "category": "游戏平台",
        "aliases": ["minecraft", "minecraft launcher", "mc"],
        "description": "正版微软账号认证与 Minecraft 会话接口连通检查。",
        "required_bypass": [],
        "forbidden_bypass": ["api.minecraftservices.com", "login.live.com"],
        "endpoints": [
            {"name": "Minecraft Services", "url": "https://api.minecraftservices.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "wechat",
        "name": "微信 / 企业微信",
        "category": "国内直连基准",
        "aliases": ["wechat", "weixin", "微信", "企业微信", "wecom"],
        "description": "国内常用通信软件应保持直连，避免被全局代理误绕远路导致收发缓慢。",
        "required_bypass": ["*.qq.com", "*.weixin.qq.com", "work.weixin.qq.com"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "微信官网", "url": "https://weixin.qq.com/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "qq",
        "name": "QQ / TIM",
        "category": "国内直连基准",
        "aliases": ["qq", "tim", "tencent qq"],
        "description": "国内社交客户端应走直连白名单。",
        "required_bypass": ["*.qq.com", "*.gtimg.cn"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "QQ 官网", "url": "https://im.qq.com/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "bilibili",
        "name": "哔哩哔哩 (B站)",
        "category": "国内直连基准",
        "aliases": ["bilibili", "b站", "哔哩哔哩"],
        "description": "国内视频与弹幕服务应保持直连，避免浪费海外代理流量。",
        "required_bypass": ["*.bilibili.com", "*.hdslb.com"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "B站主页", "url": "https://www.bilibili.com/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "feishu_dingtalk",
        "name": "飞书 / 钉钉",
        "category": "国内直连基准",
        "aliases": ["feishu", "lark", "飞书", "dingtalk", "钉钉"],
        "description": "国内协同办公软件应保持直连以保证低延迟会议与消息传输。",
        "required_bypass": ["*.feishu.cn", "*.dingtalk.com"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "飞书官网", "url": "https://www.feishu.cn/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "visual_studio",
        "name": "Visual Studio (IDE / NuGet)",
        "category": "开发工具",
        "aliases": ["visual studio", "vs2022", "visualstudio"],
        "description": "Microsoft Visual Studio 安装更新、扩展市场与 NuGet 包源连通校验。",
        "required_bypass": [],
        "forbidden_bypass": ["marketplace.visualstudio.com", "api.nuget.org"],
        "endpoints": [
            {"name": "Visual Studio 市场", "url": "https://marketplace.visualstudio.com/", "expected_route": "proxy"},
            {"name": "NuGet 官方源", "url": "https://api.nuget.org/v3/index.json", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "android_studio",
        "name": "Android Studio / Gradle",
        "category": "开发工具",
        "aliases": ["android studio", "gradle", "android"],
        "description": "Android SDK 依赖（dl.google.com）与 Gradle 下载通常需要代理加速。",
        "required_bypass": [],
        "forbidden_bypass": ["dl.google.com", "services.gradle.org"],
        "endpoints": [
            {"name": "Android SDK / Google", "url": "https://dl.google.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "ubisoft_connect",
        "name": "Ubisoft Connect (育碧)",
        "category": "游戏平台",
        "aliases": ["ubisoft", "ubisoft connect", "uplay", "育碧"],
        "description": "育碧登录认证与游戏商店通常需走代理避免无限转圈或连接中断。",
        "required_bypass": [],
        "forbidden_bypass": ["connect.ubisoft.com"],
        "endpoints": [
            {"name": "Ubisoft Connect", "url": "https://connect.ubisoft.com/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "proton",
        "name": "Proton VPN / Drive / Mail",
        "category": "海外效率",
        "aliases": ["proton", "proton vpn", "protonvpn", "proton drive", "proton mail"],
        "description": "Proton 账户登录、云盘与客户端接口连通性测试。",
        "required_bypass": [],
        "forbidden_bypass": ["proton.me", "*.proton.me"],
        "endpoints": [
            {"name": "Proton 官网", "url": "https://proton.me/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "microsoft_edge",
        "name": "Microsoft Edge",
        "category": "国内直连基准",
        "aliases": ["microsoft edge", "edge", "msedge"],
        "description": "Edge 更新与扩展商店连通测试。",
        "required_bypass": [],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "Edge 扩展商店", "url": "https://microsoftedge.microsoft.com/", "expected_route": "any"},
        ],
    },
    {
        "catalog_id": "wegame",
        "name": "WeGame",
        "category": "游戏平台",
        "aliases": ["wegame", "tgp", "腾讯游戏"],
        "description": "国内腾讯 WeGame 平台建议直连，防止被代理绕远引起游戏更新慢或掉线。",
        "required_bypass": ["*.wegame.com.cn", "*.qq.com"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "WeGame 官网", "url": "https://www.wegame.com.cn/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "netease_music",
        "name": "网易云音乐",
        "category": "国内直连基准",
        "aliases": ["网易云音乐", "cloudmusic", "netease music"],
        "description": "国内音视频软件应保持直连，避免误走海外代理触发版权地区限制。",
        "required_bypass": ["*.music.163.com", "music.163.com", "*.126.net"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "网易云音乐", "url": "https://music.163.com/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "kimi_ai",
        "name": "Kimi 智能助手",
        "category": "国内直连基准",
        "aliases": ["kimi", "moonshot", "月之暗面"],
        "description": "国内 AI 助手直连访问更快且省去多余代理中转。",
        "required_bypass": ["kimi.moonshot.cn", "*.moonshot.cn"],
        "forbidden_bypass": [],
        "endpoints": [
            {"name": "Kimi 官网", "url": "https://kimi.moonshot.cn/", "expected_route": "direct"},
        ],
    },
    {
        "catalog_id": "n8n",
        "name": "n8n 工作流",
        "category": "AI 工具",
        "aliases": ["n8n", "n8n desktop", "n8n.io"],
        "description": "n8n 官方文档与云端节点包接口通常需要走代理访问。",
        "required_bypass": [],
        "forbidden_bypass": ["n8n.io", "*.n8n.io"],
        "endpoints": [
            {"name": "n8n 官网", "url": "https://n8n.io/", "expected_route": "proxy"},
        ],
    },
    {
        "catalog_id": "steam_client",
        "name": "Steam",
        "category": "游戏平台",
        "aliases": ["steam", "steam client", "steam客户端"],
        "description": "Steam 登录与核心 API 建议直连，商店与社区需走代理。",
        "required_bypass": ["api.steampowered.com", "steamcontent.com", "*.steamcontent.com"],
        "forbidden_bypass": ["store.steampowered.com", "steamcommunity.com"],
        "endpoints": [
            {"name": "Steam 核心 API", "url": "https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/", "expected_route": "direct"},
            {"name": "Steam 商店主页", "url": "https://store.steampowered.com/", "expected_route": "proxy"},
        ],
    },
]

_EXT_RE = re.compile(r"\.(?:lnk|exe|url|appref-ms|desktop|bat|cmd|msi)$", re.IGNORECASE)
_SHORTCUT_SUFFIX_RE = re.compile(
    r"(?:\s*[-–—]\s*(?:快捷方式|shortcut|副本)|\s+shortcut|\s*\(\d+\)|\s*\[\d+\])+$",
    re.IGNORECASE,
)


def sanitize_dropped_filename(raw_name: str) -> str:
    """只提取纯文件名并剥离任何潜在盘符/用户路径与快捷方式后缀。"""
    text = str(raw_name or "").strip().rstrip("/\\")
    if not text:
        return ""
    # 即便调用方误传了完整路径，也立刻只保留最后一段文件名，绝不保留目录前缀
    text = ntpath.basename(posixpath.basename(text)).strip()
    # 交替剥离扩展名与快捷方式后缀（兼容 "Steam.exe - 快捷方式 (2).lnk"）
    for _ in range(4):
        prev = text
        text = _EXT_RE.sub("", text).strip()
        text = _SHORTCUT_SUFFIX_RE.sub("", text).strip()
        if text == prev:
            break
    return text[:80]


def _normalize_key(text: str) -> str:
    return re.sub(r"[\s._-]+", "", text.lower())


def _has_cjk(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in text)


def _guess_category(clean_name: str) -> str:
    low = clean_name.lower()
    if any(k in low for k in ("claude", "cursor", "gemini", "gpt", "copilot", "ai", "agent", "llm")):
        return "AI 工具"
    if any(k in low for k in ("git", "code", "studio", "docker", "python", "node", "jdk", "dev", "terminal", "wsl", "jetbrains", "cargo", "conda", "pip", "npm", "maven")):
        return "开发工具"
    if any(k in low for k in ("steam", "epic", "game", "launcher", "战网", "游戏", "valorant", "riot", "xbox", "ubisoft")):
        return "游戏平台"
    if any(k in low for k in ("微信", "wechat", "qq", "bilibili", "b站", "飞书", "钉钉")):
        return "国内直连基准"
    return "自定义"


_GENERIC_REVERSE_WORDS = {
    "drive", "mail", "desk", "web", "box", "net", "pro", "app", "hub",
    "cloud", "studio", "client", "desktop", "launcher", "music", "code",
    "browser", "game", "games", "chat", "ai", "work", "office", "live",
}


_TOKEN_SPLIT_RE = re.compile(r"[\s._\-/()（）]+")


def _build_catalog_alias_index() -> list[tuple[dict[str, Any], list[tuple[str, str, bool, bool, Optional[re.Pattern[str]]]]]]:
    idx = []
    for item in APP_RECOGNITION_CATALOG:
        entries = []
        for alias in item["aliases"]:
            a_low = alias.lower()
            a_norm = _normalize_key(alias)
            if not a_norm:
                continue
            is_cjk = _has_cjk(a_norm)
            is_short_ascii = (not is_cjk) and len(a_norm) <= 4 and a_norm.isascii()
            word_re = re.compile(rf"(?<![a-z0-9]){re.escape(a_low)}(?![a-z0-9])") if is_short_ascii else None
            entries.append((a_low, a_norm, is_cjk, is_short_ascii, word_re))
        idx.append((item, entries))
    return idx


def _resolve_extra_catalog_path() -> Path:
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    cand = bundle_root / "catalog" / "app_catalog_extra.json"
    return cand if cand.exists() else Path(__file__).resolve().parent / "catalog" / "app_catalog_extra.json"


def _load_extra_catalog(extra_path: Path | None = None) -> None:
    path = extra_path or _resolve_extra_catalog_path()
    if not path.exists():
        return
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(payload, dict):
        return
    by_id = {item["catalog_id"]: item for item in APP_RECOGNITION_CATALOG if "catalog_id" in item}
    alias_ext = payload.get("alias_extensions")
    if isinstance(alias_ext, dict):
        for cid, extra_aliases in alias_ext.items():
            target = by_id.get(cid)
            if target is None or not isinstance(extra_aliases, list):
                continue
            existing = {str(a).strip().lower() for a in target.get("aliases", [])}
            for raw_a in extra_aliases:
                alias = str(raw_a).strip()
                if alias and alias.lower() not in existing:
                    target["aliases"].append(alias)
                    existing.add(alias.lower())
    extra_apps = payload.get("extra_apps")
    if isinstance(extra_apps, list):
        for entry in extra_apps:
            if not isinstance(entry, dict):
                continue
            cid = str(entry.get("catalog_id") or "").strip()
            if not cid or cid in by_id or not entry.get("aliases") or not entry.get("endpoints"):
                continue
            APP_RECOGNITION_CATALOG.append(entry)
            by_id[cid] = entry


_load_extra_catalog()
_CATALOG_ALIAS_INDEX = _build_catalog_alias_index()


def recognize_app_by_name(raw_name: str, limit: int = 3) -> dict[str, Any]:
    """根据纯文件名/软件别名匹配精选规则模板（预构建别名索引）；未命中时不杜撰假网址。"""
    clean_name = sanitize_dropped_filename(raw_name)
    if not clean_name:
        raise ValueError("请输入软件名称或拖入桌面快捷方式图标")

    norm_query = _normalize_key(clean_name)
    low_query = clean_name.lower()
    query_has_cjk = _has_cjk(norm_query)
    tokens = {t for t in _TOKEN_SPLIT_RE.split(low_query) if t}

    scored: list[tuple[int, dict[str, Any]]] = []
    for item, alias_entries in _CATALOG_ALIAS_INDEX:
        best_score = 0
        for alias_low, alias_norm, alias_is_cjk, is_short_ascii, word_re in alias_entries:
            if norm_query == alias_norm or low_query == alias_low:
                best_score = max(best_score, 100)
            elif alias_is_cjk and len(alias_norm) >= 2:
                # 中文短词（如 微信/钉钉/飞书/战网/育碧/b站）无空格分词，允许直接子串命中
                if alias_norm in norm_query:
                    best_score = max(best_score, 88 if len(alias_norm) == 2 else 82 + min(len(alias_norm), 12))
                elif len(norm_query) >= 2 and query_has_cjk and norm_query in alias_norm:
                    best_score = max(best_score, 70 + min(len(norm_query), 10))
            elif is_short_ascii:
                # 英文短别名（<=4 字符，如 x/tg/qq/git/code/edge/pip/node/riot/epic）须整词命中，避免误伤 Logitech/Ledger/Xcode
                if alias_low in tokens or (word_re is not None and word_re.search(low_query)):
                    best_score = max(best_score, 90 if len(alias_norm) <= 2 else 84)
            elif alias_norm in norm_query:
                best_score = max(best_score, 75 + min(len(alias_norm), 15))
            elif (
                len(norm_query) >= 4
                and norm_query not in _GENERIC_REVERSE_WORDS
                and norm_query in alias_norm
            ):
                best_score = max(best_score, 60 + min(len(norm_query), 15))
        if best_score > 0:
            scored.append((best_score, item))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
    top_matches = []
    for score, item in scored[: max(1, min(int(limit), 5))]:
        top_matches.append(
            {
                "catalog_id": item["catalog_id"],
                "name": item["name"],
                "category": item["category"],
                "description": item["description"],
                "required_bypass": list(item["required_bypass"]),
                "forbidden_bypass": list(item["forbidden_bypass"]),
                "endpoints": [dict(ep) for ep in item["endpoints"]],
                "confidence": "exact" if score >= 90 else "partial",
            }
        )

    matched = len(top_matches) > 0
    confidence = top_matches[0]["confidence"] if matched else "none"
    guessed_cat = _guess_category(clean_name)

    return {
        "query": clean_name,
        "matched": matched,
        "match_confidence": confidence,
        "matches": top_matches,
        "fallback_draft": {
            "name": clean_name,
            "category": guessed_cat,
            "expected_route": "direct" if guessed_cat == "国内直连基准" else "proxy",
            "note": (
                "未命中内置精选规则库（本工具不强行猜测未知软件域名），"
                "已为你自动填入规范名称与推测分类，请补充 1 个要探测的官网或接口网址后保存。"
            ),
        },
    }


_URL_IN_TEXT_RE = re.compile(
    r"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d{1,5})?(?:/[^\s\"'<>)\]]*)?",
    re.IGNORECASE,
)
_HOST_IN_TEXT_RE = re.compile(
    r"(?<![@/.\w-])([a-zA-Z0-9-]{1,63}(?:\.[a-zA-Z0-9-]{1,63})+)(?::\d{1,5})?(?![.\w-])"
)
_IGNORED_FILE_TLDS = {
    "exe", "lnk", "dll", "sys", "bat", "cmd", "ps1", "py", "js", "ts", "tsx", "jsx",
    "css", "html", "json", "yaml", "yml", "toml", "txt", "log", "md", "png", "jpg",
    "jpeg", "webp", "zip", "gz", "tar", "pdf", "db", "msi", "desktop", "url", "pac",
    "cpp", "java", "ini", "conf", "pem", "crt", "key",
    "local", "lan", "localhost", "internal", "home", "arpa",
}
_IGNORED_CODE_PREFIXES = {
    "httpx", "http", "urllib", "urllib3", "requests", "socket", "ssl", "asyncio",
    "os", "sys", "pathlib", "sqlite3", "json", "re", "threading", "subprocess",
    "system", "windows", "microsoft", "java", "javax", "kotlin", "node", "error",
}
_IGNORED_CODE_SUFFIXES = {
    "error", "exception", "timeout", "warning", "gaierror", "request", "response",
    "client", "server", "path", "join", "split", "encode", "decode", "status",
}
_IGNORED_HOSTS = {"localhost", "example.com", "example.org"}


def _is_valid_public_domain(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or "." not in h or h in _IGNORED_HOSTS:
        return False
    try:
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        pass
    parts = h.split(".")
    tld = parts[-1]
    if tld in _IGNORED_FILE_TLDS or tld.isdigit() or len(tld) < 2 or len(tld) > 24:
        return False
    if len(parts) == 2 and (
        parts[0] in _IGNORED_CODE_PREFIXES
        or tld in _IGNORED_CODE_SUFFIXES
        or any(tld.endswith(sfx) for sfx in ("error", "exception", "timeout", "warning"))
    ):
        return False
    return True


def extract_urls_from_text(raw_text: str, limit: int = 12) -> dict[str, Any]:
    """从代理连接日志、报错原文或网页复制片段中提取干净的可测网址与直连域名候选（上限 64KB 防超大文本卡顿）。"""
    text = str(raw_text or "").strip()[:65536]
    if not text:
        raise ValueError("请先粘贴代理连接日志、报错原文或包含域名的片段")

    by_host: dict[str, dict[str, str]] = {}

    for m in _URL_IN_TEXT_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;:)]}'\"")
        try:
            parsed = urlparse(raw_url)
            port = parsed.port
        except ValueError:
            continue
        host = (parsed.hostname or "").lower().rstrip(".")
        if not _is_valid_public_domain(host):
            continue
        clean_url = f"{parsed.scheme.lower()}://{host}"
        if port is not None:
            if not (1 <= port <= 65535):
                continue
            clean_url += f":{port}"
        path_part = parsed.path if parsed.path and parsed.path != "/" else "/"
        clean_url += path_part
        if host not in by_host:
            by_host[host] = {"host": host, "url": clean_url}

    for m in _HOST_IN_TEXT_RE.finditer(text):
        host = m.group(1).lower().strip(".")
        if not _is_valid_public_domain(host):
            continue
        if host not in by_host:
            by_host[host] = {"host": host, "url": f"https://{host}/"}

    def _priority(item: dict[str, str]) -> tuple[int, str]:
        h = item["host"]
        if any(h.startswith(p) for p in ("api.", "api2.", "auth.", "login.", "accounts.", "store.")):
            return (0, h)
        if any(h.startswith(p) for p in ("cdn.", "static.", "img.", "assets.", "res.", "dl.")):
            return (2, h)
        return (1, h)

    ranked = sorted(by_host.values(), key=_priority)[: max(1, min(int(limit), 20))]
    candidates: list[dict[str, str]] = []
    bypass_hosts: list[str] = []
    for item in ranked:
        h = item["host"]
        is_cdn_or_cn = (
            h.endswith(".cn")
            or any(h.startswith(p) for p in ("cdn.", "static.", "img.", "assets.", "mirrors.", "pypi.tuna."))
        )
        role = "bypass" if is_cdn_or_cn else "main"
        if is_cdn_or_cn:
            bypass_hosts.append(h)
        candidates.append({"host": h, "url": item["url"], "suggested_role": role})

    return {
        "ok": True,
        "count": len(candidates),
        "candidates": candidates,
        "bypass_suggestion": ", ".join(bypass_hosts[:6]),
    }
