<p align="center">
  <img src="./static/netcompass-logo.png" width="96" height="96" alt="NetCompass · 网罗盘 Logo" />
</p>

<h1 align="center">NetCompass · 网罗盘 v0.3.0</h1>
<p align="center"><strong>Windows 代理与多应用智能网络诊断修复台 · Clash / Mihomo / sing-box 生态原生联动驾驶舱</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-0.3.0-1b6b42?style=flat-square" alt="Version 0.3.0" />
  <img src="https://img.shields.io/badge/Clash%20%2F%20Mihomo-Named%20Pipe%20%2B%20Embed-0e7490?style=flat-square" alt="Clash Mihomo Native Bridge" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/CSP-script--src%20'self'-2b7a78?style=flat-square" alt="Strict CSP" />
  <img src="https://img.shields.io/badge/MCP-11%20Read--Only%20Tools-6f42c1?style=flat-square" alt="Read-Only MCP" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

一款面向 Windows 玩家与开发者的**默认只读、隐私优先、零商业绑定**的六层网络诊断、Clash/Mihomo 内核驾驶舱与安全修复工作台。仅监听本机回环 `127.0.0.1`，支持**免 Fork 原生嵌入 Clash Verge Rev / Clash Party (Mihomo Party) / FlClash / Clash Nyanpasu**，并提供双主题 Web 控制台、`/embed` 嵌入视图、本机活规则源（`/providers/*`）、CLI 命令行、只读 MCP Server 与纯 Win32 系统托盘哨兵。

[English Documentation (README_EN.md)](./README_EN.md) · [Clash 客户端联动指南 (integrations/README.md)](./integrations/README.md) · [更新日志 (CHANGELOG.md)](./CHANGELOG.md) · [安全策略 (SECURITY.md)](./SECURITY.md) · [下载绿色单文件版 (Releases)](https://github.com/zaj-zaj0823/NetCompass/releases)

---

## 正在遇到这些报错？3 秒定位并一键安全修复

> **无需自己懂代理原理**：直接把**报错原文**粘贴到首页输入框，或按 `Ctrl+V` 贴一张**报错截图**，NetCompass 会自动结合本机 6 层实测锁定真凶；发群求助可一键生成**自动脱敏的 PNG 战绩海报 / 微信 QQ 求助卡 / GitHub Issue 摘要**。

| 你搜索的报错 / 典型症状 | 常见背后真凶 | NetCompass 一键解决方式 |
| --- | --- | --- |
| **`ERR_PROXY_CONNECTION_FAILED`** / **`ERR_TUNNEL_CONNECTION_FAILED`** / 关掉 Clash·FlClash·v2rayN 后电脑全断网 | 孤儿系统代理开关（`ProxyEnable=1` 指向死端口）、失效 PAC 脚本、或关闭 TUN 后残留 `198.18.x.x` Fake-IP DNS | 自动识别孤儿代理/死 PAC/Fake-IP，改前自动备份，**一键安全清理 + 免管理员刷新 DNS** |
| **Steam 商店黑屏 / 错误代码 `-118` / `-105` / `-102`** / `api.steampowered.com` 超时 / 国内直连与下载慢 | 系统代理端口错配、绕过白名单误伤商店域名、或某接口直连受阻却走了直连 | 实测表格行内 **「⚡ 改走代理 / ⇄ 改走直连」** 一键切换；支持主流客户端（FlClash / CuteCloud / Clash Verge / Mihomo Party / v2rayN）**一键安全写入白名单 + 逐字节回滚** |
| **Git `Recv failure: Connection was reset (10054)`** / **`OpenSSL SSL_connect`** / pip **`ProxyError`** / npm **`ETIMEDOUT`** / **`CERTIFICATE_VERIFY_FAILED`** | 浏览器能上网，但命令行环境变量（`HTTP_PROXY`）、全局 `.gitconfig` / `.npmrc` 残留死端口，或失效 `SSL_CERT_FILE` 证书变量 | Layer 2–3 自动全扫并精准清理死端口/失效证书变量，一键生成多终端配置与**单进程沙盒 `.bat`** |
| **Cursor / Claude Code / Codex / Gemini / OpenAI 报 `APIConnectionError` / `ConnectTimeout` / `407`** | 系统代理端口指向死端口、客户端切在 Global/Direct 模式、或本机多端口冲突 | 顶部卡片 **「⇄ 切换端口」** 自动发现存活代理端口（区分 HTTP/SOCKS5）一键切换；提供**只读 MCP (`--mcp`)** 让 AI 助手直接自查本机网络 |

---

## 为什么需要 NetCompass？（3 秒痛点对比）

| 常见抓狂场景 | 传统手动折腾（30 分钟起） | NetCompass（3 秒定位 + 安全自愈） |
| --- | --- | --- |
| **关掉梯子后电脑突然全断网** | 满世界找代理开关/PAC 脚本/DNS 缓存，怕误删配置 | 一键体检秒判孤儿代理/死 PAC/Fake-IP 残留，改前自动备份、一键安全清理 |
| **系统代理指着死端口，实际客户端开在别的端口** | 翻客户端设置盲猜 `7890 / 7897 / 10808 / 2080` | 自动发现本机存活代理端口（区分 HTTP/SOCKS5），首页**一键改指存活端口** |
| **浏览器能上网，Git / pip / Cursor / Claude 报错 `10054`** | 逐个排查环境变量、`.gitconfig`、`.npmrc`、CA 证书变量 | Layer 2~3 自动全扫并精准清理死端口，生成多终端命令与单进程沙盒 `.bat` |
| **Steam 商店黑屏 / 国内网站绕远路下载慢** | 不同代理软件菜单名五花八门，抄 YAML 还把订阅规则覆盖没了 | 自动识别 6 类客户端：**支持主流客户端一键安全写入直连白名单（含 Diff 预览、骨架逐字节校验与自动备份回滚）**，未知客户端提供中英菜单向导 + 截图问 AI |
| **想发群/小红书求助或晒网速，但怕泄露 IP 与账号** | 手动打码半天还说不清哪一层坏了 | **📸 一键生成高清脱敏战绩海报 PNG**（支持直接 `Ctrl+V` 贴图）+ 微信求助卡 |

---

## 界面预览（宣纸水墨 · 玄墨夜色 · 内核驾驶舱 · 客户端内嵌模式）

| 宣纸水墨（默认浅色） | 玄墨夜色（深色磨砂） |
| :---: | :---: |
| ![宣纸水墨主题预览](./docs/screenshots/preview-ink.png) | ![玄墨夜色主题预览](./docs/screenshots/preview-dark.png) |

| 第 5 页签：Clash / Mihomo 内核联动与离线订阅体检 | 客户端内嵌视图 `/embed?theme=dark`（无侧栏自适应） |
| :---: | :---: |
| ![内核联动驾驶舱预览](./docs/screenshots/preview-kernel-cockpit.png) | ![客户端内嵌视图预览](./docs/screenshots/preview-embed-dark.png) |

---

## 六层诊断与因果收敛架构

不内置任何代理内核、不要求 UAC 管理员提权、不扫描个人目录，从物理网卡到端到端应用逐层定位根因：

```mermaid
flowchart LR
  L0["Layer 0\n物理网卡/网关/IPv6"] --> L1["Layer 1\nWinINet/PAC/WPAD/白名单"]
  L1 --> L2["Layer 2\nWinHTTP/DNS/Hosts/CA"]
  L2 --> L3["Layer 3\nEnv/Git·npm死代理"]
  L3 --> L4["Layer 4\n端口自动发现/TUN/Mihomo态"]
  L4 --> L5["Layer 5\n多应用TTFB双通道实测"]
  L5 --> CE["有向因果引擎 + 0~100健康分"]
```

1. **Layer 0 · 物理网卡与网关层**：检查活动物理网卡、IPv4/IPv6 默认网关与系统 DNS，识别双默认网关跳变（`MULTI_GATEWAY_CONFLICT`）与 IPv6 黑洞超时（`IPV6_BLACKHOLE_RISK`）。
2. **Layer 1 · WinINet 系统代理与直连白名单层**：检查 `WinINet` 孤儿开关、死 PAC 脚本、WPAD 自动检测（`WPAD_AUTO_DETECT_ON`），支持无 `eval` 静态 PAC 路由估算、只读预览完整 `ProxyOverride` 标签及自定义企业/校园网直连白名单追加。
3. **Layer 2 · WinHTTP / DNS / Hosts / TLS 证书 / 防火墙与 UWP 层**：检查后台 `WinHTTP` 服务代理、残留 `198.18.x.x` Fake-IP 缓存（`STALE_FAKE_IP_DNS`，免管理员一键 `ipconfig /flushdns`）、Hosts 映射冲突、企业根证书与 `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` 环境变量冲突（`CA_ENV_CONFLICT`），以及非管理员只读检查 Windows 防火墙状态与 UWP / Microsoft Store 回环豁免。
4. **Layer 3 · 命令行环境变量与开发工具链审计层**：全面只读审计 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 及 `uv`、`pip`、`conda`、`cargo`、`go`、`npm`、`yarn`、`pnpm`、`Gradle`、`Maven`、`Docker` 配置中的死代理、镜像冲突与失效证书路径，一键生成 PowerShell 7 / Git Bash / WSL2 / VS Code / JetBrains / Docker Desktop 只读配置模板与沙盒 `.bat`。
5. **Layer 4 · 代理端口自动发现、TUN/VPN 冲突与客户端运行态层**：并发扫描本机常见代理端口，识别多 VPN（WireGuard / Tailscale / ZeroTier / OpenVPN / AnyConnect / EasyConnect）与代理 TUN 边界冲突、系统代理端口错配（`PROXY_PORT_MISMATCH`）、`WattToolkit / Steam++` 双劫持及 Clash / Mihomo 内存运行态；支持有界限时 UDP / QUIC 与 PMTU 黑洞只读探针。
6. **Layer 5 · 多场景配置包与多应用端到端实测层**：内置 **5 套场景配置包**（`generic_dev`、`steam_pubg`、`campus_edu`、`ai_coding_ide`、`overseas_gaming`）与扩展应用目录（Steam / Xbox / Riot / Ubisoft / EA / Battle.net / JetBrains / Cursor / Docker / HuggingFace 等），采用 TTFB + 重试稳定性分级与**加权多根因并发收敛引擎**。

---

## Clash / Mihomo 生态零 Fork 原生联动（第 5 页签 · v0.2.x）

不魔改任何客户端源码、不绑定任何商业机场，全部基于 `127.0.0.1` 回环与 Win32 原生通道打通 **Clash Verge Rev (140k+ ★)**、**Clash Party / Mihomo Party (27k+ ★)**、**FlClash / CuteCloud (55k+ ★)**、**Clash Nyanpasu** 与 **Mihomo Core**：

1. **Win32 命名管道 + 本机 HTTP 内核驾驶舱（`kernel_bridge.py`）**：
   - 自动发现 `\\.\pipe\verge-mihomo`、`\\.\pipe\MihomoParty*`、`\\.\pipe\ClashParty*`、`\\.\pipe\FlClash*`、`\\.\pipe\clash-nyanpasu*` 等命名管道与本机控制端口（即便客户端默认未暴露 TCP 端口也可直连）。
   - 支持**策略组并发测速与一键切最优节点**（含回读校验）、**`Rule / Global / Direct` 运行模式一键切换**、**实时 `/connections` + `/rules` 规则命中透视（含 `198.18.x.x` Fake-IP 标记）**，且支持从首页实测表任意域名点击 **「🔍 查规则命中」** 一键跨页溯源。Secret 严禁回显或落盘。
2. **`/embed` 客户端内嵌面板 + 本机活规则源 `/providers/*`**：
   - 开放专用于客户端内嵌的紧凑页面 `http://127.0.0.1:8766/embed?theme=dark`（仅允许 `127.0.0.1` / `localhost` / `tauri://localhost` / Windows Tauri v2 `http(s)://tauri.localhost` 嵌入，主页 `/` 仍严格保持 `X-Frame-Options: DENY`），右键系统托盘即可一键复制内嵌地址、后台快速体检播报健康分或免管理员刷新 DNS。
   - 实时对外吐出与 NetCompass 应用分流同步的 `/providers/direct.yaml`、`/providers/proxy.yaml` 活规则源及智能主策略组识别的动态覆写脚本 `/providers/override.js`（空策略组安全保护）；附带社区独立插件包 [`integrations/netcompass-override.js`](./integrations/netcompass-override.js) 与白名单安全安装器（支持 Dry-Run 预览与覆盖前自动备份/一键还原）。
3. **100% 离线内存配置体检器（Clash YAML + sing-box JSON）**：
   - 支持拖入本地 `.yaml/.yml/.json` 文件或粘贴文本（<=2 MB），纯内存静态排查 Clash/Mihomo（12 类高发雷区）与 `sing-box` JSON（DNS detour 回环、TUN `auto_route` 冲突、缺失 `sniff`、悬空 `detour`/`rule_set`、1.11+ `endpoints` / 1.12+ `domain_resolver`、暴露 `clash_api` 与明文凭据定位），输出健康分与修复建议，**零节点密码/UUID/服务器 IP 回显、绝不联网上传**。
4. **11 工具只读 MCP Server（`--mcp`）**：
   - 覆盖 6 层网络诊断、报错匹配（`explain_network_symptom`）、多客户端补丁与 Shell/IDE 模板生成、进程路由、Clash 内核/规则命中/YAML 审计、`sing-box` JSON 审计（`audit_singbox_config`）、Layer 3 开发工具链审计（`inspect_dev_env_proxies`）与报告前后对比（`diff_diagnostic_reports`）。

---

## 核心智能化亮点

- **0~100 智能网络健康评分仪 + 高清脱敏战绩海报 PNG + 实时 SSE 拓扑**：
  - 实时计算综合评分（`S/A/B/C/D` 级）与 4 维分项得分（系统通道、分流准确、线路质量、开发环境），同步展示本次会话最近 5 次分数轨迹与**修前→修后对比战报**。
  - 新增纯浏览器本地 Canvas 渲染的**「📸 战绩海报 PNG」**，自动脱敏并自适应宣纸/玄墨双主题，一键下载并尝试写入剪贴板，发 QQ 群 / 微信 / 小红书 / 抖音无需手动打码。
  - `/api/diagnostics/stream` SSE `<50ms` 首阶段秒出拓扑，有向因果引擎自动折叠连带下游告警；背景动效采用**原生高刷（60–144Hz）离屏预烘光晕 + 连线分桶合批**，丝滑且低 GPU 占用。
- **零依赖 Win32 原生极速引擎、主动协议握手嗅探与核心算法升级**：
  - 核心本机 13 层探针全面使用 Win32 `ctypes`（`GetAdaptersAddresses` / `GetExtendedTcpTable` 单次 PID 映射 / `CreateToolhelp32Snapshot` / `WinHttpGetDefaultProxyConfiguration`），本地体检仅需 **`~130ms`（提速 46×）**；端口发现采用**零外网 RFC 1928 SOCKS5 + HTTP CONNECT 主动握手嗅探**（精准区分 `Mixed / HTTP / SOCKS5` 与普通 Web 服务并标注进程名）；
  - 集成 Mihomo 风格 `OverrideMatcher` 后缀 Trie + IPv4/IPv6 CIDR 引擎、Tailscale 风格 Captive Portal 校园网认证拦截检测、RFC 8305 Happy Eyeballs 并发多 IP 竞速、RFC 3550 连续差抖动与确定性快败止损。
- **行内一键改走代理/直连 + 顶部卡片一键切换系统代理端口**：
  - 实测表格每一行支持直接点击 **「⚡ 改走代理 / ⇄ 改走直连」**，一键同步预期规则与 Windows `ProxyOverride`（改前自动备份、保留 `<local>`、切完自动复检并出分项战报）。
  - 顶部「浏览器与游戏登录开关」卡片支持 **「⇄ 切换端口」** 弹窗：毫秒级展示本机存活代理端口、支持自定义端口实时探活与 `HTTP / SOCKS5` 协议选择、死端口安全门禁拦截与自动备份回滚。
- **自动发现存活代理端口 + 安全一键改指**：
  - 无需盲猜端口号：当系统代理指着死端口而本机其它端口正在活跃监听时，首页直接弹出**「⚡ 一键改指存活端口」**（改前自动备份，仅允许指向经实时确认存活的回环端口）。
- **结合实时体检的自然语言症状秒查（免 API Key）**：
  - 首页输入框既支持粘贴报错原文（如 `ERR_PROXY_CONNECTION_FAILED`、`APIConnectionError`），也支持直接用大白话描述现象（如“Steam 商店黑屏”“退出梯子后断网”“git 10054”），0.1 秒结合本机最新体检报告精准定位原因并直达修复动作。
- **代理客户端中英双语菜单向导 + 防覆盖安全覆写（Tab 3）**：
  - 自动识别正在运行的客户端（**Clash Verge Rev**、**Mihomo Party**、**FlClash / CuteCloud**、**v2rayN**、**NekoBox / sing-box** 或 **其它/机场专版**），强绑定对应补丁格式（`prepend-rules:` 安全前置覆写、JS 覆写脚本、`sing-box JSON`、`v2rayN JSON`、纯域名 Bypass 列表），防止覆盖原订阅或贴错框。
  - 提供只读「📂 打开本机配置目录」（严格白名单不改文件）、通用关键词反查与「📷 找不到菜单？截图问 AI」兜底闭环。
- **隐私友好拖拽加软件 + 单 URL 预探测 + 可编辑自定义规则（Tab 2）**：
  - 拖入桌面 `.lnk` / `.exe` / `.url` 快捷方式（仅读取纯文件名，绝不扫描硬盘目录），支持日志清洗抽域名、保存前双通道单 URL 预探测（自动推荐直连/代理）、原地编辑（保留多端点）及导入导出规则包（`netcompass-apps.json`）。
- **Dry-Run Diff 预演、快照预览回滚与运行期空库自愈（Tab 3）**：
  - 修复前精确预演注册表/环境变量 Diff，支持 WPAD 自动检测关闭、自定义企业/校园白名单追加、还原前弹窗预览完整 JSON 快照、单进程免全局代理 `.bat`/PowerShell 启动器，以及运行期 SQLite 空库自动自愈。
- **开箱即用的只读 MCP Server（`--mcp`）与智能 BYOK AI 问诊（Tab 4）**：
  - Tab 3 动态生成本机绝对路径的 **Cursor / Antigravity JSON**、**Claude Code CLI** 与 **Codex TOML** 只读 MCP 配置。
  - Tab 4 预置 DeepSeek、OpenAI、SiliconFlow、OpenRouter、本机 Ollama 与自定义接口，支持**一键测试连通性**、**一键拉取可用模型列表**、多轮流式对话、**智能推荐追问胶囊**、报错截图识图与发送前脱敏数据预览。API Key 仅存于浏览器 `sessionStorage`，零落盘。

---

## 快速开始

### 方式 1：绿色免安装单文件版（推荐普通用户，免装 Python）

1. 前往 [**Releases 页面**](https://github.com/zaj-zaj0823/NetCompass/releases/latest)，**只需下载 `NetCompass.exe` 这一个文件**（无需下载 `Source code`），放到任意空文件夹双击即可自动打开浏览器进入工作台并在右下角托盘驻留。
2. **关于 Windows SmartScreen 蓝屏提醒**：本项目为个人免费开源软件，未购买商业 EV 代码签名证书，首次双击从网上下载的 `NetCompass.exe` 时 Windows 可能会提示「Windows 已保护你的电脑」——点击 **「更多信息」→「仍要运行」** 即可。本项目全量代码开源且由 GitHub Actions 自动构建，下载后可对照同页 **`SHA256SUMS.txt`** 核验哈希值（PowerShell 执行 `Get-FileHash NetCompass.exe -Algorithm SHA256`），也可直接按下方方式 2 从源码运行。

### 方式 2：从源码运行（开发者）

#### 环境要求

- Windows 10 / 11
- Python 3.10+，安装轻量依赖：`pip install -r requirements.txt`（`httpx[socks]` 与 `PyYAML`；Windows 系统托盘采用纯 Win32 `ctypes` 实现，无需 `pystray` 或 `Pillow`）

#### 一键启动 Web 工作台

双击目录内的 **`启动NetCompass.bat`**（自动检测 Python 与必需依赖），或在终端运行：

```powershell
pip install -r requirements.txt
python app.py
```

默认打开 `http://127.0.0.1:8766/`（端口被占用时自动顺延空闲端口，支持在网页第 3 页热切换并持久化）。

### 命令行 CLI、报告对比与 MCP 模式（零落盘只读）

```powershell
python app.py --version
python app.py --list-apps
python app.py --list-profiles
python app.py --cli --apps steam,github_dev --deep
python app.py --cli --profile campus_edu --format markdown --lang en --quiet
python app.py --cli --profile generic_dev --format sarif --exit-code
python app.py --diff before.json after.json --lang zh
python app.py --mcp
python app.py --no-browser --no-tray
```

---

## 安全与隐私基线

- **强制本机回环**：默认仅监听 `127.0.0.1`，拒绝非本机绑定（除非显式 `--unsafe-allow-lan`）。
- **CSRF + DNS Rebinding 防护**：校验 `Host`、`Origin` / `Referer`、`Sec-Fetch-Site` 与会话级 `X-Wnd-Token`。
- **严格 CSP**：`script-src 'self'`，零内联脚本与零内联 `on*` 事件属性。
- **SSRF 与脱敏护栏**：外部 AI 与单 URL 探测拦截私网/CGNAT/回环/元数据/数字 IP；导出与上传前自动掩码 API Key、代理凭据、Cookie/JWT 与本机用户名路径。
- 详见 [SECURITY.md](./SECURITY.md)。

---

## 运行自动化测试

```powershell
node --check static/theme-init.js
node --check static/bg.js
node --check integrations/netcompass-override.js
Get-ChildItem static/js/*.mjs | ForEach-Object { node --check $_.FullName }
python -W error -m unittest discover -s tests -v
```

欢迎提交 PR 或 Issue，请参阅 [CONTRIBUTING.md](./CONTRIBUTING.md)。
