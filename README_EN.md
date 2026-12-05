<p align="center">
  <img src="./static/netcompass-logo.png" width="96" height="96" alt="NetCompass Logo" />
</p>

<h1 align="center">NetCompass v0.2.0</h1>
<p align="center"><strong>Intelligent Windows Proxy Diagnostic Console &amp; Clash / Mihomo Ecosystem Companion Cockpit</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-0.2.0-1b6b42?style=flat-square" alt="Version 0.2.0" />
  <img src="https://img.shields.io/badge/Clash%20%2F%20Mihomo-Named%20Pipe%20%2B%20Embed-0e7490?style=flat-square" alt="Clash Mihomo Native Bridge" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/CSP-script--src%20'self'-2b7a78?style=flat-square" alt="Strict CSP" />
  <img src="https://img.shields.io/badge/MCP-Read--Only%20Stdio-6f42c1?style=flat-square" alt="Read-Only MCP" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

A lightweight, **read-only-by-default**, privacy-first, vendor-neutral Windows 6-layer network diagnostic console and **Clash / Mihomo Kernel Cockpit**. Runs strictly on `127.0.0.1` with zero-fork native integration for **Clash Verge Rev**, **Clash Party (Mihomo Party)**, **FlClash**, and **Clash Nyanpasu**, plus compact `/embed` client webview mode, live loopback Rule-Providers (`/providers/*`), CLI, read-only MCP Server, and pure-Win32 tray sentinel.

[中文说明 (README.md)](./README.md) · [Clash Client Integration Guide (integrations/README.md)](./integrations/README.md) · [Changelog (CHANGELOG.md)](./CHANGELOG.md) · [Security (SECURITY.md)](./SECURITY.md) · [Download Windows EXE (Releases)](https://github.com/zaj-zaj0823/NetCompass/releases)

---

## Hit One of These Errors? Diagnose & Fix Safely in Seconds

> **Paste any raw error text or press `Ctrl+V` with an error screenshot** right on the home screen — NetCompass cross-references your live 6-layer Windows network state to pinpoint the exact root cause, and exports **auto-sanitized PNG diagnostic posters, chat help cards, or GitHub Issue Markdown** with zero credential/IP leaks.

| Common Error / Symptom You Searched | Typical Root Cause on Windows | One-Click Fix in NetCompass |
| --- | --- | --- |
| **`ERR_PROXY_CONNECTION_FAILED`** / **`ERR_TUNNEL_CONNECTION_FAILED`** / No internet after closing Clash, FlClash, Mihomo, or v2rayN | Orphan WinINet proxy (`ProxyEnable=1` on a dead port), stale PAC URL, or lingering `198.18.x.x` Fake-IP DNS cache | Auto-detects orphan proxy / dead PAC / Fake-IP and cleans safely with automatic backup + non-admin DNS flush |
| **Steam Store Error `-118` / `-105` / `-102`** / `api.steampowered.com` timeout / Slow CDN downloads | Wrong bypass rules, dead proxy port, or blocked direct route | One-click **inline Proxy ↔ Direct route switch** per row + **one-click safe client bypass sync** (`FlClash / CuteCloud`, `Clash Verge Rev`, `Mihomo Party`, `v2rayN`) with byte-exact rollback |
| **`git` `Recv failure: Connection was reset (10054)`** / **`OpenSSL SSL_connect`** / `pip` **`ProxyError`** / `npm` **`ETIMEDOUT`** / **`CERTIFICATE_VERIFY_FAILED`** | Browser works, but `HTTP_PROXY` env vars, global `.gitconfig` / `.npmrc`, or broken `SSL_CERT_FILE` still point to dead ports/paths | Layer 2–3 scan cleans dead dev-tool/env/CA entries with backup and generates scoped single-process `.bat` launchers |
| **Cursor / Claude Code / Codex / OpenAI `APIConnectionError` / `ConnectTimeout` / `407`** | System proxy mismatch, wrong client runtime mode, or multiple conflicting local proxy ports | Top-card **one-click live proxy port switcher** (HTTP/SOCKS5) + plug-and-play **read-only MCP (`--mcp`)** so your AI coding agent can self-diagnose |

---

## UI Preview (Ink Light & Obsidian Dark Themes)

| Ink-on-Xuan-Paper (Default Light) | Obsidian Dark (Frosted Glass) |
| :---: | :---: |
| ![Ink Theme Preview](./docs/screenshots/preview-ink.png) | ![Dark Theme Preview](./docs/screenshots/preview-dark.png) |

---

## Six-Layer Diagnostic Pipeline

Without bundling any proxy kernel, requesting UAC/Admin elevation, or scanning personal directories, NetCompass pinpoints connectivity failures and split-tunnel conflicts layer by layer:

1. **Layer 0 · Physical NIC & Gateway Layer**: Inspects active adapters, IPv4/IPv6 gateways, and system DNS to flag multi-gateway conflicts (`MULTI_GATEWAY_CONFLICT`) and IPv6 blackhole stalls (`IPV6_BLACKHOLE_RISK`).
2. **Layer 1 · WinINet System Proxy & Bypass Layer**: Checks `WinINet` orphan proxy switches, dead PAC URLs, and WPAD AutoDetect (`WPAD_AUTO_DETECT_ON`), performs `eval`-free static PAC routing estimates, previews full `ProxyOverride` rules, and supports custom campus/enterprise bypass rule appends.
3. **Layer 2 · WinHTTP / DNS / Hosts / TLS CA Layer**: Checks `WinHTTP` service proxy, stale Fake-IP DNS entries (`198.18.x.x` / `STALE_FAKE_IP_DNS`, non-admin one-click `ipconfig /flushdns`), Hosts overrides, and broken `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` paths (`CA_ENV_CONFLICT`).
4. **Layer 3 · Shell Env & Dev Tool Layer**: Detects dangling `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` env vars and dead global `git` / `~/.npmrc` proxy configs (`DEAD_DEV_TOOL_PROXY`), and generates copyable PowerShell / CMD / Git Bash snippets.
5. **Layer 4 · Port Auto-Discovery, TUN & Client Runtime Layer**: Concurrently discovers live local proxy ports (`7890/7897/7898/7891/10808/10809/2080/17890/1080/20171`), flags `PROXY_PORT_MISMATCH` with one-click safety-gated repointing, detects `WattToolkit / Steam++` conflicts and TUN + system-proxy overlap, and inspects live Clash/Mihomo runtime mode (`CLIENT_RUNTIME_MODE_MISMATCH`).
6. **Layer 5 · End-to-End App Probing Layer**: Ships with **7 initialized adapters** (`Steam`, `GitHub & CN Mirrors`, `AI APIs`, `Discord / Epic`, `Overseas AI Agents`, `Overseas Services`, `Domestic Base`) using TTFB probes with automatic retry-on-failure stability grading.

---

## New in v0.2.0: Zero-Fork Clash / Mihomo Ecosystem Integration (Tab 5)

Vendor-neutral, zero commercial provider lock-in, and 100% loopback (`127.0.0.1`) integration with **Clash Verge Rev**, **Clash Party (Mihomo Party)**, **FlClash**, **Clash Nyanpasu**, and **Mihomo Core**:

1. **Win32 Named Pipe + Loopback HTTP Kernel Cockpit (`kernel_bridge.py`)**: Auto-discovers `\\.\pipe\verge-mihomo`, `MihomoParty*`, `ClashParty*`, `FlClash*`, `clash-nyanpasu*`, and loopback controllers (even when TCP controller ports are disabled); supports concurrent group delay speedtesting, one-click node switching with read-back verification, `Rule / Global / Direct` mode switching, and live `/connections` + `/rules` Rule-Hit X-Ray with Fake-IP (`198.18.0.0/15`) tagging.
2. **Compact `/embed` View & Live Local Rule-Providers (`/providers/*`)**: Embed `http://127.0.0.1:8766/embed?theme=dark` inside client webviews (scoped `frame-ancestors 'self' http://127.0.0.1:* http://localhost:* tauri://localhost`, while `/` keeps strict `X-Frame-Options: DENY`), subscribe to `/providers/direct.yaml`, `/providers/proxy.yaml`, or `/providers/override.js`, or drop in the standalone [`integrations/netcompass-override.js`](./integrations/netcompass-override.js) script.
3. **100% Offline Subscription YAML Auditor (`subscription_audit.py`)**: Pure-memory `yaml.safe_load` static audit catching `0.0.0.0` unauthenticated controllers, missing `fake-ip-filter` entries, `tun` + `dns: false` deadlocks, port conflicts, missing `MATCH`, and Steam mis-routing — outputting a score and copyable Merge patch without echoing credentials or server IPs.

---

## Intelligent Features

- **0–100 Health Score Gauge, Shareable PNG Poster Card & Instant SSE Topology**: Animated SVG score ring (`S/A/B/C/D`) with 4-dimension scores, 5-scan session timeline, directed causal root-cause convergence, Before → After repair battle report, pure-Canvas auto-sanitized **PNG Diagnostic Poster** (dual-theme, instant download + clipboard copy), and native 60–144Hz offscreen-sprite batched animations.
- **Zero-Dependency Native Win32 Engine & RFC 8305 Happy Eyeballs**: Direct Win32 `ctypes` probes (`win32_net.py`) replace slow PowerShell/`tasklist` subprocesses, cutting local 13-layer inspection by **46×** (`~6,000ms → ~130ms`); 120ms-staggered Happy Eyeballs multi-IP racing + pooled HTTP/DoH clients speed up full scans by **4×** and prevent multi-IP false-negative timeouts.
- **Inline Per-Endpoint Route Switch & Top-Card Proxy Port Switcher**: Flip any endpoint directly between Proxy and Direct (`POST /api/repair/switch-route`) right inside the Overview table with automatic WinINet backup and instant rescan; switch or enable local proxy ports directly from the top System Proxy card (`GET /api/proxy-ports`, explicit `auto / http / socks5`, dead-port gate).
- **Auto-Discovery of Live Local Proxy Ports**: Detects active proxy ports automatically and enables safety-gated one-click repointing (`/api/repair/repoint-proxy`) with automatic backup when system proxy points to a dead port.
- **Context-Aware Natural-Language Symptom Matcher (Zero API Key)**: Matches plain symptoms or raw error logs and cross-references your live diagnostic report to surface the exact root cause and repair action.
- **Client-Aware One-Click Safe Bypass Sync & Bilingual Menu Wizard (Tab 3)**: Auto-detects `Clash Verge Rev`, `Mihomo Party`, `FlClash / CuteCloud`, `v2rayN`, `NekoBox / sing-box`, or custom clients; supports **deterministic one-click client config write** (`/api/clients/sync-bypass/preview` + `/api/clients/sync-bypass`) with Diff confirmation, byte-exact skeleton verification (preserving Flutter Dart float literals), automatic full-file backup (`client-backup-*.json`) and one-click rollback; also generates safe `prepend-rules:` YAML, JS overrides, `sing-box`/`v2rayN` JSON, pure Bypass lists, read-only folder reveal, and screenshot-to-AI guidance.
- **Privacy-Safe Drag & Drop, Pre-Save URL Probe & Editable Custom Apps (Tab 2)**: Matches `.lnk`/`.exe`/`.url` filenames only, probes candidate URLs across direct + proxy before saving (`/api/apps/probe-url`), supports in-place editing preserving secondary endpoints, and imports/exports portable `netcompass-apps.json`.
- **Plug-and-Play Read-Only MCP (`--mcp`) & Smart BYOK AI Doctor (Tab 4)**: Auto-generates Cursor/Antigravity JSON, Claude Code CLI, and Codex TOML MCP configs; BYOK AI supports DeepSeek, OpenAI, SiliconFlow, OpenRouter, local Ollama, and custom OpenAI-compatible endpoints with one-click connection test, `/v1/models` auto-fetch, streaming multi-turn chat, smart follow-up pills, and screenshot vision analysis.

---

## Quick Start

### Option 1: Standalone Windows EXE (Recommended, No Python Required)

1. Go to [**Releases**](https://github.com/zaj-zaj0823/NetCompass/releases/latest) and **download only `NetCompass.exe`** (no need to download `Source code`). Double-click it to automatically launch the local Web dashboard in your browser with a system tray icon.
2. **Windows SmartScreen Notice**: As an independent open-source project without a commercial EV code-signing certificate, Windows may display *"Windows protected your PC"* on first launch — click **More info → Run anyway**. The executable is built transparently by GitHub Actions; you can verify its integrity against **`SHA256SUMS.txt`** (`Get-FileHash NetCompass.exe -Algorithm SHA256`) or run directly from source below.

### Option 2: Run from Source

#### Requirements

- Windows 10 / 11
- Python 3.10+ with `pip install -r requirements.txt` (`httpx[socks]>=0.27.0`, `PyYAML>=6.0`). The Windows system tray uses pure Win32 `ctypes` — no `pystray` or `Pillow` required.

#### Launch Web UI

Double-click **`启动NetCompass.bat`** (auto-checks Python & dependencies), or run:

```powershell
pip install -r requirements.txt
python app.py
```

### CLI & MCP Usage (Read-Only, Zero Disk Writes)

```powershell
python app.py --version
python app.py --list-apps
python app.py --cli --apps steam,github_dev --deep
python app.py --cli --profile generic_dev --json --exit-code
python app.py --mcp
python app.py --no-browser --no-tray
```

---

## Running Tests

```powershell
node --check static/theme-init.js
node --check static/bg.js
node --check integrations/netcompass-override.js
Get-ChildItem static/js/*.mjs | ForEach-Object { node --check $_.FullName }
python -W error -m unittest discover -s tests -v
```

See [SECURITY.md](./SECURITY.md) for the security architecture and [CONTRIBUTING.md](./CONTRIBUTING.md) to contribute.
