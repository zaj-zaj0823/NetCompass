<p align="center">
  <img src="./static/netcompass-logo.png" width="96" height="96" alt="NetCompass Logo" />
</p>

<h1 align="center">NetCompass v0.3.0</h1>
<p align="center"><strong>Intelligent Windows Proxy Diagnostic Console &amp; Clash / Mihomo / sing-box Companion Cockpit</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-0.3.0-1b6b42?style=flat-square" alt="Version 0.3.0" />
  <img src="https://img.shields.io/badge/Clash%20%2F%20Mihomo-Named%20Pipe%20%2B%20Embed-0e7490?style=flat-square" alt="Clash Mihomo Native Bridge" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/CSP-script--src%20'self'-2b7a78?style=flat-square" alt="Strict CSP" />
  <img src="https://img.shields.io/badge/MCP-11%20Read--Only%20Tools-6f42c1?style=flat-square" alt="Read-Only MCP" />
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

## UI Preview (Ink Light · Obsidian Dark · Kernel Cockpit · Client Embed)

| Ink-on-Xuan-Paper (Default Light) | Obsidian Dark (Frosted Glass) |
| :---: | :---: |
| ![Ink Theme Preview](./docs/screenshots/preview-ink.png) | ![Dark Theme Preview](./docs/screenshots/preview-dark.png) |

| Tab 5: Clash / Mihomo Kernel Cockpit & Subscription Auditor | Compact Client Embed `/embed?theme=dark` |
| :---: | :---: |
| ![Kernel Cockpit Preview](./docs/screenshots/preview-kernel-cockpit.png) | ![Embed Dark Preview](./docs/screenshots/preview-embed-dark.png) |

---

## Six-Layer Diagnostic Pipeline

Without bundling any proxy kernel, requesting UAC/Admin elevation, or scanning personal directories, NetCompass pinpoints connectivity failures and split-tunnel conflicts layer by layer:

1. **Layer 0 · Physical NIC & Gateway Layer**: Inspects active adapters, IPv4/IPv6 gateways, and system DNS to flag multi-gateway conflicts (`MULTI_GATEWAY_CONFLICT`) and IPv6 blackhole stalls (`IPV6_BLACKHOLE_RISK`).
2. **Layer 1 · WinINet System Proxy & Bypass Layer**: Checks `WinINet` orphan proxy switches, dead PAC URLs, and WPAD AutoDetect (`WPAD_AUTO_DETECT_ON`), performs `eval`-free static PAC routing estimates, previews full `ProxyOverride` rules, and supports custom campus/enterprise bypass rule appends.
3. **Layer 2 · WinHTTP / DNS / Hosts / TLS CA / Firewall & UWP Layer**: Checks `WinHTTP` service proxy, stale Fake-IP DNS entries (`198.18.x.x` / `STALE_FAKE_IP_DNS`, non-admin one-click `ipconfig /flushdns`), Hosts overrides, corporate SSL CA & `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` conflicts (`CA_ENV_CONFLICT`), plus read-only Windows Firewall profile & UWP/Store `CheckNetIsolation` loopback checks.
4. **Layer 3 · Shell Env & Dev Toolchain Audit Layer**: Read-only audit across `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` and `uv`, `pip`, `conda`, `cargo`, `go`, `npm`, `yarn`, `pnpm`, `Gradle`, `Maven`, and `~/.docker/config.json` for dead proxies, mirror conflicts, and broken certs, with copyable PowerShell 7 / Git Bash / WSL2 / VS Code / JetBrains / Docker Desktop templates.
5. **Layer 4 · Port Auto-Discovery, VPN/TUN Boundary & UDP/QUIC/MTU Layer**: Concurrently discovers live local proxy ports, distinguishes multi-VPN adapters (WireGuard / Tailscale / ZeroTier / OpenVPN / AnyConnect / EasyConnect) from proxy TUN overlap, flags `PROXY_PORT_MISMATCH`, inspects live Clash/Mihomo runtime mode, and runs bounded non-admin UDP/QUIC & PMTU blackhole probes.
6. **Layer 5 · Multi-Scenario Profiles & Weighted Multi-Root-Cause Probing**: Ships **5 built-in profiles** (`generic_dev`, `steam_pubg`, `campus_edu`, `ai_coding_ide`, `overseas_gaming`) and expanded app catalog adapters using TTFB probes, retry-on-failure stability grading, and **weighted concurrent multi-root-cause convergence**.

---

## Zero-Fork Clash / Mihomo Ecosystem Integration (Tab 5 · v0.2.x)

Vendor-neutral, zero commercial provider lock-in, and 100% loopback (`127.0.0.1`) integration with **Clash Verge Rev**, **Clash Party (Mihomo Party)**, **FlClash**, **Clash Nyanpasu**, and **Mihomo Core**:

1. **Win32 Named Pipe + Loopback HTTP Kernel Cockpit (`kernel_bridge.py`)**: Auto-discovers `\\.\pipe\verge-mihomo`, `MihomoParty*`, `ClashParty*`, `FlClash*`, `clash-nyanpasu*`, and loopback controllers; supports concurrent group delay speedtesting with one-click fastest-node switch, `Rule / Global / Direct` mode switching, live `/connections` + `/rules` Rule-Hit X-Ray (with one-click `🔍` jump from any Overview endpoint row), and Fake-IP (`198.18.0.0/15`) tagging.
2. **Compact `/embed` View, Live Local Rule-Providers (`/providers/*`) & Tray Shortcuts**: Embed `http://127.0.0.1:8766/embed?theme=dark` inside client webviews (scoped `frame-ancestors` including Windows Tauri v2 `http(s)://tauri.localhost`, while `/` enforces `X-Frame-Options: DENY`), subscribe to `/providers/direct.yaml`, `/providers/proxy.yaml`, or hardened `/providers/override.js` (smart selector + `MATCH` fallback + empty-group crash guard), or use the pure-Win32 system tray for one-click background health scan, non-admin DNS flush, and `/embed` URL copy.
3. **100% Offline Config Auditor (Clash YAML + sing-box JSON) & 11-Tool Read-Only MCP (`--mcp`)**: Drag & drop or paste Clash YAML or `sing-box` JSON (<=2 MB) for deep static checks (3-color DFS circular proxy-group detection, `sing-box` DNS detour loops, TUN `auto_route` conflicts, missing `sniff`, dangling `detour`/`rule_set`, 1.11+ `endpoints` & 1.12+ `domain_resolver`, exposed `0.0.0.0` controllers, plaintext secret locations) with zero credential/IP echo; exposes **11 read-only MCP tools** (`diagnose_windows_network`, `match_network_error`, `generate_bypass_patch`, `inspect_process_route`, `inspect_clash_kernel`, `inspect_clash_rule_hits`, `audit_clash_subscription`, `diff_diagnostic_reports`, `inspect_dev_env_proxies`, `audit_singbox_config`, `explain_network_symptom`).

---

## Intelligent Features

- **0–100 Health Score Gauge, Shareable PNG Poster Card & Instant SSE Topology**: Animated SVG score ring (`S/A/B/C/D`) with 4-dimension scores, 5-scan session timeline, directed causal root-cause convergence, Before → After repair battle report, pure-Canvas auto-sanitized **PNG Diagnostic Poster** (dual-theme, instant download + clipboard copy), and native 60–144Hz offscreen-sprite batched animations.
- **Zero-Dependency Native Win32 Engine, Active Protocol Sniffing & Core Algorithms**: Direct Win32 `ctypes` probes (`win32_net.py`) with single-pass PID port attribution cut local 13-layer inspection by **46×** (`~6,000ms → ~130ms`); active zero-egress SOCKS5 + HTTP `CONNECT` handshake sniffing distinguishes true `Mixed / HTTP / SOCKS5` proxies from unrelated web services; includes Mihomo-inspired `OverrideMatcher` suffix Trie + IPv4/IPv6 CIDR matching, Tailscale-style Captive Portal detection, RFC 8305 Happy Eyeballs multi-IP racing, RFC 3550 jitter, and fast-fail deterministic probes.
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

### CLI, Report Diff, Bilingual Export & MCP Usage (Read-Only, Zero Disk Writes)

```powershell
python app.py --version
python app.py --list-apps
python app.py --list-profiles
python app.py --cli --apps steam,github_dev --deep
python app.py --cli --profile campus_edu --format markdown --lang en --quiet
python app.py --cli --profile generic_dev --format sarif --exit-code
python app.py --diff before.json after.json --lang en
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
