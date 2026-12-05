# NetCompass · Clash / Mihomo Ecosystem Integrations

> **Zero-Fork Native Embedding** for **Clash Verge Rev**, **Clash Party (formerly Mihomo Party)**, **FlClash / CuteCloud**, and **Clash Nyanpasu** — 100% local loopback (`127.0.0.1`), MIT-licensed, zero vendor lock-in.

---

## 1. Embed NetCompass UI Inside Clash Verge Rev / Clash Party (`/embed`)

While NetCompass is running locally (default port `8766`):

1. Open **Clash Verge Rev → Settings → External Controller / Web UI** (or **Clash Party → External UI**).
2. Add a custom Web UI URL:
   ```text
   http://127.0.0.1:8766/embed
   ```
   (Append `?theme=obsidian` for dark mode or `?theme=ink` for light mode.)
3. Open it directly inside your proxy client — NetCompass automatically switches to compact sidebar-free mode while keeping strict local-only security boundaries.

---

## 2. Live Local Rule-Provider & Dynamic Override Script (`/providers/*`)

Once NetCompass is running, your custom app rules are served dynamically on loopback:

- **Dynamic JS Override Script** (auto-detects your primary proxy selector group + fixes `fake-ip-filter`):
  ```text
  http://127.0.0.1:8766/providers/override.js
  ```
- **Classical Rule-Providers**:
  - Direct rules: `http://127.0.0.1:8766/providers/direct.yaml`
  - Proxy rules: `http://127.0.0.1:8766/providers/proxy.yaml`

### Clash Party (Mihomo Party) — Remote Override
1. Go to **Override (覆写)** → **Add Remote Override (新建远程覆写)**.
2. Paste `http://127.0.0.1:8766/providers/override.js` (or import the standalone [`netcompass-override.js`](./netcompass-override.js) in this folder).
3. Enable the override on your active subscription profile.

### Clash Verge Rev — Global Extended Script
1. Go to **Profiles (订阅)** → **Global Extend Script (全局扩展脚本)**.
2. Paste [`netcompass-override.js`](./netcompass-override.js) (or use the **5. 内核与客户端联动** tab inside NetCompass to install/update it safely with automatic backup).
3. Reload the profile.

---

## 3. Zero-Config Kernel Cockpit (Win32 Named Pipe IPC)

Modern **Clash Verge Rev** (`\\.\pipe\verge-mihomo`) and **Clash Party / Mihomo Party** (`\\.\pipe\MihomoParty*`) communicate with Mihomo over Windows Named Pipes by default instead of opening TCP ports.

NetCompass `v0.2.0` natively speaks HTTP/1.1 over whitelisted local Win32 Named Pipes (UTF-16 kernel enumeration, fully compatible with Chinese Windows usernames), enabling:
- **Zero-config live node delay tests** & 1-click switch to the fastest alive node;
- **1-click kernel mode switch** (`Rule` / `Global` / `Direct`);
- **Real-time rule-hit X-Ray** (`/connections` + `/rules`) to inspect exactly which subscription rule and node handled any domain.
