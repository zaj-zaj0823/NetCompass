# Security Policy

## Scope & Safety Boundaries

**NetCompass** is designed as a **read-only-by-default** local diagnostics tool for Windows user-scope (`HKCU`) network and proxy settings:

1. **Localhost Isolation by Default**: The web server binds exclusively to `127.0.0.1` (`DEFAULT_HOST`). Non-loopback bindings are blocked by default unless the user explicitly passes `--unsafe-allow-lan`.
2. **Host, Same-Origin & CSRF Enforcement**:
   - Rejects unexpected `Host` headers to prevent DNS Rebinding attacks.
   - Enforces `Sec-Fetch-Site`, exact-port `Origin` / `Referer` verification, and a per-session cryptographic `X-Wnd-Token` CSRF token on all state-changing `POST`/`DELETE` endpoints.
3. **Least-Privilege (`HKCU` Only)**:
   - Reads and repairs only current-user settings (`HKCU\...\Internet Settings` and `HKCU\Environment`). It never attempts UAC escalation or modifies `HKLM` system-wide keys or `hosts` files.
   - Every repair writes a timestamped JSON snapshot and an append-only sanitized action entry to `backups/audit.log` before mutating any setting.
4. **BYOK Privacy & Transport Security**:
   - User API keys remain strictly in browser `sessionStorage` for the active tab and are never stored in SQLite, backups, or log files.
   - Non-local AI endpoints require `https://` (`http://` is permitted only for local `127.0.0.1` / `localhost` Ollama instances).
   - Proxy auth credentials (`http://user:pass@...`), query tokens, and bearer secrets are redacted prior to export, sharing, or external LLM payload assembly.
5. **Clash / Mihomo IPC, `/embed` CSP & Offline Subscription Audit**:
   - Win32 Named Pipe access is strictly restricted to a whitelist of known local Clash/Mihomo pipe names (`verge-mihomo`, `MihomoParty*`, `ClashParty*`, `FlClash*`, `clash-nyanpasu*`, `mihomo*`), and HTTP controller access is restricted to loopback (`127.0.0.1`/`localhost`/`::1`) only. Controller secrets are never returned in API JSON or written to logs.
   - The main page `/` enforces `X-Frame-Options: DENY` and `frame-ancestors 'none'`. Only the dedicated `/embed` route permits framing by `self`, `http://127.0.0.1:*`, `http://localhost:*`, and `tauri://localhost`.
   - Subscription YAML auditing (`POST /api/integrations/audit-subscription`) runs 100% offline in memory (`yaml.safe_load`, <=2 MB) and never echoes node passwords, UUIDs, server hostnames/IPs, or auth tokens.

## Reporting a Vulnerability

If you discover a security issue (such as a CSRF bypass, credential leakage, or path traversal), please report it privately via **GitHub Security Advisories** ("Report a vulnerability") on this repository rather than opening a public issue.
