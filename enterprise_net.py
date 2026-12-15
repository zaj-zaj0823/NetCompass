"""校园网与企业网络只读诊断模块：SSL审查根证书冲突、多网卡VPN分流冲突与认证门户绕行建议。"""

from __future__ import annotations

import base64, binascii, ipaddress, os, re, subprocess
from pathlib import Path
from typing import Any, Callable, Optional
from config import decode_subprocess_bytes, load_catalog_json, mask_sensitive_path, run_hidden_subprocess

CA_ENV_KEYS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE")
_REPLACE_STORE_CA_KEYS = frozenset({"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"})
_MAX_PEM_READ_BYTES = 524288
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_FW_PROFILE_HDRS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("domain", "域网络 (Domain)", ("domain profile", "域配置文件", "域设置", "name : domain", "name: domain")),
    ("private", "专用网络 (Private)", ("private profile", "专用配置文件", "私人配置文件", "name : private", "name: private")),
    ("public", "公用网络 (Public)", ("public profile", "公用配置文件", "公共配置文件", "name : public", "name: public")),
)
_CORE_UWP_PACKAGES: tuple[tuple[str, str], ...] = (
    ("Microsoft.WindowsStore", "Microsoft Store 微软商店"),
    ("Microsoft.GamingApp", "Xbox PC 客户端"),
    ("Microsoft.XboxIdentityProvider", "Xbox 身份认证组件"),
    ("Microsoft.XboxGamingOverlay", "Xbox Game Bar"),
    ("Microsoft.DesktopAppInstaller", "winget 应用安装程序"),
)
_STORE_XBOX_APP_HINTS = ("xbox", "msstore", "store", "uwp", "winget", "微软商店", "应用商店")

_RULES = load_catalog_json("enterprise_net_rules.json")
_ENTERPRISE_CA_SIGNATURES: list[dict[str, Any]] = list(_RULES.get("enterprise_ca_signatures") or [])
_PROXY_MITM_CA_SIGNATURES: list[dict[str, Any]] = list(_RULES.get("proxy_mitm_ca_signatures") or [])
_VPN_ADAPTER_SIGNATURES: list[dict[str, Any]] = list(_RULES.get("vpn_adapters") or [])
_PROXY_TUN_KEYWORDS: tuple[str, ...] = tuple(_RULES.get("proxy_tun_keywords") or ())
_IGNORE_ADAPTER_KEYWORDS: tuple[str, ...] = tuple(_RULES.get("ignore_adapter_keywords") or ())
_CAMPUS_BASE_BYPASS: tuple[str, ...] = tuple(_RULES.get("campus_base_bypass") or ())
_CONFLICT_TEMPLATES: dict[str, dict[str, str]] = dict(_RULES.get("conflict_templates") or {})

def _finding(kind: str, **fmt: str) -> dict[str, str]:
    tpl = _CONFLICT_TEMPLATES[kind]
    return {"kind": kind, "severity": "warning", "title": tpl["title"].format(**fmt), "detail": tpl["detail"], "advice": tpl["advice"].format(**fmt)}

def _extract_pem_der_text(pem_text: str) -> str:
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem_text, re.S)
    if not blocks: return ""
    chunks: list[str] = []
    for b64 in (blocks if len(blocks) <= 8 else blocks[:4] + blocks[-4:]):
        try: chunks.append(base64.b64decode(re.sub(r"\s+", "", b64), validate=False).decode("utf-8", errors="ignore"))
        except (ValueError, binascii.Error): continue
    return "\n".join(chunks)

def _classify_ca_target(path_text: str, pem_text: str = "") -> tuple[str, str, str]:
    der_txt = _extract_pem_der_text(pem_text) if pem_text else ""
    haystack = f"{path_text}\n{pem_text[:8192]}\n{der_txt}".lower()
    for cat, rows in (("enterprise_ssl", _ENTERPRISE_CA_SIGNATURES), ("proxy_mitm", _PROXY_MITM_CA_SIGNATURES)):
        for row in rows:
            if any(kw in haystack for kw in row["keywords"]): return cat, row["id"], row["label"]
    return "custom", "custom", "自定义根证书"

def _read_pem_bounded(path_str: str, file_reader: Optional[Callable[[str], str]]) -> str:
    if file_reader is not None:
        try: return str(file_reader(path_str) or "")[:_MAX_PEM_READ_BYTES]
        except Exception: return ""
    expanded = os.path.expandvars(os.path.expanduser(path_str))
    if "%USERPROFILE%" in expanded:
        expanded = re.sub(r"(?i)%USERPROFILE%", lambda _: str(Path.home()), expanded)
    if "%" in expanded and re.search(r"%[A-Za-z_][A-Za-z0-9_]*%", expanded): return ""
    p = Path(expanded)
    if not p.is_file(): return ""
    try:
        sz = p.stat().st_size
        with p.open("rb") as fh:
            if sz <= _MAX_PEM_READ_BYTES: return fh.read(_MAX_PEM_READ_BYTES).decode("utf-8", errors="replace")
            head = fh.read(65536).decode("utf-8", errors="replace")
            fh.seek(max(0, sz - 65536))
            return head + "\n" + fh.read(65536).decode("utf-8", errors="replace")
    except OSError: return ""

def _collect_valid_ca_items(
    ca_env_info: Optional[dict[str, Any]], env_vars: Optional[dict[str, str]], path_exists: Callable[[str], bool],
) -> list[dict[str, str]]:
    if env_vars is not None:
        raw = [(str(k or "").upper(), str(v or "").strip(), "mock") for k, v in env_vars.items()]
        return [{"key": k, "raw_path": v, "path": mask_sensitive_path(v), "source": s} for k, v, s in raw if k in CA_ENV_KEYS and v and path_exists(os.path.expandvars(v))]
    if ca_env_info is not None:
        return [
            {"key": str(i.get("key") or "").upper(), "raw_path": str(i.get("path") or "").strip(),
             "path": mask_sensitive_path(str(i.get("path") or "").strip()), "source": str(i.get("source") or "env")}
            for i in (ca_env_info.get("valid_ca_vars") or [])
            if str(i.get("key") or "").upper() in CA_ENV_KEYS and str(i.get("path") or "").strip()
        ]
    return [
        {"key": k, "raw_path": pv, "path": mask_sensitive_path(pv), "source": "process"}
        for k in CA_ENV_KEYS
        if (pv := (os.environ.get(k) or os.environ.get(k.lower()) or "").strip()) and path_exists(os.path.expandvars(pv))
    ]

def inspect_enterprise_ca_env(
    ca_env_info: Optional[dict[str, Any]] = None, *, env_vars: Optional[dict[str, str]] = None,
    path_exists: Callable[[str], bool] = os.path.exists, file_reader: Optional[Callable[[str], str]] = None,
    active_processes: Optional[list[str]] = None, proxy_active: bool = False,
) -> dict[str, Any]:
    """只读检查企业 SSL 审查根证书与代理调试 CA 环境变量潜在冲突。"""
    valid_items = _collect_valid_ca_items(ca_env_info, env_vars, path_exists)
    detected_cas, enterprise_vendors, proxy_mitm_vendors, single_cert_keys, unique_paths = [], [], [], [], set()
    for item in valid_items:
        pem_text = _read_pem_bounded(item["raw_path"], file_reader) if (file_reader is not None or env_vars is None) else ""
        cert_count = pem_text.count("-----BEGIN CERTIFICATE-----") if pem_text else None
        category, vendor_id, vendor_label = _classify_ca_target(item["path"], pem_text)
        single_override = bool(item["key"] in _REPLACE_STORE_CA_KEYS and cert_count == 1)
        if single_override: single_cert_keys.append(item["key"])
        if category == "enterprise_ssl" and vendor_label not in enterprise_vendors: enterprise_vendors.append(vendor_label)
        elif category == "proxy_mitm" and vendor_label not in proxy_mitm_vendors: proxy_mitm_vendors.append(vendor_label)
        unique_paths.add(item["path"].replace("\\", "/").lower())
        detected_cas.append({
            "key": item["key"], "path": item["path"], "source": item["source"], "category": category,
            "vendor": vendor_id, "vendor_label": vendor_label, "cert_count": cert_count, "single_cert_override": single_override,
        })

    conflicts: list[dict[str, str]] = []
    if single_cert_keys: conflicts.append(_finding("single_cert_store_override", keys=", ".join(single_cert_keys)))
    if (enterprise_vendors and proxy_mitm_vendors) or len(unique_paths) > 1: conflicts.append(_finding("enterprise_and_proxy_ca_mix"))
    if enterprise_vendors and proxy_active: conflicts.append(_finding("enterprise_ca_with_local_proxy", vendors=", ".join(enterprise_vendors)))
    if proxy_mitm_vendors and active_processes is not None:
        low_procs = {str(p).lower() for p in active_processes}
        for row in _PROXY_MITM_CA_SIGNATURES:
            if any(c["vendor"] == row["id"] for c in detected_cas) and not any(any(pk in proc for pk in row["processes"]) for proc in low_procs):
                conflicts.append(_finding("stale_proxy_mitm_ca", label=row["label"]))

    return {
        "checked": len(valid_items), "detected_cas": detected_cas, "enterprise_vendors": enterprise_vendors,
        "proxy_mitm_vendors": proxy_mitm_vendors, "conflicts": conflicts, "has_conflict": bool(conflicts),
        "has_enterprise_ca": bool(enterprise_vendors), "recommendations": [c["advice"] for c in conflicts],
    }

_PROXY_TUN_WORD_RE = re.compile(r"(?<![a-z0-9])u?tun\d*(?![a-z0-9])")

def _match_vpn_family(text_lower: str) -> Optional[dict[str, Any]]:
    return next((row for row in _VPN_ADAPTER_SIGNATURES if any(kw in text_lower for kw in row["keywords"])), None)

def is_proxy_tun_adapter_name(name_or_desc: str) -> bool:
    """判断网卡名称或描述是否属于代理 TUN 虚拟网卡（显式排除 VPN 隧道如 Tailscale/WireGuard/OpenVPN）。"""
    low = str(name_or_desc or "").strip().lower()
    if not low or any(ig in low for ig in _IGNORE_ADAPTER_KEYWORDS) or _match_vpn_family(low) is not None:
        return False
    return any(pk in low for pk in _PROXY_TUN_KEYWORDS) or bool(_PROXY_TUN_WORD_RE.search(low))

def _parse_netsh_adapters(netsh_text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw_line in netsh_text.splitlines():
        line, low = raw_line.strip(), raw_line.strip().lower()
        if not line or line.startswith("-") or low.startswith(("admin state", "管理员状态")) or any(ig in low for ig in _IGNORE_ADAPTER_KEYWORDS):
            continue
        connected = ("connected" in low or "已连接" in line) and "disconnected" not in low and "已断开" not in line
        rows.append({"name": line, "description": "", "up": connected})
    return rows


def inspect_vpn_tunnel_adapters(
    *, adapters: Optional[list[dict[str, Any]]] = None, active_interfaces: Optional[list[str]] = None,
    default_gateways: Optional[list[dict[str, Any]]] = None, tun_adapters: Optional[list[dict[str, Any]]] = None,
    netsh_text: Optional[str] = None, sys_proxy_active: bool = False,
    proxy_tun_active: bool = False, active_processes: Optional[list[str]] = None,
) -> dict[str, Any]:
    """只读识别 WireGuard/Tailscale/ZeroTier/OpenVPN/AnyConnect/EasyConnect 等 VPN 适配器与分流冲突。"""
    candidates: list[dict[str, Any]] = list(adapters or [])
    if netsh_text: candidates.extend(_parse_netsh_adapters(netsh_text))
    if not candidates:
        candidates.extend({"name": str(i), "description": "", "up": True} for i in (active_interfaces or []))
        candidates.extend({"name": str(t.get("name") or ""), "description": "", "up": str(t.get("connected")).lower() == "true"} for t in (tun_adapters or []))

    gw_aliases = {str(g.get("alias") or "").strip().lower() for g in (default_gateways or []) if str(g.get("alias") or "").strip()}
    vpn_adapters, seen_vpn, detected_proxy_tun, physical_gw_aliases = [], set(), bool(proxy_tun_active), set()

    for item in candidates:
        name, desc = str(item.get("name") or "").strip(), str(item.get("description") or "").strip()
        if not name and not desc: continue
        combined = f"{name} ({desc})" if desc else name
        low = combined.lower()
        if any(ig in low for ig in _IGNORE_ADAPTER_KEYWORDS): continue
        up = bool(item.get("up", True))
        has_gw = bool(item.get("gateways_v4") or item.get("gateways_v6") or name.lower() in gw_aliases)
        vpn_row = _match_vpn_family(low)
        if vpn_row is not None:
            dedup_key = (vpn_row["id"], name.lower() or desc.lower())
            if dedup_key not in seen_vpn:
                seen_vpn.add(dedup_key)
                vpn_adapters.append({
                    "family": vpn_row["id"], "label": vpn_row["label"], "adapter_name": combined, "connected": up,
                    "has_default_gateway": has_gw, "dns_servers": list(item.get("dns_servers") or [])[:4], "bypass_hints": list(vpn_row["bypass_hints"]),
                })
        elif is_proxy_tun_adapter_name(low) and up: detected_proxy_tun = True
        elif up and has_gw and name: physical_gw_aliases.add(name.lower())

    for g in default_gateways or []:
        alias = str(g.get("alias") or "").strip()
        if alias and _match_vpn_family(alias.lower()) is None and not any(pk in alias.lower() for pk in _PROXY_TUN_KEYWORDS):
            physical_gw_aliases.add(alias.lower())

    if active_processes:
        low_procs, existing = {str(p).lower() for p in active_processes}, {v["family"] for v in vpn_adapters}
        for row in _VPN_ADAPTER_SIGNATURES:
            if row["id"] not in existing and any(pn in low_procs for pn in row["processes"]):
                vpn_adapters.append({
                    "family": row["id"], "label": row["label"], "adapter_name": f"{row['label']} (进程活跃)",
                    "connected": True, "has_default_gateway": False, "dns_servers": [], "bypass_hints": list(row["bypass_hints"]),
                })

    active_vpns = [v for v in vpn_adapters if v["connected"]]
    active_families = list(dict.fromkeys(v["label"] for v in active_vpns))
    suggested_bypass = list(dict.fromkeys(h for v in active_vpns for h in v["bypass_hints"]))

    conflicts: list[dict[str, str]] = []
    if len(active_families) >= 2: conflicts.append(_finding("multi_vpn_coexistence", families=" + ".join(active_families)))
    if active_vpns and detected_proxy_tun: conflicts.append(_finding("vpn_and_proxy_tun_conflict", families=", ".join(active_families)))
    if active_vpns and sys_proxy_active: conflicts.append(_finding("vpn_and_sysproxy_conflict", families=", ".join(active_families), rules=", ".join(suggested_bypass[:6])))
    if any(v["has_default_gateway"] for v in active_vpns) and physical_gw_aliases: conflicts.append(_finding("vpn_default_gateway_overlap"))

    return {
        "vpn_adapters": vpn_adapters, "active_vpn_count": len(active_vpns), "active_vpn_families": active_families,
        "proxy_tun_active": detected_proxy_tun, "conflicts": conflicts, "has_conflict": bool(conflicts),
        "suggested_bypass_domains": suggested_bypass, "recommendations": [c["advice"] for c in conflicts],
    }


def _is_private_ip(addr: str) -> bool:
    try: ip_obj = ipaddress.ip_address(str(addr).strip()); return bool(ip_obj.is_private or ip_obj.is_link_local)
    except ValueError: return False


def _rule_covers_token(rule: str, token: str) -> bool:
    r, t = rule.strip().lower(), token.strip().lower()
    if not r or not t: return False
    if r == t or (t == "<local>" and r in ("<local>", "localhost", "127.0.0.1")): return True
    return (r.startswith("*.") and t.endswith(r[1:])) or (r.endswith(".*") and t.startswith(r[:-1]))


def build_captive_portal_bypass_advice(
    captive_info: Optional[dict[str, Any]] = None, *, override_patterns: Optional[list[str]] = None,
    proxy_enable: bool = False, dns_servers: Optional[list[str]] = None,
) -> dict[str, Any]:
    """生成只读的校园网 / 公共 Wi-Fi 认证门户绕行与放行建议。"""
    cap = captive_info or {}
    detected = bool(cap.get("detected"))
    raw_host = str(cap.get("portal_host") or "").strip().split(":")[0]
    portal_host = raw_host if _HOST_RE.match(raw_host) else ""
    existing = [str(x).strip() for x in (override_patterns or []) if str(x).strip()]
    candidates = ([portal_host] if portal_host else []) + [x for x in _CAMPUS_BASE_BYPASS if x != portal_host]
    missing = [tok for tok in candidates if not any(_rule_covers_token(rule, tok) for rule in existing)]
    private_dns = [d for d in (dns_servers or []) if _is_private_ip(d)]
    proxy_blocking = bool(detected and proxy_enable and missing)

    steps: list[str] = []
    if detected:
        if proxy_enable: steps.append("先临时关闭系统代理（或将认证门户域名/校园内网网段加入 ProxyOverride 直连白名单），防止代理拦截认证跳转页。")
        steps.append(f"在浏览器打开 {f'http://{portal_host}' if portal_host else 'http://www.msftconnecttest.com/redirect'} 完成校园网/公共 Wi-Fi 网页登录认证。")
        steps.append("认证放行后再开启代理，并将缺失的校园网后缀（*.edu.cn、10.*、172.16.*、192.168.*）保留在直连白名单，避免认证心跳超时掉线。")
    elif missing and (proxy_enable or private_dns):
        steps.append("若当前处于校园网或企业内网环境，建议将缺失的内网直连规则加入 ProxyOverride，保证认证门户与校内资源不绕走海外节点。")

    return {
        "detected": detected, "portal_host": portal_host, "private_dns_servers": private_dns, "proxy_blocking_portal": proxy_blocking,
        "missing_bypass_rules": missing, "recommended_bypass_rules": candidates, "copyable_override_snippet": ";".join(candidates), "steps": steps,
    }


def _norm_bool_token(val: str) -> Optional[bool]:
    v = val.strip().lower()
    if v in ("on", "enable", "enabled", "true", "是", "启用", "开启", "已启用"): return True
    if v in ("off", "disable", "disabled", "false", "否", "关闭", "禁用", "已禁用"): return False
    return None


def _parse_fw_policy(val: str) -> tuple[str, str]:
    cleaned = re.sub(r"\([^)]*\)|（[^）]*）", "", val)
    tokens = [t.strip().lower() for t in re.split(r"[,，\s]+", cleaned) if t.strip()]
    inbound, outbound = "unknown", "unknown"
    for t in tokens:
        if t in ("blockinboundalways", "始终阻止入站"):
            inbound = "block_always"
        elif t in ("blockinbound", "阻止入站"):
            inbound = "block"
        elif t in ("allowinbound", "允许入站"):
            inbound = "allow"
        elif t in ("blockoutbound", "阻止出站"):
            outbound = "block"
        elif t in ("allowoutbound", "允许出站"):
            outbound = "allow"
    return inbound, outbound


def parse_windows_firewall_profiles(raw_text: str) -> dict[str, Any]:
    """纯函数解析中/英文 Windows 防火墙配置档输出（netsh advfirewall 或 Get-NetFirewallProfile）。"""
    profiles: dict[str, dict[str, Any]] = {}
    cur_id: Optional[str] = None
    for raw_line in str(raw_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("-"):
            continue
        low = re.sub(r"\s+", " ", line.lower())
        matched_hdr = next(((pid, lbl) for pid, lbl, kws in _FW_PROFILE_HDRS if any(k in low for k in kws)), None)
        if matched_hdr:
            cur_id, lbl = matched_hdr
            profiles.setdefault(cur_id, {"id": cur_id, "label": lbl, "enabled": None, "inbound": "unknown", "outbound": "unknown", "inbound_notification": None})
            continue
        if cur_id is None:
            continue
        m = re.match(r"^([^:：]+?)\s*[:：]\s*(.+)$", line) or re.match(r"^(\S+(?:\s+\S+)?)\s{2,}(.+)$", line)
        if not m:
            continue
        key_l, val = m.group(1).strip().lower(), m.group(2).strip()
        prof = profiles[cur_id]
        if key_l in ("state", "状态", "enabled"): prof["enabled"] = _norm_bool_token(val)
        elif key_l in ("firewall policy", "防火墙策略"):
            prof["inbound"], prof["outbound"] = _parse_fw_policy(val); prof["raw_policy"] = val
        elif key_l == "defaultinboundaction":
            prof["inbound"] = "block" if "block" in val.lower() else ("allow" if "allow" in val.lower() else "unknown")
        elif key_l == "defaultoutboundaction":
            prof["outbound"] = "block" if "block" in val.lower() else ("allow" if "allow" in val.lower() else "unknown")
        elif key_l in ("inboundusernotification", "入站用户通知"): prof["inbound_notification"] = _norm_bool_token(val)

    enabled_profs = [p for p in profiles.values() if p.get("enabled") is True]
    outbound_blocked = [p["label"] for p in enabled_profs if p.get("outbound") == "block"]
    inbound_always_blocked = [p["label"] for p in enabled_profs if p.get("inbound") == "block_always"]
    disabled_profs = [p["label"] for p in profiles.values() if p.get("enabled") is False]
    all_disabled = bool(profiles) and len(disabled_profs) == len(profiles)
    findings: list[dict[str, str]] = []
    if outbound_blocked:
        findings.append({"kind": "firewall_outbound_blocked", "severity": "warning", "title": f"Windows 防火墙默认阻止出站（{', '.join(outbound_blocked)}）", "detail": "活动网络配置档设置了阻止出站 (BlockOutbound)，会导致浏览器、代理内核与游戏无法连网。", "advice": "在「高级安全 Windows Defender 防火墙」将出站默认操作恢复为「允许(AllowOutbound)」，或放行对应代理与游戏进程。"})
    if inbound_always_blocked:
        findings.append({"kind": "firewall_inbound_always_blocked", "severity": "warning", "title": f"Windows 防火墙始终阻止所有入站（{', '.join(inbound_always_blocked)}）", "detail": "始终阻止入站 (BlockInboundAlways) 会忽略应用入站白名单，可能阻断局域网代理共享、P2P 联机与语音打洞。", "advice": "若需使用局域网代理共享或 P2P 联机，建议将专用网络切回常规「阻止(默认)」。"})
    return {"ok": bool(profiles), "checked": True, "parsed_count": len(profiles), "profiles": profiles, "outbound_blocked_profiles": outbound_blocked, "inbound_block_all_profiles": inbound_always_blocked, "disabled_profiles": disabled_profs, "all_disabled": all_disabled, "has_blocking_risk": bool(outbound_blocked or inbound_always_blocked), "findings": findings}

def inspect_windows_firewall(runner: Optional[Callable[[], str]] = None, *, raw_text: Optional[str] = None) -> dict[str, Any]:
    """非管理员只读检查 Windows Defender 防火墙各配置档状态（支持注入原始输出）。"""
    empty_res = {"ok": False, "checked": True, "parsed_count": 0, "profiles": {}, "outbound_blocked_profiles": [], "inbound_block_all_profiles": [], "disabled_profiles": [], "all_disabled": False, "has_blocking_risk": False, "findings": []}
    try:
        if raw_text is not None: raw = raw_text
        elif runner is not None: raw = runner()
        elif os.name == "nt":
            proc = run_hidden_subprocess(["netsh", "advfirewall", "show", "allprofiles"], timeout=2.5)
            raw = decode_subprocess_bytes(proc.stdout)
        else: return {**empty_res, "checked": False, "error": "non-windows"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {**empty_res, "error": str(exc)}
    return parse_windows_firewall_profiles(raw)


def parse_checknetisolation_output(raw_text: str) -> dict[str, Any]:
    """纯函数解析 CheckNetIsolation.exe LoopbackExempt -s 中/英文输出。"""
    raw, names, seen = str(raw_text or ""), [], set()
    for ln in raw.splitlines():
        m = re.match(r"^\s*(?:名称|Name)\s*[:：]\s*(.+)$", ln, re.IGNORECASE)
        if m and (name := m.group(1).strip()) and name.lower() not in seen:
            seen.add(name.lower()); names.append(name)
    if not names and re.search(r"^\s*(?:error\b|failed\b|access is denied\b|错误|失败|无法|拒绝访问)", raw, re.I | re.M):
        return {"ok": False, "checked": True, "exempt_count": 0, "exempt_apps": [], "store_exempt": False, "xbox_exempt": False, "missing_core_uwp": [p for p, _ in _CORE_UWP_PACKAGES], "error": "checknetisolation_failed"}
    low_names = [n.lower() for n in names]
    return {"ok": True, "checked": True, "exempt_count": len(names), "exempt_apps": names[:20], "store_exempt": any("microsoft.windowsstore" in n for n in low_names), "xbox_exempt": any("microsoft.gamingapp" in n or "microsoft.xbox" in n for n in low_names), "missing_core_uwp": [p for p, _ in _CORE_UWP_PACKAGES if not any(p.lower() in n for n in low_names)]}

def _is_loopback_proxy_target(proxy_host: str) -> bool:
    raw = (proxy_host or "").strip().lower()
    if not raw: return True
    segs = [s.split("=", 1)[-1].strip() for s in raw.split(";") if s.strip()]
    for seg in (segs or [raw]):
        h = seg.split("://", 1)[-1].rsplit("@", 1)[-1].split("/", 1)[0].strip()
        h = h[1:].split("]:", 1)[0] if (h.startswith("[") and "]:" in h) else (h.split(":", 1)[0] if h.count(":") == 1 else h.strip("[]"))
        h = h.rstrip(".")
        if h in _LOOPBACK_HOSTS: return True
        try:
            if ipaddress.ip_address(h).is_loopback: return True
        except ValueError: continue
    return False


def analyze_uwp_and_firewall(
    *, uwp_info: Optional[dict[str, Any]] = None, firewall_info: Optional[dict[str, Any]] = None,
    proxy_enable: bool = False, proxy_host: str = "", proxy_tun_active: bool = False,
    winhttp_info: Optional[dict[str, Any]] = None, selected_apps: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """结合防火墙配置档与 UWP 回环豁免状态，识别 Store/Xbox 回环代理阻断成因。"""
    uwp, fw = uwp_info or {}, firewall_info or {}
    uwp_checked = bool(uwp.get("ok") and uwp.get("checked", True))
    exempt_count = int(uwp.get("exempt_count", 0) or 0)
    low_apps = [n.lower() for n in (uwp.get("exempt_apps") or [])]
    store_exempt = bool(uwp.get("store_exempt")) if "store_exempt" in uwp else any("microsoft.windowsstore" in n for n in low_apps)
    xbox_exempt = bool(uwp.get("xbox_exempt")) if "xbox_exempt" in uwp else any("microsoft.gamingapp" in n or "microsoft.xbox" in n for n in low_apps)
    missing_core = list(uwp.get("missing_core_uwp") or [p for p, _ in _CORE_UWP_PACKAGES if not any(p.lower() in n for n in low_apps)])
    loopback_proxy = bool(proxy_enable and _is_loopback_proxy_target(proxy_host))
    store_xbox_selected = any(any(h in f"{a.get('id', '')} {a.get('name', '')}".lower() for h in _STORE_XBOX_APP_HINTS) for a in (selected_apps or []))
    winhttp_orphan = bool((winhttp_info or {}).get("orphan"))

    uwp_blocked = bool(uwp_checked and loopback_proxy and not proxy_tun_active and (exempt_count == 0 or (store_xbox_selected and (not store_exempt or not xbox_exempt))))
    causes: list[str] = []
    if uwp_blocked: causes.append("AppContainer 回环隔离：系统代理指向本机回环端口且未开启 TUN，但 UWP/Store/Xbox 缺少 CheckNetIsolation 回环豁免。")
    if winhttp_orphan: causes.append("WinHTTP 代理指向已失效端口：微软商店与系统下载服务依赖 WinHTTP 通道，死端口将直接报错 0x80072EFD。")
    if fw.get("has_blocking_risk"): causes.append("Windows 防火墙策略限制：当前活动配置档存在阻止出站或始终阻止入站，可能拦截代理内核与 Xbox 联机。")
    if loopback_proxy and not proxy_tun_active and (not store_exempt or not xbox_exempt): causes.append("未启用代理 TUN 透明接管：系统代理模式受 UWP 沙盒隔离限制，开启 TUN 或导入 UWP 回环豁免即可恢复。")

    issues: list[dict[str, str]] = []
    if fw.get("has_blocking_risk") and fw.get("findings"):
        f0 = fw["findings"][0]
        issues.append({"severity": "warning", "code": "WINDOWS_FIREWALL_BLOCK_RISK", "title": f0["title"], "detail": f0["detail"] + " " + f0["advice"]})
    if uwp_blocked:
        missing_txt = "、".join(missing_core[:3]) if missing_core else "Microsoft.WindowsStore / Microsoft.GamingApp"
        issues.append({"severity": "warning", "code": "UWP_LOOPBACK_BLOCKED", "title": "检测到 UWP / Microsoft Store / Xbox 回环代理被 Windows 沙盒阻断风险", "detail": f"系统代理已指向本机回环但未放行 {missing_txt}。可在代理客户端使用「UWP 回环解锁」或开启 TUN 模式，也可管理员运行 CheckNetIsolation LoopbackExempt -a -n=\"Microsoft.WindowsStore_8wekyb3d8bbwe\"。"})

    return {
        "uwp_checked": uwp_checked, "exempt_count": exempt_count, "store_exempt": store_exempt, "xbox_exempt": xbox_exempt,
        "missing_core_uwp": missing_core, "loopback_proxy_active": loopback_proxy, "uwp_loopback_blocked": uwp_blocked,
        "causes": causes, "copyable_commands": [f'CheckNetIsolation LoopbackExempt -a -n="{p}_8wekyb3d8bbwe"' for p in ("Microsoft.WindowsStore", "Microsoft.GamingApp") if p in missing_core][:2],
        "firewall": fw, "issues": issues,
    }


def analyze_enterprise_network(
    *, ca_env_info: Optional[dict[str, Any]] = None, network_base: Optional[dict[str, Any]] = None,
    tun_info: Optional[dict[str, Any]] = None, active_processes: Optional[list[str]] = None,
    proxy_enable: bool = False, override_patterns: Optional[list[str]] = None,
    captive_info: Optional[dict[str, Any]] = None, adapters: Optional[list[dict[str, Any]]] = None,
    env_vars: Optional[dict[str, str]] = None, path_exists: Callable[[str], bool] = os.path.exists,
    file_reader: Optional[Callable[[str], str]] = None, uwp_info: Optional[dict[str, Any]] = None,
    firewall_info: Optional[dict[str, Any]] = None, selected_apps: Optional[list[dict[str, Any]]] = None,
    winhttp_info: Optional[dict[str, Any]] = None, proxy_host: str = "",
) -> dict[str, Any]:
    """汇总校园网、企业网络、Windows 防火墙与 UWP 回环只读诊断。"""
    nb, tun = network_base or {}, tun_info or {}
    ca_res = inspect_enterprise_ca_env(ca_env_info=ca_env_info, env_vars=env_vars, path_exists=path_exists, file_reader=file_reader, active_processes=active_processes, proxy_active=proxy_enable)
    tun_has_proxy = any(str(t.get("connected")).lower() == "true" and is_proxy_tun_adapter_name(t.get("name") or "") for t in (tun.get("detected") or []))
    vpn_res = inspect_vpn_tunnel_adapters(adapters=adapters, active_interfaces=nb.get("active_interfaces"), default_gateways=nb.get("default_gateways"), tun_adapters=tun.get("detected"), sys_proxy_active=proxy_enable, proxy_tun_active=tun_has_proxy, active_processes=active_processes)
    portal_res = build_captive_portal_bypass_advice(captive_info=captive_info or nb.get("captive_portal"), override_patterns=override_patterns, proxy_enable=proxy_enable, dns_servers=nb.get("dns_servers"))
    uwp_fw_res = analyze_uwp_and_firewall(uwp_info=uwp_info, firewall_info=firewall_info, proxy_enable=proxy_enable, proxy_host=proxy_host, proxy_tun_active=vpn_res["proxy_tun_active"], winhttp_info=winhttp_info, selected_apps=selected_apps)
    issues: list[dict[str, str]] = []
    for flag, res, code, multi_title in (
        (ca_res["has_conflict"], ca_res, "ENTERPRISE_CA_CONFLICT", "企业/代理 CA 证书环境冲突"),
        (vpn_res["has_conflict"], vpn_res, "VPN_TUNNEL_SPLIT_CONFLICT", "多网卡 VPN 隧道分流冲突"),
    ):
        if flag:
            c0, cnt = res["conflicts"][0], len(res["conflicts"])
            issues.append({"severity": "warning", "code": code, "title": c0["title"] if cnt == 1 else f"检测到 {cnt} 项{multi_title}", "detail": "；".join(c["detail"] for c in res["conflicts"][:2])})
    issues.extend(uwp_fw_res["issues"])
    parts = [
        *(["企业CA(" + ", ".join(ca_res["enterprise_vendors"]) + ")"] if ca_res["enterprise_vendors"] else []),
        *(["活跃VPN(" + ", ".join(vpn_res["active_vpn_families"]) + ")"] if vpn_res["active_vpn_families"] else []),
        *(["检测到认证门户拦截"] if portal_res["detected"] else []),
        *(["防火墙出站/入站阻断风险"] if (firewall_info or {}).get("has_blocking_risk") else []),
        *(["UWP/Store回环受阻风险"] if uwp_fw_res["uwp_loopback_blocked"] else []),
    ]
    return {"ca_conflict": ca_res, "vpn_tunnels": vpn_res, "portal_bypass": portal_res, "uwp_firewall": uwp_fw_res, "issues": issues, "summary": " | ".join(parts) if parts else "未发现企业证书或 VPN 分流冲突"}
