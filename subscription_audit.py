"""离线 Clash/Mihomo 订阅体检、本机活规则源 (/providers/*) 与主流 Clash 客户端原生集成模块。

设计原则：
1. 纯本机离线解析：订阅 YAML 体检严格在内存完成，不联网、不落盘、结果彻底脱敏（绝不输出节点密码/UUID/服务器地址）；
2. 零 Fork 原生嵌入：面向 Clash Verge Rev / Clash Party (Mihomo Party) / FlClash / Clash Nyanpasu 提供标准
   `rule-provider`、`function main(config)` 覆写脚本与 `/embed` 内嵌面板指引；
3. 白名单安全写盘：一键导出/安装覆写脚本仅写入本机已检测到的 Clash 客户端配置目录，改前自动备份可回滚。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore

from app_store import AppRuleStore
from config import BACKUP_DIR, detect_known_client_configs
from net_probe import mask_user_path
from sub_audit_rules import _is_exposed_controller, maybe_audit_singbox_json

_MAX_SUBSCRIPTION_YAML_BYTES = 2 * 1024 * 1024

RECOMMENDED_FAKE_IP_FILTERS: tuple[str, ...] = (
    "*.lan",
    "*.local",
    "localhost.ptlogin2.qq.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "+.edu.cn",
    "time.*.com",
    "ntp.*.com",
    "+.stun.*.*",
    "+.stun.*.*.*",
)


def _collect_split_rules(app_store: Optional[AppRuleStore] = None, app_ids: Optional[list[str]] = None) -> tuple[list[str], list[str]]:
    """从规则库提取去重、互斥的 Clash classical 规则条目：(direct_entries, proxy_entries)。"""
    store = app_store or AppRuleStore(read_only=True)
    combined = store.get_combined_rules(app_ids=app_ids)

    direct_entries: list[str] = []
    proxy_entries: list[str] = []
    seen_direct: set[str] = set()
    seen_proxy: set[str] = set()
    forbidden_low = {str(x).strip().lower() for x in (combined.get("forbidden_bypass_patterns") or []) if str(x).strip()}

    for pat in combined.get("required_bypass_domains") or []:
        raw = str(pat or "").strip()
        if not raw or raw.lower() in forbidden_low:
            continue
        clean = raw.lstrip("*.").strip().lower()
        if not clean or clean in ("localhost", "127.*") or "*" in clean:
            continue
        rtype = "DOMAIN-SUFFIX" if raw.startswith("*.") else "DOMAIN"
        entry = f"{rtype},{clean}"
        if entry not in seen_direct:
            seen_direct.add(entry)
            direct_entries.append(entry)

    for ep in combined.get("endpoints") or []:
        host = str(ep.get("host") or "").strip().lower()
        route = str(ep.get("expected_route") or "").strip().lower()
        if not host or "." not in host:
            continue
        entry = f"DOMAIN,{host}"
        if route == "direct":
            if entry not in seen_direct:
                seen_direct.add(entry)
                direct_entries.append(entry)
        elif route == "proxy":
            if entry not in seen_proxy:
                seen_proxy.add(entry)
                proxy_entries.append(entry)

    return direct_entries, proxy_entries


def render_rule_provider_yaml(
    app_store: Optional[AppRuleStore] = None,
    route: str = "direct",
    app_ids: Optional[list[str]] = None,
) -> str:
    """生成本机标准 Clash/Mihomo classical rule-provider YAML。"""
    clean_route = str(route or "direct").strip().lower()
    if clean_route not in ("direct", "proxy"):
        raise ValueError(f"route 仅支持 direct 或 proxy，收到: {route}")
    direct_entries, proxy_entries = _collect_split_rules(app_store=app_store, app_ids=app_ids)
    items = direct_entries if clean_route == "direct" else proxy_entries
    title = "Direct Bypass Rules (国内直连与防误伤)" if clean_route == "direct" else "Proxy Accelerated Rules (海外加速端点)"
    lines = [
        f"# NetCompass Local Rule-Provider — {title}",
        "# Behavior: classical (Compatible with Mihomo / Clash Verge Rev / Clash Party / FlClash)",
        "payload:",
    ]
    for item in items:
        lines.append(f"  - {item}")
    return "\n".join(lines) + "\n"


def render_override_js(
    app_store: Optional[AppRuleStore] = None,
    server_port: int = 8766,
    *,
    include_fake_ip_fix: bool = True,
    app_ids: Optional[list[str]] = None,
) -> str:
    """生成同时兼容 Clash Verge Rev 扩展脚本与 Clash Party Override Hub 的标准 main(config) JS 脚本。"""
    direct_entries, proxy_entries = _collect_split_rules(app_store=app_store, app_ids=app_ids)
    direct_json = json.dumps(direct_entries, ensure_ascii=False, indent=2)
    proxy_json = json.dumps(proxy_entries, ensure_ascii=False, indent=2)
    fakeip_json = json.dumps(list(RECOMMENDED_FAKE_IP_FILTERS), ensure_ascii=False, indent=2)
    fakeip_flag = "true" if include_fake_ip_fix else "false"

    return (
        "// NetCompass · 网罗盘 动态覆写脚本 (v0.3.0)\n"
        "// 适用客户端：Clash Verge Rev（全局扩展脚本）/ Clash Party·Mihomo Party（覆写）/ FlClash\n"
        f"// 本机面板内嵌地址：http://127.0.0.1:{int(server_port)}/embed\n"
        "// 特性：安全前置注入直连/代理规则 + 智能识别主代理组（兼容 MATCH 回退与空组保护）+ 补全防断网 fake-ip-filter\n\n"
        "function _pickProxyGroup(config) {\n"
        "  const groups = Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : [];\n"
        "  const valid = groups.filter(g => g && typeof g.name === 'string' && g.name.trim());\n"
        "  if (valid.length === 0) return null;\n"
        "  const names = valid.map(g => g.name.trim());\n"
        "  const nameSet = new Set(names);\n"
        "  const preferred = ['PROXY', 'Proxy', '节点选择', '代理', '🚀 节点选择', '🔰 节点选择', '✈️ 节点选择', '手动切换'];\n"
        "  for (const cand of preferred) {\n"
        "    if (nameSet.has(cand)) return cand;\n"
        "  }\n"
        "  const rules = Array.isArray(config.rules) ? config.rules : [];\n"
        "  const matchRule = rules.find(r => typeof r === 'string' && /^\\s*MATCH\\s*,/i.test(r));\n"
        "  if (matchRule) {\n"
        "    const parts = matchRule.split(',').map(s => s.trim()).filter(Boolean);\n"
        "    const target = parts.length >= 2 ? parts[1] : '';\n"
        "    if (target && nameSet.has(target) && !/^(DIRECT|REJECT|GLOBAL)$/i.test(target)) return target;\n"
        "  }\n"
        "  const skipRe = /^(GLOBAL|DIRECT|REJECT)$/i;\n"
        "  const skipLocalRe = /(国内|直连|本地|广告|拦截|屏蔽|direct|reject|adblock)/i;\n"
        "  const sel = valid.find(g => String(g.type || '').toLowerCase() === 'select' && !skipRe.test(g.name.trim()) && !skipLocalRe.test(g.name.trim()));\n"
        "  if (sel) return sel.name.trim();\n"
        "  const fb = valid.find(g => !skipRe.test(g.name.trim()) && !skipLocalRe.test(g.name.trim()));\n"
        "  return fb ? fb.name.trim() : null;\n"
        "}\n\n"
        "function _ruleKey(rule) {\n"
        "  const parts = String(rule || '').split(',').map(s => s.trim());\n"
        "  if (parts.length < 2) return String(rule || '').trim().toLowerCase();\n"
        "  return `${parts[0].toUpperCase()},${parts[1].toLowerCase()}`;\n"
        "}\n\n"
        "function main(config, profileName) {\n"
        "  if (!config || typeof config !== 'object') return config;\n"
        "  const targetGroup = _pickProxyGroup(config);\n"
        f"  const directBase = {direct_json};\n"
        f"  const proxyBase = {proxy_json};\n"
        "  const extraRules = [\n"
        "    ...directBase.map(r => `${r},DIRECT`),\n"
        "    ...(targetGroup ? proxyBase.map(r => `${r},${targetGroup}`) : []),\n"
        "  ];\n"
        "  const existing = Array.isArray(config.rules) ? config.rules : [];\n"
        "  const existingKeys = new Set(existing.map(_ruleKey));\n"
        "  const toPrepend = extraRules.filter(r => !existingKeys.has(_ruleKey(r)));\n"
        "  config.rules = [...toPrepend, ...existing];\n\n"
        f"  if ({fakeip_flag} && config.dns && typeof config.dns === 'object' && String(config.dns['enhanced-mode'] || '').toLowerCase() === 'fake-ip') {{\n"
        "    const curFilters = Array.isArray(config.dns['fake-ip-filter']) ? config.dns['fake-ip-filter'] : [];\n"
        "    const filterSet = new Set(curFilters.map(x => String(x).trim().toLowerCase()));\n"
        f"    const recommended = {fakeip_json};\n"
        "    for (const item of recommended) {\n"
        "      if (!filterSet.has(item.toLowerCase())) {\n"
        "        curFilters.push(item);\n"
        "        filterSet.add(item.toLowerCase());\n"
        "      }\n"
        "    }\n"
        "    config.dns['fake-ip-filter'] = curFilters;\n"
        "  }\n"
        "  return config;\n"
        "}\n"
    )


def audit_subscription_yaml(raw_yaml_text: str) -> dict[str, Any]:
    """纯本地离线静态体检 Clash / Mihomo 订阅 YAML（绝不联网、绝不落盘、绝不回显节点密码/UUID/地址）。"""
    text = str(raw_yaml_text or "")
    if not text.strip():
        raise ValueError("请粘贴或拖入 Clash / Mihomo 订阅 YAML 或 sing-box JSON 配置内容")
    if len(text.encode("utf-8", errors="ignore")) > _MAX_SUBSCRIPTION_YAML_BYTES:
        raise ValueError("订阅配置超过 2 MB 安全上限，请先裁减后再离线体检")
    sb_res = maybe_audit_singbox_json(text)
    if sb_res is not None:
        return sb_res
    if yaml is None:
        raise RuntimeError("当前环境缺少 PyYAML，无法解析订阅 YAML")

    try:
        parsed = yaml.safe_load(text)
    except Exception as exc:
        raise ValueError(f"YAML 语法解析失败，请检查缩进或格式：{exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("订阅内容顶层不是有效的 YAML 对象（需要包含 proxies / rules / dns 等字段）")

    proxies = parsed.get("proxies") if isinstance(parsed.get("proxies"), list) else []
    proxy_providers = parsed.get("proxy-providers") if isinstance(parsed.get("proxy-providers"), dict) else {}
    groups = parsed.get("proxy-groups") if isinstance(parsed.get("proxy-groups"), list) else []
    rules = parsed.get("rules") if isinstance(parsed.get("rules"), list) else []
    dns_cfg = parsed.get("dns") if isinstance(parsed.get("dns"), dict) else {}
    tun_cfg = parsed.get("tun") if isinstance(parsed.get("tun"), dict) else {}

    issues: list[dict[str, str]] = []
    patch_merge_lines: list[str] = []

    # 1. 检测 proxies 合法性与重名节点
    proxy_names: list[str] = []
    dup_names: list[str] = []
    seen_p: set[str] = set()
    for p in proxies:
        if isinstance(p, dict) and p.get("name"):
            nm = str(p["name"]).strip()
            proxy_names.append(nm)
            low = nm.lower()
            if low in seen_p and nm not in dup_names:
                dup_names.append(nm)
            seen_p.add(low)
    if not proxies and not proxy_providers:
        issues.append(
            {
                "code": "EMPTY_PROXIES",
                "severity": "critical",
                "title": "未包含任何代理节点或 proxy-providers",
                "detail": "订阅中 proxies 与 proxy-providers 均为空，导入后所有代理策略组将无法连接外网。",
                "fix": "请检查订阅链接是否已过期、被截断，或确认导出格式为 Clash / Mihomo YAML。",
            }
        )
    if dup_names:
        issues.append(
            {
                "code": "DUPLICATE_PROXY_NAMES",
                "severity": "warning",
                "title": f"存在 {len(dup_names)} 组重名节点",
                "detail": f"检测到重复节点名称（如 {dup_names[0][:24]} 等），部分 Mihomo 内核版本会直接拒绝加载配置。",
                "fix": "在客户端覆写或订阅转换中开启节点去重 / 自动编号。",
            }
        )

    # 2. external-controller 暴露公网/局域网且无 secret 安全风险
    ext_ctrl = str(parsed.get("external-controller") or "").strip()
    has_secret = bool(str(parsed.get("secret") or "").strip())
    if _is_exposed_controller(ext_ctrl) and not has_secret:
        issues.append(
            {
                "code": "EXPOSED_CONTROLLER_NO_SECRET",
                "severity": "critical",
                "title": "external-controller 对全网卡开放且未设置 secret（高危）",
                "detail": f"配置中 external-controller 为 {ext_ctrl} 且未配置 secret，同局域网/校园网任何设备均可直接控制你的代理与读取连接记录。",
                "fix": "建议改为仅监听本机 `external-controller: 127.0.0.1:9097` 或设置高强度 secret。",
            }
        )
        patch_merge_lines.append("external-controller: 127.0.0.1:9097")

    # 3. fake-ip-filter 缺失检测（最常见的校园网/Windows假断网/游戏登录异常元凶）
    enhanced_mode = str(dns_cfg.get("enhanced-mode") or "").strip().lower()
    raw_filters = dns_cfg.get("fake-ip-filter") if isinstance(dns_cfg.get("fake-ip-filter"), list) else []
    filter_low = {str(x).strip().lower() for x in raw_filters if str(x).strip()}
    missing_filters: list[str] = []
    if enhanced_mode == "fake-ip":
        has_geosite_private = "geosite:private" in filter_low
        for req_f in ("*.lan", "*.local", "+.msftconnecttest.com", "+.msftncsi.com", "+.edu.cn"):
            if has_geosite_private and req_f in ("*.lan", "*.local"):
                continue
            alts = {req_f.lower(), req_f.replace("+.", "*.").lower(), req_f.replace("*.", "+.").lower()}
            if not (alts & filter_low):
                missing_filters.append(req_f)
        if missing_filters:
            issues.append(
                {
                    "code": "MISSING_FAKE_IP_FILTER",
                    "severity": "warning",
                    "title": f"Fake-IP 模式缺少 {len(missing_filters)} 项关键豁免规则",
                    "detail": f"缺失：{', '.join(missing_filters)}。容易导致 Windows 任务栏误报“无 Internet”、校园网认证页打不开或局域网设备连不上。",
                    "fix": "使用下方一键生成的覆写补丁自动补全推荐 fake-ip-filter 列表。",
                }
            )

    # 4. DNS 配置完整度、引导死锁与 TUN 依赖检查
    dns_enable = bool(dns_cfg.get("enable", False))
    tun_enable = bool(tun_cfg.get("enable", False))
    dns_bootstrap_deadlock = False
    dns_cn_slow_risk = False
    if tun_enable and not dns_enable:
        issues.append(
            {
                "code": "TUN_WITHOUT_DNS",
                "severity": "critical",
                "title": "开启了 TUN 虚拟网卡但未启用内核 DNS",
                "detail": "Mihomo / Clash 在 TUN 模式下强烈依赖 `dns.enable: true`，关闭内核 DNS 会导致大量域名无法解析或回环死循环。",
                "fix": "在配置或覆写中开启 `dns.enable: true` 并配置可靠的 `default-nameserver` 与国内分流 DNS。",
            }
        )
    elif dns_enable:
        nameservers = [str(x).strip() for x in (dns_cfg.get("nameserver") if isinstance(dns_cfg.get("nameserver"), list) else []) if str(x).strip()]
        fallback_ns = [str(x).strip() for x in (dns_cfg.get("fallback") if isinstance(dns_cfg.get("fallback"), list) else []) if str(x).strip()]
        proxy_srv_ns = [str(x).strip() for x in (dns_cfg.get("proxy-server-nameserver") if isinstance(dns_cfg.get("proxy-server-nameserver"), list) else []) if str(x).strip()]
        default_ns = [str(x).strip() for x in (dns_cfg.get("default-nameserver") if isinstance(dns_cfg.get("default-nameserver"), list) else []) if str(x).strip()]
        if not nameservers:
            issues.append(
                {
                    "code": "DNS_NO_NAMESERVER",
                    "severity": "warning",
                    "title": "内核 DNS 已开启但缺少 nameserver 列表",
                    "detail": "dns.nameserver 为空，可能导致域名解析退化或延迟升高。",
                    "fix": "至少配置国内 DoH/DNS（如 `https://dns.alidns.com/dns-query` / `223.5.5.5`）。",
                }
            )
        else:
            def _extract_dns_host(entry: str) -> str:
                cleaned = entry.split("#", 1)[0].strip()
                if "://" in cleaned:
                    try:
                        return (urlparse(cleaned).hostname or "").strip()
                    except ValueError:
                        return ""
                # strip optional port for IPv4/host:port or [v6]:port
                if cleaned.startswith("["):
                    return cleaned.split("]", 1)[0].lstrip("[")
                return cleaned.split(":", 1)[0].strip()

            def _is_ip_literal(host: str) -> bool:
                if not host:
                    return False
                try:
                    ipaddress.ip_address(host)
                    return True
                except ValueError:
                    return False

            has_domain_doh = any(
                "://" in ns
                and not ns.lower().startswith(("dhcp://", "rcode://"))
                and not _is_ip_literal(_extract_dns_host(ns))
                for ns in (*nameservers, *fallback_ns, *proxy_srv_ns)
            )
            has_ip_bootstrap = any(
                dn.lower() == "system"
                or dn.lower().startswith("dhcp://")
                or _is_ip_literal(_extract_dns_host(dn))
                for dn in default_ns
            )
            if has_domain_doh and not has_ip_bootstrap:
                dns_bootstrap_deadlock = True
                issues.append(
                    {
                        "code": "DNS_BOOTSTRAP_DEADLOCK",
                        "severity": "critical",
                        "title": "DoH/DoT 域名上游缺少纯 IP 引导 DNS（default-nameserver）",
                        "detail": "nameserver 使用了域名型加密 DNS（如 https://... 或 tls://...），但 default-nameserver 缺失或不含纯 IP 地址，内核可能无法自举解析 DoH 域名本身。",
                        "fix": "在 `dns.default-nameserver` 填入纯 IP 上游（如 `223.5.5.5`、`119.29.29.29`）。",
                    }
                )

            overseas_dns_hosts = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "dns.google", "cloudflare-dns.com", "dns.quad9.net"}
            ns_hosts = [_extract_dns_host(ns).lower() for ns in nameservers if _extract_dns_host(ns)]
            has_cn_policy = bool(dns_cfg.get("nameserver-policy") or dns_cfg.get("direct-nameserver") or dns_cfg.get("fallback"))
            if ns_hosts and all(h in overseas_dns_hosts for h in ns_hosts) and not has_cn_policy:
                dns_cn_slow_risk = True
                issues.append(
                    {
                        "code": "DNS_NO_CN_POLICY",
                        "severity": "warning",
                        "title": "主 DNS 全部为海外节点且未配置国内分流策略",
                        "detail": "所有域名均交由海外 DNS（如 8.8.8.8 / 1.1.1.1）解析且未设 `nameserver-policy`，国内网站与视频/游戏 CDN 可能被分配海外节点导致明显降速。",
                        "fix": "建议补充 `dns.nameserver-policy` 将 `geosite:cn` / `+.cn` 交由国内 DNS（如 `223.5.5.5`）解析。",
                    }
                )

    # 4.5 策略组结构校验：空策略组 + 3 色 DFS 循环引用检测（如 A -> B -> A 会直接导致 Mihomo 启动失败）
    defined_group_names = {str(g.get("name") or "").strip() for g in groups if isinstance(g, dict) and str(g.get("name") or "").strip()}
    rule_providers = parsed.get("rule-providers") if isinstance(parsed.get("rule-providers"), dict) else {}
    empty_groups: list[str] = []
    group_adj: dict[str, list[str]] = {}
    for g in groups:
        if not isinstance(g, dict):
            continue
        gname = str(g.get("name") or "").strip()
        if not gname:
            continue
        g_proxies = [str(x).strip() for x in (g.get("proxies") if isinstance(g.get("proxies"), list) else []) if str(x).strip()]
        g_use = [str(x).strip() for x in (g.get("use") if isinstance(g.get("use"), list) else []) if str(x).strip()]
        inc_all = bool(g.get("include-all") or g.get("include-all-proxies") or g.get("include-all-providers"))
        if not g_proxies and not g_use and not inc_all:
            empty_groups.append(gname)
        group_adj[gname] = [m for m in g_proxies if m in defined_group_names]

    if empty_groups:
        issues.append(
            {
                "code": "EMPTY_PROXY_GROUP",
                "severity": "warning",
                "title": f"发现 {len(empty_groups)} 个空策略组（未配置节点或 provider）",
                "detail": f"空策略组：{', '.join(empty_groups[:4])}，可能导致 Mihomo 启动报空组错误或无法切换出口。",
                "fix": "为这些策略组补充 `proxies` / `use` 或 `include-all: true`。",
            }
        )

    # 3-color DFS 检测策略组有向环（0=未访, 1=栈中, 2=已完成）
    dfs_color: dict[str, int] = {}
    cycle_path: list[str] = []

    def _dfs_cycle(u: str, stack: list[str]) -> bool:
        dfs_color[u] = 1
        stack.append(u)
        for v in group_adj.get(u, []):
            c = dfs_color.get(v, 0)
            if c == 1:
                idx = stack.index(v)
                cycle_path.extend(stack[idx:] + [v])
                return True
            if c == 0 and _dfs_cycle(v, stack):
                return True
        stack.pop()
        dfs_color[u] = 2
        return False

    for gn in group_adj:
        if dfs_color.get(gn, 0) == 0 and _dfs_cycle(gn, []):
            break
    if cycle_path:
        issues.append(
            {
                "code": "CIRCULAR_PROXY_GROUP",
                "severity": "critical",
                "title": "检测到策略组循环引用（会直接导致内核无法启动）",
                "detail": f"循环链：{' → '.join(cycle_path[:6])}。策略组彼此引用会导致 Mihomo 解析死循环报错。",
                "fix": "断开循环链中的相互引用，使出口最终落到具体节点或 DIRECT/REJECT。",
            }
        )

    # 5. 规则完整性、无效策略组/规则集引用与宽泛误伤检测
    rule_strs = [str(r).strip() for r in rules if str(r).strip()]
    has_match = any(r.split(",", 1)[0].strip().upper() in ("MATCH", "FINAL") for r in rule_strs)
    if rule_strs and not has_match:
        issues.append(
            {
                "code": "MISSING_MATCH_FALLBACK",
                "severity": "warning",
                "title": "分流规则缺少末尾 MATCH 兜底规则",
                "detail": "未在 rules 末尾发现 `MATCH,<策略组>` 兜底条目，未命中前置规则的海外新域名可能表现异常。",
                "fix": "在 rules 末尾补全 `MATCH,PROXY`（或你的主代理策略组名）。",
            }
        )

    if defined_group_names or (proxy_names and not proxy_providers):
        valid_targets = {"DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "PASS", "COMPATIBLE", "GLOBAL"} | defined_group_names | set(proxy_names)
        rule_modifiers = {"no-resolve", "src"}
        invalid_refs: list[str] = []
        seen_inv: set[str] = set()
        invalid_rp_refs: list[str] = []
        seen_rp: set[str] = set()
        for r in rule_strs:
            upper_r = r.upper()
            if upper_r.startswith(("AND,", "OR,", "NOT,", "SUB-RULE,")):
                continue
            parts = [p.strip() for p in r.split(",") if p.strip()]
            if len(parts) < 2:
                continue
            if parts[0].upper() == "RULE-SET" and len(parts) >= 3:
                rp_name = parts[1]
                if rp_name and rp_name not in rule_providers and rp_name not in seen_rp:
                    seen_rp.add(rp_name)
                    invalid_rp_refs.append(rp_name)
            while len(parts) > 2 and parts[-1].lower() in rule_modifiers:
                parts.pop()
            target = parts[-1]
            if target and target not in valid_targets and target.upper() not in valid_targets and target not in seen_inv:
                seen_inv.add(target)
                invalid_refs.append(target)
        if invalid_refs:
            sample_refs = ", ".join(invalid_refs[:4])
            issues.append(
                {
                    "code": "INVALID_RULE_GROUP_REF",
                    "severity": "critical",
                    "title": f"分流规则引用了 {len(invalid_refs)} 个不存在的策略组/节点",
                    "detail": f"检测到规则指向未定义目标：{sample_refs}。Mihomo / Clash 加载时通常会直接报 `proxy group not found` 导致配置失效。",
                    "fix": "修正 rules 中的策略组名称，或使用 NetCompass 覆写脚本自动匹配订阅真实主代理组。",
                }
            )
        if invalid_rp_refs:
            issues.append(
                {
                    "code": "INVALID_RULE_PROVIDER_REF",
                    "severity": "critical",
                    "title": f"RULE-SET 引用了 {len(invalid_rp_refs)} 个未定义的 rule-providers",
                    "detail": f"缺失的 rule-provider：{', '.join(invalid_rp_refs[:4])}，内核加载时会报 rule-provider not found。",
                    "fix": "在 `rule-providers:` 中补齐对应规则集定义，或删除失效的 `RULE-SET` 条目。",
                }
            )

    _direct_risk_domains = (
        "steampowered.com", "steamcommunity.com", "github.com", "openai.com",
        "anthropic.com", "claude.ai", "cursor.sh", "huggingface.co", "discord.com", "googleapis.com",
    )

    def _is_broad_direct_risk(rule_line: str) -> bool:
        parts = [p.strip().lower() for p in rule_line.split(",") if p.strip()]
        while len(parts) > 2 and parts[-1] in ("no-resolve", "src"):
            parts.pop()
        if len(parts) < 3 or parts[-1] != "direct":
            return False
        rtype, payload = parts[0], parts[1]
        # DOMAIN,api.steampowered.com,DIRECT 为精准端点直连，不误报；*.googleapis.cn 等国内域名也不误报
        if rtype == "domain" and payload == "api.steampowered.com":
            return False
        if payload in ("com", "org", "net"):
            return True
        if "openai" in payload and not payload.endswith(".cn"):
            return True
        return any(payload == d or payload.endswith("." + d) for d in _direct_risk_domains)

    broad_direct = [r for r in rule_strs if _is_broad_direct_risk(r)]
    if broad_direct:
        issues.append(
            {
                "code": "BROAD_DIRECT_RULE",
                "severity": "warning",
                "title": f"发现 {len(broad_direct)} 条可能误伤海外访问的 DIRECT 规则",
                "detail": f"样本：{'; '.join(broad_direct[:3])}。这些规则可能把原本需要走代理加速的海外服务强行拉回直连导致超时。",
                "fix": "通过 NetCompass 前置覆写脚本将目标域名显式指定走主代理策略组。",
            }
        )

    # 6. 端口冲突检测
    ports_used: dict[int, list[str]] = {}
    for pk in ("port", "socks-port", "mixed-port", "redir-port", "tproxy-port"):
        val = parsed.get(pk)
        try:
            pnum = int(val) if val is not None else 0
        except (TypeError, ValueError):
            pnum = 0
        if pnum > 0:
            ports_used.setdefault(pnum, []).append(pk)
    port_conflicts = [f"端口 {p} 同时被 {' & '.join(ks)} 占用" for p, ks in ports_used.items() if len(ks) > 1]
    if port_conflicts:
        issues.append(
            {
                "code": "DUPLICATE_INBOUND_PORT",
                "severity": "critical",
                "title": "入站监听端口冲突",
                "detail": "；".join(port_conflicts) + "，内核启动时会因端口已被占用报错失败。",
                "fix": "保留 `mixed-port: 7890` 即可，移除冲突的 `port` 或 `socks-port` 字段。",
            }
        )

    # 生成单一干净的 Merge 修复补丁（合并所有 dns: 子项；开启 dns.enable: true 时必带可用 nameserver 防坏补丁）
    dns_patch_lines: list[str] = []
    need_enable_dns = (tun_enable and not dns_enable) or (bool(missing_filters) and not dns_enable)
    if need_enable_dns:
        dns_patch_lines.extend([
            "  enable: true",
            "  default-nameserver:",
            "    - 223.5.5.5",
            "    - 119.29.29.29",
            "  nameserver:",
            "    - https://dns.alidns.com/dns-query",
        ])
    elif dns_bootstrap_deadlock:
        dns_patch_lines.extend([
            "  default-nameserver:",
            "    - 223.5.5.5",
            "    - 119.29.29.29",
        ])
    if dns_cn_slow_risk:
        dns_patch_lines.extend([
            "  nameserver-policy:",
            "    'geosite:cn,private':",
            "      - 223.5.5.5",
            "      - 119.29.29.29",
        ])
    if missing_filters:
        dns_patch_lines.append("  fake-ip-filter:")
        for mf in RECOMMENDED_FAKE_IP_FILTERS:
            dns_patch_lines.append(f"    - '{mf}'")

    if dns_patch_lines:
        patch_merge_lines.append("dns:")
        patch_merge_lines.extend(dns_patch_lines)

    if patch_merge_lines:
        merge_patch = "\n".join(patch_merge_lines)
    elif issues:
        merge_patch = "# 已检出需修正的策略组/规则结构问题（无法仅靠简单 Merge 补丁自动覆写），请按上方逐条建议修正原配置后重新体检。"
    else:
        merge_patch = "# 当前订阅结构良好，无需额外 Merge 补丁；如需同步 NetCompass 分流规则请使用右侧 override.js。"

    crit_cnt = sum(1 for i in issues if i["severity"] == "critical")
    warn_cnt = sum(1 for i in issues if i["severity"] == "warning")
    score = max(10, 100 - crit_cnt * 28 - warn_cnt * 12)

    return {
        "ok": True,
        "score": score,
        "summary": {
            "proxy_count": len(proxies),
            "proxy_provider_count": len(proxy_providers),
            "group_count": len(groups),
            "rule_count": len(rule_strs),
            "mode": str(parsed.get("mode") or "rule").lower(),
            "mixed_port": parsed.get("mixed-port") or parsed.get("port") or None,
            "dns_enable": dns_enable,
            "dns_mode": enhanced_mode or ("redir-host" if dns_enable else "off"),
            "tun_enable": tun_enable,
            "has_external_controller": bool(ext_ctrl),
            "has_secret": has_secret,
        },
        "issues": issues,
        "merge_patch_yaml": merge_patch,
        "privacy_note": "本次体检 100% 在本机内存完成，未上传、未落盘，且结果已剔除全部节点服务器地址与密码/UUID。",
        "message": (
            f"离线体检完成（评分 {score}/100）：共检出 {crit_cnt} 项高危、{warn_cnt} 项提醒。"
            if issues
            else f"离线体检完成（评分 {score}/100）：未发现明显订阅配置坑点（{len(proxies)} 节点 / {len(rule_strs)} 规则）。"
        ),
    }


def _detect_clash_override_targets(
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
) -> list[dict[str, Any]]:
    """严格白名单定位本机已安装的 Clash 生态客户端覆写落盘目录（不接受任意外部路径）。"""
    detected = configs_provider() if configs_provider is not None else detect_known_client_configs()
    targets: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for item in detected:
        raw_p = item.get("path")
        if not raw_p:
            continue
        cfg_p = Path(str(raw_p))
        if not cfg_p.exists():
            continue
        cname = str(item.get("client") or "")
        low = cname.lower()
        root_dir = cfg_p.parent

        if "verge" in low and "clash_verge" not in seen_keys:
            seen_keys.add("clash_verge")
            targets.append(
                {
                    "key": "clash_verge",
                    "client": "Clash Verge Rev",
                    "root_dir": root_dir,
                    "script_path": root_dir / "profiles" / "netcompass-override.js",
                    "script_path_masked": mask_user_path(root_dir / "profiles" / "netcompass-override.js"),
                    "import_tip": "打开 Clash Verge Rev → 订阅 (Profiles) → 全局扩展脚本 (Global Extend Script) 或新建 Script 载入该文件即可生效。",
                }
            )
        elif ("party" in low) and "clash_party" not in seen_keys:
            seen_keys.add("clash_party")
            targets.append(
                {
                    "key": "clash_party",
                    "client": cname,
                    "root_dir": root_dir,
                    "script_path": root_dir / "override" / "netcompass-override.js",
                    "script_path_masked": mask_user_path(root_dir / "override" / "netcompass-override.js"),
                    "import_tip": "打开 Clash Party (Mihomo Party) → 覆写 (Override) → 导入本地脚本或直接填入本机 URL，并在当前订阅中勾选启用。",
                }
            )
        elif "nyanpasu" in low and "clash_nyanpasu" not in seen_keys:
            seen_keys.add("clash_nyanpasu")
            targets.append(
                {
                    "key": "clash_nyanpasu",
                    "client": "Clash Nyanpasu",
                    "root_dir": root_dir,
                    "script_path": root_dir / "profiles" / "netcompass-override.js",
                    "script_path_masked": mask_user_path(root_dir / "profiles" / "netcompass-override.js"),
                    "import_tip": "打开 Clash Nyanpasu → Profiles → 全局脚本/链式覆写中启用该脚本。",
                }
            )
    return targets


def build_client_integration_guide(
    server_port: int = 8766,
    *,
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    """生成面向 Clash Verge Rev / Clash Party / FlClash / v2rayN 的零 Fork 原生嵌入地址与操作卡片。"""
    p = int(server_port)
    base = f"http://127.0.0.1:{p}"
    embed_url = f"{base}/embed"
    override_js_url = f"{base}/providers/override.js"
    direct_yaml_url = f"{base}/providers/direct.yaml"
    proxy_yaml_url = f"{base}/providers/proxy.yaml"

    detected = configs_provider() if configs_provider is not None else detect_known_client_configs()
    installable = _detect_clash_override_targets(configs_provider=lambda: detected)

    rule_provider_yaml = (
        "# 粘贴至 Clash Verge Rev (Merge) / Clash Party (YAML 覆写) 即可动态同步 NetCompass 规则\n"
        "rule-providers:\n"
        "  netcompass-direct:\n"
        "    type: http\n"
        "    behavior: classical\n"
        f"    url: \"{direct_yaml_url}\"\n"
        "    path: ./ruleset/netcompass-direct.yaml\n"
        "    interval: 600\n"
        "  netcompass-proxy:\n"
        "    type: http\n"
        "    behavior: classical\n"
        f"    url: \"{proxy_yaml_url}\"\n"
        "    path: ./ruleset/netcompass-proxy.yaml\n"
        "    interval: 600\n\n"
        "prepend-rules:\n"
        "  - RULE-SET,netcompass-direct,DIRECT\n"
        "  - RULE-SET,netcompass-proxy,PROXY\n"
    )

    clients = [
        {
            "key": "clash_verge",
            "name": "Clash Verge Rev",
            "stars": "140k+ ★",
            "ipc_support": "Win32 命名管道 \\\\.\\pipe\\verge-mihomo（免开端口零配置直连）",
            "embed_steps": f"1) 在 Clash Verge Rev 设置 → 外部控制 / Web UI 中新建面板，地址填入 `{embed_url}` 即可直接在客户端内打开 NetCompass 紧凑版；\n2) 在「订阅 → 全局扩展脚本」粘贴下方 `override.js` 或一键安装本地覆写脚本。",
            "override_url": override_js_url,
            "detected": any("verge" in str(c.get("client", "")).lower() for c in detected),
        },
        {
            "key": "clash_party",
            "name": "Clash Party (原 Mihomo Party)",
            "stars": "27k+ ★",
            "ipc_support": "Win32 命名管道 \\\\.\\pipe\\MihomoParty*（自动 UTF-16 识别，兼容中文用户名）",
            "embed_steps": f"1) 左侧「覆写 (Override)」→ 新建远程脚本，直接填入本机活地址 `{override_js_url}` 并在当前订阅勾选启用；\n2) 外部面板填入 `{embed_url}` 即可内嵌打开。",
            "override_url": override_js_url,
            "detected": any("party" in str(c.get("client", "")).lower() for c in detected),
        },
        {
            "key": "flclash",
            "name": "FlClash / CuteCloud",
            "stars": "55k+ ★",
            "ipc_support": "支持共享配置无损同步 + 本机 External Controller 回环对接",
            "embed_steps": f"1) 在本软件「3. 一键安全修复」可直接一键无损同步系统绕过白名单；\n2) 在 FlClash 的覆写/脚本功能中粘贴 `override.js` 或使用本机 `rule-provider` 地址 `{direct_yaml_url}`。",
            "override_url": override_js_url,
            "detected": any(k in str(c.get("client", "")).lower() for c in detected for k in ("flclash", "cutecloud")),
        },
        {
            "key": "v2rayn",
            "name": "v2rayN",
            "stars": "121k+ ★",
            "ipc_support": "支持 guiNConfig.json（v6/v7 嵌套结构）绕过白名单双向同步与便携版还原",
            "embed_steps": "v2rayN 使用 Xray/sing-box 核心（无 Clash REST API）；请在「3. 一键安全修复」使用一键同步白名单与 v2rayN JSON 路由片段导入。",
            "override_url": "",
            "detected": any("v2rayn" in str(c.get("client", "")).lower() for c in detected),
        },
    ]

    return {
        "ok": True,
        "server_port": p,
        "urls": {
            "embed": embed_url,
            "override_js": override_js_url,
            "direct_yaml": direct_yaml_url,
            "proxy_yaml": proxy_yaml_url,
        },
        "rule_provider_yaml": rule_provider_yaml,
        "clients": clients,
        "installable_targets": [
            {
                "key": t["key"],
                "client": t["client"],
                "script_path_masked": t["script_path_masked"],
                "exists": t["script_path"].exists(),
                "import_tip": t["import_tip"],
            }
            for t in installable
        ],
    }


def install_override_script_to_client(
    client_key: str,
    *,
    app_store: Optional[AppRuleStore] = None,
    server_port: int = 8766,
    dry_run: bool = False,
    backup_dir: Path = BACKUP_DIR,
    configs_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    """安全将 NetCompass 标准 override.js 写入本机已检测到的 Clash 客户端配置目录（改前自动备份）。"""
    wanted = str(client_key or "").strip().lower()
    targets = _detect_clash_override_targets(configs_provider=configs_provider)
    chosen = next((t for t in targets if t["key"] == wanted), None)
    if chosen is None:
        raise FileNotFoundError(
            f"未在本机检测到目标客户端（{wanted}）的配置目录，请先安装/启动对应客户端，或直接复制下方 override.js 手动粘贴。"
        )

    script_content = render_override_js(app_store=app_store, server_port=server_port, include_fake_ip_fix=True)
    target_path: Path = chosen["script_path"]
    existed_before = target_path.exists()
    old_content = target_path.read_text(encoding="utf-8", errors="replace") if existed_before else ""

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "client": chosen["client"],
            "script_path_masked": chosen["script_path_masked"],
            "will_overwrite": existed_before,
            "changed": (not existed_before) or (old_content != script_content),
            "bytes": len(script_content.encode("utf-8")),
            "import_tip": chosen["import_tip"],
            "message": f"预演：将在 {chosen['script_path_masked']} {'更新' if existed_before else '新建'} NetCompass 覆写脚本（{len(script_content.splitlines())} 行）。",
        }

    backup_path = ""
    if existed_before:
        from repair import _save_backup_kind

        backup_path = _save_backup_kind(
            {
                "kind": "client_config",
                "client": chosen["client"],
                "config_kind": "override_js",
                "target_path": str(target_path),
                "target_path_masked": chosen["script_path_masked"],
                "sha256_before": hashlib.sha256(old_content.encode("utf-8")).hexdigest(),
                "added_domains": [],
                "removed_domains": [],
                "original_content": old_content,
            },
            prefix="client-backup",
            backup_dir=backup_dir,
        )

    target_path.parent.mkdir(parents=True, exist_ok=True)
    from repair import _append_audit_log, _atomic_write_text

    _atomic_write_text(target_path, script_content)
    _append_audit_log(
        "install_override_script",
        f"client={chosen['client']} path={chosen['script_path_masked']} overwritten={existed_before}",
        backup_dir=backup_dir,
    )
    return {
        "ok": True,
        "changed": True,
        "client": chosen["client"],
        "script_path_masked": chosen["script_path_masked"],
        "backup_path": backup_path,
        "backup_filename": Path(backup_path).name if backup_path else "",
        "import_tip": chosen["import_tip"],
        "message": f"已将 NetCompass 覆写脚本安全写入「{chosen['client']}」（{chosen['script_path_masked']}）。{chosen['import_tip']}",
    }
