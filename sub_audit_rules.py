"""sing-box 离线 JSON 配置静态审计规则引擎（纯内存、防 DoS 嵌套、零凭据回显）。"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Optional
from urllib.parse import urlparse

_MAX_SINGBOX_JSON_BYTES = 2 * 1024 * 1024
_MAX_JSON_NESTING_DEPTH = 48
_JSON_SCAN_RE = re.compile(r'\\.|"|[{}\[\]]')
_SECRET_KEYS = frozenset({"password", "uuid", "private_key", "pre_shared_key", "token", "secret", "auth_str", "short_id"})
_BUILTIN_OUTBOUND_TYPES = frozenset({"direct", "block", "dns"})
_GROUP_OUTBOUND_TYPES = frozenset({"selector", "urltest"})
_DOMAIN_RULE_KEYS = frozenset({"domain", "domain_suffix", "domain_keyword", "domain_regex", "geosite", "rule_set", "protocol"})


def _issue(code: str, severity: str, title: str, detail: str, fix: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "title": title, "detail": detail, "fix": fix}


def _assert_safe_json_depth(text: str, max_depth: int = _MAX_JSON_NESTING_DEPTH) -> None:
    """迭代式括号深度扫描，在 json.loads 前拦截深层嵌套 DoS 载荷（零递归）。"""
    depth = 0
    in_str = False
    for m in _JSON_SCAN_RE.finditer(text):
        tok = m.group(0)
        if in_str:
            if tok == '"':
                in_str = False
            continue
        if tok == '"':
            in_str = True
        elif tok in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON 嵌套层数超过安全上限（>{max_depth} 层），已拒绝解析以防 DoS")
        elif tok in "}]":
            depth = max(0, depth - 1)


def _parse_singbox_json(raw_json_text: str) -> dict[str, Any]:
    text = str(raw_json_text or "").lstrip("\ufeff").strip()
    if not text:
        raise ValueError("请粘贴或拖入 sing-box JSON 配置内容")
    if len(text.encode("utf-8", errors="ignore")) > _MAX_SINGBOX_JSON_BYTES:
        raise ValueError("sing-box 配置超过 2 MB 安全上限，请先裁减后再离线体检")
    _assert_safe_json_depth(text)
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError, MemoryError) as exc:
        raise ValueError(f"sing-box JSON 语法解析失败：{exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("sing-box 配置顶层必须是 JSON 对象（object）")
    return parsed


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _extract_host(raw: Any) -> str:
    s = str(raw or "").strip()
    low = s.lower()
    if not s or low in ("local", "fakeip") or low.startswith(("dhcp://", "rcode://")):
        return ""
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").strip().lower()
        except ValueError:
            return ""
    if s.startswith("["):
        return s.split("]", 1)[0].lstrip("[").strip().lower()
    if s.count(":") == 1:
        host_part, port_part = s.split(":", 1)
        if port_part.strip().isdigit() or host_part == "":
            return host_part.strip().lower()
    return low


def _is_non_resolving_dns(srv: dict[str, Any]) -> bool:
    stype = str(srv.get("type") or "").strip().lower()
    addr = str(srv.get("server") if srv.get("server") else (srv.get("address") or "")).strip().lower()
    return stype in ("fakeip", "rcode") or addr == "fakeip" or addr.startswith("rcode://")


def _has_any_outbound(val: Any) -> bool:
    if isinstance(val, list):
        return any(str(x or "").strip() == "any" for x in val)
    return str(val or "").strip() == "any"


def _is_exposed_controller(ext_ctrl: str) -> bool:
    s = str(ext_ctrl or "").strip()
    if not s:
        return False
    if s.startswith(("0.0.0.0:", "[::]:", ":")):
        return True
    host = _extract_host(s)
    if host in ("", "0.0.0.0", "::"):
        return True
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host not in ("localhost", "ip6-localhost") and not host.endswith(".localhost")


def _collect_secret_locations(parsed: dict[str, Any]) -> list[str]:
    """迭代扫描明文敏感凭据字段路径（绝不收集值或服务器地址）。"""
    found: list[str] = []
    stack: list[tuple[Any, str]] = [(parsed, "")]
    while stack:
        node, prefix = stack.pop()
        if isinstance(node, dict):
            for k in reversed(list(node.keys())):
                v, k_str = node[k], str(k)
                k_low, path = k_str.lower(), f"{prefix}.{k_str}" if prefix else k_str
                if (k_low in _SECRET_KEYS or k_low == "auth") and isinstance(v, (str, int, float)) and str(v).strip():
                    found.append(path)
                elif isinstance(v, (dict, list)):
                    stack.append((v, path))
        elif isinstance(node, list):
            for idx in range(len(node) - 1, -1, -1):
                if isinstance(node[idx], (dict, list)):
                    stack.append((node[idx], f"{prefix}[{idx}]"))
    return found


def _expand_reachable_outbounds(start_tag: str, outbound_by_tag: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    visited: set[str] = set()
    queue: list[str] = [start_tag] if start_tag else []
    result: list[dict[str, Any]] = []
    while queue:
        tag = queue.pop(0)
        if tag in visited or tag not in outbound_by_tag:
            continue
        visited.add(tag)
        ob = outbound_by_tag[tag]
        result.append(ob)
        refs = [ob.get("detour")] + (ob.get("outbounds") if isinstance(ob.get("outbounds"), list) else [])
        queue.extend(str(x).strip() for x in refs if str(x or "").strip() and str(x).strip() not in visited)
    return result


def _detect_outbound_cycle(outbound_by_tag: dict[str, dict[str, Any]]) -> list[str]:
    def _nbrs(ob: dict[str, Any]) -> list[str]:
        raw = [ob.get("detour")] + (ob.get("outbounds") if isinstance(ob.get("outbounds"), list) else [])
        return [str(x).strip() for x in raw if str(x or "").strip() in outbound_by_tag]

    color: dict[str, int] = {}
    stack: list[str] = []
    for root in outbound_by_tag:
        if color.get(root, 0) != 0:
            continue
        color[root] = 1
        stack.append(root)
        frames: list[tuple[str, list[str], int]] = [(root, _nbrs(outbound_by_tag[root]), 0)]
        while frames:
            u, nbrs, idx = frames[-1]
            if idx >= len(nbrs):
                frames.pop(); stack.pop(); color[u] = 2
                continue
            frames[-1] = (u, nbrs, idx + 1)
            v = nbrs[idx]
            c = color.get(v, 0)
            if c == 1:
                return stack[stack.index(v):] + [v]
            if c == 0:
                color[v] = 1; stack.append(v); frames.append((v, _nbrs(outbound_by_tag[v]), 0))
    return []


def _audit_parsed_singbox(parsed: dict[str, Any]) -> dict[str, Any]:
    inbounds = [i for i in (parsed.get("inbounds") or []) if isinstance(i, dict)]
    endpoints = [e for e in (parsed.get("endpoints") or []) if isinstance(e, dict)]
    outbounds = [o for o in (parsed.get("outbounds") or []) if isinstance(o, dict)]
    dns_cfg = parsed.get("dns") if isinstance(parsed.get("dns"), dict) else {}
    route_cfg = parsed.get("route") if isinstance(parsed.get("route"), dict) else {}
    exp_cfg = parsed.get("experimental") if isinstance(parsed.get("experimental"), dict) else {}

    dns_servers = [s for s in (dns_cfg.get("servers") or []) if isinstance(s, dict)]
    dns_rules = [r for r in (dns_cfg.get("rules") or []) if isinstance(r, dict)]
    route_rules = [r for r in (route_cfg.get("rules") or []) if isinstance(r, dict)]
    rule_sets = [rs for rs in (route_cfg.get("rule_set") or []) if isinstance(rs, dict)]

    outbound_by_tag = {str(ob["tag"]).strip(): ob for ob in [*endpoints, *outbounds] if str(ob.get("tag") or "").strip()}
    outbound_tags = set(outbound_by_tag.keys())
    proxy_count = sum(1 for ob in outbounds if str(ob.get("type") or "").strip().lower() not in (_BUILTIN_OUTBOUND_TYPES | _GROUP_OUTBOUND_TYPES)) + len(endpoints)
    group_count = sum(1 for ob in outbounds if str(ob.get("type") or "").strip().lower() in _GROUP_OUTBOUND_TYPES)

    issues: list[dict[str, str]] = []
    patch_obj: dict[str, Any] = {}

    if not outbounds and not endpoints:
        issues.append(_issue("SINGBOX_EMPTY_OUTBOUNDS", "critical", "sing-box 配置缺少有效的 outbounds 出站节点", "outbounds 为空，sing-box 内核无法转发任何流量（至少需要 proxy / direct 等出站）。", "在 `outbounds` 中补充代理节点及 `direct` / `block` 出站定义。"))

    empty_groups = [
        str(ob.get("tag") or f"outbounds[{idx}]")
        for idx, ob in enumerate(outbounds)
        if str(ob.get("type") or "").strip().lower() in _GROUP_OUTBOUND_TYPES
        and not [m for m in (ob.get("outbounds") or []) if str(m or "").strip()]
    ]
    if empty_groups:
        issues.append(_issue("SINGBOX_EMPTY_OUTBOUND_GROUP", "warning", f"发现 {len(empty_groups)} 个空出站策略组", f"空策略组：{', '.join(empty_groups[:4])}，内核加载时会因成员为空报错。", "为 `selector` / `urltest` 策略组的 `outbounds` 列表补齐出站 tag。"))

    # 悬空 detour / outbound / rule_set / DNS 引用与出站循环检测
    dangling: list[str] = []
    rule_set_tags = {str(rs.get("tag") or "").strip() for rs in rule_sets if str(rs.get("tag") or "").strip()}
    dns_tags = {str(s.get("tag") or "").strip() for s in dns_servers if str(s.get("tag") or "").strip()}
    for idx, ep in enumerate(endpoints):
        tag = str(ep.get("tag") or f"endpoints[{idx}]").strip()
        det = str(ep.get("detour") or "").strip()
        if det and (det not in outbound_tags or det == tag):
            dangling.append(f"{tag}.detour->{det}")
    for idx, ob in enumerate(outbounds):
        tag = str(ob.get("tag") or f"outbounds[{idx}]").strip()
        det = str(ob.get("detour") or "").strip()
        if det and (det not in outbound_tags or det == tag):
            dangling.append(f"{tag}.detour->{det}")
        if str(ob.get("type") or "").strip().lower() in _GROUP_OUTBOUND_TYPES and isinstance(ob.get("outbounds"), list):
            members = [str(m).strip() for m in ob["outbounds"] if str(m or "").strip()]
            dangling.extend(f"{tag}->{m}" for m in members if m not in outbound_tags)
            def_tag = str(ob.get("default") or "").strip()
            if def_tag and (def_tag not in outbound_tags or (members and def_tag not in members)):
                dangling.append(f"{tag}.default->{def_tag}")
    dangling.extend(f"dns[{srv.get('tag') or idx}].detour->{str(srv.get('detour')).strip()}" for idx, srv in enumerate(dns_servers) if str(srv.get("detour") or "").strip() and str(srv.get("detour")).strip() not in outbound_tags)
    dangling.extend(f"route.rules[{idx}]->{str(rr.get('outbound')).strip()}" for idx, rr in enumerate(route_rules) if str(rr.get("outbound") or "").strip() and str(rr.get("outbound")).strip() not in outbound_tags)
    for idx, rr in enumerate(route_rules):
        rs_val = rr.get("rule_set")
        rs_refs = [str(x).strip() for x in rs_val] if isinstance(rs_val, list) else ([str(rs_val).strip()] if isinstance(rs_val, str) else [])
        dangling.extend(f"route.rules[{idx}].rule_set->{r}" for r in rs_refs if r and r not in rule_set_tags)
    route_final = str(route_cfg.get("final") or "").strip()
    if route_final and route_final not in outbound_tags:
        dangling.append(f"route.final->{route_final}")
    dangling.extend(f"rule_set[{rs.get('tag') or idx}].download_detour->{str(rs.get('download_detour')).strip()}" for idx, rs in enumerate(rule_sets) if str(rs.get("download_detour") or "").strip() and str(rs.get("download_detour")).strip() not in outbound_tags)
    if dns_servers or dns_rules or dns_cfg.get("final"):
        dns_final_raw = str(dns_cfg.get("final") or "").strip()
        if dns_final_raw and dns_final_raw not in dns_tags:
            dangling.append(f"dns.final->{dns_final_raw}")
        for idx, dr in enumerate(dns_rules):
            srv_val = dr.get("server")
            srv_refs = [str(x).strip() for x in srv_val] if isinstance(srv_val, list) else ([str(srv_val).strip()] if isinstance(srv_val, str) else [])
            dangling.extend(f"dns.rules[{idx}].server->{sr}" for sr in srv_refs if sr and sr not in dns_tags)
    if dangling:
        issues.append(_issue("SINGBOX_DANGLING_DETOUR", "critical", f"检测到 {len(dangling)} 处悬空 detour / 出站 / 规则引用", f"未定义或自引用的标签：{', '.join(dangling[:5])}，sing-box 启动时会直接报 tag not found。", "核对并补齐缺失的 `outbounds[].tag` / `route.rule_set[].tag` / `dns.servers[].tag`，或移除失效引用。"))

    cycle_path = _detect_outbound_cycle(outbound_by_tag)
    if cycle_path:
        issues.append(_issue("SINGBOX_CIRCULAR_OUTBOUND_REF", "critical", "检测到出站策略组/detour 循环引用", f"循环链：{' -> '.join(cycle_path[:6])}，会导致 sing-box 启动校验失败。", "断开循环链，使出站或 detour 最终落到具体代理节点或 direct。"))

    # DNS detour 回环检测
    def _is_direct_tag(tag: str) -> bool:
        if not tag:
            return True
        ob = outbound_by_tag.get(tag)
        return (str(ob.get("type") or "").strip().lower() == "direct") if ob else (tag.lower() == "direct")

    def _dns_uses_domain(srv: dict[str, Any]) -> bool:
        if str(srv.get("type") or "").strip().lower() in ("local", "fakeip", "dhcp"):
            return False
        host = _extract_host(srv.get("server") if srv.get("server") else srv.get("address"))
        return bool(host) and not _is_ip_literal(host)

    def _resolver_tag(val: Any) -> str:
        if isinstance(val, dict):
            return str(val.get("server") or val.get("tag") or "").strip()
        return str(val or "").strip()

    non_resolving_dns_tags = {
        str(s.get("tag") or "").strip()
        for s in dns_servers
        if str(s.get("tag") or "").strip() and _is_non_resolving_dns(s)
    }
    direct_dns_tags = {
        str(s.get("tag") or "").strip()
        for s in dns_servers
        if str(s.get("tag") or "").strip()
        and _is_direct_tag(str(s.get("detour") or "").strip())
        and not _dns_uses_domain(s)
        and not _is_non_resolving_dns(s)
    }
    has_any_direct_dns_rule = any(
        _has_any_outbound(r.get("outbound")) and str(r.get("server") or "").strip() in direct_dns_tags
        for r in dns_rules
    )
    has_direct_default_dr = _resolver_tag(route_cfg.get("default_domain_resolver")) in direct_dns_tags
    dns_final = str(dns_cfg.get("final") or "").strip() or (str(dns_servers[0].get("tag") or "").strip() if dns_servers else "")

    loop_details: list[str] = []
    for idx, srv in enumerate(dns_servers):
        s_tag = str(srv.get("tag") or f"dns[{idx}]").strip()
        det = str(srv.get("detour") or "").strip()
        resolver_ref = _resolver_tag(srv.get("domain_resolver") or srv.get("address_resolver"))
        if resolver_ref and (resolver_ref == s_tag or resolver_ref in non_resolving_dns_tags):
            loop_details.append(f"{s_tag} 的 resolver={resolver_ref} 自引用或指向非解析型 DNS")
            continue
        if not det or _is_direct_tag(det):
            continue
        det_ob = outbound_by_tag.get(det)
        if det_ob and str(det_ob.get("type") or "").strip().lower() == "dns":
            loop_details.append(f"{s_tag}.detour->{det}(dns出站)")
            continue
        if _dns_uses_domain(srv) and resolver_ref not in direct_dns_tags and not has_any_direct_dns_rule and not has_direct_default_dr:
            loop_details.append(f"{s_tag} 使用域名上游经 {det} 代理且缺少直连引导 DNS")
            continue
        for ob in _expand_reachable_outbounds(det, outbound_by_tag):
            ob_dr = _resolver_tag(ob.get("domain_resolver"))
            if ob_dr == s_tag or (ob_dr and ob_dr in non_resolving_dns_tags):
                loop_details.append(f"{s_tag}.detour->{det} 与出站 domain_resolver={ob_dr} 存在回环或指向非解析型 DNS")
                break
            ob_host = _extract_host(ob.get("server"))
            if ob_host and not _is_ip_literal(ob_host) and ob_dr not in direct_dns_tags and s_tag == dns_final and not has_any_direct_dns_rule and not has_direct_default_dr:
                loop_details.append(f"默认 DNS {s_tag} 经 {det} 代理但节点服务器为域名且无直连引导规则")
                break
    if loop_details:
        issues.append(_issue("SINGBOX_DNS_DETOUR_LOOP", "critical", "检测到 DNS detour 代理回环风险", f"问题链路：{'; '.join(loop_details[:3])}。解析代理服务器域名或 DoH 域名本身会触发无限自举死循环。", "添加直连纯 IP DNS（如 223.5.5.5 / local），并设置 `address_resolver`/`domain_resolver` 或 `dns.rules` (`outbound: \"any\"`) 指向直连 DNS。"))
        patch_obj["dns_loop_fix"] = {"route": {"default_domain_resolver": "local"}, "dns": {"servers": [{"tag": "local", "type": "udp", "server": "223.5.5.5", "detour": "direct"}]}}

    # TUN auto_route 与系统代理双开冲突 & 缺失 sniff
    tun_inbounds = [i for i in inbounds if str(i.get("type") or "").strip().lower() == "tun"]
    tun_enable = bool(tun_inbounds)
    has_auto_route = any(bool(i.get("auto_route")) for i in tun_inbounds)
    sysproxy_tags = [str(i.get("tag") or i.get("type") or "inbound") for i in inbounds if bool(i.get("set_system_proxy"))]
    if has_auto_route and sysproxy_tags:
        issues.append(_issue("SINGBOX_TUN_SYSPROXY_CONFLICT", "critical", "TUN auto_route 与系统代理（set_system_proxy）双开冲突", f"TUN 已开启 `auto_route: true`，同时入站 {', '.join(sysproxy_tags[:3])} 开启了 `set_system_proxy: true`，会导致流量双层劫持、回环或游戏 UDP 异常。", "使用 TUN 模式时请关闭混合/HTTP 入站的 `set_system_proxy: false`（仅保留 TUN `auto_route`）。"))
        patch_obj["set_system_proxy"] = False

    inbound_sniff = any(bool(i.get("sniff")) for i in inbounds)
    rule_sniff = any(str(r.get("action") or "").strip().lower() == "sniff" for r in route_rules)
    has_domain_or_proto = any(k in r for r in (route_rules + dns_rules) for k in _DOMAIN_RULE_KEYS)
    if inbounds and not inbound_sniff and not rule_sniff and (has_domain_or_proto or tun_enable):
        issues.append(_issue("SINGBOX_MISSING_SNIFF", "warning", "未开启协议/域名嗅探（sniff），分流规则可能失效", "未在入站设置 `sniff: true`（或 sing-box 1.11+ `route.rules` 首部 `{\"action\": \"sniff\"}`），TUN/SOCKS 纯 IP 连接将无法命中域名或协议分流。", "在 `route.rules` 最前方加入 `{\"action\": \"sniff\"}` 或在对应 inbound 开启 `\"sniff\": true`。"))
        patch_obj["route_prepend_rule"] = {"action": "sniff"}

    # clash_api 暴露检测与明文敏感字段提示
    clash_api = exp_cfg.get("clash_api") if isinstance(exp_cfg.get("clash_api"), dict) else {}
    ext_ctrl = str(clash_api.get("external_controller") or "").strip()
    has_secret = bool(str(clash_api.get("secret") or "").strip())
    if _is_exposed_controller(ext_ctrl) and not has_secret:
        issues.append(_issue("EXPOSED_CONTROLLER_NO_SECRET", "critical", "clash_api.external_controller 对全网卡开放且未设置 secret（高危）", f"监听地址 {ext_ctrl} 未配置 secret，局域网设备可直接操控内核与读取连接记录。", "改为 `127.0.0.1:9090` 并配置高强度 `secret`。"))
        patch_obj["clash_api"] = {"external_controller": "127.0.0.1:9090"}

    secret_locs = _collect_secret_locations(parsed)
    if secret_locs:
        issues.append(_issue("SINGBOX_PLAINTEXT_SECRETS", "info", f"检测到 {len(secret_locs)} 处明文凭据/密钥字段（报告已脱敏）", f"字段位置：{', '.join(secret_locs[:6])}{' 等' if len(secret_locs) > 6 else ''}。本次离线体检未回显任何密钥、UUID 或节点地址。", "分享或提交至 Git 仓库前，请移除或脱敏上述明文凭据与节点地址。"))

    crit_cnt = sum(1 for i in issues if i["severity"] == "critical")
    warn_cnt = sum(1 for i in issues if i["severity"] == "warning")
    info_cnt = sum(1 for i in issues if i["severity"] == "info")
    score = max(10, 100 - crit_cnt * 28 - warn_cnt * 12)
    has_fakeip = bool(isinstance(dns_cfg.get("fakeip"), dict) and dns_cfg["fakeip"].get("enabled")) or any(
        str(s.get("type") or "").lower() == "fakeip" or str(s.get("address") or "").lower() == "fakeip" for s in dns_servers
    )
    return {
        "ok": True,
        "format": "sing-box",
        "score": score,
        "summary": {
            "format": "sing-box",
            "proxy_count": proxy_count,
            "group_count": group_count,
            "rule_count": len(route_rules) + len(dns_rules),
            "mode": "tun" if tun_enable else "rule",
            "mixed_port": next((i.get("listen_port") for i in inbounds if str(i.get("type") or "").lower() in ("mixed", "http")), None),
            "dns_enable": bool(dns_servers),
            "dns_mode": "fakeip" if has_fakeip else ("configured" if dns_servers else "off"),
            "tun_enable": tun_enable,
            "has_external_controller": bool(ext_ctrl),
            "has_secret": has_secret,
            "sensitive_fields_count": len(secret_locs),
        },
        "issues": issues,
        "merge_patch_yaml": json.dumps(patch_obj, ensure_ascii=False, indent=2) if patch_obj else "// 当前 sing-box 配置结构良好，无需额外修复补丁。",
        "privacy_note": "本次 sing-box 离线体检 100% 在本机内存完成，未上传、未落盘，且结果已剔除全部节点地址与密码/UUID/私钥。",
        "message": (
            f"sing-box 离线体检完成（评分 {score}/100）：检出 {crit_cnt} 项高危、{warn_cnt} 项提醒、{info_cnt} 项安全提示。"
            if (crit_cnt or warn_cnt)
            else f"sing-box 离线体检完成（评分 {score}/100）：未发现配置冲突或回环陷阱（{proxy_count} 节点 / {len(route_rules)} 路由规则）。"
        ),
    }


def audit_singbox_json(raw_json_text: str) -> dict[str, Any]:
    """纯本地离线静态审计 sing-box JSON 配置（防深层嵌套 DoS、零凭据回显）。"""
    return _audit_parsed_singbox(_parse_singbox_json(raw_json_text))


def maybe_audit_singbox_json(raw_text: str) -> Optional[dict[str, Any]]:
    """当输入疑似 JSON 时安全解析并按 sing-box 审计；若是流式 Clash JSON/YAML 则返回 None 交由原流程。"""
    if not str(raw_text or "").lstrip("\ufeff").lstrip().startswith("{"):
        return None
    parsed = _parse_singbox_json(raw_text)
    if any(k in parsed for k in ("proxies", "proxy-groups", "proxy-providers")) and not any(k in parsed for k in ("outbounds", "inbounds", "route")):
        return None
    return _audit_parsed_singbox(parsed)
