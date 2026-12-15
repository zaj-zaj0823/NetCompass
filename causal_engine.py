"""有向五层因果依赖与并发多根因加权推理引擎：支持显式权重打分、置信度分级与多独立根因排序。"""

from __future__ import annotations

import re
from typing import Any, Optional

# 上游层到下游层优先级定义：(issue_code, 所属网络层, 修复动作 ID, 通俗根因解释, 对下游造成什么连带现象)
ROOT_CAUSE_PRIORITY: list[tuple[str, str, Optional[str], str, str]] = [
    ("NETWORK_UNREACHABLE_ALL", "Layer 0 · 物理网卡 / 全网基准", "flush_dns",
     "本机基础网络或系统时间 / 防火墙阻断了所有出站通道。",
     "直接导致直连与代理通道双双失效，使下方所有网站与软件均显示超时。"),
    ("CAPTIVE_PORTAL_DETECTED", "Layer 0 · 校园网 / 公共 Wi-Fi 认证门户", "gateway_check",
     "当前网络处于未登录的校园网或酒店/公共 Wi-Fi 认证门户（Captive Portal）拦截态。",
     "未完成网页认证前，所有直连与代理加密握手都会被劫持或失败，请先打开浏览器完成登录认证。"),
    ("PROXY_PORT_MISMATCH", "Layer 3 · 系统代理端口错配", "repoint_proxy",
     "系统代理开关指向了已关闭的旧端口，但检测到本机另一代理端口正在活跃监听。",
     "所有走系统代理的软件因连向死端口而断网，一键改指到存活端口即可秒级恢复。"),
    ("ORPHAN_PROXY", "Layer 3 · WinINet 系统代理开关", "clear_orphan",
     "代理软件已退出，但 Windows 系统代理开关仍指向一个已死亡的本地端口。",
     "所有遵循系统代理的浏览器、桌面客户端及下游域名都会因连不上死端口而全面断网。"),
    ("EMPTY_PROXY_SERVER", "Layer 3 · WinINet 系统代理开关", "clear_orphan",
     "系统代理总开关处于开启状态，但代理地址为空。",
     "部分系统组件与客户端会因读取到空代理配置而连接失败或反复卡顿。"),
    ("ORPHAN_PAC", "Layer 3 · WinINet PAC 自动脚本", "clear_orphan",
     "系统 PAC 自动代理脚本仍指向已停止服务的本地地址。",
     "即使手动关掉了常规系统代理开关，浏览器仍会优先按失效 PAC 寻址而打不开网页。"),
    ("ORPHAN_WINHTTP", "Layer 2 · WinHTTP 系统服务代理", "winhttp_reset",
     "Windows 系统底层 WinHTTP 代理指向了已关闭的死端口。",
     "导致系统更新、部分桌面服务或后端组件无法联网，需以管理员执行 netsh winhttp reset proxy。"),
    ("DEAD_ENV_PROXY", "Layer 3 · 用户命令行环境变量", "clear_dead_env",
     "用户环境变量 HTTP_PROXY / HTTPS_PROXY 仍残留已关闭的旧端口。",
     "造成终端内 git、pip、uv、npm、curl 等命令拒绝连接，与浏览器网络状态割裂。"),
    ("DANGEROUS_BYPASS", "Layer 3 · 系统直连绕过白名单", "sync_override",
     "核心海外域名（如 Steam 商店、GitHub、AI 接口）被误写进直连白名单。",
     "导致这些本该走代理加速的软件直接绕过代理连接，出现地区受限或超时。"),
    ("WINDOWS_FIREWALL_BLOCK_RISK", "Layer 0 · Windows 防火墙出站/入站策略", "firewall_check",
     "活动 Windows 防火墙配置档设置了默认阻止出站或始终阻止入站。",
     "会在操作系统底层拦截代理内核、浏览器或联机游戏的出站连接与局域网/P2P 入站。"),
    ("PROXY_NODE_UNREACHABLE", "Layer 4 · 代理上游节点连通性", "proxy_node_check",
     "本地代理端口虽在运行，但上游海外节点实测无法连通目标网站。",
     "导致需要走代理的海外软件与网站全部报错或超时，建议在代理软件内切换可用节点后复测。"),
    ("MULTI_GATEWAY_CONFLICT", "Layer 0 · 物理多网卡/双默认网关", "gateway_check",
     "检测到本机同时存在多个激活的默认物理网关（如 Wi-Fi 与有线网或热点并行）。",
     "不同请求可能在不同出口间跳变，引发登录态校验失败、高抖动与部分直连超时。"),
    ("IPV6_BLACKHOLE_RISK", "Layer 0 · IPv4 / IPv6 双栈出口异常", "ipv6_check",
     "域名返回了 IPv6 地址，但当前活动物理网卡缺少 IPv6 默认网关（IPv6 黑洞）。",
     "Windows 优先尝试 IPv6 握手失败后才回退 IPv4，常导致打开网站/Steam 前卡顿 3~5 秒。"),
    ("MTU_BLACKHOLE_RISK", "Layer 0 · 网卡与路径 MTU 黑洞", "mtu_check",
     "路径 MTU 探测存在 DF 分片黑洞或虚拟隧道网卡 MTU (>=1500) 过高。",
     "大包在隧道或运营商边界被静默丢弃，直接表现为联机游戏掉线、Discord/Teams 语音卡顿或 HTTPS 握手卡死。"),
    ("CLIENT_RUNTIME_MODE_MISMATCH", "Layer 4 · 代理客户端内存运行态", "client_mode",
     "代理软件配置文件正常，但内存中实际运行模式处于「全局(Global)」或「直连(Direct)」。",
     "导致期望按规则分流的国内外软件被强行全部代理或全部直连，与静默规则不符。"),
    ("DEAD_DEV_TOOL_PROXY", "Layer 3 · Git / npm 工具专属配置", "clear_dev_tool",
     "全局 .gitconfig 或 ~/.npmrc 内写入了已失效的旧代理端口。",
     "即便系统代理和环境变量都已清空，Git 拉代码或 npm 装包仍会继续报错超时。"),
    ("DEV_ENV_PROXY_CONFLICT", "Layer 3 · 多语言开发工具专属代理配置", "dev_env_check",
     "uv / pip / conda / cargo / go / yarn / pnpm / Gradle / Maven 配置中残留失效代理端口。",
     "相关构建与包管理命令会优先读取工具配置并超时报错，请按只读审计命令备份后清理。"),
    ("DEV_ENV_MIRROR_CERT_CONFLICT", "Layer 3 · 开发工具镜像源与证书配置", "dev_env_check",
     "开发工具配置了已废弃/明文 HTTP/跨工具冲突镜像源或失效 TLS 证书路径。",
     "可能导致包管理拉取校验失败、依赖版本分裂或 HTTPS 证书握手错误。"),
    ("CA_ENV_CONFLICT", "Layer 2 · TLS / 根证书环境变量", "clear_ca_env",
     "SSL_CERT_FILE / NODE_EXTRA_CA_CERTS 等证书环境变量指向不存在的文件。",
     "表现为网页能打开，但 Python / Node / Git 命令行全量报 SSL 证书校验失败。"),
    ("ENTERPRISE_CA_CONFLICT", "Layer 2 · 企业 SSL 审查 / 代理 CA 证书环境", "ca_env_check",
     "企业审查根证书或代理调试 CA 环境变量存在单证书覆盖全库或混用冲突。",
     "会导致 Python / Node / Git 在经过公司边界防火墙或本地代理时出现证书校验分裂或握手失败。"),
    ("STALE_FAKE_IP_DNS", "Layer 2 · Windows DNS 解析缓存", "flush_dns",
     "虚拟 TUN 网卡已关闭，但本地 DNS 缓存中仍残余 198.18.x.x Fake-IP 假地址。",
     "导致部分域名被路由到已不存在的虚拟地址而一直转圈打不开。"),
    ("WATT_TOOLKIT_CONFLICT", "Layer 4 · 本地反代加速器冲突", "watt_conflict",
     "Watt Toolkit (Steam++) 与其它代理软件同时运行，容易抢占 443 端口与证书拦截。",
     "引发 Steam、GitHub 网页证书告警、连接重置或规则互相覆盖。"),
    ("TUN_AND_SYSPROXY_BOTH_ACTIVE", "Layer 4 · TUN 虚拟网卡与系统代理并存", "tun_conflict",
     "系统代理与虚拟 TUN 网卡同时开启，流量被二次接管。",
     "常见后果为 UDP 游戏联机丢包、Fake-IP DNS 错位以及个别直连接口变慢。"),
    ("VPN_TUNNEL_SPLIT_CONFLICT", "Layer 4 · 多网卡 VPN 隧道分流冲突", "vpn_split_check",
     "检测到多个 VPN 隧道并存，或企业/组网 VPN 与本地代理/TUN 同时启用。",
     "会引起路由优先级争抢、内网网段误走代理或 DNS 劫持导致的访问超时与掉线。"),
    ("UWP_LOOPBACK_BLOCKED", "Layer 2 · Windows UWP / 微软商店回环隔离", "uwp_loopback_check",
     "系统代理已开启回环地址且未启用 TUN，但 Microsoft Store / Xbox 等 UWP 应用缺少回环豁免。",
     "Windows AppContainer 沙盒默认禁止直连 127.0.0.1，导致微软商店或 Xbox 提示无网络或 0x80072EFD。"),
    ("PAC_CONFIGURED", "Layer 3 · WinINet PAC 自动脚本", "pac_check",
     "系统当前启用了 PAC 自动代理脚本，其规则优先级独立于常规端口开关。",
     "部分网站可能受 PAC 脚本接管而出现与预期不同的分流结果，建议核对 PAC 来源。"),
    ("WPAD_AUTO_DETECT_ON", "Layer 3 · WinINet 自动检测 (WPAD)", "disable_wpad",
     "Windows「自动检测代理设置 (WPAD)」开关长期处于开启状态，但内网并无有效 WPAD 服务。",
     "浏览器与系统应用每次建立连接前都可能耗费额外秒级探测超时，可在修复中心一键备份并关闭。"),
    ("MISSING_BYPASS", "Layer 3 · 系统直连绕过白名单", "sync_override",
     "国内软件或登录/下载 CDN 域名未加入系统直连白名单。",
     "使国内流量或更新包误走海外代理绕远路，既拖慢下载速度又消耗节点流量。"),
    ("CLIENT_CONFIG_DRIFT", "Layer 4 · 客户端磁盘配置漂移", "client_drift",
     "代理软件磁盘里的绕过名单与当前诊断需求不一致。",
     "当重启代理软件或重新切换系统代理时，客户端会把刚才修好的系统白名单覆盖掉。"),
    ("HOSTS_OVERRIDE_CONFLICT", "Layer 2 · 系统 Hosts 静态映射", "hosts_check",
     "系统 hosts 文件存在与已选软件相关的历史固定 IP 映射。",
     "可能导致域名无视代理规则并被指向失效服务器 IP。"),
    ("ENDPOINT_UNSTABLE", "Layer 5 · 应用端到端线路质量", "proxy_node_check",
     "部分目标端点出现偶发丢包或高延迟拥堵。",
     "通常表现为页面时快时慢或偶尔加载失败，建议切换更稳定的线路或稍后复测。"),
    ("UDP_QUIC_BLOCKED", "Layer 4 · UDP / QUIC 语音与联机通道", "udp_check",
     "UDP 语音打洞 (STUN)、QUIC (UDP 443) 或 DNS over UDP 出站受阻，或本机 SOCKS5 不支持 UDP 转发。",
     "导致游戏联机匹配失败、Discord/Teams 语音丢包断流以及 HTTP/3 降级变慢。"),
]

_META_BY_CODE: dict[str, tuple[int, str, Optional[str], str, str]] = {
    code: (idx, layer, fix_action, explanation, why_cascading)
    for idx, (code, layer, fix_action, explanation, why_cascading) in enumerate(ROOT_CAUSE_PRIORITY)
}

_SEVERITY_WEIGHTS: dict[str, float] = {"critical": 40.0, "warning": 20.0, "info": 8.0}
_LAYER_WEIGHTS: dict[int, float] = {0: 24.0, 1: 20.0, 2: 18.0, 3: 14.0, 4: 10.0, 5: 4.0}
_BASE_IMPACT_WEIGHTS: dict[str, float] = {
    "NETWORK_UNREACHABLE_ALL": 8.0,
    "CAPTIVE_PORTAL_DETECTED": 7.0,
    "PROXY_PORT_MISMATCH": 6.0,
    "ORPHAN_PROXY": 5.0,
    "WINDOWS_FIREWALL_BLOCK_RISK": 5.0,
    "ORPHAN_PAC": 4.5,
    "EMPTY_PROXY_SERVER": 4.5,
    "ORPHAN_WINHTTP": 4.0,
    "DEAD_ENV_PROXY": 4.0,
    "DANGEROUS_BYPASS": 4.0,
    "MTU_BLACKHOLE_RISK": 4.0,
    "PROXY_NODE_UNREACHABLE": 3.5,
    "ENTERPRISE_CA_CONFLICT": 3.0,
    "MULTI_GATEWAY_CONFLICT": 3.0,
    "IPV6_BLACKHOLE_RISK": 2.5,
    "UDP_QUIC_BLOCKED": 2.5,
}
_CONFIDENCE_ZH: dict[str, str] = {"high": "高", "medium": "中", "low": "低"}
_LAYER_RE = re.compile(r"Layer\s+(\d)")


def _extract_layer_num(layer: str) -> int:
    m = _LAYER_RE.search(layer or "")
    return int(m.group(1)) if m else 5


def _can_explain(root_code: str, candidate_code: str) -> bool:
    """判断上游主根因在逻辑上是否能够直接解释下游症状。"""
    if root_code == candidate_code:
        return False
    is_route_mismatch = candidate_code.startswith("ROUTE_MISMATCH_")

    if root_code in ("NETWORK_UNREACHABLE_ALL", "CAPTIVE_PORTAL_DETECTED"):
        return is_route_mismatch or candidate_code in ("STALE_FAKE_IP_DNS", "PROXY_NODE_UNREACHABLE", "ENDPOINT_UNSTABLE", "NETWORK_UNREACHABLE_ALL")
    if root_code == "WINDOWS_FIREWALL_BLOCK_RISK":
        return is_route_mismatch or candidate_code in ("PROXY_NODE_UNREACHABLE", "UDP_QUIC_BLOCKED", "UWP_LOOPBACK_BLOCKED", "ENDPOINT_UNSTABLE")
    if root_code in ("PROXY_PORT_MISMATCH", "ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "ORPHAN_PAC"):
        return is_route_mismatch or candidate_code in ("ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "MISSING_BYPASS", "PROXY_NODE_UNREACHABLE", "ENDPOINT_UNSTABLE")
    if root_code == "PROXY_NODE_UNREACHABLE":
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "MULTI_GATEWAY_CONFLICT":
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "IPV6_BLACKHOLE_RISK":
        return candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "MTU_BLACKHOLE_RISK":
        return is_route_mismatch or candidate_code in ("UDP_QUIC_BLOCKED", "ENDPOINT_UNSTABLE")
    if root_code == "UDP_QUIC_BLOCKED":
        return candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "CLIENT_RUNTIME_MODE_MISMATCH":
        return is_route_mismatch or candidate_code in ("MISSING_BYPASS", "DANGEROUS_BYPASS", "ENDPOINT_UNSTABLE")
    if root_code in ("MISSING_BYPASS", "DANGEROUS_BYPASS", "PAC_CONFIGURED"):
        return is_route_mismatch
    if root_code in ("STALE_FAKE_IP_DNS", "HOSTS_OVERRIDE_CONFLICT"):
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code in ("WATT_TOOLKIT_CONFLICT", "TUN_AND_SYSPROXY_BOTH_ACTIVE", "VPN_TUNNEL_SPLIT_CONFLICT"):
        return is_route_mismatch or candidate_code in ("MISSING_BYPASS", "ENDPOINT_UNSTABLE")
    if root_code in ("ENTERPRISE_CA_CONFLICT", "DEV_ENV_PROXY_CONFLICT", "DEV_ENV_MIRROR_CERT_CONFLICT"):
        return candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "UWP_LOOPBACK_BLOCKED":
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    return False


def _compute_confidence(score: float, severity: str, explained_count: int, is_known: bool) -> str:
    if score >= 70.0 or (is_known and severity == "critical" and (explained_count >= 1 or score >= 62.0)) or (is_known and explained_count >= 2 and score >= 52.0):
        return "high"
    if score >= 40.0 or (is_known and (severity == "warning" or explained_count >= 1)):
        return "medium"
    return "low"


def _score_candidate(
    item: dict[str, Any],
    orig_idx: int,
    all_issues: list[dict[str, Any]],
    failing_eps: int,
) -> dict[str, Any]:
    code = str(item.get("code") or "")
    severity = str(item.get("severity") or "warning").lower()
    if severity not in _SEVERITY_WEIGHTS:
        severity = "warning"
    sev_w = _SEVERITY_WEIGHTS[severity]

    meta = _META_BY_CODE.get(code)
    n_rules = max(1, len(ROOT_CAUSE_PRIORITY))
    if meta is not None:
        prio_idx, layer, fix_action, explanation, why_cascading = meta
        is_known = True
        prio_w = round(10.0 * (1.0 - prio_idx / n_rules), 1)
        impact_w = _BASE_IMPACT_WEIGHTS.get(code, 0.0)
    else:
        prio_idx = n_rules
        layer = "Layer 5 · 应用端到端分流"
        fix_action = "sync_override"
        explanation = str(item.get("detail") or "")
        why_cascading = "仅检测到应用层局部路由偏离，建议核对分流规则。"
        is_known = False
        prio_w = 0.0
        impact_w = 0.0

    layer_num = _extract_layer_num(layer)
    layer_w = _LAYER_WEIGHTS.get(layer_num, 4.0)

    explained_codes: list[str] = []
    seen_exp: set[str] = set()
    for other in all_issues:
        if other is item:
            continue
        oc = str(other.get("code") or "")
        if oc and oc not in seen_exp and _can_explain(code, oc):
            seen_exp.add(oc)
            explained_codes.append(oc)

    explained_count = len(explained_codes)
    explain_w = min(18.0, explained_count * 6.0)
    ep_w = min(4.0, float(failing_eps)) if (failing_eps > 0 and is_known and layer_num <= 4) else 0.0
    score = round(min(100.0, sev_w + layer_w + prio_w + impact_w + explain_w + ep_w), 1)
    confidence = _compute_confidence(score, severity, explained_count, is_known)

    factors = [f"严重度 {severity} (+{sev_w:g})", f"Layer {layer_num} 层级 (+{layer_w:g})"]
    if prio_w + impact_w > 0:
        factors.append(f"阻断优先级 (+{round(prio_w + impact_w, 1):g})")
    if explained_count > 0:
        factors.append(f"解释 {explained_count} 类衍生症状 (+{explain_w:g})")
    if ep_w > 0:
        factors.append(f"端点实测佐证 (+{ep_w:g})")

    return {
        "item": item,
        "orig_idx": orig_idx,
        "is_known": is_known,
        "prio_idx": prio_idx,
        "code": code,
        "layer": layer,
        "title": str(item.get("title") or ""),
        "severity": severity,
        "fix_action": fix_action,
        "explanation": explanation,
        "why_cascading": why_cascading,
        "score": score,
        "confidence": confidence,
        "explained_count": explained_count,
        "explained_codes": explained_codes,
        "evidence_factors": factors,
    }


def _to_root_dict(scored: dict[str, Any], is_primary: bool) -> dict[str, Any]:
    return {
        "code": scored["code"],
        "layer": scored["layer"],
        "title": scored["title"],
        "severity": scored["severity"],
        "fix_action": scored["fix_action"],
        "explanation": scored["explanation"],
        "why_cascading": scored["why_cascading"],
        "score": scored["score"],
        "confidence": scored["confidence"],
        "explained_count": scored["explained_count"],
        "explained_codes": list(scored["explained_codes"]),
        "evidence_factors": list(scored["evidence_factors"]),
        "is_primary": is_primary,
    }


def _sort_key(scored: dict[str, Any]) -> tuple[int, float, int, int]:
    return (
        1 if scored["is_known"] else 0,
        float(scored["score"]),
        -int(scored["prio_idx"]),
        -int(scored["orig_idx"]),
    )


def analyze_causal_chain(report: dict[str, Any]) -> dict[str, Any]:
    """根据五层网络依赖图与加权评分推理主根因、并发独立根因与连带衍生症状。"""
    issues: list[dict[str, Any]] = list(report.get("issues") or [])
    if not issues:
        return {
            "has_root_cause": False,
            "root_cause": None,
            "root_causes": [],
            "concurrent_count": 0,
            "cascading_symptoms": [],
            "independent_issues": [],
            "summary_text": "五层依赖链路均无阻塞节点，未检测到根因故障。",
        }

    endpoints = list(report.get("endpoints") or [])
    failing_eps = sum(
        1 for ep in endpoints
        if (not ep.get("route_matches_expectation", True))
        or (ep.get("proxy") is not None and not (ep.get("proxy") or {}).get("ok"))
        or (ep.get("direct") is not None and not (ep.get("direct") or {}).get("ok"))
    )

    scored_all = [_score_candidate(item, idx, issues, failing_eps) for idx, item in enumerate(issues)]
    primary_scored = max(scored_all, key=_sort_key)
    root_cause = _to_root_dict(primary_scored, is_primary=True)

    cascading: list[dict[str, Any]] = []
    independent: list[dict[str, Any]] = []
    indep_scored: list[dict[str, Any]] = []
    primary_item = primary_scored["item"]
    primary_code = primary_scored["code"]

    for sc in scored_all:
        if sc["item"] is primary_item:
            continue
        if primary_scored["is_known"] and _can_explain(primary_code, sc["code"]):
            cascading.append(sc["item"])
        else:
            independent.append(sc["item"])
            indep_scored.append(sc)

    root_causes: list[dict[str, Any]] = [root_cause]
    seen_keys: set[tuple[str, str]] = {(root_cause["code"], root_cause["title"])}
    for cand in sorted((s for s in indep_scored if s["is_known"]), key=_sort_key, reverse=True):
        if any(_can_explain(rc["code"], cand["code"]) for rc in root_causes):
            continue
        key = (cand["code"], cand["title"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        root_causes.append(_to_root_dict(cand, is_primary=False))

    conf_zh = _CONFIDENCE_ZH.get(root_cause["confidence"], "中")
    if not primary_scored["is_known"]:
        summary = f"定位到单一异常：{root_cause['title']}（置信度{conf_zh}/{root_cause['score']}分）。"
    elif len(root_causes) > 1:
        others = "、".join(f"{r['title']}({r['score']}分)" for r in root_causes[1:3])
        if len(root_causes) > 3:
            others += f" 等 {len(root_causes) - 1} 项"
        summary = (
            f"检测到 {len(root_causes)} 个并发独立根因，主根因【{root_cause['layer']}】："
            f"{root_cause['title']}（置信度{conf_zh}/{root_cause['score']}分"
            f"{f'，折叠 {len(cascading)} 条连带告警' if cascading else ''}）；并发根因：{others}。"
        )
    elif cascading:
        summary = (
            f"已将 {len(issues)} 条告警收敛为 1 个主根因【{root_cause['layer']}】："
            f"{root_cause['title']}（置信度{conf_zh}/{root_cause['score']}分），"
            f"其余 {len(cascading)} 条下游报错均由此连带引发。"
        )
    else:
        summary = (
            f"核心定位【{root_cause['layer']}】：{root_cause['title']}"
            f"（置信度{conf_zh}/{root_cause['score']}分，优先处理此项即可）。"
        )

    return {
        "has_root_cause": True,
        "root_cause": root_cause,
        "root_causes": root_causes,
        "concurrent_count": len(root_causes),
        "cascading_symptoms": cascading,
        "independent_issues": independent,
        "summary_text": summary,
    }
