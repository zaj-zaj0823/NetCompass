"""有向五层因果依赖分析引擎：从平铺告警中收敛唯一主根因与连带症状。"""

from __future__ import annotations

from typing import Any, Optional

# 上游层到下游层优先级定义：(issue_code, 所属网络层, 修复动作 ID, 通俗根因解释, 对下游造成什么连带现象)
# 原则：critical 阻断级根因优先于 warning 优化级根因，同级别内按 Layer 0 -> Layer 5 排序。
ROOT_CAUSE_PRIORITY: list[tuple[str, str, Optional[str], str, str]] = [
    (
        "NETWORK_UNREACHABLE_ALL",
        "Layer 0 · 物理网卡 / 全网基准",
        "flush_dns",
        "本机基础网络或系统时间 / 防火墙阻断了所有出站通道。",
        "直接导致直连与代理通道双双失效，使下方所有网站与软件均显示超时。",
    ),
    (
        "CAPTIVE_PORTAL_DETECTED",
        "Layer 0 · 校园网 / 公共 Wi-Fi 认证门户",
        "gateway_check",
        "当前网络处于未登录的校园网或酒店/公共 Wi-Fi 认证门户（Captive Portal）拦截态。",
        "未完成网页认证前，所有直连与代理加密握手都会被劫持或失败，请先打开浏览器完成登录认证。",
    ),
    (
        "PROXY_PORT_MISMATCH",
        "Layer 3 · 系统代理端口错配",
        "repoint_proxy",
        "系统代理开关指向了已关闭的旧端口，但检测到本机另一代理端口正在活跃监听。",
        "所有走系统代理的软件因连向死端口而断网，一键改指到存活端口即可秒级恢复。",
    ),
    (
        "ORPHAN_PROXY",
        "Layer 3 · WinINet 系统代理开关",
        "clear_orphan",
        "代理软件已退出，但 Windows 系统代理开关仍指向一个已死亡的本地端口。",
        "所有遵循系统代理的浏览器、桌面客户端及下游域名都会因连不上死端口而全面断网。",
    ),
    (
        "EMPTY_PROXY_SERVER",
        "Layer 3 · WinINet 系统代理开关",
        "clear_orphan",
        "系统代理总开关处于开启状态，但代理地址为空。",
        "部分系统组件与客户端会因读取到空代理配置而连接失败或反复卡顿。",
    ),
    (
        "ORPHAN_PAC",
        "Layer 3 · WinINet PAC 自动脚本",
        "clear_orphan",
        "系统 PAC 自动代理脚本仍指向已停止服务的本地地址。",
        "即使手动关掉了常规系统代理开关，浏览器仍会优先按失效 PAC 寻址而打不开网页。",
    ),
    (
        "ORPHAN_WINHTTP",
        "Layer 2 · WinHTTP 系统服务代理",
        "winhttp_reset",
        "Windows 系统底层 WinHTTP 代理指向了已关闭的死端口。",
        "导致系统更新、部分桌面服务或后端组件无法联网，需以管理员执行 netsh winhttp reset proxy。",
    ),
    (
        "DEAD_ENV_PROXY",
        "Layer 3 · 用户命令行环境变量",
        "clear_dead_env",
        "用户环境变量 HTTP_PROXY / HTTPS_PROXY 仍残留已关闭的旧端口。",
        "造成终端内 git、pip、uv、npm、curl 等命令拒绝连接，与浏览器网络状态割裂。",
    ),
    (
        "DANGEROUS_BYPASS",
        "Layer 3 · 系统直连绕过白名单",
        "sync_override",
        "核心海外域名（如 Steam 商店、GitHub、AI 接口）被误写进直连白名单。",
        "导致这些本该走代理加速的软件直接绕过代理连接，出现地区受限或超时。",
    ),
    (
        "PROXY_NODE_UNREACHABLE",
        "Layer 4 · 代理上游节点连通性",
        "proxy_node_check",
        "本地代理端口虽在运行，但上游海外节点实测无法连通目标网站。",
        "导致需要走代理的海外软件与网站全部报错或超时，建议在代理软件内切换可用节点后复测。",
    ),
    (
        "MULTI_GATEWAY_CONFLICT",
        "Layer 0 · 物理多网卡/双默认网关",
        "gateway_check",
        "检测到本机同时存在多个激活的默认物理网关（如 Wi-Fi 与有线网或热点并行）。",
        "不同请求可能在不同出口间跳变，引发登录态校验失败、高抖动与部分直连超时。",
    ),
    (
        "IPV6_BLACKHOLE_RISK",
        "Layer 0 · IPv4 / IPv6 双栈出口异常",
        "ipv6_check",
        "域名返回了 IPv6 地址，但当前活动物理网卡缺少 IPv6 默认网关（IPv6 黑洞）。",
        "Windows 优先尝试 IPv6 握手失败后才回退 IPv4，常导致打开网站/Steam 前卡顿 3~5 秒。",
    ),
    (
        "CLIENT_RUNTIME_MODE_MISMATCH",
        "Layer 4 · 代理客户端内存运行态",
        "client_mode",
        "代理软件配置文件正常，但内存中实际运行模式处于「全局(Global)」或「直连(Direct)」。",
        "导致期望按规则分流的国内外软件被强行全部代理或全部直连，与静默规则不符。",
    ),
    (
        "DEAD_DEV_TOOL_PROXY",
        "Layer 3 · Git / npm 工具专属配置",
        "clear_dev_tool",
        "全局 .gitconfig 或 ~/.npmrc 内写入了已失效的旧代理端口。",
        "即便系统代理和环境变量都已清空，Git 拉代码或 npm 装包仍会继续报错超时。",
    ),
    (
        "CA_ENV_CONFLICT",
        "Layer 2 · TLS / 根证书环境变量",
        "clear_ca_env",
        "SSL_CERT_FILE / NODE_EXTRA_CA_CERTS 等证书环境变量指向不存在的文件。",
        "表现为网页能打开，但 Python / Node / Git 命令行全量报 SSL 证书校验失败。",
    ),
    (
        "STALE_FAKE_IP_DNS",
        "Layer 2 · Windows DNS 解析缓存",
        "flush_dns",
        "虚拟 TUN 网卡已关闭，但本地 DNS 缓存中仍残余 198.18.x.x Fake-IP 假地址。",
        "导致部分域名被路由到已不存在的虚拟地址而一直转圈打不开。",
    ),
    (
        "WATT_TOOLKIT_CONFLICT",
        "Layer 4 · 本地反代加速器冲突",
        "watt_conflict",
        "Watt Toolkit (Steam++) 与其它代理软件同时运行，容易抢占 443 端口与证书拦截。",
        "引发 Steam、GitHub 网页证书告警、连接重置或规则互相覆盖。",
    ),
    (
        "TUN_AND_SYSPROXY_BOTH_ACTIVE",
        "Layer 4 · TUN 虚拟网卡与系统代理并存",
        "tun_conflict",
        "系统代理与虚拟 TUN 网卡同时开启，流量被二次接管。",
        "常见后果为 UDP 游戏联机丢包、Fake-IP DNS 错位以及个别直连接口变慢。",
    ),
    (
        "PAC_CONFIGURED",
        "Layer 3 · WinINet PAC 自动脚本",
        "pac_check",
        "系统当前启用了 PAC 自动代理脚本，其规则优先级独立于常规端口开关。",
        "部分网站可能受 PAC 脚本接管而出现与预期不同的分流结果，建议核对 PAC 来源。",
    ),
    (
        "WPAD_AUTO_DETECT_ON",
        "Layer 3 · WinINet 自动检测 (WPAD)",
        "disable_wpad",
        "Windows「自动检测代理设置 (WPAD)」开关长期处于开启状态，但内网并无有效 WPAD 服务。",
        "浏览器与系统应用每次建立连接前都可能耗费额外秒级探测超时，可在修复中心一键备份并关闭。",
    ),
    (
        "MISSING_BYPASS",
        "Layer 3 · 系统直连绕过白名单",
        "sync_override",
        "国内软件或登录/下载 CDN 域名未加入系统直连白名单。",
        "使国内流量或更新包误走海外代理绕远路，既拖慢下载速度又消耗节点流量。",
    ),
    (
        "CLIENT_CONFIG_DRIFT",
        "Layer 4 · 客户端磁盘配置漂移",
        "client_drift",
        "代理软件磁盘里的绕过名单与当前诊断需求不一致。",
        "当重启代理软件或重新切换系统代理时，客户端会把刚才修好的系统白名单覆盖掉。",
    ),
    (
        "HOSTS_OVERRIDE_CONFLICT",
        "Layer 2 · 系统 Hosts 静态映射",
        "hosts_check",
        "系统 hosts 文件存在与已选软件相关的历史固定 IP 映射。",
        "可能导致域名无视代理规则并被指向失效服务器 IP。",
    ),
    (
        "ENDPOINT_UNSTABLE",
        "Layer 5 · 应用端到端线路质量",
        "proxy_node_check",
        "部分目标端点出现偶发丢包或高延迟拥堵。",
        "通常表现为页面时快时慢或偶尔加载失败，建议切换更稳定的线路或稍后复测。",
    ),
]


def _can_explain(root_code: str, candidate_code: str) -> bool:
    """判断上游主根因在逻辑上是否能够直接解释下游症状。"""
    if root_code == candidate_code:
        return False
    is_route_mismatch = candidate_code.startswith("ROUTE_MISMATCH_")

    if root_code in ("NETWORK_UNREACHABLE_ALL", "CAPTIVE_PORTAL_DETECTED"):
        return is_route_mismatch or candidate_code in ("STALE_FAKE_IP_DNS", "PROXY_NODE_UNREACHABLE", "ENDPOINT_UNSTABLE", "NETWORK_UNREACHABLE_ALL")
    if root_code in ("PROXY_PORT_MISMATCH", "ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "ORPHAN_PAC"):
        return is_route_mismatch or candidate_code in (
            "ORPHAN_PROXY",
            "EMPTY_PROXY_SERVER",
            "MISSING_BYPASS",
            "PROXY_NODE_UNREACHABLE",
            "ENDPOINT_UNSTABLE",
        )
    if root_code == "PROXY_NODE_UNREACHABLE":
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "MULTI_GATEWAY_CONFLICT":
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "IPV6_BLACKHOLE_RISK":
        return candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code == "CLIENT_RUNTIME_MODE_MISMATCH":
        return is_route_mismatch or candidate_code in ("MISSING_BYPASS", "DANGEROUS_BYPASS", "ENDPOINT_UNSTABLE")
    if root_code in ("MISSING_BYPASS", "DANGEROUS_BYPASS", "PAC_CONFIGURED"):
        return is_route_mismatch
    if root_code in ("STALE_FAKE_IP_DNS", "HOSTS_OVERRIDE_CONFLICT"):
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    if root_code in ("WATT_TOOLKIT_CONFLICT", "TUN_AND_SYSPROXY_BOTH_ACTIVE"):
        return is_route_mismatch or candidate_code in ("ENDPOINT_UNSTABLE",)
    return False


def analyze_causal_chain(report: dict[str, Any]) -> dict[str, Any]:
    """根据五层网络依赖图从平铺 issues 收敛唯一主根因与连带衍生症状。"""
    issues: list[dict[str, Any]] = list(report.get("issues") or [])
    if not issues:
        return {
            "has_root_cause": False,
            "root_cause": None,
            "cascading_symptoms": [],
            "independent_issues": [],
            "summary_text": "五层依赖链路均无阻塞节点，未检测到根因故障。",
        }

    by_code: dict[str, dict[str, Any]] = {}
    for item in issues:
        c = str(item.get("code") or "")
        if c and c not in by_code:
            by_code[c] = item

    chosen_meta: Optional[tuple[str, str, Optional[str], str, str]] = None
    for row in ROOT_CAUSE_PRIORITY:
        if row[0] in by_code:
            chosen_meta = row
            break

    if chosen_meta is None:
        first = issues[0]
        return {
            "has_root_cause": True,
            "root_cause": {
                "code": first.get("code", ""),
                "layer": "Layer 5 · 应用端到端分流",
                "title": first.get("title", ""),
                "severity": first.get("severity", "warning"),
                "fix_action": "sync_override",
                "explanation": first.get("detail", ""),
                "why_cascading": "仅检测到应用层局部路由偏离，建议核对分流规则。",
            },
            "cascading_symptoms": [],
            "independent_issues": issues[1:],
            "summary_text": f"定位到单一异常：{first.get('title', '')}。",
        }

    root_code, layer, fix_action, explanation, why_cascading = chosen_meta
    root_issue = by_code[root_code]

    cascading: list[dict[str, Any]] = []
    independent: list[dict[str, Any]] = []
    skipped_root = False
    for item in issues:
        if not skipped_root and item is root_issue:
            skipped_root = True
            continue
        ic = str(item.get("code") or "")
        if _can_explain(root_code, ic):
            cascading.append(item)
        else:
            independent.append(item)

    if cascading:
        summary = (
            f"已将 {len(issues)} 条告警收敛为 1 个主根因【{layer}】：{root_issue.get('title', '')}，"
            f"其余 {len(cascading)} 条下游报错均由此连带引发。"
        )
    else:
        summary = f"核心定位【{layer}】：{root_issue.get('title', '')}（优先处理此项即可）。"

    return {
        "has_root_cause": True,
        "root_cause": {
            "code": root_code,
            "layer": layer,
            "title": root_issue.get("title", ""),
            "severity": root_issue.get("severity", "warning"),
            "fix_action": fix_action,
            "explanation": explanation,
            "why_cascading": why_cascading,
        },
        "cascading_symptoms": cascading,
        "independent_issues": independent,
        "summary_text": summary,
    }
