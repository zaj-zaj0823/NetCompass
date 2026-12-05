"""BYOK（自带 API Key）AI 智能网络诊断模块：兼容 OpenAI 协议，Key 零落盘并强制脱敏。"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from typing import Any, Iterator, Optional
from urllib.parse import urlparse

import httpx

from config import shared_ssl_context

_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_MAX_AI_BODY_BYTES = 2 * 1024 * 1024
_MAX_AI_TEST_BODY_BYTES = 64 * 1024


def _read_bounded_response(resp: httpx.Response, max_bytes: int = _MAX_AI_BODY_BYTES) -> bytes:
    """有界读取 HTTP 响应体，防止异常接口或校园网劫持页无限流撑爆内存。"""
    buf = bytearray()
    for chunk in resp.iter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - len(buf)
        if remaining <= 0:
            break
        buf.extend(chunk[:remaining])
        if len(buf) >= max_bytes:
            break
    return bytes(buf)


_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AIza[0-9A-Za-z_-]{16,}|xox[baprs]-[0-9A-Za-z-]{8,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})",
    re.IGNORECASE,
)
_HEADER_SECRET_RE = re.compile(
    r"((?:Cookie|Set-Cookie|X-Api-Key|Authorization)\s*[:=]\s*)([^\r\n]+)",
    re.IGNORECASE,
)
_URL_CRED_RE = re.compile(r"((?:https?|socks5h?|socks4a?|socks)://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)
_URL_TOKEN_CRED_RE = re.compile(r"((?:https?|socks5h?|socks4a?|socks)://)([^:@/\s]+)@", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|key|api_key|apikey|secret|password|auth|access_token)=)([^&\s#]+)",
    re.IGNORECASE,
)
_WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:[\\/]Users[\\/])([^\\/\s\"']+)", re.IGNORECASE)
_JSON_FENCE_RE = re.compile(r"```json\s*(\{[\s\S]*?\})\s*```", re.IGNORECASE)
_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)
AUTHOR_WATERMARK = "召剑3280"


_MASK_SPECIAL_CHARS = frozenset(":@=/\\-_")


def mask_secret(text: str, extra_secret: str = "") -> str:
    """对错误信息、导出文本及 URL 中的 API Key、JWT/Cookie、Proxy 认证账密和本机用户名路径强制脱敏。"""
    s = str(text or "")
    sec = str(extra_secret or "").strip()
    if sec and len(sec) >= 4:
        s = s.replace(sec, "***REDACTED***")
    # 快速路径：长度极短且不含任何凭据/路径分隔符的纯词（如 ok/proxy/stable）直接跳过 6 次正则
    if len(s) < 8 and not (set(s) & _MASK_SPECIAL_CHARS):
        return s
    s = _HEADER_SECRET_RE.sub(r"\1***REDACTED***", s)
    s = _SECRET_RE.sub("***REDACTED***", s)
    s = _URL_CRED_RE.sub(r"\1***:***@", s)
    s = _URL_TOKEN_CRED_RE.sub(r"\1***@", s)
    s = _QUERY_SECRET_RE.sub(r"\1***REDACTED***", s)
    s = _WIN_USER_PATH_RE.sub(r"\1***", s)
    return s


def sanitize_payload(obj: Any) -> Any:
    """递归对字典/列表中的所有字符串执行凭据脱敏，确保不外传敏感信息。"""
    if isinstance(obj, str):
        return mask_secret(obj)
    if isinstance(obj, list):
        return [sanitize_payload(item) for item in obj]
    if isinstance(obj, dict):
        return {k: sanitize_payload(v) for k, v in obj.items()}
    return obj


def _is_non_public_ip(raw_ip: str, *, allow_fake_ip: bool = False) -> bool:
    ip_obj = ipaddress.ip_address(raw_ip.strip("[]"))
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if allow_fake_ip and isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _FAKE_IP_NET:
        return False
    return bool(
        (not ip_obj.is_global)
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


def _should_use_auto_proxy(clean_base: str, is_local_ollama: bool) -> bool:
    if is_local_ollama:
        return False
    host = (urlparse(clean_base).hostname or "").strip().lower().rstrip(".")
    direct_suffixes = ("deepseek.com", "siliconflow.cn", "siliconflow.com", "bigmodel.cn", "moonshot.cn", "aliyuncs.com")
    return not any(host == sfx or host.endswith("." + sfx) for sfx in direct_suffixes)


def validate_ai_base_url(base_url: str, *, skip_dns_check: bool = False) -> tuple[str, bool]:
    """校验 BYOK 接口地址协议与目标边界：外部接口强制 HTTPS 并禁止私网/元数据/CGNAT SSRF。"""
    clean_base = (base_url or "").strip().rstrip("/")
    if not clean_base:
        raise ValueError("请填写 API Base URL（例如 https://api.deepseek.com/v1）")
    try:
        parsed = urlparse(clean_base)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("API Base URL 格式或端口号无效") from exc
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in ("http", "https") or not host:
        raise ValueError("API Base URL 必须是以 http:// 或 https:// 开头的合法地址")
    if parsed.username or parsed.password:
        raise ValueError("API Base URL 不允许包含用户名或密码")
    if parsed.query or parsed.fragment:
        raise ValueError("API Base URL 不允许携带查询参数或锚点")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("API Base URL 端口号超出合法范围 (1~65535)")

    is_local = host in ("127.0.0.1", "localhost", "::1")
    if not is_local:
        # 禁止非常规数字/十六进制/缩略 IP 绕过（如 127.1 / 0x7f000001 / 2130706433）
        if _NUMERIC_HOST_RE.fullmatch(host):
            try:
                if _is_non_public_ip(host):
                    raise ValueError("为防止内网 SSRF 风险，外部 AI 接口地址不能指向内网或保留 IP")
            except ValueError as exc:
                if "内网 SSRF" in str(exc):
                    raise
                raise ValueError("为防止内网 SSRF 风险，外部 AI 接口地址不能使用非常规数字 IP 写法") from exc
        else:
            try:
                if _is_non_public_ip(host):
                    raise ValueError("为防止内网 SSRF 风险，外部 AI 接口地址不能指向内网或保留 IP")
            except ValueError as exc:
                if "内网 SSRF" in str(exc):
                    raise
                # 走本地代理出口时 DNS 由远端代理解析，跳过本机受污染 DNS 误拦截；直连时严格核验公网解析
                if not skip_dns_check:
                    try:
                        infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
                        for info in infos:
                            resolved_ip = str(info[4][0])
                            if _is_non_public_ip(resolved_ip, allow_fake_ip=True):
                                raise ValueError("为防止内网 SSRF 风险，该域名解析到了内网或保留 IP")
                    except socket.gaierror:
                        pass
    if scheme != "https" and not is_local:
        raise ValueError("为保护你的 API Key 不明文泄露，外部 AI 接口地址必须使用 https://")
    return clean_base, is_local


def extract_recommended_app(markdown_text: str) -> Optional[dict[str, Any]]:
    """从 AI 回复末尾的可选 ```json 块中提取一键采纳的自定义 App 规则。"""
    for raw in _JSON_FENCE_RE.findall(markdown_text or ""):
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("recommended_app"), dict):
            app_obj = obj["recommended_app"]
            name = str(app_obj.get("name", "")).strip()
            url = str(app_obj.get("url", "")).strip()
            if name and url:
                return {
                    "name": name,
                    "url": url,
                    "expected_route": str(app_obj.get("expected_route") or "proxy"),
                    "required_bypass": [
                        str(x).strip()
                        for x in app_obj.get("required_bypass", [])
                        if str(x).strip()
                    ],
                }
    return None


def compute_auto_fix_plan(report: dict[str, Any]) -> list[dict[str, Any]]:
    """根据当前体检结果提取可安全一键自动解决的操作清单（含受影响端口、目标明细与潜在影响说明）。"""
    clean_rep = sanitize_payload(report)
    codes = {i.get("code") for i in clean_rep.get("issues", [])}
    w = clean_rep.get("wininet", {})
    ov = w.get("override_health", {}) or {}
    dead_vars = clean_rep.get("layers", {}).get("env_proxies", {}).get("dead_vars", []) or []
    proxy_srv = str(w.get("proxy_server") or "").strip()
    proxy_port = w.get("proxy_port")
    port_text = proxy_srv or (f"127.0.0.1:{proxy_port}" if proxy_port else "未开启")

    plan: list[dict[str, Any]] = []
    if "ORPHAN_PROXY" in codes or "EMPTY_PROXY_SERVER" in codes or "ORPHAN_PAC" in codes:
        pac_url = str(w.get("auto_config_url") or "").strip()
        target_desc = (
            f"即将关闭系统失效代理开关（{port_text}）并清空失效 PAC 脚本（{pac_url}）"
            if ("ORPHAN_PAC" in codes and pac_url)
            else f"即将关闭系统代理指向的死端口：{port_text}（ProxyEnable: 1 → 0）"
        )
        plan.append(
            {
                "id": "clear_orphan",
                "label": "安全关掉已失效的电脑代理总开关 / 死 PAC 脚本",
                "target_summary": target_desc,
                "ports": [p for p in ([port_text] if port_text != "未开启" else []) + ([pac_url] if ("ORPHAN_PAC" in codes and pac_url) else [])],
                "impact": (
                    "• 修改对象：仅关闭当前用户 WinINet 失效代理总开关（ProxyEnable 置 0）或清理指向已关闭本机端口的 PAC 脚本。\n"
                    "• 修复后影响：浏览器、Steam、微信 PC 版等桌面软件立即恢复正常直连，不会误伤正在监听的有效端口。\n"
                    "• 注意事项：若之后重新开启代理软件，软件会自动再次打开此开关；修改前会自动备份，可随时一键还原。"
                ),
                "default_checked": True,
            }
        )
    if "MISSING_BYPASS" in codes or "DANGEROUS_BYPASS" in codes:
        missing_list = [str(x).strip() for x in (ov.get("missing_required") or []) if str(x).strip()]
        danger_list = [str(x).strip() for x in (ov.get("dangerous_bypass") or []) if str(x).strip()]
        missing_n = len(missing_list)
        danger_n = len(danger_list)

        def _fmt_sample(items: list[str]) -> str:
            head = "、".join(items[:3])
            return f"{head} 等 {len(items)} 项" if len(items) > 3 else head

        if missing_n > 0 and danger_n > 0:
            ov_label = "补齐国内网站/国服游戏直连白名单，并移除误伤规则"
            ov_impact_effect = "国内网站/国服游戏恢复本地低延迟直连；被误绕过的海外商店与服务恢复正常代理加速。"
        elif danger_n > 0:
            ov_label = "移除系统直连白名单中的误伤规则，恢复正常代理加速"
            ov_impact_effect = f"移除被误放入直连白名单的海外规则（{_fmt_sample(danger_list)}），让受影响的海外商店或服务恢复走代理通道。"
        elif missing_n > 0:
            ov_label = "把国内网站与国服游戏补入系统直连白名单"
            ov_impact_effect = f"将缺失的国内/地区直连规则（{_fmt_sample(missing_list)}）补入系统白名单，恢复本地低延迟直连。"
        else:
            ov_label = "优化系统直连白名单"
            ov_impact_effect = "按当前勾选软件的规则整理系统直连白名单。"

        summary_parts: list[str] = []
        if missing_n > 0:
            summary_parts.append(f"补齐 {missing_n} 项国内直连：{_fmt_sample(missing_list)}")
        if danger_n > 0:
            summary_parts.append(f"移除 {danger_n} 项误伤规则：{_fmt_sample(danger_list)}")
        if not summary_parts:
            summary_parts.append("按当前勾选规则重新整理直连白名单")
        target_summary = f"调整系统直连白名单 — {'；'.join(summary_parts)}；当前系统代理通道: {port_text}"

        plan.append(
            {
                "id": "sync_override",
                "label": ov_label,
                "target_summary": target_summary,
                "ports": [port_text] if w.get("proxy_enable") and port_text != "未开启" else ["系统直连白名单 (ProxyOverride)"],
                "impact": (
                    "• 修改对象：仅更新当前用户直连绕过列表（ProxyOverride），不修改任何节点密码或加速软件账号。\n"
                    f"• 修复后影响：{ov_impact_effect}\n"
                    "• 注意事项：若 CuteCloud / Clash Verge 正在运行，后续在软件内反复切换系统代理开关时可能会覆写此处规则，可配合“通用 YAML 规则片段”彻底固化。"
                ),
                "default_checked": True,
            }
        )
    if "DEAD_ENV_PROXY" in codes:
        env_layer = clean_rep.get("layers", {}).get("env_proxies", {}) or {}
        hkcu_dead = env_layer.get("hkcu_dead_vars")
        # 仅当存在用户级 HKCU 死变量（或模拟报告未拆分来源字段）时才提供一键清理，避免 HKLM/临时终端变量反复空转
        if hkcu_dead is None or len(hkcu_dead) > 0:
            env_text = "、".join(str(x) for x in (hkcu_dead if hkcu_dead else dead_vars)) if (hkcu_dead or dead_vars) else "命令行残留环境变量"
            plan.append(
                {
                    "id": "clear_dead_env",
                    "label": "清掉命令行/编程工具里已经失效的旧代理记录",
                    "target_summary": f"清理已死亡的代理环境变量：{env_text}",
                    "ports": [str(x) for x in (hkcu_dead if hkcu_dead else dead_vars)] if (hkcu_dead or dead_vars) else ["HKCU\\Environment"],
                    "impact": (
                        "• 修改对象：仅清除确认指向死端口的用户环境变量（HTTP_PROXY / HTTPS_PROXY / ALL_PROXY），仍在存活的端口会被保留。\n"
                        "• 修复后影响：新打开终端里的 git / pip / uv / npm 不再因连不上旧端口而报错，恢复按系统网络或直连访问。\n"
                        "• 注意事项：若该变量位于系统级(HKLM)或启动前临时终端内存中，需在系统环境变量或新开终端处理。"
                    ),
                    "default_checked": True,
                }
            )
    if "STALE_FAKE_IP_DNS" in codes:
        plan.append(
            {
                "id": "flush_dns",
                "label": "一键刷新 Windows 本地 DNS 缓存（清理过期 Fake-IP）",
                "target_summary": "免管理员运行 ipconfig /flushdns，清理残留的 198.18.x.x 假地址缓存",
                "ports": ["本地 DNS 解析缓存"],
                "impact": (
                    "• 修改对象：仅清空操作系统内存中的域名解析缓存，不改写任何配置文件或网络开关。\n"
                    "• 修复后影响：解决虚拟网卡关闭后网页仍被指到 198.18.x.x 导致连不上的问题，完全无副作用。"
                ),
                "default_checked": True,
            }
        )
    if "CA_ENV_CONFLICT" in codes:
        broken_ca = (clean_rep.get("layers") or {}).get("ca_env", {}).get("broken_ca_vars", []) or []
        hkcu_ca = [x for x in broken_ca if x.get("source", "hkcu") == "hkcu"]
        if hkcu_ca or not broken_ca:
            ca_vars = [str(x.get("key")) for x in (hkcu_ca or broken_ca) if x.get("key")]
            plan.append(
                {
                    "id": "clear_ca_env",
                    "label": "清理指向失效路径的命令行证书环境变量",
                    "target_summary": f"清理失效 CA 证书环境变量：{', '.join(ca_vars) or 'SSL_CERT_FILE'}",
                    "ports": ca_vars or ["HKCU\\Environment"],
                    "impact": (
                        "• 修改对象：仅删除已指向不存在文件的用户证书环境变量（修改前自动保存可还原备份）。\n"
                        "• 修复后影响：Git / pip / Node / curl 恢复使用系统默认证书链，消除误报 SSL 证书失败。"
                    ),
                    "default_checked": True,
                }
            )
    if "DEAD_DEV_TOOL_PROXY" in codes:
        dt_list = (clean_rep.get("layers") or {}).get("dev_tool_proxies", {}).get("dead_entries") or []
        plan.append(
            {
                "id": "clear_dev_tool",
                "label": "一键解除 Git / npm 全局配置里的死端口代理",
                "target_summary": f"移除失效开发工具配置：{', '.join(dt_list[:4]) or 'git / .npmrc'}",
                "ports": ["~/.gitconfig", "~/.npmrc"],
                "impact": (
                    "• 修改对象：仅撤消探测确认连不上的死端口 proxy 配置项（含快照备份），存活代理会原样保留。\n"
                    "• 修复后影响：终端里执行 git clone / npm install 不再卡死在已关闭的旧端口。"
                ),
                "default_checked": True,
            }
        )
    if "WPAD_AUTO_DETECT_ON" in codes:
        plan.append(
            {
                "id": "disable_wpad",
                "label": "关闭 Windows 自动检测代理设置（WPAD）以消除首连卡顿",
                "target_summary": "将当前用户 WinINet AutoDetect 由 1 置为 0（改前自动备份可还原）",
                "ports": ["HKCU\\...\\Internet Settings\\AutoDetect"],
                "impact": (
                    "• 修改对象：仅关闭当前用户的「自动检测代理设置 (WPAD)」开关，不影响手动代理、PAC 脚本或加速软件。\n"
                    "• 修复后影响：消除家庭/校园无 WPAD 服务环境下的浏览器首连 1~3 秒探测延迟；若企业内网依赖 WPAD 自动下发，可随时从备份一键还原。"
                ),
                "default_checked": True,
            }
        )
    return plan


def _plain_issue_sentence(issue: dict[str, Any]) -> str:
    code = issue.get("code", "")
    mapping = {
        "PROXY_PORT_MISMATCH": "电脑系统代理还指着一个旧端口，但我们检测到你本机另一个代理端口正在正常运行，一键把系统代理改指到存活端口就能立刻恢复。",
        "ORPHAN_PROXY": "你之前用过的代理软件已经关了，但它忘了把电脑的网络总开关一起关掉，导致浏览器或游戏一直往一个不存在的端口发请求，所以就断网了。",
        "EMPTY_PROXY_SERVER": "电脑的网络代理开关被打开了，但里面没填任何代理地址，会导致部分联网程序卡住。",
        "ORPHAN_PAC": "电脑里残留了一个已经失效的自动配置脚本地址（PAC），即使表面关了代理也会让网页一直转圈。",
        "PAC_CONFIGURED": "系统启用了自动代理脚本（PAC），它的路由优先级独立于常规端口开关。",
        "ORPHAN_WINHTTP": "电脑系统后台服务还记着一个已经失效的代理地址，可能会影响系统更新或部分桌面软件联网。",
        "DEAD_DEV_TOOL_PROXY": "Git 或 npm 自己的全局配置文件里还留着旧的代理端口，即使系统网络正常，终端装包拉代码依然会报错。",
        "WATT_TOOLKIT_CONFLICT": "检测到 Watt Toolkit (Steam++) 与其它代理软件同时在跑，两者同时拦截 443 端口和改 Hosts 容易互相冲突。",
        "NETWORK_UNREACHABLE_ALL": "所有测试网站直连和走代理全都连不上，优先排查网线/Wi-Fi、电脑系统时间是否正确或防火墙拦截。",
        "DEAD_ENV_PROXY": "电脑里留着一条给命令行工具（比如 git、pip）用的旧代理记录，指向了一个早就关闭的端口，所以浏览器正常但这些工具会报错。",
        "TUN_AND_SYSPROXY_BOTH_ACTIVE": "你的加速软件同时开了“系统代理”和“虚拟加速网卡”两种模式，两个开关打架容易导致游戏联机失败或卡顿。",
        "HOSTS_OVERRIDE_CONFLICT": "电脑的本地网址映射表里还留着几条以前加速工具改过的旧记录，可能会把正常网址指到旧地址去。",
        "DANGEROUS_BYPASS": "系统白名单里不小心把需要加速的海外商店/网站（如 Steam 商店）设成了“不走代理”，这会导致你直接打不开商店。",
        "MISSING_BYPASS": "有几个国内网站或国服游戏/地区检测接口没有放进“直连白名单”，结果它们也绕远路去国外转了一圈，容易变慢或活动显示异常。",
        "CLIENT_CONFIG_DRIFT": "你电脑里装的代理软件自己的配置文件里少了部分直连规则，下次重启或切换代理开关时，可能会把刚才修好的设置重新盖掉。",
        "STALE_FAKE_IP_DNS": "系统临时网址缓存里还留着几条上次开虚拟网卡时的旧地址，没开虚拟网卡时就会连不上。",
        "CLIENT_RUNTIME_MODE_MISMATCH": "代理软件虽然配置好了分流列表，但软件内存里当前切到了全局(Global)或直连(Direct)模式，需要手动切回 Rule(规则分流)。",
        "CA_ENV_CONFLICT": "命令行证书环境变量（如 SSL_CERT_FILE / NODE_EXTRA_CA_CERTS）指向了一个不存在的文件，导致浏览器能上网但命令行报 SSL 验证错误。",
        "MULTI_GATEWAY_CONFLICT": "检测到电脑同时激活了多个物理默认网关（比如同时连着有线网和手机热点/Wi-Fi），容易让网络出口跳变卡顿。",
        "WPAD_AUTO_DETECT_ON": "系统「自动检测代理设置」处于开启状态，在内网没有 WPAD 脚本服务时容易让浏览器首次加载卡顿数秒。",
        "IPV6_BLACKHOLE_RISK": "目标网站返回了 IPv6 地址但当前活动物理网卡没有 IPv6 默认网关，可能触发 3~5 秒 IPv6 超时回退。",
        "PROXY_NODE_UNREACHABLE": "代理软件的本地端口虽然开着，但你当前选中的海外节点实际连不通目标网站，需要去代理软件里换个可用节点。",
        "ENDPOINT_UNSTABLE": "有部分网站刚才测速时出现偶发丢包或延迟非常高，网络正在波动或节点拥堵。",
        "CAPTIVE_PORTAL_DETECTED": "当前 Wi-Fi / 校园网正在强制跳转网页登录认证（Captive Portal），在浏览器完成登录放行前所有直连与代理节点都会被拦截。",
    }
    if code in mapping:
        return mapping[code]
    if code.startswith("ROUTE_MISMATCH_"):
        return f"{issue.get('title', '有软件')}目前走错了网络路线（{issue.get('detail', '')}），导致体验变慢或打不开。"
    return f"{issue.get('title', '')}（{issue.get('detail', '')}）"


def build_local_fallback_diagnosis(
    report: dict[str, Any],
    user_question: str = "",
) -> str:
    """无 API Key 时的纯大白话本地专家诊断报告。"""
    w = report.get("wininet", {})
    clients = report.get("clients", {}).get("active_processes", [])
    issues = report.get("issues", [])
    auto_plan = compute_auto_fix_plan(report)

    if w.get("proxy_enable"):
        proxy_summary = (
            f"你的电脑当前开着代理通道（软件：{', '.join(clients) or '本地代理'}），线路是通的。"
            if w.get("port_alive")
            else "你的电脑系统代理开关是开着的，但背后的代理软件其实已经关掉了（最容易导致网页和游戏突然断网）。"
        )
    else:
        proxy_summary = "你的电脑当前没有开系统代理，所有软件默认都在直接上网。"

    lines: list[str] = ["### 我帮你看过了，用大白话给你总结一下：", ""]

    if not issues:
        lines.append(f"**一句话结论**：电脑现在的网络通道很干净，没有什么明显冲突！{proxy_summary}")
    elif report.get("overall_status") == "critical":
        lines.append(f"**一句话结论**：找到导致打不开网页/软件的元凶了！{proxy_summary}")
    else:
        lines.append(f"**一句话结论**：现在能正常上网，但有 **{len(issues)} 处小绕路或设置没对齐**，修好之后会更稳、更快。{proxy_summary}")

    if issues:
        lines.append("\n#### 具体是哪里出了问题？")
        for idx, iss in enumerate(issues, 1):
            lines.append(f"{idx}. {_plain_issue_sentence(iss)}")

    lines.append("\n#### 接下来怎么弄？（不用自己找设置）")
    if auto_plan:
        lines.append("下面这些问题，点一下本卡片下方的 **「✨ 一键自动解决」** 按钮，我就能直接帮你安全修好（修改前会自动留备份，随时可以撤回）：")
        for step in auto_plan:
            lines.append(f"- ✅ {step['label']}")
    else:
        lines.append("- 当前不需要修改你电脑里的系统开关。")

    codes = {i.get("code") for i in issues}
    manual_notes: list[str] = []
    if "PROXY_NODE_UNREACHABLE" in codes or "ENDPOINT_UNSTABLE" in codes:
        manual_notes.append("打开你的代理软件，换一个延迟更低、稳定的地区节点，然后回首页点击该行右侧「复测」或重新体检。")
    if "ORPHAN_WINHTTP" in codes:
        manual_notes.append("以管理员身份打开命令行运行 `netsh winhttp reset proxy`，清除后台服务里残留的死代理地址。")
    if "CLIENT_RUNTIME_MODE_MISMATCH" in codes:
        manual_notes.append("在代理软件主界面把代理模式切回「规则分流 (Rule)」，避免全部流量被强制全局或直连。")
    if "WATT_TOOLKIT_CONFLICT" in codes:
        manual_notes.append("不要同时开启 Watt Toolkit (Steam++) 和其它代理软件，保留其中一个即可避免端口与证书打架。")
    if "TUN_AND_SYSPROXY_BOTH_ACTIVE" in codes:
        manual_notes.append("打开你的代理软件，把「系统代理」和「虚拟网卡 (TUN)」关掉其中任意一个，不要两个一起开。")
    if "MULTI_GATEWAY_CONFLICT" in codes:
        manual_notes.append("如果电脑同时插着网线又连着 Wi-Fi 或手机热点，建议只保留一条主网络，防止出口跳变掉线。")
    if "IPV6_BLACKHOLE_RISK" in codes:
        manual_notes.append("当前网络没有 IPv6 出口但收到了 IPv6 解析记录，若网页打开总卡 3~5 秒可在网卡设置里关闭 IPv6 或更换干净 DNS。")
    if "HOSTS_OVERRIDE_CONFLICT" in codes:
        manual_notes.append("用记事本（管理员）打开系统 hosts 文件，把旧版加速工具留下的过期域名记录注释或删掉。")
    if "CLIENT_CONFIG_DRIFT" in codes:
        manual_notes.append("如果你以后重启了代理软件，记得再点一次「一键优化」，防止它把分流规则重新盖掉。")
    if "NETWORK_UNREACHABLE_ALL" in codes:
        manual_notes.append("先核查网线/Wi-Fi 是否已连上、电脑右下角系统时间是否准确，以及防火墙是否拦截了出站连接。")
    if "STALE_FAKE_IP_DNS" in codes:
        manual_notes.append("如果网页还是偶尔抽风，重启一下电脑或刷新一下本地缓存即可。")
    if not issues and not auto_plan:
        manual_notes.append("如果还是某一个特定游戏/网站连不上，多半是你的节点本身太卡了，可以在代理软件里换个地区节点试试，或者在首页用「临时对比端口」测一下。")

    if manual_notes:
        lines.append("\n#### 需要你自己顺手点一下的地方：")
        for m in manual_notes:
            lines.append(f"- 👉 {m}")

    if user_question.strip():
        lines.append(f"\n> 关于你刚问的「{user_question.strip()[:100]}」：如果上面还没覆盖到，建议先点击一键自动解决，再用首页「临时对比端口」确认是不是节点本身不通。")
    return "\n".join(lines)


def build_ai_messages(
    report: dict[str, Any],
    user_question: str = "",
    history: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, str]]:
    """裁剪并脱敏体检数据构造高质量提示词，控制 Token 体积（支持多轮安全追问）。"""
    compact_report = sanitize_payload(
        {
            "overall_status": report.get("overall_status"),
            "overall_label": report.get("overall_label"),
            "selected_apps": report.get("selected_apps"),
            "wininet": {
                "proxy_enable": report.get("wininet", {}).get("proxy_enable"),
                "proxy_server": report.get("wininet", {}).get("proxy_server"),
                "port_alive": report.get("wininet", {}).get("port_alive"),
                "orphan_proxy": report.get("wininet", {}).get("orphan_proxy"),
                "override_health": report.get("wininet", {}).get("override_health"),
            },
            "layers": report.get("layers"),
            "clients": report.get("clients"),
            "causal": report.get("causal"),
            "issues": report.get("issues"),
            "endpoints": [
                {
                    "category": e.get("category"),
                    "name": e.get("name"),
                    "host": e.get("host"),
                    "expected_route": e.get("expected_route"),
                    "effective_route": e.get("effective_route"),
                    "route_matches_expectation": e.get("route_matches_expectation"),
                    "direct": e.get("direct"),
                    "proxy": e.get("proxy"),
                    "content_match_ok": e.get("content_match_ok"),
                }
                for e in report.get("endpoints", [])
            ],
        }
    )

    system_prompt = (
        "你是一位非常耐心、专门帮完全不懂电脑技术的朋友看网络毛病的好友。\n"
        "请根据下面提供的体检结果，用**100% 通俗易懂的大白话**回复，必须遵守以下铁律：\n"
        "- **禁止直接堆砌黑话和英文缩写**：不要直接写 WinINet、WinHTTP、ProxyOverride、HTTP_PROXY、Fake-IP、DNS 等词；如果非要提，必须用生活中的大白话（比如“电脑的网络总开关”、“国内直连白名单”、“软件里的旧缓存记录”）。\n"
        "- **语气像微信聊天一样亲切直接**，少写长篇大论，严格按以下 4 块输出：\n"
        "  1. **一句话告诉你啥毛病**（比如：你的加速软件关了，但电脑开关还开着，所以卡住了）\n"
        "  2. **哪些软件/游戏受影响**\n"
        "  3. **怎么解决（能点网页自动修的，直接叫他点下方的「一键自动解决」按钮；需要他自己动手的，用一两句话说明白）**\n"
        "  4. **以后怎么避免再遇到**\n"
        "如果针对用户问题需要新增一个测速或直连软件规则，可在最后附带可选 JSON 代码块：\n"
        "```json\n"
        '{"recommended_app": {"name": "软件名", "url": "https://example.com/", "expected_route": "proxy", "required_bypass": ["cdn.example.com"]}}\n'
        "```\n"
        "注意：严格基于输入数据说话，没检测到的问题不要瞎猜。"
    )
    user_content = f"以下是当前本机脱敏体检快照：\n```json\n{json.dumps(compact_report, ensure_ascii=False, indent=2)}\n```"
    msgs: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
    if isinstance(history, list) and history:
        msgs.append({"role": "user", "content": user_content + "\n请先结合上面的体检结果解答。"})
        for item in history[-6:]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "")
            content = mask_secret(str(item.get("content") or "")).strip()[:1600]
            if role in ("user", "assistant") and content:
                msgs.append({"role": role, "content": content})
        msgs.append({"role": "user", "content": mask_secret(user_question.strip()) or "基于上面的进展，请进一步帮我看看怎么处理？"})
    else:
        msgs.append(
            {
                "role": "user",
                "content": f"{user_content}\n\n用户补充问题：{mask_secret(user_question.strip()) or '请全面分析当前异常并给出最优分流与修复建议。'}",
            }
        )
    return msgs


def _post_chat_completion(
    *,
    clean_base: str,
    is_local_ollama: bool,
    clean_model: str,
    api_key: str,
    messages: list[dict[str, Any]],
    proxy_mode: str,
    system_proxy_url: Optional[str],
    timeout_sec: float,
    http_client: Optional[httpx.Client],
    is_vision: bool = False,
) -> dict[str, Any]:
    """统一向 OpenAI 兼容接口发送对话或视觉请求，集中处理代理路由、脱敏与兼容性报错。"""
    endpoint = clean_base if clean_base.endswith("/chat/completions") else f"{clean_base}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    payload = {
        "model": clean_model,
        "messages": messages,
        "temperature": 0.2,
    }

    client_kwargs: dict[str, Any] = {
        "timeout": timeout_sec,
        "trust_env": False,
        "follow_redirects": False,
        "verify": shared_ssl_context(),
    }
    if proxy_mode == "system_proxy" and system_proxy_url:
        client_kwargs["proxy"] = system_proxy_url
    elif proxy_mode == "auto" and system_proxy_url and _should_use_auto_proxy(clean_base, is_local_ollama):
        client_kwargs["proxy"] = system_proxy_url

    resp_status = 0
    resp_raw = b""
    try:
        if http_client is not None:
            with http_client.stream("POST", endpoint, headers=headers, json=payload) as resp:
                resp_status = resp.status_code
                resp_raw = _read_bounded_response(resp, _MAX_AI_BODY_BYTES)
        else:
            with httpx.Client(**client_kwargs) as client:
                with client.stream("POST", endpoint, headers=headers, json=payload) as resp:
                    resp_status = resp.status_code
                    resp_raw = _read_bounded_response(resp, _MAX_AI_BODY_BYTES)
    except httpx.TimeoutException:
        return {
            "ok": False,
            "error": "AI 接口请求超时，请检查所选接口的代理路由模式（国内接口选“直连”，海外接口选“走系统代理”）。",
        }
    except ImportError:
        return {
            "ok": False,
            "error": "当前系统代理为 SOCKS5 协议但未安装 socksio 依赖，请改用 HTTP 混合代理端口或切换直连模式。",
        }
    except (httpx.RequestError, httpx.InvalidURL, ValueError) as exc:
        return {
            "ok": False,
            "error": mask_secret(
                f"连接 AI 接口失败（{type(exc).__name__}），请核对 Base URL 与网络连通性。",
                extra_secret=api_key,
            ),
        }

    if resp_status == 401:
        return {"ok": False, "error": "API Key 无效或已过期（HTTP 401）。"}
    if resp_status == 429:
        return {"ok": False, "error": "AI 接口触发限流或额度不足（HTTP 429）。"}
    if 300 <= resp_status < 400:
        return {"ok": False, "error": f"AI 接口返回了重定向（HTTP {resp_status}），请填写最终的 HTTPS 接口地址。"}
    if resp_status >= 400:
        snippet = mask_secret(resp_raw.decode("utf-8", errors="replace")[:240], extra_secret=api_key)
        if is_vision and any(k in snippet.lower() for k in ("image", "vision", "multimodal", "unknown variant")):
            return {
                "ok": False,
                "error": (
                    f"你当前选用的模型「{clean_model}」暂不支持看图识别（HTTP {resp_status}）。"
                    "请切换为支持视觉的模型（如 OpenAI gpt-4o-mini、OpenRouter google/gemini-2.0-flash-001、硅基流动 Qwen/Qwen2-VL-72B-Instruct 等）后再试。"
                ),
            }
        return {"ok": False, "error": f"AI 接口返回 HTTP {resp_status}: {snippet}"}

    try:
        data = json.loads(resp_raw.decode("utf-8", errors="replace"))
        raw_content = data["choices"][0]["message"]["content"]
        if raw_content is None:
            return {"ok": False, "error": "AI 接口返回了空回复，请稍后重试或切换模型。"}
        content = str(raw_content)
    except (ValueError, KeyError, IndexError, TypeError):
        return {"ok": False, "error": "AI 接口返回格式不符合 OpenAI Chat Completions 规范。"}

    return {"ok": True, "content": content, "usage": data.get("usage")}


def diagnose_with_api_key(
    report: dict[str, Any],
    base_url: str,
    model: str,
    api_key: str = "",
    user_question: str = "",
    proxy_mode: str = "auto",
    system_proxy_url: Optional[str] = None,
    timeout_sec: float = 30.0,
    http_client: Optional[httpx.Client] = None,
    history: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """调用用户自带的 OpenAI 兼容接口进行网络诊断（Key 绝不落盘、绝不回传）。"""
    clean_base, is_local_ollama = validate_ai_base_url(
        base_url,
        skip_dns_check=bool(system_proxy_url and proxy_mode != "direct"),
    )
    clean_model = model.strip()
    if not clean_model:
        raise ValueError("请填写模型名称（例如 deepseek-chat / gpt-4o-mini）")

    if not api_key.strip() and not is_local_ollama:
        raise ValueError("请填写你的 API Key（本工具不会将 Key 写入磁盘或日志）")

    raw_res = _post_chat_completion(
        clean_base=clean_base,
        is_local_ollama=is_local_ollama,
        clean_model=clean_model,
        api_key=api_key,
        messages=build_ai_messages(report, user_question, history=history),
        proxy_mode=proxy_mode,
        system_proxy_url=system_proxy_url,
        timeout_sec=timeout_sec,
        http_client=http_client,
        is_vision=False,
    )
    if not raw_res.get("ok"):
        return raw_res
    content = str(raw_res["content"])
    return {
        "ok": True,
        "model": clean_model,
        "diagnosis_markdown": content,
        "suggested_app": extract_recommended_app(content),
        "auto_fixes": compute_auto_fix_plan(report),
        "usage": raw_res.get("usage"),
    }


def iter_diagnose_with_api_key(
    report: dict[str, Any],
    base_url: str,
    model: str,
    api_key: str = "",
    user_question: str = "",
    proxy_mode: str = "auto",
    system_proxy_url: Optional[str] = None,
    history: Optional[list[dict[str, Any]]] = None,
    timeout_sec: float = 40.0,
    http_client: Optional[httpx.Client] = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """流式调用 BYOK OpenAI Chat Completions 接口（逐字推送 delta，末尾附结构化推荐与修复方案）。"""
    clean_base, is_local_ollama = validate_ai_base_url(
        base_url,
        skip_dns_check=bool(system_proxy_url and proxy_mode != "direct"),
    )
    clean_model = model.strip()
    if not clean_model:
        raise ValueError("请填写模型名称（例如 deepseek-chat / gpt-4o-mini）")
    if not api_key.strip() and not is_local_ollama:
        raise ValueError("请填写你的 API Key（本工具不会将 Key 写入磁盘或日志）")

    endpoint = clean_base if clean_base.endswith("/chat/completions") else f"{clean_base}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    payload = {
        "model": clean_model,
        "messages": build_ai_messages(report, user_question, history=history),
        "temperature": 0.2,
        "stream": True,
    }
    client_kwargs: dict[str, Any] = {
        "timeout": timeout_sec,
        "trust_env": False,
        "follow_redirects": False,
        "verify": shared_ssl_context(),
    }
    if proxy_mode == "system_proxy" and system_proxy_url:
        client_kwargs["proxy"] = system_proxy_url
    elif proxy_mode == "auto" and system_proxy_url and _should_use_auto_proxy(clean_base, is_local_ollama):
        client_kwargs["proxy"] = system_proxy_url

    chunks: list[str] = []
    try:
        ctx_mgr = None
        client = http_client
        if client is None:
            ctx_mgr = httpx.Client(**client_kwargs)
            client = ctx_mgr.__enter__()
        try:
            with client.stream("POST", endpoint, headers=headers, json=payload) as resp:
                if resp.status_code == 401:
                    yield ("error", {"ok": False, "error": "API Key 无效或已过期（HTTP 401）。"})
                    return
                if resp.status_code == 429:
                    yield ("error", {"ok": False, "error": "AI 接口触发限流或额度不足（HTTP 429）。"})
                    return
                if 300 <= resp.status_code < 400:
                    yield ("error", {"ok": False, "error": f"AI 接口返回了重定向（HTTP {resp.status_code}），请填写最终的 HTTPS 接口地址。"})
                    return
                if resp.status_code >= 400:
                    err_buf = bytearray()
                    for b in resp.iter_bytes():
                        if not b:
                            continue
                        err_buf.extend(b[: max(0, 4096 - len(err_buf))])
                        if len(err_buf) >= 4096:
                            break
                    body = mask_secret(err_buf.decode("utf-8", errors="replace")[:240], extra_secret=api_key)
                    yield ("error", {"ok": False, "error": f"AI 接口返回 HTTP {resp.status_code}: {body}"})
                    return

                ctype = (resp.headers.get("content-type") or "").lower()
                if "text/event-stream" in ctype:
                    for raw_line in resp.iter_lines():
                        line = (raw_line or "").strip()
                        if not line or not line.startswith("data:"):
                            continue
                        data_part = line[5:].strip()
                        if data_part == "[DONE]":
                            break
                        try:
                            obj = json.loads(data_part)
                            if not isinstance(obj, dict):
                                continue
                            choices = obj.get("choices")
                            first_choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
                            delta_obj = first_choice.get("delta") if isinstance(first_choice.get("delta"), dict) else {}
                            delta = delta_obj.get("content")
                            if isinstance(delta, str) and delta:
                                chunks.append(delta)
                                yield ("delta", {"text": delta})
                        except ValueError:
                            continue
                else:
                    body_bytes = _read_bounded_response(resp, _MAX_AI_BODY_BYTES)
                    obj = json.loads(body_bytes.decode("utf-8", errors="replace"))
                    raw_text = obj["choices"][0]["message"]["content"]
                    if raw_text is not None and str(raw_text):
                        text = str(raw_text)
                        chunks.append(text)
                        yield ("delta", {"text": text})
        finally:
            if ctx_mgr is not None:
                ctx_mgr.__exit__(None, None, None)
    except httpx.TimeoutException:
        yield ("error", {"ok": False, "error": "AI 接口请求超时，请检查代理路由模式。"})
        return
    except ImportError:
        yield ("error", {"ok": False, "error": "当前系统代理为 SOCKS5 协议但未安装 socksio 依赖，请改用 HTTP 代理端口或直连模式。"})
        return
    except (httpx.RequestError, httpx.InvalidURL, ValueError, KeyError, IndexError, TypeError) as exc:
        yield ("error", {"ok": False, "error": mask_secret(f"AI 流式响应异常（{type(exc).__name__}）", extra_secret=api_key)})
        return

    full_md = "".join(chunks)
    if not full_md.strip():
        yield ("error", {"ok": False, "error": "AI 接口未返回有效内容，请检查模型名称或稍后重试。"})
        return
    yield (
        "done",
        {
            "ok": True,
            "model": clean_model,
            "diagnosis_markdown": full_md,
            "suggested_app": extract_recommended_app(full_md),
            "auto_fixes": compute_auto_fix_plan(report),
        },
    )


_IMAGE_DATA_URL_RE = re.compile(r"^data:image/(?:png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=\s]+$", re.IGNORECASE)


def lookup_app_endpoints_with_api_key(
    *,
    app_name: str,
    base_url: str,
    model: str,
    api_key: str = "",
    proxy_mode: str = "auto",
    system_proxy_url: Optional[str] = None,
    timeout_sec: float = 25.0,
    http_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """仅向用户自带的 AI 发送软件名称，生成官网/探测端点草稿供预览确认（绝不自动保存）。"""
    import ipaddress

    clean_name = re.sub(r"[\r\n\t]+", " ", str(app_name or "")).strip()[:80]
    if not clean_name:
        raise ValueError("请先在表单输入要查询的软件或网站名称")

    clean_base, is_local_ollama = validate_ai_base_url(
        base_url,
        skip_dns_check=bool(system_proxy_url and proxy_mode != "direct"),
    )
    clean_model = model.strip()
    if not clean_model:
        raise ValueError("请先填写 AI 模型名称（如 deepseek-chat / gpt-4o-mini）")
    if not api_key.strip() and not is_local_ollama:
        raise ValueError("请先在第 4 页填写 API Key（或切换为本机 Ollama 离线模型）")

    messages = [
        {
            "role": "system",
            "content": (
                "你是网络诊断规则助手。用户只提供一个软件名称，请你返回该软件官方用于连通性测试的单个主网址与分流建议。\n"
                "严格只输出一个 JSON 对象，不要附加多余解释，格式如下：\n"
                '{"name":"软件规范名","category":"分类(如 AI 工具/开发工具/海外效率/游戏平台/国内直连基准/自定义)",'
                '"url":"https://官网或API地址/","expected_route":"proxy 或 direct 或 any",'
                '"required_bypass":["如国内CDN或直连域名，无则[]"],"reason":"一句话说明为什么走代理或直连"}\n'
                "注意：如果不确定真实官网域名，请将 url 设为空字符串 \"\" 并说明原因，严禁瞎编不存在的域名。"
            ),
        },
        {"role": "user", "content": f"软件名称：{clean_name}"},
    ]

    raw_res = _post_chat_completion(
        clean_base=clean_base,
        is_local_ollama=is_local_ollama,
        clean_model=clean_model,
        api_key=api_key,
        messages=messages,
        proxy_mode=proxy_mode,
        system_proxy_url=system_proxy_url,
        timeout_sec=timeout_sec,
        http_client=http_client,
        is_vision=False,
    )
    if not raw_res.get("ok"):
        return raw_res

    raw_text = str(raw_res["content"]).strip()
    parsed_obj: Optional[dict[str, Any]] = None
    for candidate in _JSON_FENCE_RE.findall(raw_text) + [raw_text]:
        try:
            start = candidate.find("{")
            end = candidate.rfind("}")
            if start != -1 and end > start:
                obj = json.loads(candidate[start : end + 1])
                if isinstance(obj, dict):
                    parsed_obj = obj
                    break
        except ValueError:
            continue

    if not parsed_obj:
        return {"ok": False, "error": "AI 返回内容未能解析为标准 JSON，请手动提取或重问一次。"}

    raw_url = str(parsed_obj.get("url") or "").strip()
    safe_url = ""
    if raw_url:
        try:
            pu = urlparse(raw_url)
            _ = pu.port
            phost = (pu.hostname or "").strip().lower().rstrip(".")
            if (
                (pu.scheme or "").lower() in ("http", "https")
                and phost
                and not (pu.username or pu.password)
                and phost not in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
            ):
                is_bad_ip = False
                if _NUMERIC_HOST_RE.fullmatch(phost):
                    try:
                        is_bad_ip = _is_non_public_ip(phost)
                    except ValueError:
                        is_bad_ip = True
                else:
                    try:
                        is_bad_ip = _is_non_public_ip(phost)
                    except ValueError:
                        pass
                if not is_bad_ip:
                    safe_url = raw_url
        except ValueError:
            safe_url = ""

    route = str(parsed_obj.get("expected_route") or "proxy").strip().lower()
    if route not in ("proxy", "direct", "any"):
        route = "proxy"

    raw_bypass = parsed_obj.get("required_bypass") or []
    bypass_list = [str(x).strip() for x in raw_bypass if str(x).strip()][:8] if isinstance(raw_bypass, list) else []

    return {
        "ok": True,
        "model": clean_model,
        "draft": {
            "name": str(parsed_obj.get("name") or clean_name).strip()[:60] or clean_name,
            "category": str(parsed_obj.get("category") or "自定义").strip()[:24] or "自定义",
            "url": safe_url,
            "expected_route": route,
            "required_bypass": bypass_list,
            "reason": mask_secret(str(parsed_obj.get("reason") or "已根据软件常见网络架构生成预览，请核对网址后保存。"))[:200],
        },
    }


def diagnose_screenshot_with_api_key(
    report: dict[str, Any],
    image_data_url: str,
    base_url: str,
    model: str,
    api_key: str = "",
    user_question: str = "",
    proxy_mode: str = "auto",
    system_proxy_url: Optional[str] = None,
    timeout_sec: float = 45.0,
    http_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """用用户自带的多模态视觉模型提取报错截图内容，并结合当前五层体检定位原因（图片与 Key 均零落盘）。"""
    clean_base, is_local_ollama = validate_ai_base_url(
        base_url,
        skip_dns_check=bool(system_proxy_url and proxy_mode != "direct"),
    )
    clean_model = model.strip()
    if not clean_model:
        raise ValueError("请填写支持看图的模型名称（如 gpt-4o-mini / gemini-2.0-flash / Qwen2-VL）")
    if not api_key.strip() and not is_local_ollama:
        raise ValueError("请填写你的 API Key（识图请求将直接发往你选择的接口，图片与 Key 绝不存硬盘）")

    img = (image_data_url or "").strip()
    img_valid = False
    if img and len(img) <= 3_500_000 and "," in img:
        head, b64_body = img.split(",", 1)
        if head.lower() in ("data:image/png;base64", "data:image/jpeg;base64", "data:image/jpg;base64", "data:image/webp;base64") and len(b64_body) >= 16:
            import base64 as _b64

            try:
                _b64.b64decode(b64_body, validate=True)
                img_valid = True
            except Exception:
                img_valid = False
    if not img_valid:
        raise ValueError("请上传有效的 PNG / JPG / WebP 报错截图（压缩后不超过 2.5MB）")

    text_msgs = build_ai_messages(report, user_question)
    system_prompt = (
        text_msgs[0]["content"]
        + "\n- 本次用户额外附带了一张【软件/终端/游戏报错截图】，请严格按以下结构回答：\n"
        "  1. **【截图提取出的关键报错】**（完整摘抄截图里的错误码、网站/Agent 名称与提示词）\n"
        "  2. **【结合你电脑体检的真实原因（大白话）】**\n"
        "  3. **【怎么一步步解决】**（如果可用 NetCompass 一键解决，明确告诉他去哪一页点哪个按钮）"
    )
    user_prompt = (
        text_msgs[1]["content"]
        + "\n\n请先从下方附带的报错截图中提取核心错误文本，再结合本机体检快照定位原因。"
    )
    vision_messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {
            "role": "user",
            "content": [
                {"type": "text", "text": user_prompt},
                {"type": "image_url", "image_url": {"url": img}},
            ],
        },
    ]

    raw_res = _post_chat_completion(
        clean_base=clean_base,
        is_local_ollama=is_local_ollama,
        clean_model=clean_model,
        api_key=api_key,
        messages=vision_messages,
        proxy_mode=proxy_mode,
        system_proxy_url=system_proxy_url,
        timeout_sec=timeout_sec,
        http_client=http_client,
        is_vision=True,
    )
    if not raw_res.get("ok"):
        return raw_res

    content = str(raw_res["content"])
    local_matches: list[dict[str, str]] = []
    if content.strip():
        local_matches = match_error_text(content).get("matches", [])

    return {
        "ok": True,
        "model": clean_model,
        "diagnosis_markdown": content,
        "suggested_app": extract_recommended_app(content),
        "auto_fixes": compute_auto_fix_plan(report),
        "local_matches": local_matches,
        "usage": raw_res.get("usage"),
    }


_ERROR_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "err_proxy_conn_failed",
        "patterns": (
            r"ERR_PROXY_CONNECTION_FAILED",
            r"unable to connect to the proxy server",
            r"proxyconnectionerror",
            r"无法连接到代理服务器",
        ),
        "title": "电脑系统代理开关残留（指向了一个已关闭的代理端口）",
        "cause": "代理软件退出后没有把 Windows 系统代理开关关闭，导致浏览器、Steam 等软件一直往死端口发请求。",
        "suggestion": "先确认是否还开着代理软件；如果没开，直接去「3. 一键安全修复」点击「清理失效的残留代理开关」即可秒恢复。",
        "action_type": "clear_orphan",
        "action_label": "去一键清理残留代理开关",
        "target_tab": "repair",
    },
    {
        "id": "err_git_reset_or_port443",
        "patterns": (
            r"Recv failure:\s*Connection was reset",
            r"Failed to connect to .* port 443",
            r"schannel:\s*failed to receive",
            r"OpenSSL SSL_connect:\s*SSL_ERROR_SYSCALL",
            r"unable to access 'https://github\.com",
        ),
        "title": "Git / 终端没有走代理，或代理端口配置不一致",
        "cause": "Windows 下 Git 默认有时不会自动继承某些代理模式，直连 GitHub 443 端口时会被连接重置或超时。",
        "suggestion": "去「3. 一键安全修复」复制 Git 代理设置命令（或先在首页“临时对比端口”测一下你代理软件的实际端口，如 7890 / 10808）。",
        "action_type": "snippets",
        "action_label": "去复制 Git 代理配置命令",
        "target_tab": "repair",
    },
    {
        "id": "err_proxy_tunnel_or_env",
        "patterns": (
            r"ERR_TUNNEL_CONNECTION_FAILED",
            r"ProxyError",
            r"Cannot connect to proxy",
            r"CONNECT tunnel failed",
            r"ProxyConnect",
        ),
        "title": "命令行环境变量残留死端口，或当前代理节点转发失败",
        "cause": "pip / uv / conda / 浏览器尝试通过代理建立隧道时失败，常见于环境变量 HTTP_PROXY 指向旧端口，或机场节点暂时不可用。",
        "suggestion": "先点「安全清理失效环境变量代理」，再到首页用「临时对比端口」确认端口与节点是否畅通。",
        "action_type": "clear_dead_env",
        "action_label": "去清理失效环境变量代理",
        "target_tab": "repair",
    },
    {
        "id": "err_ssl_eof_or_cert",
        "patterns": (
            r"SSLEOFError",
            r"UNEXPECTED_EOF_WHILE_READING",
            r"CERT_AUTHORITY_INVALID",
            r"CERTIFICATE_VERIFY_FAILED",
        ),
        "title": "HTTPS/TLS 握手异常（常见于直连干扰、系统时间偏差或 TUN/代理冲突）",
        "cause": "请求在加密握手阶段被意外断开，或者代理工具同时开了系统代理与虚拟网卡造成路由错乱。",
        "suggestion": "在首页开启“极客详情”并点击「深度测速 + DNS检查」排查是否命中异常节点或双开冲突。",
        "action_type": "deep_scan",
        "action_label": "去首页运行深度测速检查",
        "target_tab": "overview",
    },
    {
        "id": "err_dns_resolve",
        "patterns": (
            r"ERR_NAME_NOT_RESOLVED",
            r"getaddrinfo failed",
            r"Could not resolve host",
            r"NameResolutionError",
        ),
        "title": "域名 DNS 解析失败（或残留 Fake-IP 缓存）",
        "cause": "电脑没能把网址翻译成 IP 地址，常见于切换 TUN 虚拟网卡后 DNS 缓存未刷新，或本地网络已断开。",
        "suggestion": "点击首页「深度测速 + DNS检查」对比本地 DNS 与阿里 DoH 解析结果，并在管理员命令行运行 ipconfig /flushdns。",
        "action_type": "deep_scan",
        "action_label": "去首页运行 DoH DNS 检查",
        "target_tab": "overview",
    },
    {
        "id": "err_steam_pubg_common",
        "patterns": (
            r"无网络",
            r"ERR_CONNECTION_TIMED_OUT",
            r"活动.*消失|国内活动|country-code",
        ),
        "title": "分流白名单缺失或商店域名被误加直连",
        "cause": "国内测区/API 域名绕远走了海外代理，或者商店主站误走了直连导致超时。",
        "suggestion": "去「3. 一键安全修复」点击「一键优化系统分流白名单」，或在首页勾选对应游戏后重新体检。",
        "action_type": "sync_override",
        "action_label": "去一键优化分流白名单",
        "target_tab": "repair",
    },
    {
        "id": "err_agent_cli_no_proxy",
        "patterns": (
            r"APIConnectionError",
            r"ConnectTimeout",
            r"ConnectionRefusedError",
            r"fetch failed",
            r"ECONNRESET",
            r"ETIMEDOUT",
            r"anthropic|claude|generativelanguage|cursor|openai",
        ),
        "title": "海外 AI Agent / CLI 未继承代理开关（或需要 TUN 模式）",
        "cause": "Claude Code / Codex / Cursor / Antigravity / Node.js 等命令行或桌面 Agent 经常不读取系统 WinINet 开关，直接连海外接口会超时或连接重置。",
        "suggestion": "1) 去「3. 一键安全修复」复制命令行环境变量注入命令；2) 或在代理软件中开启「虚拟网卡 (TUN)」并关闭普通系统代理；3) 到首页开启「AI Agent 与海外编程助手」适配器实测具体接口。",
        "action_type": "snippets",
        "action_label": "去复制终端代理 / 查 Agent",
        "target_tab": "repair",
    },
    {
        "id": "err_agent_region_blocked",
        "patterns": (
            r"unsupported_country",
            r"User location is not supported",
            r"not available in your country",
            r"Request not allowed.*region",
            r"country_region_unsupported",
        ),
        "title": "代理线路地区受限（端口通畅，但当前节点 IP 所在地不被 AI/服务商支持）",
        "cause": "当前使用的代理节点归属地被 Claude / Gemini / OpenAI 等海外服务封禁（如部分港台/高危数据中心节点）。",
        "suggestion": "这不是电脑设置错误！请在代理软件里切换到美国、日本或新加坡等受支持地区的干净节点，或用首页「临时对比端口」对比备用端口线路。",
        "action_type": "overview",
        "action_label": "去问 AI 或切换对比端口",
        "target_tab": "ai",
    },
]


_SYMPTOM_RULES: list[dict[str, Any]] = [
    {
        "id": "sym_steam_store",
        "patterns": (r"steam.*(黑屏|打不开|118|105|102|社区|商店|市场|连不上)", r"(商店|社区|市场).*steam"),
        "title": "Steam 商店 / 社区打不开或报 -118 / -105",
        "cause": "Steam 商店和社区需要走稳定的代理通道；如果域名被误放进直连白名单或代理节点失效，就会黑屏/报错。",
        "suggestion": "先确认白名单没有误伤 store.steampowered.com，并检查当前代理节点能否正常连上 Steam 商店。",
        "action_type": "sync_override",
        "action_label": "去检查白名单与 Steam 路线",
        "target_tab": "repair",
    },
    {
        "id": "sym_cn_slow",
        "patterns": (r"(国内|b站|bilibili|百度|淘宝|微信|下载|更新).*(慢|卡|绕路|转圈|超时)", r"(开了代理|开了梯子|开加速器).*(变慢|卡)"),
        "title": "开启代理后国内网站或游戏下载反而变慢",
        "cause": "常见原因是国内域名或下载 CDN 未加入直连白名单，导致国内流量绕去海外节点转了一圈。",
        "suggestion": "去「3. 一键安全修复」点击「一键优化系统分流白名单」，并按客户端菜单向导把直连域名同步进代理软件。",
        "action_type": "sync_override",
        "action_label": "去一键优化国内直连白名单",
        "target_tab": "repair",
    },
    {
        "id": "sym_all_offline",
        "patterns": (r"(关了|退出|重启).*(代理|梯子|加速器).*(断网|上不了网|打不开)", r"(全部|所有).*(网页|软件).*(打不开|连不上|断网)"),
        "title": "退出代理软件后全机断网或网页打不开",
        "cause": "典型孤儿系统代理残留（ProxyEnable=1 仍指向已关闭的旧端口）或失效 PAC 脚本未清空。",
        "suggestion": "直接去「3. 一键安全修复」点击「清理失效的残留代理开关」，若本机有其它存活端口也可一键改指。",
        "action_type": "clear_orphan",
        "action_label": "去一键清理残留开关",
        "target_tab": "repair",
    },
    {
        "id": "sym_ai_ide",
        "patterns": (r"(cursor|claude|gemini|chatgpt|openai|copilot|antigravity).*(连不上|超时|转圈|报错|地区|不可用|失败)",),
        "title": "海外 AI 工具 / IDE 编程助手连不上或转圈",
        "cause": "通常因命令行/Electron 未继承系统代理、节点地区受限（403）或代理模式/环境变量端口冲突。",
        "suggestion": "在首页切到「🤖 查海外 AI Agent」实测，或去第 3 页使用单进程沙盒启动器与环境变量清理。",
        "action_type": "overview",
        "action_label": "去第 3 页配置终端/代理通道",
        "target_tab": "repair",
    },
    {
        "id": "sym_git_pip_term",
        "patterns": (r"(git|pip|npm|uv|conda|curl|终端|命令行).*(10054|连不上|超时|报错|失败|ssl)",),
        "title": "浏览器正常但终端里 git / pip / npm 连不上",
        "cause": "浏览器走 Windows 系统代理，而终端工具受环境变量 HTTP_PROXY、全局 .gitconfig/.npmrc 死端口或失效 CA 证书变量影响。",
        "suggestion": "去「3. 一键安全修复」一键清理失效环境变量与 Git/npm 死代理，或直接复制 PowerShell/Git Bash 临时代理命令。",
        "action_type": "clear_dead_env",
        "action_label": "去一键清理终端死代理",
        "target_tab": "repair",
    },
]


def _build_context_symptom_diagnosis(raw: str, report: dict[str, Any]) -> Optional[dict[str, Any]]:
    """结合当前实时体检报告，对用户自然语言症状或报错给出上下文精准诊断（免 API Key）。"""
    issues = list(report.get("issues") or [])
    by_code = {str(i.get("code") or ""): i for i in issues}
    causal = report.get("causal") or {}
    root_cause = causal.get("root_cause") if causal.get("has_root_cause") else None
    discovered = ((report.get("clients") or {}).get("discovered_proxy_ports") or [])
    endpoints = list(report.get("endpoints") or [])

    if "PROXY_PORT_MISMATCH" in by_code:
        iss = by_code["PROXY_PORT_MISMATCH"]
        best_disc = next((x for x in discovered if x.get("protocol") != "socks5"), discovered[0] if discovered else None)
        sp = iss.get("suggested_port") or (best_disc["port"] if best_disc else None)
        if sp:
            return {
                "badge": "已结合本机实时体检锁定",
                "title": f"系统代理端口错配（本机存活端口 127.0.0.1:{sp}）",
                "detail": f"结合刚刚的体检数据，你的问题与系统代理指着死端口直接相关；同时已自动发现本机 127.0.0.1:{sp} 正在活跃监听，直接一键改指过去即可恢复！",
                "action_type": "repoint_proxy",
                "action_arg": str(sp),
                "action_label": f"⚡ 一键改指到存活端口 {sp}",
                "target_tab": "repair",
            }
    if "ORPHAN_PROXY" in by_code or "ORPHAN_PAC" in by_code or "EMPTY_PROXY_SERVER" in by_code:
        return {
            "badge": "已结合本机实时体检锁定",
            "title": "本机存在失效的残留系统代理开关",
            "detail": "刚才的体检已确认系统代理总开关指向死端口或失效 PAC，这是导致报错的直接根因，清理后即可恢复。",
            "action_type": "clear_orphan",
            "action_arg": "ORPHAN_PROXY",
            "action_label": "✨ 立即去清理残留代理开关",
            "target_tab": "repair",
        }
    if "DANGEROUS_BYPASS" in by_code:
        return {
            "badge": "已结合本机实时体检锁定",
            "title": "核心海外域名被误加进了直连白名单",
            "detail": by_code["DANGEROUS_BYPASS"].get("detail") or "商店/海外域名被系统绕过了代理，一键优化白名单即可恢复。",
            "action_type": "sync_override",
            "action_arg": "DANGEROUS_BYPASS",
            "action_label": "✨ 去一键清理误伤白名单",
            "target_tab": "repair",
        }
    if "DEAD_ENV_PROXY" in by_code or "DEAD_DEV_TOOL_PROXY" in by_code or "CA_ENV_CONFLICT" in by_code:
        code = "DEAD_ENV_PROXY" if "DEAD_ENV_PROXY" in by_code else ("DEAD_DEV_TOOL_PROXY" if "DEAD_DEV_TOOL_PROXY" in by_code else "CA_ENV_CONFLICT")
        return {
            "badge": "已结合本机实时体检锁定",
            "title": by_code[code].get("title", "开发工具/终端代理配置异常"),
            "detail": by_code[code].get("detail", "检测到终端环境变量或 Git/npm 死代理，清理后重开终端即可恢复。"),
            "action_type": "clear_dead_env",
            "action_arg": code,
            "action_label": "✨ 去一键清理终端配置",
            "target_tab": "repair",
        }
    if "PROXY_NODE_UNREACHABLE" in by_code:
        extra = f"（本机还发现其它活跃端口：{', '.join(str(x['port']) for x in discovered[:3])}，可点击对比测速）" if discovered else ""
        return {
            "badge": "已结合本机实时体检锁定",
            "title": "系统配置本身没坏，是当前选中的海外代理节点连不上",
            "detail": f"{by_code['PROXY_NODE_UNREACHABLE'].get('detail', '')}{extra}",
            "action_type": "deep_scan",
            "action_arg": "",
            "action_label": "切换节点后深度复测",
            "target_tab": "overview",
        }
    if root_cause:
        return {
            "badge": f"已关联主根因 · {root_cause.get('layer', '')}",
            "title": str(root_cause.get("title") or "发现可优化主根因"),
            "detail": str(root_cause.get("explanation") or ""),
            "action_type": str(root_cause.get("fix_action") or "repair"),
            "action_arg": str(root_cause.get("code") or ""),
            "action_label": "优先处理该主根因 →",
            "target_tab": "repair",
        }
    # 若体检全部绿灯，但用户反馈某软件问题，检查是否尚未勾选该软件
    low = raw.lower()
    if endpoints and not issues:
        w = report.get("wininet") or {}
        if not w.get("proxy_enable") and discovered:
            best_disc = next((x for x in discovered if x.get("protocol") != "socks5"), discovered[0])
            sp = best_disc["port"]
            return {
                "badge": "智能发现空闲本地代理",
                "title": f"系统代理目前关闭，但本机 127.0.0.1:{sp} 正在运行代理",
                "detail": f"你目前处于系统直连状态，但检测到 {best_disc['address']}（{best_disc['hint']}）正在监听。如果你要访问海外服务，可一键开启系统代理指向该端口或先对比测速。",
                "action_type": "repoint_proxy",
                "action_arg": str(sp),
                "action_label": f"⚡ 启用并指向端口 {sp}",
                "target_tab": "repair",
            }
        if any(k in low for k in ("steam", "cursor", "claude", "gemini", "github", "discord")):
            return {
                "badge": "结合当前绿灯体检分析",
                "title": "当前已选软件均通畅，建议核对目标软件是否已加入测速列表",
                "detail": "本机底层网络开关与已测项目目前健康，建议到第 2 页把报错的软件拖进来单软即测，或切到第 4 页贴截图让 AI 细查。",
                "action_type": "apps",
                "action_arg": "",
                "action_label": "去第 2 页添加并单测该软件",
                "target_tab": "apps",
            }
    return None


_COMPILED_MATCH_RULES: tuple[tuple[re.Pattern[str], dict[str, Any]], ...] = tuple(
    (
        re.compile("|".join(f"(?:{p.replace('.*', '.{0,120}')})" for p in rule["patterns"]), re.IGNORECASE),
        rule,
    )
    for rule in (*_ERROR_PATTERNS, *_SYMPTOM_RULES)
)


def match_error_text(error_text: str, report: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """根据用户粘贴的报错原文或自然语言症状，结合可选实时体检报告 0.1 秒智能定位原因（预编译有界正则防 ReDoS）。"""
    raw = (error_text or "").strip()[:32768]
    if not raw:
        raise ValueError("请先输入报错原文或描述你遇到的网络问题")

    matches: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for compiled_re, rule in _COMPILED_MATCH_RULES:
        if compiled_re.search(raw):
            if rule["id"] in seen_ids:
                continue
            seen_ids.add(rule["id"])
            matches.append(
                {
                    "id": rule["id"],
                    "title": rule["title"],
                    "cause": rule["cause"],
                    "suggestion": rule["suggestion"],
                    "action_type": rule["action_type"],
                    "action_label": rule["action_label"],
                    "target_tab": rule["target_tab"],
                }
            )

    ctx_diag = _build_context_symptom_diagnosis(raw, report) if isinstance(report, dict) and report else None

    return {
        "ok": True,
        "matched": len(matches) > 0 or ctx_diag is not None,
        "context_diagnosis": ctx_diag,
        "matches": matches,
        "fallback_hint": (
            ""
            if (matches or ctx_diag)
            else "暂未命中常见报错关键词，建议点击「开始一键体检」或把这段描述贴进第 4 页「AI 大白话问诊室」。"
        ),
    }


def preview_ai_payload(report: dict[str, Any], user_question: str = "") -> dict[str, Any]:
    """返回即将发给外部 AI 接口的精确脱敏报文，保障用户知情同意。"""
    clean_report = sanitize_payload(report)
    clean_q = mask_secret(user_question)
    msgs = build_ai_messages(clean_report, clean_q)
    return {
        "ok": True,
        "messages": msgs,
        "preview_text": json.dumps(msgs, ensure_ascii=False, indent=2),
    }


def format_plain_share_card(report: dict[str, Any]) -> str:
    """将脱敏后的体检报告浓缩为适合发微信/QQ/工单群的纯文本求助卡。"""
    report = sanitize_payload(report)
    w = report.get("wininet", {})
    layers = report.get("layers", {})
    clients = report.get("clients", {})
    issues = report.get("issues", [])
    endpoints = report.get("endpoints", [])

    proxy_state = (
        f"开启 ({w.get('proxy_server')}, 端口{'存活' if w.get('port_alive') else '已死!'})"
        if w.get("proxy_enable")
        else "关闭 (直连)"
    )
    bad_eps = [
        f"{e.get('name')}({e.get('effective_route')})"
        for e in endpoints
        if not (e.get("direct", {}).get("ok") or (e.get("proxy") or {}).get("ok")) or not e.get("route_matches_expectation")
    ]
    lines = [
        f"【NetCompass 网络体检求助卡】({str(report.get('checked_at', ''))[:19].replace('T', ' ')})",
        f"1) 总体结论：{report.get('overall_label', '--')}",
        f"2) 系统代理：{proxy_state} | 后台WinHTTP：{'开启' if layers.get('winhttp', {}).get('enabled') else '直连'}",
        f"3) 环境变量：{len(layers.get('env_proxies', {}).get('vars', {}))}项 (死端口{len(layers.get('env_proxies', {}).get('dead_vars', []))}项) | TUN网卡：{layers.get('tun_adapters', {}).get('active_count', 0)}个 | Hosts冲突：{len(layers.get('hosts', {}).get('conflicts', []))}条",
        f"4) 检测到代理软件：{', '.join(clients.get('active_processes', [])) or '无'}",
        f"5) 异常端点：{', '.join(bad_eps[:5]) or '全部正常'}",
    ]
    if issues:
        lines.append("6) 核心问题：")
        for idx, iss in enumerate(issues[:3], 1):
            lines.append(f"   - {idx}. {iss.get('title')}")
    else:
        lines.append("6) 核心问题：未发现配置冲突")
    lines.append(f"— NetCompass · 署名：{AUTHOR_WATERMARK}")
    return "\n".join(lines)


def format_github_issue_markdown(report: dict[str, Any]) -> str:
    """生成可直接粘贴至 GitHub Issue / 技术论坛的匿名结构化 Markdown 排障摘要。"""
    safe = sanitize_payload(report)
    w = safe.get("wininet") or {}
    layers = safe.get("layers") or {}
    net_base = layers.get("network_base") or {}
    causal = safe.get("causal") or {}
    issues = safe.get("issues") or []
    eps = safe.get("endpoints") or []

    md: list[str] = [
        f"### NetCompass 匿名诊断摘要 (`{str(safe.get('checked_at', ''))[:19]}`)",
        "",
        f"- **结论**: `{safe.get('overall_status', 'unknown')}` — {safe.get('overall_label', '--')}",
        f"- **WinINet**: Enable=`{w.get('proxy_enable')}`, Server=`{w.get('proxy_server') or 'none'}`, PortAlive=`{w.get('port_alive')}`, WPAD=`{w.get('auto_detect')}`",
        f"- **Layer 0 物理网关/DNS**: Gateway=`{len(net_base.get('default_gateways') or [])}` · DNS=`{', '.join(net_base.get('dns_servers') or []) or 'none'}` · IPv6_GW=`{net_base.get('has_ipv6_gateway')}`",
        f"- **客户端**: {', '.join((safe.get('clients') or {}).get('active_processes') or []) or '未检测到后台代理软件'}",
    ]
    if causal.get("has_root_cause") and causal.get("root_cause"):
        rc = causal["root_cause"]
        md.append(f"- **🎯 因果主根因**: `[{rc.get('code')}]` ({rc.get('layer')}) — {rc.get('explanation')}")
    md.append("")
    if issues:
        md.append("#### 检测到的异常")
        for iss in issues[:8]:
            md.append(f"- [{iss.get('severity')}] `{iss.get('code')}`: {iss.get('title')}")
        md.append("")
    if eps:
        md.append("<details><summary>已测软件端点明细 (" + str(len(eps)) + " 项)</summary>\n")
        md.append("| 项目 | 预期 | 实际 | 直连 | 代理 |")
        md.append("| --- | --- | --- | --- | --- |")
        for e in eps:
            d_ok = "✅" if (e.get("direct") or {}).get("ok") else "❌"
            p_info = e.get("proxy")
            p_ok = "—" if not p_info else ("✅" if p_info.get("ok") else "❌")
            md.append(f"| {e.get('name')} | {e.get('expected_route')} | {e.get('effective_route')} | {d_ok} | {p_ok} |")
        md.append("\n</details>")
    return "\n".join(md)


def _plain_endpoint_line(ep: dict[str, Any]) -> str:
    """将单个端点测试结果转换为普通人一眼看懂的一行话。"""
    name = str(ep.get("name") or ep.get("host") or "未知软件")
    direct = ep.get("direct") or {}
    proxy = ep.get("proxy") or {}
    route = str(ep.get("effective_route") or "")
    matched = bool(ep.get("route_matches_expectation", True))
    expected = str(ep.get("expected_route") or "")

    primary = proxy if (route == "proxy" and proxy) else direct
    best_ms = primary.get("avg_ms") if primary.get("avg_ms") is not None else primary.get("latency_ms")
    if best_ms is None:
        if direct.get("ok"):
            best_ms = direct.get("latency_ms")
        elif proxy.get("ok"):
            best_ms = proxy.get("latency_ms")
    ms_text = f"约 {best_ms}ms" if best_ms is not None else "已连上"

    if not direct.get("ok") and not proxy.get("ok"):
        return f"❌ {name}：目前连不上，可能打不开或加载转圈。"
    if route == "proxy" and expected == "proxy" and proxy and not proxy.get("ok"):
        return f"❌ {name}：当前代理节点连不上该站点，建议切换节点后复测。"
    if not matched:
        route_word = "走了代理" if route == "proxy" else "直接上网"
        expect_word = "应当直接连国内线路" if expected == "direct" else "应当走代理加速"
        return f"⚠️ {name}：路线有点歪（现在{route_word}，正常{expect_word}，{ms_text}）。"
    stability = str(primary.get("stability") or "")
    if stability == "flaky":
        return f"⚠️ {name}：偶发波动/丢包（{ms_text}，建议切换更稳的节点或稍后复测）。"
    if stability == "congested":
        return f"⚠️ {name}：延迟过高疑似拥堵（{ms_text}，当前线路很卡）。"
    way_word = "代理加速通道" if route == "proxy" else "直接上网"
    return f"✅ {name}：正常（{way_word}，{ms_text}）。"


def build_plain_export_summary(report: dict[str, Any]) -> dict[str, Any]:
    """生成置顶在导出体检单最上方的大白话精简版总结（零专业黑话）。"""
    w = report.get("wininet", {})
    clients = report.get("clients", {}).get("active_processes", [])
    issues = report.get("issues", [])
    endpoints = report.get("endpoints", [])
    auto_plan = compute_auto_fix_plan(report)
    checked_raw = str(report.get("checked_at", ""))[:19].replace("T", " ")

    if w.get("proxy_enable"):
        if w.get("port_alive"):
            net_mode = f"已打开代理加速（检测到软件：{', '.join(clients) or '本地代理'}），电脑到代理的通道是通的。"
        else:
            net_mode = "电脑的“代理总开关”还开着，但代理软件其实已经退出了，这会导致浏览器或游戏突然断网。"
    else:
        net_mode = "当前没有开系统代理，所有软件都在直接上网。"

    if not issues and report.get("overall_status") == "healthy":
        conclusion = "当前电脑网络很健康，没有发现明显卡顿或开关冲突。"
    elif report.get("overall_status") == "critical":
        conclusion = "已经找到导致打不开网页或软件卡住的元凶，建议立即处理下方提示的问题。"
    else:
        conclusion = f"现在基本能上网，但查出 {len(issues)} 处绕路或配置没对齐的地方，修好会更稳定。"

    app_status = [_plain_endpoint_line(ep) for ep in endpoints] or ["本次未选择具体软件测速，仅检查了电脑系统设置。"]
    problems = [_plain_issue_sentence(iss) for iss in issues] or ["未发现配置冲突。"]

    next_steps: list[str] = []
    for step in auto_plan:
        next_steps.append(f"[可点网页“一键自动解决”自动修好] {step['label']}")

    codes = {i.get("code") for i in issues}
    if "TUN_AND_SYSPROXY_BOTH_ACTIVE" in codes:
        next_steps.append("[需手动操作] 打开代理软件，把“系统代理”和“虚拟网卡(TUN)”关掉其中一个，不要同时开。")
    if "CLIENT_CONFIG_DRIFT" in codes:
        next_steps.append("[提示] 如果之后重启了代理软件，记得回工具再点一次“一键自动解决”。")
    if "STALE_FAKE_IP_DNS" in codes:
        next_steps.append("[提示] 若个别名站仍抽风，尝试重启电脑或清理浏览器缓存。")
    if not next_steps:
        next_steps.append("当前无需改动系统设置；若单一网站/区服仍慢，可在软件内切换地区节点或使用首页“临时对比端口”对比测试。")

    return {
        "title": "【大白话精简版体检单】（普通用户先看这里就够了）",
        "author": f"NetCompass · 署名：{AUTHOR_WATERMARK}",
        "checked_at": checked_raw or "未知时间",
        "overall_conclusion": conclusion,
        "network_mode": net_mode,
        "app_status": app_status,
        "problems": problems,
        "next_steps": next_steps,
    }


def format_dual_export_report(report: dict[str, Any]) -> str:
    """生成“上方大白话精简版 + 下方专业详细版与完整JSON”的双合一体检单文本。"""
    report = sanitize_payload(report)
    plain = build_plain_export_summary(report)
    w = report.get("wininet", {})
    layers = report.get("layers", {})
    clients = report.get("clients", {})
    endpoints = report.get("endpoints", [])

    lines: list[str] = [
        "================================================================",
        "【一、大白话精简版体检单】（普通用户看这里就够了）",
        "================================================================",
        f"体检时间：{plain['checked_at']}",
        f"工具署名：{plain['author']}",
        f"一句话结论：{plain['overall_conclusion']}",
        f"当前上网方式：{plain['network_mode']}",
        "",
        "【你关心的软件 / 游戏表现】",
    ]
    lines.extend(f"  {item}" for item in plain["app_status"])
    lines.append("")
    lines.append("【查出来的问题】")
    lines.extend(f"  {idx}. {p}" for idx, p in enumerate(plain["problems"], 1))
    lines.append("")
    lines.append("【接下来怎么处理】")
    lines.extend(f"  - {s}" for s in plain["next_steps"])

    lines.extend([
        "",
        "",
        "================================================================",
        "【二、专业详细版体检单】（供技术人员 / 排障定位 / AI 分析参考）",
        "================================================================",
        f"checked_at: {report.get('checked_at', '')}",
        f"overall_status: {report.get('overall_status', '')} ({report.get('overall_label', '')})",
        f"active_clients: {', '.join(clients.get('active_processes', [])) or 'None'}",
        "",
        "[1. 五层网络状态摘要]",
        (
            f"  - Layer 1 (WinINet): ProxyEnable={w.get('proxy_enable')}, "
            f"ProxyServer={w.get('proxy_server') or '(empty)'}, "
            f"PortAlive={w.get('port_alive')}, OrphanProxy={w.get('orphan_proxy')}"
        ),
        f"    ProxyOverride={w.get('proxy_override') or '(empty)'}",
        (
            f"  - Layer 2 (WinHTTP): enabled={layers.get('winhttp', {}).get('enabled')}, "
            f"proxy_server={layers.get('winhttp', {}).get('proxy_server') or '(empty)'}"
        ),
        (
            f"  - Layer 3 (Env Proxies): vars={len(layers.get('env_proxies', {}).get('vars', {}))}, "
            f"dead_vars={layers.get('env_proxies', {}).get('dead_vars', [])}"
        ),
        (
            f"  - Layer 4 (TUN Adapters): active_count={layers.get('tun_adapters', {}).get('active_count', 0)}"
        ),
        (
            f"  - Layer 5 (Hosts): conflicts={len(layers.get('hosts', {}).get('conflicts', []))}"
        ),
        "",
        "[2. 端点探测详情]",
    ])
    if endpoints:
        for ep in endpoints:
            direct = ep.get("direct") or {}
            proxy = ep.get("proxy") or {}
            lines.append(
                f"  - {ep.get('name')} ({ep.get('host')}): expected={ep.get('expected_route')}, "
                f"effective={ep.get('effective_route')}, match={ep.get('route_matches_expectation')}, "
                f"direct_ok={direct.get('ok')}({direct.get('latency_ms')}ms), "
                f"proxy_ok={proxy.get('ok')}({proxy.get('latency_ms')}ms)"
            )
    else:
        lines.append("  (无端点测速记录)")

    lines.extend([
        "",
        "[3. 完整脱敏 JSON 原始体检报告]",
        json.dumps(report, ensure_ascii=False, indent=2),
        "",
        f"—— NetCompass 网络体检报告 · 署名：{AUTHOR_WATERMARK}",
        "",
    ])
    return "\n".join(lines)


_BRAND_CASING = (
    (re.compile(r"\bsteam\b", re.IGNORECASE), "Steam"),
    (re.compile(r"\bpubg\b", re.IGNORECASE), "PUBG"),
    (re.compile(r"\bgithub\b", re.IGNORECASE), "GitHub"),
    (re.compile(r"\bdiscord\b", re.IGNORECASE), "Discord"),
    (re.compile(r"\bepic\b", re.IGNORECASE), "Epic"),
    (re.compile(r"\bclash\b", re.IGNORECASE), "Clash"),
    (re.compile(r"\bv2rayn\b", re.IGNORECASE), "v2rayN"),
)

_LEAD_FILLER_RE = re.compile(
    r"^(?:您好|你好|请问(?:一下)?|麻烦(?:帮我)?(?:看看|问下|问一下)?|帮我看看|大佬(?:们)?|急|在线等|求助)[，,、:：\s]*"
)
_TAIL_FILLER_RE = re.compile(
    r"[，,、\s]*(?:急死我了|在线等|挺急的|万分感谢|感谢大佬|谢谢(?:大家|大佬)?|求助)[！!？?。.\s]*$"
)
_SHORT_PREFIX_RE = re.compile(
    r"^(?:为什么(?:我的|我|电脑)?|为啥(?:我的|我)?|请问|怎么回事|为啥会|为什么会|每次(?:一)?|最近(?:总是)?)\s*"
)
_Q_MULTI_SPACE_RE = re.compile(r"\s+")
_Q_MULTI_QM_RE = re.compile(r"[?？]{2,}")
_Q_MULTI_EM_RE = re.compile(r"[!！]{2,}")
_Q_MULTI_COMMA_RE = re.compile(r"[,，]{2,}")
_Q_END_PARTICLE_RE = re.compile(r"[啊呀呢吧嘛]+[？?！!。.]*$")
_Q_SYMPTOM_KW_RE = re.compile(r"慢|卡|报错|断网|连不上|打不开|没了|失败|超时")
_Q_SHORT_NOISE_RE = re.compile(r"(?:之后|还是|一直|总是|老是|却)")
_Q_FP_NONALNUM_RE = re.compile(r"[^0-9a-zA-Z\u4e00-\u9fff]+")


def simplify_and_normalize_question(raw_question: str) -> dict[str, Any]:
    """将用户口语化提问自动脱敏、精简与规范化，并生成适合按钮展示的短标签与去重指纹。"""
    cleaned = mask_secret(str(raw_question or "")).strip()
    if not cleaned:
        return {
            "raw": "",
            "normalized_question": "",
            "short_label": "",
            "fingerprint": "",
            "changed": False,
        }

    norm = _Q_MULTI_SPACE_RE.sub(" ", cleaned)
    norm = _Q_MULTI_QM_RE.sub("？", norm)
    norm = _Q_MULTI_EM_RE.sub("！", norm)
    norm = _Q_MULTI_COMMA_RE.sub("，", norm)

    prev = None
    while prev != norm:
        prev = norm
        norm = _LEAD_FILLER_RE.sub("", norm).strip(" ，,。、")
        norm = _TAIL_FILLER_RE.sub("", norm).strip(" ，,、")

    if not norm:
        norm = _Q_MULTI_SPACE_RE.sub(" ", cleaned)

    for pat, replacement in _BRAND_CASING:
        norm = pat.sub(replacement, norm)

    norm = _Q_END_PARTICLE_RE.sub("", norm).strip()

    if norm and norm[-1] not in ("？", "?", "。", "！", "!"):
        if len(norm) <= 10 and _Q_SYMPTOM_KW_RE.search(norm):
            norm = f"{norm}，怎么解决？"
        else:
            norm = f"{norm}？"
    elif norm.endswith("?"):
        norm = norm[:-1] + "？"

    # 生成精简按钮短标题（≤16字符）
    short = _SHORT_PREFIX_RE.sub("", norm).strip(" ，,？?！!。.")
    short = _Q_SHORT_NOISE_RE.sub(" ", short)
    short = _Q_MULTI_SPACE_RE.sub(" ", short).strip(" ，,？?！!。.")
    if not short:
        short = norm.strip(" ？?！!。.")
    if len(short) > 16:
        short = short[:15].rstrip() + "…"

    fingerprint = _Q_FP_NONALNUM_RE.sub("", short.lower()) or _Q_FP_NONALNUM_RE.sub("", norm.lower())[:24]

    return {
        "raw": cleaned,
        "normalized_question": norm,
        "short_label": short,
        "fingerprint": fingerprint,
        "changed": norm != cleaned,
    }


def test_ai_connection(
    base_url: str,
    model: str,
    api_key: str = "",
    proxy_mode: str = "auto",
    system_proxy_url: Optional[str] = None,
    timeout_sec: float = 12.0,
    http_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """轻量级连通性自检：校验 Base URL、SSRF 边界、代理出口、鉴权与模型名可用性（极低 Token 消耗）。"""
    import time as _time

    clean_base, is_local_ollama = validate_ai_base_url(
        base_url,
        skip_dns_check=bool(system_proxy_url and proxy_mode != "direct"),
    )
    clean_model = (model or "").strip()
    if not clean_model:
        raise ValueError("请先填写模型名称（例如 deepseek-chat / gpt-4o-mini）")
    if not (api_key or "").strip() and not is_local_ollama:
        raise ValueError("请先填入 API Key 后再测试连通性（Key 仅存于浏览器会话内存，不落盘）")

    endpoint = clean_base if clean_base.endswith("/chat/completions") else f"{clean_base}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if (api_key or "").strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    use_proxy = False
    client_kwargs: dict[str, Any] = {
        "timeout": timeout_sec,
        "trust_env": False,
        "follow_redirects": False,
        "verify": shared_ssl_context(),
    }
    if proxy_mode == "system_proxy" and system_proxy_url:
        client_kwargs["proxy"] = system_proxy_url
        use_proxy = True
    elif proxy_mode == "auto" and system_proxy_url and _should_use_auto_proxy(clean_base, is_local_ollama):
        client_kwargs["proxy"] = system_proxy_url
        use_proxy = True

    route_label = f"经系统代理 ({mask_secret(system_proxy_url or '')})" if use_proxy else "直连"
    payload = {
        "model": clean_model,
        "messages": [{"role": "user", "content": "Reply with OK"}],
        "max_tokens": 8,
        "temperature": 0,
    }

    t0 = _time.perf_counter()
    resp_status = 0
    resp_raw = b""
    try:
        if http_client is not None:
            with http_client.stream("POST", endpoint, headers=headers, json=payload) as resp:
                resp_status = resp.status_code
                resp_raw = _read_bounded_response(resp, _MAX_AI_TEST_BODY_BYTES)
        else:
            with httpx.Client(**client_kwargs) as client:
                with client.stream("POST", endpoint, headers=headers, json=payload) as resp:
                    resp_status = resp.status_code
                    resp_raw = _read_bounded_response(resp, _MAX_AI_TEST_BODY_BYTES)
        latency_ms = round((_time.perf_counter() - t0) * 1000, 1)
    except httpx.TimeoutException:
        latency_ms = round((_time.perf_counter() - t0) * 1000, 1)
        hint = "建议切换「请求走代理方式」（如海外接口改选强制走代理，国内接口改选强制直连）后重试。"
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": f"连接超时（{latency_ms}ms，当前路线：{route_label}）。{hint}",
        }
    except Exception as exc:
        latency_ms = round((_time.perf_counter() - t0) * 1000, 1)
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": f"网络建连失败（当前路线：{route_label}）：{mask_secret(str(exc), extra_secret=api_key)}",
        }

    if resp_status == 401:
        return {
            "ok": False,
            "status_code": 401,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": "鉴权失败（HTTP 401）：API Key 无效、含多余空格或已过期。",
        }
    if resp_status == 403:
        return {
            "ok": False,
            "status_code": 403,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": "拒绝访问（HTTP 403）：可能是地区受限（请改用系统代理）或该 Key 无权调用当前模型。",
        }
    if resp_status == 404:
        return {
            "ok": False,
            "status_code": 404,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": f"接口或模型不存在（HTTP 404）：请核对 Base URL 末尾是否需带 /v1，以及模型名「{clean_model}」是否正确。",
        }
    if resp_status == 429:
        return {
            "ok": False,
            "status_code": 429,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": "触发限流或余额不足（HTTP 429）：接口已连通，但账户额度或速率受限。",
        }
    if resp_status >= 300:
        body = mask_secret(resp_raw.decode("utf-8", errors="replace")[:200], extra_secret=api_key)
        return {
            "ok": False,
            "status_code": resp_status,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": f"接口返回异常 HTTP {resp_status}：{body}",
        }

    try:
        obj = json.loads(resp_raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {
            "ok": False,
            "status_code": resp_status,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": "接口返回了 HTTP 200 但响应不是合法 JSON（可能漏写了 /v1 路径，或被校园网/代理认证页拦截）。",
        }
    choices = obj.get("choices") if isinstance(obj, dict) else None
    first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
    msg = first.get("message") if isinstance(first, dict) else None
    if not isinstance(msg, dict) and not (isinstance(first, dict) and isinstance(first.get("text"), str)):
        return {
            "ok": False,
            "status_code": resp_status,
            "latency_ms": latency_ms,
            "route": route_label,
            "error": "接口返回了非标准 OpenAI Chat Completions 响应（缺少 choices/message），请核对 Base URL。",
        }
    raw_content = msg.get("content") if isinstance(msg, dict) else first.get("text")
    reply_preview = str(raw_content or "").strip()[:40]
    return {
        "ok": True,
        "status_code": resp_status,
        "latency_ms": latency_ms,
        "route": route_label,
        "model": clean_model,
        "reply_preview": reply_preview or "OK",
        "message": f"接口连通正常！模型 {clean_model} 响应 {latency_ms}ms（路线：{route_label}）。",
    }


def list_ai_models(
    base_url: str,
    api_key: str = "",
    proxy_mode: str = "auto",
    system_proxy_url: Optional[str] = None,
    timeout_sec: float = 10.0,
    http_client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """只读拉取 OpenAI 兼容接口（或本机 Ollama）可用模型 ID 列表，免手动背模型名。"""
    clean_base, is_local_ollama = validate_ai_base_url(
        base_url,
        skip_dns_check=bool(system_proxy_url and proxy_mode != "direct"),
    )
    if not (api_key or "").strip() and not is_local_ollama:
        raise ValueError("请先填入 API Key 再拉取可用模型列表（本机 Ollama 可留空）")

    root_base = clean_base[:-len("/chat/completions")] if clean_base.endswith("/chat/completions") else clean_base
    endpoint = f"{root_base.rstrip('/')}/models"
    headers = {"Accept": "application/json"}
    if (api_key or "").strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    use_proxy = False
    client_kwargs: dict[str, Any] = {
        "timeout": timeout_sec,
        "trust_env": False,
        "follow_redirects": False,
        "verify": shared_ssl_context(),
    }
    if proxy_mode == "system_proxy" and system_proxy_url:
        client_kwargs["proxy"] = system_proxy_url
        use_proxy = True
    elif proxy_mode == "auto" and system_proxy_url and _should_use_auto_proxy(clean_base, is_local_ollama):
        client_kwargs["proxy"] = system_proxy_url
        use_proxy = True
    route_label = f"经系统代理 ({mask_secret(system_proxy_url or '')})" if use_proxy else "直连"

    resp_status = 0
    resp_raw = b""
    try:
        if http_client is not None:
            with http_client.stream("GET", endpoint, headers=headers) as resp:
                resp_status = resp.status_code
                resp_raw = _read_bounded_response(resp, _MAX_AI_BODY_BYTES)
        else:
            with httpx.Client(**client_kwargs) as client:
                with client.stream("GET", endpoint, headers=headers) as resp:
                    resp_status = resp.status_code
                    resp_raw = _read_bounded_response(resp, _MAX_AI_BODY_BYTES)
    except Exception as exc:
        return {
            "ok": False,
            "models": [],
            "route": route_label,
            "error": f"拉取模型列表失败（{route_label}）：{mask_secret(str(exc), extra_secret=api_key)}",
        }

    if resp_status >= 300:
        return {
            "ok": False,
            "models": [],
            "status_code": resp_status,
            "route": route_label,
            "error": f"接口返回 HTTP {resp_status}，请核对 Base URL 与 API Key。",
        }
    try:
        obj = json.loads(resp_raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {
            "ok": False,
            "models": [],
            "route": route_label,
            "error": "模型列表接口返回了非 JSON 内容，请核对 Base URL 是否带 /v1。",
        }

    raw_items = obj.get("data") if isinstance(obj, dict) else (obj if isinstance(obj, list) else None)
    if not isinstance(raw_items, list):
        raw_items = obj.get("models") if isinstance(obj, dict) and isinstance(obj.get("models"), list) else []
    models: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        mid = ""
        if isinstance(item, dict):
            mid = str(item.get("id") or item.get("name") or "").strip()
        elif isinstance(item, str):
            mid = item.strip()
        if mid and mid not in seen:
            seen.add(mid)
            models.append(mid)
            if len(models) >= 120:
                break
    models.sort()
    return {
        "ok": True,
        "models": models,
        "count": len(models),
        "route": route_label,
        "message": f"已拉取 {len(models)} 个可用模型（路线：{route_label}），可在模型输入框下拉点选。" if models else "接口连通但未返回可选模型列表，请手动填写模型名。",
    }
