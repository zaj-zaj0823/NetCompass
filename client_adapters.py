"""多代理客户端只读识别与安全直连分流片段生成器（纯只读，严禁改写第三方客户端文件）。"""

from __future__ import annotations

import ipaddress, json, os, re
from pathlib import Path
from typing import Any, Callable, Optional
from config import load_catalog_json, mask_sensitive_path

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_ALLOWED_PROXY_SCHEMES = {"http", "https", "socks", "socks4", "socks5", "socks5h"}
_UNSAFE_ENDPOINT_CHARS = set(";&|$`<>'\"(){}*?!=\\")
_BASE_NO_PROXY = ("localhost", "127.0.0.1", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

_CATALOG = load_catalog_json("client_adapters_rules.json")
_CLIENT_SPECS: list[dict[str, Any]] = list(_CATALOG.get("clients") or [])
_SPECS_BY_ID: dict[str, dict[str, Any]] = {str(c["id"]): c for c in _CLIENT_SPECS if c.get("id")}
_ALIASES: dict[str, str] = {str(k).lower(): str(v) for k, v in (_CATALOG.get("aliases") or {}).items()}


def _sanitize_proxy_addr(proxy_server: str) -> str:
    """剥离潜在账密与非法字符，仅返回安全的 host:port 表示。"""
    raw = str(proxy_server or "").strip()
    if not raw:
        return "127.0.0.1:7890"
    if ";" in raw:
        for seg in raw.split(";"):
            if "=" in seg and seg.split("=", 1)[0].strip().lower() in ("http", "https", "socks"):
                raw = seg.split("=", 1)[1].strip()
                break
    raw = raw.split("://", 1)[-1].rsplit("@", 1)[-1].split("/", 1)[0].strip()
    if raw.startswith("[") and "]:" in raw:
        host_part, port_part = raw[1:].split("]:", 1)
    elif ":" in raw:
        host_part, port_part = raw.rsplit(":", 1)
    else:
        return "127.0.0.1:7890"
    if not port_part.isascii() or not port_part.isdigit():
        return "127.0.0.1:7890"
    port = int(port_part)
    if not (1 <= port <= 65535):
        return "127.0.0.1:7890"
    host = host_part.strip()
    if host.lower() == "localhost":
        return f"localhost:{port}"
    try:
        ip = ipaddress.ip_address(host)
        return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    except ValueError:
        return f"{host}:{port}" if _DOMAIN_RE.match(host) else f"127.0.0.1:{port}"


def _expand_template_path(template: str, appdata: str, localappdata: str, home: str) -> str:
    return template.replace("%APPDATA%", appdata).replace("%LOCALAPPDATA%", localappdata).replace("%USERPROFILE%", home).replace("/", os.sep)


def _match_processes(spec: dict[str, Any], active_processes: list[str]) -> list[str]:
    targets = {str(p).lower() for p in (spec.get("processes") or [])}
    stems = {Path(t).stem.lower() for t in targets}
    matched: list[str] = []
    for proc in active_processes:
        raw = str(proc or "").strip()
        if raw and (raw.lower() in targets or Path(raw.lower()).stem in stems) and raw not in matched:
            matched.append(raw)
    return matched


def _safe_domain_token(raw: str) -> str:
    s = str(raw or "").strip().lstrip("*.").lower()
    if not s or s in ("localhost", "127.*", "<local>") or "*" in s or any(ch.isspace() or ch in ";,|\\" for ch in s):
        return ""
    return s if _DOMAIN_RE.match(s) else ""


def extract_safe_split_domains(
    *, app_store: Any = None, required_bypass: Optional[list[str]] = None, endpoints: Optional[list[dict[str, Any]]] = None,
) -> tuple[list[str], list[str], list[str]]:
    """只读提取去重、合法的 (direct_domains, proxy_domains, bypass_patterns)。"""
    if required_bypass is None or endpoints is None:
        if app_store is None:
            from app_store import AppRuleStore
            app_store = AppRuleStore(read_only=True)
        combined = app_store.get_combined_rules()
        if required_bypass is None:
            required_bypass = list(combined.get("required_bypass_domains") or [])
        if endpoints is None:
            endpoints = list(combined.get("endpoints") or [])

    direct_domains, proxy_domains, bypass_patterns = [], [], []
    seen_dd, seen_pd, seen_bp = set(), set(), set()
    for pat in required_bypass or []:
        raw_pat = str(pat or "").strip()
        if raw_pat and raw_pat.lower() not in seen_bp and not any(ch in raw_pat for ch in "\r\n;|"):
            seen_bp.add(raw_pat.lower())
            bypass_patterns.append(raw_pat)
        dom = _safe_domain_token(raw_pat)
        if dom and dom not in seen_dd:
            seen_dd.add(dom)
            direct_domains.append(dom)

    for ep in endpoints or []:
        if not isinstance(ep, dict):
            continue
        dom = _safe_domain_token(str(ep.get("host") or ""))
        route = str(ep.get("expected_route") or "").strip().lower()
        if dom and route == "direct" and dom not in seen_dd:
            seen_dd.add(dom)
            direct_domains.append(dom)
        elif dom and route == "proxy" and dom not in seen_pd:
            seen_pd.add(dom)
            proxy_domains.append(dom)
    return direct_domains, proxy_domains, bypass_patterns


def resolve_client_id(raw_client: str) -> str:
    """将客户端名称或别名归一为标准适配器 ID；未知时抛出 ValueError。"""
    key = str(raw_client or "").strip().lower()
    if key in _SPECS_BY_ID:
        return key
    if key in _ALIASES:
        return _ALIASES[key]
    for cid, spec in _SPECS_BY_ID.items():
        if key == str(spec.get("name") or "").lower() or any(
            key in (str(p).lower(), Path(str(p)).stem.lower()) for p in (spec.get("processes") or [])
        ):
            return cid
    raise ValueError(f"不支持的客户端标识: {raw_client}")


def inspect_client_adapters(
    *, active_processes: Optional[list[str]] = None, detected_configs: Optional[list[dict[str, Any]]] = None,
    appdata: Optional[str | Path] = None, localappdata: Optional[str | Path] = None, home: Optional[str | Path] = None,
    path_exists: Optional[Callable[[str], bool]] = None, exe_dir_resolver: Optional[Callable[[str], Optional[Path]]] = None,
    allow_host_probe: bool = True,
) -> dict[str, Any]:
    """纯只读检测本机多代理客户端特征（进程与脱敏配置路径），严禁写入任何客户端文件。"""
    procs = [str(p).strip() for p in (active_processes or []) if str(p or "").strip()]
    home_s = str(home or (Path.home() if allow_host_probe else Path("C:/Users/Public")))
    app_s = str(appdata or (os.environ.get("APPDATA") if allow_host_probe else "") or (Path(home_s) / "AppData" / "Roaming"))
    lapp_s = str(localappdata or (os.environ.get("LOCALAPPDATA") if allow_host_probe else "") or (Path(home_s) / "AppData" / "Local"))
    exists_fn = path_exists if path_exists is not None else (os.path.exists if allow_host_probe else (lambda _p: False))

    cfg_map: dict[str, list[str]] = {}
    for cfg in detected_configs or []:
        if not isinstance(cfg, dict) or cfg.get("found") is False:
            continue
        p_txt = mask_sensitive_path(str(cfg.get("path") or ""))
        if not p_txt:
            continue
        label = str(cfg.get("client") or "").lower()
        for cid, spec in _SPECS_BY_ID.items():
            if cid in label or str(spec["name"]).lower().split("/")[0].strip() in label:
                cfg_map.setdefault(cid, []).append(p_txt)

    detected: list[dict[str, Any]] = []
    for spec in _CLIENT_SPECS:
        cid = str(spec["id"])
        matched_procs = _match_processes(spec, procs)
        found_paths: list[str] = list(cfg_map.get(cid, []))
        cand_paths = [_expand_template_path(str(t), app_s, lapp_s, home_s) for t in (spec.get("config_paths") or [])]
        if spec.get("portable_paths") and (matched_procs or exe_dir_resolver is not None):
            for proc_name in matched_procs or list(spec.get("processes") or [])[:1]:
                base_dir = exe_dir_resolver(Path(proc_name).stem) if exe_dir_resolver is not None else None
                if base_dir is not None:
                    cand_paths.extend(str(Path(base_dir) / rp) for rp in (spec.get("portable_paths") or []))
        for cand in cand_paths:
            try:
                if exists_fn(cand):
                    masked = mask_sensitive_path(cand)
                    if masked and masked not in found_paths:
                        found_paths.append(masked)
            except OSError:
                continue
        if matched_procs or found_paths:
            detected.append({
                "id": cid, "name": spec["name"], "family": spec["family"], "new_ecosystem": bool(spec.get("new_ecosystem")),
                "matched_processes": matched_procs, "detected_paths": found_paths, "default_ports": list(spec.get("default_ports") or []),
                "snippet_format": spec["snippet_format"], "supports_auto_write": bool(spec.get("supports_auto_write", False)),
                "read_only": True, "menu_path": spec["menu_path"], "note": spec["note"],
            })

    new_clients = [c for c in detected if c["new_ecosystem"]]
    summary = f"只读识别到 {len(detected)} 个代理客户端（{', '.join(c['name'] for c in detected)}）" if detected else "未在进程或默认路径中识别到已注册的代理客户端"
    return {
        "read_only": True, "checked_clients": len(_CLIENT_SPECS), "detected_clients": detected,
        "new_ecosystem_clients": new_clients, "primary_client": detected[0] if detected else None, "summary": summary,
        "all_supported_clients": [{"id": c["id"], "name": c["name"], "family": c["family"]} for c in _CLIENT_SPECS],
    }


def generate_client_direct_snippet(
    client_id: str, *, proxy_server: str = "127.0.0.1:7890", app_store: Any = None,
    required_bypass: Optional[list[str]] = None, endpoints: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """纯只读生成指定代理客户端的可复制直连/分流规则片段，绝不写盘修改客户端配置。"""
    cid = resolve_client_id(client_id)
    spec, safe_proxy = _SPECS_BY_ID[cid], _sanitize_proxy_addr(proxy_server)
    direct_domains, proxy_domains, bypass_patterns = extract_safe_split_domains(
        app_store=app_store, required_bypass=required_bypass, endpoints=endpoints
    )
    fmt, bypass_text = str(spec["snippet_format"]), "\n".join(bypass_patterns)

    if fmt == "ss_user_rule":
        snippet = "\n".join([
            "! NetCompass Shadowsocks-Windows user-rule.txt (只读生成 · 强制直连例外规则)",
            f"! 对应代理地址: {safe_proxy} | 请复制粘贴至：托盘右键 -> PAC -> 编辑用户规则",
            *[f"@@||{dom}" for dom in direct_domains],
        ])
    elif fmt == "karing_json":
        k_rules = [
            *( [{"name": "NetCompass Direct", "outbound": "direct", "domain_suffix": direct_domains}] if direct_domains else [] ),
            *( [{"name": "NetCompass Proxy", "outbound": "proxy", "domain_suffix": proxy_domains}] if proxy_domains else [] ),
        ]
        snippet = json.dumps({"rules": k_rules}, ensure_ascii=False, indent=2)
    elif fmt == "singbox_json":
        sb_rules = [
            *( [{"domain_suffix": direct_domains, "outbound": "direct"}] if direct_domains else [] ),
            *( [{"domain_suffix": proxy_domains, "outbound": "proxy"}] if proxy_domains else [] ),
        ]
        snippet = json.dumps({"route": {"rules": sb_rules}}, ensure_ascii=False, indent=2)
    elif fmt == "v2rayn_json":
        v2_rules = [
            *( [{"remarks": "NetCompass Direct", "outboundTag": "direct", "domain": [f"domain:{d}" for d in direct_domains]}] if direct_domains else [] ),
            *( [{"remarks": "NetCompass Proxy", "outboundTag": "proxy", "domain": [f"domain:{d}" for d in proxy_domains]}] if proxy_domains else [] ),
        ]
        snippet = json.dumps(v2_rules, ensure_ascii=False, indent=2)
    elif fmt == "clash_prepend":
        snippet = "\n".join([
            "# NetCompass 安全前置追加规则（只读片段）", "prepend-rules:",
            *[f"  - DOMAIN-SUFFIX,{d},DIRECT" for d in direct_domains],
            *[f"  - DOMAIN,{d},PROXY" for d in proxy_domains],
        ])
    else:
        snippet = bypass_text

    return {
        "read_only": True, "auto_write_supported": bool(spec.get("supports_auto_write", False)),
        "client_id": cid, "client_name": spec["name"], "family": spec["family"], "format": fmt,
        "proxy_server": safe_proxy, "snippet": snippet, "bypass_domains_text": bypass_text,
        "direct_domain_count": len(direct_domains), "proxy_domain_count": len(proxy_domains),
        "menu_path": spec["menu_path"], "note": spec["note"],
    }


def build_all_client_direct_snippets(
    *, proxy_server: str = "127.0.0.1:7890", app_store: Any = None,
    required_bypass: Optional[list[str]] = None, endpoints: Optional[list[dict[str, Any]]] = None,
) -> dict[str, dict[str, Any]]:
    """一次性生成全部已注册代理客户端的只读直连规则片段映射表。"""
    dd, pd, bp_list = extract_safe_split_domains(app_store=app_store, required_bypass=required_bypass, endpoints=endpoints)
    req_raw = required_bypass if required_bypass is not None else bp_list
    ep_raw = endpoints if endpoints is not None else [*[{"host": d, "expected_route": "direct"} for d in dd], *[{"host": d, "expected_route": "proxy"} for d in pd]]
    return {
        str(spec["id"]): generate_client_direct_snippet(str(spec["id"]), proxy_server=proxy_server, required_bypass=req_raw, endpoints=ep_raw)
        for spec in _CLIENT_SPECS
    }


def validate_proxy_endpoint(proxy_server: str, *, require_loopback: bool = False) -> dict[str, Any]:
    """严格校验代理地址与端口合法性（拒绝注入字符、越界端口与非指向性地址），并剥离账密。"""
    if not isinstance(proxy_server, str) or not proxy_server.strip():
        raise ValueError("代理地址不能为空")
    raw = proxy_server.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValueError("代理地址包含非法空白或控制字符")

    inferred_scheme = "http"
    if ";" in raw or ("://" not in raw and "=" in raw):
        parsed_pairs: dict[str, str] = {}
        for seg in raw.split(";"):
            if not seg.strip():
                continue
            if "=" not in seg:
                raise ValueError(f"非法多协议代理格式: {seg}")
            k, v = seg.split("=", 1)
            kl = k.strip().lower()
            if kl not in ("http", "https", "socks") or not v.strip():
                raise ValueError(f"不支持的代理协议键: {k}")
            parsed_pairs[kl] = v.strip()
        if not parsed_pairs:
            raise ValueError("非法多协议代理格式: 空配置")
        for pref in ("http", "https", "socks"):
            if pref in parsed_pairs:
                inferred_scheme = "socks5" if pref == "socks" else "http"
                raw = parsed_pairs[pref]
                break

    if "://" in raw:
        scheme_part, rest = raw.split("://", 1)
        scheme = scheme_part.strip().lower()
        if scheme not in _ALLOWED_PROXY_SCHEMES:
            raise ValueError(f"不支持的代理协议: {scheme}")
    else:
        scheme, rest = inferred_scheme, raw

    if rest.endswith("/"):
        rest = rest[:-1]
    if not rest or any(ch in rest for ch in ("/", "?", "#")):
        raise ValueError("代理地址不得包含路径、查询参数或锚点")
    if "@" in rest:
        _, rest = rest.rsplit("@", 1)
    if not rest or any(ch in _UNSAFE_ENDPOINT_CHARS or ch.isspace() for ch in rest):
        raise ValueError("代理地址包含非法字符")

    if rest.startswith("["):
        if "]:" not in rest:
            raise ValueError("IPv6 代理地址必须使用 [host]:port 格式")
        host_part, port_part = rest[1:].split("]:", 1)
    else:
        if rest.count(":") != 1:
            raise ValueError("代理地址必须包含单一 host:port")
        host_part, port_part = rest.split(":", 1)

    if not port_part.isascii() or not port_part.isdigit():
        raise ValueError(f"代理端口必须为纯数字: {port_part}")
    port = int(port_part)
    if not (1 <= port <= 65535):
        raise ValueError(f"代理端口超出合法范围 (1-65535): {port}")

    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(host_part)
    except ValueError:
        parsed_ip = None
    if parsed_ip is not None:
        if parsed_ip.is_unspecified or parsed_ip.is_multicast:
            raise ValueError(f"不支持非指向性代理地址: {host_part}")
        host_norm = str(parsed_ip)
        bracketed = f"[{host_norm}]" if parsed_ip.version == 6 else host_norm
        is_loopback = parsed_ip.is_loopback
    else:
        if not _DOMAIN_RE.match(host_part) or all(lbl.isdigit() for lbl in host_part.split(".")):
            raise ValueError(f"非法代理主机名或 IP: {host_part}")
        host_norm = host_part.lower()
        bracketed = host_norm
        is_loopback = host_norm == "localhost" or host_norm.endswith(".localhost")

    if require_loopback and not is_loopback:
        raise ValueError(f"仅允许本机回环代理地址 (127.0.0.1 / [::1] / localhost)，收到: {host_norm}")

    socks_scheme = "socks5h" if scheme == "socks5h" else "socks5"
    addr = f"{bracketed}:{port}"
    return {
        "scheme": scheme, "host": host_norm, "bracketed_host": bracketed, "port": port,
        "addr": addr, "http_url": f"http://{addr}", "socks_url": f"{socks_scheme}://{addr}",
        "is_loopback": is_loopback,
    }


def _build_safe_no_proxy_list(
    bypass_domains: Optional[list[str]] = None, *, app_store: Any = None,
) -> list[str]:
    entries, seen = list(_BASE_NO_PROXY), set(_BASE_NO_PROXY)
    raw_list = list(bypass_domains or [])
    if bypass_domains is None and app_store is not None:
        dd, _, _ = extract_safe_split_domains(app_store=app_store)
        raw_list = dd
    for item in raw_list:
        dom = _safe_domain_token(str(item or ""))
        if dom and dom not in seen:
            seen.add(dom)
            entries.append(dom)
    return entries


def generate_shell_ide_proxy_templates(
    proxy_server: str = "127.0.0.1:7890",
    *,
    bypass_domains: Optional[list[str]] = None,
    require_loopback: bool = False,
    strict: bool = True,
    app_store: Any = None,
) -> dict[str, Any]:
    """基于合法代理地址只读生成多 Shell 与 IDE/容器代理配置模板，绝不写盘。"""
    fallback_used = False
    try:
        ep = validate_proxy_endpoint(proxy_server, require_loopback=require_loopback)
    except ValueError:
        if strict:
            raise
        ep = validate_proxy_endpoint("127.0.0.1:7890", require_loopback=require_loopback)
        fallback_used = True

    no_proxy_list = _build_safe_no_proxy_list(bypass_domains, app_store=app_store)
    no_proxy_csv = ",".join(no_proxy_list)
    jb_non_proxy = "|".join(no_proxy_list)
    addr, host, port = ep["addr"], ep["host"], ep["port"]
    http_url, socks_url = ep["http_url"], ep["socks_url"]

    ps7_snip = (
        f"# PowerShell 7 临时启用本机代理（只读生成 · 仅当前窗口有效）\n"
        f'$env:HTTP_PROXY  = "{http_url}"\n$env:HTTPS_PROXY = "{http_url}"\n'
        f'$env:ALL_PROXY   = "{socks_url}"\n$env:NO_PROXY    = "{no_proxy_csv}"\n\n'
        f"# 若需写入 $PROFILE（请自行确认后再编辑）：notepad $PROFILE\n# 清理当前终端代理变量：\n"
        f"Remove-Item Env:HTTP_PROXY, Env:HTTPS_PROXY, Env:ALL_PROXY, Env:NO_PROXY -ErrorAction SilentlyContinue"
    )
    bash_snip = (
        f"# Git Bash 临时启用本机代理（只读生成 · 仅当前会话有效）\n"
        f'export HTTP_PROXY="{http_url}"\nexport HTTPS_PROXY="{http_url}"\n'
        f'export ALL_PROXY="{socks_url}"\nexport NO_PROXY="{no_proxy_csv}"\n'
        f'export http_proxy="{http_url}" https_proxy="{http_url}" no_proxy="{no_proxy_csv}"\n\n'
        f"# 取消当前会话代理变量：\nunset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy no_proxy"
    )
    wsl2_snip = (
        f"# 1) Windows 侧 %USERPROFILE%\\.wslconfig（WSL 2.0+ 推荐 · 保存后执行 wsl --shutdown 生效）\n[wsl2]\nautoProxy=true\n"
        f"# 如系统支持镜像网络（Win11 22H2+ / WSL 2.0.9+），可取消注释直接复用 {addr}：\n# networkingMode=mirrored\n\n"
        f"# 2) WSL2 ~/.bashrc（NAT 模式兜底 · 需在代理客户端开启“允许局域网连接”）\n"
        f"WIN_HOST_IP=$(ip route show default | awk '/default/ {{print $3; exit}}')\n"
        f'export HTTP_PROXY="http://${{WIN_HOST_IP}}:{port}"\nexport HTTPS_PROXY="http://${{WIN_HOST_IP}}:{port}"\n'
        f'export ALL_PROXY="socks5://${{WIN_HOST_IP}}:{port}"\nexport NO_PROXY="{no_proxy_csv}"\n'
        f"# 若已开启 mirrored 模式，可直接改为：{http_url}"
    )
    vscode_snip = json.dumps({"http.proxy": http_url, "http.proxySupport": "override", "http.proxyStrictSSL": True, "http.noProxy": no_proxy_list}, ensure_ascii=False, indent=2)
    jetbrains_snip = (
        f"# 方式 A：图形界面（Settings -> Appearance & Behavior -> System Settings -> HTTP Proxy）\n"
        f"# 选择 Manual proxy configuration -> HTTP\nHost name: {host}\nPort number: {port}\nNo proxy for: {no_proxy_csv}\n\n"
        f"# 方式 B：Help -> Edit Custom VM Options\n"
        f"-Dhttp.proxyHost={host}\n-Dhttp.proxyPort={port}\n-Dhttps.proxyHost={host}\n-Dhttps.proxyPort={port}\n-Dhttp.nonProxyHosts={jb_non_proxy}"
    )
    docker_cfg_json = json.dumps({"proxies": {"default": {"httpProxy": http_url, "httpsProxy": http_url, "noProxy": no_proxy_csv}}}, ensure_ascii=False, indent=2)
    docker_snip = (
        f"# 方式 A：Docker Desktop -> Settings -> Resources -> Proxies -> Manual proxy configuration\n"
        f"# Web Server (HTTP): {http_url}\n# Secure Web Server (HTTPS): {http_url}\n# Bypass for these hosts & domains: {no_proxy_csv}\n\n"
        f"# 方式 B：~/.docker/config.json（只读参考片段）\n{docker_cfg_json}\n\n"
        f"# 方式 C：容器构建临时参数（Linux 容器内访问宿主机需客户端开启“允许局域网连接”）\n"
        f"docker build --build-arg HTTP_PROXY=http://host.docker.internal:{port} --build-arg HTTPS_PROXY=http://host.docker.internal:{port} ."
    )

    templates = {
        "powershell7": {"id": "powershell7", "name": "PowerShell 7", "target": "当前终端 / $PROFILE", "format": "powershell", "snippet": ps7_snip},
        "git_bash": {"id": "git_bash", "name": "Git Bash", "target": "当前终端 / ~/.bashrc", "format": "bash", "snippet": bash_snip},
        "wsl2": {"id": "wsl2", "name": "WSL2", "target": "%USERPROFILE%\\.wslconfig & ~/.bashrc", "format": "ini+bash", "snippet": wsl2_snip},
        "vscode": {"id": "vscode", "name": "VS Code", "target": "%APPDATA%\\Code\\User\\settings.json", "format": "json", "snippet": vscode_snip},
        "jetbrains": {"id": "jetbrains", "name": "JetBrains IDE", "target": "Settings -> HTTP Proxy / VM Options", "format": "properties", "snippet": jetbrains_snip},
        "docker_desktop": {"id": "docker_desktop", "name": "Docker Desktop", "target": "Settings -> Proxies / ~/.docker/config.json", "format": "json+cli", "snippet": docker_snip, "config_json": docker_cfg_json},
    }
    return {
        "read_only": True,
        "fallback_used": fallback_used,
        "endpoint": ep,
        "proxy_server": addr,
        "no_proxy": no_proxy_list,
        "templates": templates,
    }
