"""Layer 3 开发工具代理、镜像源与证书只读全面审计模块（严格只读，不扩大自动写入白名单）。"""
from __future__ import annotations

import configparser, json, os, re, shutil, subprocess, tomllib, xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse
import yaml
from config import decode_subprocess_bytes, load_catalog_json, mask_sensitive_path, run_hidden_subprocess

_MAX_READ_BYTES = 131072
_CRED_MASK_RE = re.compile(r"((?:https?|socks5h?)://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)
_BARE_CRED_RE = re.compile(r"(?<![A-Za-z0-9:/])([^:@/\s]+):([^@/\s]+)@")
_URL_IN_GRADLE_RE = re.compile(r"""https?://[^\s'"`)}>]+""", re.IGNORECASE)

_RULES = load_catalog_json("dev_env_audit_rules.json")
_PROVIDERS = {k.lower(): v for k, v in (_RULES.get("mirror_providers") or {}).items()}
_DEPRECATED = {k.lower(): v for k, v in (_RULES.get("deprecated_hosts") or {}).items()}
_CFG_PATHS, _TPLS, _CHECKED_TOOLS = dict(_RULES.get("config_paths") or {}), dict(_RULES.get("conflict_templates") or {}), list(_RULES.get("checked_tools") or [])

def mask_proxy_creds(raw_val: str) -> str:
    """对代理或镜像 URL 中可能携带的账密做掩码脱敏。"""
    s = str(raw_val or "").strip()
    return _CRED_MASK_RE.sub(r"\1***:***@", s) if _CRED_MASK_RE.search(s) else _BARE_CRED_RE.sub("***:***@", s)

def _bak(mp: str, act: str) -> tuple[str, str]: return f'Copy-Item "{mp}" "{mp}.bak"; {act}', f'Copy-Item "{mp}.bak" "{mp}" -Force'
def _read_b(path: Path) -> str:
    with path.open("rb") as fh: return fh.read(_MAX_READ_BYTES).decode("utf-8-sig", errors="replace")
def _host_of(url_str: str) -> str:
    s = url_str.strip()
    try: return (urlparse(s[7:] if s.lower().startswith("sparse+") else s).hostname or "").lower()
    except ValueError: return ""

def _parse_hp(raw_val: str) -> tuple[Optional[str], Optional[int]]:
    s = (str(raw_val or "").strip().split("://", 1)[-1]).rsplit("@", 1)[-1].split("/", 1)[0].strip()
    if not s: return None, None
    if s.startswith("[") and "]:" in s: h, ps = s[1:].split("]:", 1)
    elif s.count(":") == 1: h, ps = s.split(":", 1)
    else: return (s or None), None
    return (h.strip() or None), (int(ps.strip()) if ps.strip().isascii() and ps.strip().isdigit() and 1 <= int(ps.strip()) <= 65535 else None)

@dataclass
class _AuditCtx:
    tcp_checker: Callable[[str, int], bool]
    home_p: Optional[Path]; app_p: Optional[Path]; lapp_p: Optional[Path]
    env_vars: dict[str, str]; allow_host_probe: bool
    scanned_files: list[str] = field(default_factory=list); proxies: list[dict[str, Any]] = field(default_factory=list)
    mirrors: list[dict[str, Any]] = field(default_factory=list); certs: list[dict[str, Any]] = field(default_factory=list)
    mirror_conflicts: list[dict[str, Any]] = field(default_factory=list); cert_issues: list[dict[str, Any]] = field(default_factory=list)
    parse_warnings: list[dict[str, str]] = field(default_factory=list)

    def resolve_files(
        self, templates: list[str], *, env_file_keys: tuple[str, ...] = (), env_dir_subpaths: tuple[tuple[str, tuple[str, ...]], ...] = (),
    ) -> list[Path]:
        base = {"%APPDATA%": self.app_p, "%LOCALAPPDATA%": self.lapp_p, "%USERPROFILE%": self.home_p}
        found = [p for t in templates if (pfx := next((k for k in base if t.startswith(k)), "")) and base[pfx] is not None and (p := base[pfx] / t[len(pfx):].lstrip("/\\")).is_file()]
        for ek in env_file_keys:
            if (ev := str(self.env_vars.get(ek) or self.env_vars.get(ek.lower()) or "").strip()) and (ep := Path(ev)).is_file() and ep not in found:
                found.append(ep)
        for dk, subs in env_dir_subpaths:
            if dv := str(self.env_vars.get(dk) or "").strip():
                for sub in subs:
                    if (sp := Path(dv) / sub).is_file() and sp not in found:
                        found.append(sp)
        return found

    def mark(self, path: Path) -> str:
        mp = mask_sensitive_path(str(path))
        if mp not in self.scanned_files: self.scanned_files.append(mp)
        return mp

    def load_struct(self, tool: str, path: Path, kind: str) -> Optional[dict[str, Any]]:
        mp = self.mark(path)
        try:
            raw = _read_b(path)
            data = tomllib.loads(raw) if kind == "toml" else (yaml.safe_load(raw) or {})
            return data if isinstance(data, dict) else None
        except (tomllib.TOMLDecodeError, yaml.YAMLError) as exc:
            self.parse_warnings.append({"tool": tool, "path": mp, "error": str(exc)}); return None

    def add_proxy(self, tool: str, key: str, value: str, cfg: str, cmds: tuple[str, str], *, host: Optional[str] = None, port: Optional[int] = None) -> None:
        h, p = (host, port) if (host is not None or port is not None) else _parse_hp(value)
        alive = True if not (h and p) else bool(self.tcp_checker(h, int(p)))
        self.proxies.append({"tool": tool, "key": key, "value": mask_proxy_creds(value), "host": h, "port": p, "alive": alive, "config_path": cfg, "cleanup_cmd": cmds[0], "rollback_hint": cmds[1]})

    def get_env(self, key: str) -> str:
        if val := str(self.env_vars.get(key) or "").strip():
            return val
        kl = key.lower()
        return next((str(v).strip() for k, v in self.env_vars.items() if str(k).lower() == kl and str(v or "").strip()), "")

    def scan_env_proxies(self, tool: str, keys: tuple[str, ...]) -> None:
        for ek in keys:
            if val := self.get_env(ek):
                self.add_proxy(tool, ek, val, f"Env:{ek}", (f"Remove-Item Env:{ek} -ErrorAction SilentlyContinue", f'$env:{ek}="{mask_proxy_creds(val)}"'))

    def add_conflict(self, kind: str, ecosystem: str, *, tpl_key: Optional[str] = None, target: Optional[list[dict[str, Any]]] = None, **fmt: str) -> None:
        t = _TPLS[tpl_key or kind]
        item = {"kind": kind, "ecosystem": ecosystem, "tool": ecosystem, "severity": "warning", "title": t["title"].format(**fmt), "detail": t["detail"].format(**fmt), "cleanup_cmd": t["cleanup"].format(**fmt), "rollback_hint": t["rollback"].format(**fmt)}
        (self.mirror_conflicts if target is None else target).append(item)

    def add_mirror(self, tool: str, key: str, url: str, cfg: str) -> Optional[dict[str, Any]]:
        if not (clean := mask_proxy_creds(url.strip())): return None
        host = _host_of(clean)
        insecure = clean.lower().startswith(("http://", "sparse+http://")) and host not in ("127.0.0.1", "localhost", "::1")
        dep_msg = _DEPRECATED.get(host, "")
        row = {"tool": tool, "key": key, "url": clean, "host": host, "provider": _PROVIDERS.get(host, host or "custom"), "config_path": cfg, "deprecated": bool(dep_msg), "deprecated_reason": dep_msg, "insecure_http": insecure}
        self.mirrors.append(row)
        if dep_msg: self.add_conflict("deprecated_mirror", tool, tool=tool, host=host, reason=dep_msg, mp=cfg, key=key)
        elif insecure: self.add_conflict("insecure_http_mirror", tool, tool=tool, host=host, url=clean, mp=cfg, key=key)
        return row

    def add_cert(self, tool: str, key: str, raw_val: str, cfg: str, cmds: tuple[str, str], *, disabled: bool = False) -> None:
        safe_val, exists = mask_sensitive_path(raw_val), True
        if not disabled and (s := str(raw_val or "").strip()) and (self.home_p is not None or self.allow_host_probe):
            if self.home_p is not None: s = str(self.home_p / s[2:]) if s.startswith(("~/", "~\\")) else re.sub(r"(?i)%USERPROFILE%", lambda _: str(self.home_p), s)
            exists = Path(s).exists()
        self.certs.append({"tool": tool, "key": key, "value": safe_val, "exists": exists, "insecure_disabled": disabled, "config_path": cfg, "cleanup_cmd": cmds[0], "rollback_hint": cmds[1]})
        if disabled or not exists:
            self.add_conflict("tls_verify_disabled" if disabled else "broken_cert_path", tool, target=self.cert_issues, tool=tool, key=key, mp=cfg, val=safe_val, cleanup=cmds[0], rollback=cmds[1])

def _scan_uv_and_pip(ctx: _AuditCtx) -> None:
    uv_hosts: set[str] = set()
    for p in ctx.resolve_files(_CFG_PATHS["uv"], env_file_keys=("UV_CONFIG_FILE",)):
        if (data := ctx.load_struct("uv", p, "toml")) is None: continue
        mp = mask_sensitive_path(str(p))
        for pfx, blk in (("", data), ("pip.", data.get("pip"))):
            if not isinstance(blk, dict): continue
            for pk in ("proxy", "http-proxy", "https-proxy"):
                if val := str(blk.get(pk) or "").strip(): ctx.add_proxy("uv", f"{pfx}{pk}", val, mp, _bak(mp, f"编辑移除 {pfx}{pk}"))
            for mk in ("index-url", "default-index", "extra-index-url"):
                raw_m = blk.get(mk)
                m_vals = raw_m if isinstance(raw_m, list) else ([raw_m] if raw_m else [])
                for mv in m_vals:
                    if (val := str(mv or "").strip()) and (row := ctx.add_mirror("uv", f"{pfx}{mk}", val, mp)) and row["host"]: uv_hosts.add(row["host"])
            for idx in (blk.get("index") if isinstance(blk.get("index"), list) else []):
                if isinstance(idx, dict) and idx.get("url") and (row := ctx.add_mirror("uv", f"{pfx}[[index]].url", str(idx["url"]), mp)) and row["host"]: uv_hosts.add(row["host"])
            if blk.get("allow-insecure-host"): ctx.add_cert("uv", f"{pfx}allow-insecure-host", str(blk.get("allow-insecure-host")), mp, _bak(mp, f"移除 {pfx}allow-insecure-host"), disabled=True)
    ctx.scan_env_proxies("uv", ("UV_HTTP_PROXY", "UV_HTTPS_PROXY"))
    for ek in ("UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL"):
        if (val := str(ctx.env_vars.get(ek) or "").strip()) and (row := ctx.add_mirror("uv", ek, val, f"Env:{ek}")) and ek != "UV_EXTRA_INDEX_URL" and uv_hosts and row["host"] and row["host"] not in uv_hosts:
            ctx.add_conflict("env_vs_config_mirror_conflict", "uv", tool="uv", key=ek, env_host=row["host"], cfg_hosts=", ".join(sorted(uv_hosts)), url=row["url"])

    pip_hosts: set[str] = set()
    for p in ctx.resolve_files(_CFG_PATHS["pip"], env_file_keys=("PIP_CONFIG_FILE",)):
        mp, cp = ctx.mark(p), configparser.ConfigParser(interpolation=None)
        try: cp.read_string(_read_b(p))
        except configparser.Error as exc: ctx.parse_warnings.append({"tool": "pip", "path": mp, "error": str(exc)}); continue
        for sec in cp.sections():
            if cp.has_option(sec, "proxy") and (pv := cp.get(sec, "proxy").strip()): ctx.add_proxy("pip", f"{sec}.proxy", pv, mp, (f"pip config unset {sec}.proxy", f'pip config set {sec}.proxy "{mask_proxy_creds(pv)}"'))
            idx_h, has_ex = "", False
            for mk in ("index-url", "extra-index-url"):
                if cp.has_option(sec, mk) and (mv := cp.get(sec, mk).strip()) and (row := ctx.add_mirror("pip", f"{sec}.{mk}", mv, mp)):
                    if row["host"]: pip_hosts.add(row["host"])
                    idx_h, has_ex = (row["host"] if (mk == "index-url" and row["host"]) else idx_h), (has_ex or mk == "extra-index-url")
            if idx_h and has_ex: ctx.add_conflict("pip_dual_index_mix", "pip", mp=mp, sec=sec)
            if cp.has_option(sec, "cert") and (cv := cp.get(sec, "cert").strip()): ctx.add_cert("pip", f"{sec}.cert", cv, mp, (f"pip config unset {sec}.cert", f'pip config set {sec}.cert "{mask_sensitive_path(cv)}"'))
    ctx.scan_env_proxies("pip", ("PIP_PROXY",))
    if (mv := str(ctx.env_vars.get("PIP_INDEX_URL") or "").strip()) and (row := ctx.add_mirror("pip", "PIP_INDEX_URL", mv, "Env:PIP_INDEX_URL")) and pip_hosts and row["host"] and row["host"] not in pip_hosts:
        ctx.add_conflict("env_vs_config_mirror_conflict", "pip", tool="pip", key="PIP_INDEX_URL", env_host=row["host"], cfg_hosts=", ".join(sorted(pip_hosts)), url=row["url"])
    if ev := str(ctx.env_vars.get("PIP_EXTRA_INDEX_URL") or "").strip():
        ctx.add_mirror("pip", "PIP_EXTRA_INDEX_URL", ev, "Env:PIP_EXTRA_INDEX_URL")
    if cv := str(ctx.env_vars.get("PIP_CERT") or "").strip():
        ctx.add_cert("pip", "PIP_CERT", cv, "Env:PIP_CERT", ("Remove-Item Env:PIP_CERT -ErrorAction SilentlyContinue", f'$env:PIP_CERT="{mask_sensitive_path(cv)}"'))

def _scan_conda_and_cargo(ctx: _AuditCtx) -> None:
    for p in ctx.resolve_files(_CFG_PATHS["conda"], env_file_keys=("CONDARC",)):
        if (data := ctx.load_struct("conda", p, "yaml")) is None: continue
        mp = mask_sensitive_path(str(p))
        if isinstance(ps := data.get("proxy_servers"), dict):
            for proto, val in ps.items():
                if val and str(val).strip(): ctx.add_proxy("conda", f"proxy_servers.{proto}", str(val), mp, ("conda config --remove-key proxy_servers", f'conda config --set proxy_servers.{proto} "{mask_proxy_creds(str(val))}"'))
        ch_hosts = {row["host"] for ch in (data.get("channels") if isinstance(data.get("channels"), list) else []) if "://" in str(ch or "") and (row := ctx.add_mirror("conda", "channels", str(ch), mp)) and row["host"]}
        if len(ch_hosts) >= 2: ctx.add_conflict("conda_multi_mirror_channels", "conda", mp=mp, hosts=", ".join(sorted(ch_hosts)))
        sv = data.get("ssl_verify")
        if sv is False or str(sv).strip().lower() == "false": ctx.add_cert("conda", "ssl_verify", "false", mp, ("conda config --set ssl_verify true", "conda config --set ssl_verify false"), disabled=True)
        elif isinstance(sv, str) and sv.strip() and sv.strip().lower() != "true": ctx.add_cert("conda", "ssl_verify", sv, mp, ("conda config --set ssl_verify true", f'conda config --set ssl_verify "{mask_sensitive_path(sv)}"'))

    for p in ctx.resolve_files(_CFG_PATHS["cargo"], env_dir_subpaths=(("CARGO_HOME", ("config.toml", "config")),)):
        if (data := ctx.load_struct("cargo", p, "toml")) is None: continue
        mp = mask_sensitive_path(str(p))
        for sec in ("http", "https"):
            if isinstance(blk := data.get(sec), dict):
                if pv := str(blk.get("proxy") or "").strip(): ctx.add_proxy("cargo", f"[{sec}].proxy", pv, mp, _bak(mp, f"编辑移除 [{sec}] proxy"))
                if sec == "http":
                    if ca := str(blk.get("cainfo") or "").strip(): ctx.add_cert("cargo", "http.cainfo", ca, mp, _bak(mp, "移除 http.cainfo"))
                    if blk.get("check-revoke") is False: ctx.add_cert("cargo", "http.check-revoke", "false", mp, _bak(mp, "移除 check-revoke = false"), disabled=True)
        if isinstance(srcs := data.get("source"), dict):
            if isinstance(cio := srcs.get("crates-io"), dict) and (rep := str(cio.get("replace-with") or "").strip()) and rep not in srcs: ctx.add_conflict("cargo_missing_mirror_target", "cargo", mp=mp, rep=rep)
            for sname, sblk in srcs.items():
                if isinstance(sblk, dict) and (reg := str(sblk.get("registry") or "").strip()): ctx.add_mirror("cargo", f"source.{sname}.registry", reg, mp)
    ctx.scan_env_proxies("cargo", ("CARGO_HTTP_PROXY", "CARGO_HTTPS_PROXY"))

def _scan_go_and_node(ctx: _AuditCtx, go_env_reader: Optional[Callable[[], dict[str, str]]]) -> None:
    go_vals, src_path = {}, "go env"
    for cand in ctx.resolve_files(_CFG_PATHS["go"]):
        src_path = ctx.mark(cand)
        for ln in _read_b(cand).splitlines():
            if (s := ln.strip()) and not s.startswith("#") and "=" in s: k, v = s.split("=", 1); go_vals[k.strip().upper()] = v.strip().strip('"').strip("'")
    if go_env_reader is not None: go_vals.update({str(k).upper(): str(v) for k, v in (go_env_reader() or {}).items() if v is not None})
    elif ctx.allow_host_probe and shutil.which("go"):
        try:
            res = run_hidden_subprocess(["go", "env", "-json", "GOPROXY", "GOPRIVATE", "HTTP_PROXY", "HTTPS_PROXY"], timeout=1.5)
            if res.returncode == 0 and (out_txt := decode_subprocess_bytes(res.stdout).strip()): go_vals.update({str(k).upper(): str(v) for k, v in json.loads(out_txt).items() if v})
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError): pass
    for ek in ("GOPROXY", "GOPRIVATE", "HTTP_PROXY", "HTTPS_PROXY"):
        if ctx.env_vars.get(ek): go_vals[ek] = str(ctx.env_vars[ek]).strip()
    for pk in ("HTTP_PROXY", "HTTPS_PROXY"):
        if pv := go_vals.get(pk, "").strip(): ctx.add_proxy("go", f"go_env.{pk}", pv, src_path, (f"go env -u {pk}", f'go env -w {pk}="{mask_proxy_creds(pv)}"'))
    if goproxy := go_vals.get("GOPROXY", "").strip():
        tokens = [t.strip() for t in re.split(r"[,|]", goproxy) if t.strip()]
        if tokens and tokens[0].lower() == "off": ctx.add_conflict("goproxy_disabled", "go", val=goproxy)
        else:
            pub_hosts: list[str] = []
            for tok in tokens:
                if tok.lower() in ("direct", "off"): continue
                h, p = _parse_hp(tok)
                is_http_url = tok.lower().startswith(("http://", "https://"))
                has_subpath = is_http_url and "/" in tok.split("://", 1)[-1].rstrip("/")
                if h in ("127.0.0.1", "localhost", "::1") or (p and not has_subpath): ctx.add_proxy("go", "GOPROXY", tok, src_path, ("go env -u GOPROXY", f'go env -w GOPROXY="{mask_proxy_creds(goproxy)}"'), host=h, port=p)
                elif (row := ctx.add_mirror("go", "GOPROXY", tok, src_path)) and row["host"] and row["host"] not in pub_hosts: pub_hosts.append(row["host"])
            if len(pub_hosts) >= 2: ctx.add_conflict("goproxy_redundant_mirrors", "go", hosts=", ".join(pub_hosts), val=mask_proxy_creds(goproxy))

    npm_hosts: set[str] = set()
    for tool, tpl in _CFG_PATHS["node_kv"]:
        for path in ctx.resolve_files([tpl], env_file_keys=("NPM_CONFIG_USERCONFIG",) if tool == "npm" else ()):
            mp = ctx.mark(path)
            for ln in _read_b(path).splitlines():
                clean = ln.strip(); sep = "=" if "=" in clean else (" " if tool == "yarn" and " " in clean else "")
                if not clean or clean.startswith(("#", ";")) or not sep: continue
                k, v = [x.strip() for x in clean.split(sep, 1)]; kl, val = k.lower(), v.strip().strip('"').strip("'")
                if not val or val.lower() == "null": continue
                if kl in ("proxy", "https-proxy") and tool in ("yarn", "pnpm"): ctx.add_proxy(tool, kl, val, mp, (f"{tool} config delete {kl}", f'{tool} config set {kl} "{mask_proxy_creds(val)}"'))
                elif kl == "registry":
                    if (row := ctx.add_mirror(tool, kl, val, mp)) and tool == "npm" and row["host"]: npm_hosts.add(row["host"])
                elif kl == "cafile": ctx.add_cert(tool, kl, val, mp, (f"{tool} config delete {kl}", f'{tool} config set {kl} "{mask_sensitive_path(val)}"'))
                elif kl == "strict-ssl" and val.lower() == "false": ctx.add_cert(tool, kl, val, mp, (f"{tool} config set strict-ssl true", f"{tool} config set strict-ssl false"), disabled=True)
    ctx.scan_env_proxies("npm", ("NPM_CONFIG_PROXY", "NPM_CONFIG_HTTPS_PROXY"))
    if (mv := ctx.get_env("NPM_CONFIG_REGISTRY")) and (row := ctx.add_mirror("npm", "NPM_CONFIG_REGISTRY", mv, "Env:NPM_CONFIG_REGISTRY")) and npm_hosts and row["host"] and row["host"] not in npm_hosts:
        ctx.add_conflict("env_vs_config_mirror_conflict", "npm", tool="npm", key="NPM_CONFIG_REGISTRY", env_host=row["host"], cfg_hosts=", ".join(sorted(npm_hosts)), url=row["url"])
    y2 = ctx.home_p / ".yarnrc.yml" if ctx.home_p else None
    if y2 and y2.is_file() and (data := ctx.load_struct("yarn", y2, "yaml")) is not None:
        mp = mask_sensitive_path(str(y2))
        for pk in ("httpProxy", "httpsProxy"):
            if val := str(data.get(pk) or "").strip(): ctx.add_proxy("yarn", pk, val, mp, (f"yarn config unset {pk}", f'yarn config set {pk} "{mask_proxy_creds(val)}"'))
        if reg := str(data.get("npmRegistryServer") or "").strip(): ctx.add_mirror("yarn", "npmRegistryServer", reg, mp)
        if ca := str(data.get("caFilePath") or "").strip(): ctx.add_cert("yarn", "caFilePath", ca, mp, ("yarn config unset caFilePath", f'yarn config set caFilePath "{mask_sensitive_path(ca)}"'))
        if data.get("enableStrictSsl") is False: ctx.add_cert("yarn", "enableStrictSsl", "false", mp, ("yarn config set enableStrictSsl true", "yarn config set enableStrictSsl false"), disabled=True)

def _scan_jvm_and_cross(ctx: _AuditCtx) -> None:
    for p in ctx.resolve_files(_CFG_PATHS["gradle"], env_dir_subpaths=(("GRADLE_USER_HOME", ("gradle.properties",)),)):
        mp, props = ctx.mark(p), {}
        for ln in _read_b(p).splitlines():
            if (s := ln.strip()) and not s.startswith(("#", "!")) and (m := re.match(r"^([^=:]+?)\s*[=:]\s*(.*)$", s)): props[m.group(1).strip()] = m.group(2).strip()
        for scheme, hk, pk, dp in (("http", "systemProp.http.proxyHost", "systemProp.http.proxyPort", 80), ("https", "systemProp.https.proxyHost", "systemProp.https.proxyPort", 443), ("socks5", "systemProp.socksProxyHost", "systemProp.socksProxyPort", 1080)):
            if host := props.get(hk, "").strip():
                pr = props.get(pk, "").strip(); port = int(pr) if pr.isascii() and pr.isdigit() and 1 <= int(pr) <= 65535 else dp
                ctx.add_proxy("gradle", hk, f"{scheme}://{host}:{port}", mp, _bak(mp, f"编辑移除 {hk}/{pk}"), host=host, port=port)
        if ts := props.get("systemProp.javax.net.ssl.trustStore", "").strip(): ctx.add_cert("gradle", "systemProp.javax.net.ssl.trustStore", ts, mp, _bak(mp, "移除 trustStore"))
    gh_dir = Path(gh) if (gh := str(ctx.env_vars.get("GRADLE_USER_HOME") or "").strip()) else None
    gradle_homes = [p for p in (ctx.home_p / ".gradle" if ctx.home_p else None, gh_dir) if p is not None]
    for ghome in dict.fromkeys(gradle_homes):
        if (init_dir := ghome / "init.d").is_dir():
            for gf in sorted(init_dir.glob("*.gradle"))[:8]:
                mp, txt = ctx.mark(gf), _read_b(gf)
                if "jcenter()" in txt.lower(): ctx.add_mirror("gradle", "init.d.jcenter", "https://jcenter.bintray.com/", mp)
                for u in _URL_IN_GRADLE_RE.findall(txt)[:6]: ctx.add_mirror("gradle", "init.d.repo", u, mp)

    for sxml in ctx.resolve_files(_CFG_PATHS["maven"]):
        mp, raw = ctx.mark(sxml), _read_b(sxml)
        if re.search(r"<!(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE): ctx.parse_warnings.append({"tool": "maven", "path": mp, "error": "拒绝解析含 DOCTYPE/ENTITY 的 XML"}); continue
        try: root = ET.fromstring(raw)
        except ET.ParseError as exc: ctx.parse_warnings.append({"tool": "maven", "path": mp, "error": str(exc)}); continue
        _tag = lambda el: el.tag.rsplit("}", 1)[-1].lower()
        _child = lambda el, n: next(((ch.text or "").strip() for ch in el if _tag(ch) == n), "")
        star_mirrors: list[str] = []
        for el in root.iter():
            t = _tag(el)
            if t == "proxy" and _child(el, "active").lower() not in ("false", "0", "no") and (host := _child(el, "host")):
                pt, proto, pid = _child(el, "port"), (_child(el, "protocol") or "http").lower(), (_child(el, "id") or host)
                port = int(pt) if pt.isascii() and pt.isdigit() and 1 <= int(pt) <= 65535 else 8080
                ctx.add_proxy("maven", f"proxy[{pid}]", f"{proto}://{host}:{port}", mp, _bak(mp, f"将 {pid} 的 <active>true</active> 改为 false"), host=host, port=port)
            elif t == "mirror":
                url, mid, mof = _child(el, "url"), (_child(el, "id") or "mirror"), _child(el, "mirrorof")
                if url: ctx.add_mirror("maven", f"mirror[{mid}]", url, mp)
                mof_parts = [x.strip().lower() for x in mof.split(",") if x.strip()]
                if "*" in mof_parts or ("external:*" in mof_parts and not any(x.startswith("!") for x in mof_parts)): star_mirrors.append(f"{mid}({_host_of(url) or url})")
        if len(star_mirrors) >= 2: ctx.add_conflict("maven_multi_wildcard_mirrors", "maven", mp=mp, mirrors=", ".join(star_mirrors))

    for dp in ctx.resolve_files(_CFG_PATHS.get("docker", []), env_dir_subpaths=(("DOCKER_CONFIG", ("config.json",)),)):
        mp = ctx.mark(dp)
        try: d_cfg = json.loads(_read_b(dp))
        except json.JSONDecodeError as exc: ctx.parse_warnings.append({"tool": "docker", "path": mp, "error": str(exc)}); continue
        if isinstance(d_cfg, dict) and isinstance(proxies := d_cfg.get("proxies"), dict):
            for prof_name, prof_blk in proxies.items():
                if not isinstance(prof_blk, dict): continue
                for pk in ("httpProxy", "httpsProxy"):
                    if pv := str(prof_blk.get(pk) or "").strip(): ctx.add_proxy("docker", f"proxies.{prof_name}.{pk}", pv, mp, _bak(mp, f"编辑移除 proxies.{prof_name}.{pk}"))

    for eco, tools in (("python", ("uv", "pip")), ("nodejs", ("npm", "yarn", "pnpm"))):
        by_tool: dict[str, set[str]] = {}
        for m in ctx.mirrors:
            if m["tool"] in tools and m["host"]: by_tool.setdefault(m["tool"], set()).add(m["host"])
        if len(by_tool) >= 2 and len({h for hs in by_tool.values() for h in hs}) >= 2:
            ctx.add_conflict(f"{eco}_cross_tool_mirror_mismatch", eco, tpl_key="cross_tool_mirror_mismatch", eco=eco, desc=" vs ".join(f"{t}={','.join(sorted(hs))}" for t, hs in sorted(by_tool.items())))

def audit_dev_environment(
    *, tcp_checker: Optional[Callable[[str, int], bool]] = None,
    home: Optional[str | Path] = None, appdata: Optional[str | Path] = None,
    localappdata: Optional[str | Path] = None, env_vars: Optional[dict[str, str]] = None,
    go_env_reader: Optional[Callable[[], dict[str, str]]] = None, allow_host_probe: bool = True,
) -> dict[str, Any]:
    """只读审计 Layer 3 全量开发工具代理、镜像源与证书配置，不修改任何宿主配置文件。"""
    eff_tcp = tcp_checker or (check_tcp_listen if allow_host_probe and (check_tcp_listen := __import__("net_probe").check_tcp_listen) else (lambda _h, _p: False))
    home_p = Path(home) if home is not None else (Path.home() if allow_host_probe else None)
    app_p = Path(appdata) if appdata is not None else (Path(os.environ.get("APPDATA") or (home_p / "AppData" / "Roaming")) if (allow_host_probe and home_p) else (home_p / "AppData" / "Roaming" if home_p else None))
    lapp_p = Path(localappdata) if localappdata is not None else (Path(os.environ.get("LOCALAPPDATA") or (home_p / "AppData" / "Local")) if (allow_host_probe and home_p) else (home_p / "AppData" / "Local" if home_p else None))
    ctx = _AuditCtx(tcp_checker=eff_tcp, home_p=home_p, app_p=app_p, lapp_p=lapp_p, env_vars=dict(env_vars) if env_vars is not None else (dict(os.environ) if allow_host_probe else {}), allow_host_probe=allow_host_probe)
    _scan_uv_and_pip(ctx); _scan_conda_and_cargo(ctx); _scan_go_and_node(ctx, go_env_reader); _scan_jvm_and_cross(ctx)

    dead_proxies = [p for p in ctx.proxies if not p["alive"]]
    findings = [{"kind": "dead_dev_proxy", "tool": p["tool"], "severity": "warning", "title": f"{p['tool']} 残留死代理 ({p['key']}={p['value']})",
                 "detail": f"配置文件 {p['config_path']} 指向未监听端口，将导致 {p['tool']} 请求超时或连接被拒。", "cleanup_cmd": p["cleanup_cmd"], "rollback_hint": p["rollback_hint"]} for p in dead_proxies] + ctx.mirror_conflicts + ctx.cert_issues
    parts = [*(["死代理(" + str(len(dead_proxies)) + "项)"] if dead_proxies else []), *(["镜像冲突(" + str(len(ctx.mirror_conflicts)) + "项)"] if ctx.mirror_conflicts else []), *(["证书风险(" + str(len(ctx.cert_issues)) + "项)"] if ctx.cert_issues else [])]
    return {"read_only": True, "auto_write_expanded": False, "checked_tools": list(_CHECKED_TOOLS), "scanned_files": ctx.scanned_files,
            "proxies": ctx.proxies, "mirrors": ctx.mirrors, "certs": ctx.certs, "dead_proxies": dead_proxies, "mirror_conflicts": ctx.mirror_conflicts,
            "cert_issues": ctx.cert_issues, "parse_warnings": ctx.parse_warnings, "findings": findings,
            "cleanup_commands": list(dict.fromkeys(f["cleanup_cmd"] for f in findings if f.get("cleanup_cmd"))),
            "rollback_steps": list(dict.fromkeys(f["rollback_hint"] for f in findings if f.get("rollback_hint"))),
            "has_issues": bool(findings), "summary": " | ".join(parts) if parts else "Layer 3 开发工具代理、镜像与证书未发现异常"}
