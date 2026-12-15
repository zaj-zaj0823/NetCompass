"""模块化报错特征与症状匹配知识库（纯只读、预编译有界正则防 ReDoS）。"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Optional

from config import mask_sensitive_path

_MAX_INPUT_CHARS = 32768
_DEFAULT_LIMIT = 8
_MAX_LIMIT = 30
_CTX_SECRET_RE = re.compile(r"(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AIza[0-9A-Za-z_-]{16,}|Bearer\s+[A-Za-z0-9._-]{8,})", re.IGNORECASE)
_CTX_CRED_RE = re.compile(r"((?:https?|socks5h?|socks4a?|socks)://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)
_CTX_QSECRET_RE = re.compile(r"([?&](?:token|key|api_key|apikey|secret|password|auth|access_token)=)([^&\s#]+)", re.IGNORECASE)
_FALLBACK_HINT = "暂未命中常见报错关键词，建议点击「开始一键体检」或把这段描述贴进第 4 页「AI 大白话问诊室」。"


def _sanitize_ctx_text(val: Any) -> str:
    s = mask_sensitive_path(str(val or ""))
    if not s:
        return ""
    s = _CTX_CRED_RE.sub(r"\1***:***@", s)
    s = _CTX_QSECRET_RE.sub(r"\1***REDACTED***", s)
    return _CTX_SECRET_RE.sub("***REDACTED***", s)


def _resolve_kb_path() -> Path:
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    cand = bundle_root / "catalog" / "error_kb_rules.json"
    return cand if cand.exists() else Path(__file__).resolve().parent / "catalog" / "error_kb_rules.json"


def _compile_bounded_pattern(raw_pattern: str) -> re.Pattern[str]:
    bounded = str(raw_pattern or "").replace(".*", ".{0,120}")
    return re.compile(bounded, re.IGNORECASE)


def load_error_kb(rules_path: Optional[Path] = None) -> tuple[dict[str, str], tuple[dict[str, Any], ...]]:
    """加载声明式报错知识库规则，并校验必需字段与唯一 ID。"""
    path = rules_path or _resolve_kb_path()
    payload = json.loads(path.read_text(encoding="utf-8"))
    raw_cats = payload.get("categories") or {}
    categories = {str(k).strip(): str(v).strip() for k, v in raw_cats.items() if str(k).strip()}

    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw_rule in payload.get("rules") or []:
        if not isinstance(raw_rule, dict):
            continue
        rid = str(raw_rule.get("id") or "").strip()
        if not rid or rid in seen_ids:
            raise ValueError(f"Invalid or duplicate error KB rule id: {rid!r}")
        patterns = tuple(str(p) for p in (raw_rule.get("patterns") or ()) if str(p).strip())
        if not patterns:
            raise ValueError(f"Error KB rule {rid} has no patterns")
        seen_ids.add(rid)
        rules.append(
            {
                "id": rid,
                "kind": str(raw_rule.get("kind") or "error"),
                "category": str(raw_rule.get("category") or "general"),
                "severity": str(raw_rule.get("severity") or "medium"),
                "priority": int(raw_rule.get("priority", 50)),
                "patterns": patterns,
                "title": str(raw_rule.get("title") or ""),
                "cause": str(raw_rule.get("cause") or ""),
                "suggestion": str(raw_rule.get("suggestion") or ""),
                "commands": tuple(str(c) for c in (raw_rule.get("commands") or ()) if str(c).strip()),
                "action_type": str(raw_rule.get("action_type") or "overview"),
                "action_label": str(raw_rule.get("action_label") or ""),
                "target_tab": str(raw_rule.get("target_tab") or "overview"),
            }
        )
    return categories, tuple(rules)


_ERROR_CATEGORIES, ERROR_KB_RULES = load_error_kb()
_COMPILED_KB_INDEX: tuple[tuple[int, dict[str, Any], tuple[re.Pattern[str], ...]], ...] = tuple(
    (
        idx,
        rule,
        tuple(_compile_bounded_pattern(pat) for pat in rule["patterns"]),
    )
    for idx, rule in enumerate(ERROR_KB_RULES)
)


def list_error_categories() -> list[dict[str, Any]]:
    """按声明顺序返回知识库分类及对应规则数量与 ID 列表。"""
    grouped: dict[str, list[str]] = {cat: [] for cat in _ERROR_CATEGORIES}
    for rule in ERROR_KB_RULES:
        grouped.setdefault(rule["category"], []).append(rule["id"])
    return [
        {
            "id": cat,
            "label": _ERROR_CATEGORIES.get(cat, cat),
            "rule_count": len(rids),
            "rule_ids": rids,
        }
        for cat, rids in grouped.items()
        if rids or cat in _ERROR_CATEGORIES
    ]


def get_error_rule(rule_id: str) -> Optional[dict[str, Any]]:
    """按规则 ID 查询单条报错知识库定义。"""
    target = str(rule_id or "").strip()
    if not target:
        return None
    for rule in ERROR_KB_RULES:
        if rule["id"] == target:
            return {
                **rule,
                "category_label": _ERROR_CATEGORIES.get(rule["category"], rule["category"]),
                "patterns": list(rule["patterns"]),
                "commands": list(rule["commands"]),
            }
    return None


def build_context_symptom_diagnosis(raw: str, report: dict[str, Any]) -> Optional[dict[str, Any]]:
    """结合当前实时体检报告，对用户自然语言症状或报错给出上下文精准诊断（免 API Key，强制脱敏）。"""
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
            "detail": _sanitize_ctx_text(by_code["DANGEROUS_BYPASS"].get("detail")) or "商店/海外域名被系统绕过了代理，一键优化白名单即可恢复。",
            "action_type": "sync_override",
            "action_arg": "DANGEROUS_BYPASS",
            "action_label": "✨ 去一键清理误伤白名单",
            "target_tab": "repair",
        }
    _dev_env_actions = {
        "DEAD_ENV_PROXY": ("clear_dead_env", "✨ 去一键清理失效环境变量"),
        "DEAD_DEV_TOOL_PROXY": ("clear_dev_tool", "✨ 去一键清理 Git/npm 死代理"),
        "CA_ENV_CONFLICT": ("clear_ca_env", "✨ 去一键清理失效 CA 证书变量"),
    }
    for code, (act_type, act_lbl) in _dev_env_actions.items():
        if code in by_code:
            return {
                "badge": "已结合本机实时体检锁定",
                "title": _sanitize_ctx_text(by_code[code].get("title")) or "开发工具/终端代理配置异常",
                "detail": _sanitize_ctx_text(by_code[code].get("detail")) or "检测到终端环境变量或 Git/npm 死代理，清理后重开终端即可恢复。",
                "action_type": act_type,
                "action_arg": code,
                "action_label": act_lbl,
                "target_tab": "repair",
            }
    if "PROXY_NODE_UNREACHABLE" in by_code:
        extra = f"（本机还发现其它活跃端口：{', '.join(str(x['port']) for x in discovered[:3])}，可点击对比测速）" if discovered else ""
        return {
            "badge": "已结合本机实时体检锁定",
            "title": "系统配置本身没坏，是当前选中的海外代理节点连不上",
            "detail": f"{_sanitize_ctx_text(by_code['PROXY_NODE_UNREACHABLE'].get('detail'))}{extra}",
            "action_type": "deep_scan",
            "action_arg": "",
            "action_label": "切换节点后深度复测",
            "target_tab": "overview",
        }
    if root_cause or issues:
        rc = root_cause or issues[0]
        layer_txt = _sanitize_ctx_text(rc.get("layer") or "网络栈")
        return {
            "badge": f"已关联主根因 · {layer_txt}",
            "title": _sanitize_ctx_text(rc.get("title")) or "发现可优化主根因",
            "detail": _sanitize_ctx_text(rc.get("explanation") or rc.get("detail")),
            "action_type": str(rc.get("fix_action") or "repair"),
            "action_arg": str(rc.get("code") or ""),
            "action_label": "优先处理该主根因 →",
            "target_tab": "repair",
        }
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


def match_error_rules(
    error_text: str,
    *,
    category: Optional[str] = None,
    limit: int = _DEFAULT_LIMIT,
) -> list[dict[str, Any]]:
    """对报错文本执行有界正则匹配与多信号权重排序，返回结构化诊断命中列表。"""
    raw = (error_text or "").strip()[:_MAX_INPUT_CHARS]
    if not raw:
        raise ValueError("请先输入报错原文或描述你遇到的网络问题")

    cat_filter = str(category or "").strip()
    max_items = max(1, min(int(limit), _MAX_LIMIT))
    scored: list[tuple[int, int, dict[str, Any]]] = []

    for idx, rule, compiled_patterns in _COMPILED_KB_INDEX:
        if cat_filter and rule["category"] != cat_filter:
            continue
        hits = sum(1 for pat in compiled_patterns if pat.search(raw))
        if hits <= 0:
            continue
        score = int(rule["priority"]) + min(hits, 3) * 5
        scored.append((
            -score,
            idx,
            {
                "id": rule["id"],
                "kind": rule["kind"],
                "category": rule["category"],
                "category_label": _ERROR_CATEGORIES.get(rule["category"], rule["category"]),
                "severity": rule["severity"],
                "score": score,
                "title": rule["title"],
                "cause": rule["cause"],
                "suggestion": rule["suggestion"],
                "commands": list(rule["commands"]),
                "action_type": rule["action_type"],
                "action_label": rule["action_label"],
                "target_tab": rule["target_tab"],
            },
        ))

    scored.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in scored[:max_items]]


def match_error_text(
    error_text: str,
    report: Optional[dict[str, Any]] = None,
    *,
    category: Optional[str] = None,
    limit: int = _DEFAULT_LIMIT,
    context_builder: Optional[Callable[[str, dict[str, Any]], Optional[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    """结合可选实时体检报告与报错知识库 0.1 秒智能定位原因（零敏感原串回显）。"""
    raw = (error_text or "").strip()[:_MAX_INPUT_CHARS]
    matches = match_error_rules(raw, category=category, limit=limit)
    ctx_fn = context_builder or build_context_symptom_diagnosis
    ctx_diag = ctx_fn(raw, report) if isinstance(report, dict) and report else None

    return {
        "ok": True,
        "matched": len(matches) > 0 or ctx_diag is not None,
        "context_diagnosis": ctx_diag,
        "matches": matches,
        "fallback_hint": "" if (matches or ctx_diag) else _FALLBACK_HINT,
    }
