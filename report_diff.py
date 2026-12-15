"""NetCompass 诊断报告前后对比与漂移分析引擎（纯只读、默认脱敏）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from i18n_cli import localize_diff, normalize_lang
from report_export import redact_text, sanitize_export_payload

_MAX_REPORT_BYTES = 8 * 1024 * 1024
_STATUS_RANK = {"healthy": 0, "warning": 1, "critical": 2}
_SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}
_DRIFT_LABELS = {
    "aligned": "已对齐预期",
    "misrouted": "路由偏离退化",
    "route_switched": "出口通道切换",
    "rule_changed": "命中规则变化",
}


def _unwrap_report(raw: dict[str, Any]) -> dict[str, Any]:
    nested = raw.get("report")
    top_keys = {"issues", "endpoints", "overall_status", "wininet", "layers", "health_score", "causal"}
    return nested if isinstance(nested, dict) and not (set(raw.keys()) & top_keys) else raw


def load_report_json(path: str | Path, *, max_bytes: int = _MAX_REPORT_BYTES) -> dict[str, Any]:
    """安全读取本地保存的 NetCompass JSON 报告（UTF-8/BOM 兼容、体积封顶）。"""
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise ValueError(f"报告文件不存在: {p.name}")
    size = p.stat().st_size
    if size > max_bytes:
        raise ValueError(f"报告文件过大（{size} 字节 > {max_bytes} 上限）: {p.name}")
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"报告 JSON 解析失败 ({p.name}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"报告根节点必须是 JSON 对象: {p.name}")
    return _unwrap_report(data)


def _extract_meta(report: dict[str, Any]) -> dict[str, Any]:
    hs = report.get("health_score") or {}
    causal = report.get("causal") or {}
    rc = causal.get("root_cause") or {}
    roots = list(causal.get("root_causes") or ([rc] if rc else []))
    return {
        "checked_at": str(report.get("checked_at") or ""),
        "overall_status": str(report.get("overall_status") or "unknown").lower(),
        "overall_label": str(report.get("overall_label") or ""),
        "health_score": hs.get("score") if isinstance(hs.get("score"), (int, float)) else None,
        "health_grade": str(hs.get("grade") or ""),
        "primary_root_code": str(rc.get("code") or ""),
        "primary_root_title": str(rc.get("title") or ""),
        "concurrent_root_count": len(roots),
        "issue_count": len(report.get("issues") or []),
        "endpoint_count": len(report.get("endpoints") or []),
    }


def _diff_issues(
    before_issues: list[dict[str, Any]], after_issues: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """按 code 归组并优先按 title 精确配对，输出已恢复、退化与持续存在项。"""
    def _gkey(it: dict[str, Any]) -> str:
        c = str(it.get("code") or "").strip()
        return c if c else f"__TITLE__:{str(it.get('title') or '').strip()}"

    b_groups, a_groups = {}, {}
    for it in before_issues:
        if isinstance(it, dict):
            b_groups.setdefault(_gkey(it), []).append(it)
    for it in after_issues:
        if isinstance(it, dict):
            a_groups.setdefault(_gkey(it), []).append(it)

    recovered, regressions, persistent = [], [], []
    for key in sorted(set(b_groups) | set(a_groups)):
        b_list, a_list = list(b_groups.get(key, [])), list(a_groups.get(key, []))
        b_rem, a_used, paired = [], set(), []
        for b_it in b_list:
            b_title = str(b_it.get("title") or "")
            hit = next((i for i, a_it in enumerate(a_list) if i not in a_used and str(a_it.get("title") or "") == b_title), None)
            if hit is not None:
                a_used.add(hit)
                paired.append((b_it, a_list[hit]))
            else:
                b_rem.append(b_it)
        a_rem = [a_it for i, a_it in enumerate(a_list) if i not in a_used]
        paired.extend(zip(b_rem, a_rem))
        pair_n = min(len(b_rem), len(a_rem))

        for b_it, a_it in paired:
            b_sev = str(b_it.get("severity") or "warning").lower()
            a_sev = str(a_it.get("severity") or "warning").lower()
            escalated = _SEVERITY_RANK.get(a_sev, 1) < _SEVERITY_RANK.get(b_sev, 1)
            code, title = str(a_it.get("code") or b_it.get("code") or ""), str(a_it.get("title") or b_it.get("title") or "")
            persistent.append({"code": code, "title": title, "before_severity": b_sev, "after_severity": a_sev, "escalated": escalated})
            if escalated:
                regressions.append({"kind": "severity_escalated", "code": code, "severity": a_sev, "title": title,
                                    "before": b_sev, "after": a_sev, "detail": f"严重度升级：{b_sev} -> {a_sev} ({a_it.get('detail', '')})"})
        for b_it in b_rem[pair_n:]:
            sev = str(b_it.get("severity") or "warning").lower()
            recovered.append({"kind": "issue", "code": str(b_it.get("code") or ""), "severity": sev,
                              "title": str(b_it.get("title") or ""), "before": sev, "after": "resolved", "detail": str(b_it.get("detail") or "")})
        for a_it in a_rem[pair_n:]:
            sev = str(a_it.get("severity") or "warning").lower()
            regressions.append({"kind": "issue", "code": str(a_it.get("code") or ""), "severity": sev,
                                "title": str(a_it.get("title") or ""), "before": "absent", "after": sev, "detail": str(a_it.get("detail") or "")})
    return recovered, regressions, persistent


def _ep_key(ep: dict[str, Any]) -> str:
    ep_id = str(ep.get("id") or "").strip()
    return ep_id if ep_id else f"{str(ep.get('host') or '').strip()}|{str(ep.get('url') or '').strip()}"


def _primary_probe(ep: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if ep.get("effective_route") == "proxy" and isinstance(ep.get("proxy"), dict):
        return "proxy", ep["proxy"]
    if isinstance(ep.get("direct"), dict):
        return "direct", ep["direct"]
    if isinstance(ep.get("proxy"), dict):
        return "proxy", ep["proxy"]
    return "direct", {}


def _probe_latency_ms(probe: dict[str, Any]) -> Optional[float]:
    if not probe or not probe.get("ok"):
        return None
    val = probe.get("avg_ms") if (probe.get("rounds") or 1) > 1 and probe.get("avg_ms") is not None else probe.get("latency_ms")
    return round(float(val), 1) if isinstance(val, (int, float)) and not isinstance(val, bool) else None


def _diff_endpoints(before_eps: list[dict[str, Any]], after_eps: list[dict[str, Any]], top_n: int) -> dict[str, Any]:
    b_map = {_ep_key(ep): ep for ep in before_eps if isinstance(ep, dict)}
    a_map = {_ep_key(ep): ep for ep in after_eps if isinstance(ep, dict)}
    ep_rec, ep_reg, drifts, lat_list = [], [], [], []

    for key in sorted(set(b_map) & set(a_map)):
        b_ep, a_ep = b_map[key], a_map[key]
        name, host = str(a_ep.get("name") or b_ep.get("name") or key), str(a_ep.get("host") or b_ep.get("host") or "")
        b_rt, a_rt = str(b_ep.get("effective_route") or ""), str(a_ep.get("effective_route") or "")
        b_m, a_m = b_ep.get("route_matches_expectation"), a_ep.get("route_matches_expectation")
        b_ov, a_ov = b_ep.get("matched_override"), a_ep.get("matched_override")
        if (b_rt != a_rt) or (b_m != a_m) or (b_ov != a_ov) or (b_ep.get("pac_route") != a_ep.get("pac_route")):
            dtype = "aligned" if (b_m is False and a_m is True) else (
                "misrouted" if (b_m is True and a_m is False) else ("route_switched" if b_rt != a_rt else "rule_changed")
            )
            drifts.append({
                "endpoint_id": key, "name": name, "host": host, "category": str(a_ep.get("category") or b_ep.get("category") or ""),
                "expected_route": str(a_ep.get("expected_route") or b_ep.get("expected_route") or ""),
                "before_route": b_rt, "after_route": a_rt, "before_matched": b_m, "after_matched": a_m,
                "before_override": b_ov, "after_override": a_ov, "drift_type": dtype, "drift_label": _DRIFT_LABELS[dtype],
            })

        b_ch, b_prim = _primary_probe(b_ep)
        a_ch, a_prim = _primary_probe(a_ep)
        if b_prim and a_prim:
            b_ok, a_ok = bool(b_prim.get("ok")), bool(a_prim.get("ok"))
            target_lbl = host or name
            if not b_ok and a_ok:
                ep_rec.append({"kind": "endpoint", "code": f"ENDPOINT_OK_{key.upper()}", "severity": "info",
                               "title": f"{name} 端点恢复可达", "before": str(b_prim.get("error") or "unreachable"),
                               "after": f"ok ({a_ch})", "detail": f"{target_lbl} 主通道 {a_ch} 已恢复连通"})
            elif b_ok and not a_ok:
                ep_reg.append({"kind": "endpoint", "code": f"ENDPOINT_FAIL_{key.upper()}", "severity": "warning",
                               "title": f"{name} 端点变为不可达", "before": f"ok ({b_ch})",
                               "after": str(a_prim.get("error") or "unreachable"), "detail": f"{target_lbl} 主通道 {a_ch} 连通失败: {a_prim.get('error') or 'unknown'}"})

        b_ms, a_ms = _probe_latency_ms(b_prim), _probe_latency_ms(a_prim)
        if b_ms is not None and a_ms is not None:
            d_ms = round(a_ms - b_ms, 1)
            lat_list.append({
                "endpoint_id": key, "name": name, "host": host, "before_channel": b_ch, "after_channel": a_ch,
                "before_ms": b_ms, "after_ms": a_ms, "delta_ms": d_ms,
                "delta_pct": round((d_ms / b_ms) * 100.0, 1) if b_ms > 0 else None,
                "direction": "faster" if d_ms < 0 else ("slower" if d_ms > 0 else "unchanged"),
            })

    lat_list.sort(key=lambda x: (-abs(x["delta_ms"]), x["endpoint_id"]))
    return {
        "ep_recovered": ep_rec, "ep_regressions": ep_reg, "route_drifts": drifts,
        "latency_changes_top_n": lat_list[:top_n], "latency_compared_count": len(lat_list),
        "added_endpoints": [{"endpoint_id": k, "name": str(a_map[k].get("name") or k)} for k in sorted(set(a_map) - set(b_map))],
        "removed_endpoints": [{"endpoint_id": k, "name": str(b_map[k].get("name") or k)} for k in sorted(set(b_map) - set(a_map))],
    }


def _diff_root_causes(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    def _roots(rep: dict[str, Any]) -> dict[str, dict[str, Any]]:
        causal = rep.get("causal") or {}
        rcs = list(causal.get("root_causes") or ([causal["root_cause"]] if isinstance(causal.get("root_cause"), dict) else []))
        return {f"{r.get('code', '')}|{r.get('title', '')}": r for r in rcs if isinstance(r, dict)}

    bm, am = _roots(before), _roots(after)
    fmt = lambda m, ks: [{"code": m[k].get("code", ""), "title": m[k].get("title", ""), "layer": m[k].get("layer", "")} for k in sorted(ks)]
    return {"resolved": fmt(bm, set(bm) - set(am)), "new": fmt(am, set(am) - set(bm)), "persistent": fmt(am, set(bm) & set(am))}


def _diff_environment(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    shifts: list[dict[str, Any]] = []
    bw, aw = before.get("wininet") or {}, after.get("wininet") or {}
    bl, al = before.get("layers") or {}, after.get("layers") or {}
    bn, an = bl.get("network_base") or {}, al.get("network_base") or {}
    bc, ac = before.get("clients") or {}, after.get("clients") or {}
    gws = lambda nb: sorted(f"{g.get('alias', '')}:{g.get('next_hop', '')}" for g in (nb.get("default_gateways") or []) if isinstance(g, dict))
    pairs = [
        ("wininet.proxy_enable", "系统代理开关", bw.get("proxy_enable"), aw.get("proxy_enable")),
        ("wininet.proxy_server", "系统代理地址", bw.get("proxy_server") or "", aw.get("proxy_server") or ""),
        ("wininet.port_alive", "代理端口存活", bw.get("port_alive"), aw.get("port_alive")),
        ("network_base.default_gateways", "默认网关", gws(bn), gws(an)),
        ("network_base.dns_servers", "系统 DNS", list(bn.get("dns_servers") or []), list(an.get("dns_servers") or [])),
        ("network_base.has_ipv6_gateway", "IPv6 网关", bn.get("has_ipv6_gateway"), an.get("has_ipv6_gateway")),
        ("tun_adapters.active_count", "激活 TUN 网卡数", (bl.get("tun_adapters") or {}).get("active_count"), (al.get("tun_adapters") or {}).get("active_count")),
        ("clients.active_processes", "活跃代理进程", sorted(bc.get("active_processes") or []), sorted(ac.get("active_processes") or [])),
    ]
    for field, label, bv, av in pairs:
        if bv != av:
            shifts.append({"field": field, "label": label, "before": bv, "after": av})
    return shifts


def diff_reports(before: dict[str, Any], after: dict[str, Any], *, top_n: int = 5) -> dict[str, Any]:
    """对比两份 NetCompass JSON 报告，归类已恢复项、退化项、路由漂移项与延迟变化 Top-N。"""
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise ValueError("对比输入必须是两份 JSON 报告对象")
    b_rep, a_rep = _unwrap_report(before), _unwrap_report(after)
    clamped_top = max(1, min(50, int(top_n)))
    bm, am = _extract_meta(b_rep), _extract_meta(a_rep)
    s_delta = round(float(am["health_score"]) - float(bm["health_score"]), 1) if (bm["health_score"] is not None and am["health_score"] is not None) else None

    rec_i, reg_i, pers_i = _diff_issues(list(b_rep.get("issues") or []), list(a_rep.get("issues") or []))
    ep_d = _diff_endpoints(list(b_rep.get("endpoints") or []), list(a_rep.get("endpoints") or []), clamped_top)
    recovered = sorted([*rec_i, *ep_d["ep_recovered"]], key=lambda x: (_SEVERITY_RANK.get(x["severity"], 2), x["kind"], x["code"]))
    regressions = sorted([*reg_i, *ep_d["ep_regressions"]], key=lambda x: (_SEVERITY_RANK.get(x["severity"], 2), x["kind"], x["code"]))
    drifts, env_shifts = ep_d["route_drifts"], _diff_environment(b_rep, a_rep)

    b_rank, a_rank = _STATUS_RANK.get(bm["overall_status"], 1), _STATUS_RANK.get(am["overall_status"], 1)
    has_reg = bool(regressions) or any(d["drift_type"] == "misrouted" for d in drifts) or (s_delta is not None and s_delta < 0)
    has_imp = bool(recovered) or any(d["drift_type"] == "aligned" for d in drifts) or (s_delta is not None and s_delta > 0)
    verdict = "improved" if (a_rank < b_rank or (has_imp and not has_reg)) else (
        "degraded" if (a_rank > b_rank or (has_reg and not has_imp)) else ("mixed" if (has_reg and has_imp) else "unchanged")
    )
    score_txt = f"健康分 {bm['health_score']}->{am['health_score']} ({s_delta:+g})" if s_delta is not None else "健康分未提供"
    summary_text = (
        f"总体结论[{verdict}]：{bm['overall_status']} -> {am['overall_status']} | {score_txt} | "
        f"已恢复 {len(recovered)} 项 / 新退化 {len(regressions)} 项 / 路由漂移 {len(drifts)} 项 / 延迟变化样本 {ep_d['latency_compared_count']} 项"
    )
    return sanitize_export_payload({
        "verdict": verdict,
        "summary_text": summary_text,
        "summary": {
            "status_transition": f"{bm['overall_status']} -> {am['overall_status']}",
            "health_score_delta": s_delta,
            "recovered_count": len(recovered),
            "regression_count": len(regressions),
            "route_drift_count": len(drifts),
            "persistent_issue_count": len(pers_i),
            "latency_compared_count": ep_d["latency_compared_count"],
            "environment_shift_count": len(env_shifts),
        },
        "before_meta": bm, "after_meta": am,
        "recovered": recovered, "regressions": regressions, "persistent_issues": pers_i,
        "route_drifts": drifts, "latency_changes_top_n": ep_d["latency_changes_top_n"],
        "root_cause_changes": _diff_root_causes(b_rep, a_rep), "environment_shifts": env_shifts,
        "endpoint_inventory_changes": {"added": ep_d["added_endpoints"], "removed": ep_d["removed_endpoints"]},
    })


def diff_report_files(before_path: str | Path, after_path: str | Path, *, top_n: int = 5) -> dict[str, Any]:
    """读取两份本地 JSON 报告文件并输出脱敏对比分析结果。"""
    return diff_reports(load_report_json(before_path), load_report_json(after_path), top_n=top_n)


def format_diff_text(diff: dict[str, Any], *, lang: str = "zh") -> str:
    """将诊断报告对比结果渲染为适合终端阅读的脱敏文本摘要（支持 zh / en）。"""
    norm = normalize_lang(lang)
    en = norm == "en"
    d_view = localize_diff(sanitize_export_payload(diff), norm)
    s, bm, am = d_view.get("summary") or {}, d_view.get("before_meta") or {}, d_view.get("after_meta") or {}
    lines = [
        f"=== NetCompass {'Diagnostic Report Diff' if en else '诊断报告前后对比'} [{str(d_view.get('verdict') or 'unknown').upper()}] ===",
        f"{'Time Window' if en else '时间窗口'}: {bm.get('checked_at') or '-'}  ->  {am.get('checked_at') or '-'}",
        d_view.get("summary_text") or "",
    ]
    if s.get("environment_shift_count"):
        lines += [f"\n[{'Environment & Proxy Changes' if en else '网络与代理环境变化'}]", *(f"  - {sh['label']}: {sh['before']} -> {sh['after']}" for sh in d_view.get("environment_shifts") or [])]
    if d_view.get("recovered"):
        lines += [f"\n[{'Recovered' if en else '已恢复项'}]", *(f"  + ({it['kind']}) {it['code']}: {it['title']}" for it in d_view["recovered"])]
    if d_view.get("regressions"):
        lines += [f"\n[{'Regressions' if en else '新出现退化项'}]", *(f"  ! ({it['severity']}/{it['kind']}) {it['code']}: {it['title']} -> {it['detail']}" for it in d_view["regressions"])]
    if d_view.get("route_drifts"):
        lines += [f"\n[{'Route Drifts' if en else '路由漂移项'}]", *(f"  ~ {d['name']} ({d['host']}): {d['before_route']} -> {d['after_route']} [{d['drift_label']}] ({'match' if en else '匹配'} {d['before_matched']}->{d['after_matched']})" for d in d_view["route_drifts"])]
    if d_view.get("latency_changes_top_n"):
        lines.append(f"\n[{'Latency Changes Top-N' if en else '延迟变化 Top-N'}]")
        for lat in d_view["latency_changes_top_n"]:
            pct = f" ({lat['delta_pct']:+g}%)" if lat.get("delta_pct") is not None else ""
            lines.append(f"  * {lat['name']}: {lat['before_ms']}ms({lat['before_channel']}) -> {lat['after_ms']}ms({lat['after_channel']}) | {lat['delta_ms']:+g}ms{pct}")
    if not any(d_view.get(k) for k in ("recovered", "regressions", "route_drifts", "latency_changes_top_n")):
        lines.append(f"\n[{'Details' if en else '变化详情'}] {'No significant differences in alerts, routing, or latency.' if en else '两份报告在告警、分流与延迟上无显著差异。'}")
    return redact_text("\n".join(lines))
