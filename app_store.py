"""SQLite 多 App 适配器存储层：管理内置与自定义 App 开关、分流规则及探测端点。"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import quote, urlparse

from config import BUILTIN_APPS, DB_PATH

_CUSTOM_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_RESERVED_APP_IDS = {"reset", "export", "import", "recognize", "extract-urls", "ai-lookup", "bulk"}
_VALID_ROUTES = {"direct", "proxy", "any"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AppRuleStore:
    def __init__(self, db_path: Path | str = DB_PATH, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = bool(read_only)
        try:
            empty_or_missing = (not self.db_path.exists()) or (self.db_path.stat().st_size == 0)
        except OSError:
            empty_or_missing = True
        self._memory_only = bool(self.read_only and empty_or_missing)
        if not self._memory_only and not self.read_only:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()

    def _builtin_memory_list(self) -> list[dict[str, Any]]:
        now = _utc_now()
        items = [
            {
                "id": app["id"],
                "name": app["name"],
                "category": app["category"],
                "description": app["description"],
                "enabled": bool(app.get("enabled", True)),
                "is_builtin": True,
                "required_bypass": list(app.get("required_bypass", [])),
                "forbidden_bypass": list(app.get("forbidden_bypass", [])),
                "endpoints": [dict(ep) for ep in app.get("endpoints", [])],
                "updated_at": now,
            }
            for app in BUILTIN_APPS
        ]
        items.sort(key=lambda x: (x["category"], x["name"]))
        return items

    @contextmanager
    def _connect(self, *, _auto_init: bool = True) -> Iterator[sqlite3.Connection]:
        if self._memory_only:
            raise RuntimeError("当前存储处于只读无磁盘模式")
        if self.read_only:
            encoded_path = quote(self.db_path.as_posix(), safe="/:")
            uri = f"file:{encoded_path}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=10.0)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA busy_timeout = 5000")
                yield conn
            finally:
                conn.close()
            return
        if _auto_init:
            try:
                need_reinit = (not self.db_path.exists()) or (self.db_path.stat().st_size == 0)
            except OSError:
                need_reinit = True
            if need_reinit:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
                self._init_db()
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 10000")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect(_auto_init=False) as conn:
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
            except sqlite3.DatabaseError:
                pass
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS apps (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT '自定义',
                    description TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    is_builtin INTEGER NOT NULL DEFAULT 0,
                    required_bypass_json TEXT NOT NULL DEFAULT '[]',
                    forbidden_bypass_json TEXT NOT NULL DEFAULT '[]',
                    endpoints_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );
                """
            )
            now = _utc_now()
            for app in BUILTIN_APPS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO apps (
                        id, name, category, description, enabled, is_builtin,
                        required_bypass_json, forbidden_bypass_json, endpoints_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                    """,
                    (
                        app["id"],
                        app["name"],
                        app["category"],
                        app["description"],
                        1 if app.get("enabled", True) else 0,
                        json.dumps(app.get("required_bypass", []), ensure_ascii=False),
                        json.dumps(app.get("forbidden_bypass", []), ensure_ascii=False),
                        json.dumps(app.get("endpoints", []), ensure_ascii=False),
                        now,
                    ),
                )
            builtin_ids = [app["id"] for app in BUILTIN_APPS]
            if builtin_ids:
                placeholders = ", ".join("?" for _ in builtin_ids)
                conn.execute(
                    f"DELETE FROM apps WHERE is_builtin = 1 AND id NOT IN ({placeholders})",
                    tuple(builtin_ids),
                )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS question_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT UNIQUE NOT NULL,
                    short_label TEXT NOT NULL,
                    normalized_question TEXT NOT NULL,
                    raw_sample TEXT NOT NULL,
                    use_count INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _safe_json_list(raw: Any) -> list[Any]:
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
            return parsed if isinstance(parsed, list) else []
        except (TypeError, ValueError, json.JSONDecodeError):
            return []

    @classmethod
    def _row_to_dict(cls, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "category": row["category"],
            "description": row["description"],
            "enabled": bool(row["enabled"]),
            "is_builtin": bool(row["is_builtin"]),
            "required_bypass": cls._safe_json_list(row["required_bypass_json"]),
            "forbidden_bypass": cls._safe_json_list(row["forbidden_bypass_json"]),
            "endpoints": [ep for ep in cls._safe_json_list(row["endpoints_json"]) if isinstance(ep, dict)],
            "updated_at": row["updated_at"],
        }

    def list_apps(self) -> list[dict[str, Any]]:
        if self._memory_only:
            return self._builtin_memory_list()
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM apps ORDER BY is_builtin DESC, category ASC, name ASC"
                ).fetchall()
            return [self._row_to_dict(r) for r in rows]
        except sqlite3.DatabaseError:
            if self.read_only:
                return self._builtin_memory_list()
            raise

    def get_app(self, app_id: str) -> Optional[dict[str, Any]]:
        if self._memory_only:
            for item in self._builtin_memory_list():
                if item["id"] == app_id:
                    return item
            return None
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
            return self._row_to_dict(row) if row else None
        except sqlite3.DatabaseError:
            if self.read_only:
                for item in self._builtin_memory_list():
                    if item["id"] == app_id:
                        return item
                return None
            raise

    def set_app_enabled(self, app_id: str, enabled: bool) -> dict[str, Any]:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE apps SET enabled = ?, updated_at = ? WHERE id = ?",
                (1 if enabled else 0, _utc_now(), app_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"未找到 App: {app_id}")
            row = conn.execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
            if row is None:
                raise KeyError(f"未找到 App: {app_id}")
            return self._row_to_dict(row)

    def _prepare_custom_app(self, payload: dict[str, Any]) -> tuple[str, str, str, str, bool, list[str], list[str], list[dict[str, Any]]]:
        if not isinstance(payload, dict):
            raise ValueError("App 数据必须是 JSON 对象")
        name = str(payload.get("name", "")).strip()[:80]
        if not name:
            raise ValueError("App 名称不能为空")
        raw_id = str(payload.get("id", "")).strip()
        if not raw_id:
            slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", name).strip("_").lower()[:32] or "app"
            raw_id = f"custom_{slug}_{uuid.uuid4().hex[:8]}"
        else:
            if not _CUSTOM_ID_RE.match(raw_id) or raw_id.lower() in _RESERVED_APP_IDS:
                raise ValueError(f"自定义 App ID 仅允许字母/数字/下划线/短横线，且不能使用保留名: {raw_id}")

        category = (str(payload.get("category", "自定义")).strip() or "自定义")[:40]
        description = str(payload.get("description", "")).strip()[:240]
        raw_enabled = payload.get("enabled", True)
        if isinstance(raw_enabled, str):
            enabled = raw_enabled.strip().lower() not in ("false", "0", "no", "off", "")
        else:
            enabled = bool(raw_enabled)

        raw_req = payload.get("required_bypass")
        if raw_req is None:
            raw_req = []
        elif not isinstance(raw_req, list):
            raise ValueError("required_bypass 必须是域名数组")
        req = [str(x).strip() for x in raw_req if str(x).strip()]

        raw_forb = payload.get("forbidden_bypass")
        if raw_forb is None:
            raw_forb = []
        elif not isinstance(raw_forb, list):
            raise ValueError("forbidden_bypass 必须是域名数组")
        forb = [str(x).strip() for x in raw_forb if str(x).strip()]

        raw_eps = payload.get("endpoints")
        if raw_eps is None:
            raw_eps = []
        elif not isinstance(raw_eps, list):
            raise ValueError("endpoints 必须是探测端点对象数组")
        if len(raw_eps) > 10:
            raise ValueError("单个自定义 App 最多支持 10 个探测端点")

        endpoints: list[dict[str, Any]] = []
        for idx, ep in enumerate(raw_eps, 1):
            if not isinstance(ep, dict):
                raise ValueError("endpoints 中的每一项都必须是对象")
            host = str(ep.get("host", "")).strip()
            url = str(ep.get("url", "")).strip()
            if not host and url:
                host = re.sub(r"^https?://", "", url).split("/", 1)[0].split(":", 1)[0]
            if not url and host:
                url = f"https://{host}/"
            if not host or not url:
                continue
            try:
                parsed_ep = urlparse(url)
                _ = parsed_ep.port
            except ValueError as exc:
                raise ValueError(f"探测网址格式无效: {url}") from exc
            ep_host = (parsed_ep.hostname or "").strip().lower().rstrip(".")
            if (parsed_ep.scheme or "").lower() not in ("http", "https") or not ep_host:
                raise ValueError(f"探测网址仅支持 http:// 或 https:// 协议: {url}")
            if parsed_ep.username or parsed_ep.password:
                raise ValueError(f"探测网址不允许包含凭据信息: {url}")
            if ep_host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
                raise ValueError(f"为防止回环探测风险，自定义探测网址不能指向本机回环地址: {url}")
            try:
                ip_obj = ipaddress.ip_address(ep_host.strip("[]"))
                if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                    ip_obj = ip_obj.ipv4_mapped
                if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
                    raise ValueError(f"自定义探测网址不能指向本机或链路本地保留地址: {url}")
            except ValueError as exc:
                if "保留地址" in str(exc):
                    raise
            route_val = str(ep.get("expected_route") or "proxy").strip().lower()
            if route_val not in _VALID_ROUTES:
                raise ValueError(f"expected_route 仅支持 direct / proxy / any，收到: {route_val}")
            endpoints.append(
                {
                    "id": str(ep.get("id") or f"{raw_id}_ep{idx}"),
                    "name": str(ep.get("name") or ep_host),
                    "host": ep_host,
                    "url": url,
                    "expected_route": route_val,
                    "note": str(ep.get("note") or ""),
                }
            )
        return raw_id, name, category, description, enabled, req, forb, endpoints

    def upsert_custom_app(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_id, name, category, description, enabled, req, forb, endpoints = self._prepare_custom_app(payload)

        with self._connect() as conn:
            existing_row = conn.execute("SELECT is_builtin FROM apps WHERE id = ?", (raw_id,)).fetchone()
            if existing_row is not None and int(existing_row["is_builtin"]) == 1:
                raise ValueError("内置 App 不允许覆盖结构，可通过勾选开关启用/禁用或另建自定义 App")
            if existing_row is None:
                custom_cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM apps WHERE is_builtin = 0").fetchone()
                if custom_cnt_row is not None and int(custom_cnt_row["cnt"]) >= 100:
                    raise ValueError("自定义 App 数量已达上限（100 个），请先删除不再需要的规则后再新增")
            conn.execute(
                """
                INSERT INTO apps (
                    id, name, category, description, enabled, is_builtin,
                    required_bypass_json, forbidden_bypass_json, endpoints_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    category = excluded.category,
                    description = excluded.description,
                    enabled = excluded.enabled,
                    required_bypass_json = excluded.required_bypass_json,
                    forbidden_bypass_json = excluded.forbidden_bypass_json,
                    endpoints_json = excluded.endpoints_json,
                    updated_at = excluded.updated_at
                """,
                (
                    raw_id,
                    name,
                    category,
                    description,
                    1 if enabled else 0,
                    json.dumps(req, ensure_ascii=False),
                    json.dumps(forb, ensure_ascii=False),
                    json.dumps(endpoints, ensure_ascii=False),
                    _utc_now(),
                ),
            )
            saved_row = conn.execute("SELECT * FROM apps WHERE id = ?", (raw_id,)).fetchone()
            if saved_row is None:
                raise RuntimeError(f"写入自定义 App 失败: {raw_id}")
            return self._row_to_dict(saved_row)

    def delete_custom_app(self, app_id: str) -> bool:
        existing = self.get_app(app_id)
        if not existing:
            return False
        if existing["is_builtin"]:
            raise ValueError("内置 App 不能删除，只支持关闭开关")
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM apps WHERE id = ? AND is_builtin = 0", (app_id,))
            return cur.rowcount > 0

    def reset_to_defaults(self, keep_custom: bool = True) -> list[dict[str, Any]]:
        """将内置软件开关与规则恢复为开源版初始默认状态，可选同时清理自定义条目。"""
        now = _utc_now()
        builtin_ids = [app["id"] for app in BUILTIN_APPS]
        with self._connect() as conn:
            if not keep_custom:
                conn.execute("DELETE FROM apps WHERE is_builtin = 0")
            if builtin_ids:
                placeholders = ", ".join("?" for _ in builtin_ids)
                conn.execute(
                    f"DELETE FROM apps WHERE is_builtin = 1 AND id NOT IN ({placeholders})",
                    tuple(builtin_ids),
                )
            for app in BUILTIN_APPS:
                conn.execute(
                    """
                    INSERT INTO apps (
                        id, name, category, description, enabled, is_builtin,
                        required_bypass_json, forbidden_bypass_json, endpoints_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        category = excluded.category,
                        description = excluded.description,
                        enabled = excluded.enabled,
                        is_builtin = 1,
                        required_bypass_json = excluded.required_bypass_json,
                        forbidden_bypass_json = excluded.forbidden_bypass_json,
                        endpoints_json = excluded.endpoints_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        app["id"],
                        app["name"],
                        app["category"],
                        app["description"],
                        1 if app.get("enabled", True) else 0,
                        json.dumps(app.get("required_bypass", []), ensure_ascii=False),
                        json.dumps(app.get("forbidden_bypass", []), ensure_ascii=False),
                        json.dumps(app.get("endpoints", []), ensure_ascii=False),
                        now,
                    ),
                )
        return self.list_apps()

    def export_apps_bundle(self, include_builtin_states: bool = True) -> dict[str, Any]:
        """导出可分享的软件适配规则 JSON 包（不含任何本机路径或密钥）。"""
        apps = self.list_apps()
        custom = [
            {
                "id": a["id"],
                "name": a["name"],
                "category": a["category"],
                "description": a["description"],
                "enabled": a["enabled"],
                "required_bypass": a["required_bypass"],
                "forbidden_bypass": a["forbidden_bypass"],
                "endpoints": a["endpoints"],
            }
            for a in apps
            if not a["is_builtin"]
        ]
        builtin_enabled = {a["id"]: a["enabled"] for a in apps if a["is_builtin"]} if include_builtin_states else {}
        return {
            "schema": "netcompass-apps-v1",
            "exported_at": _utc_now(),
            "builtin_enabled": builtin_enabled,
            "custom_apps": custom,
        }

    def import_apps_bundle(self, bundle: dict[str, Any]) -> dict[str, Any]:
        """导入共享的软件规则包（全量前置校验 + 单事务提交，绝不覆盖内置结构）。"""
        if not isinstance(bundle, dict):
            raise ValueError("导入内容必须是 JSON 对象")
        custom_list = bundle.get("custom_apps") or []
        if not isinstance(custom_list, list):
            raise ValueError("custom_apps 必须是数组")
        if len(custom_list) > 50:
            raise ValueError("单次最多导入 50 条自定义规则")

        prepared_customs = [
            self._prepare_custom_app(item)
            for item in custom_list
            if isinstance(item, dict)
        ]

        builtin_states = bundle.get("builtin_enabled") or {}
        builtin_updates: list[tuple[str, bool]] = []
        if isinstance(builtin_states, dict):
            all_builtin = {a["id"] for a in self.list_apps() if a["is_builtin"]}
            for bid, state_val in builtin_states.items():
                sid = str(bid)
                if sid in all_builtin:
                    if isinstance(state_val, str):
                        flag = state_val.strip().lower() not in ("false", "0", "no", "off", "")
                    else:
                        flag = bool(state_val)
                    builtin_updates.append((sid, flag))

        now = _utc_now()
        with self._connect() as conn:
            existing_custom_ids = {
                str(r["id"])
                for r in conn.execute("SELECT id FROM apps WHERE is_builtin = 0").fetchall()
            }
            new_custom_ids = {raw_id for raw_id, *_ in prepared_customs if raw_id not in existing_custom_ids}
            if len(existing_custom_ids) + len(new_custom_ids) > 100:
                raise ValueError("导入后自定义软件总数将超过 100 项上限，请先精简或删除部分自定义软件")
            for raw_id, name, category, description, enabled, req, forb, endpoints in prepared_customs:
                ex_row = conn.execute("SELECT is_builtin FROM apps WHERE id = ?", (raw_id,)).fetchone()
                if ex_row is not None and int(ex_row["is_builtin"]) == 1:
                    raise ValueError(f"内置 App 不允许覆盖结构: {raw_id}")
                conn.execute(
                    """
                    INSERT INTO apps (
                        id, name, category, description, enabled, is_builtin,
                        required_bypass_json, forbidden_bypass_json, endpoints_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        category = excluded.category,
                        description = excluded.description,
                        enabled = excluded.enabled,
                        required_bypass_json = excluded.required_bypass_json,
                        forbidden_bypass_json = excluded.forbidden_bypass_json,
                        endpoints_json = excluded.endpoints_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        raw_id,
                        name,
                        category,
                        description,
                        1 if enabled else 0,
                        json.dumps(req, ensure_ascii=False),
                        json.dumps(forb, ensure_ascii=False),
                        json.dumps(endpoints, ensure_ascii=False),
                        now,
                    ),
                )
            for bid, flag in builtin_updates:
                conn.execute(
                    "UPDATE apps SET enabled = ?, updated_at = ? WHERE id = ? AND is_builtin = 1",
                    (1 if flag else 0, now, bid),
                )

        return {
            "ok": True,
            "imported_custom": len(prepared_customs),
            "updated_builtin": len(builtin_updates),
            "apps": self.list_apps(),
        }

    def bulk_set_enabled(self, enabled_ids: list[str]) -> list[dict[str, Any]]:
        """单事务批量切换所有软件的勾选启用状态（替代 N 次串行 toggle 写盘）。"""
        wanted = {str(x).strip() for x in enabled_ids if str(x).strip()}
        now = _utc_now()
        with self._connect() as conn:
            rows = conn.execute("SELECT id FROM apps").fetchall()
            for r in rows:
                aid = str(r["id"])
                conn.execute(
                    "UPDATE apps SET enabled = ?, updated_at = ? WHERE id = ?",
                    (1 if aid in wanted else 0, now, aid),
                )
        return self.list_apps()

    def set_endpoint_route(
        self,
        app_id: str,
        endpoint_id: str,
        target_route: str,
        host: str = "",
    ) -> dict[str, Any]:
        """更新单个端点的预期路由方向（direct / proxy），并同步该 App 的直连/禁止绕过域名清单。"""
        route = str(target_route or "").strip().lower()
        if route not in ("direct", "proxy"):
            raise ValueError(f"目标路线仅支持 direct 或 proxy，收到: {target_route}")
        aid = str(app_id or "").strip()
        eid = str(endpoint_id or "").strip()
        host_hint = str(host or "").strip().lower().rstrip(".")
        if not aid:
            raise ValueError("app_id 不能为空")

        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM apps WHERE id = ?", (aid,)).fetchone()
            if row is None:
                raise KeyError(f"未找到 App: {aid}")
            app_dict = self._row_to_dict(row)
            endpoints = [dict(ep) for ep in app_dict["endpoints"]]
            target_idx = -1
            for idx, ep in enumerate(endpoints):
                if eid and str(ep.get("id") or "").strip() == eid:
                    target_idx = idx
                    break
            if target_idx < 0 and host_hint:
                for idx, ep in enumerate(endpoints):
                    if str(ep.get("host") or "").strip().lower().rstrip(".") == host_hint:
                        target_idx = idx
                        break
            if target_idx < 0:
                raise KeyError(f"在 App [{aid}] 中未找到目标端点: {eid or host_hint}")

            ep = endpoints[target_idx]
            old_route = str(ep.get("expected_route") or "any").strip().lower()
            ep_host = str(ep.get("host") or "").strip().lower().rstrip(".")
            if not ep_host:
                parsed = urlparse(str(ep.get("url") or ""))
                ep_host = (parsed.hostname or "").strip().lower().rstrip(".")
            if not ep_host:
                raise ValueError("该端点缺少有效域名，无法切换分流路线")

            def _pat_covers_host(pattern: str, host_low: str) -> bool:
                pl = str(pattern or "").strip().lower()
                if not pl or pl == "<local>":
                    return False
                if pl == host_low:
                    return True
                if pl.startswith("*.") and (host_low == pl[2:] or host_low.endswith(pl[1:])):
                    return True
                return "*" in pl and fnmatch.fnmatch(host_low, pl)

            ep["expected_route"] = route
            req = list(app_dict["required_bypass"])
            forb = list(app_dict["forbidden_bypass"])

            if route == "proxy":
                # 移除精确命中及同 App 内覆盖该域名的通配符（防 *.bilibili.com 与 www.bilibili.com 乒乓回弹）
                req = [d for d in req if not _pat_covers_host(d, ep_host)]
                if not any(str(d).strip().lower() == ep_host for d in forb):
                    forb.append(ep_host)
            else:
                forb = [d for d in forb if str(d).strip().lower() != ep_host]
                if not any(str(d).strip().lower() == ep_host for d in req):
                    req.append(ep_host)

            conn.execute(
                """
                UPDATE apps
                SET required_bypass_json = ?,
                    forbidden_bypass_json = ?,
                    endpoints_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    json.dumps(req, ensure_ascii=False),
                    json.dumps(forb, ensure_ascii=False),
                    json.dumps(endpoints, ensure_ascii=False),
                    now,
                    aid,
                ),
            )

            # 同步清理其它 App 中与本次用户显式切换方向冲突的同域名规则/端点，彻底杜绝跨 App 自相矛盾死循环
            other_rows = conn.execute("SELECT * FROM apps WHERE id != ?", (aid,)).fetchall()
            for orow in other_rows:
                od = self._row_to_dict(orow)
                oreq = list(od["required_bypass"])
                oforb = list(od["forbidden_bypass"])
                oeps = [dict(x) for x in od["endpoints"]]
                o_changed = False
                if route == "proxy":
                    new_oreq = [d for d in oreq if str(d).strip().lower() != ep_host]
                    if len(new_oreq) != len(oreq):
                        oreq = new_oreq
                        o_changed = True
                else:
                    new_oforb = [d for d in oforb if str(d).strip().lower() != ep_host]
                    if len(new_oforb) != len(oforb):
                        oforb = new_oforb
                        o_changed = True
                for oep in oeps:
                    if str(oep.get("host") or "").strip().lower().rstrip(".") == ep_host and oep.get("expected_route") != route:
                        oep["expected_route"] = route
                        o_changed = True
                if o_changed:
                    conn.execute(
                        """
                        UPDATE apps
                        SET required_bypass_json = ?,
                            forbidden_bypass_json = ?,
                            endpoints_json = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            json.dumps(oreq, ensure_ascii=False),
                            json.dumps(oforb, ensure_ascii=False),
                            json.dumps(oeps, ensure_ascii=False),
                            now,
                            od["id"],
                        ),
                    )
            saved_row = conn.execute("SELECT * FROM apps WHERE id = ?", (aid,)).fetchone()
            if saved_row is None:
                raise RuntimeError(f"保存 App 路由更新失败: {aid}")
            return {
                "app": self._row_to_dict(saved_row),
                "endpoint": dict(ep),
                "host": ep_host,
                "old_route": old_route,
                "target_route": route,
            }

    def get_combined_rules(self, app_ids: Optional[list[str]] = None) -> dict[str, Any]:
        """合并选定（或全部已启用）App 的直连白名单、禁止绕过清单与探测端点（自动消除跨 App 规则冲突）。"""
        all_apps = self.list_apps()
        if app_ids is not None:
            wanted = set(app_ids)
            selected = [a for a in all_apps if a["id"] in wanted]
        else:
            selected = [a for a in all_apps if a["enabled"]]

        req: list[str] = []
        forb: list[str] = []
        endpoints: list[dict[str, Any]] = []
        seen_req: set[str] = set()
        seen_forb: set[str] = set()
        seen_ep_url: set[str] = set()

        for app in selected:
            for d in app["required_bypass"]:
                low = d.lower()
                if low not in seen_req:
                    seen_req.add(low)
                    req.append(d)
            for d in app["forbidden_bypass"]:
                low = d.lower()
                if low not in seen_forb:
                    seen_forb.add(low)
                    forb.append(d)
            for ep in app["endpoints"]:
                key = str(ep.get("url") or "").strip().lower()
                if key and key not in seen_ep_url:
                    seen_ep_url.add(key)
                    endpoints.append(
                        {
                            **ep,
                            "app_id": app["id"],
                            "category": app["name"],
                        }
                    )

        # 保证 required_bypass 与 forbidden_bypass 严格互斥，禁止同一域名同时出现在两端引发修复死循环
        if seen_forb:
            req = [d for d in req if d.lower() not in seen_forb]

        return {
            "selected_apps": [{"id": a["id"], "name": a["name"]} for a in selected],
            "required_bypass_domains": req,
            "forbidden_bypass_patterns": forb,
            "endpoints": endpoints,
        }

    def list_question_history(self, limit: int = 10) -> list[dict[str, Any]]:
        """按最近使用时间与频次返回用户规范化提问记忆列表。"""
        if self._memory_only:
            return []
        safe_limit = max(1, min(int(limit), 30))
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id, fingerprint, short_label, normalized_question, raw_sample, use_count, updated_at
                    FROM question_history
                    ORDER BY updated_at DESC, use_count DESC, id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        except sqlite3.DatabaseError:
            if self.read_only:
                return []
            raise
        return [
            {
                "id": int(r["id"]),
                "fingerprint": r["fingerprint"],
                "short_label": r["short_label"],
                "normalized_question": r["normalized_question"],
                "raw_sample": r["raw_sample"],
                "use_count": int(r["use_count"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def record_question_history(
        self,
        *,
        short_label: str,
        normalized_question: str,
        raw_question: str,
        fingerprint: str,
        max_items: int = 20,
    ) -> dict[str, Any]:
        """写入或合并一条用户提问记忆，自动按指纹去重累加次数并限制总条数。"""
        if not fingerprint or not normalized_question:
            raise ValueError("提问内容不能为空")
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO question_history (
                    fingerprint, short_label, normalized_question, raw_sample, use_count, updated_at
                ) VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    short_label = excluded.short_label,
                    normalized_question = excluded.normalized_question,
                    raw_sample = excluded.raw_sample,
                    use_count = question_history.use_count + 1,
                    updated_at = excluded.updated_at
                """,
                (fingerprint, short_label, normalized_question, raw_question, now),
            )
            conn.execute(
                """
                DELETE FROM question_history
                WHERE fingerprint != ?
                  AND id NOT IN (
                      SELECT id FROM question_history
                      ORDER BY updated_at DESC, use_count DESC, id DESC
                      LIMIT ?
                  )
                """,
                (fingerprint, max(5, int(max_items))),
            )
            row = conn.execute(
                "SELECT * FROM question_history WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
        if row is None:
            return {
                "id": 0,
                "fingerprint": fingerprint,
                "short_label": short_label,
                "normalized_question": normalized_question,
                "raw_sample": raw_question,
                "use_count": 1,
                "updated_at": now,
            }
        return {
            "id": int(row["id"]),
            "fingerprint": row["fingerprint"],
            "short_label": row["short_label"],
            "normalized_question": row["normalized_question"],
            "raw_sample": row["raw_sample"],
            "use_count": int(row["use_count"]),
            "updated_at": row["updated_at"],
        }

    def delete_question_history(self, entry_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM question_history WHERE id = ?", (int(entry_id),))
            return cur.rowcount > 0

    def clear_question_history(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM question_history")
            return int(cur.rowcount)
