"""高频 Windows 应用识别目录扩展与 .lnk/.exe 纯文件名匹配测试（T02）。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from urllib.parse import urlparse

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from app_catalog import APP_RECOGNITION_CATALOG, recognize_app_by_name, sanitize_dropped_filename
from config import list_profiles


class TestAppCatalogExtra(unittest.TestCase):
    def test_extra_catalog_not_leaked_into_profiles(self) -> None:
        extra_path = IMPL_DIR / "catalog" / "app_catalog_extra.json"
        self.assertTrue(extra_path.is_file(), "缺少外置扩展目录 app_catalog_extra.json")
        payload = json.loads(extra_path.read_text(encoding="utf-8"))
        self.assertIn("extra_apps", payload)
        profile_ids = {p["id"] for p in list_profiles()}
        self.assertNotIn("app_catalog_extra", profile_ids)

    def test_catalog_integrity_and_no_route_conflicts(self) -> None:
        seen_ids: set[str] = set()
        valid_routes = {"direct", "proxy", "any"}
        for item in APP_RECOGNITION_CATALOG:
            cid = item["catalog_id"]
            self.assertNotIn(cid, seen_ids, f"重复的 catalog_id: {cid}")
            seen_ids.add(cid)
            self.assertTrue(item["aliases"], f"{cid} 缺少 aliases")
            self.assertTrue(item["endpoints"], f"{cid} 缺少 endpoints")
            req = {x.strip().lower() for x in item.get("required_bypass", [])}
            forb = {x.strip().lower() for x in item.get("forbidden_bypass", [])}
            self.assertEqual(req & forb, set(), f"{cid} 存在直连与禁绕行规则冲突")
            for ep in item["endpoints"]:
                self.assertIn(ep["expected_route"], valid_routes)
                parsed = urlparse(ep["url"])
                self.assertIn(parsed.scheme, {"http", "https"})
                self.assertTrue(parsed.hostname)

    def test_windows_lnk_and_exe_matching_coverage(self) -> None:
        cases = [
            (r"C:\Users\alice\Desktop\XboxApp.exe", "xbox_msstore"),
            ("WinStore.App.exe", "xbox_msstore"),
            ("Microsoft Store - 快捷方式.lnk", "xbox_msstore"),
            ("RiotClientServices.exe", "riot"),
            ("VALORANT.lnk", "riot"),
            ("LeagueClient.exe", "riot"),
            ("LoL - 快捷方式.lnk", "riot"),
            ("无畏契约.lnk", "riot"),
            ("EADesktop.exe", "ea_app"),
            ("EA app - Shortcut.lnk", "ea_app"),
            ("Origin.exe", "ea_app"),
            ("UbisoftConnect.exe", "ubisoft_connect"),
            ("Battle.net Launcher.lnk", "battlenet"),
            ("idea64.exe", "jetbrains"),
            ("pycharm64.exe", "jetbrains"),
            ("JetBrains Toolbox.lnk", "jetbrains"),
            ("Code - Insiders.exe", "vscode"),
            ("Cursor - 快捷方式 (2).lnk", "cursor"),
            ("Windsurf.exe", "windsurf"),
            ("Docker Desktop.exe", "docker"),
            ("DockerHub.lnk", "docker"),
            ("wsl.exe", "wsl2"),
            ("Ubuntu.lnk", "wsl2"),
            ("Telegram.exe", "telegram"),
            ("Notion.exe", "notion"),
            ("Figma.exe", "figma"),
            ("huggingface-cli.exe", "lmstudio_hf"),
            ("uv.exe", "python_pip"),
            ("pnpm.exe", "nodejs_npm"),
            ("cargo.exe", "rust_cargo"),
            ("go.exe", "golang_goproxy"),
            ("mvn.cmd", "maven_central"),
        ]
        for raw_name, expected_id in cases:
            with self.subTest(raw_name=raw_name):
                res = recognize_app_by_name(raw_name)
                self.assertTrue(res["matched"], f"未能识别: {raw_name}")
                self.assertEqual(res["matches"][0]["catalog_id"], expected_id)
                self.assertNotIn("alice", res["query"].lower())

    def test_short_alias_false_positive_guards(self) -> None:
        for unknown in (
            "Logitech G HUB.lnk",
            "MaxApp.exe",
            "DjangoApp.exe",
            "GreatApp.exe",
            "GotoMeeting.exe",
        ):
            with self.subTest(unknown=unknown):
                res = recognize_app_by_name(unknown)
                self.assertFalse(res["matched"], f"误匹配未知软件: {unknown} -> {res['matches']}")
        self.assertEqual(sanitize_dropped_filename(r"C:\Temp\Xbox - 快捷方式 (3).lnk"), "Xbox")


if __name__ == "__main__":
    unittest.main()
