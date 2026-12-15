"""多场景诊断配置包（profiles/*.json）结构、防冲突与 CLI 枚举测试（T01）。"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import urlparse

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from config import PROFILES_DIR, list_profiles, load_profile
from net_probe import match_proxy_override, split_proxy_override
from repair import merge_proxy_override

EXPECTED_PROFILE_IDS = {
    "generic_dev",
    "steam_pubg",
    "campus_edu",
    "ai_coding_ide",
    "overseas_gaming",
}


class TestScenarioProfiles(unittest.TestCase):
    def test_all_expected_profiles_discovered(self) -> None:
        items = list_profiles()
        ids = {item["id"] for item in items}
        self.assertTrue(EXPECTED_PROFILE_IDS.issubset(ids), f"缺失场景包: {EXPECTED_PROFILE_IDS - ids}")
        for item in items:
            self.assertTrue(item["name"].strip())
            self.assertTrue(item["description"].strip())

    def test_profile_schema_and_route_integrity(self) -> None:
        valid_routes = {"direct", "proxy", "any"}
        for pf in sorted(PROFILES_DIR.glob("*.json")):
            data = json.loads(pf.read_text(encoding="utf-8"))
            self.assertEqual(data["id"], pf.stem)
            loaded = load_profile(pf.stem)
            self.assertEqual(loaded["id"], pf.stem)

            req = [str(x).strip().lower() for x in loaded["required_bypass_domains"]]
            forb = [str(x).strip().lower() for x in loaded["forbidden_bypass_patterns"]]
            self.assertGreater(len(req), 0, f"{pf.name} 缺少直连白名单")
            self.assertEqual(set(req) & set(forb), set(), f"{pf.name} 直连与禁绕行规则直接冲突")

            ep_ids: set[str] = set()
            self.assertGreaterEqual(len(loaded["endpoints"]), 4, f"{pf.name} 探测端点过少")
            for ep in loaded["endpoints"]:
                self.assertNotIn(ep["id"], ep_ids, f"{pf.name} 端点 ID 重复: {ep['id']}")
                ep_ids.add(ep["id"])
                self.assertIn(ep["expected_route"], valid_routes)
                parsed = urlparse(ep["url"])
                self.assertIn(parsed.scheme, {"http", "https"})
                self.assertEqual(parsed.hostname, ep["host"])

    def test_merge_proxy_override_idempotent_for_every_profile(self) -> None:
        for pid in sorted(EXPECTED_PROFILE_IDS):
            prof = load_profile(pid)
            req = prof["required_bypass_domains"]
            forb = prof["forbidden_bypass_patterns"]
            dirty_start = ";".join(forb[:2] + ["localhost"])
            merged, added, removed = merge_proxy_override(dirty_start, req, forb)
            self.assertTrue(added or removed, f"{pid} 未触发预期修复")
            merged_tokens = split_proxy_override(merged)
            token_set = {t.strip().lower() for t in merged_tokens}
            for dom in req:
                covered = dom.lower() in token_set or ("*" not in dom and match_proxy_override(dom, merged_tokens)[0])
                self.assertTrue(covered, f"{pid} 合并后未覆盖必要直连项 {dom}")
            for bad in forb:
                self.assertNotIn(bad.lower(), token_set, f"{pid} 合并后仍残留禁绕行项 {bad}")
                if "*" not in bad:
                    self.assertFalse(match_proxy_override(bad, merged_tokens)[0], f"{pid} 合并后误绕过禁止域名 {bad}")
            for ep in prof["endpoints"]:
                bypassed = match_proxy_override(ep["host"], merged_tokens)[0]
                if ep["expected_route"] == "direct":
                    self.assertTrue(bypassed, f"{pid} 直连端点未被白名单覆盖: {ep['host']}")
                elif ep["expected_route"] == "proxy":
                    self.assertFalse(bypassed, f"{pid} 代理端点被白名单误绕过: {ep['host']}")

            merged2, added2, removed2 = merge_proxy_override(merged, req, forb)
            self.assertEqual(merged2, merged)
            self.assertEqual(added2, [])
            self.assertEqual(removed2, [])

    def test_unknown_profile_falls_back_cleanly(self) -> None:
        fallback = load_profile("nonexistent_profile_xyz_999")
        self.assertIn(fallback["id"], EXPECTED_PROFILE_IDS)

    def test_cli_list_profiles_outputs_all_scenarios(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", "-W", "error", str(IMPL_DIR / "app.py"), "--list-profiles"],
            cwd=str(IMPL_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"stderr={res.stderr}")
        for pid in EXPECTED_PROFILE_IDS:
            self.assertIn(pid, res.stdout)


if __name__ == "__main__":
    unittest.main()
