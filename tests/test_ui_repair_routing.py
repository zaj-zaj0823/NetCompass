"""Web UI 修复引导全根因对齐、多客户端补丁入口与报错跳转回归单测。"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

IMPL_DIR = Path(__file__).resolve().parents[1]
if str(IMPL_DIR) not in sys.path:
    sys.path.insert(0, str(IMPL_DIR))

from causal_engine import ROOT_CAUSE_PRIORITY  # noqa: E402
from error_kb import match_error_text  # noqa: E402


class TestUiRepairRouting(unittest.TestCase):
    def test_index_html_exposes_all_patch_clients_and_formats(self) -> None:
        html = (IMPL_DIR / "static" / "index.html").read_text(encoding="utf-8")
        clients = set(re.findall(r'data-act="select-patch-client"\s+data-arg="([^"]+)"', html))
        formats = set(re.findall(r'data-act="select-patch-fmt"\s+data-arg="([^"]+)"', html))
        self.assertEqual(
            clients,
            {
                "clash_verge", "mihomo_party", "flclash", "v2rayn", "nekobox",
                "hiddify", "gui_for_singbox", "karing", "shadowsocks_windows", "other",
            },
        )
        self.assertEqual(
            formats,
            {"clash_prepend", "clash_js", "clash", "singbox", "karing_json", "v2rayn", "ss_user_rule", "bypass"},
        )

    def test_all_32_root_causes_and_aliases_route_in_repair_mjs(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node not installed")
        html = (IMPL_DIR / "static" / "index.html").read_text(encoding="utf-8")
        html_ids = sorted(set(re.findall(r'id="([^"]+)"', html)))
        root_codes = [row[0] for row in ROOT_CAUSE_PRIORITY]
        fix_actions = sorted({row[2] for row in ROOT_CAUSE_PRIORITY if row[2]})
        rep_uri = (IMPL_DIR / "static" / "js" / "repair.mjs").as_uri()
        st_uri = (IMPL_DIR / "static" / "js" / "state.mjs").as_uri()
        ai_uri = (IMPL_DIR / "static" / "js" / "ai.mjs").as_uri()
        sym_ai_ide = match_error_text("Cursor 插件连不上超时")

        script = f"""
const elems = {{}};
const makeEl = id => (elems[id] = elems[id] || {{
  id, innerHTML: "", textContent: "", value: "", style: {{}}, dataset: {{}},
  classList: {{ toggle: () => {{}}, add: () => {{}}, remove: () => {{}} }},
  querySelectorAll: () => [], insertAdjacentElement: () => {{}}, scrollIntoView: () => {{}},
}});
globalThis.document = {{
  documentElement: {{ dataset: {{}} }},
  getElementById: id => makeEl(id),
  querySelector: sel => (sel === 'meta[name="wnd-csrf"]' ? {{ getAttribute: () => "tok" }} : null),
  querySelectorAll: () => [],
  addEventListener: () => {{}},
}};
globalThis.window = {{ location: {{ search: "" }}, addEventListener: () => {{}} }};
globalThis.sessionStorage = {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }};
globalThis.localStorage = globalThis.sessionStorage;
globalThis.getComputedStyle = () => ({{ getPropertyValue: () => "" }});
let nextPayload = {json.dumps(sym_ai_ide, ensure_ascii=False)};
globalThis.fetch = async () => ({{ ok: true, status: 200, json: async () => nextPayload, text: async () => JSON.stringify(nextPayload) }});

const st = await import({json.dumps(st_uri)});
const rep = await import({json.dumps(rep_uri)});
const ai = await import({json.dumps(ai_uri)});
const htmlIds = new Set({json.dumps(html_ids)});
const codes = {json.dumps(root_codes)};
const fixActions = {json.dumps(fix_actions)};

for (const code of codes) {{
  const dWithOtherFix = {{
    auto_fixes: code === "MISSING_BYPASS" ? [{{ id: "sync_override", title: "sync" }}] : [{{ id: "disable_wpad", title: "wpad" }}],
    issues: [{{ code, title: code }}],
    clients: {{ discovered_proxy_ports: [{{ address: "127.0.0.1:7890", port: 7890, hint: "Mihomo" }}] }},
  }};
  const g1 = rep.resolveRecommendedRepairTarget(dWithOtherFix, code);
  if (!g1 || !g1.cardId || !g1.btnSelector) throw new Error("Missing target for explicit " + code);
  if (!htmlIds.has(g1.cardId) && g1.cardId !== "clientDriftCard") throw new Error("Unknown cardId " + g1.cardId + " for " + code);
  if (code !== "WPAD_AUTO_DETECT_ON" && code !== "MISSING_BYPASS" && g1.cardId === "repairChecklistCard"
      && !["ORPHAN_PROXY", "EMPTY_PROXY_SERVER", "ORPHAN_PAC", "DANGEROUS_BYPASS", "DEAD_ENV_PROXY", "CA_ENV_CONFLICT", "DEAD_DEV_TOOL_PROXY"].includes(code)) {{
    throw new Error("Non-autofix root cause hijacked by repairChecklistCard: " + code);
  }}

  const dNoFixes = {{
    auto_fixes: [],
    issues: [{{ code, title: code }}],
    causal: {{ has_root_cause: true, root_cause: {{ code, title: code }} }},
    clients: {{ discovered_proxy_ports: [{{ address: "127.0.0.1:7890", port: 7890, hint: "Mihomo" }}] }},
  }};
  const g2 = rep.resolveRecommendedRepairTarget(dNoFixes, "");
  if (!g2 || !g2.cardId || !g2.btnSelector || (!htmlIds.has(g2.cardId) && g2.cardId !== "clientDriftCard")) {{
    throw new Error("Empty preferredCode fallback invalid for " + code + ": " + JSON.stringify(g2));
  }}
  if (g1.cardId !== "repairChecklistCard" && g2.cardId !== g1.cardId) {{
    throw new Error("Empty preferredCode fallback mismatch for " + code + ": " + JSON.stringify({{ g1, g2 }}));
  }}
}}

for (const act of fixActions) {{
  const d = {{
    auto_fixes: [{{ id: "disable_wpad", title: "wpad" }}],
    issues: [{{ code: "WPAD_AUTO_DETECT_ON" }}],
    clients: {{ discovered_proxy_ports: [{{ address: "127.0.0.1:7890", port: 7890, hint: "Mihomo" }}] }},
  }};
  const g = rep.resolveRecommendedRepairTarget(d, act);
  if (!g || !g.cardId) throw new Error("Missing target for fix_action " + act);
}}

const detCases = [
  [["Clash Party.exe"], [], "mihomo_party"],
  [["clash-nyanpasu.exe"], [], "clash_verge"],
  [["Hiddify.exe"], [], "hiddify"],
  [["GUI.for.SingBox.exe"], [], "gui_for_singbox"],
  [["Karing.exe"], [], "karing"],
  [["Shadowsocks.exe"], [], "shadowsocks_windows"],
];
for (const [procs, cfgs, expectedKey] of detCases) {{
  const det = rep.detectClientKeyFromReport({{ clients: {{ active_processes: procs, detected_configs: cfgs }} }});
  if (det.key !== expectedKey) throw new Error("detectClientKeyFromReport mismatch: " + JSON.stringify({{ procs, expectedKey, got: det }}));
}}

st.state.snippets = {{
  karing_json: '{{"rules":[]}}',
  ss_user_rule_text: '@@||example.cn',
  shell_ide_templates: {{ templates: {{ vscode: {{ target: "settings.json", snippet: '{{}}' }} }} }},
}};
rep.selectPatchClient("karing", {{ autoSwitchFormat: true, userPicked: true }});
if (st.state.patchFormat !== "karing_json" || !elems.clashYamlBox.textContent.includes("rules")) {{
  throw new Error("selectPatchClient(karing) failed");
}}
rep.selectPatchClient("shadowsocks_windows", {{ autoSwitchFormat: true, userPicked: true }});
if (st.state.patchFormat !== "ss_user_rule" || !elems.clashYamlBox.textContent.includes("example.cn")) {{
  throw new Error("selectPatchClient(shadowsocks_windows) failed");
}}

makeEl("errMatcherInput").value = "Cursor 插件连不上超时";
await ai.runErrorMatch();
if (!elems.errMatcherResult.innerHTML.includes('data-act="go-repair" data-arg="snippets:vscode"')) {{
  throw new Error("sym_ai_ide did not route to snippets:vscode: " + elems.errMatcherResult.innerHTML);
}}
rep.goToRecommendedRepair("snippets:vscode");
if (st.state.cliShellMode !== "vscode") throw new Error("snippets:vscode did not switch shell tab to vscode");

console.log("OK");
"""
        proc = subprocess.run(["node", "--input-type=module"], input=script, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
