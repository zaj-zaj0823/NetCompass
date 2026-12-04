# Contributing to NetCompass

欢迎一起完善各类开发工具、海外服务与常用软件的分流适配规则！

## 方式一：导出/分享 JSON 规则包（最快，无需写代码）

1. 在 Web 控制台第 2 页「软件与规则管理」添加并验证好你的自定义软件测试规则。
2. 点击「导出规则 JSON」下载 `netcompass-apps-*.json`，也可通过「导入规则 JSON」测试他人分享的规则包。

## 方式二：向仓库提交通用配置模板（`profiles/`）

1. 在 `profiles/` 目录下参考 `profiles/generic_dev.json` 或 `profiles/steam_pubg.json` 新建 `<app_name>.json`：
   - `id`: 唯一英文标识（如 `valorant_hk`）
   - `name`: 展示名称
   - `required_bypass_domains`: 建议直连的国内/登录/CDN 域名列表
   - `forbidden_bypass_patterns`: 禁止整段加入直连绕过的海外核心域名列表
   - `endpoints`: 探测端点列表（`expected_route` 可设为 `direct` / `proxy` / `any`）
2. 本地运行完整单元测试确保格式、严格 CSP、隐私脱敏与核心逻辑全部通过：
   ```powershell
   python -W error -m unittest discover -s tests -v
   ```
3. 提交 Pull Request 前，请确保 `data/` 与 `backups/` 目录未包含个人本机日志与测试残留，并简要说明你在实测环境中验证的端到端表现。
