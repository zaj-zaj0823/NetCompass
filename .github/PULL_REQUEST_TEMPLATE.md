## 改动说明
- 简要描述此 PR 解决的问题或新增的 App / 客户端适配规则：

## 合规与自检清单
- [ ] 修改范围符合 NetCompass 防臃肿边界（不捆绑代理内核、不提权修改 `HKLM`、不内置 API Key）
- [ ] 已运行 `python -W error -m unittest discover -s tests -v` 并全部通过
- [ ] 如修改了前端 JS，已运行 `node --check static/bg.js` 与 `node --check static/app.js`
- [ ] 新增适配网址已确认使用标准 `https://` / `http://`，且无个人路径或凭据硬编码
