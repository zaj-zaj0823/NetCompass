/**
 * NetCompass · 网罗盘 — Clash / Mihomo 通用安全覆写插件 (v0.2.0)
 *
 * 兼容客户端：
 *   - Clash Verge Rev（订阅 → 全局扩展脚本 / Global Extend Script）
 *   - Clash Party / Mihomo Party（覆写 / Override → 新建 JS 脚本）
 *   - FlClash / Clash Nyanpasu（支持 main(config) 脚本覆写）
 *
 * 作用（不覆盖原订阅任何节点与策略组，不上传任何隐私）：
 *   1. 安全前置追加高频国内直连规则（防止国内网盘/B站/校园网/镜像源被代理绕路拖慢）
 *   2. 自动识别订阅里的主代理策略组名称（无需硬编码 PROXY），将常见易被误伤海外开发/游戏域名显式分流至代理
 *   3. 在 Fake-IP 模式下自动补全防假断网/防校园网打不开的关键 fake-ip-filter
 *
 * 配套本地动态版：运行 NetCompass 后直接填入 http://127.0.0.1:8766/providers/override.js 即可随规则库自动同步。
 */

function _pickPrimaryProxyGroup(config) {
  const groups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const exact = groups.find(g => g && String(g.name || "").toUpperCase() === "PROXY");
  if (exact) return exact.name;
  const selector = groups.find(
    g => g && String(g.type || "").toLowerCase() === "select" && String(g.name || "").toUpperCase() !== "GLOBAL"
  );
  return selector && selector.name ? selector.name : "PROXY";
}

function main(config, profileName) {
  if (!config || typeof config !== "object") return config;

  const proxyGroup = _pickPrimaryProxyGroup(config);
  const directRules = [
    "DOMAIN-SUFFIX,edu.cn,DIRECT",
    "DOMAIN-SUFFIX,bilibili.com,DIRECT",
    "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
    "DOMAIN-SUFFIX,qq.com,DIRECT",
    "DOMAIN-SUFFIX,weixin.qq.com,DIRECT",
    "DOMAIN-SUFFIX,taobao.com,DIRECT",
    "DOMAIN-SUFFIX,jd.com,DIRECT",
    "DOMAIN-SUFFIX,npmmirror.com,DIRECT",
    "DOMAIN,pypi.tuna.tsinghua.edu.cn,DIRECT",
  ];
  const proxyRules = [
    `DOMAIN,api.steampowered.com,${proxyGroup}`,
    `DOMAIN,store.steampowered.com,${proxyGroup}`,
    `DOMAIN,steamcommunity.com,${proxyGroup}`,
    `DOMAIN,github.com,${proxyGroup}`,
    `DOMAIN,api.github.com,${proxyGroup}`,
    `DOMAIN,api.openai.com,${proxyGroup}`,
    `DOMAIN,api.anthropic.com,${proxyGroup}`,
  ];

  const existing = Array.isArray(config.rules) ? config.rules : [];
  const existingSet = new Set(existing.map(x => String(x).trim()));
  const toPrepend = [...directRules, ...proxyRules].filter(r => !existingSet.has(r));
  config.rules = [...toPrepend, ...existing];

  config.dns = config.dns && typeof config.dns === "object" ? config.dns : {};
  if (String(config.dns["enhanced-mode"] || "").toLowerCase() === "fake-ip") {
    const curFilters = Array.isArray(config.dns["fake-ip-filter"]) ? config.dns["fake-ip-filter"] : [];
    const seen = new Set(curFilters.map(x => String(x).trim().toLowerCase()));
    const recommended = [
      "*.lan",
      "*.local",
      "localhost.ptlogin2.qq.com",
      "+.msftconnecttest.com",
      "+.msftncsi.com",
      "+.edu.cn",
      "time.*.com",
      "ntp.*.com",
      "+.stun.*.*",
      "+.stun.*.*.*",
    ];
    for (const item of recommended) {
      if (!seen.has(item.toLowerCase())) {
        curFilters.push(item);
        seen.add(item.toLowerCase());
      }
    }
    config.dns["fake-ip-filter"] = curFilters;
  }

  return config;
}
