# 安全策略

## 支持的版本

| 版本 | 是否支持安全更新 |
| --- | --- |
| 2.1.x | 是 |
| 2.0.x | 否（建议升级到 2.1.x） |
| < 2.0 | 否 |

## 报告漏洞

请不要通过公开 Issue 报告安全漏洞，也不要在 Issue、截图或日志中粘贴以下内容：

- 面板管理员或只读用户用户名、密码、`auth.json`、`login-audit.json`
- AMT 管理员用户名、密码、TLS 证书私钥
- `SESSION_SECRET`、`data/secret.key` 或 `vpro_panel_remember`、`vpro_amt_remember` Cookie 内容
- 未脱敏的公网地址、内网拓扑、真实主机序列号等敏感信息

请使用 GitHub 私密漏洞报告功能提交：

<https://github.com/bobo-zzz614/intel-vpro-webpanel/security/advisories/new>

报告中建议包含：

1. 受影响的版本或提交号、部署方式（Node.js 直接运行 / Docker / 反向代理）
2. 漏洞类型与影响范围（例如未授权访问、凭证泄露、命令执行、SSRF 等）
3. 最小可复现步骤或概念验证（PoC），请使用测试环境与测试凭证
4. 建议的修复方向（如有）

我们会在收到报告后尽快确认（通常在 72 小时内），并在修复发布后于安全公告中致谢（如报告者愿意）。

## 安全使用建议

本项目用于管理具备 Intel AMT / vPro 能力的主机。AMT 拥有带外电源控制、远程桌面、重定向等高级权限，请务必：

- **仅在受信任的内网或 VPN 后使用**。面板默认通过 HTTP 8080 提供服务，不应直接暴露到公网。
- 如需公网或跨网络访问，请在 HTTPS 反向代理（如 Nginx、Caddy、Lucky 等）之后部署，并启用强认证、访问控制与 WebSocket 升级支持（`/ws/kvm`）。
- 为 AMT 设置高强度独立密码，不要复用系统或 NAS 密码；怀疑泄露时立即修改。
- 首次部署后立即修改默认面板管理员密码（默认 `admin` / `admin123`，或在首次启动前设置 `PANEL_ADMIN_PASSWORD`），并检查 `data/` 目录权限，不要将 `secret.key`、`auth.json`、`login-audit.json`、`.env`、数据卷或含敏感信息的日志提交到版本库。
- 登录管理中的“错误验证设置”建议保持开启；发现异常登录记录后，可通过“登录管理”停用对应面板账户或重置密码使其旧会话失效。
- 勾选“记住登录状态”或“记住博锐主机登录信息”后，浏览器会保存加密后的 `vpro_panel_remember` / `vpro_amt_remember` Cookie；在共享设备上使用后请点击“退出登录”清除。
- 仅管理你拥有或已获得明确授权的设备。未经授权访问他人 AMT 主机可能违反法律法规。