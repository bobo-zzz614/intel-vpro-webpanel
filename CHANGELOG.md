# 更新日志

本项目的所有重要变更都会记录在此文件中。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [2.0.0] - 2026-12-25

首个开源版本。

### 新增

- **两页式登录**：独立的登录页 `web/login.html` 与系统主页 `web/index.html`；会话过期时接口返回 401 并自动回到登录页。
- **TLS + HTTP Digest 登录验证**：服务端直接连接 AMT 的 16993（TLS）端口，通过 WS-Management（SOAP 1.2 + HTTP Digest）校验 AMT 凭证。
- **记住密码**：`vpro_sid` 会话 Cookie（HttpOnly，12 小时）与 `vpro_remember` 加密 Cookie（HttpOnly、AES-256-GCM、30 天）；自动登录时由服务端向 AMT 复核凭证。
- **真实远程桌面（KVM）**：实现 AMT Redirection 协议（`0x10 KVMR` 握手 + 私有 Digest）与 RFB 透传，支持 RGB332 画面解码、分辨率自适应、鼠标/滚轮/键盘、`Ctrl+Alt+Del`、全屏与断线提示。
- **全中文管理面板**：系统状态、电源操作、远程桌面、串口重定向、光驱重定向、事件日志、审核日志、网络设置、硬件信息、唤醒闹钟、用户账户、安全设置、协议调试。
- **中文详细事件日志**：将 21 字节 AMT 原始事件记录解码为中文说明，支持按级别筛选，并可展开传感器类型、事件偏移、事件数据、原始 Base64 等原始字段。
- **局域网 AMT 主机扫描**：支持 16992（明文）与 16993（TLS）探测，TLS 端口先完成真实握手并校验服务端标识。
- **Docker 部署**：提供 `Dockerfile`、`docker-compose.yml` 与 `.dockerignore`，基于 `node:22-alpine`，以非 root 用户运行并内置健康检查。
- **开源仓库模板**：MIT 许可证、贡献指南、安全策略、行为准则、Issue/PR 模板、CI 工作流和 Dependabot 配置。

### 变更

- 远程桌面键盘捕获的释放快捷键由 `Esc` 改为 `Alt+Esc`；释放组合键不会发送给远端主机，普通 `Esc` 仍正常发送。
- 固件启动进度事件在界面中按“信息”展示，原始严重级别保留在技术详情中。

### 安全

- 所有 `/api/wsman` 与 `/ws/kvm` 请求强制使用服务端会话中的主机与凭证，忽略浏览器提交的 host/username/password。
- 会话密钥与“记住密码”加密密钥保存在数据卷 `data/secret.key` 或 `SESSION_SECRET` 环境变量中，不进入代码仓库。
- 登录失败按来源 IP 限速，降低反复尝试触发 AMT 账户锁定的风险。