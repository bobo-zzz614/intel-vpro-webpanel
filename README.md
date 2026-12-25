<p align="center">
  <img src="assets/logo.png" alt="vPro Web Panel Logo" width="160" />
</p>

<h1 align="center">vPro Web Panel</h1>

<p align="center"><strong>英特尔博锐（Intel vPro / AMT）全中文网页管理台</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/Node.js-%3E%3D18-339933?logo=node.js&logoColor=white" alt="Node.js >= 18" /></a>
  <a href="docker-compose.yml"><img src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white" alt="Docker Compose" /></a>
  <a href="https://github.com/bobo-zzz614/intel-vpro-webpanel/actions/workflows/ci.yml"><img src="https://github.com/bobo-zzz614/intel-vpro-webpanel/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
</p>

零依赖 Node.js 后端 + 全中文前端，界面布局与协议对齐 **MeshCommander** 客户端：后端用标准 WS-Management（SOAP 1.2 + HTTP Digest）管理 AMT 主机，远程桌面（KVM）走 AMT 重定向私有协议 + RFB，可在浏览器里看到主机真实实时画面并用键盘、鼠标操作。

> 本项目与 Intel 公司及 MeshCommander 项目没有隶属、合作或背书关系，仅兼容相关协议；Intel、Intel vPro、Intel AMT 是其各自权利人的商标。请仅管理你拥有或已获授权的设备。

## 功能特性

- **两页式登录**：先进入登录页，验证通过后跳转系统主页；会话失效接口返回 401 时自动回到登录页
- **TLS + 摘要认证**：登录时由服务端直连 AMT 的 16993（TLS）+ HTTP Digest 校验用户名密码，与 MeshCommander 客户端一致；密码明文不写入浏览器
- **记住密码**：勾选后服务端签发 `vpro_remember`（HttpOnly、AES-256-GCM 加密、30 天）与 `vpro_sid`（HttpOnly、会话 12 小时）；下次打开时由服务端解密并向 AMT 复核凭证后自动登录，复核失败（401）自动清除
- **真实远程桌面（KVM）**：TLS 16995 上的 AMT Redirection 协议（0x10 `KVMR` 握手 + 私有 Digest）+ RFB 透传，支持 RGB332 画面解码、分辨率自适应、鼠标/滚轮/键盘、`Ctrl+Alt+Del`、全屏、键盘捕获（`Alt+Esc` 释放）、断线重连提示
- **全中文界面**：系统状态、电源操作、远程桌面、串口重定向、光驱重定向、事件日志（中文详细日志，可按级别筛选并展开原始字段）、审核日志、网络设置、硬件信息、唤醒闹钟、用户账户、安全设置、协议调试（原始报文保留英文标识便于对照协议）
- **只读安全**：所有面板均为查询/展示，不提供会误改主机配置的写操作（电源与远程桌面按键除外，均需手动触发）
- **局域网 AMT 主机扫描**：支持 16992（明文）与 16993（TLS）探测，TLS 端口先完成真实握手并校验服务端标识
- **零第三方依赖**：仅使用 Node.js 内置模块，无需 `npm install`

## 架构

```mermaid
flowchart LR
    subgraph Browser["浏览器（全中文界面）"]
        Login["登录页 login.html<br/>TLS + 摘要认证 / 记住密码"]
        Panel["管理台 index.html<br/>13 个中文面板"]
        RFB["RFB / KVM 客户端<br/>RGB332 画面 + 键鼠"]
    end

    subgraph Server["vPro Web Panel（Node.js，零依赖）"]
        HTTP["server.js<br/>登录 / 会话 / 静态资源<br/>WS-Management 代理 / 扫描"]
        KVM["kvm.js<br/>WebSocket ⇄ AMT 重定向桥"]
        Data[("数据卷 data/<br/>secret.key")]
    end

    subgraph AMT["受管主机（Intel AMT / vPro）"]
        WSM["WS-Management<br/>TLS 16993 · HTTP Digest"]
        Redir["AMT Redirection<br/>TLS 16995 · 私有 Digest"]
    end

    Browser -->|HTTP/HTTPS| HTTP
    Browser -->|WebSocket /ws/kvm| KVM
    HTTP -->|SOAP 1.2| WSM
    KVM -->|KVMR + RFB 透传| Redir
    HTTP --- Data
```

## 目录结构

```text
├── assets/
│   └── logo.png              项目 Logo（512×512 透明底 PNG）
├── server.js                 HTTP 服务、登录/会话/Cookie、WSMAN 代理、KVM WebSocket 升级入口
├── kvm.js                    零依赖 WebSocket 服务端 + AMT 重定向协议握手 + RFB 透传
├── web/
│   ├── login.html            登录页（TLS/摘要认证、记住密码、局域网扫描）
│   └── index.html            系统主页（全部中文面板 + 真实 RFB/KVM 客户端）
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .env.example              环境变量示例
├── package.json
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
├── LICENSE
└── .github/                  工作流、Issue 模板、PR 模板、Dependabot
```

## 快速开始

要求 Node.js >= 18（已在 Node 22 验证）。项目没有第三方依赖，无需 `npm install`。

### 方式一：Docker Compose（推荐）

```bash
git clone https://github.com/bobo-zzz614/intel-vpro-webpanel.git
cd intel-vpro-webpanel
docker compose up -d --build
docker ps --filter name=vpro-web-panel
curl -s http://127.0.0.1:8080/api/health
```

浏览器打开 <http://localhost:8080>。

### 方式二：Node.js 直接运行

```bash
git clone https://github.com/bobo-zzz614/intel-vpro-webpanel.git
cd intel-vpro-webpanel
node server.js
```

Windows PowerShell 可指定环境变量：

```powershell
$env:PORT='8080'; $env:DATA_DIR='./data'; node server.js
```

### 登录

启动后浏览器打开 <http://localhost:8080>，进入登录页填写：

| 项目 | 说明 |
| --- | --- |
| 主机地址 | AMT 主机的 IP 或主机名，例如 `192.168.1.100` |
| 管理端口 | 默认 `16993`（加密）；关闭加密连接时为 `16992` |
| 加密连接（TLS） | 默认勾选。AMT 出厂自签证书会直接放行（与 MeshCommander 一致） |
| 用户名 / 密码 | AMT 管理账户（在 MEBx / AMT Web 中设置） |
| 记住密码 | 勾选后 30 天内可自动登录 |

登录页还提供“扫描局域网设备”，默认扫描 `192.168.2.0/24`，可在弹窗中修改网段。

## 配置项

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `8080` | 面板监听端口 |
| `HOST` | `0.0.0.0` | 面板监听地址；放在本机反向代理后时可设为 `127.0.0.1` |
| `DATA_DIR` | `./data`（容器内 `/app/data`） | 持久化 `secret.key` 的目录 |
| `WSMAN_TIMEOUT` | `15000` | WS-Management 请求超时（毫秒） |
| `SESSION_SECRET` | 自动生成 | 可选，自定义会话密钥（至少 32 位随机字符串） |
| `TZ` | `Asia/Shanghai` | 容器时区 |

更多示例见 [`.env.example`](.env.example)。

## Docker 部署说明

- 镜像基于 `node:22-alpine`，以非 root 用户 `node` 运行，内置 `HEALTHCHECK`（`GET /api/health`）。
- 默认映射端口 `8080:8080`，数据卷 `vpro-data` 挂载到 `/app/data`，保存 `secret.key`（会话与“记住密码”加密密钥）；容器重建后已保存的记住密码仍然有效。
- 面板后端需要访问局域网内 AMT 主机的 TCP `16993`（管理）与 `16995`（远程桌面）；`bridge` 网络默认即可出站访问局域网，无需 `host` 模式。
- 如 AMT 主机与面板不在同一网段，请确认容器所在主机到 AMT 的路由可达。
- 如需放在反向代理后，请确保代理支持 WebSocket 升级（路径 `/ws/kvm`）并适当调大读取超时。若反向代理与面板运行在同一台主机上，遇到访问本机 LAN IP 超时，可将上游改为 `http://127.0.0.1:8080/`。

## 界面与使用说明

### 远程桌面（KVM）

- 进入“远程桌面”后自动建立连接；同一 AMT 主机同时只允许一个 KVM 会话，如已被 MeshCommander 占用请先断开。
- 单击画面即可捕获键盘和鼠标（画面外框变蓝、工具栏显示“键盘已捕获 · 按 Alt+Esc 释放”）。
- 按 `Alt+Esc` 仅释放本地键盘捕获，不向远端主机发送按键；单独按 `Esc` 仍会正常发送给受管主机。部分 Windows 环境中 `Alt+Esc` 也可能切换窗口，这是系统快捷键行为。
- `Ctrl+Alt+Del` 按钮以按下-释放序列发送；在固件设置界面发送会重启主机，请确认后再点击。

### 中文详细事件日志

- 事件日志读取 AMT 原始事件记录后，将 21 字节记录解码为中文卡片：级别、时间、来源、事件分类和详细说明。
- 支持按“全部 / 错误 / 警告 / 提示与信息”筛选；点击“查看技术详情（原始字段）”可展开传感器类型、事件类型、事件偏移、严重级别代码、传感器编号、实体/实例、事件数据十六进制和原始 Base64 记录。
- 固件启动进度事件按“信息”展示，原始严重级别仍保留在技术详情中。

## 登录与会话安全说明

1. 浏览器提交登录表单 → 服务端 `POST /api/login` 用 **TLS + HTTP Digest** 向 AMT 发起 `AMT_GeneralSettings` 查询验证凭证。
2. 验证通过后签发两个 `HttpOnly; SameSite=Lax` Cookie：`vpro_sid`（12 小时）与 `vpro_remember`（30 天，仅在勾选“记住密码”时）。`vpro_remember` 内容为 AES-256-GCM 加密的 `{主机,端口,TLS,用户名,密码,过期时间}`，JavaScript 不可读取。
3. 再次访问时登录页调用 `GET /api/session`：会话 Cookie 有效直接放行；否则解密记住密码 Cookie 并再次向 AMT 复核，通过后自动建立会话并顺延 30 天。只有 AMT 明确返回 401（账号密码错误/锁定）才清除记住密码；网络暂时不可达时保留，稍后重试即可。
4. 所有 `/api/wsman` 与 `/ws/kvm` 请求都强制使用服务端会话中的主机与凭证，忽略浏览器传来的 host/username/password。
5. 登录失败按来源 IP 限速（5 分钟内 8 次），避免反复试错触发 AMT 账户临时锁定。

## 远程桌面（KVM）实现说明

与 MeshCommander 相同的协议链路，已兼容验证 AMT 16.1（固件 16.1.30.2255）：

1. 浏览器 WebSocket 连接 `/ws/kvm` → 服务端连 AMT `16995`（TLS；明文 `16994` 已关闭时回退失败会给出中文提示）。
2. AMT Redirection 私有协议：`0x10 "KVMR"` → `0x11` → Digest 认证 → `0x40/0x41` 进入 raw 模式，随后透传 RFB。
3. RFB 协商：回应 `RFB 003.008`；安全类型选无认证（AMT 已在私有协议层认证）；发送 `SetPixelFormat` 切到 8bpp RGB332；`SetEncodings` 仅声明 `Raw(0)` 与 `DesktopSize(-223)`；`ServerInit` 后发送 `KvmExtCmd` 初始化指令。
4. 首个 `FramebufferUpdateRequest` 先收到仅含 `DesktopSize` 的帧，应用新分辨率后重发一次全量请求，之后按增量帧循环渲染；RGB332 经查找表转 RGBA 写入 Canvas。
5. 键盘使用 X11 keysym；鼠标移动/左右中键/滚轮按 RFB PointerEvent 发送；`Ctrl+Alt+Del` 用按下-释放序列发送。

**注意**：

- 同一 AMT 主机同时只允许一个 KVM 会话。若提示“通道被占用”，请先断开 MeshCommander 或其他浏览器标签页里的远程桌面。
- 首次建立画面需要传输全量分块，速度取决于主机分辨率（例如 4096×2160 约 9 MB，通常数秒）；之后只传变化区域。
- 如果主机处于固件设置界面或 DOS 文本界面，画面分辨率会是 800×600 等低分辨率，这是主机当前显示模式，不是面板异常。
- 在固件设置界面发送 `Ctrl+Alt+Del` 会重启主机，属主机固件行为，请确认后再点击。

## 常见问题

| 现象 | 处理 |
| --- | --- |
| 登录提示连接超时 / 无法连接 | 确认面板所在主机到 AMT 的 TCP 16993 可达；确认主机地址与端口正确、TLS 开关与端口匹配（16993 加密 / 16992 明文） |
| 登录提示认证失败 / 账户被临时锁定 | 核对 AMT 用户名密码；连续失败会触发固件临时锁定，等待数分钟后重试 |
| 局域网扫描不到主机 | 新固件 AMT 可能只开放 TLS 16993，请确认扫描网段正确且面板与 AMT 路由互通；扫描结果会同时探测 16992 与 16993 |
| 远程桌面提示通道被占用 | 先关闭 MeshCommander 或其他已打开的 KVM 会话，稍等几秒再点“启动远程桌面” |
| 远程桌面连接被拒绝 | 在 AMT 固件（MEBx / Web 配置）中确认已启用“远程桌面重定向”（KVM）并允许 TLS 16995 |
| 记住密码后仍要求登录 | 可能 AMT 密码已修改或账户被锁定（401 会清除记住密码）；重新登录并勾选记住密码即可 |
| 反向代理后无法访问或 KVM 断开 | 确认代理支持 WebSocket 升级（`/ws/kvm`）并调大读取超时；同机反向代理可尝试 `http://127.0.0.1:8080/` |
| 面板里个别字段仍显示英文 | 仅“协议调试”原始报文与协议标准缩写（TLS、AMT、DHCP、IPv6 等）保留英文；如发现普通面板有漏翻字段，可在 `web/index.html` 的 `FIELD_ZH` 中补充 |

## 安全提醒

- 请勿使用默认/弱管理密码；首次部署后建议修改 AMT 管理员密码与所在主机登录密码。
- 面板默认使用 HTTP（8080）在局域网提供访问，建议仅在受信任内网或 VPN 后使用；如需公网访问请置于 HTTPS 反向代理与访问控制之后。
- 登录密钥保存在数据卷 `secret.key`，请勿将其提交到版本库或公开分享。
- 请勿在 Issue、截图或日志中公开真实 AMT 主机地址、账号密码、Cookie、证书或序列号。
- 发现安全漏洞请按 [SECURITY.md](SECURITY.md) 私密报告，不要创建公开 Issue。

## 参与贡献

欢迎提交 Issue 和 Pull Request！请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。

## 免责声明

本项目按“现状”提供，不附带任何明示或暗示的担保。AMT / vPro 具备带外电源控制、远程桌面和重定向等高权限能力，使用本项目造成的任何直接或间接损失由使用者自行承担。请确保你对所管理的设备拥有合法授权，并遵守所在地法律法规。