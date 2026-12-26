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

- **两级登录（面板账户与博锐 AMT 账户完全分开）**：第一级是面板本地账户登录页（`/login.html`），未登录访问任何控制台页面都会跳转到登录页，登录成功后才进入系统主页（`/index.html`）；第二级是在控制台“博锐主机 → 连接主机”中填写 AMT 主机地址与凭证，通过 AMT 的 16993（TLS）+ HTTP Digest 校验后才可使用系统状态、远程桌面等功能
- **登录管理（仅管理员）**：控制台内独立维护面板账户（新增、编辑、停用、删除、重置密码，角色分为管理员/只读用户），与 AMT 账户没有任何共用；不能删除或停用当前登录账户，且至少保留一个启用中的管理员
- **错误验证保护**：可在“登录管理 → 错误验证设置”中配置连续错误多少次后要求中文算术验证码（默认 2 次）、单账户最大错误次数（默认 5 次）与锁定时长（默认 15 分钟）；同时按账户与来源 IP 累计错误，验证码 5 分钟内有效且一次性使用，锁定期间返回中文提示与剩余时间
- **登录 IP 审计**：每次登录尝试（成功、密码错误、验证码错误、账户停用、锁定中等）都会记录时间、用户名、登录 IP、直连 IP、结果、原因与客户端 User-Agent，保存在 `data/login-audit.json`（最多 1000 条），可在“登录管理 → 登录记录”中查看；支持反向代理的 `X-Forwarded-For` / `X-Real-IP`
- **面板记住登录**：面板登录页勾选“记住登录状态”后签发 `vpro_panel_remember`（HttpOnly、AES-256-GCM 加密、30 天，仅保存用户 ID 与令牌版本，不保存密码），下次打开自动恢复面板登录；控制台内勾选“记住博锐主机登录信息”则单独签发 `vpro_amt_remember`（同样加密、30 天），两者互不影响；修改密码或停用/删除账户会立即使旧会话与记住登录失效
- **面板密码安全存储**：面板账户密码使用 Node.js 内置 `scrypt` + 随机盐哈希保存，与博锐主机凭证完全分离；登录后可在右上角“修改密码”中修改自己的面板密码
- **真实远程桌面（KVM）**：TLS 16995 上的 AMT Redirection 协议（0x10 `KVMR` 握手 + 私有 Digest）+ RFB 透传，支持 RGB332 画面解码、分辨率自适应、鼠标/滚轮/键盘、`Ctrl+Alt+Del`、全屏、键盘捕获（`Alt+Esc` 释放）、断线重连提示
- **全中文界面**：面板登录、博锐主机连接、系统状态、电源操作、远程桌面、串口重定向、光驱重定向、事件日志（中文详细日志，可按级别筛选并展开原始字段）、审核日志、网络设置、硬件信息、唤醒闹钟、用户账户、安全设置、协议调试、登录管理（原始报文保留英文标识便于对照协议）
- **只读安全**：所有主机面板均为查询/展示，不提供会误改主机配置的写操作（电源与远程桌面按键除外，均需手动触发）；登录管理只管理面板自身账户与登录策略
- **局域网 AMT 主机扫描**：支持 16992（明文）与 16993（TLS）探测，TLS 端口先完成真实握手并校验服务端标识
- **零第三方依赖**：仅使用 Node.js 内置模块，无需 `npm install`

## 架构

```mermaid
flowchart LR
    subgraph Browser["浏览器（全中文界面）"]
        Login["登录页 login.html<br/>面板本地账户 + 错误验证 + 记住登录"]
        Panel["管理台 index.html<br/>连接博锐主机 + 13 个中文面板 + 登录管理"]
        RFB["RFB / KVM 客户端<br/>RGB332 画面 + 键鼠"]
    end

    subgraph Server["vPro Web Panel（Node.js，零依赖）"]
        HTTP["server.js<br/>面板鉴权 / 会话 / 静态资源<br/>WS-Management 代理 / 扫描"]
        KVM["kvm.js<br/>WebSocket ⇄ AMT 重定向桥"]
        Data[("数据卷 data/<br/>secret.key<br/>auth.json · login-audit.json")]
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
├── server.js                 HTTP 服务、面板账户/错误验证/登录审计、WSMAN 代理、KVM WebSocket 升级入口
├── kvm.js                    零依赖 WebSocket 服务端 + AMT 重定向协议握手 + RFB 透传
├── web/
│   ├── login.html            面板登录页（本地账户、错误验证码、记住登录状态）
│   └── index.html            系统主页（连接博锐主机 + 全部中文面板 + 登录管理 + 真实 RFB/KVM 客户端）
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

### 登录（两级验证）

第一次启动且 `DATA_DIR/auth.json` 中没有任何面板账户时，服务端会自动创建默认面板管理员并在启动日志中提示：

| 项目 | 默认值 | 说明 |
| --- | --- | --- |
| 面板用户名 | `admin` | 可用环境变量 `PANEL_ADMIN_USER` 自定义（仅首次创建账户时生效） |
| 面板密码 | `admin123` | 可用环境变量 `PANEL_ADMIN_PASSWORD` 自定义；未设置该变量时会标记“默认密码”，登录后请立即点击右上角“修改密码” |

**第一级：面板登录页**（`http://<面板地址>:8080/` → `/login.html`）

| 项目 | 说明 |
| --- | --- |
| 面板用户名 / 密码 | 面板本地账户，不是博锐 AMT 账户；首次使用默认 `admin` / `admin123` |
| 记住登录状态 | 勾选后 30 天内免登录（加密 Cookie，仅保存用户 ID 与令牌版本） |
| 错误验证 | 连续输错达到设置阈值后出现算术验证码；达到最大错误次数后账户临时锁定 |

**第二级：连接博锐主机**（登录后自动进入控制台“连接主机”页）

| 项目 | 说明 |
| --- | --- |
| 主机地址 | AMT 主机的 IP 或主机名，例如 `192.168.1.100` |
| AMT 管理端口 | 默认 `16993`（TLS 加密）；关闭 TLS 时为 `16992`（明文） |
| 使用 TLS 加密连接 | 默认勾选。AMT 出厂自签证书会直接放行（与 MeshCommander 一致） |
| 博锐 AMT 用户名 / 密码 | AMT 管理账户（在 MEBx / AMT Web 中设置），与面板账户完全独立 |
| 记住博锐主机登录信息 | 勾选后 30 天内面板登录后自动重连该 AMT 主机（加密 Cookie，不保存到浏览器明文存储） |

连接页右侧提供局域网扫描：默认扫描 `192.168.2.0/24` 的 16992 / 16993 端口，扫描完成后点击“填入”即可带入主机地址与端口。连接成功后即可使用系统状态、电源操作、远程桌面等功能；点击“断开当前主机”只断开 AMT，不会退出面板登录。

## 配置项

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `8080` | 面板监听端口 |
| `HOST` | `0.0.0.0` | 面板监听地址；放在本机反向代理后时可设为 `127.0.0.1` |
| `DATA_DIR` | `./data`（容器内 `/app/data`） | 持久化目录：`secret.key`、`auth.json`（面板账户与错误验证设置）、`login-audit.json`（登录 IP 记录） |
| `WSMAN_TIMEOUT` | `15000` | WS-Management 请求超时（毫秒） |
| `SESSION_SECRET` | 自动生成 | 可选，自定义会话密钥（至少 32 位随机字符串） |
| `PANEL_ADMIN_USER` | `admin` | 可选，首次创建默认面板管理员时使用的用户名 |
| `PANEL_ADMIN_PASSWORD` | `admin123` | 可选，首次创建默认面板管理员时使用的密码；未设置时会标记“默认密码”并在控制台提示修改 |
| `TRUST_PROXY` | `true` | 是否信任反向代理的 `X-Forwarded-For` / `X-Real-IP` 作为登录来源 IP；设为 `false` 时仅记录 TCP 直连 IP |
| `TZ` | `Asia/Shanghai` | 容器时区 |

更多示例见 [`.env.example`](.env.example)。

## Docker 部署说明

- 镜像基于 `node:22-alpine`，以非 root 用户 `node` 运行，内置 `HEALTHCHECK`（`GET /api/health`）。
- 默认映射端口 `8080:8080`，数据卷 `vpro-data` 挂载到 `/app/data`，保存 `secret.key`（会话与记住登录加密密钥）、`auth.json`（面板账户、密码哈希、错误验证设置）与 `login-audit.json`（登录 IP 记录）；容器重建后这些数据仍然有效。
- 面板后端需要访问局域网内 AMT 主机的 TCP `16993`（管理）与 `16995`（远程桌面）；`bridge` 网络默认即可出站访问局域网，无需 `host` 模式。
- 如 AMT 主机与面板不在同一网段，请确认容器所在主机到 AMT 的路由可达。
- 如需放在反向代理后，请确保代理支持 WebSocket 升级（路径 `/ws/kvm`）并适当调大读取超时。若反向代理与面板运行在同一台主机上，遇到访问本机 LAN IP 超时，可将上游改为 `http://127.0.0.1:8080/`。

## 界面与使用说明

### 面板登录与登录管理

- 登录页只校验面板本地账户；面板账户保存在服务端 `data/auth.json`，与博锐 AMT 账户完全分开管理，登录页无法使用 AMT 用户名密码进入。
- 首次使用默认管理员 `admin` / `admin123`（可用环境变量覆盖）；登录后右上角显示当前面板账户与角色，点击“修改密码”可修改自己的面板密码，修改后其他设备上的旧会话立即失效。
- 左侧“面板管理 → 登录管理”仅管理员可见，包含三部分：
  - **面板账户**：新增账户（用户名 3–32 位，密码至少 8 位，角色可选管理员/只读用户）、编辑显示名称与角色、重置密码、停用或删除账户；不能删除/停用当前登录账户，且至少保留一个启用中的管理员。只读用户可以进入控制台并使用已连接的博锐主机功能，但不能进入登录管理。
  - **错误验证设置**：启用/关闭错误验证保护；连续错误达到 N 次后要求验证码（1–20，默认 2）；单账户最大错误次数（2–100，默认 5，达到后锁定）；锁定时长（1–1440 分钟，默认 15）。验证码题目为中文算术题（加/减或乘法），5 分钟内有效、一次性使用；填错验证码同样累计错误次数。
  - **登录记录**：显示最近 200 次登录尝试，包括时间、用户名、登录 IP、直连 IP（经反向代理时会标注“经代理”）、成功/失败、原因与客户端 User-Agent；每次登录尝试都会写入 `data/login-audit.json`，最多保留 1000 条。
- 被锁定或忘记面板密码：等待锁定期满后重试，或由其他管理员在“登录管理”中重置密码（重置密码会同时清除锁定与错误次数）。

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

### 第一级：面板登录（本地账户）

1. 浏览器访问 `/`、`/login.html` 时，已登录（有效会话或有效记住登录 Cookie）会直接跳转 `/index.html`；未登录访问 `/`、`/index.html` 等控制台页面会 302 跳转 `/login.html`。
2. `POST /api/auth/login` 校验面板本地账户：密码以 `scrypt$盐$哈希` 形式保存在 `data/auth.json`，使用 `crypto.timingSafeEqual` 校验；不保存任何明文密码。
3. 登录成功签发 `vpro_panel_sid`（HttpOnly、SameSite=Lax、12 小时；反向代理传入 `X-Forwarded-Proto: https` 时追加 `Secure`）；勾选“记住登录状态”时额外签发 `vpro_panel_remember`（AES-256-GCM 加密 `{用户ID,令牌版本,过期时间}`，30 天，不包含密码），下次仅凭该 Cookie 可自动恢复面板会话。
4. 登录失败按“账户 + 来源 IP”累计错误次数：达到 `captchaAfter` 后要求算术验证码，达到 `maxFailures` 后锁定 `lockMinutes` 分钟并返回 HTTP 423 与剩余时间；验证码保存在服务端内存中，5 分钟过期、提交一次即失效。错误次数与锁定时间持久化到 `auth.json`，服务重启后仍然生效。
5. 每次登录尝试都会追加到 `data/login-audit.json`：时间、用户名、登录 IP（优先 `X-Forwarded-For` 首段或 `X-Real-IP`，`TRUST_PROXY=false` 时忽略代理头）、直连 IP、是否经代理、成功/失败、原因与 User-Agent。
6. 修改密码、重置密码、停用或删除账户会提升该用户的 `tokenVersion` 并清理其旧会话，使其他设备上的登录与旧记住登录 Cookie 立即失效。

### 第二级：博锐主机连接（AMT 凭证）

1. 登录面板后在“连接主机”页提交 `POST /api/vpro/connect`，服务端用 **TLS + HTTP Digest** 向 AMT 发起 `AMT_GeneralSettings` 查询验证 AMT 凭证，与 MeshCommander 客户端一致。
2. 验证通过后 AMT 凭证只保存在服务端当前面板会话的内存中，浏览器无法读取 AMT 密码；勾选“记住博锐主机登录信息”时额外签发 `vpro_amt_remember`（AES-256-GCM 加密 `{主机,端口,TLS,用户名,密码,过期时间}`，30 天），与面板登录 Cookie 相互独立。
3. 控制台 `GET /api/session` 在面板已登录且当前会话尚未连接 AMT 时，会尝试用 `vpro_amt_remember` 自动重连；仅当 AMT 明确拒绝认证（401）时清除该 Cookie，网络暂时不可达则保留并返回中文提示。
4. 所有 `/api/wsman`、`/api/scan`、`/api/vpro/*` 与 `/ws/kvm` 都要求有效的面板会话；未连接博锐主机时 `/api/wsman` 返回 `401 {code:"NO_VPRO_SESSION"}`，控制台会自动切回“连接主机”页。WS-Management 与 KVM 请求强制使用服务端会话中的 AMT 主机、端口与凭证，忽略浏览器传来的 host/username/password。
5. 博锐主机连接失败按来源 IP 限速（5 分钟内 8 次），降低反复试错触发 AMT 固件锁定的风险。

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
| 无法进入控制台 / 一直跳回登录页 | 请使用面板本地账户登录（首次默认 `admin` / `admin123`，可用 `PANEL_ADMIN_USER` / `PANEL_ADMIN_PASSWORD` 自定义）；控制台页面不再提供免登录访问 |
| 面板登录提示“账户已临时锁定” | 连续输错密码达到“最大错误次数”后会锁定，请等待提示的剩余时间后重试；或让其他管理员在“登录管理”中重置该账户密码 |
| 面板登录一直要求错误验证码 | 连续输错达到阈值后需要完成算术验证码（5 分钟内有效、一次性使用）；如验证码过期或看不清，点击“换一题”刷新；同一来源 IP 的错误次数达到阈值也会触发验证码 |
| 面板账户与博锐 AMT 账户混淆 | 两者完全分开管理：登录页只认面板本地账户；进入控制台后在“连接主机”页填写 AMT 用户名密码；面板账户由管理员在“登录管理”维护 |
| “登录管理”菜单不可见 / 返回 403 | 只有管理员角色的面板账户可以进入登录管理；只读用户只能进入控制台并使用博锐主机功能 |
| 登录页提示连接超时 / 无法连接 | 确认面板所在主机到 AMT 的 TCP 16993 可达；确认主机地址与端口正确、TLS 开关与端口匹配（16993 加密 / 16992 明文） |
| 登录提示认证失败 / 账户被临时锁定 | 核对 AMT 用户名密码；连续失败会触发固件临时锁定，等待数分钟后重试 |
| 局域网扫描不到主机 | 新固件 AMT 可能只开放 TLS 16993，请确认扫描网段正确且面板与 AMT 路由互通；扫描结果会同时探测 16992 与 16993 |
| 远程桌面提示通道被占用 | 先关闭 MeshCommander 或其他已打开的 KVM 会话，稍等几秒再点“启动远程桌面” |
| 远程桌面连接被拒绝 | 在 AMT 固件（MEBx / Web 配置）中确认已启用“远程桌面重定向”（KVM）并允许 TLS 16995 |
| 勾选记住登录后仍要求登录 | 面板密码修改、账户停用或重置密码会使旧的 `vpro_panel_remember` 失效；AMT 密码修改或账户被锁定时会清除 `vpro_amt_remember`。重新登录并勾选对应“记住”选项即可 |
| 反向代理后无法访问或 KVM 断开 | 确认代理支持 WebSocket 升级（`/ws/kvm`）并调大读取超时；同机反向代理可尝试 `http://127.0.0.1:8080/` |
| 面板里个别字段仍显示英文 | 仅“协议调试”原始报文与协议标准缩写（TLS、AMT、DHCP、IPv6 等）保留英文；如发现普通面板有漏翻字段，可在 `web/index.html` 的 `FIELD_ZH` 中补充 |

## 安全提醒

- 请勿使用默认/弱管理密码；首次部署后请立即修改面板默认管理员密码（默认 `admin` / `admin123`，或在首次启动前设置 `PANEL_ADMIN_PASSWORD`），并建议修改 AMT 管理员密码与所在主机登录密码。
- 面板默认使用 HTTP（8080）在局域网提供访问，建议仅在受信任内网或 VPN 后使用；如需公网访问请置于 HTTPS 反向代理与访问控制之后。
- 登录密钥保存在数据卷 `secret.key`，面板账户与登录记录保存在 `auth.json`、`login-audit.json`，请勿将其提交到版本库或公开分享。若通过反向代理暴露到公网，请确认代理会覆盖客户端传入的 `X-Forwarded-For` / `X-Real-IP`（或将 `TRUST_PROXY` 设为 `false`），以免攻击者伪造登录 IP 记录。
- 请勿在 Issue、截图或日志中公开真实 AMT 主机地址、账号密码、Cookie、证书或序列号。
- 发现安全漏洞请按 [SECURITY.md](SECURITY.md) 私密报告，不要创建公开 Issue。

## 参与贡献

欢迎提交 Issue 和 Pull Request！请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。

## 免责声明

本项目按“现状”提供，不附带任何明示或暗示的担保。AMT / vPro 具备带外电源控制、远程桌面和重定向等高权限能力，使用本项目造成的任何直接或间接损失由使用者自行承担。请确保你对所管理的设备拥有合法授权，并遵守所在地法律法规。