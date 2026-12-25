# 贡献指南

感谢你关注并愿意改进 vPro Web Panel！在提交 Issue 或 Pull Request 之前，请先阅读以下约定。

## 行为准则

参与本项目即表示你同意遵守 [贡献者行为准则](CODE_OF_CONDUCT.md)。

## 提交问题

- 使用 [Bug 报告](https://github.com/bobo-zzz614/vpro-web-panel/issues/new/choose) 或 [功能建议](https://github.com/bobo-zzz614/vpro-web-panel/issues/new/choose) 模板。
- 提交前请先搜索是否已有相同或相似 Issue。
- 报告问题时请提供：面板版本、运行环境（Node.js / Docker / 系统）、AMT 固件版本、复现步骤、预期结果与实际结果、必要的日志或截图。
- **请勿粘贴任何真实密码、Cookie、`secret.key`、私钥或未脱敏的公网地址**。
- 安全漏洞请按 [安全策略](SECURITY.md) 私密报告，不要创建公开 Issue。

## 开发环境

项目没有任何第三方 npm 依赖，仅需 Node.js >= 18（推荐 22）：

```bash
git clone https://github.com/bobo-zzz614/vpro-web-panel.git
cd vpro-web-panel

# 启动本地服务
PORT=8080 DATA_DIR=./data node server.js
# Windows PowerShell:
# $env:PORT=8080; $env:DATA_DIR='./data'; node server.js
```

打开 <http://localhost:8080> 即可看到登录页。

### 代码检查

```bash
node --check server.js
node --check kvm.js
```

如需验证 Docker 镜像：

```bash
docker build -t vpro-web-panel:dev .
docker run --rm -p 8080:8080 vpro-web-panel:dev
curl http://127.0.0.1:8080/api/health
```

## 代码风格

- 保持**零第三方依赖**：后端仅使用 Node.js 内置模块，前端不引入外部 CDN 资源。
- 后端使用 CommonJS（`require` / `module.exports`），两空格缩进，文件 UTF-8 无 BOM。
- 前端保持单文件内联 CSS/JS，普通界面文案使用简体中文；协议调试原始报文以及 TLS、AMT、DHCP、IPv6 等标准缩写可保留英文。
- 不要提交真实主机地址、账号、密码、`vpro_remember` Cookie、`data/secret.key` 或含敏感信息的截图和日志。
- 修改协议或交互逻辑时，请在 PR 描述中说明测试环境（AMT 固件版本、浏览器版本、部署方式）与验证结果。

## 分支与提交

1. 从 `main` 创建分支：`git checkout -b feat/your-feature` 或 `fix/your-bug`。
2. 提交信息建议使用 Conventional Commits：
   - `feat: 新增 xxx 功能`
   - `fix: 修复 xxx 问题`
   - `docs: 更新文档`
   - `chore: 调整构建或仓库配置`
3. 一个 PR 只做一件事，保持改动清晰、可审查。

## Pull Request 流程

- 填写 PR 模板，关联相关 Issue（如有）。
- 确认 `node --check server.js`、`node --check kvm.js` 通过；涉及 Docker 的改动请说明是否构建验证。
- 涉及界面或协议行为变更时，请附上脱敏后的验证说明或截图。
- 维护者会在方便时进行审查；合并前请保持分支与 `main` 同步（rebase 或 merge 均可）。

## 许可证

提交贡献即表示你同意将你的贡献以与本项目相同的 [MIT License](LICENSE) 进行授权。