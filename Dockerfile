# vPro Web Panel — 零依赖 Node 后端 + 全中文前端（登录页 + 管理台）
FROM node:26-alpine

ENV NODE_ENV=production \
    PORT=8080 \
    HOST=0.0.0.0 \
    DATA_DIR=/app/data \
    WSMAN_TIMEOUT=15000 \
    TZ=Asia/Shanghai

WORKDIR /app

# 项目无第三方依赖，无需 npm install
COPY --chown=node:node package.json server.js kvm.js ./
COPY --chown=node:node web ./web

# 数据目录用于持久化密钥、面板账户（auth.json）与登录 IP 审计（login-audit.json）
RUN mkdir -p /app/data && chown node:node /app/data && chmod -R a+rX /app

# 以非 root 用户运行
USER node

VOLUME ["/app/data"]

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null 2>&1 || exit 1

CMD ["node", "server.js"]