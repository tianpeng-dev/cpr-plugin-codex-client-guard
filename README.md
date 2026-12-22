# Codex Client Guard (`tianpeng.codex-client-guard`)

[Codex Proxy RS](https://github.com/zyycn/codex-proxy-rs) 独立网关插件：在 `attempt` 阶段以**零正文拷贝**（`omitBodyAt: ["attempt"]`）方式，基于官方 Codex 客户端请求特征限制 OpenAI OAuth（Codex）渠道访问，降低拼车/共享号池被普通第三方客户端、通用 SDK 或简单脚本误用导致的风控风险。

> **安全边界说明**：本插件基于 HTTP / WebSocket 入口原始请求头（`User-Agent`、`originator`、`version`、`x-client-name`）与端点做特征识别，可有效拦截普通第三方客户端和常见脚本，但不具备密码学客户端身份认证能力；共享号池建议同时配合 CPR 原生的 Client Key 额度、并发、RPM 限流与异常监控。

## 核心特性

- **精准隔离 OpenAI OAuth 渠道**：
  - 仅挂载 `attempt` 阶段，**完全不触碰** `GET /v1/models`、`GET /v1/models/{id}`、`GET /v1/usage` 等只读查询路径；
  - 从宿主入口原始快照 `call.context.request.headers` 读取真实客户端请求头（支持 HTTP JSON / SSE 与 WebSocket 握手快照）；
  - 通过 `host.auth.get_runtime` 核对选中账号的 `provider_id == "openai"` 与 `authentication_kind == "oauth"`，自动放行 Antigravity、xAI 与普通 OpenAI API Key 上游；
  - 拦截时返回宿主原生 `ErrorCode::Rejected` → `HTTP 403 Forbidden (policy_denied)`（或 WebSocket `status: 403` 错误事件）。
- **零正文拷贝**：清单声明 `omitBodyAt: ["attempt"]`，插件不接收、不解析、不复制模型请求正文。
- **对齐 CPR 原生客户端识别**：精确区分 `Codex Desktop` 应用版本（`(Codex Desktop; 26.1215.61830)`）与 Core 版本（`Codex Desktop/0.179.0`）、共享 App Server 的 `codex-tui`、以及 `codex_chatgpt_<platform>_remote` 远程客户端；独立开关 `Desktop` / `CLI` / `IDE` / `SDK` / `Remote`，并检测跨头身份冲突。
- **严格校验与影子模式**：支持 `strictMode`（使用标准 `semver::Version` 校验版本）、可选禁 `/v1/chat/completions`、以及 `dryRun` 影子审计模式。
- **内置轻量管理页**：纯原生 HTML/CSS/JS（页面宿主桥 v2，自动跟随明暗主题），展示受检 Attempt 统计、运行健康指标、完整模拟判定器、支持 CAS 乐观锁（409 防覆盖）的动态 UA 白黑名单、以及近期 100 条拦截/影子明细。

## 兼容范围

- Codex Proxy RS：`>=3.68.0-rc.1, <4.0.0`（Manifest v2 / Protocol v7 / Middleware v6 / Management v2）
- 预构建平台：`x86_64-unknown-linux-gnu`（`rust:1.99.1-bookworm`，CI 强制断言 `GLIBC <= 2.34`）

## 安装与推荐配置

1. 在 CPR 管理端进入 **插件管理 → 安装插件 → GitHub**，仓库填写 `tianpeng-dev/cpr-plugin-codex-client-guard`；
2. 选择附件 `tianpeng.codex-client-guard-<version>-x86_64-unknown-linux-gnu.tar.gz`（勿选 Source code），核对 SHA-256 后安装；
3. 推荐在「插件详情 → 高级设置」中将中间件绑定范围的 **Provider** 勾选为 **`openai`**（可按需再限定 Client Key 或账号分组），使其他 Provider 在宿主路由匹配层就直接跳过插件；
4. 首次启用建议先在「设置」中开启 **`dryRun`（影子模式）**，在「Codex 客户端护盾」管理页核对真实流量后再切换为强制拦截。

## 从 v0.1.0 升级

- 升级前先检查静态和动态 UA 前缀。白名单至少 4 字节，黑名单至少 2 字节，每条最多 128 字节。请移除控制字符和过宽的白名单（如 `Codex`、`Mozilla/`）。静态规则不合规时宿主可能拒绝启动，动态规则读取失败时管理页会显示告警。首次加载失败时只会执行静态策略。
- 保留旧的 `guard/rules` 和 `guard/audit`。新记录不存在时从旧版读取，保存后优先采用新记录。白名单用于补充未识别的客户端，不能覆盖身份冲突、已关闭的类别或黑名单。
- `oauthOnly`、`targetProviders`、`unknownAccountPolicy`、`allowCatalogQueries`、`rejectStatus` 和 `rejectMessage` 仅兼容读取。每次尝试都重新确认账号类型，无法确认时放行并增加告警计数。拒绝正文由宿主生成。
- 统计按请求批量写入，首次受检后约每 5 秒由后续流量触发，查看概览也会刷新。突然退出可能丢失尚未写入的增量。日志和统计写入有短超时，失败次数可在管理页查看。
- 在 CPR 3.68.0-rc.4 上，启用 attempt 中间件会限制宿主在流式响应首段失败时的自动重试。部署前请评估该行为并观察实际流式错误率。

## 开发验证

使用仓库指定的 Rust 1.99.1 和 Node.js 22 或更高版本运行以下检查。

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets
cargo test --locked
node --check web/app.js
node scripts/check-web.mjs
```

## 许可证

Apache-2.0
