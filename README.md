# Codex Client Guard (`tianpeng.codex-client-guard`)

[Codex Proxy RS](https://github.com/zyycn/codex-proxy-rs) 独立网关插件：在 `attempt` 阶段以**零正文拷贝**（`omitBodyAt: ["attempt"]`）方式将 Codex（OpenAI OAuth）渠道限制为仅允许官方 Codex 客户端调用，适合多人拼车/共享号池防脚本滥用与降低上游风控风险。

## 核心特性

- **精准渠道保护（零误伤）**：挂载 `attempt` 阶段，默认仅作用于 `openai` Provider 下的 `oauth` 账号，不影响同一 Client Key 访问 `antigravity` / `xai` 或普通 OpenAI API Key 上游；也可在 CPR 后台「高级设置」进一步按 Client Key / 账号分组限定范围。
- **零正文拷贝**：清单声明 `omitBodyAt: ["attempt"]`，仅校验请求头与端点元数据，不读取、不缓冲请求正文，支持 HTTP JSON、HTTP SSE 与 WebSocket。
- **细粒度客户端控制**：独立开关 `Desktop`、`CLI / TUI / App Server`、`IDE (VSCode)`、`SDK / Exec`（默认关闭防脚本刷号）、`Remote`。
- **防简易伪造严格模式**：可选 `strictMode` 要求合法 SemVer 版本号，可选 `blockChatCompletions` 禁止 `/v1/chat/completions` 入口。
- **影子模式（Dry-Run）**：支持先开启「仅记录不拦截」观察真实客户端，确认无误伤后再一键切换强制拦截。
- **内置轻量管理页**：纯原生 HTML/CSS/JS（跟随宿主明暗主题），支持查看拦截统计、近期违规明细、一键加白名单、动态白黑名单编辑与在线规则模拟。

## 兼容范围

- Codex Proxy RS：`>=3.68.0-rc.1, <4.0.0`（Manifest v2 / Protocol v7 / Middleware v6）
- 预构建平台：`x86_64-unknown-linux-gnu`（基于 `rust:1.99.1-bookworm` 构建，兼容 `glibc >= 2.34`）

## 安装方式

在 Codex Proxy RS 管理端进入 **插件管理 → 安装插件 → GitHub**：

- 仓库：`tianpeng-dev/cpr-plugin-codex-client-guard`
- 标签：留空（拉取最新正式 Release）或指定版本号（如 `v0.1.0`）
- 资产：选择 `tianpeng.codex-client-guard-<version>-x86_64-unknown-linux-gnu.tar.gz`（**不要**选择 GitHub 自动生成的 Source code）

确认 SHA-256 摘要并安装启用后，可在「插件详情 → 设置」调整策略，或在左侧插件管理页打开 **Codex 客户端护盾** 查看审计与模拟测试。

## 许可证

Apache-2.0
