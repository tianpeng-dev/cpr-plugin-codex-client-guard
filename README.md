# Codex 客户端护盾

[Codex Proxy RS](https://github.com/zyycn/codex-proxy-rs) 独立插件，按入口请求头识别 Desktop、CLI / TUI、IDE、Remote 和 SDK / Exec，只保护已确认的 OpenAI OAuth 账号。请求头可以伪造，不能证明客户端身份。请保留 CPR 的密钥、额度、并发与限流控制。

## 安装与升级

预构建包适用于 Linux x86_64 GNU，CI 检查最高 GLIBC 符号版本不超过 2.34。清单要求 CPR `>=3.68.0-rc.4, <4.0.0`，SDK 与联调宿主固定在 [3.68.0-rc.4](https://github.com/zyycn/codex-proxy-rs/tree/bba94881d03dd4c0559a30f7bcbe3b5e1573175e)，使用协议 v7。

1. 从 [Releases](https://github.com/tianpeng-dev/cpr-plugin-codex-client-guard/releases) 获取平台压缩包和 SHA-256，或在 CPR 中指定仓库 `tianpeng-dev/cpr-plugin-codex-client-guard` 安装。插件以受信任进程运行，请核实来源。
2. **从 0.1.x 升级先停用原实例，再切换版本**。保留旧版作为回退选项，避免新能力按默认范围立即启用。首次安装需在宿主插件参数中显式填写 `dryRun` 为 `true`。升级也请核对该值。
3. 在插件高级设置中按下表配置。CPR 会为新增的 Observer 默认勾选两个事件，务必关闭 **WebSocket 响应**，只留 **请求完成**。为两个绑定选择相同的范围，限制到 `openai`。如另有调度器，请先检查范围，CPR 不接受重叠的调度绑定。
4. 保存后启用，在「Codex 客户端护盾」核实影子观察、账号查询和审计记录。切换正式拦截前先核查真实客户端命中情况。如需回退 v0.1.1，若已在本页保存过策略，先自行留存需要的设置，再通过「编辑策略 → 高级设置 → 恢复宿主配置」清除新版策略，否则 CPR 会因存在新版私有数据而拒绝回退。确认恢复后的运行模式、前缀规则，再停用实例，从宿主回退并核对旧版绑定和策略。

| 能力 | 阶段与事件 | 失败策略 | Provider |
| --- | --- | --- | --- |
| Observer v2 | `observation` 的 `request_completed` | `observe` | `openai` |
| Scheduler v4 | `scheduling` | `delegate` | `openai` |
| Management v2 | 宿主管理页 | 无需绑定 | — |

## 调整策略

点击「编辑策略」，选择暂停、影子观察或正式拦截。客户端页可分别允许五类客户端。高级设置提供严格版本校验、Remote 无版本例外、Chat Completions 限制、空请求头处理和宿主摘要日志。模拟器使用已保存策略，不发起模型调用。框架级的启停、调度失败策略和绑定范围由 CPR 管理。

- 影子观察时调度直接委托 CPR，完成后检查最终账号。正式拦截时，允许的客户端仍交给 CPR。违规请求若全部候选都是 OpenAI OAuth 则拒绝，宿主返回 `403 policy_denied`。混合池仅排除已确认的 OAuth 候选，由宿主在剩余范围内按原生绑定、容量及重试规则处理。固定账号不能替换时仍可能被宿主拒绝。
- 不注册中间件、上游适配器或重试策略。仅使用入口快照、候选和终态元数据，按上表配置不接收模型请求正文和响应帧。保留宿主原生重试判断，其他插件和上游状态仍可能限制重试。模型列表、单模型与用量查询直接放行。
- 账号通过 `host.auth.get_runtime` 核验。无入口上下文的内部任务、未知账号与策略加载异常均委托宿主。诊断显示账号查询失败、缺少请求头、混合池过滤等计数。影子模式按完成事件统计，过载时宿主可能丢弃观察事件。策略拒绝按调度决定统计，混合池过滤单列。历史累计保留旧版按尝试统计的数据。审计保留最近 100 条命中，后续流量约每 5 秒触发合并写入，查看概览也会刷新，突然退出可能丢失未写入增量。
- 静态、动态名单同时生效，忽略大小写，每组最多 64 条，每条最多 128 字节。禁止前缀至少 2 字节，放行前缀至少 4 字节。避免宽泛规则。放行前缀仅补充未识别客户端，不覆盖禁止名单、身份冲突或已关闭的类别。
- 首次从宿主参数和旧版私有状态读取配置。首次保存后，管理页的完整策略优先，使用 `policy/current` 单记录版本校验，冲突时保留草稿并提示重新载入。旧版无法读取新策略。暂停检查可在本页操作，需要完全移除运行绑定时请停用宿主实例。

## 验证与构建

Rust 1.99.1、Node.js 22+ 和 Google Chrome。页面为随包分发的静态资源，使用宿主桥 v2 与主题变量。浏览器测试使用模拟管理桥。

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets
cargo test --locked
node --check web/app.js
node scripts/check-web.mjs
ui_dir=$(mktemp -d)
npm install --ignore-scripts --prefix "$ui_dir" playwright-core@1.56.1
NODE_PATH="$ui_dir/node_modules" node scripts/browser.cjs
```

发布前在隔离 CPR 中用相同的本地上游和会话状态对照停用、影子、正式三组。覆盖模型目录、HTTP SSE 开场过载、WebSocket 开场断流、混合池、管理页保存与重启。比较上游请求体时区分宿主逐次生成的 WebSocket 时间戳。构建、打包和发布命令见 [GitHub Actions](.github/workflows/release.yml)。

## 许可证

Apache-2.0
