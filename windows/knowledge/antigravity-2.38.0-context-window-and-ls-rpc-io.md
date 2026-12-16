[Class] Cold Support
[Field] antigravity-write
[Created] 2026-12-06
[Retrieval Trigger] 评估或排查 Antigravity 2.38.0 原生上下文指示器入口、或从本地 LanguageServerService 读取上下文占用（`StreamAgentStateUpdates` / `GetCascadeTrajectoryGeneratorMetadata` / `ListConversations`）的真实 IO、WAL 与冷库开库边界时读取。
[Claim]
Antigravity 2.38.0（Windows 11 x64 `<HOST>`）原生上下文入口与本地 LS RPC IO/WAL 实测边界：
1. **官方原生 UI 开关**：桌面端 `http://localhost:20277/main.js` 内置 `contextUsageIndicatorEnabled`，路径为 `Settings → Appearance → Chat Layout`（高级展开）→ `Context and quota indicator`。非企业账号默认可见（`runtimeGating.userCohort=["enterprise"]` 才隐藏），开启后在发送按钮旁渲染 `data-testid="context-usage-indicator"` 圆环（`usedFraction >= 0.8` 变警告色），点击可看上下文分项占比（`instructionTokens`/`conversationTokens`/`freeTokens`）、`compactedSinceLastCall` 与模型配额。
2. **热对话只读上下文 RPC（`.db`/`.db-wal` 零读写）**：在 `GetAllCascadeTrajectories` 内存热集内的对话上，经 `127.0.0.1` 调用：
   - `StreamAgentStateUpdates`（空分页 `0..0` + `disableRehydration: true`）：实测耗时 `1.3-5.6 ms`（单次 `5.6 ms`、10 连测 `1.3-1.8 ms`；他热对话 `03e5408b` `1.7 ms`；同 LS 会话曾打开过的 `f24ec386` `37.2 ms`），返回 `20-172 KB`（`contextWindowUsage` 仅 `944 B`），磁盘 `rb=0 B`，`.db`/`.db-wal`/`.db-shm` `file_changed=False`，仅 `C:\Users\<USER>\AppData\Roaming\Antigravity\logs\language_server.log` 每调用写 `+266 B`（20 次精确 `+5,320 B`：`4,394,428 → 4,399,748 B`）。
   - `GetCascadeTrajectoryGeneratorMetadata`：全量 `offset=0`（763 条）耗时 `42.6 ms` / `2.36 MB`（`2,363,116 B`）；尾部分页 10 连测稳态 `1.3-2.2 ms`（含 2 次抖动 `18.3`/`27.5 ms`，每次 `213 KB` / `212,997 B`），同样 `rb=0 B`、DB/WAL 无变更，仅日志 `+280 B/次`。
3. **冷历史库红线**：未在 `GetAllCascadeTrajectories` 内存热集中的冷对话（实测 `004a980a`，调用前无 `.db-wal`），即使传 `disableRehydration: true` 调 `StreamAgentStateUpdates`，LS 仍耗时 `81.9 ms`、读取磁盘 `28.7 MB`（`28,696,519 B`，`7,113` 次读），并触发 `.db-wal`/`.db-shm` 变更（`file_changed=True`）。
4. **`ListConversations` 边界**：对 `129` 条对话实测耗时 `62.2 s`（`62,161 ms`），且不含上下文 token 字段；Windows Python `urllib` 调 `localhost:<port>` 会先试 IPv6 `::1` 超时固定慢 `~2,040 ms`（`2,034-2,069 ms`），须直连 `127.0.0.1`。
[Evidence]
- `http://localhost:20277/main.js` 字符串提取与 `language_server.exe`（PID `55820`，`127.0.0.1`）Win32 `GetProcessIoCounters` + `.db`/`.db-wal`/`.db-shm` + `language_server.log` 前后差值实测（静默 1s 基线 `ro=0, wo=0, rb=0, wb=0`）；会话 `f1335dad-8b78-4e19-9368-d4e8c81036b5`。
[Scope]
- Windows 11 x64 主机 `<HOST>` 上 Antigravity `2.38.0`；用户已明确决定暂不将上下文统计接入 `db-rings` 悬浮球。
[Invalidation]
- Antigravity 升级改动 `contextUsageIndicatorEnabled` 开关、`StreamAgentStateUpdates` 对冷库行为或移除 `disableRehydration`、或改变 `language_server.log` 访问日志行为时重验。
[Last Verified] 2026-12-06
