[Class] Cold Support
[Field] antigravity-write
[Created] 2026-12-07
[Retrieval Trigger] 移植/维护 Antigravity 2.38.0+ 十四层补丁（L14A v2 侧边栏 `2s` 推流与 `1800s` 落盘解耦、L14B–E）、排查侧边栏运行态冻结、评估 `conversations/*.db-wal` ~15 MiB 写入放大或 Go 1.24 `flushBatch` 异步抢占栈图边界时读取。
[Claim]
Antigravity `2.38.0`（Windows 11 x64 `<HOST>`）十四层 **L14A v2** 解耦架构与 `conversations/*.db-wal` 原始帧拆解事实：
1. **L14A v2 推流/落盘解耦（替代冻结侧边栏的 L14A v1 `f392630f…`）**：
   - 机制根因：`jetbox_summaries_store.(*Store).putSummary`（`0x142f5ea80`）仅修改内存 `summaries`/`dirty`，**不通知** `Store.callbacks`；仅 `(*Store).flushBatch`（`0x142f62980`，全程序 5 个调用方：`putSummary+0x39c`、`DeleteSummary+0xed`、`Start.func1+0xa8`/`+0x134`/`+0x164`）驱动 `JetboxSubscribeToSummaries` 侧边栏推送。直接将 ticker 拉长至 `1800s`（v1）会把侧边栏运行态冻结 30 分钟。
   - 解耦设计：`Start.func1` 定时器跑 **`2s`**（`2_000_000_000 ns`）仅内存推送 `Store.callbacks`（`.pb`/SQLite 0 B 写）；借 Go `rtype` 已验非指针填充位（`Store`: `doDisk +0x8c`、`pbDirty +0x129`、`forceDisk +0x12a`、`diskInit +0x12b`、`lastTick +0x12c`；`StoreClient`: `deferNotify +0x74`）与 `KUSER_SHARED_DATA.TickCount`（`0x7ffe0320`，标称 `64 ticks/s` = `15.625 ms/tick`），将 `.pb` 与 `conversation_summaries.db` 周期落盘设为 **`1800s`**（`115,200 = 0x1c200` ticks），异常退避 `2.5s`（`160` ticks）。
   - 两个关键边界：① `deletedConversations`（`+0x00c8`）是**永不清空的持久墓碑集**，严禁以非空作为强制落盘条件（否则退化为每 `2s` 写盘）；② 当 `Store.dirty` 已被前次 `2s` UI 推送清空后触发 `1800s` 到期或 `Store.Stop`/`ctx.Done` 正常退出（含零历史落盘冷启动退出）时，须凭 `pbDirty == 1` 阻止早退并同时刷盘 `.pb` 与 `StoreClient.pending`（SQLite）。
   - Go 1.24 异步抢占栈图约束：重排 `flushBatch` 时须显式覆写每段 `pcdata0`/`pcdata1`（防 `pcdata0 == -1` 下漏根 `0x1f8` 或扫描未初始化 `[rsp+0x1e8]`/`[rsp+0x4a8]`），并断言 `pcsp`/`pcdata0`/`pcdata1` 全部跳变落在解码指令边界。
2. **L14B–L14E 概览**（候选 `22ef653bfa059f57658a5d8308bd3fdd583406e1d20832d62f9743dffc03e153`，`69` spans / `5,619 B`，基于原版 `4faa9277…`）：
   - **L14B**：`artifacts.WriteTranscriptChunks`（`0x140d059a0`, `pcsp=0`）改 `31 c0 31 db c3`（`xor eax,eax; xor ebx,ebx; ret`，返回 nil Go `error` ABI，禁打裸 `ret`），停写 `brain\*\.system_generated\logs\chunks\`（保留 `transcript.jsonl`/`transcript_full.jsonl`）。
   - **L14C**：`utils.GetAgentAPIShellInjection` 原位插入 `fs.Path.ReadFile` + `runtime.memequal` 写前比对与独占原位 `pcdata1` 更新，跳过无变化 `bin\agentapi.bat` 覆写。
   - **L14D**：`dbtrajectory.openSQLiteStore` `SetConnMaxIdleTime` 由 `30s` 延至 `1800s`（保留 `sqliteStore.Close` 显式关闭）。
   - **L14E**：`CsrfInterceptor.authorize+0x937` 5B NOP（`producer-checked`）+ `codeassistclient.printDebugInfoFields`（`0x142eaadc0`）`ret`+7B NOP（线上 HTTPS 路径 `unverified`）。
3. **`conversations/*.db-wal` ~15 MiB 原始帧解剖（两组独立划分轴，不可跨轴相加）**：
   - `14.95–15.34 MiB` WAL 为 L10 `PRAGMA wal_autocheckpoint = 3800` 非截断 PASSIVE 环形槽位（`3,805–3,904` 帧，热页合并率 `4.18×–5.73×`）。单次事务均摊帧数在短长会话间保持 $O(1)$：`20fcc0e6`（`135` 步）`5.51f (22.0 KiB)`、`cbe88b6b`（`740` 步）`4.80f (19.2 KiB)`、`0e198127`（`2,405` 步）`6.94f–6.98f (27.8–27.9 KiB)`、`f6dc0761`（`5,089` 步）`7.23f–7.26f (28.9–29.0 KiB)`、`c5bd8092`（`8,826` 步）`5.83f (23.3 KiB)`。
   - **按页归属轴**：`idx_steps_status` + `idx_steps_step_type` 占 **`26.8%–35.2%`**（`saveStepToDB` 用 GORM 全列 upsert；`StepIndicesByType`/`StepIndicesExcludingStatuses` 确实在查这两张索引）；`auto_vacuum=INCREMENTAL` 维护页（`PTRMAP` + `DB_HDR`）占 **`16.6%–20.5%`**。
   - **按事务类型轴**（Top-10 统计下界）：L11 `2s` 流式中间态 `(132,2,'UPD')+(15,8,'UPD')` 占 **`22.0%–28.3%`**（`f6dc0761` `505/2298`、`9a0645f1` `795/3490`、`0e198127` `923/3258`）；长对话上下文压缩逐条改写 `status=5 (CLEARED)` 占 **`18.7%–23.4%`**（`430/2298`、`697/3258`、`815/3490`）。用户已决定保持 L11 `2s` 不放宽。
[Evidence]
- `antigravity-log-append-patch/patch-2.38.0-l14.py`、`build-2.38.0/port-static-l14.json`、`build-2.38.0/full-native-regular-l14.json`（`29/29`, `163.7s`, `ro_pb_recovery=2.734s`）、`build-2.38.0/full-native-gc-l14.json`（`29/29`, `313.08s`, 主套件 `1,283` GC + 边界 `166` + sidecar `81` = `1,530` GC）、`build-2.38.0/full-apply-l14.json`（`AuditWaived: true`, PID `13252`, `69/69`, `1541/1541` 4K DBs，验收态 `producer-checked`）；WAL 原始帧只读解析见会话 `cbe88b6b-9610-457e-b721-1421f910aa16` 与 `.agentdocs/notes/2026-12-07-antigravity-2.38.0-l14v2-and-24h-a-drive-evidence.md`。
[Scope]
- Windows 11 x64 `<HOST>` Antigravity Hub `2.38.0`；回滚基线保留 13 层 `eb8d5d4c…`（盲审 `43b1cb87` `passed`）与官方原版 `4faa9277…`。
[Invalidation]
- Antigravity 升级改动 `Store`/`StoreClient` 结构体布局、`putSummary` 回调通知链、`deletedConversations` 清理策略、`saveStepToDB` upsert SQL 或 `avg_frames_per_tx` 异常爬升时重验。
[Last Verified] 2026-12-07
