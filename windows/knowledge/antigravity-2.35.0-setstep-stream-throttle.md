[Class] Cold Support
[Field] antigravity-write
[Created] 2026-11-24
[Retrieval Trigger] 排查或移植 Antigravity `2.35.0+` 第 11 层 `dbtrajectory.(*dbTrajectory).SetStep` `~2s` 流式节流、`KUSER_SHARED_DATA 0x7ffe0320` 与 `dbTrajectory+0x64` 非指针填充、Layer 2 `LogProgress` `r8b==0`/`rem==0` 边界、或对照 `steps.step_type` 编码（`132=GENERIC` vs `15=PLANNER_RESPONSE`）时读取。
[Claim]
Antigravity `2.35.0.0`（2026-11-24，Windows 11 x64 `<HOST>`）的十一层增量机制、WAL 写盘机理与实测结果：
1. **官方 `2.35.0` 相对 `2.19.1` 的上游变化与残留热点**：
   - 上游已大体消除 `gen_metadata` 流式重写（2.19.1 占 WAL 提交字节 `48.3%`，2.35.0 抽样降至 `~0.6%`）；`2.35.0` 相对 `2.34.0` 仅新增 `dbtrajectory.discardFork`（`Branch` 异常清理，未增删表、索引或 PRAGMA）。
   - 官方原版仍残留四类高写源：`PRAGMA page_size = 32768`、`agyhub_summaries_proto.pb` `1.0s` 整文件双写、GORM `UPDATE steps SET status=?, step_type=?, ...` 导致的 `idx_steps_*` 未变索引页重写（`~12%` 帧）、以及 `dbtrajectory.(*dbTrajectory).SetStep` 在模型/工具流式生成期按 chunk 全行落库。
2. **第 11 层：`dbtrajectory.(*dbTrajectory).SetStep` `~1.984s` 流式节流（`0x141b4f6e0..0x141b4fa20`，补丁区间 `+0x196..+0x211`）**：
   - 仅对非临时且 `step_type == 0x84 (132, CORTEX_STEP_TYPE_GENERIC)`、`status == 2 (CORTEX_STEP_STATUS_RUNNING)` 的步骤，读取 `KUSER_SHARED_DATA.TickCount.LowPart (0x7ffe0320)` 并与受 `t.mu` 保护的非指针尾部填充字段 `dbTrajectory+0x64`（`rtype 0x14a2edea0`：`size=104`、`ptrdata=72`）比对，间隔 `< 127` ticks（`~1.984s`）时跳过 `saveStepToDB`。
   - 内存 `stepCache` 仍随每包即时更新（保持 60 FPS UI 实时流式输出）；`status != 2` 终态/状态切换及其他 `step_type` 立即落库；原位更新 `SetStep` `pcdata1`（`0x1e3 -> 0x1ee`，`22 B`）覆盖搬移后的 `runtime.convT` 与 `saveStepToDB`。
   - **设计崩溃恢复窗口**：仅在 `type=132 && status=2` 流式生成途中发生进程崩溃/强杀时，最多延迟 `< 1.984s` 的中间 SQLite 更新（内存状态最新，状态切换即刻刷盘）。
3. **现盘验证的 `steps.step_type` 编码对照（`11d9d05c.db` + `transcript.jsonl`）**：
   - `132 (0x84)` = `GENERIC`（工具/命令执行及流式块）；`15` = `PLANNER_RESPONSE`（模型回复）；`101` = `SYSTEM_MESSAGE`；`14` = `USER_INPUT`。
4. **Layer 2 (`task.(*taskImpl).LogProgress`) `2.35.0` 审计纠偏边界**：
   - 首轮盲审 `NO-GO` 发现的陷阱：`r8b == 0`（`overwrite=false`）必须直接跳转 `fs.Path.AppendFile`（`+0x176`）；`r8b != 0` 且 `rem == 0` 时走 `done_noop`（`xor eax,eax; xor ebx,ebx; leave; ret`），确保 `ret` 落在原始 `pcsp=0` 位置（`+0x142`），并同步 5 区间 `pcdata1` 栈图覆盖。
5. **同机前后对比（`2.35.0`，`producer-checked`）**：
   - 10 层基线（`PID 28224`，`102.5 min`）：`language_server.exe` 写盘 `2,121.25 MiB`（`353.3 KiB/s`、`~1.24 GiB/h`、`147.7 ops/s`）；活跃库 `94d97616.db-wal` 重写倍率 **`7.29×`**（约 2 分钟 `175` 次提交 / `2,808` 帧 / `11.03 MiB`，最热页重写 `106×`）。
   - 11 层实机（`PID 38820`，`12.3 min`，4 大对话并发）：写盘 `143.77 MiB`（`200.2 KiB/s`、`~0.69 GiB/h`、`84.9 ops/s`，**-43%**）；`94d97616.db-wal` 降至 **`1.15×`**（`22` 次提交 / `507` 帧 / `1.99 MiB`，最热页 `15×`）；`11d9d05c` 于 `~3,800` 帧（`14.95 MiB`）自动 checkpoint 至 **`1.00×`**；工具密集型库 `701bea2e` = `2.94×`、`afe6c67e` = `3.53×`。
[Evidence]
- `antigravity-log-append-patch/build-2.35.0/{port-build.json,port-static.json,opt2-sandbox-verify.json,full-native-regular.json,full-native-gc.json,independent-audit.json,full-apply.json}`。
- 实机同机观测与社区跟进 `.agentdocs/notes/2026-11-24-antigravity-2.35.0-eleven-layer-and-setstep-evidence.md` 及 Google AI Developers Forum Post #19 (`discuss.ai.google.dev/t/187421/19`)。
[Scope]
Windows 11 x64 主机 `<HOST>` 上的 Antigravity `2.35.0.0`、`language_server.exe` 候选 `de9310085284a0ad0661ea5c263c3214ded66be5a74ab59e3383ef9a56795a95` 与 `antigravity-log-append-patch`。
[Invalidation]
官方在后续版本改动 `dbTrajectory` 结构体布局（使 `ptrdata > 0x64` 或移除 `+0x64` 填充）、改写 `SetStep` 或在原版上游节流 `RUNNING` 步落库，或 `LogProgress` 栈图/路径契约发生变化时需重审或退役第 11 层。
[Last Verified] 2026-11-24
