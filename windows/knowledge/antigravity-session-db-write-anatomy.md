[Class] Cold Support
[Field] antigravity-write
[Created] 2026-10-09
[Retrieval Trigger] 评估或降低 Antigravity language_server 写入、判断会话库页大小与 WAL 开销、分析 agyhub_summaries_proto.pb 或 brain transcript 重写、检查会话库去索引补丁及回滚风险、或比较改动前后写入量时。
[Claim]

## 2.28.2 当前组合

2026-10-30 已在官方 2.28.2.0 安装上部署完整七层候选，原版 SHA `a51a80eb1b355dc523dd9a6d7cec098ad450e3c9fb30d6001806cac86814f37b`，候选 SHA `e46b05f97613045d2fd852616191a4ffbce41f6d3bbdde5e9fd599c038d43eb2`。待装包的 Google LLC 签名有效、sha512 与元数据一致，包内 LS 与实机原版相同。八个目标函数与 2.28.0 规范化反汇编全部一致，摘要函数入口平移 `+0x1600`，未放宽断言。生成器为 `patch-2.28.2-pagesize.py` 与 `patch-2.28.2-summary.py`，共 31 个跨度、1272 个变化字节。

`verify-2.28.2-pagesize.py` 独立解析候选与 Go metadata，不导入生成器重造期望值。静态逆恢复、普通 native、真实 SQLite 锁恢复、摘要去重及 GC-stress 的 155 条 GC 记录均 producer-checked，本次用户明确豁免独立审计。Keeper 仅改四项 pins，保留 UTF-8 BOM，计划任务退出码 0，日志为 `applied patch in place`。启动后的主 LS PID 53960 与子 LS PID 31388 均加载候选，主 LS 的本地登录检查为 `hasValidAuth=true`、`hasToken=true`，失败旗标全 false。500 个会话库全量只读检查均为 4096 页且两条次级索引完整，无需迁移。本次没有强制关闭应用、重跑安装器或修改会话数据库，也没有测量长期物理减写收益。

当前配对回滚材料为 `antigravity-log-append-patch/build-2.28.2/` 的官方原版和候选、安装目录 `language_server.exe.original.bak`，以及 Keeper `.bak-pre-2.28.2`。该 Keeper 备份选择的是上一版 2.28.0 候选，不能与 2.28.2 映像混配。精确证据见本版本 `full-apply.json`、`full-loaded-verification.json`、`full-auth-status.json` 和 `full-databases.json`。

## 2.23.0 历史组合

2026-10-14 官方 2.23.0 原版 SHA 为 `ecc463b48ba0a6902fe0975d6ef357d504038a1b818387f0868348d92fcccfbe`；当前完整七层候选 SHA 为 `65f76fdaeaf61ae86cab0883aff04d8186c2335320987a4a14a5a6974bd057e9`（同日早期八层候选 `a3cf0847...` 因方案 B/C 副作用退役，六层过渡候选 `df04f16b...` 已被含第七层 `exebox.startNewJob` 命令 Job `LimitFlags: 0x2000 -> 0x2800` 原生 UAC `RunAs` 修复的七层候选取代）。`patch-2.23.0-pagesize.py` 和 `build-2.23.0/port-build.json` 绑定 31 个互不重叠跨度、1272 个变化字节：前六层为文件 token 登录、task-log、grep、`(*Store).persist` 的 `proto.Equal` 摘要去重、`PRAGMA page_size = 4096 `（VA `0x143145da2`）和方案 A 4.0s ticker（VA `0x14230886f`）；第七层将 `google3/devtools/ai/sandbox/exebox.startNewJob`（`0x141171720..0x141171c40`）读取的 `.rdata` `JOBOBJECT_EXTENDED_LIMIT_INFORMATION.BasicLimitInformation.LimitFlags`（VA `0x1438163a0`）从 `0x2000`（仅 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）改为 `0x2800`（增加 `0x0800` `JOB_OBJECT_LIMIT_BREAKAWAY_OK`），配合外层进程 Job 已有的 `0x800`，使命令工具启动的 `pwsh.exe` 可直接调用 `Start-Process -Verb RunAs` 弹出 UAC 而不再报 `ERROR_NOT_SUPPORTED (50)`。2.23.0 的 Go 编译产物改变多处 epilog 和 PC 表布局，因此沿用七层机制不等于沿用旧偏移或旧 metadata。

静态逆恢复、独立反汇编/Go metadata、普通 native、GC-stress（113 个 GC 事件）、真实 SQLite 锁恢复、`.pb` `proto.Equal` 去重及 `PID 6048` 连续 1332.4 秒（>20 分钟）实机活体观察均 producer-checked：`PID 6048` 活体内存 31/31 跨度完全匹配、`CurrentPwshJobFlags = 0x2800`、退休方案 B/C 负向检查通过、本地 `HasAuthToken`/`GetUserStatus`/`Heartbeat` 返回 HTTP 200、启动与运行日志 `scanAndRefresh=0`/`panic=0`/`fatal error=0`、累计写速仅 0.26 MB/s；`conversations\*.db` 共 329 个会话库 `PRAGMA page_size` 全部为 4096 且 329/329 均具备 `idx_steps_status` 与 `idx_steps_step_type` 次级索引。

## 2.22.0 历史组合

2026-10-12 官方 2.22.0 原版 SHA 为 `11ae03b090e9fb548f99d8547aeab030d2a8dba9cc03aff897e23f6a1977956b`；完整八层候选 SHA 为 `49820c8659fb49fd84147ca0e4908646ad3d46551738118eb902db05e92462b6`。`patch-2.22.0-pagesize.py` 和 `build-2.22.0/port-build.json` 绑定 35 个跨度、1404 个变化字节。候选与 2.21.1 配方的 35 个 before/after 跨度相同，但本轮重新核了 2.22.0 函数、调用目标和 Go metadata，不能用相同字节替代版本移植。

静态逆恢复、普通 native 与 GC-stress 均 producer-checked；GC 窗口记录 99 次事件。隔离行为覆盖 4096 字节新会话库、去索引、SQLite 摘要创建/更新/并发/重载/删除、pb 不创建和进程存活；`sqlite-lock-recovery.json` 另证实真实 `database is locked` 后无需重提交恢复。用户明确豁免独立审计。完整候选已换装，PID 62136 的 35 个内存跨度与候选一致。该 PID 完成 1200 秒生产观察：本地认证 API 报 `hasValidAuth=true`、`hasToken=true` 且失败旗标全 false；无 panic/fatal/未登录标志；pb 大小与 mtime 不变；start/end WAL 路径并集净大小 -145712 B。进程 I/O 写 309446176 B 包含网络 I/O；Clash 双快照对终点仍可见连接给出上传下界 118831274 B，其中 `play.googleapis.com` 87297025 B、`daily-cloudcode-pa.googleapis.com` 31476287 B。关闭及窗口内完全短命连接未计，长期物理写入降幅仍未验证。

## 2.21.1 页大小与历史决定

历史逆向与隔离运行记录：2.21.1 原版在 `dbtrajectory.setPageSizeAndWAL` 执行 `PRAGMA page_size = 32768`，再切换 `journal_mode = WAL`；字面量在该原版中唯一，文件偏移 50843862，VA `0x14307dad6`。`antigravity-log-append-patch/patch-2.21.1-pagesize.py` 将它同长改为 `PRAGMA page_size = 4096 `（尾随空格，历史记录为 4 字节变化）。记录中的原版新库为 32768 字节页，候选新库为 4096 字节页，均 WAL；生产观察也区分补丁前旧库与之后新库。

该改动不迁移已有 32768 字节页库；用户曾明确不做旧库 VACUUM，**2026-10-12 该决定被推翻并已完成全量迁移**：16 个 32768 页库（6 个补丁前遗留 + 10 个 2.22.0 真空期新生——main.log 证实官方 2.22.0 于 15:25 quitAndInstall，原版运行至 16:48 换登录专用版，19:11 完整候选加载；其间 17:25–18:46 所建）经离线 VACUUM 迁为 4096 页，逐库行数比对与 integrity_check 通过，备份为同目录 `*.bak-pre-pagesize-20261012`。已知瑕疵：备份先于 checkpoint 执行，a5095fbf 备份是比活库少 10 行的 pre-checkpoint 快照（活库数据无损，回滚该库时须注意）；固化脚本已加 checkpoint-先备份与运行闸门。迁移工具与流程固化在 `antigravity-log-append-patch\migrate-32k-pagesize.py` 及 patch-port Skill 第 5 节“真空期残留清扫”。旧页“2.21.1 之前建的会话库是 4096 页”仅属当时本机记录，不是所有版本或旧库的保证。

历史查询汇总中 `gen_metadata.data` 均值约 6.2 KB、`steps.step_payload` 均值约 9.0 KB，反驳该批样本“单步普遍约 700 KB”的前提，不证明其他会话没有大行或锁争用。旧页另述极值 966 KB、>95% 为小行，本轮未核原查询和“小行”阈值，保留为历史未独立验证描述。由均值推“400～500 步满 1000 帧”、固定“500% 写放大”或“4KB 彻底消除”的旧推断不成立为已验证结论；同帧数换页大小只是算术反事实，实际脏页数也可能改变。

## summaries.pb 与方案 A/B/C（方案 B/C 已于 2026-10-14 退役）

历史写入链为 `jetbox_summaries_store.Start.func1` 的 1.0s Ticker → `flushBatch` → `(*Store).persist` → `fs.Path.AtomicWrite`，有更新时在 SQLite `conversation_summaries.db` 之外重写 pb。

- 方案 A（保留）：将 `Store.Start.func1` ticker 从 1.0s 改为 4.0s（2.23.0 VA `0x14230886f`），配合第四层 `(*Store).persist` 的 `proto.Equal` 快照去重，无摘要变化时不重写 `.pb`。
- 方案 B（2026-10-14 退役）：曾将 `flushBatch` 的 `call persist` 改为 `31 c9 90 90 90`。2026-10-14 反汇编 `(*Store).Init`（`0x142300e40`）与 `(*Store).scanAndRefresh`（`0x142304a40`）证实：1) 启动时 `Store.summaries` 与 `Store.fileModTimes` 唯一从 `agyhub_summaries_proto.pb` 加载，随后 `Init.func3`（`0x1423080e0`）调用 `UpsertBatch` 把 `.pb` 中的旧未归档状态覆写回 `conversation_summaries.db`，导致归档对话重启后复活；2) `.pb` 的 `fileModTimes` 冻结后，每次启动 `scanAndRefresh` 对所有冻结后修改过的 `.db`（13 个共 255 MB）调用 `recomputeAndStore` 全量反序列化 steps，导致启动转圈 11–19 分钟；3) 第四层将 `runtime.mapclear(store.dirty)` 移入 `(*Store).persist` 的 `ack` 标签，旁路 `persist` 导致 `store.dirty` 永不清空、每 4 秒重复刷库。
- 方案 C（2026-10-14 退役）：曾去掉 `status`/`step_type` 的 gorm `index` 标签并在 `configureSQLiteConn` 中 `DROP INDEX IF EXISTS idx_steps_status; DROP INDEX IF EXISTS idx_steps_step_type`。由于 `conversations\*.db` 已通过 NTFS Junction 位于 E 盘（C 盘 0 写入），而删索引导致 `StepIndicesByType`/`StepIndicesExcludingStatuses` 退化为全表扫描（92 MB 会话库单次查询 23–28 ms），已于 2026-10-14 退役并恢复全部会话库索引。

## 采样解释与未验证项

历史绝对值与方法保留在 `.agentdocs/notes/2026-10-09-antigravity-pagesize-write-observation.md`：14:52 psutil 约 0.56 MB/s；15:29 纯 4096 页新会话约 0.299 MB/s；16:50 方案 A 约 9.35 MB/60.4s（0.155 MB/s）、pb 4 次；17:41–17:44 方案 B 记录 pb 0 次、SQLite step 536→560；17:47 方案 B 约 0.257 MB/s。均是旧窗口，不是本轮测量。

各窗口活动量、会话和组合不同，不能串成 47%/48%/72% 或固定 75% 的补丁因果降幅，不能宣称整体写入已解决。pb 次数、进程 I/O、WAL 帧、文件净增长与设备写入不是同一指标。永久 ETW 与 psutil 在部分窗口约 2.2～3 倍的差异未解，不用作换算系数；ETW FileIO 请求不是物理盘写，更不是 NAND 写。

2.21.1 的旧 summary native/GC 校验只绑定旧 `candidate-summary.exe`，不覆盖后续组合。2.23.0 当前组合已有精确静态、普通/GC native、SQLite 锁恢复、内存加载、登录和 319/319 全库 4K 证据；文件名和构建 `installed:false` 仍不能替代部署报告。2.22.0 的 1200 秒窗口只属历史版本，不外推到 2.23.0；进程 I/O、活跃连接下界或 WAL 净大小都不换算成物理盘写。去索引查询性能、2.23.0 长期稳定性、长期物理减写及未来官方更新下的路径/自愈效果仍需各自证据。

[Evidence]
- 2.28.2：`antigravity-log-append-patch/build-2.28.2/package-verification.json`、`port-build.json`、`port-static.json`、`full-native-regular.json`、`full-native-gc.json`、`full-apply.json`、`full-loaded-verification.json`、`full-auth-status.json`、`full-databases.json`，以及实机 Keeper pins、计划任务结果与换装日志。
- `.agentdocs/notes/2026-10-09-antigravity-pagesize-write-observation.md`：旧安装、页大小及 A/B 采样，含窗口不可直接比较的限制；本次仅增加记录解释边界。
- `.agentdocs/done/11a22505-78af-4c7d-bc7e-b271ab312288.dag.md`、`.agentdocs/done/bceb787d-6c26-4b1c-9972-9d21e564e3a9.dag.md`：页大小与 A/B 阶段、行均值及用户旧库不迁移决定；阶段总结不替代独立行为证据。
- `.agentdocs/done/01a11b9d-2567-719d-bbf6-1fc6a3a838ad.dag.md`：另一轨道未重验、永久 ETW/psutil 和真实更新验证仍有缺口。
- `antigravity-log-append-patch/README.md`、`patch-2.23.0-pagesize.py`、`build-2.23.0/port-build.json`、`port-static.json`、`full-native-regular.json`、`full-native-gc.json`、`sqlite-lock-recovery.json`、`full-auth-status.json`、`full-apply.json` 与 `full-loaded-verification.json`；`C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1`：当前 2.23.0 精确组合、隔离验收、部署、登录和加载证据。
- `build-2.22.0/port-build.json`、`full-native-regular.json`、`full-native-gc.json`、`sqlite-lock-recovery.json`、`full-apply.json` 与 `full-loaded-verification.json`：2.22.0 历史组合与 1200 秒生产窗口证据。
- `antigravity-log-append-patch/build-2.21.1/port-static.json`、同目录 `port-native-regular.json`、`port-native-gc.json`，以及工程目录的 `verify-2.21.1-summary.py`、`verify-2.21.1-summary-native.py`：旧摘要候选的历史证据与验证器范围。
- 历史原始证据指针保留：`.tmp/ag-file-attr/PiAgAttr-0a1b2c3d4e5f60718293a4b5c6d7e8f9.json`、`.tmp/ag-file-attr/PiAgAttr-1b2c3d4e5f60718293a4b5c6d7e8f90a.json`、`.tmp/ag-wal-frames.py`、`.tmp/pagesize-isolated-test.py`；本轮未读取原始数据或执行这些脚本。
[Scope]
本机 Hub v2.28.2 当前完整组合，以及旧版本的历史补丁演进与观察，不外推其他版本或负载。2.28.2 的精确隔离验收、登录、全库 4K 和内存加载不证明长期生产稳定或物理写入降幅。历史结果只归属原版本与原观察窗口。
[Invalidation]
官方改变页大小、索引、摘要读写策略、Go metadata 或控制流；Keeper 未知 SHA 或 owner 版本/pins 不一致；旧库另行迁移/恢复索引。计数口径查明或修正时，重新审查对应测量解释，不追认证旧窗口为物理写入。
[Last Verified] 2026-10-30

