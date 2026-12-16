# 停机窗口、活体验收与分层回滚

本参考在进入步骤 7（停机窗口）、步骤 8（加载确认与监控闭环）或执行回滚前读取。

## 停机窗口执行细则（正常路径一次）

入窗口前重核当前安装 SHA、更新竞争（窗口外材料停机后须复核）、暂存候选、pins 与回滚配对就绪；确认关闭/重启、迁移与换装授权（不可逆动作执行前仍须新确认）。

模板脚本：`P\build-<ver>\swap-<ver>.ps1`（升级换装）、`swap-<ver>-l15.ps1`（同版增量热换装）、`post-swap-verify.py` / `post-swap-verify-l15.py`。

按以下原子顺序执行：
1. **解锁防删锁（UAC）**：`powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\antigravity-patch-port\antigravity-patch-lock\patch-lock.ps1 -Action unlock`（解除 `High Mandatory Level` 物理锁）。
2. **优雅停服与排空 Keeper**：对主窗发 `CloseMainWindow` 等待 8s 让 L14A 刷出 `pbDirty`，确认全部写者进程退出；备份活体 Keeper（`.bak-pre-<ver>`）并禁用、排空 `Antigravity Patch Keeper` 消除换装竞争。
3. **静默安装原版（仅 `pending` 包升级）**：执行 `/S --updated /D=C:\AntigravityData\Programs\antigravity`（不带 `--force-run`，装完不自动拉起应用，真空期为 0，免除离线 `VACUUM`）；核验 `Antigravity.exe` 版本、官方 `language_server.exe` 与 `app.asar` SHA 及全部核心 Junction。
4. **条件离线迁移（仅存在真空期残留非 4K 库时）**：停机后重新核定窗口库清单，在无活跃写者下用 `P\migrate-32k-pagesize.py` 加精确目标列表逐库执行 checkpoint → 备份 `db+wal+shm` → 迁移 → `integrity_check` + 逐表行数比对。迁移失败区分「未写入 / 已可靠恢复 / 数据未明」，数据未明时阻断启动并停止换装。
5. **清理 `pending` 与重装浮窗**：核验 SHA512/SHA256 匹配后清理同版 `pending\` 安装包；执行 `C:\antigravity-patch-port\antigravity-zero-write-toast\install.ps1` 并核 `asar_patch.py verify` 返回 `verified: true`；核验启动器参数与 `configure-nvidia-drs.py status`。
6. **前置全绿后再更新守护**：调用 `patch-live-keeper.py` 更新活体 Keeper 五项 pins（含 `$AppAsarExpectedSha`）；同步 `antigravity-patch-sentinel.ps1` 四项期望 SHA（`$ExpectedLsSha`/`$ExpectedOrigLsSha`/`$ExpectedAsarSha`/`$ExpectedOrigAsarSha`）与 `patch-lock.ps1` 新版 `build-<ver>` 路径；核验全部含中文 `.ps1` 保持单 UTF-8 BOM、CRLF 且 PowerShell 5.1 零错解析。
7. **启用并双跑 Keeper**：首跑按「已知原版」分支就地换上候选，核 `$Ls == $NewCand` 且 `$LsOrigBak == $OrigSha` 后置 `$SwapCommitted = $true`；紧随二次运行验证 `antigravity-patch-keeper-state.json` 缓存命中，`logDelta=0 stateTicksDelta=0` 零写。
8. **重新上锁（UAC）**：执行 `patch-lock.ps1 -Action lock` 并核 `patch-lock.ps1 -Action status` 返回 `allLocked=true`。
9. **Priority 4 重启与切活采样**：注册一次性重启计划任务（显式传入 `-Settings (New-ScheduledTaskSettingsSet -Priority 4)`，防默认 `Priority 7` 后台优先级导致前台卡顿）启动应用；跑完 `post-swap-verify.py` 与 10 秒运行态采样后注销临时切活任务。

### `Restore-OnAbort` 四标志原子契约

`swap-<ver>.ps1` 维护 `$KeeperDisabled`、`$KeeperPatched`、`$InstallerStarted`、`$SwapCommitted` 四标志，由 `Fail` 与 `trap` 共用 `Restore-OnAbort`。在 `$SwapCommitted=$true` 前发生任何异常时：
1. 若 `$KeeperPatched` 为真，立即从 `.bak-pre-<ver>` 还原活体 Keeper；
2. 若 `!$InstallerStarted` 或磁盘 `language_server.exe` 仍匹配旧版 `$ValidPrevShas`，安全恢复启用 `Antigravity Patch Keeper`；
3. 若磁盘文件已脱离旧版，保持 `Antigravity Patch Keeper` 禁用并在日志指引运行 `rollback-<ver>.ps1 -Execute`，杜绝旧版 Keeper 与新版或半安装态冲突。换装失败保留未知映像，按配对方案恢复。

---

## 加载确认工具与四大硬门槛

### 现成核验工具（位于 `P` 或 `P\build-<ver>`，缺失按职责重建）

- `P\measure_production_io.py <秒>`：自动解析 Keeper 锁定候选及生成器 `LEDGER`（兼容 2.40.0+ 统一套件与历史分层套件），报告磁盘/内存 spans、LS 写字节、task-log 与 WAL 增量（20 分钟窗口传 `1200`，前后 PID 与创建时间须相同）。
- `P\check-conversation-dbs.py`：以 `?mode=ro&immutable=1` 全量只读核对 4K 页大小与双次级索引。
- `P\build-<ver>\post-swap-verify.py`：一站式终验——内置本地认证探针（消费 `ANTIGRAVITY_CSRF_TOKEN` 环境变量，仅输出 PID/路径/布尔；调 PS 5.1 子进程用 `utf-8` + `gb18030` 回退防中文路径 CP936 报错）、`ReadProcessMemory` 全 spans、4K 全库、浮窗/DRS/Keeper/Sentinel/`patch-lock`。
- `P\build-<ver>\rollback-<ver>.ps1`：校验并执行整包回滚至 `build-<prev>\Antigravity-x64.<prev>.exe` + 配对 Keeper。

### 1. 活体进程与登录硬门槛

- 分别取证磁盘在场与实际加载：绑定新 LS 版本、路径、PID/创建时间、内存 spans、启动窗口日志（按实际日志契约定位文件 token 提示、`Auth succeeded` / `You are not logged into`，确认零 `panic`/`fatal`/异常自动重启及 task/fs/token-storage 错误；token 文件只查存在/大小/mtime）。
- 调用新 LS 本地 `GetAuthStatus` 与 `HasAuthToken`，要求 `hasValidAuth=true`、`hasToken=true` 且全部失败旗标为 `false`。探针绝不打印完整 `CommandLine`、token 或响应秘密。任一项不满足即整体未完成，继续修当前版本 file-token 链，不通过删凭据、要求用户重登或“日志无报错”过关。

### 2. 全库 4K 硬门槛

- 使用不可变只读连接 `?mode=ro&immutable=1`（严禁普通 `?mode=ro`，避免扫库时顺带创建/触碰 `.db-shm`）逐个枚举 `conversations\*.db` 并执行 `PRAGMA page_size`。
- 报告总数、4096 数量与非 4096 精确清单；仅当非 4096 清单为空且双次级索引齐全才通过。native 新库检查、抽样或旧版结果均不替代本次全量实机核查。发现非 4K 库即整体未完成，迁移仍走步骤 7 的独立授权流程。

### 3. Keeper 双跑与外壳一致性硬门槛

- 确认 `antigravity-patch-keeper.ps1` 保持单 UTF-8 BOM、CRLF、`LastTaskResult=0`；首跑日志记录 `installed=<OriginalSha>` + `state=applied patch in place; active on next language_server spawn`（或巡检 `installed=<CandidateSha>` + `state=patched ok`）；二次运行命中缓存实现零日志、零状态文件重写。
- 磁盘候选 SHA 等于 `$CandidateSha`；`Antigravity.exe` 主进程含 `--force-prefers-reduced-motion`、`--disk-cache-size=67108864`、`--disable-renderer-accessibility` 与 `--disable-features=Btm,DIPS`，现网 `language_server.exe` 继承 `GOMEMLIMIT=1536MiB` 与 `PYTHONDONTWRITEBYTECODE=1`；`resources\app.asar.original.bak` 与 `resources\toast-overlay\bootstrap.js` 在位、`asar_patch.py verify` 为 `verified: true`、`Enabled=0`、`configure-nvidia-drs.py status` 符合策略。

### 4. 换装后 5 项监控闭环 + 切后 `pro` 独立终审

全部核清后才进入步骤 9 同步交付：
1. **计划任务与守护全景**：枚举全部匹配 `Antigravity|Codex|Guard` 的计划任务（对空 `LastRunTime`/`NextRunTime` 做空值保护），确认一次性任务 `Antigravity Swap <ver>` 与 `Antigravity Relaunch Once` 已注销；确认周期/登录任务 `Antigravity Patch Keeper`、`Antigravity Patch Sentinel`（仅登录与启动 Antigravity 被动触发、无定时轮询，核四项期望 SHA/`toast-overlay` 16 文件/`Keeper` 任务态/`Enabled=0`/启动器 5 项标志，且 `D:\AntigravityData\Guard\patch-alert.json` 不存在）、`Antigravity IO Guard`、`Codex Log Guard`、`Codex-Reclaim-Stale-Tools`、`OpenCode IO Guard` 均为 `Ready` 且 `LastTaskResult=0`；确认 `patch-lock.ps1 -Action status` 返回 `allLocked=true`（`35/35`）；确认常驻任务 `Codex C Drive Watcher`、`Codex E AGENTS Watcher` 为 `Running`（`267009`）且 `CodexCDriveWatcher.exe` 存活。
2. **快捷方式与浮窗挂载**：确认开始菜单与桌面 `Antigravity.lnk` 均指向 `wscript.exe` + `antigravity-env-launch.vbs`（未被安装器改回直指 `Antigravity.exe`）；`resources\toast-overlay\` 与 `antigravity-zero-write-toast\app\` 全量逐字节零差异（排除 `.bak-*`）；现网窗口树已挂载 `Antigravity DB Rings`（`db-rings-pos.json` 可见）；`Enabled=0`；DRS 符合策略。
3. **5 条核心 Junction 与新版副作用**：核验 `Programs\antigravity`、`.gemini\antigravity`、`Roaming\Antigravity`、`Local\Antigravity`、`Local\antigravity-updater` 均指预期 A/E 卷；`pending\` 已清空且无 `language_server.displaced-*` 残留；检查新版新增二进制或门控目录（如 `agy-desktop-helper.exe`、`memory/`、`memory-cache`）未向 C 盘静默漏写或创建非 4K SQLite 库。
4. **低耗守护与 5–10s 只读稳态实测**（限定单次只读 `stat`/进程计数器，不新增常驻轮询）：核 `D:\AntigravityData\Guard\antigravity-patch-keeper-state.json` 命中新版、`antigravity-io-guard.ps1` 仅 `stat` `*-wal` 并带 `1 MB` 轮转去重、`db-rings-monitor.js` 保持 `LS_THROTTLE_MS=30000` 与 `protoCache` `mtime+size` 跳过读盘；核 `main.log` 含 `[AutoUpdater] Up to date (<ver>)` 且 `pending\` 为空无重复拉取，`language_server.log` 命中 L1 双点 `Using file-based token storage` 且零 `panic:`/`fatal`/`[LS Auth Telemetry]`/`play.googleapis.com` 重试；稳定后跑单次 5–10s 只读采样，核逐进程 CPU（`LS`/`Antigravity`/`CodexCDriveWatcher` 无空载高占）、写盘速率近 `0`、`conversations\*.db-wal` 与 `.pb`/`conversation_summaries.db`/`-wal` 空载重写为 `0`、核心日志增量为 `0 B` 且体积受控。
5. **切后独立终审**：派严格只读 `pro` 复核活体进程、内存 spans、认证/4K 全库、守护监控与回滚锚点，落盘 `build-<ver>\post-swap-audit.json` 并回填 `build-<ver>\full-apply.json`（`PostSwapLiveAudit` 与 `Acceptance`）。

---

## 回滚分层

回滚须具备覆盖具体目标的授权，未知安装 SHA 保持不动。统一前置：禁用 Keeper 自动重装、确认无进行中的换装、核对待恢复映像/Keeper 配对与安装 SHA；只替换已识别的当前候选，保留更新器竞争产生的新对象。

- **回官方原版**：恢复本版本已校验的官方 `language_server.exe`（需撤销驱动限帧时执行 `configure-nvidia-drs.py rollback`），保持 Keeper 禁用（除非用户明确要求重新打补丁；恢复旧 Keeper 后立即启用会重新打补丁，不属于回原版）。需同时撤销浮窗时，关闭应用后执行 `C:\antigravity-patch-port\antigravity-zero-write-toast\uninstall.ps1` 按 SHA256 将 `app.asar.original.bak` 还原为 `app.asar` 并移除 `resources\toast-overlay\`。
- **回上一完整候选**：按对应 `build-<ver>\full-apply.json` 记录恢复映像与配对 Keeper，校验 `$CandidateExe` 指向的实际文件 SHA 等于所选 `$CandidateSha` 后再按获准范围启用。严格按精确 SHA 配对恢复，不仅凭备份文件名恢复，不混配旧摘要候选、登录专用候选、Scheme A/B、不同官方版本与当前组合。
- **数据库边界**：程序回滚不恢复已删除索引、不改变既有页大小，也不补回已停止更新的 `.pb` 文件。索引重建属独立授权的数据库操作；窗口期残留库按步骤 7 条件迁移分支处理。若回退到的原版再次依赖 `.pb` 读取，须先验证 SQLite 与旧 `.pb` 对账恢复。
