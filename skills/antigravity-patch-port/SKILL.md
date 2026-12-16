---
name: antigravity-patch-port
description: Antigravity Hub 官方升级、Keeper 报未知 SHA 或补丁回归修复时使用：核对并移植十五层 language_server.exe、零写浮窗与启动器补丁并闭环验收。不用于 agy.exe、独立数据库迁移或与升级无关的登录故障。
status: probationary
---

# Antigravity 补丁移植与验收

先认版本与现场，再认配方。实机状态以活体文件与 Keeper 锁定值为准；读取本 Skill 不自动授权构建、测试、换装、重启、改库或下载。

## 启动边界与唯一真值源

- **同版恢复 vs 新版移植**：Keeper 锁定的同版本被官方覆盖后自动恢复属于 Keeper 职责，不启动本流程；仅当 Keeper 报未知 SHA、存在未安装的真实新版 `pending` 包或补丁机制失效时进入移植。
- **固定路径**：
  - 补丁工程：`P = C:\antigravity-patch-port\antigravity-log-append-patch`（历史证据见 `P\README.md`；2.40.0+ 单入口 `patch-<ver>-l15.py` / `verify-<ver>-l15.py` / `verify-<ver>-l15-native.py`）
  - 零写浮窗与优雅退出：`C:\antigravity-patch-port\antigravity-zero-write-toast`
  - 防误删锁：`C:\antigravity-patch-port\antigravity-patch-lock\patch-lock.ps1`
  - 现役锁与外壳脚本：`C:\Users\<USER>\AppData\Local\CodexGuard\`（`antigravity-patch-keeper.ps1`、`antigravity-patch-sentinel.ps1`、`antigravity-env-launch.ps1`）

## 分支路由与按需参考

| 场景 | 路径 | 按需读取 |
|---|---|---|
| 官方升级 / 未知 SHA / 补丁回归 | 执行 **步骤 1 → 10** | 仅当某层断言漂移、改层实现或核对外壳契约时读 [`references/layers-and-shell.md`](references/layers-and-shell.md) |
| 停机换装、活体验收或分层回滚 | 进入 **步骤 7–8** 或回滚分支 | 执行前必读 [`references/swap-verify-rollback.md`](references/swap-verify-rollback.md) |

---

## 步骤 1：对象绑定与事件分类

并发采集：Keeper 5 项 pins（`$OriginalSha`/`$CandidateSha`/`$CandidateExe`/`$BackupCopyF`/`$AppAsarExpectedSha`）、`Antigravity.exe` ProductVersion、`certutil` SHA、`py -3.11 -B P\configure-nvidia-drs.py status`、5 条核心 Junction（程序本体在 `C:\AntigravityData\Programs\antigravity`，活跃 Hub Profile `.gemini\antigravity` 与 `AppData\Roaming\Antigravity` 在 `C:\AntigravityData\Profile\*`，`Temp`/`Guard` 与次级 Profile 在 `D:\AntigravityData\*`）、`InstallLocation`、应用/LS 路径与 PID/创建时间、有界日志、`D:\AntigravityData\Profile\AppData\Local\antigravity-updater\pending\Antigravity-x64.exe`。

分类决策：
- 磁盘 SHA 等于 `$CandidateSha` 且无待装 `pending` → 补丁已在场，仅核实机加载并结束。
- 磁盘 SHA 等于 `$OriginalSha` → 交 Keeper 同版恢复。
- 真实新版（已落地或 `pending` 待装）或机制失效 → 继续步骤 2。无新版时只报告现状；未知 SHA 保持原身份，异常先做只读诊断。

**Done when**：已绑定 `<prev>`（当前组合原版版本）与 `<ver>`（目标新版），确认进入新版移植。

## 步骤 2：并行准备

三路并行：
1. **授权集中核对**：对照有效授权一次补齐缺项（原版保全与候选构建写入、非 API 检查、审计模型六维、停机换装与关闭重启、数据库分支、文档持久化）。常备授权覆盖固定安装目标、既有配方与数值、指定检查与数据用途及模型六维；版本/SHA 变更不重问，其余任一维度变化即重核受影响项；关闭用户应用及不可逆动作执行前仍须单独确认。
2. **配方与差量核查**：以 Keeper `$CandidateExe` 与账本（`build-<ver>\port-build.json`；同版增量候选可并排暂存 `language_server.candidate-l15.exe` 与 `port-build-l15.json` 保留旧回滚基线）确定基线套件。基线在场时直接按步骤 3 映射参数，仅报错或改层时读 [`references/layers-and-shell.md`](references/layers-and-shell.md)。同步扫描新版新增 Go 包/函数及写盘/SQLite/WAL 边。
3. **窗口基线核查**：核 Junction、注册表、计划任务与有界日志，定出真空期（官方落地 → 最后未补丁进程退出）。若在 `pending` 启动前拦截，真空期为 0，免除步骤 7 离线 `VACUUM`。

**Done when**：授权闭环、基线套件与真空期边界已定。

## 步骤 3：原版保全与三路兼容分类

1. **保全原版**：获准后在 `P\build-<ver>` 保存新版官方原版并核对复制前后 SHA 一致（复用同 SHA 既有原版，拒绝覆盖不同文件）。新版仍在 `pending\` 时：核 `update-info.json` SHA512 匹配安装包 → 搜 PE 内 7z 签名 `37 7A BC AF 27 1C` 切出临时 `payload.7z` → 用系统 `tar.exe -xf payload.7z -C <临时目录> resources/bin/language_server.exe Antigravity.exe`（或 `7z.exe x -sccUTF-8` 并以 `errors='replace'` 解码）取出并核 SHA/版本后清理临时件。核既有 `py -3.11 -B` 与依赖就位。普通旧库 VACUUM、RAM 盘与无界终态丢弃型 `saveStepToDB` 停写均不属于本流程。
2. **映射两组参数并核全部 15 层**（机制不变量与外壳契约见 [`references/layers-and-shell.md`](references/layers-and-shell.md)）：
   - 组 1：`SOURCE_SHA`、`SOURCE_SIZE`、`build-<ver>` 路径；
   - 组 2：目标函数 `(entry, end)`、指令锚点、`Store`/`dbTrajectory` `rtype` 非指针偏移及 `protodes`/`flags_he` 只读零尾余量（历史分层分支保持原顺序分配并 `sync_pctab_bounds`）。
3. **三路分流**（用 `P\build-<ver>\recon-functions.py` 做 `pclntab` 规范化反汇编比对，按符号名比对调用目标）：
   - **`目标未动`**：全部目标函数入口/大小/规范化反汇编一致（整包字节差异大不构成漂移）→ 平移两组参数，一套跑完构建、测试与换装。
   - **`仅布局漂移`**：反汇编确认业务逻辑未变（仅尾声/窗口/PC 表重排）→ 仅修正报错层偏移与元数据后一套跑完。
   - **`官方逻辑改动`**：对报错层做 `<prev>` vs `<ver>` 差分——官方原生修复或废弃时凭一手证据报用户确认退役并保留原生验证；重写且问题仍在时汇报改法后再实施。

**Done when**：`build-<ver>` 原版 SHA 已锁，全部 15 层完成归类且无残缺层。

## 步骤 4：构建与离线完整验收

按顺序在 `P\build-<ver>\` 跑完四步（保持安装映像未动，`port-build*.json` `installed:false` 仅代表离线产物）：
1. `py -3.11 -B P\patch-<ver>-l15.py build` → `language_server.candidate-l15.exe` + `port-build.json`。
2. `py -3.11 -B P\verify-<ver>-l15.py candidate --version <ver>` → `port-static.json`（校验器独立解析候选，零 import 生成器防共同盲区；覆盖 spans、反向还原、`.reloc`、`pctab` 零别名、`flushBatchWithFinal` 5 张 PC 表、解码立即数模拟及退役项原生在位）。
3. 串行跑 `P\verify-<ver>-l15-native.py`（常规 + `--gc-stress` → `full-native-regular.json`、`full-native-gc.json`）、`P\build-<ver>\verify-opt2-sandbox.py`（`opt2-sandbox-verify.json`）与 `P\build-<ver>\verify-data-compatibility.py`（四阶段 `<prev> <-> <ver>` 双向兼容 → `data-compatibility.json`）。
4. `py -3.11 -B P\configure-nvidia-drs.py status` 确认与现行 DRS 策略一致（默认 `app_bound=false`、`max_fps=null` 走原生 VSync 自适应；仅用户明示限帧时 `ensure` 并核无 `idle_fps` 残留）。

**Done when**：四类 JSON 全部绑定新版候选 SHA，逐项按 `passed`/`producer-checked`/`failed`/`unverified` 如实标注。

## 步骤 5：发布准备与回滚就绪

与步骤 4 并行，终稿绑定候选 SHA 且不改生产状态：准备 Keeper 5 项 pins（保持单 UTF-8 BOM/CRLF/VBS/零写缓存且不回写 60 FPS）、哨兵 `antigravity-patch-sentinel.ps1` 4 项期望 SHA、防删锁 `patch-lock.ps1` `$ProtectedFiles` 新版路径三份草稿，以及成对回滚清单（`build-<ver>` 原版/候选 + Keeper `.bak-pre-<ver>`，同版 L15 另配 `rollback-<ver>-l15.ps1` + `.bak-pre-l15` + `.bak-pre-gomemlimit-*`；不做整目录安装备份）与窗口库/文档草稿。

**Done when**：所有草稿与迁移/换装/加载三类失败处置方案齐备。

## 步骤 6：独立审计或明确豁免

派独立 `Auditor` 审完整候选、源码与步骤 4 离线证据（聚焦证明范围缺口、共同盲区、安装与数据库后果）。仅获用户明确覆盖本次完整候选的豁免时跳过并标 `producer-checked`；无豁免时步骤 8 补切后活体定点终审。

**Done when**：取得 `GO` 结论或明确覆盖本次候选的豁免记录。

## 步骤 7：停机窗口（原子换装）

**执行前必读 [`references/swap-verify-rollback.md`](references/swap-verify-rollback.md)「停机窗口执行细则」与「`Restore-OnAbort` 四标志原子契约」。**

核心流向：UAC 解锁 `patch-lock.ps1 -Action unlock` → 优雅退出（`CloseMainWindow` 等 8s 刷 `pbDirty`）并禁用排空 Keeper →（若 `pending`）静默安装 `/S --updated /D=C:\AntigravityData\Programs\antigravity`（无 `--force-run`，零真空期）→ [条件] 仅真空期非 4K 库跑 `migrate-32k-pagesize.py` → 清同版 `pending\` + 重装 `antigravity-zero-write-toast\install.ps1` 并 `asar_patch.py verify` → **全部前置通过后**再更新 Keeper/Sentinel/`patch-lock` 并核单 UTF-8 BOM 与 PS 5.1 解析 → 启用并双跑 Keeper（在位换装置 `$SwapCommitted=$true` + 二次零写缓存命中）→ UAC 重锁 `patch-lock.ps1 -Action lock` 验 `allLocked=true` → `-Priority 4` 一次性任务拉起应用。

**Done when**：`$SwapCommitted=$true`、Keeper 双跑零写、`allLocked=true` 且应用已按 `Priority 4` 拉起。

## 步骤 8：加载确认与换装后闭环

**执行前必读 [`references/swap-verify-rollback.md`](references/swap-verify-rollback.md)「加载确认工具与四大硬门槛」。**

六项全部实机过关才进入步骤 9：
1. 活体进程绑定（版本/路径/PID/创建时间/`ReadProcessMemory` 全 spans/启动窗口日志）；
2. **登录硬门槛**（`GetAuthStatus` + `HasAuthToken` 实测 `hasValidAuth=true && hasToken=true` 且失败旗标全 false，零凭据泄露）；
3. **全库 4K 硬门槛**（`check-conversation-dbs.py` 以 `?mode=ro&immutable=1` 全量枚举 `conversations\*.db`，非 4K 清单为空且双索引齐全）；
4. **Keeper、浮窗与外壳硬门槛**（二次零写、进程含 `--force-prefers-reduced-motion` 与 `GOMEMLIMIT=1536MiB`、`asar_patch.py verify` 为 `verified: true`、`Enabled=0`、DRS 符合策略）；
5. **5 项监控闭环**（计划任务全景 / 快捷方式与浮窗挂载 / 5 条 Junction 与新版副作用 / 5–10s 只读稳态采样）；
6. **切后独立终审**（只读 `pro` 落盘 `build-<ver>\post-swap-audit.json` 并回填 `build-<ver>\full-apply.json`）。

**Done when**：六项硬门槛全绿，`post-swap-audit.json` 为 `GO` 且 `full-apply.json` 已回填。

## 步骤 9：同步交付

按实际结果更新 `P\README.md`、知识页与获准记录（历史日期与旧证据留在对应版本，十五层覆盖汇总在同一完整候选报告）；保留原版、候选、ledger、报告与回滚材料，清理本任务临时项；生命周期保持 `probationary` 不自动晋升。必要迁移未完成时仅宣布二进制部署完成，不宣布整体完成。

**Done when**：文档与候选报告按实测同步，历史证据未混记新版，临时文件已清理。

## 步骤 10：非阻塞收益观察

复用既有日报与 ETW（`antigravity-io-guard.ps1`、`system-write-daily-scan.ps1`），保持采集窗口完整不新增 watcher；日报仅复核收益，标清口径/版本/窗口/工作负载边界，无法归因的保持 `unverified`。`P\measure_production_io.py <秒>`（20 分钟窗口用 `1200`，须核前后 PID 与创建时间一致）另核授权与口径，不混用进程 I/O、WAL 净增长、文件请求与设备写入。
