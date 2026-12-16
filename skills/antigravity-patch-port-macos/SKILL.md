---
name: antigravity-patch-port-macos
description: macOS (Apple Silicon / Intel) 上 Antigravity 升级或首次减写改造时使用：核对 34 个 Go 符号、应用 L5/L6 安全基线与 ad-hoc codesign、装卸零写浮窗、注入 GOMEMLIMIT 并验收。不用于 Windows 或独立故障排查。
status: active
---

# Antigravity macOS 补丁移植与维护指南（2.41.1 十五层对照版）

先认版本与架构（`arm64` / `x86_64` / Universal Fat Mach-O），再认配方。

- **版本与实机边界**：本 Skill 与 `macos-toolkit/` 已同步至 Windows 现役 **2.41.1 十五层统一配方（L1–L13 + L14A/B/D/E + L15 + `GOMEMLIMIT=1536MiB` + 零写浮窗与 `db-rings`，向下兼容 `2.40.0`）**。`macos_patch_and_recon.py preview` 覆盖全部 **34 个 L1–L15 Go 符号 + 8 个官方原生化/接线探针（L2 / L14C / L4b / L15 `creationOptions`）**；因作者无 Mac 实机运行全套 `arm64` 汇编码注入与沙盒 GC 压测，`apply` 自动落盘架构安全基线（**L5 会话页 4K + L6 `4s` 节流，可选 `--ticker 2s`**）。
- **Mach-O 签名硬红线**：修改任何二进制字节前须按 SHA256 保全官方原版；**每次改写 Mach-O 后必须执行 `codesign --force --sign - <binary>` 生成 ad-hoc 签名**，否则 AMFI 在启动瞬间以 `SIGKILL (EXC_CRASH / Code Signature Invalid)` 杀进程。
- **进阶层按需参考**：需要手工移植进阶汇编码层（L14A/B/D/E、L15 TTL、L13A、L11/L13B、L12、L10、L9、L4、L1）或核对 `arm64`/`x86_64` 移植规格与跨平台红线（如 `0x7ffe0320` → `CNTVCT_EL0`）时，先读 [`references/layers-macos.md`](references/layers-macos.md)。

## 1. 路径与环境定位

- **应用包默认路径**（`AGY_APP_PATH` 可覆盖）：`/Applications/Antigravity.app`（或 `~/Applications/Antigravity.app`）
- **Language Server 二进制**（`AGY_LS_PATH` 可覆盖）：`/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm`（或同目录 `language_server` / `language_server_macos_x64`）
- **Electron 资源目录**：`/Applications/Antigravity.app/Contents/Resources/app.asar`（零写浮窗放同目录 `toast-overlay/`）
- **Hub 数据根目录**（`AGY_GEMINI_DIR` 可覆盖）：`~/.gemini/antigravity`
  - 会话数据库：`~/.gemini/antigravity/conversations/*.db`
  - 摘要文件与库：`~/.gemini/antigravity/agyhub_summaries_proto.pb`、`~/.gemini/antigravity/conversation_summaries.db`
- **用户设置与日志**：`~/Library/Application Support/Antigravity/logs/`

## 2. 标准执行顺序

1. **新版本首启预热（防 ShipIt / `syspolicyd` 报“已损坏”）**：
   - 官方刚更新完 `Antigravity.app` 后，**先原版启动一次**让 `language_server` 拉起并落盘策略缓存，再完全退出 Antigravity。
2. **只读侦察（`preview` — 34 符号十五层体检 + L2/L14C/L4b 原生化与 L15 `creationOptions` 探测）**：
   ```bash
   python3 macos-toolkit/macos_patch_and_recon.py preview
   ```
   **Done when**：核对 `matched_target_count == 34 / 34`、`recon_anchors.l2_native_retired`、`recon_anchors.l14c_native_retired`、`recon_anchors.l15_creation_options_present`、`journal_size_limit_pragma.count == 1`、`l14b/l14e/l15` 锚点及 `patches`。
3. **停机备份与安全基线换装（`apply`）**：
   - 完全退出 `Antigravity` 与 `language_server`；
   - 运行 `python3 macos-toolkit/macos_patch_and_recon.py apply`（默认 L5 4K + L6 `4s`；已手工移植 L14A 时加 `--ticker 2s`）：自动备份 `<binary>.original.bak`、双检可逆、写入并执行 `codesign --force --sign -` + `codesign --verify`。
4. **（可选）安装零写盘浮窗 + `db-rings`**：
   ```bash
   python3 macos-toolkit/install_toast_mac.py status
   python3 macos-toolkit/install_toast_mac.py install
   ```
   若检测到 `EnableEmbeddedAsarIntegrityValidation=1`，脚本自动中止避免破坏签名校验。
5. **存量数据库迁移与摘要库死 FTS5 瘦身**：
   - 离线迁移存量 32K 会话库：`python3 macos-toolkit/migrate_32k_pagesize_mac.py`
   - 已启用 L10 停写 FTS5 且 `conversation_summaries.db` 含大量冻结死 FTS 数据时，先干跑再瘦身：
     ```bash
     python3 macos-toolkit/compact_summaries_fts_mac.py --dry-run
     python3 macos-toolkit/compact_summaries_fts_mac.py
     ```
     脚本先通过 SQLite 在线 `backup()` 生成并校验 `.bak-pre-fts-compact-*` 备份，再执行 `DELETE FROM conversations_fts` + FTS5 `'rebuild'` + `VACUUM` + `wal_checkpoint(TRUNCATE)`，保留空表结构与全部摘要行。
6. **带 `GOMEMLIMIT=1536MiB` 与减动效启动**：
   ```bash
   ./macos-toolkit/launch_antigravity_mac.sh
   ```
   平时从 Dock/Spotlight 启动时，在登录会话执行一次 `./macos-toolkit/launch_antigravity_mac.sh --set-launchctl` 注入 `GOMEMLIMIT=1536MiB`。
7. **换装后 5 项只读验收清单（严禁仅看哈希）**：
   运行 `python3 macos-toolkit/check_conversation_dbs_mac.py`（全程 `?mode=ro&immutable=1`，零新增 `-shm`），逐项核清：
   1. **IO 与库健康**：全部 `conversations/*.db` 为 `4096` 页且双索引齐全；核 `freelist`、`gen_metadata` 最大行与 `executor_metadata` 占比；
   2. **WAL 不膨胀**：核 `active_wal` 非零个数与总 MiB，空载静置无持续新增 WAL；
   3. **无重复拉取**：`lsof -iTCP -sTCP:ESTABLISHED -p <ls_pid>` 无异常外网连接暴增，空载无定时重扫磁盘读循环；
   4. **日志不刷屏**：`~/Library/Application Support/Antigravity/logs/` 静置增量近 `0 B`，`~/.gemini/antigravity/crashes/` 无崩溃日志；
   5. **低 CPU 与可控内存**：`ps -o pid,%cpu,rss,command -p <ls_pid>` 稳态低 CPU、RSS 受 `GOMEMLIMIT=1536MiB` 与 L15 控制。

**Done when**：5 项实机只读验收全绿（进阶层须先在目标 Mac 反汇编核对并在隔离环境跑通后再部署）。

## 3. 回滚流程

完全退出 Antigravity：
```bash
python3 macos-toolkit/macos_patch_and_recon.py rollback
python3 macos-toolkit/install_toast_mac.py uninstall   # 如安装了零写浮窗
```

## 4. 已知风险（Mac 实机踩坑记录）

- **新版 `.app` 未首启就改包内 `language_server` 或 `app.asar`**：ShipIt 刚替换完新版 `Antigravity.app` 立刻修改包内文件会在首启弹“已损坏”，并在目录 inode 记下拒绝记录（`syspolicyd` 首启校验整包 `CodeResources`）。处理：新版先用原版首启一次，等 `language_server` 拉起后再打补丁；已被拦截则先 `rollback`，再用 `ditto --noextattr` 复制出新 inode 的 `.app` 预热后再改。
- **SSH 会话直接写 `/Applications/*.app` 包内文件**：报 `Operation not permitted`（`kTCCServiceSystemPolicyAppBundles`），因 TCC 责任进程仍是 `sshd-keygen-wrapper`。处理：把命令写成 `/tmp/*.command`，用 `open -a Terminal /tmp/*.command` 交给 `Terminal.app` 执行。
