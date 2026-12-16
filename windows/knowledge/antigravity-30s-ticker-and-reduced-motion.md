[Class] Cold Support
[Field] antigravity-write
[Created] 2026-11-20
[Retrieval Trigger] 排查或移植 Antigravity 30.0s 摘要批刷尾部跳板（Store.Start.func1 / 5 张 Go PC 表）、单应用 `--force-prefers-reduced-motion` 启动开关、A: NVMe 与 E: HDD Profile 放置取舍、或验证 Windows 全局动效/开始菜单快捷方式自愈边界时读取。
[Claim]
Antigravity 2.33.0（2026-11-19/20）在 <HOST> 上的迁移、30.0s 摘要节流跳板与单应用减动效方案及操作边界：
1. **NVMe vs HDD Profile 取舍**：活跃核心 `.gemini\antigravity`、`AppData\Roaming\Antigravity` 与 Chrome 缓存迁至 `C:\` NVMe，`Temp`/`Guard`/`antigravity-updater` 及次级目录留 `D:\` HDD；旧 HDD 副本已删释放 `+19.74 GiB`。原因：HDD 重建库碎片高达 `21,375 extents`、46.2h 累计读等待 `36.8 min`（vs NVMe `83 ms`），而打完九层补丁后 Antigravity 真实落盘仅约 `1.0–3.5 GiB/天`。
2. **`Store.Start.func1` 30.0s 尾部 15 字节跳板（Layer 6）**：将批刷间隔由 `4.0s` 升级为 `30.0s`（`30_000_000_000 ns = 0x6fc23ac00`，突破 32 位 `mov eax, imm32` 的 `4.295s` 上限）。在 `Store.Start.func1 +0x6f`（`0x14291f34f`）跳转尾部 `27 B` `int3` 垫片 `+0x1a5`（`0x14291f485..0x14291f494`）执行 `movabs rax, 0x6fc23ac00; jmp +0x74`，原 `+0x74 call time.NewTicker` 与 `Store.Stop`/`ctx.Done` 同步 `flushBatch` 路径保持不动；5 张 Go PC 表（`pcsp` `0xc041150` / `pcln` `0xc041170` / `pcdata0=-2` `0xc0411b0` 分配在 `protodes` 对齐空洞，`pcfile` `0x66034f8` 去重复用、`pcdata1` `0x6d7a9d4` 原位扩展留 `.rdata` `pctab`）覆至 `+0x1b4` 并同步 `moduledata.pctab` len/cap（`0x7ae1ad8`）。此举将 `971.7 KB` `.pb` 活跃整文件重写上限由 `15 次/分`（`14.23 MiB/min`）压至 `2 次/分`（`1.90 MiB/min`，`-86.7%`，相对官方 `1.0s` 降 `96.7%`）；仅影响摘要缓存与最多 `30s` 异常强杀滞后，不延后对话正文 `.db` 落盘，正常退出零丢失。
3. **单应用 `--force-prefers-reduced-motion` 减动效**：`Antigravity.exe` 原生编入该 Chromium 开关（`0xd7cef00`），仅通过 `C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1` 传参注入主进程，停掉高耗 `-webkit-mask-position` `"Working"` 流光软件重绘；**100% 保留 Windows 全局动效，完全不触碰 Chrome**。
4. **两条实机运维陷阱边界**：
   - **隔离桌面 `SPI_GETCLIENTAREAANIMATION` 误判**：在 Antigravity 命令沙盒隔离桌面（`WinSta0\exebox-*`）内调用 `SystemParametersInfoW(0x1042)` 会返回假 `0`；核查全局动效真值须读 `HKCU\Control Panel\Desktop\UserPreferencesMask`（bit 18 `ClientAreaAnim` / bit 1 `MenuAnim`）与 `WindowMetrics\MinAnimate`。
   - **开始菜单快捷方式启动刷新**：应用重启可能将 `Start Menu\Programs\Antigravity.lnk` 刷回直指 `Antigravity.exe`，由 `antigravity-patch-keeper.ps1` 每小时 `:27` 自动修回指向 `antigravity-env-launch.vbs`。
[Evidence]
- `antigravity-log-append-patch/build-2.33.0/{port-build.json,port-static.json,full-native-regular.json,full-native-gc.json,independent-audit.json,full-apply.json}`；`01a1...` 历史及本会话 `.agentdocs/notes/2026-11-20-antigravity-2.33.0-30s-and-reduced-motion-evidence.md`。
- 实机同机活跃窗对照：`Antigravity` `renderer` IPC `13.79→2.36 MiB/s`（`-83%`）、`gpu-process` CPU `30.0%→8.0%`（`-73%`）、`renderer` CPU `53.4%→30.5%`（`21.5m` 均值 `14.6%`）、`dwm.exe` `120.6%→62.1%`；`UserPreferencesMask=9e1e078010000000`、`MinAnimate=1`。
- 社区对照（Google AI Developers Forum `#192071` Win11 DevTools 16s）：减动效降 `renderer` CPU `86%–89%`、样式重算 `58→88/s` 降至 `4/s`。
[Scope]
Windows 11 26H2 主机 `<HOST>` 上的 `Antigravity` 2.33.0+、`CodexGuard` 启动与守护脚本、`C:\AntigravityData` 与 `C:\antigravity-patch-port\antigravity-log-append-patch`。
[Invalidation]
官方未来移除 `--force-prefers-reduced-motion` 支持、或重编译 `Store.Start.func1` 尾部 `<15 B` 垫片/变更 `.pb` 批刷架构、或已完成 24h 物理降写实测并更新收益状态时重写或补充本页。
[Last Verified] 2026-11-20
