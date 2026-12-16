[Class] Cold Support
[Field] antigravity-uac
[Created] 2026-10-17
[Retrieval Trigger] Antigravity 终端环境下需要执行管理员提权操作、需要弹出原生 UAC 确认框、需要启动跨终端存活的常驻进程，或排查 `Start-Process -Verb RunAs` 报 ERROR_NOT_SUPPORTED 50 / `sudo.exe` 挂起无响应时。
[Claim]
- current：Antigravity 命令进程执行边界与桌面隔离机理：
  1) `language_server.exe` 通过 `google3/devtools/ai/sandbox/exebox.startNewJob` 启动的命令 shell 位于独立的 Windows Window Station / Desktop：`WinSta0\exebox-*`，而非用户的活动交互桌面 `WinSta0\Default`；
  2) 虽然 2.23.0+ 补丁已将 `exebox` 的 Job Object `LimitFlags` 由 `0x2000` 放行至 `0x2800`（`JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`），移除了 Job 级进程逃逸限制，但隐藏桌面隔离依然存在；
  3) 在 `WinSta0\exebox-*` 隔离桌面下直接执行 `Start-Process -Verb RunAs`，底层 `ShellExecuteEx` 无法获取交互桌面支持，立即报 `InvalidOperationException: The request is not supported. (Win32 ERROR_NOT_SUPPORTED 50)`；
  4) 在隔离桌面下直接调用 Windows 11 原生 `sudo.exe`，由于系统 Secure Desktop（`WinSta0\Winlogon`）的 UAC 凭据/确认框只能关联活动交互桌面 `WinSta0\Default`，进程会永久挂起等待用户响应直到超时。
- current：已实测验证的有效解决方案（双轨制）：
  1) **需要弹出原生 UAC 确认框并提权时**：
     - 使用临时一次性计划任务，显式指定 `New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited`；
     - `LogonType Interactive` 强制任务在当前登录用户的活动交互桌面 `WinSta0\Default` 上执行；
     - 任务内调用 `Start-Process -Verb RunAs`，即可在用户的真实屏幕上正常跳出原生 UAC 确认框；用户点击确认后以 Administrator 权限执行目标载荷；
     - 执行完毕后立即调用 `Unregister-ScheduledTask` 注销自愈，实现零残留；
     - 实测已通过 `Antigravity_UAC_Test` 验证（返回 `IsAdmin: true`，退出码 0，用户屏幕实际点击确认，状态 `passed`）。
  2) **无需提权、仅需跨命令存活或重启 Antigravity 自身时**：
     - 直接使用 `Invoke-CimMethod -ClassName Win32_Process -MethodName Create`；
     - 由系统服务 `WmiPrvSE.exe` 创建子进程，原生脱离当前命令会话的 Job Object `KILL_ON_JOB_CLOSE` 与 ConPTY 伪控制台生命周期；已在 2.23.0 与 2.23.1 重启中反复验证。
[Evidence]
- 失败证据：会话 `dacda573-01e1-4ecd-9998-fbd85e53dbf8` 中 `runas-diag.ps1` 报错 `The request is not supported (0x80131509)`；`sudo-diag.ps1` 挂起 40s 超时退出码 1。
- 成功证据：Procmon 60s 抓取（`run-capture-now.ps1` 与 `run-capture-meta.ps1`）两次经 `CWrite Elevate Once` 任务在 8 秒内拉起 Administrator 进程并加载 `PROCMON25` 驱动；独立测试 `run-uac-test.ps1` 成功在用户屏幕弹出 UAC 并返回 `{"User":"<HOST>\\<USER>","IsAdmin":true,"Time":"2026-10-17T16:06:38..."}`（任务 ID `task-1438`）。
- 规范文件：`C:\Users\<USER>\.gemini\GEMINI.md` 与 `C:\antigravity-patch-port\AGENTS.md`。
[Scope]
- 适用于 Windows 11 环境下的 Antigravity 2.23.0+ 终端环境。
[Invalidation]
- 若未来官方 Antigravity 架构变更为在用户交互桌面直接启动命令 shell，或引入原生内置提权 RPC 接口时，重核本页。
[Last Verified] 2026-10-17
