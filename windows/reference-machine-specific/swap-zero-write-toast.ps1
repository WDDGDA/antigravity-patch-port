param(
    [switch]$DryRun,
    [int]$WaitSeconds = 12
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ProjectDir = 'C:\antigravity-patch-port\antigravity-zero-write-toast'
$AppDir = Join-Path $ProjectDir 'app'
$BootstrapJs = Join-Path $AppDir 'bootstrap.js'
$PatchScript = Join-Path $ProjectDir 'asar_patch.py'
$InstallScript = Join-Path $ProjectDir 'install.ps1'
$UninstallScript = Join-Path $ProjectDir 'uninstall.ps1'

$InstallRoot = 'C:\AntigravityData\Programs\antigravity'
$AgExe = Join-Path $InstallRoot 'Antigravity.exe'
$ResourcesDir = Join-Path $InstallRoot 'resources'
$TargetAsar = Join-Path $ResourcesDir 'app.asar'
$BackupAsar = Join-Path $ResourcesDir 'app.asar.original.bak'
$OverlayBootstrap = Join-Path $ResourcesDir 'toast-overlay\bootstrap.js'

$LauncherPs1 = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1'
$LauncherVbs = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.vbs'
$PwshExe = 'C:\Program Files\PowerShell\7\pwsh.exe'
$LogPath = 'C:\antigravity-patch-port\.tmp\swap-zero-write-toast.log'
$SwapTaskName = 'Antigravity Toast Install'
$RelaunchTaskName = 'Antigravity Relaunch Once'

New-Item -ItemType Directory -Force (Split-Path -Parent $LogPath) | Out-Null
[System.IO.File]::WriteAllText($LogPath, '', (New-Object System.Text.UTF8Encoding($false)))

function Write-SwapLog([string]$Message) {
    $line = "{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message
    Add-Content -LiteralPath $LogPath -Value $line -Encoding utf8
}

function Fail-Swap([string]$Message) {
    Write-SwapLog "ABORT: $Message"
    throw $Message
}

function Assert-SingleUtf8Bom([string]$PathToCheck) {
    $bytes = [System.IO.File]::ReadAllBytes($PathToCheck)
    if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
        throw "missing UTF-8 BOM: $PathToCheck"
    }
    if ($bytes.Length -ge 6 -and $bytes[3] -eq 0xEF -and $bytes[4] -eq 0xBB -and $bytes[5] -eq 0xBF) {
        throw "double UTF-8 BOM: $PathToCheck"
    }
}

function Assert-Ps51Parse([string]$PathToCheck) {
    $ps51Mod = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $oldMod = $env:PSModulePath
    $env:PSModulePath = $ps51Mod
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $ps51Err = & C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -Command "`$t=`$null; `$e=`$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$PathToCheck', [ref]`$t, [ref]`$e); Write-Output `$e.Count" 2>&1
    $ps51Rc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    $env:PSModulePath = $oldMod
    if ($ps51Rc -ne 0 -or ([string]($ps51Err | Select-Object -Last 1)).Trim() -ne '0') {
        throw ("PS 5.1 parse failed for ${PathToCheck}: rc=$ps51Rc errors=" + ($ps51Err -join ' '))
    }
}

function Assert-ElectronFuseDisabled([string]$ExePath) {
    $pyLines = @(
        'import sys',
        'p = sys.argv[1]',
        'sentinel = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"',
        'data = open(p, "rb").read()',
        'idx = data.find(sentinel)',
        'if idx == -1:',
        '    raise SystemExit("fuse sentinel not found")',
        'off = idx + len(sentinel)',
        'cnt = data[off + 1]',
        'if cnt <= 4:',
        '    raise SystemExit(f"unexpected fuse count: {cnt}")',
        'val = data[off + 2 + 4]',
        'print(f"EnableEmbeddedAsarIntegrityValidation={chr(val)} ({val})")',
        'if val != 48:',
        '    raise SystemExit(f"EnableEmbeddedAsarIntegrityValidation is not 0: {val}")'
    )
    $pyCode = $pyLines -join "`n"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = $pyCode | & py -3.11 -B -X utf8 - $ExePath 2>&1
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($rc -ne 0) {
        throw ("Electron fuse check failed: " + ($out -join ' '))
    }
    Write-SwapLog ("fuse check: " + ($out -join ' '))
}

function Get-AntigravityTreeProcs {
    Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and (
            $_.ExecutablePath -like "$InstallRoot\*" -or
            $_.ExecutablePath -like 'C:\Users\<USER>\AppData\Local\Programs\antigravity\*' -or
            $_.ExecutablePath -like 'D:\AntigravityData\Programs\antigravity\*'
        )
    }
}

function Stop-AntigravityTree {
    $procs = @(Get-AntigravityTreeProcs)
    if ($procs.Count -eq 0) {
        Write-SwapLog 'no running Antigravity processes found'
        return
    }
    Write-SwapLog ("closing {0} processes: {1}" -f $procs.Count, (($procs | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ','))
    foreach ($cp in $procs) {
        Stop-Process -Id $cp.ProcessId -Force -ErrorAction SilentlyContinue
    }
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        $left = @(Get-AntigravityTreeProcs)
    } while ($left.Count -gt 0 -and (Get-Date) -lt $deadline)
    if ($left.Count -gt 0) {
        Fail-Swap ("processes still alive after 30s: " + (($left | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ','))
    }
    Write-SwapLog 'all Antigravity processes exited'
}

function Invoke-RelaunchPriority4 {
    $act = New-ScheduledTaskAction -Execute 'C:\Windows\System32\wscript.exe' -Argument ('//B //NoLogo "{0}"' -f $LauncherVbs) -WorkingDirectory $InstallRoot
    $pr = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -Priority 4 -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $RelaunchTaskName -Action $act -Principal $pr -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $RelaunchTaskName
    $deadline = (Get-Date).AddSeconds(30)
    $up = $null
    do {
        Start-Sleep -Seconds 2
        $up = @(Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)
    } while ($up.Count -eq 0 -and (Get-Date) -lt $deadline)
    if ($up.Count -eq 0) {
        $relaunchInfo = Get-ScheduledTaskInfo -TaskName $RelaunchTaskName -ErrorAction SilentlyContinue
        $rcText = if ($relaunchInfo) { [string]$relaunchInfo.LastTaskResult } else { 'unknown' }
        Unregister-ScheduledTask -TaskName $RelaunchTaskName -Confirm:$false -ErrorAction SilentlyContinue
        Fail-Swap "Antigravity failed to relaunch (task result=$rcText)"
    }
    Start-Sleep -Seconds 4
    Unregister-ScheduledTask -TaskName $RelaunchTaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-SwapLog 'relaunch task completed and unregistered'
}

trap {
    Write-SwapLog ("TRAP: " + $_.Exception.Message + " at line " + $_.InvocationInfo.ScriptLineNumber)
    Unregister-ScheduledTask -TaskName $SwapTaskName -Confirm:$false -ErrorAction SilentlyContinue
    exit 1
}

Write-SwapLog 'start preconditions'
foreach ($req in @($BootstrapJs, $PatchScript, $InstallScript, $UninstallScript, $AgExe, $TargetAsar, $LauncherPs1, $LauncherVbs)) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
        Fail-Swap "missing required file: $req"
    }
}
Assert-SingleUtf8Bom $InstallScript
Assert-SingleUtf8Bom $UninstallScript
Assert-Ps51Parse $InstallScript
Assert-Ps51Parse $UninstallScript
Assert-ElectronFuseDisabled $AgExe

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$asarStatusOut = & py -3.11 -B -X utf8 $PatchScript status $TargetAsar 2>&1
$asarStatusRc = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($asarStatusRc -ne 0) {
    Fail-Swap ("asar_patch status failed: " + ($asarStatusOut -join ' '))
}
$asarState = ([string]($asarStatusOut | Select-Object -Last 1)).Trim()
Write-SwapLog "app.asar status=$asarState"
if ($asarState -eq 'PATCHED' -and -not (Test-Path -LiteralPath $BackupAsar -PathType Leaf)) {
    Fail-Swap "app.asar is PATCHED but missing backup $BackupAsar"
}
if ($asarState -ne 'ORIG' -and $asarState -ne 'PATCHED') {
    Fail-Swap "unexpected app.asar status: $asarState"
}

Write-SwapLog 'preconditions ok'
if ($DryRun) {
    Write-Output 'preconditions ok'
    exit 0
}

Write-SwapLog "waiting ${WaitSeconds}s before closing app so caller session completes cleanly"
Start-Sleep -Seconds $WaitSeconds

Stop-AntigravityTree

$installFailed = $false
$installErr = ''
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$installOut = & $PwshExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InstallScript 2>&1
$installRc = $LASTEXITCODE
$ErrorActionPreference = $prevEap
foreach ($line in $installOut) {
    Write-SwapLog ("install: " + [string]$line)
}
if ($installRc -ne 0) {
    $installFailed = $true
    $installErr = "install.ps1 exited with code $installRc"
    Write-SwapLog "INSTALL_FAILED: $installErr; running rollback uninstall.ps1"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $uninstOut = & $PwshExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $UninstallScript 2>&1
    $uninstRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    foreach ($line in $uninstOut) {
        Write-SwapLog ("rollback: " + [string]$line)
    }
    Write-SwapLog "rollback exit code=$uninstRc"
}

Invoke-RelaunchPriority4

if ($installFailed) {
    Unregister-ScheduledTask -TaskName $SwapTaskName -Confirm:$false -ErrorAction SilentlyContinue
    Fail-Swap $installErr
}

$agProcs = @(Get-CimInstance Win32_Process -Filter "Name='Antigravity.exe'")
$lsProcs = @(Get-CimInstance Win32_Process -Filter "Name='language_server.exe'")
$mainProcs = @($agProcs | Where-Object { $_.CommandLine -notmatch '--type=' })
$reducedMotionOk = @($mainProcs | Where-Object { $_.CommandLine -match '--force-prefers-reduced-motion' }).Count -gt 0
$priorities = @($mainProcs | ForEach-Object {
    try { (Get-Process -Id $_.ProcessId -ErrorAction Stop).PriorityClass.ToString() } catch { 'unknown' }
}) -join ','
Write-SwapLog ("post-restart procs: Antigravity=$($agProcs.Count) main=$($mainProcs.Count) priority=[$priorities] reducedMotion=$reducedMotionOk language_server=$($lsProcs.Count)")

if ($agProcs.Count -eq 0 -or $lsProcs.Count -eq 0) {
    Fail-Swap "post-restart process missing: Antigravity=$($agProcs.Count) language_server=$($lsProcs.Count)"
}
if (-not $reducedMotionOk) {
    Fail-Swap 'restarted Antigravity main process missing --force-prefers-reduced-motion'
}
if (-not (Test-Path -LiteralPath $OverlayBootstrap -PathType Leaf)) {
    Fail-Swap "missing installed overlay bootstrap: $OverlayBootstrap"
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$verifyOut = & py -3.11 -B -X utf8 $PatchScript verify $BackupAsar $TargetAsar 2>&1
$verifyRc = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($verifyRc -ne 0) {
    Fail-Swap ("post-restart asar verify failed: " + ($verifyOut -join ' '))
}
Write-SwapLog ("post-restart asar verify: " + ($verifyOut -join ' '))

$notifKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings\electron.app.Antigravity'
$notifEnabled = (Get-ItemProperty -Path $notifKey -Name Enabled -ErrorAction SilentlyContinue).Enabled
Write-SwapLog "post-restart notification Enabled=$notifEnabled"
if ($notifEnabled -ne 0) {
    Fail-Swap "notification Enabled drifted from 0 to $notifEnabled"
}

Write-SwapLog 'SWAP_INSTALL_SUCCEEDED'
Unregister-ScheduledTask -TaskName $SwapTaskName -Confirm:$false -ErrorAction SilentlyContinue
