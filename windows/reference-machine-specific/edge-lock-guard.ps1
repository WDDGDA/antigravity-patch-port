param([switch]$Status)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$logPath = 'D:\AntigravityData\Guard\edge-lock-guard.log'
$noticePath = 'D:\AntigravityData\Guard\edge-lock-guard-notified.txt'
$LogMaxBytes = 1MB
$NotifyCooldownMinutes = 60

function Write-EdgeGuardLog([string]$Line) {
    $parent = Split-Path -Parent $logPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    if ((Test-Path -LiteralPath $logPath) -and (Get-Item -LiteralPath $logPath).Length -gt $LogMaxBytes) {
        Move-Item -LiteralPath $logPath -Destination "$logPath.1" -Force
    }
    Add-Content -LiteralPath $logPath -Value ("{0} {1}" -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Line)
}

function Show-EdgeNotice([string]$Message) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $fingerprint = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Message)))).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
    if (Test-Path -LiteralPath $noticePath) {
        $lastNotice = Get-Item -LiteralPath $noticePath
        $lastFingerprint = [string](Get-Content -LiteralPath $noticePath -Raw)
        if ($lastFingerprint.Trim() -eq $fingerprint -and $lastNotice.LastWriteTime -gt (Get-Date).AddMinutes(-$NotifyCooldownMinutes)) {
            return
        }
    }
    $wshell = New-Object -ComObject WScript.Shell
    [void]$wshell.Popup($Message, 30, 'Edge Lock Guard', 48)
    $parent = Split-Path -Parent $noticePath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    Set-Content -LiteralPath $noticePath -Value $fingerprint
}

function Get-RegVal([string]$KeyPath, [string]$Name) {
    if (-not (Test-Path -LiteralPath $KeyPath)) { return $null }
    $k = Get-Item -LiteralPath $KeyPath -ErrorAction SilentlyContinue
    if ($null -eq $k) { return $null }
    return $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
}

$issues = [Collections.Generic.List[string]]::new()

$liveProcs = @([Diagnostics.Process]::GetProcessesByName('msedge'))
$liveCount = $liveProcs.Count
foreach ($lp in $liveProcs) { try { $lp.Dispose() } catch {} }

if ($liveCount -gt 0) {
    $cimEdges = @(Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -ErrorAction SilentlyContinue)
    $killedInfo = [Collections.Generic.List[string]]::new()
    foreach ($ce in $cimEdges) {
        $ePid = [int]$ce.ProcessId
        $ePpid = [int]$ce.ParentProcessId
        $parentName = 'unknown'
        $pProc = Get-CimInstance Win32_Process -Filter "ProcessId=$ePpid" -ErrorAction SilentlyContinue
        if ($null -ne $pProc) { $parentName = [string]$pProc.Name }
        $cmdSnip = [string]$ce.CommandLine
        if ($cmdSnip.Length -gt 120) { $cmdSnip = $cmdSnip.Substring(0, 120) + '...' }
        if (-not $Status) {
            Stop-Process -Id $ePid -Force -ErrorAction SilentlyContinue
            $killedInfo.Add(("PID={0}(PPID={1}/{2} cmd={3})" -f $ePid, $ePpid, $parentName, $cmdSnip))
        } else {
            $killedInfo.Add(("PID={0}(PPID={1}/{2})" -f $ePid, $ePpid, $parentName))
        }
    }
    if ($Status) {
        $issues.Add(("LIVE_MSEDGE: count={0} {1}" -f $liveCount, ($killedInfo -join '; ')))
    } else {
        $issues.Add(("CRITICAL_MSEDGE_KILLED: count={0} {1}" -f $liveCount, ($killedInfo -join '; ')))
    }
}

$ifeoDbg = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\msedge.exe' 'Debugger'
if ($null -eq $ifeoDbg -or -not [string]::Equals([string]$ifeoDbg, 'C:\Windows\System32\systray.exe', [StringComparison]::OrdinalIgnoreCase)) {
    $issues.Add(("IFEO_DRIFT: Debugger={0}" -f $(if ($null -eq $ifeoDbg) { 'MISSING' } else { [string]$ifeoDbg })))
}

$edgePolKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$expectedEdgePol = [ordered]@{
    DiskCacheSize           = 1048576
    MediaCacheSize          = 1048576
    ComponentUpdatesEnabled = 0
    StartupBoostEnabled     = 0
    BackgroundModeEnabled   = 0
    PreloadPagesEnabled     = 0
    MetricsReportingEnabled = 0
}
foreach ($kv in $expectedEdgePol.GetEnumerator()) {
    $av = Get-RegVal $edgePolKey $kv.Key
    if ($null -eq $av -or [int]$av -ne [int]$kv.Value) {
        $issues.Add(("EDGE_POLICY_DRIFT: {0}={1}(expected {2})" -f $kv.Key, $av, $kv.Value))
    }
}

$edgeUpdPolKey = 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate'
$expectedUpdPol = [ordered]@{
    AutoUpdateCheckPeriodMinutes                   = 0
    'Update{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}' = 0
    'Install{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}' = 0
    CreateDesktopShortcutDefault                   = 0
}
foreach ($kv in $expectedUpdPol.GetEnumerator()) {
    $av = Get-RegVal $edgeUpdPolKey $kv.Key
    if ($null -eq $av -or [int]$av -ne [int]$kv.Value) {
        $issues.Add(("EDGEUPDATE_POLICY_DRIFT: {0}={1}(expected {2})" -f $kv.Key, $av, $kv.Value))
    }
}
$noChr = Get-RegVal 'HKLM:\SOFTWARE\Microsoft\EdgeUpdate' 'DoNotUpdateToEdgeWithChromium'
if ($null -eq $noChr -or [int]$noChr -ne 1) {
    $issues.Add(("EDGEUPDATE_DRIFT: DoNotUpdateToEdgeWithChromium={0}" -f $noChr))
}

foreach ($svc in @('edgeupdate', 'edgeupdatem', 'MicrosoftEdgeElevationService')) {
    $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    if (Test-Path -LiteralPath $svcKey) {
        $st = Get-RegVal $svcKey 'Start'
        if ($null -eq $st -or [int]$st -ne 4) {
            $issues.Add(("EDGE_SERVICE_DRIFT: {0} Start={1}" -f $svc, $st))
        }
    }
}

foreach ($rk in @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)) {
    if (-not (Test-Path -LiteralPath $rk)) { continue }
    $ro = Get-Item -LiteralPath $rk -ErrorAction SilentlyContinue
    if ($null -eq $ro) { continue }
    foreach ($vn in $ro.GetValueNames()) {
        $vv = [string]$ro.GetValue($vn, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if (($vn -match 'msedge' -and $vn -notmatch 'msedgewebview2') -or ($vv -match 'msedge' -and $vv -notmatch 'msedgewebview2')) {
            $issues.Add(("RUN_KEY_MSEDGE: {0}\{1}" -f $rk, $vn))
        }
    }
}

$tsCom = New-Object -ComObject 'Schedule.Service'
try {
    $tsCom.Connect()
    $rootFolder = $tsCom.GetFolder('\')
    try {
        foreach ($et in @($rootFolder.GetTasks(1))) {
            try {
                if ($et.Name -like 'MicrosoftEdgeUpdate*' -and ($et.Enabled -or $et.State -ne 1)) {
                    $issues.Add(("EDGE_TASK_ENABLED: {0} State={1}" -f $et.Path, $et.State))
                }
            } finally {
                [void][Runtime.InteropServices.Marshal]::ReleaseComObject($et)
            }
        }
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($rootFolder)
    }
} finally {
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($tsCom)
}

if ($Status) {
    [pscustomobject]@{
        ok         = ($issues.Count -eq 0)
        liveMsedge = $liveCount
        issues     = @($issues.ToArray())
    } | ConvertTo-Json -Compress | Write-Output
    if ($issues.Count -eq 0) { exit 0 } else { exit 2 }
}

if ($issues.Count -eq 0) {
    exit 0
}

$summary = $issues -join ' | '
Write-EdgeGuardLog ("state=alert {0}" -f $summary)
Show-EdgeNotice ("Edge Lock Guard detected Edge activity or lock drift:`n`n{0}" -f ($issues -join "`n"))
exit 2
