# antigravity-io-guard.ps1 - read-only detector for abnormal Antigravity I/O.
# Same pattern as opencode-io-guard.ps1: observe only, alert with the same
# WScript popup style. It never modifies files, databases, configuration,
# checkpoints/VACUUMs SQLite, or stops/kills any process.
#
# Symptom covered: language_server reserializing the active `steps` row on
# every terminal \r progress redraw (process IO stays high while WAL space
# is recycled, so WAL size alone cannot catch it). Whole-machine physical
# floods stay owned by CodexCDriveWatcher.exe; this guard adds the
# process-rate + WAL-growth signals with the same popup mechanism.

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# ---------------- tunables ----------------
$ProcWriteAlertMBps       = 5.0   # language_server only (2026-09-09: UI leg removed - IPC noise); chronic 5-10 MB/s sits below physical-disk thresholds
$WalGrowthAlertMBPerHour  = 512.0
$StartupGraceSeconds      = 180
$SampleWindowMinSec       = 300
$SampleWindowMaxSec       = 7200
$ProcSampleSeconds        = 3
$NotifyCooldownMinutes    = 60
$LogMaxBytes              = 1MB
$ThrottleHint             = 'C:\antigravity-patch-port\antigravity-cr-throttle\cr_run.cmd'
# -------------------------------------------

$guardDir  = 'D:\AntigravityData\Guard'
$convDir   = 'C:\AntigravityData\Profile\.gemini\antigravity\conversations'
$logPath   = Join-Path $guardDir 'antigravity-io-guard.log'
$statePath = Join-Path $guardDir 'antigravity-io-state.json'
$noticePath = Join-Path $guardDir 'antigravity-io-notified.txt'

function Write-WatchLog([string]$Line) {
    if (Test-Path -LiteralPath $logPath) {
        $lastLine = [string](Get-Content -LiteralPath $logPath -Tail 1 -ErrorAction SilentlyContinue)
        if ($lastLine.Length -gt 21 -and $lastLine.Substring(21) -ceq $Line) { return }
    }
    if ((Test-Path -LiteralPath $logPath) -and (Get-Item -LiteralPath $logPath).Length -gt $LogMaxBytes) {
        Move-Item -LiteralPath $logPath -Destination "$logPath.1" -Force
    }
    Add-Content -LiteralPath $logPath -Value ("{0} {1}" -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Line)
}

function Show-Notice([string]$Message) {
    $lastNotice = if (Test-Path -LiteralPath $noticePath) { Get-Item -LiteralPath $noticePath } else { $null }
    if ($lastNotice -and $lastNotice.LastWriteTime -gt (Get-Date).AddMinutes(-$NotifyCooldownMinutes)) { return }
    $wshell = New-Object -ComObject WScript.Shell
    [void]$wshell.Popup($Message, 20, 'Antigravity IO Guard', 48)
    Set-Content -LiteralPath $noticePath -Value ([datetime]::UtcNow.ToString('o'))
}

function Get-FileBytes([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return [long](Get-Item -LiteralPath $Path).Length }
    return 0L
}

function Get-WatchState {
    if (Test-Path -LiteralPath $statePath) {
        try { return Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json } catch {}
    }
    return $null
}

function Save-WatchState($State) {
    $tempPath = "$statePath.tmp"
    $State | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $tempPath
    Move-Item -LiteralPath $tempPath -Destination $statePath -Force
}

# Sustained per-process write rate (MB/s), summed over all matching instances.
# Three samples give two intervals; we take the WORST (min) interval so one 3s
# burst cannot false-alert at the 5 MB/s threshold. A failed sample must stay
# $null (never 0) so calm and unknown cannot merge.
function Get-ProcWriteBytesByPids([int[]]$Pids) {
    if (-not ('AgyIoCountersNative' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyIoCountersNative {
    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessIoCounters(IntPtr handle, out IO_COUNTERS counters);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);
    public static long TryGetWriteBytes(int pid) {
        IntPtr h = OpenProcess(0x1000u, false, pid);
        if (h == IntPtr.Zero) return -1L;
        try {
            IO_COUNTERS c;
            if (!GetProcessIoCounters(h, out c)) return -1L;
            return (long)c.WriteTransferCount;
        } finally {
            CloseHandle(h);
        }
    }
}
"@
    }
    $map = @{}
    foreach ($pidVal in $Pids) {
        $wb = [AgyIoCountersNative]::TryGetWriteBytes($pidVal)
        if ($wb -ge 0L) { $map[$pidVal] = $wb }
    }
    return $map
}

function Get-ProcWriteMBps([int[]]$TargetPids) {
    try {
        if ($null -eq $TargetPids -or $TargetPids.Count -eq 0) { return $null }
        $s0 = Get-ProcWriteBytesByPids $TargetPids
        $t0 = [Diagnostics.Stopwatch]::StartNew()
        if ($s0.Count -eq 0) { return $null }
        $worst = $null
        for ($i = 0; $i -lt 2; $i++) {
            Start-Sleep -Seconds $ProcSampleSeconds
            $elapsed = $t0.Elapsed.TotalSeconds
            $s1 = Get-ProcWriteBytesByPids $TargetPids
            $t0.Restart()
            $deltaBytes = 0L
            $matched = 0
            foreach ($k in $s1.Keys) {
                if ($s0.ContainsKey($k)) {
                    $deltaBytes += [math]::Max(0L, ([long]$s1[$k] - [long]$s0[$k]))
                    $matched++
                }
            }
            if ($matched -eq 0 -or $elapsed -le 0.1) { return $null }
            $bps = $deltaBytes / $elapsed
            if ($null -eq $worst -or $bps -lt $worst) { $worst = $bps }
            $s0 = $s1
        }
        return [math]::Round($worst / 1MB, 2)
    } catch {
        return $null
    }
}

try {
    $nowUtc = [datetime]::UtcNow
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='language_server.exe' OR Name='Antigravity.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $_.ExecutablePath -like '*\Programs\antigravity\*'
    })
    $running = $processes.Count -gt 0

    if (-not $running) {
        $previous = Get-WatchState
        if ($previous -and $previous.PSObject.Properties['running'] -and (-not [bool]$previous.running)) {
            exit 0
        }
        Write-WatchLog 'antigravity=stopped pids=0 lsWriteMBps=0 agWriteMBps=0 walMB=0 walFiles=0 intervalSec=0 walGrowthMBph=0 verdict=stopped'
        Save-WatchState ([ordered]@{
            utc = $nowUtc.ToString('o')
            running = $false
            procs = 0
        })
        exit 0
    }

    $lsProcs = @($processes | Where-Object { $_.Name -ieq 'language_server.exe' })
    if ($lsProcs.Count -eq 0) {
        exit 0
    }
    foreach ($lp in $lsProcs) {
        if ($null -eq $lp.CreationDate) { exit 0 }
        $ageSec = ($nowUtc - ([datetime]$lp.CreationDate).ToUniversalTime()).TotalSeconds
        if ($ageSec -lt $StartupGraceSeconds) { exit 0 }
    }

    $convExists = Test-Path -LiteralPath $convDir
    if (-not $convExists) {
        Write-WatchLog 'antigravity=not-installed verdict=calm (baseline cleared)'
        Save-WatchState @{ utc = $nowUtc.ToString('o'); running = $false }
        exit 0
    }

    $walBytes = 0L
    $walFiles = @(Get-ChildItem -LiteralPath $convDir -File -Filter '*-wal' -ErrorAction SilentlyContinue)
    foreach ($f in $walFiles) { $walBytes += [long]$f.Length }

    $lsPids = @($lsProcs | ForEach-Object { [int]$_.ProcessId })
    $lsMBps = Get-ProcWriteMBps $lsPids
    $measureOk = ($null -ne $lsMBps)

    $snapshot = [ordered]@{
        utc = $nowUtc.ToString('o')
        running = $running
        procs = $processes.Count
        lsWriteMBps = $lsMBps
        walBytes = $walBytes
        walFiles = $walFiles.Count
        verdict = ''
    }

    $previous = Get-WatchState
    $intervalSec = 0.0
    $walGrowthMBPerHour = 0.0
    $intervalValid = $false
    if ($previous -and $previous.PSObject.Properties['utc'] -and $previous.PSObject.Properties['walBytes']) {
        $intervalSec = ($nowUtc - [datetime]::Parse([string]$previous.utc).ToUniversalTime()).TotalSeconds
        $intervalValid = $intervalSec -ge $SampleWindowMinSec -and $intervalSec -le $SampleWindowMaxSec
        if ($intervalValid) {
            $growthBytes = [math]::Max(0, [long]$snapshot.walBytes - [long]$previous.walBytes)
            $walGrowthMBPerHour = [math]::Round(($growthBytes / 1MB) * 3600 / $intervalSec, 2)
        }
    }

    $alerts = New-Object System.Collections.Generic.List[string]
    if ($running -and $measureOk) {
        if ($lsMBps -ge $ProcWriteAlertMBps) { $alerts.Add("language_server=${lsMBps}MB/s>=${ProcWriteAlertMBps}MB/s") }
        # Antigravity UI-process writes are IPC-contaminated (renderer<->GPU pipe
        # traffic counts in IO Write Bytes/sec; measured 4-5 MB/s while physical
        # disk was <1 MB/s). Kept in the log line for context, never an alert.
        # The disk-owning process for the write-amplification bug is LS.
        if ($intervalValid -and $walGrowthMBPerHour -ge $WalGrowthAlertMBPerHour) {
            $alerts.Add("walGrowth=${walGrowthMBPerHour}MB/h>=${WalGrowthAlertMBPerHour}MB/h")
        }
    }

    $walMB = [math]::Round([long]$snapshot.walBytes / 1MB, 2)
    if (-not $running) { $verdict = 'stopped' }
    elseif (-not $measureOk) { $verdict = 'measure-unavailable' }
    elseif ($alerts.Count -gt 0) { $verdict = 'alert' }
    elseif (-not $intervalValid) { $verdict = 'no-baseline' }
    else { $verdict = 'calm' }
    $snapshot['verdict'] = $verdict

    $prevVerdict = ''
    if ($previous -and $previous.PSObject.Properties['verdict']) {
        $prevVerdict = [string]$previous.verdict
    }
    $prevWalBytes = -1L
    if ($previous -and $previous.PSObject.Properties['walBytes']) {
        $prevWalBytes = [long]$previous.walBytes
    }
    $prevRunning = $false
    if ($previous -and $previous.PSObject.Properties['running']) {
        $prevRunning = [bool]$previous.running
    }

    $shouldLog = ($verdict -notin @('calm', 'no-baseline')) -or ($prevVerdict -and $prevVerdict -notin @('calm', 'no-baseline'))
    if ($shouldLog) {
        Write-WatchLog ("antigravity={0} pids={1} lsWriteMBps={2} walMB={3} walFiles={4} intervalSec={5:N0} walGrowthMBph={6} verdict={7}{8}" -f `
            $(if ($running) { 'running' } else { 'stopped' }), $processes.Count, $lsMBps, $walMB, $walFiles.Count, $intervalSec, $walGrowthMBPerHour, $verdict, $(if ($alerts.Count) { " reasons=$($alerts -join ';')" } else { '' }))
    }

    $stateChanged = ($null -eq $previous) -or ($prevRunning -ne $running) -or ($prevVerdict -ne $verdict) -or ($prevWalBytes -ne $walBytes) -or ($intervalSec -ge ($SampleWindowMaxSec - 600))
    if ($stateChanged) {
        Save-WatchState $snapshot
    }
    if ($alerts.Count -gt 0) {
        Show-Notice (("Antigravity sustained writes need attention: {0}. " -f ($alerts -join '; ')) + "Suspected per-redraw terminal progress persistence. Logged only; no files, databases, or processes were changed. " + "For downloader/sync style tasks, rerun wrapped with " + $ThrottleHint)
        exit 2
    }
    exit 0
} catch {
    try {
        $errMsg = [string]$_.Exception.Message
        if ($errMsg.Length -gt 300) { $errMsg = $errMsg.Substring(0, 300) }
        Write-WatchLog ("verdict=error msg=" + $errMsg)
        Show-Notice 'Antigravity IO Guard could not complete its read-only check. Nothing was changed.'
    } catch {}
    exit 1
}
