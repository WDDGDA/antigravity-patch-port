param(
    [string]$InstallRoot = $env:AGY_PREWARM_INSTALL_ROOT,
    [string]$ProfileRoot = $env:AGY_PREWARM_PROFILE_ROOT,
    [int]$BufferBytes = $(if ($env:AGY_PREWARM_BUFFER_BYTES) { [int]$env:AGY_PREWARM_BUFFER_BYTES } else { 1048576 }),
    [switch]$ForceWhenRunning,
    [switch]$NoHerdrLaunch,
    [switch]$PassThruStats
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Resolve-ActiveHerdrExe {
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
    if ($null -ne $envKey) {
        try {
            $rawPath = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            foreach ($seg in ($rawPath -split ';')) {
                $trimmed = $seg.Trim().Trim('"')
                if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
                $expanded = [Environment]::ExpandEnvironmentVariables($trimmed)
                if ($expanded -match '[/\\]\.herdr[/\\]packages[/\\]standalone[/\\]releases(?:[/\\]|$)') {
                    $cand = Join-Path $expanded 'herdr.exe'
                    if (Test-Path -LiteralPath $cand -PathType Leaf) {
                        return [IO.Path]::GetFullPath($cand)
                    }
                }
            }
        } finally {
            $envKey.Close()
        }
    }
    $curLink = Join-Path $HOME '.herdr\packages\standalone\current'
    $curItem = Get-Item -Force -LiteralPath $curLink -ErrorAction SilentlyContinue
    if ($null -ne $curItem) {
        $linkTargets = @($curItem.Target)
        $baseDir = if ($linkTargets.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace([string]$linkTargets[0])) {
            [string]$linkTargets[0]
        } else {
            $curItem.FullName
        }
        $cand = Join-Path $baseDir 'herdr.exe'
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            return [IO.Path]::GetFullPath($cand)
        }
    }
    return $null
}

function Get-WarmRuntimeState {
    $nowUtc = [datetime]::UtcNow
    $agyWarm = $false
    $herdrRunning = $false
    $searcher = New-Object System.Management.ManagementObjectSearcher(
        "SELECT Name, ExecutablePath, CreationDate FROM Win32_Process WHERE Name='language_server.exe' OR Name='herdr.exe'"
    )
    try {
        foreach ($mo in $searcher.Get()) {
            try {
                $pName = [string]$mo['Name']
                if ($pName -ieq 'herdr.exe') {
                    $herdrRunning = $true
                } elseif ($pName -ieq 'language_server.exe') {
                    $exePath = [string]$mo['ExecutablePath']
                    $cRaw = [string]$mo['CreationDate']
                    if ($exePath -like '*\Programs\antigravity\*' -and -not [string]::IsNullOrWhiteSpace($cRaw)) {
                        $cUtc = [System.Management.ManagementDateTimeConverter]::ToDateTime($cRaw).ToUniversalTime()
                        if (($nowUtc - $cUtc).TotalSeconds -ge 180) {
                            $agyWarm = $true
                        }
                    }
                }
            } finally {
                $mo.Dispose()
            }
        }
    } finally {
        $searcher.Dispose()
    }
    return [pscustomobject]@{
        AgyWarm      = $agyWarm
        HerdrRunning = $herdrRunning
    }
}

function Start-HerdrDaemonIfIdle([string]$HerdrExe) {
    if ([string]::IsNullOrWhiteSpace($HerdrExe) -or -not (Test-Path -LiteralPath $HerdrExe -PathType Leaf)) {
        return 'not-installed'
    }
    $sessionPath = Join-Path $env:APPDATA 'herdr\session.json'
    if (-not (Test-Path -LiteralPath $sessionPath -PathType Leaf)) {
        return 'no-session'
    }
    $lockPath = Join-Path $HOME '.herdr\packages\standalone\install.lock'
    if (Test-Path -LiteralPath $lockPath -PathType Leaf) {
        $lfs = $null
        try {
            $lfs = [IO.FileStream]::new($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        } catch [IO.IOException] {
            return 'locked-updating'
        } finally {
            if ($null -ne $lfs) { $lfs.Dispose() }
        }
    }

    $herdrState = Get-WarmRuntimeState
    if ($herdrState.HerdrRunning) {
        return 'already-running'
    }

    $envMap = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($de in [Environment]::GetEnvironmentVariables().GetEnumerator()) {
        $k = [string]$de.Key
        if ([string]::IsNullOrEmpty($k) -or $k[0] -eq '=') { continue }
        $envMap[$k] = [string]$de.Value
    }

    $mPath = ''
    $mPsmp = ''
    $hklmEnv = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $false)
    if ($null -ne $hklmEnv) {
        try {
            $mPath = [Environment]::ExpandEnvironmentVariables([string]$hklmEnv.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
            $mPsmp = [Environment]::ExpandEnvironmentVariables([string]$hklmEnv.GetValue('PSModulePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
        } finally {
            $hklmEnv.Close()
        }
    }
    $uPath = ''
    $uPsmp = ''
    $hkcuEnv = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
    if ($null -ne $hkcuEnv) {
        try {
            $uPath = [Environment]::ExpandEnvironmentVariables([string]$hkcuEnv.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
            $uPsmp = [Environment]::ExpandEnvironmentVariables([string]$hkcuEnv.GetValue('PSModulePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
        } finally {
            $hkcuEnv.Close()
        }
    }

    $pathParts = @(@($mPath, $uPath) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($pathParts.Count -gt 0) { $envMap['Path'] = ($pathParts -join ';') }

    $psmpParts = @(@($uPsmp, $mPsmp) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($psmpParts.Count -gt 0) { $envMap['PSModulePath'] = ($psmpParts -join ';') }

    $envMap['HERDR_STARTUP_CWD'] = $HOME

    $envList = [Collections.Generic.List[string]]::new($envMap.Count)
    foreach ($kv in $envMap.GetEnumerator()) {
        $envList.Add(('{0}={1}' -f $kv.Key, $kv.Value))
    }
    $envList.Sort([StringComparer]::OrdinalIgnoreCase)

    $si = ([wmiclass]'Win32_ProcessStartup').CreateInstance()
    $si.ShowWindow = 0
    $si.CreateFlags = 8
    $si.EnvironmentVariables = [string[]]$envList.ToArray()

    $cmdLine = '"{0}" server' -f $HerdrExe
    $res = ([wmiclass]'Win32_Process').Create($cmdLine, $HOME, $si)
    if ($null -ne $res -and [uint32]$res.ReturnValue -eq 0) {
        return ('started:' + [string]$res.ProcessId)
    }
    $rc = if ($null -ne $res) { [string]$res.ReturnValue } else { 'null' }
    return ('wmi-rc-' + $rc)
}

$herdrExe = Resolve-ActiveHerdrExe
$runtimeState = Get-WarmRuntimeState
$herdrSessionExists = Test-Path -LiteralPath (Join-Path $env:APPDATA 'herdr\session.json') -PathType Leaf
$herdrAlreadySatisfied = $runtimeState.HerdrRunning -or [string]::IsNullOrWhiteSpace($herdrExe) -or (-not $herdrSessionExists)

if ((-not $ForceWhenRunning) -and $runtimeState.AgyWarm -and $herdrAlreadySatisfied) {
    if ($PassThruStats) {
        [pscustomobject]@{
            skippedRunning = $true
            filesRead      = 0
            bytesRead      = 0
            elapsedMs      = 0
            herdrExe       = $herdrExe
            herdrStatus    = 'already-satisfied'
        } | ConvertTo-Json -Compress | Write-Output
    }
    exit 0
}

if (-not ('AgyPrewarmNative' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyPrewarmNative {
    [DllImport("ntdll.dll")]
    public static extern int NtSetInformationProcess(IntPtr hProcess, int infoClass, ref int value, int length);
    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(IntPtr hProcess, int infoClass, out int value, int length, out int returnLength);
}
"@
}

$proc = [Diagnostics.Process]::GetCurrentProcess()
try { $proc.PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal } catch {}
$ioPriTarget = 0
[void][AgyPrewarmNative]::NtSetInformationProcess($proc.Handle, 33, [ref]$ioPriTarget, 4)
$memPriTarget = 5
[void][AgyPrewarmNative]::NtSetInformationProcess($proc.Handle, 39, [ref]$memPriTarget, 4)

if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
    $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\121a0be4-63bd-531e-acf8-fc3924c7e984', $false)
    if ($null -ne $regKey) {
        try { $InstallRoot = [string]$regKey.GetValue('InstallLocation') } finally { $regKey.Close() }
    }
    if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
        $InstallRoot = Join-Path $env:LOCALAPPDATA 'Programs\antigravity'
    }
}

if ([string]::IsNullOrWhiteSpace($ProfileRoot)) {
    $profCandidate = Join-Path $HOME '.gemini\antigravity'
    $profItem = Get-Item -Force -LiteralPath $profCandidate -ErrorAction SilentlyContinue
    if ($null -ne $profItem) {
        $profTargets = @($profItem.Target)
        if ($profTargets.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace([string]$profTargets[0])) {
            $ProfileRoot = [string]$profTargets[0]
        } else {
            $ProfileRoot = $profItem.FullName
        }
    }
}

$targets = [Collections.Generic.List[string]]::new()
$limits = [Collections.Generic.Dictionary[string, int64]]::new([StringComparer]::OrdinalIgnoreCase)

function Add-WarmTarget([string]$Path, [int64]$MaxBytes = 0L) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $existingLimit = 0L
    if ($limits.TryGetValue($Path, [ref]$existingLimit)) {
        if ($existingLimit -gt 0L -and ($MaxBytes -eq 0L -or $MaxBytes -gt $existingLimit)) {
            $limits[$Path] = $MaxBytes
        }
        return
    }
    $limits[$Path] = $MaxBytes
    $targets.Add($Path)
}

function Touch-DirectoryEntries([string]$DirPath) {
    if ([string]::IsNullOrWhiteSpace($DirPath) -or -not (Test-Path -LiteralPath $DirPath -PathType Container)) { return }
    try {
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($DirPath)) { }
    } catch {}
}

function Add-DirectoryFilesSorted([string]$DirPath, [string[]]$SkipDirNames = @()) {
    if ([string]::IsNullOrWhiteSpace($DirPath) -or -not (Test-Path -LiteralPath $DirPath -PathType Container)) { return }
    $skipSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $SkipDirNames) { [void]$skipSet.Add($s) }
    $collected = [Collections.Generic.List[string]]::new()
    $stack = [Collections.Generic.Stack[string]]::new()
    $stack.Push($DirPath)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $subDirs = @()
        try { $subDirs = @([IO.Directory]::GetDirectories($cur)) } catch {}
        [Array]::Sort($subDirs, [StringComparer]::OrdinalIgnoreCase)
        for ($i = $subDirs.Length - 1; $i -ge 0; $i--) {
            $sdName = [IO.Path]::GetFileName($subDirs[$i])
            if (-not $skipSet.Contains($sdName)) {
                $stack.Push($subDirs[$i])
            }
        }
        $files = @()
        try { $files = @([IO.Directory]::GetFiles($cur)) } catch {}
        [Array]::Sort($files, [StringComparer]::OrdinalIgnoreCase)
        foreach ($fp in $files) {
            $fn = [IO.Path]::GetFileName($fp)
            if ($fn -like '*.lock' -or $fn -ieq 'lockfile') { continue }
            $collected.Add($fp)
        }
    }
    foreach ($fp in $collected) { Add-WarmTarget $fp 0L }
}

if (($ForceWhenRunning -or (-not $runtimeState.AgyWarm)) -and $InstallRoot.StartsWith('D:\', [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
    foreach ($rel in @('Antigravity.exe', 'resources\bin\language_server.exe', 'resources\app.asar')) {
        $full = Join-Path $InstallRoot $rel
        if (Test-Path -LiteralPath $full -PathType Leaf) { Add-WarmTarget $full 0L }
    }

    $topBins = @(Get-ChildItem -LiteralPath $InstallRoot -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @('.dll', '.pak', '.dat', '.bin') } |
        Sort-Object Length -Descending)
    foreach ($f in $topBins) { Add-WarmTarget $f.FullName 0L }

    foreach ($loc in @('locales\zh-CN.pak', 'locales\en-US.pak')) {
        $full = Join-Path $InstallRoot $loc
        if (Test-Path -LiteralPath $full -PathType Leaf) { Add-WarmTarget $full 0L }
    }

    Add-DirectoryFilesSorted (Join-Path $InstallRoot 'resources\app.asar.unpacked')
}

$agyLinkItem = Get-Item -Force -LiteralPath (Join-Path $env:LOCALAPPDATA 'agy') -ErrorAction SilentlyContinue
if ($null -ne $agyLinkItem -and ([string](@($agyLinkItem.Target)[0])).StartsWith('D:\', [StringComparison]::OrdinalIgnoreCase)) {
    Add-DirectoryFilesSorted $agyLinkItem.FullName
}

if ($ForceWhenRunning -or (-not $runtimeState.AgyWarm)) {
    if (-not [string]::IsNullOrWhiteSpace($ProfileRoot) -and $ProfileRoot.StartsWith('D:\', [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $ProfileRoot -PathType Container)) {
        foreach ($sumName in @('conversation_summaries.db', 'conversation_summaries.db-wal', 'conversation_summaries.db-shm')) {
            $sumPath = Join-Path $ProfileRoot $sumName
            if (Test-Path -LiteralPath $sumPath -PathType Leaf) { Add-WarmTarget $sumPath 0L }
        }
        Add-DirectoryFilesSorted (Join-Path $ProfileRoot 'builtin')
    }

    $geminiConfig = Join-Path $HOME '.gemini\config'
    $geminiConfigTarget = $geminiConfig
    $geminiConfigItem = Get-Item -Force -LiteralPath $geminiConfig -ErrorAction SilentlyContinue
    if ($null -ne $geminiConfigItem) {
        $gct = @($geminiConfigItem.Target)
        if ($gct.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace([string]$gct[0])) {
            $geminiConfigTarget = [string]$gct[0]
        }
    }
    if ($geminiConfigTarget.StartsWith('D:\', [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $geminiConfig -PathType Container)) {
        Add-DirectoryFilesSorted $geminiConfig
    }

    $roamingAgy = Join-Path $env:APPDATA 'Antigravity'
    $roamingTarget = $roamingAgy
    $roamingItem = Get-Item -Force -LiteralPath $roamingAgy -ErrorAction SilentlyContinue
    if ($null -ne $roamingItem) {
        $rt = @($roamingItem.Target)
        if ($rt.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace([string]$rt[0])) {
            $roamingTarget = [string]$rt[0]
        }
    }
    if ($roamingTarget.StartsWith('D:\', [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $roamingAgy -PathType Container)) {
        foreach ($rf in @(Get-ChildItem -LiteralPath $roamingAgy -File -Force -ErrorAction SilentlyContinue | Sort-Object Name)) {
            if ($rf.Name -ieq 'lockfile' -or $rf.Name -ieq 'DevToolsActivePort' -or $rf.Name -like 'Singleton*' -or $rf.Name -like '*.lock') {
                continue
            }
            Add-WarmTarget $rf.FullName 0L
        }
        Add-DirectoryFilesSorted (Join-Path $roamingAgy 'User')
        $cachedDataRoot = Join-Path $roamingAgy 'CachedData'
        if (Test-Path -LiteralPath $cachedDataRoot -PathType Container) {
            $newestCd = @(Get-ChildItem -LiteralPath $cachedDataRoot -Directory -Force -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1)
            if ($newestCd.Count -ge 1) {
                Add-DirectoryFilesSorted $newestCd[0].FullName
            }
        }
        Add-DirectoryFilesSorted (Join-Path $roamingAgy 'Code Cache')
    }

}

if (-not [string]::IsNullOrWhiteSpace($herdrExe) -and (Test-Path -LiteralPath $herdrExe -PathType Leaf)) {
    Add-WarmTarget $herdrExe 0L
}
$herdrSessionPath = Join-Path $env:APPDATA 'herdr\session.json'
if (Test-Path -LiteralPath $herdrSessionPath -PathType Leaf) {
    Add-WarmTarget $herdrSessionPath 0L
}

$buf = New-Object byte[] $BufferBytes
$share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
$sw = [Diagnostics.Stopwatch]::StartNew()
[int64]$totalBytes = 0
$filesRead = 0
$abortedForLaunch = $false
$initAgy = @([Diagnostics.Process]::GetProcessesByName('Antigravity'))
$agyRunningAtStart = $initAgy.Length -gt 0
foreach ($p0 in $initAgy) { try { $p0.Dispose() } catch {} }
[int64]$nextYieldCheckBytes = 16777216L

foreach ($filePath in $targets) {
    if ((-not $ForceWhenRunning) -and (-not $agyRunningAtStart) -and $totalBytes -ge $nextYieldCheckBytes) {
        $nextYieldCheckBytes = $totalBytes + 16777216L
        $curAgy = @([Diagnostics.Process]::GetProcessesByName('Antigravity'))
        $launched = $curAgy.Length -gt 0
        foreach ($p1 in $curAgy) { try { $p1.Dispose() } catch {} }
        if ($launched) { $abortedForLaunch = $true; break }
    }
    $maxBytes = $limits[$filePath]
    $fs = $null
    try {
        $fs = [IO.FileStream]::new($filePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share, $BufferBytes, [IO.FileOptions]::SequentialScan)
        [int64]$fileReadBytes = 0
        while ($true) {
            $toRead = $buf.Length
            if ($maxBytes -gt 0L) {
                $rem = $maxBytes - $fileReadBytes
                if ($rem -le 0L) { break }
                if ($rem -lt $toRead) { $toRead = [int]$rem }
            }
            $n = $fs.Read($buf, 0, $toRead)
            if ($n -le 0) { break }
            $fileReadBytes += $n
            $totalBytes += $n
        }
        $filesRead++
    } catch [IO.IOException] {
    } catch [UnauthorizedAccessException] {
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}
$sw.Stop()

$herdrStatus = if ($NoHerdrLaunch) { 'skipped-switch' } else { Start-HerdrDaemonIfIdle $herdrExe }

if ($PassThruStats) {
    $ioPriOut = -1; $memPriOut = -1; $retLen = 0
    [void][AgyPrewarmNative]::NtQueryInformationProcess($proc.Handle, 33, [ref]$ioPriOut, 4, [ref]$retLen)
    [void][AgyPrewarmNative]::NtQueryInformationProcess($proc.Handle, 39, [ref]$memPriOut, 4, [ref]$retLen)
    $sec = [Math]::Max(0.001, $sw.Elapsed.TotalSeconds)
    [pscustomobject]@{
        skippedRunning   = $false
        abortedForLaunch = $abortedForLaunch
        filesRead        = $filesRead
        totalTargets     = $targets.Count
        bytesRead        = $totalBytes
        mibRead          = [Math]::Round($totalBytes / 1048576.0, 2)
        elapsedMs        = [Math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        mibPerSec        = [Math]::Round(($totalBytes / 1048576.0) / $sec, 2)
        ioPriority       = $ioPriOut
        memoryPriority   = $memPriOut
        herdrExe         = $herdrExe
        herdrStatus      = $herdrStatus
    } | ConvertTo-Json -Compress | Write-Output
}
exit 0
