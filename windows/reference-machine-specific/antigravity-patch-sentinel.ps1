# antigravity-patch-sentinel.ps1 - independent read-only watcher for the
# Antigravity patch stack. It shares no code with antigravity-patch-keeper.ps1:
# editing the keeper must never be able to silence this sentinel.
#
# Steady state is zero-write: hashes are cached by size+mtime, and nothing is
# written unless a check fails, an alert clears, or -ForceHash is passed.
# Keep the UTF-8 BOM: PS 5.1 must decode the Chinese paths below.

param(
    [switch]$Simulate,
    [string]$SimulateId = 'simulated-missing-patch',
    [switch]$ForceHash
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$ExpectedLsSha       = '8867ED9B422E971823C68266B33B11E2783D9F5CDB5AC6F20E2715C38FF48F12'
$ExpectedOrigLsSha   = '2785DAF651946782E1831D1CA6E4AD27ADE7CE709C6A31A6CDFD430D3259F9E8'
$ExpectedAsarSha     = '789E2F81AA0A32A196EF5659AED081007BBAEB71CEAB74DEDF5487B11DA269FC'
$ExpectedOrigAsarSha = 'E9B27E4583B0809D7A9B209B09553BB65B31BEB0E8B9EBC1857CA0A85FE1F123'

$GuardDir        = 'D:\AntigravityData\Guard'
$StatePath       = Join-Path $GuardDir 'antigravity-patch-sentinel-state.json'
$AlertPath       = Join-Path $GuardDir 'patch-alert.json'
$LogPath         = Join-Path $GuardDir 'antigravity-patch-sentinel.log'
$LogMaxBytes     = 1MB
$NotifyCooldown  = 60

$LsPath          = 'C:\AntigravityData\Programs\antigravity\resources\bin\language_server.exe'
$OrigLsPath      = 'C:\AntigravityData\Programs\antigravity\resources\bin\language_server.exe.original.bak'
$AsarPath        = 'C:\AntigravityData\Programs\antigravity\resources\app.asar'
$OrigAsarPath    = 'C:\AntigravityData\Programs\antigravity\resources\app.asar.original.bak'
$ToastOverlayDir = 'C:\AntigravityData\Programs\antigravity\resources\toast-overlay'
$ToastRequiredFiles = @(
    'bootstrap.js',
    'config.js',
    'db-proto.js',
    'db-rings-archive.js',
    'db-rings-monitor.js',
    'db-rings-preload.js',
    'db-rings-window.js',
    'db-rings.html',
    'electron-hook.js',
    'ls-graceful-shutdown.js',
    'ls-log-filter.js',
    'notification-store.js',
    'overlay-window.js',
    'storage-dedup.js',
    'toast-preload.js',
    'toast.html'
)
$ToastRegPath    = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings\electron.app.Antigravity'
$KeeperTaskName  = 'Antigravity Patch Keeper'
$KeeperPath      = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1'
$LauncherPath    = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1'

function Write-Log([string]$Line) {
    if ((Test-Path -LiteralPath $LogPath) -and (Get-Item -LiteralPath $LogPath).Length -gt $LogMaxBytes) {
        Move-Item -LiteralPath $LogPath -Destination "$LogPath.1" -Force
    }
    Add-Content -LiteralPath $LogPath -Value ("{0} {1}" -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Line)
}

function Add-Issue($List, [string]$Id, [bool]$Ok, [string]$Expected, [string]$Actual) {
    if (-not $Ok) {
        $List.Add([pscustomobject]@{ id = $Id; expected = $Expected; actual = $Actual })
    }
}

$script:cache = @{}
$script:fileState = [ordered]@{}

function Get-FileSha256([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($Path)
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '')
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

function Resolve-Sha([string]$Path, [bool]$Force) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $item = Get-Item -LiteralPath $Path
    if (-not $Force -and $script:cache.ContainsKey($Path)) {
        $cached = $script:cache[$Path]
        if ([int64]$cached.size -eq $item.Length -and [int64]$cached.mtime -eq $item.LastWriteTimeUtc.Ticks) {
            $script:fileState[$Path] = $cached
            return [string]$cached.sha
        }
    }
    $sha = Get-FileSha256 $Path
    $entry = @{ size = [int64]$item.Length; mtime = [int64]$item.LastWriteTimeUtc.Ticks; sha = $sha }
    $script:cache[$Path] = $entry
    $script:fileState[$Path] = $entry
    return $sha
}

$nowUtc = [datetime]::UtcNow
$oldStateRaw = $null
$stateObj = $null
if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
    $oldStateRaw = Get-Content -LiteralPath $StatePath -Raw
    try {
        $stateObj = $oldStateRaw | ConvertFrom-Json
        if ($stateObj.PSObject.Properties['files']) {
            foreach ($prop in $stateObj.files.PSObject.Properties) {
                $script:cache[$prop.Name] = @{
                    size  = [int64]$prop.Value.size
                    mtime = [int64]$prop.Value.mtime
                    sha   = [string]$prop.Value.sha
                }
            }
        }
    } catch {
        $stateObj = $null
        $script:cache = @{}
    }
}
$forceHash = [bool]$ForceHash

$lsSha = Resolve-Sha $LsPath $forceHash
$origLsSha = Resolve-Sha $OrigLsPath $forceHash
$asarSha = Resolve-Sha $AsarPath $forceHash
$origAsarSha = Resolve-Sha $OrigAsarPath $forceHash

$issues = [Collections.Generic.List[object]]::new()

Add-Issue $issues 'language-server-patched' ($null -ne $lsSha -and $lsSha -eq $ExpectedLsSha) $ExpectedLsSha ($(if ($null -eq $lsSha) { 'MISSING' } else { $lsSha }))
Add-Issue $issues 'language-server-backup' ($null -ne $origLsSha -and $origLsSha -eq $ExpectedOrigLsSha) $ExpectedOrigLsSha ($(if ($null -eq $origLsSha) { 'MISSING' } else { $origLsSha }))
Add-Issue $issues 'app-asar-patched' ($null -ne $asarSha -and $asarSha -eq $ExpectedAsarSha) $ExpectedAsarSha ($(if ($null -eq $asarSha) { 'MISSING' } else { $asarSha }))
Add-Issue $issues 'app-asar-backup' ($null -ne $origAsarSha -and $origAsarSha -eq $ExpectedOrigAsarSha) $ExpectedOrigAsarSha ($(if ($null -eq $origAsarSha) { 'MISSING' } else { $origAsarSha }))

$missingToast = [Collections.Generic.List[string]]::new()
foreach ($tf in $ToastRequiredFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $ToastOverlayDir $tf) -PathType Leaf)) {
        $missingToast.Add($tf)
    }
}
$toastOk = ($missingToast.Count -eq 0)
Add-Issue $issues 'toast-overlay-files' $toastOk ('all ' + $ToastRequiredFiles.Count + ' files present') ($(if ($toastOk) { 'present' } else { 'missing:' + ($missingToast -join ',') }))

$keeperTaskState = 'MISSING'
try {
    $tsCom = New-Object -ComObject 'Schedule.Service'
    try {
        $tsCom.Connect()
        $rootFolder = $tsCom.GetFolder('\')
        try {
            $kt = try { $rootFolder.GetTask($KeeperTaskName) } catch { $null }
            if ($null -ne $kt) {
                try {
                    if (-not $kt.Enabled) { $keeperTaskState = 'Disabled' }
                    elseif ($kt.State -eq 3) { $keeperTaskState = 'Ready' }
                    elseif ($kt.State -eq 4) { $keeperTaskState = 'Running' }
                    else { $keeperTaskState = ('State:' + [string]$kt.State) }
                } finally {
                    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($kt)
                }
            }
        } finally {
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($rootFolder)
        }
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($tsCom)
    }
} catch {
    $keeperTaskState = 'ERROR'
}
$keeperTaskOk = ($keeperTaskState -eq 'Ready' -or $keeperTaskState -eq 'Running')
Add-Issue $issues 'keeper-task-enabled' $keeperTaskOk 'Ready|Running' $keeperTaskState

$toastRegVal = 'MISSING'
try {
    if (Test-Path -LiteralPath $ToastRegPath) {
        $propVal = (Get-ItemProperty -LiteralPath $ToastRegPath -Name Enabled -ErrorAction SilentlyContinue).Enabled
        if ($null -ne $propVal) { $toastRegVal = [string]$propVal }
    }
} catch {
    $toastRegVal = 'ERROR'
}
Add-Issue $issues 'windows-toast-disabled' ($toastRegVal -eq '0') '0' $toastRegVal

$keeperText = ''
if (Test-Path -LiteralPath $KeeperPath -PathType Leaf) { $keeperText = Get-Content -LiteralPath $KeeperPath -Raw }
$keeperPins = $keeperText.Contains($ExpectedLsSha) -and $keeperText.Contains($ExpectedAsarSha)
Add-Issue $issues 'keeper-pins-present' $keeperPins ($ExpectedLsSha + ' + ' + $ExpectedAsarSha) ($(if ($keeperPins) { 'present' } else { 'missing' }))

$launcherText = ''
if (Test-Path -LiteralPath $LauncherPath -PathType Leaf) { $launcherText = Get-Content -LiteralPath $LauncherPath -Raw }
$launcherOk = $launcherText.Contains("'GOMEMLIMIT'") -and $launcherText.Contains("'PYTHONDONTWRITEBYTECODE'") -and $launcherText.Contains('--force-prefers-reduced-motion') -and $launcherText.Contains('--disable-renderer-accessibility') -and $launcherText.Contains('--disable-features=Btm,DIPS')
Add-Issue $issues 'launcher-env-flags' $launcherOk "GOMEMLIMIT + PYTHONDONTWRITEBYTECODE + --force-prefers-reduced-motion + --disable-renderer-accessibility + --disable-features=Btm,DIPS" ($(if ($launcherOk) { 'present' } else { 'missing' }))

if ($Simulate) {
    $issues.Add([pscustomobject]@{ id = $SimulateId; expected = 'SIMULATED-EXPECTED'; actual = 'SIMULATED-ACTUAL' })
}

$fingerprintParts = @()
foreach ($issue in $issues) { $fingerprintParts += ($issue.id + '=' + $issue.actual) }
$fingerprint = ($fingerprintParts -join ';')
$fpSha = [Security.Cryptography.SHA256]::Create()
try {
    $fpHash = ([BitConverter]::ToString($fpSha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fingerprint)))).Replace('-', '')
} finally {
    $fpSha.Dispose()
}

$alertExists = Test-Path -LiteralPath $AlertPath -PathType Leaf
$alert = $null
if ($alertExists) {
    try { $alert = Get-Content -LiteralPath $AlertPath -Raw | ConvertFrom-Json } catch { $alert = $null }
}

if ($issues.Count -eq 0) {
    if ($alertExists) {
        Remove-Item -LiteralPath $AlertPath -Force
        Write-Log 'state=ok alert-cleared'
    }
} else {
    $firstSeen = $nowUtc.ToString('o')
    $notifiedAt = $nowUtc.ToString('o')
    if ($null -ne $alert -and $alert.PSObject.Properties['firstSeen'] -and $alert.PSObject.Properties['fingerprint'] -and [string]$alert.fingerprint -eq $fpHash) {
        $firstSeen = [string]$alert.firstSeen
        if ($alert.PSObject.Properties['notifiedAt']) { $notifiedAt = [string]$alert.notifiedAt }
    }
    $changed = $true
    if ($null -ne $alert -and $alert.PSObject.Properties['fingerprint'] -and [string]$alert.fingerprint -eq $fpHash) { $changed = $false }

    $notify = $changed
    if (-not $notify -and $null -ne $alert -and $alert.PSObject.Properties['notifiedAt']) {
        try {
            $lastNotify = [datetime]::Parse([string]$alert.notifiedAt, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            if (($nowUtc - $lastNotify).TotalMinutes -ge $NotifyCooldown) { $notify = $true }
        } catch {
            $notify = $true
        }
    }

    $alertPayload = [ordered]@{
        firstSeen   = $firstSeen
        notifiedAt  = $notifiedAt
        fingerprint = $fpHash
        issues      = $issues
        recovery    = 'Close Antigravity, then run antigravity-zero-write-toast\install.ps1 and re-apply the L15 language_server candidate (see AGENTS.md red line).'
    }
    if ($changed -or -not $alertExists) {
        $alertPayload['notifiedAt'] = $nowUtc.ToString('o')
    }
    if ($notify) {
        $alertPayload['notifiedAt'] = $nowUtc.ToString('o')
    }
    $newAlertJson = $alertPayload | ConvertTo-Json -Depth 5
    $oldAlertJson = $null
    if ($alertExists) { $oldAlertJson = Get-Content -LiteralPath $AlertPath -Raw }
    if ($null -eq $oldAlertJson -or $newAlertJson.TrimEnd() -ne $oldAlertJson.TrimEnd()) {
        [IO.File]::WriteAllText($AlertPath, $newAlertJson, [Text.UTF8Encoding]::new($false))
    }
    if ($changed) {
        $ids = ($issues | ForEach-Object { $_.id }) -join ','
        Write-Log ("state=patch-missing issues={0}" -f $ids)
    }
    if ($notify -and -not $Simulate) {
        $lines = @('Antigravity 补丁已缺失或不完整：')
        foreach ($issue in $issues) {
            $lines += ("  - {0}: 期望 {1} / 实际 {2}" -f $issue.id, $issue.expected, $issue.actual)
        }
        $lines += ''
        $lines += ('详情：' + $AlertPath)
        $wshell = New-Object -ComObject WScript.Shell
        try {
            [void]$wshell.Popup(($lines -join "`n"), 60, 'Antigravity Patch Sentinel', 48)
        } finally {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($wshell)
        }
    }
}

if ($forceHash) {
    $fullCheckStamp = $nowUtc.ToString('o')
} elseif ($null -ne $stateObj -and $stateObj.PSObject.Properties['lastFullCheck'] -and -not [string]::IsNullOrWhiteSpace([string]$stateObj.lastFullCheck)) {
    $fullCheckStamp = [string]$stateObj.lastFullCheck
} else {
    $fullCheckStamp = $nowUtc.ToString('o')
}

$statePayload = [ordered]@{
    lastFullCheck = $fullCheckStamp
    files         = $script:fileState
}
$newStateJson = $statePayload | ConvertTo-Json -Depth 6 -Compress
if ($null -eq $oldStateRaw -or $newStateJson.TrimEnd() -ne $oldStateRaw.TrimEnd()) {
    [IO.File]::WriteAllText($StatePath, $newStateJson, [Text.UTF8Encoding]::new($false))
}

if ($Simulate) {
    Write-Output ('SIMULATED issues=' + $issues.Count)
} else {
    Write-Output ('checked issues=' + $issues.Count)
}
