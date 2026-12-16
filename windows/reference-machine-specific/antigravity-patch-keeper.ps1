# antigravity-patch-keeper.ps1 - keeps the Antigravity language_server
# file-token login candidate in place across restores and reinstalls.
#
# Three states of the installed language_server.exe:
#   1. candidate SHA  -> patch present, nothing to do.
#   2. original SHA   -> patch missing (manual restore or same-version
#                        reinstall). Re-apply automatically: stage candidate,
#                        verify, rename-dance (works even while Antigravity is
#                        running; the running process keeps the old image and
#                        picks up the patch on next spawn/restart).
#   3. any other SHA  -> official update replaced the binary. NEVER touch it
#                        (old byte offsets do not transfer); popup with a
#                        cooldown so the user knows a re-patch is needed.
#
# Rollback (manual): delete language_server.exe, rename
#   language_server.exe.original.bak back to language_server.exe.
# 1 MB rotating log; one aggregated WScript popup per run. Keep the UTF-8
# BOM: PS 5.1 must decode the Chinese paths below.

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$OriginalSha            = '2785DAF651946782E1831D1CA6E4AD27ADE7CE709C6A31A6CDFD430D3259F9E8'
$CandidateSha           = '8867ED9B422E971823C68266B33B11E2783D9F5CDB5AC6F20E2715C38FF48F12'
$CandidateExe           = 'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.candidate-l15.exe'
$BackupCopyF            = 'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.original.exe'
$AppAsarPath            = 'C:\AntigravityData\Programs\antigravity\resources\app.asar'
$AppAsarExpectedSha     = '789E2F81AA0A32A196EF5659AED081007BBAEB71CEAB74DEDF5487B11DA269FC'
$ToastBootstrapPath     = 'C:\AntigravityData\Programs\antigravity\resources\toast-overlay\bootstrap.js'
$NotifyCooldownMinutes  = 60
$LogMaxBytes            = 1MB

$guardDir   = 'D:\AntigravityData\Guard'
$installExe = 'C:\AntigravityData\Programs\antigravity\resources\bin\language_server.exe'
$backupPath = Join-Path (Split-Path $installExe -Parent) 'language_server.exe.original.bak'
$logPath    = Join-Path $guardDir 'antigravity-patch-keeper.log'
$noticePath = Join-Path $guardDir 'antigravity-patch-keeper-notified.txt'

function Write-WatchLog([string]$Line) {
    if ((Test-Path -LiteralPath $logPath) -and (Get-Item -LiteralPath $logPath).Length -gt $LogMaxBytes) {
        Move-Item -LiteralPath $logPath -Destination "$logPath.1" -Force
    }
    Add-Content -LiteralPath $logPath -Value ("{0} {1}" -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Line)
}

$noticeMessages = [Collections.Generic.List[string]]::new()
function Show-Notice([string]$Message) {
    if (-not $noticeMessages.Contains($Message)) { $noticeMessages.Add($Message) }
}

function Publish-Notices {
    if ($noticeMessages.Count -eq 0) { return }
    $payload = $noticeMessages -join "`n`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $fingerprint = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload)))).Replace('-', '') } finally { $sha.Dispose() }
    if (Test-Path -LiteralPath $noticePath) {
        $lastNotice = Get-Item -LiteralPath $noticePath
        $lastFingerprint = [string](Get-Content -LiteralPath $noticePath -Raw)
        if ($lastFingerprint.Trim() -eq $fingerprint -and $lastNotice.LastWriteTime -gt (Get-Date).AddMinutes(-$NotifyCooldownMinutes)) { return }
    }
    $wshell = New-Object -ComObject WScript.Shell
    [void]$wshell.Popup($payload, 30, 'Antigravity Patch Keeper', 48)
    Set-Content -LiteralPath $noticePath -Value $fingerprint
}

$relocationLinks = @(
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Local\Programs\antigravity';Target='C:\AntigravityData\Programs\antigravity';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.gemini\antigravity';Target='C:\AntigravityData\Profile\.gemini\antigravity';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.gemini\antigravity-browser-profile';Target='D:\AntigravityData\Profile\.gemini\antigravity-browser-profile';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.gemini\antigravity-ide';Target='D:\AntigravityData\Profile\.gemini\antigravity-ide';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.gemini\antigravity-backup';Target='D:\AntigravityData\Profile\.gemini\antigravity-backup';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Roaming\Antigravity';Target='C:\AntigravityData\Profile\AppData\Roaming\Antigravity';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Roaming\Antigravity IDE';Target='D:\AntigravityData\Profile\AppData\Roaming\Antigravity IDE';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.antigravity-ide';Target='D:\AntigravityData\Profile\.antigravity-ide';Type='Junction'},
    [pscustomobject]@{Path='C:\AntigravityData\Antigravity IDE';Target='C:\AntigravityData\Programs\Antigravity IDE';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Local\agy';Target='C:\AntigravityData\Programs\agy';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.gemini\antigravity-cli';Target='C:\AntigravityData\Profile\.gemini\antigravity-cli';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.gemini\config';Target='C:\AntigravityData\Profile\.gemini\config';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Local\Temp\antigravity-stable-user-x64';Target='D:\AntigravityData\Temp\antigravity-stable-user-x64';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Local\antigravity';Target='C:\AntigravityData\Profile\AppData\Local\antigravity';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\AppData\Local\antigravity-updater';Target='D:\AntigravityData\Profile\AppData\Local\antigravity-updater';Type='Junction'},
    [pscustomobject]@{Path='C:\Users\<USER>\.antigravity';Target='D:\AntigravityData\Profile\.antigravity';Type='Junction'}
)
function Get-ProcessesUnderRoots([string[]]$Roots) {
    $prefixes = @($Roots | ForEach-Object { $_.TrimEnd('\') + '\' })
    @(Get-CimInstance Win32_Process | Where-Object {
        $exe = $_.ExecutablePath
        $exe -and @($prefixes | Where-Object { $exe.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    })
}

function Measure-Tree([string]$Path) {
    $files = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File)
    $bytes = 0L
    if ($files.Count -gt 0) {
        $m = $files | Measure-Object -Property Length -Sum
        if ($null -ne $m.Sum) { $bytes = [long]$m.Sum }
    }
    [pscustomobject]@{ Count = [long]$files.Count; Bytes = $bytes }
}

function Repair-AutoMigrateRelocation($Link) {
    $path = $Link.Path
    $target = $Link.Target
    $parentDir = Split-Path -Parent $path
    $item = Get-Item -Force -LiteralPath $path -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        if (-not (Test-Path -LiteralPath $parentDir -PathType Container)) { return 'absent-parent' }
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        New-Item -ItemType Junction -Path $path -Target $target | Out-Null
        $made = Get-Item -Force -LiteralPath $path
        $madeTargets = @($made.Target)
        if ($made.LinkType -ne 'Junction' -or $madeTargets.Count -ne 1 -or ([string]$madeTargets[0]).TrimEnd('\') -ne $target.TrimEnd('\')) {
            return ('recreated junction failed verification at {0}' -f $path)
        }
        Write-WatchLog ('state=relocation-recreated path={0}' -f $path)
        return ''
    }
    if (-not $item.PSIsContainer -or $item.LinkType) { return 'source is not a plain directory' }
    $stamp = [datetime]::UtcNow.ToString('yyyyMMddHHmmssfff')
    $stage = '{0}.migrating-{1}' -f $path, $stamp
    try {
        [System.IO.Directory]::Move($path, $stage)
    } catch {
        return 'deferred-in-use'
    }
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    $targetWasEmpty = (@(Get-ChildItem -LiteralPath $target -Force).Count -eq 0)
    $before = Measure-Tree $stage
    $stageEntries = @(Get-ChildItem -LiteralPath $stage -Force)
    if ($stageEntries.Count -gt 0) {
        & robocopy.exe $stage $target /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
        $rc = $LASTEXITCODE
        if ($rc -ge 8) {
            [System.IO.Directory]::Move($stage, $path)
            return ('robocopy failed exit={0}' -f $rc)
        }
        if ($targetWasEmpty) {
            $after = Measure-Tree $target
            if ($after.Count -ne $before.Count -or $after.Bytes -ne $before.Bytes) {
                [System.IO.Directory]::Move($stage, $path)
                return ('copy verification mismatch files {0}/{1} bytes {2}/{3}' -f $after.Count, $before.Count, $after.Bytes, $before.Bytes)
            }
        } else {
            $stageRootPrefix = $stage.TrimEnd('\') + '\'
            foreach ($sf in @(Get-ChildItem -LiteralPath $stage -Recurse -Force -File)) {
                $relFile = $sf.FullName.Substring($stageRootPrefix.Length)
                $tf = Get-Item -Force -LiteralPath (Join-Path $target $relFile) -ErrorAction SilentlyContinue
                if ($null -eq $tf -or $tf.Length -ne $sf.Length) {
                    [System.IO.Directory]::Move($stage, $path)
                    return ('merge verification mismatch at {0}' -f $relFile)
                }
            }
        }
    }
    try {
        New-Item -ItemType Junction -Path $path -Target $target | Out-Null
    } catch {
        $jErr = $_.Exception.Message
        if (-not (Test-Path -LiteralPath $path)) {
            try {
                [System.IO.Directory]::Move($stage, $path)
                return ('junction create failed, plain directory restored: {0}' -f $jErr)
            } catch {
                return ('junction create failed and restore failed (staged at {0}): {1}' -f $stage, $_.Exception.Message)
            }
        }
        return ('junction create failed because path was recreated concurrently (staged at {0}): {1}' -f $stage, $jErr)
    }
    $made = Get-Item -Force -LiteralPath $path
    $madeTargets = @($made.Target)
    if ($made.LinkType -ne 'Junction' -or $madeTargets.Count -ne 1 -or ([string]$madeTargets[0]).TrimEnd('\') -ne $target.TrimEnd('\')) {
        return ('junction verification failed at {0}; staged copy kept at {1}' -f $path, $stage)
    }
    if ($stageEntries.Count -eq 0) {
        [System.IO.Directory]::Delete($stage, $false)
        Write-WatchLog ('state=relocation-migrated-empty path={0} target={1}' -f $path, $target)
        return ''
    }
    $archiveRoot = 'C:\Users\<USER>\AppData\Local\CodexGuard\_relocated_originals'
    New-Item -ItemType Directory -Path $archiveRoot -Force | Out-Null
    $safeLeaf = (($path -replace '^[A-Za-z]:\\', '') -replace '[\\/:*?"<>|]', '_')
    $keep = Join-Path $archiveRoot ('{0}.{1}' -f $safeLeaf, $stamp)
    [System.IO.Directory]::Move($stage, $keep)
    Write-WatchLog ('state=relocation-migrated path={0} files={1} bytes={2} kept={3}' -f $path, $before.Count, $before.Bytes, $keep)
    return ''
}

function Repair-ProgramsRelocation($Link) {
    $path = $Link.Path
    $target = $Link.Target
    $item = Get-Item -Force -LiteralPath $path -ErrorAction SilentlyContinue
    if ($null -eq $item -or -not $item.PSIsContainer -or $item.LinkType) { return 'source is not a plain directory' }
    foreach ($rel in 'Antigravity.exe', 'resources\bin\language_server.exe') {
        if (-not (Test-Path -LiteralPath (Join-Path $path $rel))) { return ('source install incomplete: {0}' -f $rel) }
    }
    $targetItem = Get-Item -Force -LiteralPath $target -ErrorAction SilentlyContinue
    if ($null -ne $targetItem) {
        if (-not $targetItem.PSIsContainer) { return 'target exists and is not a directory' }
        if (@(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) { return 'target is not empty; refusing to merge' }
    }
    $running = @(Get-ProcessesUnderRoots @($path, $target))
    if ($running.Count -gt 0) { return ('Antigravity is running from the install (PID {0}); quit it, the keeper retries next run' -f $running[0].ProcessId) }
    $before = Measure-Tree $path
    & robocopy.exe $path $target /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    $rc = $LASTEXITCODE
    if ($rc -ge 8) { return ('robocopy failed exit={0}' -f $rc) }
    $after = Measure-Tree $target
    if ($after.Count -ne $before.Count -or $after.Bytes -ne $before.Bytes) {
        return ('copy verification mismatch files {0}/{1} bytes {2}/{3}' -f $after.Count, $before.Count, $after.Bytes, $before.Bytes)
    }
    $keep = '{0}.real-{1}' -f $path, [datetime]::UtcNow.ToString('yyyyMMddHHmmss')
    try { Move-Item -LiteralPath $path -Destination $keep }
    catch { return ('cannot rename plain directory (locked?): {0}' -f $_.Exception.Message) }
    try { New-Item -ItemType Junction -Path $path -Target $target | Out-Null }
    catch {
        Move-Item -LiteralPath $keep -Destination $path
        return ('junction create failed, plain directory restored: {0}' -f $_.Exception.Message)
    }
    $made = Get-Item -Force -LiteralPath $path
    $madeTargets = @($made.Target)
    if ($made.LinkType -ne 'Junction' -or $madeTargets.Count -ne 1 -or ([string]$madeTargets[0]).TrimEnd('\') -ne $target.TrimEnd('\')) {
        return ('junction verification failed at {0}; plain copy kept at {1}' -f $path, $keep)
    }
    Write-WatchLog ('state=relocation-repaired path={0} files={1} bytes={2} kept={3}' -f $path, $after.Count, $after.Bytes, $keep)
    return ''
}

$brokenLinks = [Collections.Generic.List[string]]::new()
try {
foreach ($link in $relocationLinks) {
    $item = Get-Item -Force -LiteralPath $link.Path -ErrorAction SilentlyContinue
    $targets = @()
    if ($null -ne $item) { $targets = @($item.Target) }
    $target = if ($targets.Count -eq 1) { [string]$targets[0] } else { '' }
    if ($null -eq $item -or $item.LinkType -ne $link.Type -or $target.TrimEnd('\') -ne $link.Target.TrimEnd('\')) {
        $reason = 'no automatic repair for this link'
        if ($link.Path -eq $relocationLinks[0].Path) {
            $reason = [string](@(Repair-ProgramsRelocation $link))[-1]
            if ($reason -eq '') { continue }
        }
        elseif ($null -ne $link.PSObject.Properties['AutoMigrate'] -and [bool]$link.AutoMigrate) {
            $reason = [string](@(Repair-AutoMigrateRelocation $link))[-1]
            if ($reason -eq '' -or $reason -eq 'deferred-in-use' -or $reason -eq 'absent-parent') { continue }
        }
        elseif ($null -eq $item -and $link.Path -like 'C:\Users\<USER>\AppData\Local\Temp\*' -and (Test-Path -LiteralPath $link.Target -PathType Container)) {
            try {
                New-Item -ItemType Junction -Path $link.Path -Target $link.Target | Out-Null
                $made = Get-Item -Force -LiteralPath $link.Path
                if ($made.LinkType -eq 'Junction' -and ([string](@($made.Target)[0])).TrimEnd('\') -eq $link.Target.TrimEnd('\')) {
                    Write-WatchLog ('state=relocation-recreated path={0}' -f $link.Path)
                    continue
                }
                $reason = 'recreated junction failed verification'
            }
            catch { $reason = ('recreate failed: {0}' -f $_.Exception.Message) }
        }
        Write-WatchLog ("state=relocation-link-broken path={0} repair={1}; no patch action" -f $link.Path, $reason)
        Show-Notice ("A relocation Junction was replaced or removed: {0} ({1}). The language_server patch step is skipped until it is fixed." -f $link.Path, $reason)
        $brokenLinks.Add($link.Path)
    }
}

function Get-WeTypeUpdaterPaths([string]$Root) {
    return @(Get-ChildItem -LiteralPath $Root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+(\.\d+)*$|^WetypeCore_\d+(\.\d+)*$' } | ForEach-Object { Join-Path $_.FullName 'wetype_update.exe' } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
}
$weTypeRoot = 'C:\Program Files\Tencent\WeType'
$weTypeUpdateExes = @(Get-WeTypeUpdaterPaths $weTypeRoot)
foreach ($weTypeUpdateExe in $weTypeUpdateExes) {
    Write-WatchLog ("state=wetype-updater-present path={0}" -f $weTypeUpdateExe)
    Show-Notice ("WeType updater reappeared at {0}; WeType patch may be overwritten." -f $weTypeUpdateExe)
}

$agShortcuts = @(
    'C:\Users\<USER>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Antigravity.lnk',
    'C:\Users\<USER>\Desktop\Antigravity.lnk'
)
$agLauncherVbs = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.vbs'
$wscriptExe = 'C:\Windows\System32\wscript.exe'
$lnkShell = $null
if (Test-Path -LiteralPath $agLauncherVbs -PathType Leaf) {
    $expectedAgArgs = ('"{0}"' -f $agLauncherVbs)
    $expectedAgDir = 'C:\AntigravityData\Programs\antigravity'
    $expectedAgIcon = 'C:\AntigravityData\Programs\antigravity\Antigravity.exe,0'
    foreach ($agLnk in $agShortcuts) {
        if (-not (Test-Path -LiteralPath $agLnk -PathType Leaf)) { continue }
        try {
            if ($null -eq $lnkShell) { $lnkShell = New-Object -ComObject WScript.Shell }
            $agSc = $lnkShell.CreateShortcut($agLnk)
            if ($agSc.TargetPath -ne $wscriptExe -or $agSc.Arguments -ne $expectedAgArgs -or $agSc.WorkingDirectory -ne $expectedAgDir -or $agSc.IconLocation -ne $expectedAgIcon) {
                $agSc.TargetPath = $wscriptExe
                $agSc.Arguments = $expectedAgArgs
                $agSc.WorkingDirectory = $expectedAgDir
                $agSc.IconLocation = $expectedAgIcon
                $agSc.Save()
                Write-WatchLog ('state=antigravity-lnk-repaired path={0}' -f $agLnk)
            }
        } catch {
            Write-WatchLog ('state=antigravity-lnk-repair-failed path={0} error={1}' -f $agLnk, $_.Exception.Message)
        }
    }
}

# (Machine-specific non-Antigravity shortcuts and third-party updater blocks omitted in sanitized OSS reference.)

$optGuideDir = 'C:\Users\<USER>\AppData\Local\Google\Chrome\User Data\OptGuideOnDeviceModel'
if (Test-Path -LiteralPath $optGuideDir -PathType Container) {
    try {
        Remove-Item -LiteralPath $optGuideDir -Recurse -Force
        Write-WatchLog ('state=chrome-optguide-removed path={0}' -f $optGuideDir)
    } catch {
        Write-WatchLog ('state=chrome-optguide-remove-failed path={0} error={1}' -f $optGuideDir, $_.Exception.Message)
        Show-Notice ('Chrome on-device model folder could not be removed: {0}' -f $optGuideDir)
    }
}
$chromeRunSubKey = 'Software\Microsoft\Windows\CurrentVersion\Run'
$chromeSaSubKey  = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$chromeRunReg    = $null
$chromeSaReg     = $null
try {
    $chromeRunReg = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($chromeRunSubKey, $false)
    if ($null -ne $chromeRunReg) {
        $chromeNames = @($chromeRunReg.GetValueNames() | Where-Object { $_ -like 'GoogleChromeAutoLaunch*' })
        if ($chromeNames.Count -gt 0) {
            $chromeSaReg = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($chromeSaSubKey, $false)
            foreach ($chromeName in $chromeNames) {
                $curSa = $null
                if ($null -ne $chromeSaReg) { $curSa = $chromeSaReg.GetValue($chromeName) }
                if (-not ($curSa -is [byte[]] -and $curSa.Length -ge 12 -and (($curSa[0] -band 1) -eq 1))) {
                    $saWrite = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($chromeSaSubKey)
                    try {
                        $disBytes = New-Object byte[] 12
                        $disBytes[0] = 3
                        [Array]::Copy([BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc()), 0, $disBytes, 4, 8)
                        $saWrite.SetValue($chromeName, $disBytes, [Microsoft.Win32.RegistryValueKind]::Binary)
                        Write-WatchLog ('state=chrome-autolaunch-disabled name={0}' -f $chromeName)
                    } finally {
                        if ($null -ne $saWrite) { $saWrite.Close() }
                    }
                }
            }
        }
    }
} catch {
    Write-WatchLog ('state=chrome-autolaunch-disable-failed error={0}' -f $_.Exception.Message)
    Show-Notice ('Chrome login autolaunch could not be disabled: {0}' -f $_.Exception.Message)
} finally {
    if ($null -ne $chromeSaReg)  { $chromeSaReg.Close() }
    if ($null -ne $chromeRunReg) { $chromeRunReg.Close() }
}

$defScanPol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' -ErrorAction SilentlyContinue
$defSpyPol  = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\SpyNet' -ErrorAction SilentlyContinue
$wsearchReg = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\WSearch' -ErrorAction SilentlyContinue
$defIssues  = @()
if ($null -eq $defScanPol -or $defScanPol.ScheduleDay -ne 8 -or $defScanPol.DisableCatchupFullScan -ne 1 -or $defScanPol.DisableCatchupQuickScan -ne 1) {
    $defIssues += 'ScanSchedulePolicy'
}
if ($null -eq $defSpyPol -or $defSpyPol.SpyNetReporting -ne 0 -or $defSpyPol.SubmitSamplesConsent -ne 2) {
    $defIssues += 'SpyNetPolicy'
}
if ($null -eq $wsearchReg -or $wsearchReg.Start -ne 4) {
    $defIssues += 'WSearchNotDisabled'
}
if ($defIssues.Count -gt 0) {
    $issueText = $defIssues -join ','
    Write-WatchLog ("state=defender-or-wsearch-policy-drift issues={0}" -f $issueText)
    Show-Notice ("Windows Defender / WSearch protection policy drifted ({0}); scheduled scans or indexing may have been re-enabled by an update." -f $issueText)
}

foreach ($pwshProf in @(
    'C:\Users\<USER>\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-Interactive',
    'C:\Users\<USER>\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive',
    'C:\Users\<USER>\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-ServerMode'
)) {
    if (-not (Test-Path -LiteralPath $pwshProf -PathType Leaf)) { continue }
    try {
        $attr = [IO.File]::GetAttributes($pwshProf)
        if (($attr -band [IO.FileAttributes]::ReadOnly) -eq 0) {
            [IO.File]::SetAttributes($pwshProf, ($attr -bor [IO.FileAttributes]::ReadOnly))
            Write-WatchLog ('state=pwsh-startup-profile-readonly-repaired path={0}' -f $pwshProf)
        }
    } catch {
        Write-WatchLog ('state=pwsh-startup-profile-readonly-failed path={0} error={1}' -f $pwshProf, $_.Exception.Message)
    }
}

function Get-Sha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    # certutil does not depend on the caller's PSModulePath; a pwsh 7 parent
    # hides Get-FileHash from this PS 5.1 child.
    $line = (& certutil.exe -hashfile $Path SHA256 | Select-String -Pattern '^[0-9a-fA-F]{64}$' | Select-Object -First 1)
    if ($null -eq $line) { return $null }
    return $line.ToString().Trim().ToUpper()
}

# (Machine-specific Pi plugin patches omitted in sanitized OSS reference.)

try {
    $gbkStrict = [Text.Encoding]::GetEncoding(936, (New-Object Text.EncoderExceptionFallback), (New-Object Text.DecoderExceptionFallback))
    $utf8Strict = New-Object Text.UTF8Encoding($false, $true)
    $mojibakeHits = [Collections.Generic.List[string]]::new()
    foreach ($wsRoot in @('C:\workspace', 'C:\workspace-alt')) {
        if (-not (Test-Path -LiteralPath $wsRoot -PathType Container)) { continue }
        foreach ($d1 in @(Get-ChildItem -LiteralPath $wsRoot -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($d1.Name -match '[^\u0000-\u007F]') {
                try {
                    $rec1 = $utf8Strict.GetString($gbkStrict.GetBytes($d1.Name))
                    if ($rec1 -ne $d1.Name -and $rec1 -match '[\u4e00-\u9fff]') { $mojibakeHits.Add(("{0} (intended: {1})" -f $d1.FullName, $rec1)) }
                } catch {}
            }
            if ($d1.Name -notin @('node_modules', '.git', '.venv', 'venv', '__pycache__')) {
                foreach ($d2 in @(Get-ChildItem -LiteralPath $d1.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                    if ($d2.Name -match '[^\u0000-\u007F]') {
                        try {
                            $rec2 = $utf8Strict.GetString($gbkStrict.GetBytes($d2.Name))
                            if ($rec2 -ne $d2.Name -and $rec2 -match '[\u4e00-\u9fff]') { $mojibakeHits.Add(("{0} (intended: {1})" -f $d2.FullName, $rec2)) }
                        } catch {}
                    }
                }
            }
        }
    }
    if ($mojibakeHits.Count -gt 0) {
        Write-WatchLog ("state=workspace-mojibake-dir count={0} items={1}" -f $mojibakeHits.Count, ($mojibakeHits -join '; '))
        Show-Notice ("Detected UTF-8->GBK mojibake workspace directory (likely from BOM-less .ps1 in powershell.exe 5.1 or cross-shell encoding):`n" + ($mojibakeHits -join "`n"))
    }
    $browserProcs = @([Diagnostics.Process]::GetProcessesByName('chrome')) + @([Diagnostics.Process]::GetProcessesByName('msedge'))
    $hasBrowser = $browserProcs.Count -gt 0
    foreach ($bp in $browserProcs) { try { $bp.Dispose() } catch {} }
    if ($hasBrowser) {
        $uncappedHeadless = [Collections.Generic.List[string]]::new()
        foreach ($wp in @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe'" -ErrorAction SilentlyContinue)) {
            $cmd = [string]$wp.CommandLine
            if ($cmd -and ($cmd -match '--headless(?:=|\s|$)') -and ($cmd -notmatch '\s--type=') -and ($cmd -notmatch '--disk-cache-size=')) {
                $snippet = $(if ($cmd.Length -gt 180) { $cmd.Substring(0, 180) + '...' } else { $cmd })
                $uncappedHeadless.Add(("PID {0}: {1}" -f $wp.ProcessId, $snippet))
            }
        }
        if ($uncappedHeadless.Count -gt 0) {
            Write-WatchLog ("state=headless-browser-uncapped-cache count={0}" -f $uncappedHeadless.Count)
            Show-Notice ("Headless Chromium main process running without --disk-cache-size=1 (risks multi-GB Web Worker cache churn):`n" + ($uncappedHeadless -join "`n"))
        }
    }
    $pendingDir = 'D:\AntigravityData\Profile\AppData\Local\antigravity-updater\pending'
    if (Test-Path -LiteralPath $pendingDir -PathType Container) {
        $pendingFiles = @(Get-ChildItem -LiteralPath $pendingDir -File -Force -ErrorAction SilentlyContinue)
        if ($pendingFiles.Count -gt 0) {
            $pendingBytes = 0L
            $pendingNames = [Collections.Generic.List[string]]::new()
            foreach ($pf in $pendingFiles) {
                $pendingBytes += [long]$pf.Length
                $pendingNames.Add($pf.Name)
            }
            $pendingMiB = [Math]::Round($pendingBytes / 1048576.0, 2)
            $pendingVer = ''
            $updInfoPath = Join-Path $pendingDir 'update-info.json'
            if (Test-Path -LiteralPath $updInfoPath -PathType Leaf) {
                try {
                    $updInfo = Get-Content -LiteralPath $updInfoPath -Raw | ConvertFrom-Json
                    if ($updInfo -and $updInfo.PSObject.Properties['version']) {
                        $pendingVer = [string]$updInfo.version
                    }
                } catch {}
            }
            Write-WatchLog ("state=antigravity-pending-update count={0} mib={1} ver={2} files={3}" -f $pendingFiles.Count, $pendingMiB, $pendingVer, ($pendingNames -join ','))
            $verTag = if ($pendingVer) { " v$pendingVer" } else { '' }
            Show-Notice ("Antigravity downloaded a pending update{0} ({1} files, {2} MiB) in antigravity-updater\pending. Do NOT restart Antigravity or reboot blindly, or the installer will overwrite the 15-layer language_server.exe patch and cause heavy A: writes. Port the patch or clear pending first." -f $verTag, $pendingFiles.Count, $pendingMiB)
        }
    }
    try {
        $edgeGuardPs1 = 'C:\Users\<USER>\AppData\Local\CodexGuard\edge-lock-guard.ps1'
        if (Test-Path -LiteralPath $edgeGuardPs1 -PathType Leaf) {
            & $edgeGuardPs1
        }
    } catch {
        Write-WatchLog ("state=edge-lock-guard-error error={0}" -f $_.Exception.Message)
    }
} catch {
    Write-WatchLog ("state=sentinel-check-error error={0}" -f $_.Exception.Message)
}

if ($brokenLinks.Count -gt 0) { exit 1 }

$stateFile = Join-Path $guardDir 'antigravity-patch-keeper-state.json'
function Save-HashState([string]$Sha, [long]$DrsLen, [long]$DrsTicks, [long]$AsarLen, [long]$AsarTicks) {
    $current = Get-Item -LiteralPath $installExe -ErrorAction Stop
    $tempState = "$stateFile.tmp"
    @{ sha = $Sha; size = $current.Length; mtime = $current.LastWriteTimeUtc.Ticks; drsSize = $DrsLen; drsMtime = $DrsTicks; asarSize = $AsarLen; asarMtime = $AsarTicks; hashDate = [datetime]::UtcNow.ToString('yyyy-MM-dd') } |
        ConvertTo-Json -Compress | Set-Content -LiteralPath $tempState
    Move-Item -LiteralPath $tempState -Destination $stateFile -Force
}
function Set-VerifiedOriginalBackup([string]$Source, [string]$Destination, [string]$Token) {
    if ((Get-Sha256 $Destination) -eq $OriginalSha) { return }
    $tempBackup = "$Destination.new-$Token"
    Copy-Item -LiteralPath $Source -Destination $tempBackup -Force
    if ((Get-Sha256 $tempBackup) -ne $OriginalSha) {
        Remove-Item -LiteralPath $tempBackup -Force -ErrorAction SilentlyContinue
        throw "backup verification failed: $Destination"
    }
    Move-Item -LiteralPath $tempBackup -Destination $Destination -Force
}
$meta = Get-Item -LiteralPath $installExe -ErrorAction SilentlyContinue
if ($null -eq $meta) {
    Write-WatchLog 'state=missing installed exe absent; no action while app dir may be mid-update'
    Show-Notice 'Antigravity language_server.exe is missing. If an update is in progress, wait; otherwise check the install.'
    exit 0
}
$drsCurLen = -1L
$drsCurTicks = -1L
$asarMeta = Get-Item -LiteralPath $AppAsarPath -ErrorAction SilentlyContinue
$asarCurLen = $(if ($null -ne $asarMeta) { [long]$asarMeta.Length } else { -1L })
$asarCurTicks = $(if ($null -ne $asarMeta) { [long]$asarMeta.LastWriteTimeUtc.Ticks } else { -1L })
$toastBootOk = Test-Path -LiteralPath $ToastBootstrapPath -PathType Leaf
$prev = $null
if (Test-Path -LiteralPath $stateFile) {
    try { $prev = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json } catch { $prev = $null }
}
$today = [datetime]::UtcNow.ToString('yyyy-MM-dd')
$installed = $null
$cacheHit = $false
try {
    if ($prev -and ([long]$prev.size -eq $meta.Length) -and ([long]$prev.mtime -eq $meta.LastWriteTimeUtc.Ticks) -and
        ($asarCurLen -gt 0L) -and $toastBootOk -and
        $prev.PSObject.Properties['asarSize'] -and $prev.PSObject.Properties['asarMtime'] -and
        ([long]$prev.asarSize -eq $asarCurLen) -and ([long]$prev.asarMtime -eq $asarCurTicks) -and
        ([string]$prev.hashDate -eq $today) -and ([string]$prev.sha).ToUpper() -eq $CandidateSha) {
        $installed = $CandidateSha
        $cacheHit = $true
    }
} catch { $installed = $null; $cacheHit = $false }
if ($cacheHit) {
    exit 0
}
$asarStateLen = -1L
$asarStateTicks = -1L
if (-not $toastBootOk) {
    Write-WatchLog ("state=toast-bootstrap-missing path={0}" -f $ToastBootstrapPath)
    Show-Notice ("Zero-write toast overlay bootstrap is missing ({0}). Re-run antigravity-zero-write-toast\install.ps1 after closing Antigravity." -f $ToastBootstrapPath)
}
if ($null -eq $asarMeta) {
    Write-WatchLog ("state=toast-asar-missing path={0}" -f $AppAsarPath)
    Show-Notice ("Antigravity app.asar is missing ({0}). Check whether an update is in progress." -f $AppAsarPath)
} else {
    $asarChanged = $true
    try {
        if ($prev -and $prev.PSObject.Properties['asarSize'] -and $prev.PSObject.Properties['asarMtime'] -and
            ([long]$prev.asarSize -eq $asarCurLen) -and ([long]$prev.asarMtime -eq $asarCurTicks)) {
            $asarChanged = $false
            $asarStateLen = $asarCurLen
            $asarStateTicks = $asarCurTicks
        }
    } catch { $asarChanged = $true }
    if ($asarChanged) {
        $asarSha = Get-Sha256 $AppAsarPath
        if ($asarSha -eq $AppAsarExpectedSha) {
            $asarStateLen = $asarCurLen
            $asarStateTicks = $asarCurTicks
        } else {
            $asarShow = $(if ($asarSha) { $asarSha } else { 'UNREADABLE' })
            Write-WatchLog ("state=toast-asar-mismatch sha={0} expected={1}" -f $asarShow, $AppAsarExpectedSha)
            Show-Notice ("Antigravity app.asar changed (sha={0}, expected={1}). A silent update may have overwritten the zero-write toast overlay loader; Windows toast registry Enabled=0 still prevents native writes, run antigravity-zero-write-toast\install.ps1 to restore the overlay." -f $asarShow, $AppAsarExpectedSha)
        }
    }
}
if ($null -eq $installed) {
    $installed = Get-Sha256 $installExe
    if ($null -ne $installed) { Save-HashState $installed $drsCurLen $drsCurTicks $asarStateLen $asarStateTicks }
}
$preShow = $(if ($installed) { $installed } else { 'MISSING' })
Write-WatchLog ("run start installed={0}" -f $preShow)

if ($null -eq $installed) {
    Write-WatchLog 'state=missing hash failed; patch state UNVERIFIED'
    Show-Notice 'Patch keeper could not hash language_server.exe (locked or read error). Patch state is unverified; it retries next hour.'
    exit 1
}

if ($installed -eq $CandidateSha) {
    Write-WatchLog 'state=patched ok'
    exit 0
}

if ($installed -eq $OriginalSha) {
    # A cached original never reaches here: the installed object was freshly
    # hashed above. Verify and stage the candidate before displacing anything.
    $cand = Get-Sha256 $CandidateExe
    if ($cand -ne $CandidateSha) {
        $candShow = $(if ($cand) { $cand } else { 'MISSING' })
        Write-WatchLog ("state=apply-aborted candidate missing or hash mismatch cand={0}" -f $candShow)
        Show-Notice 'Patch candidate file is missing or modified; no executable was changed.'
        exit 1
    }
    $token = [guid]::NewGuid().ToString('N')
    $stagePath = "$installExe.new-$token"
    $oldPath = "$installExe.old-$token"
    Copy-Item -LiteralPath $CandidateExe -Destination $stagePath -Force
    if ((Get-Sha256 $stagePath) -ne $CandidateSha) {
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
        Write-WatchLog 'state=apply-aborted staged hash mismatch'
        exit 1
    }
    try {
        Move-Item -LiteralPath $installExe -Destination $oldPath
    } catch {
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
        Write-WatchLog ("state=apply-failed rename-away error {0}" -f $_.Exception.Message)
        Show-Notice 'Patch keeper could not stage the installed executable; nothing was replaced.'
        exit 1
    }

    # Re-hash the ACTUAL displaced object. This closes metadata-cache and
    # update races: only the exact known original can refresh backups or be
    # replaced. Unknown content is restored/preserved and never overwritten.
    $oldSha = Get-Sha256 $oldPath
    if ($oldSha -ne $OriginalSha) {
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $installExe)) {
            Move-Item -LiteralPath $oldPath -Destination $installExe
            Write-WatchLog ("state=apply-aborted displaced sha changed={0}; object restored" -f $(if ($oldSha) { $oldSha } else { 'MISSING' }))
        } else {
            Write-WatchLog ("state=apply-aborted update race; unknown displaced object preserved={0}" -f $oldPath)
        }
        Show-Notice 'Antigravity changed during patch preparation. Unknown executable content was not overwritten; the keeper stopped.'
        exit 1
    }

    try {
        Set-VerifiedOriginalBackup $oldPath $backupPath $token
        Set-VerifiedOriginalBackup $oldPath $BackupCopyF $token
    } catch {
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $installExe)) { Move-Item -LiteralPath $oldPath -Destination $installExe }
        Write-WatchLog ("state=apply-aborted {0}" -f $_.Exception.Message)
        Show-Notice 'Original backup verification failed; no patch was installed.'
        exit 1
    }

    # An updater may have created a new target while the known original was
    # displaced. Never overwrite that target; backups are already verified.
    if (Test-Path -LiteralPath $installExe) {
        $racedSha = Get-Sha256 $installExe
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue
        Write-WatchLog ("state=apply-aborted target reappeared sha={0}; no action" -f $(if ($racedSha) { $racedSha } else { 'MISSING' }))
        Show-Notice 'Antigravity updated while the patch was being prepared. The new target was left untouched.'
        exit 0
    }

    try {
        Move-Item -LiteralPath $stagePath -Destination $installExe
    } catch {
        if (-not (Test-Path -LiteralPath $installExe)) { Move-Item -LiteralPath $oldPath -Destination $installExe }
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
        Write-WatchLog ("state=apply-failed rename-in error {0}; original restored when safe" -f $_.Exception.Message)
        Show-Notice 'Patch apply failed; the known original was restored when the target was free.'
        exit 1
    }

    $now = Get-Sha256 $installExe
    if ($now -eq $CandidateSha) {
        Remove-Item -LiteralPath $oldPath -Force
        Save-HashState $CandidateSha $drsCurLen $drsCurTicks $asarStateLen $asarStateTicks
        Write-WatchLog 'state=applied patch in place; active on next language_server spawn'
        exit 0
    }

    # Do not delete/overwrite a target whose identity is uncertain: an updater
    # may have won the race after stage-in. Restore only if the target vanished.
    if (-not (Test-Path -LiteralPath $installExe)) { Move-Item -LiteralPath $oldPath -Destination $installExe }
    else { Remove-Item -LiteralPath $oldPath -Force }
    $nowShow = $(if ($now) { $now } else { 'MISSING' })
    Write-WatchLog ("state=apply-verify-failed installed={0}; unknown target left untouched" -f $nowShow)
    Show-Notice 'Patch final verification failed. Unknown target content was left untouched; check the installation.'
    exit 1
}

# Unknown SHA: official update or user-modified binary. Hands off.
Write-WatchLog ("state=unknown-version installed={0}; no action" -f $installed)
Show-Notice 'Antigravity was updated: the installed language_server.exe is a new version, so the write-reduction patch is no longer applied (the old byte patch must never run on a new binary). Ask for a re-patch of the new version.'
exit 0
} finally { Publish-Notices }
