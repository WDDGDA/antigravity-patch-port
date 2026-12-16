param(
    [switch]$DryRun,
    [switch]$AuditWaived
)
$ErrorActionPreference = 'Stop'
$P = 'C:\antigravity-patch-port\antigravity-log-append-patch'
$B = Join-Path $P 'build-2.40.0'
$Log = 'C:\antigravity-patch-port\.tmp\swap-2.40.0.log'
$Installer = Join-Path $B 'Antigravity-x64.2.40.0.exe'
$UpdInfoJson = Join-Path $B 'update-info.json'
$PendingDir = 'D:\AntigravityData\Profile\AppData\Local\antigravity-updater\pending'
$InstSha = '303A0BA884FF7D4CA9B286F792E52B1A0A31CBF2DA6389F5D50301F6EF24CD40'
$InstSha512B64 = 'DnFR5BoK9FEt6Hto+VlGokPty6o2fq6WLlsOcsQt3uwWNX/H5ZdPQa3E4FnOETdyQwjtR6Z5/MlgKx55GNiHhw=='
$Install = 'C:\AntigravityData\Programs\antigravity'
$AgExe = Join-Path $Install 'Antigravity.exe'
$Ls = Join-Path $Install 'resources\bin\language_server.exe'
$LsOrigBak = Join-Path $Install 'resources\bin\language_server.exe.original.bak'
$AppAsar = Join-Path $Install 'resources\app.asar'
$AppAsarOrigBak = Join-Path $Install 'resources\app.asar.original.bak'
$OrigAsarSha = '2B9919D7AFADF9209FECBDFF9EC967CD601A68FC562A14521AD866A99270E396'
$PatchedAsarSha = '43DE82FE8473AC2CF1B1DCC2A49B1474494CC49BD6CBBD7816F6A48CB806DFEE'
$ToastInstallPs1 = 'C:\antigravity-patch-port\antigravity-zero-write-toast\install.ps1'
$AsarPatchPy = 'C:\antigravity-patch-port\antigravity-zero-write-toast\asar_patch.py'
$Keeper = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1'
$KeeperTask = 'Antigravity Patch Keeper'
$PatchKeeperPy = Join-Path $B 'patch-live-keeper.py'
$KeeperBak = $Keeper + '.bak-pre-2.40.0'
$LauncherPs1 = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1'
$LauncherVbs = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.vbs'
$OrigSha = '9120F81FC34AD378EABE75D378384C25397C9D8C1A58CC0DE1538AFAD9E49489'
$NewCand = '91F6CD80364A23A607D5A07D3A02E90A98BE7CD844DBBC9B5B8D338DCFD94A4E'
$ValidPrevShas = @(
    '967E455EB334C50C37C213663DD805C78DDBF530F46C47C3AB16931541927F7C',
    '280E8735868BA18FC95D19345355868FE2BC12C4FFD2CDEE14E2A6A6FC38A124',
    'F84FD6E674A472970F165277540F95AA9F4015713744DDC72306493463D7E577'
)

New-Item -ItemType Directory -Force (Split-Path $Log) | Out-Null
function L([string]$m) { Add-Content -LiteralPath $Log -Value ("{0:HH:mm:ss} {1}" -f (Get-Date), $m) -Encoding utf8 }
function Sha([string]$p) {
    $s = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($p)
    try { return ([BitConverter]::ToString($s.ComputeHash($fs))).Replace('-', '').ToUpper() }
    finally { $fs.Dispose(); $s.Dispose() }
}
function Assert-SingleUtf8Bom([string]$p) {
    $bytes = [IO.File]::ReadAllBytes($p)
    if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
        throw "missing UTF-8 BOM: $p"
    }
    if ($bytes.Length -ge 6 -and $bytes[3] -eq 0xEF -and $bytes[4] -eq 0xBB -and $bytes[5] -eq 0xBF) {
        throw "double UTF-8 BOM: $p"
    }
}
function Assert-Ps51Parse([string]$p) {
    $ps51Mod = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $oldMod = $env:PSModulePath
    $env:PSModulePath = $ps51Mod
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $ps51Err = & C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -Command "`$t=`$null; `$e=`$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$p', [ref]`$t, [ref]`$e); Write-Output `$e.Count" 2>&1
    $ps51Rc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
    $env:PSModulePath = $oldMod
    if ($ps51Rc -ne 0 -or ([string]($ps51Err | Select-Object -Last 1)).Trim() -ne '0') {
        throw ("PS 5.1 parse failed for ${p}: rc=$ps51Rc errors=" + ($ps51Err -join ' '))
    }
}
$KeeperDisabled = $false
$KeeperPatched = $false
$InstallerStarted = $false
$SwapCommitted = $false
function Restore-OnAbort {
    if ($SwapCommitted) { return }
    $restoredKeeper = $false
    if ($KeeperPatched -and (Test-Path -LiteralPath $KeeperBak -PathType Leaf)) {
        try {
            Copy-Item -LiteralPath $KeeperBak -Destination $Keeper -Force
            $script:KeeperPatched = $false
            $restoredKeeper = $true
            L 'abort-cleanup: restored live Keeper from pre-2.40.0 backup'
        } catch {
            L ('abort-cleanup: failed to restore Keeper: ' + $_.Exception.Message)
        }
    }
    if ($KeeperDisabled -or $restoredKeeper) {
        $diskLsSha = if (Test-Path -LiteralPath $Ls -PathType Leaf) { try { Sha $Ls } catch { '' } } else { '' }
        if ((-not $InstallerStarted) -or ($ValidPrevShas -contains $diskLsSha)) {
            if ($KeeperDisabled) {
                try {
                    Enable-ScheduledTask -TaskName $KeeperTask | Out-Null
                    $script:KeeperDisabled = $false
                    L 'abort-cleanup: re-enabled Keeper task because installed LS is still 2.39.0'
                } catch {
                    L ('abort-cleanup: failed to re-enable Keeper task: ' + $_.Exception.Message)
                }
            }
        } else {
            try {
                Disable-ScheduledTask -TaskName $KeeperTask -ErrorAction SilentlyContinue | Out-Null
                $script:KeeperDisabled = $true
            } catch {}
            L "abort-cleanup: kept Keeper disabled because disk LS ($diskLsSha) is no longer 2.39.0; run rollback-2.40.0.ps1 -Execute"
        }
    }
}
function Fail([string]$m) { L "ABORT: $m"; Restore-OnAbort; exit 1 }
trap { L ("TRAP: " + $_.Exception.Message + " at line " + $_.InvocationInfo.ScriptLineNumber); Restore-OnAbort; exit 1 }

if (-not $DryRun) {
    L 'waiting 12s before closing app so caller session completes cleanly'
    Start-Sleep -Seconds 12
}
L 'start'
if (-not (Test-Path -LiteralPath $Installer)) { Fail "missing installer: $Installer" }
if ((Sha $Installer) -ne $InstSha) { Fail 'installer sha256 mismatch' }
$sig = Get-AuthenticodeSignature -LiteralPath $Installer
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Google LLC') {
    Fail ("installer signature failed: status=$($sig.Status) subject=$($sig.SignerCertificate.Subject)")
}

$lsCur = Sha $Ls
if ($ValidPrevShas -notcontains $lsCur) { Fail "installed LS sha is unexpected: $lsCur" }
if ((Sha (Join-Path $B 'language_server.candidate-l15.exe')) -ne $NewCand) { Fail '2.40.0 candidate sha mismatch' }
if ((Sha (Join-Path $B 'language_server.original.exe')) -ne $OrigSha) { Fail 'project 2.40.0 original sha mismatch' }
$pkg = Get-Content -LiteralPath (Join-Path $B 'package-verification.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$previousInstaller = [string]$pkg.previous_full_installer
if (-not (Test-Path -LiteralPath $previousInstaller -PathType Leaf) -or (Sha $previousInstaller) -ne ([string]$pkg.previous_full_installer_sha256).ToUpper()) { Fail '2.39.0 full Hub rollback installer is missing or has wrong SHA' }
$compat = Get-Content -LiteralPath (Join-Path $B 'data-compatibility.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($compat.candidate_sha256.ToUpper() -ne $NewCand -or $compat.round_trip_passed -ne $true) { Fail 'data compatibility round-trip is not approved for this candidate' }
if ((Test-Path -LiteralPath 'C:\antigravity-patch-port\.agents\hooks.json') -or (Test-Path -LiteralPath 'C:\antigravity-patch-port\.agents\hooks')) { Fail 'removed project hook was resurrected' }
$updObj = Get-Content -LiteralPath $UpdInfoJson -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $updObj -or $updObj.sha512 -ne $InstSha512B64) { Fail 'quarantined update-info.json SHA512 mismatch' }
if (-not (Test-Path -LiteralPath $ToastInstallPs1 -PathType Leaf)) { Fail "missing toast install script: $ToastInstallPs1" }
if (-not (Test-Path -LiteralPath $AsarPatchPy -PathType Leaf)) { Fail "missing asar_patch.py: $AsarPatchPy" }

$reqFiles = @('port-build.json', 'port-static.json', 'opt2-sandbox-verify.json', 'full-native-regular.json', 'full-native-gc.json', 'write-startup-baseline.py', 'post-swap-verify.py', 'patch-live-keeper.py', 'package-verification.json', 'data-compatibility.json')
if (-not $AuditWaived) { $reqFiles += 'independent-audit.json' }
foreach ($req in $reqFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $B $req))) { Fail "missing pre-swap verification file: $req" }
}
if (-not $AuditWaived) {
    $audit = Get-Content -LiteralPath (Join-Path $B 'independent-audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($audit.verdict -ne 'GO' -or $audit.candidate_sha256.ToUpper() -ne $NewCand) { Fail 'independent-audit.json verdict is not GO for 2.40.0 candidate' }
}
$staticRep = Get-Content -LiteralPath (Join-Path $B 'port-static.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if (
    $staticRep.candidate_sha256.ToUpper() -ne $NewCand -or
    $staticRep.layer_count -ne 15 -or
    $staticRep.generator_imported -ne $false -or
    $staticRep.restore_matches_baseline -ne $true -or
    $staticRep.reloc_collisions -ne 0 -or
    $staticRep.pctab_aliasing_collisions -ne 0
) {
    Fail 'port-static.json mismatch for 2.40.0 candidate'
}
foreach ($prop in $staticRep.layers_verified.PSObject.Properties) {
    if ($prop.Value -ne $true) { Fail ("port-static.json layer check failed: " + $prop.Name) }
}
$sandboxRep = Get-Content -LiteralPath (Join-Path $B 'opt2-sandbox-verify.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if (
    $sandboxRep.test_a_opt2.sha256.ToUpper() -ne $NewCand -or
    $sandboxRep.test_b_opt2_fresh.sha256.ToUpper() -ne $NewCand -or
    $sandboxRep.test_b_opt2_preseed.sha256.ToUpper() -ne $NewCand -or
    $sandboxRep.test_b_orig_check.page_size -ne 32768 -or
    $sandboxRep.test_a_opt2.checkpoint_1_past_1000.checkpointed_after_base -ne $false -or
    $sandboxRep.test_a_opt2.checkpoint_2_past_3800.checkpointed_after_base -ne $true -or
    $sandboxRep.test_b_opt2_fresh.has_conversations_fts -ne $false -or
    $sandboxRep.test_b_opt2_fresh.log_mentions_conversation_search -ne $false -or
    $sandboxRep.test_b_opt2_preseed.log_mentions_conversation_search -ne $false
) { Fail 'opt2-sandbox-verify.json mismatch' }
foreach ($repName in @('full-native-regular.json', 'full-native-gc.json')) {
    $rep = Get-Content -LiteralPath (Join-Path $B $repName) -Raw -Encoding UTF8 | ConvertFrom-Json
    if (
        -not $rep.accepted -or
        $rep.candidate_sha256.ToUpper() -ne $NewCand -or
        $rep.layer_count -ne 15 -or
        $rep.gomemlimit_env -ne '1536MiB' -or
        $rep.checks.l15_loaded_ttl_bytes_and_gomemlimit_runtime.status -ne 'producer-checked' -or
        $rep.checks.sqlite_writer_lock_recovery_without_resubmission -ne 'producer-checked' -or
        $rep.checks.locked_update_cannot_resurrect_after_delete -ne 'producer-checked' -or
        $rep.checks.l10_wal_3800_and_fts5_zero_growth -ne 'producer-checked' -or
        $rep.checks.l12_archive_immediate_flush_and_hardkill_survival -ne 'producer-checked' -or
        $rep.checks.l12_pinned_starred_title_immediate_flush_and_hardkill_survival -ne 'producer-checked' -or
        $rep.checks.l12_delete_immediate_flush_and_hardkill_survival -ne 'producer-checked' -or
        $rep.checks.l13_pruned_gen_metadata_and_steps_rpc_compatible -ne 'producer-checked' -or
        $rep.checks.l14a_realtime_subscriber_push_zero_disk_io -ne 'producer-checked' -or
        $rep.checks.l14a_non_explicit_update_stays_unflushed_past_35s -ne 'producer-checked' -or
        $rep.checks.l14a_empty_dirty_graceful_shutdown_flushes_both -ne 'producer-checked' -or
        $rep.checks.l14a_graceful_shutdown_flushes_pending_summaries -ne 'producer-checked' -or
        $rep.checks.l14a_fresh_cold_start_empty_dirty_shutdown -ne 'producer-checked' -or
        $rep.checks.l14a_persist_ro_pb_error_recovery -ne 'producer-checked' -or
        $rep.checks.l14b_skip_transcript_chunks_verified -ne 'producer-checked' -or
        $rep.checks.l14c_agentapi_bat_create_hit_corrupt_heal -ne 'producer-checked' -or
        $rep.checks.l14d_sqlite_idle_1800s_and_clean_delete -ne 'producer-checked' -or
        $rep.checks.l14e_csrf_authorize_log_silenced -ne 'producer-checked'
    ) { Fail "$repName mismatch" }
}

if (-not (Test-Path -LiteralPath $Keeper)) { Fail 'live keeper missing' }
Assert-SingleUtf8Bom $Keeper
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$pkDry = & py -3.11 -B -X utf8 $PatchKeeperPy --dry-run --keeper $Keeper 2>&1
$pkRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($pkRc -ne 0) { Fail ('patch-live-keeper dry-run failed: ' + ($pkDry -join ' ')) }

if (-not (Test-Path -LiteralPath $LauncherPs1)) { Fail 'antigravity-env-launch.ps1 missing' }
$launcherRaw = Get-Content -LiteralPath $LauncherPs1 -Raw -Encoding UTF8
if (-not ($launcherRaw -match '--force-prefers-reduced-motion')) { Fail 'launcher missing --force-prefers-reduced-motion' }
if (-not ($launcherRaw -match "GOMEMLIMIT.*1536MiB")) { Fail 'launcher missing GOMEMLIMIT=1536MiB' }
Assert-Ps51Parse $LauncherPs1
if (-not (Test-Path -LiteralPath $LauncherVbs)) { Fail 'antigravity-env-launch.vbs missing' }

$expectedJunctions = @(
    @{ Path = 'C:\Users\<USER>\AppData\Local\Programs\antigravity'; Target = 'C:\AntigravityData\Programs\antigravity' },
    @{ Path = 'C:\Users\<USER>\.gemini\antigravity'; Target = 'C:\AntigravityData\Profile\.gemini\antigravity' },
    @{ Path = 'C:\Users\<USER>\AppData\Roaming\Antigravity'; Target = 'C:\AntigravityData\Profile\AppData\Roaming\Antigravity' }
)
foreach ($j in $expectedJunctions) {
    $li = Get-Item -Force -LiteralPath $j.Path -ErrorAction SilentlyContinue
    if ($null -eq $li -or $li.LinkType -ne 'Junction' -or (@($li.Target)[0].TrimEnd('\') -ne $j.Target)) {
        Fail "junction mismatch: $($j.Path) -> $(($li.Target -join ';'))"
    }
}
L 'preconditions ok'
if ($DryRun) { Write-Output 'preconditions ok'; exit 0 }

if (-not (Test-Path -LiteralPath $KeeperBak)) { Copy-Item -LiteralPath $Keeper -Destination $KeeperBak }
if ((Sha $KeeperBak) -ne (Sha $Keeper)) { Fail 'existing or new pre-2.40.0 Keeper backup does not match the live pre-change Keeper' }
L ("backup: keeper={0} sha={1}" -f $KeeperBak, (Sha $KeeperBak))

function Get-HubProcs {
    Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and (
            $_.ExecutablePath -like "$Install\*" -or
            $_.ExecutablePath -like 'C:\Users\<USER>\AppData\Local\Programs\antigravity\*' -or
            $_.ExecutablePath -like 'D:\AntigravityData\Programs\antigravity\*'
        )
    }
}
function Stop-HubProcs([switch]$GracefulFirst) {
    $procs = @(Get-HubProcs)
    if ($procs.Count -eq 0) { return }
    if ($GracefulFirst) {
        foreach ($p in @(Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)) {
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                try { [void]$p.CloseMainWindow() } catch {}
            }
        }
        $gDeadline = (Get-Date).AddSeconds(8)
        while (@(Get-HubProcs).Count -gt 0 -and (Get-Date) -lt $gDeadline) { Start-Sleep -Milliseconds 500 }
        $procs = @(Get-HubProcs)
        if ($procs.Count -eq 0) { L 'application exited gracefully'; return }
    }
    L ("closing {0} processes: {1}" -f $procs.Count, (($procs | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ','))
    foreach ($cp in $procs) { Stop-Process -Id $cp.ProcessId -Force -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        $left = @(Get-HubProcs)
    } while ($left.Count -gt 0 -and (Get-Date) -lt $deadline)
    if ($left.Count -gt 0) { Fail ("processes still alive: " + (($left | ForEach-Object Name) -join ',')) }
}

Stop-HubProcs -GracefulFirst
L 'application closed'

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$bl = & py -3.11 -B -X utf8 (Join-Path $B 'write-startup-baseline.py') 2>&1
$blRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($blRc -ne 0) { Fail ('startup baseline failed: ' + ($bl -join ' ')) }
L 'startup baseline written'

Disable-ScheduledTask -TaskName $KeeperTask | Out-Null
$KeeperDisabled = $true
$kWait = (Get-Date).AddSeconds(60)
while ((Get-ScheduledTask -TaskName $KeeperTask).State -eq 'Running' -and (Get-Date) -lt $kWait) { Start-Sleep -Seconds 1 }
if ((Get-ScheduledTask -TaskName $KeeperTask).State -eq 'Running') { Fail 'Keeper did not become idle after trigger isolation' }
L 'keeper trigger isolated and active run drained'

L 'running official 2.40.0 silent installer (/S --updated /D=...)'
$InstallerStarted = $true
$instProc = Start-Process -FilePath $Installer -ArgumentList '/S --updated /D=C:\AntigravityData\Programs\antigravity' -Wait -PassThru
L ("installer exited rc=$($instProc.ExitCode)")
$instDeadline = (Get-Date).AddSeconds(90)
$installedOk = $false
while ((Get-Date) -lt $instDeadline) {
    $nsisAlive = @(Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -match '^Antigravity-x64.*\.exe$' -or $_.Name -eq 'Uninstall Antigravity.exe' -or $_.Name -match '^Au_.*\.exe$') -or
        ($_.ExecutablePath -and $_.ExecutablePath -like '*\antigravity-updater\pending\*')
    })
    if ($nsisAlive.Count -eq 0 -and (Test-Path -LiteralPath $AgExe) -and (Test-Path -LiteralPath $Ls)) {
        $ver = [string](Get-Item -LiteralPath $AgExe).VersionInfo.ProductVersion
        try {
            $lsHash = Sha $Ls
        } catch {
            $lsHash = ''
        }
        if ($ver -like '2.40.0*' -and $lsHash -eq $OrigSha) {
            $installedOk = $true
            break
        }
    }
    Start-Sleep -Seconds 1
}
if (-not $installedOk) {
    $curVer = if (Test-Path -LiteralPath $AgExe) { (Get-Item -LiteralPath $AgExe).VersionInfo.ProductVersion } else { 'MISSING' }
    $curLs = if (Test-Path -LiteralPath $Ls) { Sha $Ls } else { 'MISSING' }
    Fail "2.40.0 install verification failed: ver=$curVer ls=$curLs"
}
if ((Sha $AppAsar) -ne $OrigAsarSha) { Fail ("post-install app.asar sha mismatch: " + (Sha $AppAsar)) }
L ("official 2.40.0 verified on disk: ls=$OrigSha app_asar=$OrigAsarSha")

Stop-HubProcs
Start-Sleep -Milliseconds 500
Stop-HubProcs

foreach ($j in $expectedJunctions) {
    $li = Get-Item -Force -LiteralPath $j.Path -ErrorAction SilentlyContinue
    if ($null -eq $li -or $li.LinkType -ne 'Junction' -or (@($li.Target)[0].TrimEnd('\') -ne $j.Target)) {
        Fail "post-install junction mismatch: $($j.Path) -> $(($li.Target -join ';'))"
    }
}
L 'post-install junctions intact'

$pendExe = Join-Path $PendingDir 'Antigravity-x64.exe'
$pendInfo = Join-Path $PendingDir 'update-info.json'
if ((Test-Path -LiteralPath $pendExe -PathType Leaf) -and (Sha $pendExe) -eq $InstSha) {
    Remove-Item -LiteralPath $pendExe -Force
    if (Test-Path -LiteralPath $pendInfo -PathType Leaf) { Remove-Item -LiteralPath $pendInfo -Force }
    L 'cleared verified matching 2.40.0 pending installer files (archive kept in build-2.40.0)'
}

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$toastOut = & 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File $ToastInstallPs1 2>&1
$toastRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($toastRc -ne 0) { Fail ('toast install.ps1 failed: ' + ($toastOut -join ' ')) }
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$asarVerifyOut = & py -3.11 -B -X utf8 $AsarPatchPy verify $AppAsarOrigBak $AppAsar 2>&1
$asarVerifyRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($asarVerifyRc -ne 0) { Fail ('asar_patch verify failed: ' + ($asarVerifyOut -join ' ')) }
if ((Sha $AppAsar) -ne $PatchedAsarSha) { Fail ('patched app.asar sha mismatch: ' + (Sha $AppAsar)) }
L ('toast overlay installed and verified before keeper run: ' + ($asarVerifyOut -join ' '))

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$drsEnsure = & py -3.11 -B -X utf8 (Join-Path $P 'configure-nvidia-drs.py') ensure 2>&1
$drsRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($drsRc -ne 0) { Fail ('nvidia drs ensure failed: ' + ($drsEnsure -join ' ')) }

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$pkOut = & py -3.11 -B -X utf8 $PatchKeeperPy --keeper $Keeper 2>&1
$pkRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($pkRc -ne 0) { $KeeperPatched = $true; Fail ('patch-live-keeper failed: ' + ($pkOut -join ' ')) }
$KeeperPatched = $true
try { Assert-SingleUtf8Bom $Keeper; Assert-Ps51Parse $Keeper } catch { Fail "keeper validation failed: $($_.Exception.Message)" }
L 'keeper 5 pins updated in-place for 2.40.0 after install, toast, and DRS checks'

Enable-ScheduledTask -TaskName $KeeperTask | Out-Null
$KeeperDisabled = $false
L 'keeper trigger re-enabled for directed apply'

Start-ScheduledTask -TaskName $KeeperTask
$deadline = (Get-Date).AddSeconds(120)
do { Start-Sleep -Seconds 2; $st = (Get-ScheduledTask -TaskName 'Antigravity Patch Keeper').State } while ($st -eq 'Running' -and (Get-Date) -lt $deadline)
$info = Get-ScheduledTaskInfo -TaskName 'Antigravity Patch Keeper'
L "keeper run1 state=$st result=$($info.LastTaskResult)"
if ($st -eq 'Running' -or $info.LastTaskResult -ne 0) { Fail "keeper run1 failed: state=$st result=$($info.LastTaskResult)" }
$cur = Sha $Ls
$curBak = Sha $LsOrigBak
L "after keeper run1 ls=$cur bak=$curBak"
if ($cur -ne $NewCand) { Fail "LS is not the 2.40.0 candidate: $cur" }
if ($curBak -ne $OrigSha) { Fail "LS original backup is not 2.40.0 original: $curBak" }
$SwapCommitted = $true

$kLogFile = 'D:\AntigravityData\Guard\antigravity-patch-keeper.log'
$kStateFile = 'D:\AntigravityData\Guard\antigravity-patch-keeper-state.json'
$preLogLen = if (Test-Path -LiteralPath $kLogFile) { (Get-Item -LiteralPath $kLogFile).Length } else { -1 }
$preStateTicks = if (Test-Path -LiteralPath $kStateFile) { (Get-Item -LiteralPath $kStateFile).LastWriteTimeUtc.Ticks } else { -1 }
Start-ScheduledTask -TaskName 'Antigravity Patch Keeper'
$deadline = (Get-Date).AddSeconds(120)
do { Start-Sleep -Seconds 2; $st2 = (Get-ScheduledTask -TaskName 'Antigravity Patch Keeper').State } while ($st2 -eq 'Running' -and (Get-Date) -lt $deadline)
$info2 = Get-ScheduledTaskInfo -TaskName 'Antigravity Patch Keeper'
$postLogLen = if (Test-Path -LiteralPath $kLogFile) { (Get-Item -LiteralPath $kLogFile).Length } else { -1 }
$postStateTicks = if (Test-Path -LiteralPath $kStateFile) { (Get-Item -LiteralPath $kStateFile).LastWriteTimeUtc.Ticks } else { -1 }
L ("keeper run2 state=$st2 result=$($info2.LastTaskResult) logDelta=$($postLogLen - $preLogLen) stateTicksDelta=$($postStateTicks - $preStateTicks)")
if ($st2 -eq 'Running' -or $info2.LastTaskResult -ne 0) { Fail "keeper run2 failed: state=$st2 result=$($info2.LastTaskResult)" }
if ($postLogLen -ne $preLogLen -or $postStateTicks -ne $preStateTicks) { Fail 'keeper run2 was not zero-write' }

$task = 'Antigravity Relaunch Once'
$act = New-ScheduledTaskAction -Execute 'C:\Windows\System32\wscript.exe' -Argument ('//B //NoLogo "{0}"' -f $LauncherVbs) -WorkingDirectory $Install
$pr = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -Priority 4 -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -Action $act -Principal $pr -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $task
$deadline = (Get-Date).AddSeconds(30)
do {
    Start-Sleep -Seconds 2
    $up = Get-Process -Name Antigravity -ErrorAction SilentlyContinue
} while (-not $up -and (Get-Date) -lt $deadline)
if (-not $up) {
    $relaunchInfo = Get-ScheduledTaskInfo -TaskName $task
    L ("relaunch failed: result=" + $relaunchInfo.LastTaskResult)
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
    Fail ("antigravity failed to relaunch (task result=" + $relaunchInfo.LastTaskResult + ")")
}
Start-Sleep -Seconds 4
$up = Get-Process -Name Antigravity -ErrorAction SilentlyContinue
L ("relaunch: antigravity processes=" + @($up).Count + " sessions=" + ((@($up) | ForEach-Object SessionId | Sort-Object -Unique) -join ','))
Unregister-ScheduledTask -TaskName $task -Confirm:$false
L 'relaunch task removed'

$verifyArgs = @('-3.11', '-B', '-X', 'utf8', (Join-Path $B 'post-swap-verify.py'))
if ($AuditWaived) { $verifyArgs += '--audit-waived' }
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$verifyOut = & py @verifyArgs 2>&1
$verifyRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
if ($verifyRc -ne 0) { Fail ("post-swap-verify failed: " + ($verifyOut -join ' ')) }
L ("post-swap-verify passed: " + ($verifyOut -join ' '))

$probePy = @'
import ctypes, json, time, psutil
from pathlib import Path
anim = ctypes.c_int(0)
ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(anim), 0)
pb = Path(r'C:\AntigravityData\Profile\.gemini\antigravity\agyhub_summaries_proto.pb')
pb_mt0 = pb.stat().st_mtime_ns if pb.exists() else 0
pb_hits = 0
p0 = {}
for p in psutil.process_iter(['pid', 'name', 'cpu_times', 'io_counters']):
    nm = (p.info['name'] or '').lower()
    if nm in ('antigravity.exe', 'language_server.exe', 'dwm.exe') and p.info['cpu_times'] and p.info['io_counters']:
        p0[p.pid] = (nm, p.info['cpu_times'].user + p.info['cpu_times'].system, p.info['io_counters'].write_bytes)
for _ in range(10):
    time.sleep(1.0)
    if pb.exists():
        mt = pb.stat().st_mtime_ns
        if mt != pb_mt0:
            pb_hits += 1
            pb_mt0 = mt
ag_cpu = ag_ipc = dwm_cpu = ls_cpu = 0.0
for p in psutil.process_iter(['pid', 'name', 'cpu_times', 'io_counters']):
    if p.pid in p0 and p.info['cpu_times'] and p.info['io_counters']:
        nm, c0, w0 = p0[p.pid]
        dc = (p.info['cpu_times'].user + p.info['cpu_times'].system - c0) / 10.0 * 100.0
        dw = (p.info['io_counters'].write_bytes - w0) / 10.0 / 1048576.0
        if nm == 'antigravity.exe':
            ag_cpu += dc; ag_ipc += dw
        elif nm == 'dwm.exe':
            dwm_cpu += dc
        elif nm == 'language_server.exe':
            ls_cpu += dc
print(json.dumps({
    'win_animation_enabled': bool(anim.value),
    'ag_cpu_1core_pct': round(ag_cpu, 1),
    'ag_ipc_mib_s': round(ag_ipc, 2),
    'dwm_cpu_1core_pct': round(dwm_cpu, 1),
    'ls_cpu_1core_pct': round(ls_cpu, 1),
    'pb_rewrites_in_10s': pb_hits,
}, ensure_ascii=True))
'@
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$postSample = $probePy | & py -3.11 -B -X utf8 -u - 2>&1
$psRc = $LASTEXITCODE; $ErrorActionPreference = $prevEap
L ("post-swap-10s-probe rc=${psRc}: " + ($postSample -join ' '))
Unregister-ScheduledTask -TaskName 'Antigravity Swap 2.40.0' -Confirm:$false -ErrorAction SilentlyContinue
L 'swap task unregistered'
