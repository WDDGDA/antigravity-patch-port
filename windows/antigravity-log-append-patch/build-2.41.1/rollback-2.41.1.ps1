param([switch]$Execute)
$ErrorActionPreference = 'Stop'
$P = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$OldInstaller = Join-Path $PSScriptRoot '..\build-2.40.0\Antigravity-x64.2.40.0.exe'
$OldInstallerSha = '303A0BA884FF7D4CA9B286F792E52B1A0A31CBF2DA6389F5D50301F6EF24CD40'
$OldLsSha = '9120F81FC34AD378EABE75D378384C25397C9D8C1A58CC0DE1538AFAD9E49489'
$OldCandidateSha = '91F6CD80364A23A607D5A07D3A02E90A98BE7CD844DBBC9B5B8D338DCFD94A4E'
$OldAsarSha = '2B9919D7AFADF9209FECBDFF9EC967CD601A68FC562A14521AD866A99270E396'
$OldPatchedAsarSha = '43DE82FE8473AC2CF1B1DCC2A49B1474494CC49BD6CBBD7816F6A48CB806DFEE'
$OldKeeperSha = '1D7B404AFCF0FF32FFA3B6AB1C2BFA1B228DB4A4B041502F94DDF59C55E4CC9A'
$OldSentinelSha = '70E279442BBD8BF6579483544ABBE468D2F6624D75187417142DCBA224CFB35D'
$RollbackStarted = $false
$Install = 'C:\AntigravityData\Programs\antigravity'
$AgExe = Join-Path $Install 'Antigravity.exe'
$Ls = Join-Path $Install 'resources\bin\language_server.exe'
$Asar = Join-Path $Install 'resources\app.asar'
$AsarOriginal = Join-Path $Install 'resources\app.asar.original.bak'
$Keeper = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1'
$KeeperBak = $Keeper + '.bak-pre-2.41.1'
$Sentinel = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-sentinel.ps1'
$SentinelBak = $Sentinel + '.bak-pre-2.41.1'
$LockPs1 = 'C:\antigravity-patch-port\antigravity-patch-lock\patch-lock.ps1'
$KeeperTask = 'Antigravity Patch Keeper'
$Log = Join-Path $P '..\.tmp\rollback-2.41.1.log'
$Toast = (Resolve-Path (Join-Path $P '..\antigravity-zero-write-toast')).Path
New-Item -ItemType Directory -Force (Split-Path $Log) | Out-Null
function L([string]$Message) { Add-Content -LiteralPath $Log -Encoding utf8 -Value ("{0:HH:mm:ss} {1}" -f (Get-Date), $Message) }
function Sha([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToUpper() }
    finally { $stream.Dispose(); $sha.Dispose() }
}
function Wait-KeeperIdle {
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 1
        $state = (Get-ScheduledTask -TaskName $KeeperTask).State
    } while ($state -eq 'Running' -and (Get-Date) -lt $deadline)
    if ($state -eq 'Running') { throw 'Keeper did not become idle' }
}
function Stop-Hub {
    $owners = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and $_.ExecutablePath.StartsWith($Install, [StringComparison]::OrdinalIgnoreCase)
    })
    foreach ($owner in $owners) { Stop-Process -Id $owner.ProcessId -Force }
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        $left = @(Get-CimInstance Win32_Process | Where-Object {
            $_.ExecutablePath -and $_.ExecutablePath.StartsWith($Install, [StringComparison]::OrdinalIgnoreCase)
        })
    } while ($left.Count -gt 0 -and (Get-Date) -lt $deadline)
    if ($left.Count -gt 0) { throw 'Hub processes did not exit' }
}
trap {
    L ('TRAP: ' + $_.Exception.Message)
    if ($RollbackStarted) { Disable-ScheduledTask -TaskName $KeeperTask -ErrorAction SilentlyContinue | Out-Null }
    throw
}

if (-not (Test-Path -LiteralPath $OldInstaller -PathType Leaf)) { throw '2.40.0 full installer missing' }
if ((Sha $OldInstaller) -ne $OldInstallerSha) { throw '2.40.0 full installer SHA mismatch' }
$keeperSourceForCheck = if (Test-Path -LiteralPath $KeeperBak -PathType Leaf) { $KeeperBak } elseif (-not $Execute) { $Keeper } else { '' }
if (-not $keeperSourceForCheck) { throw 'pre-2.41.1 Keeper backup missing' }
if ((Sha $keeperSourceForCheck) -ne $OldKeeperSha) { throw '2.40.0 L15 Keeper source SHA mismatch' }
$oldKeeperText = Get-Content -LiteralPath $keeperSourceForCheck -Raw -Encoding UTF8
if ($oldKeeperText -notmatch [regex]::Escape($OldLsSha) -or $oldKeeperText -notmatch [regex]::Escape($OldCandidateSha) -or $oldKeeperText -notmatch 'build-2\.40\.0') { throw 'Keeper backup does not bind the 2.40.0 L15 rollback pairing' }
$sentinelSourceForCheck = if (Test-Path -LiteralPath $SentinelBak -PathType Leaf) { $SentinelBak } elseif (-not $Execute) { $Sentinel } else { '' }
if (-not $sentinelSourceForCheck) { throw 'pre-2.41.1 Sentinel backup missing' }
if ((Sha $sentinelSourceForCheck) -ne $OldSentinelSha) { throw '2.40.0 Sentinel source SHA mismatch' }
$compatPath = Join-Path $PSScriptRoot 'data-compatibility.json'
$compat = Get-Content -LiteralPath $compatPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($compat.round_trip_passed -ne $true) { throw 'data round-trip compatibility is not proven' }
$signature = Get-AuthenticodeSignature -LiteralPath $OldInstaller
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Google LLC') { throw '2.40.0 installer signature invalid' }
if (-not (Test-Path -LiteralPath $LockPs1 -PathType Leaf)) { throw 'patch-lock.ps1 missing' }
$oldMod = $env:PSModulePath
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
try {
    $lockJsonRaw = & C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $LockPs1 -Action status
    $lockRc = $LASTEXITCODE
} finally {
    $env:PSModulePath = $oldMod
}
if ($lockRc -ne 0) { throw 'patch-lock status check failed' }
$lockStatus = ($lockJsonRaw -join "`n") | ConvertFrom-Json
L ("patch-lock status: locked=$($lockStatus.locked)/$($lockStatus.total)")
if ($Execute -and $lockStatus.locked -ne 0) {
    throw "patch-lock still has $($lockStatus.locked) locked targets; run patch-lock.ps1 -Action unlock (UAC) before rollback -Execute"
}
L 'full package rollback preconditions OK'
if (-not $Execute) { Write-Output ("rollback preconditions OK (patch-lock locked={0}/{1}); explicit -Execute required" -f $lockStatus.locked, $lockStatus.total); exit 0 }

$RollbackStarted = $true
Stop-Hub
Disable-ScheduledTask -TaskName $KeeperTask | Out-Null
Wait-KeeperIdle
$preRollbackKeeper = $Keeper + '.bak-from-2.41.1'
if (-not (Test-Path -LiteralPath $preRollbackKeeper)) { Copy-Item -LiteralPath $Keeper -Destination $preRollbackKeeper }
L 'Keeper isolated before full Hub rollback'

$proc = Start-Process -FilePath $OldInstaller -ArgumentList '/S --updated /D=C:\AntigravityData\Programs\antigravity' -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "2.40.0 installer exited $($proc.ExitCode)" }
Stop-Hub
$version = [string](Get-Item -LiteralPath $AgExe).VersionInfo.ProductVersion
if ($version -notlike '2.40.0*') { throw "unexpected Hub version after rollback: $version" }
if ((Sha $Ls) -ne $OldLsSha) { throw 'unexpected LS after full Hub rollback' }
if ((Sha $Asar) -ne $OldAsarSha) { throw 'unexpected ASAR after full Hub rollback' }
& 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Toast 'install.ps1')
if ($LASTEXITCODE -ne 0) { throw "toast restore failed: $LASTEXITCODE" }
& py -3.11 -B -X utf8 (Join-Path $Toast 'asar_patch.py') verify $AsarOriginal $Asar
if ($LASTEXITCODE -ne 0) { throw "toast ASAR verify failed: $LASTEXITCODE" }
if ((Sha $Asar) -ne $OldPatchedAsarSha) { throw 'patched 2.40.0 ASAR SHA mismatch after rollback' }
Copy-Item -LiteralPath $KeeperBak -Destination $Keeper -Force
if ((Sha $Keeper) -ne $OldKeeperSha) { throw 'restored Keeper SHA mismatch' }
Copy-Item -LiteralPath $SentinelBak -Destination $Sentinel -Force
if ((Sha $Sentinel) -ne $OldSentinelSha) { throw 'restored Sentinel SHA mismatch' }
Enable-ScheduledTask -TaskName $KeeperTask | Out-Null
Start-ScheduledTask -TaskName $KeeperTask
Wait-KeeperIdle
$taskInfo = Get-ScheduledTaskInfo -TaskName $KeeperTask
if ($taskInfo.LastTaskResult -ne 0) { throw "Keeper restore result=$($taskInfo.LastTaskResult)" }
if ((Sha $Ls) -ne $OldCandidateSha) { throw 'Keeper did not restore 2.40.0 L15 candidate' }
L 'full Hub, LS, Keeper, Sentinel, and toast rollback completed; Hub intentionally not launched'
Write-Output 'full rollback completed; Hub remains stopped for controlled relaunch'
