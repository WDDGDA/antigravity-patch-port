param([switch]$Execute)
$ErrorActionPreference = 'Stop'
$P = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$OldInstaller = Join-Path $PSScriptRoot '..\build-2.39.0\Antigravity-x64.2.39.0.exe'
$OldInstallerSha = '1EC24FC86139629D4A678BC8C0CEB9948C2F8E5591694B3B02ABFBAC8AC9EB39'
$OldLsSha = '967E455EB334C50C37C213663DD805C78DDBF530F46C47C3AB16931541927F7C'
$OldCandidateSha = 'F84FD6E674A472970F165277540F95AA9F4015713744DDC72306493463D7E577'
$OldAsarSha = '5648860BFB7C4ED5FCA02C94A1F5BC3B373EFD906C9B91F11EEAB5B605610677'
$OldPatchedAsarSha = '5CB34BAD9070295DDCE2C7102BDB69D5A2A67A5228E88CAADED8ABE9B550037D'
$OldKeeperSha = 'A6920FE61E63957D1238B7D1A32A928B2BBBCB67C03FBC37BF5084C139C60664'
$RollbackStarted = $false
$Install = 'C:\AntigravityData\Programs\antigravity'
$AgExe = Join-Path $Install 'Antigravity.exe'
$Ls = Join-Path $Install 'resources\bin\language_server.exe'
$Asar = Join-Path $Install 'resources\app.asar'
$AsarOriginal = Join-Path $Install 'resources\app.asar.original.bak'
$Keeper = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1'
$KeeperBak = $Keeper + '.bak-pre-2.40.0'
$KeeperTask = 'Antigravity Patch Keeper'
$Log = Join-Path $P '..\.tmp\rollback-2.40.0.log'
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

if (-not (Test-Path -LiteralPath $OldInstaller -PathType Leaf)) { throw '2.39.0 full installer missing' }
if ((Sha $OldInstaller) -ne $OldInstallerSha) { throw '2.39.0 full installer SHA mismatch' }
$keeperSourceForCheck = if (Test-Path -LiteralPath $KeeperBak -PathType Leaf) { $KeeperBak } elseif (-not $Execute) { $Keeper } else { '' }
if (-not $keeperSourceForCheck) { throw 'pre-2.40.0 Keeper backup missing' }
if ((Sha $keeperSourceForCheck) -ne $OldKeeperSha) { throw '2.39.0 L15 Keeper source SHA mismatch' }
$oldKeeperText = Get-Content -LiteralPath $keeperSourceForCheck -Raw -Encoding UTF8
if ($oldKeeperText -notmatch [regex]::Escape($OldLsSha) -or $oldKeeperText -notmatch [regex]::Escape($OldCandidateSha) -or $oldKeeperText -notmatch 'build-2\.39\.0') { throw 'Keeper backup does not bind the 2.39.0 L15 rollback pairing' }
$compatPath = Join-Path $PSScriptRoot 'data-compatibility.json'
$compat = Get-Content -LiteralPath $compatPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($compat.round_trip_passed -ne $true) { throw 'data round-trip compatibility is not proven' }
$signature = Get-AuthenticodeSignature -LiteralPath $OldInstaller
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Google LLC') { throw '2.39.0 installer signature invalid' }
L 'full package rollback preconditions OK'
if (-not $Execute) { Write-Output 'rollback preconditions OK; explicit -Execute required'; exit 0 }

$RollbackStarted = $true
Stop-Hub
Disable-ScheduledTask -TaskName $KeeperTask | Out-Null
Wait-KeeperIdle
$preRollbackKeeper = $Keeper + '.bak-from-2.40.0'
if (-not (Test-Path -LiteralPath $preRollbackKeeper)) { Copy-Item -LiteralPath $Keeper -Destination $preRollbackKeeper }
L 'Keeper isolated before full Hub rollback'

$proc = Start-Process -FilePath $OldInstaller -ArgumentList '/S --updated /D=C:\AntigravityData\Programs\antigravity' -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "2.39.0 installer exited $($proc.ExitCode)" }
Stop-Hub
$version = [string](Get-Item -LiteralPath $AgExe).VersionInfo.ProductVersion
if ($version -notlike '2.39.0*') { throw "unexpected Hub version after rollback: $version" }
if ((Sha $Ls) -ne $OldLsSha) { throw 'unexpected LS after full Hub rollback' }
if ((Sha $Asar) -ne $OldAsarSha) { throw 'unexpected ASAR after full Hub rollback' }
& 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Toast 'install.ps1')
if ($LASTEXITCODE -ne 0) { throw "toast restore failed: $LASTEXITCODE" }
& py -3.11 -B -X utf8 (Join-Path $Toast 'asar_patch.py') verify $AsarOriginal $Asar
if ($LASTEXITCODE -ne 0) { throw "toast ASAR verify failed: $LASTEXITCODE" }
if ((Sha $Asar) -ne $OldPatchedAsarSha) { throw 'patched 2.39.0 ASAR SHA mismatch after rollback' }
& py -3.11 -B -X utf8 (Join-Path $P 'configure-nvidia-drs.py') ensure
if ($LASTEXITCODE -ne 0) { throw "DRS ensure failed: $LASTEXITCODE" }
Copy-Item -LiteralPath $KeeperBak -Destination $Keeper -Force
if ((Sha $Keeper) -ne $OldKeeperSha) { throw 'restored Keeper SHA mismatch' }
Enable-ScheduledTask -TaskName $KeeperTask | Out-Null
Start-ScheduledTask -TaskName $KeeperTask
Wait-KeeperIdle
$taskInfo = Get-ScheduledTaskInfo -TaskName $KeeperTask
if ($taskInfo.LastTaskResult -ne 0) { throw "Keeper restore result=$($taskInfo.LastTaskResult)" }
if ((Sha $Ls) -ne $OldCandidateSha) { throw 'Keeper did not restore 2.39.0 L15 candidate' }
L 'full Hub, LS, Keeper, toast and DRS rollback completed; Hub intentionally not launched'
Write-Output 'full rollback completed; Hub remains stopped for controlled relaunch'
