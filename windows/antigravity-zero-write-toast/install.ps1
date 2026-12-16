Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$sourceAppDir = 'C:\antigravity-patch-port\antigravity-zero-write-toast\app'
$patchScript = 'C:\antigravity-patch-port\antigravity-zero-write-toast\asar_patch.py'
$targetResourcesDir = 'C:\AntigravityData\Programs\antigravity\resources'
$targetAsar = Join-Path $targetResourcesDir 'app.asar'
$backupAsar = Join-Path $targetResourcesDir 'app.asar.original.bak'
$targetOverlayDir = Join-Path $targetResourcesDir 'toast-overlay'

$running = @(Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    $pids = ($running | ForEach-Object { $_.Id }) -join ', '
    throw "Antigravity.exe is still running (PIDs: $pids). Close all Antigravity windows before installing."
}

if (-not (Test-Path -LiteralPath $sourceAppDir -PathType Container)) {
    throw "Missing source app directory: $sourceAppDir"
}
if (-not (Test-Path -LiteralPath $patchScript -PathType Leaf)) {
    throw "Missing ASAR patcher script: $patchScript"
}
if (-not (Test-Path -LiteralPath $targetAsar -PathType Leaf)) {
    throw "Missing target app.asar: $targetAsar"
}

$statusOut = (& py -3.11 -B -X utf8 $patchScript status $targetAsar | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0) {
    throw "Failed to inspect $targetAsar"
}
$asarState = ([string]$statusOut).Trim()

if ($asarState -eq 'ORIG') {
    if (Test-Path -LiteralPath $backupAsar -PathType Leaf) {
        $bakHash = (Get-FileHash -LiteralPath $backupAsar -Algorithm SHA256).Hash
        $curHash = (Get-FileHash -LiteralPath $targetAsar -Algorithm SHA256).Hash
        if ($bakHash -ne $curHash) {
            Copy-Item -LiteralPath $targetAsar -Destination $backupAsar -Force
        }
    } else {
        Copy-Item -LiteralPath $targetAsar -Destination $backupAsar -Force
    }
} elseif ($asarState -eq 'PATCHED') {
    if (-not (Test-Path -LiteralPath $backupAsar -PathType Leaf)) {
        throw "$targetAsar is already patched but backup $backupAsar is missing; refusing to overwrite."
    }
} else {
    throw "Unexpected ASAR status '$asarState' for $targetAsar"
}

if (Test-Path -LiteralPath $targetOverlayDir) {
    Remove-Item -LiteralPath $targetOverlayDir -Recurse -Force
}
New-Item -ItemType Directory -Path $targetOverlayDir -Force | Out-Null

Get-ChildItem -LiteralPath $sourceAppDir -File | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $targetOverlayDir $_.Name) -Force
}

$patchRes = & py -3.11 -B -X utf8 $patchScript patch $backupAsar $targetAsar
if ($LASTEXITCODE -ne 0) {
    throw "ASAR patch failed: $patchRes"
}
$verifyRes = & py -3.11 -B -X utf8 $patchScript verify $backupAsar $targetAsar
if ($LASTEXITCODE -ne 0) {
    throw "ASAR verify failed: $verifyRes"
}

Write-Output "Installed zero-write toast overlay:"
Write-Output ("  app.asar.original.bak SHA256={0}" -f (Get-FileHash -LiteralPath $backupAsar -Algorithm SHA256).Hash)
Write-Output ("  app.asar              SHA256={0}" -f (Get-FileHash -LiteralPath $targetAsar -Algorithm SHA256).Hash)
Get-ChildItem -LiteralPath $targetOverlayDir -File | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    Write-Output ("  toast-overlay/{0,-22} {1,6} B  SHA256={2}" -f $_.Name, $_.Length, $h)
}
