Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targetResourcesDir = 'C:\AntigravityData\Programs\antigravity\resources'
$targetAsar = Join-Path $targetResourcesDir 'app.asar'
$backupAsar = Join-Path $targetResourcesDir 'app.asar.original.bak'
$targetOverlayDir = Join-Path $targetResourcesDir 'toast-overlay'

$running = @(Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    $pids = ($running | ForEach-Object { $_.Id }) -join ', '
    throw "Antigravity.exe is still running (PIDs: $pids). Close all Antigravity windows before uninstalling."
}

if (Test-Path -LiteralPath $backupAsar -PathType Leaf) {
    $bakHash = (Get-FileHash -LiteralPath $backupAsar -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $backupAsar -Destination $targetAsar -Force
    $restoredHash = (Get-FileHash -LiteralPath $targetAsar -Algorithm SHA256).Hash
    if ($bakHash -ne $restoredHash) {
        throw "Restored app.asar SHA256 mismatch ($bakHash != $restoredHash)"
    }
    Remove-Item -LiteralPath $backupAsar -Force
    Write-Output "Restored original app.asar (SHA256=$restoredHash)"
}

if (Test-Path -LiteralPath $targetOverlayDir) {
    Remove-Item -LiteralPath $targetOverlayDir -Recurse -Force
    Write-Output "Removed toast-overlay directory: $targetOverlayDir"
}
