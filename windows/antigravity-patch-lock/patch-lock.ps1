param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('status', 'lock', 'unlock')]
    [string]$Action,
    [string]$ResultFile = ''
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$ProtectedFiles = @(
    'C:\AntigravityData\Programs\antigravity\resources\bin\language_server.exe',
    'C:\AntigravityData\Programs\antigravity\resources\bin\language_server.exe.original.bak',
    'C:\AntigravityData\Programs\antigravity\resources\app.asar',
    'C:\AntigravityData\Programs\antigravity\resources\app.asar.original.bak',
    'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1',
    'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-sentinel.ps1',
    'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1',
    'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1.bak-pre-compliance-20261214',
    'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1.bak-pre-toast-20261214',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\language_server.candidate-l15.exe',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\language_server.original.exe',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\app.asar.candidate',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.40.0\app.asar.official',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.candidate-l15.exe',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\language_server.original.exe',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\app.asar.candidate',
    'C:\antigravity-patch-port\antigravity-log-append-patch\build-2.41.1\app.asar.official',
    'C:\antigravity-patch-port\antigravity-patch-lock\patch-lock.ps1'
)

$ProtectedDirs = @(
    'C:\AntigravityData\Programs\antigravity\resources\toast-overlay'
)

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AllTargets {
    $list = [Collections.Generic.List[object]]::new()
    foreach ($f in $ProtectedFiles) {
        $list.Add([pscustomobject]@{ Path = $f; Kind = 'File' })
    }
    foreach ($d in $ProtectedDirs) {
        $list.Add([pscustomobject]@{ Path = $d; Kind = 'Directory' })
        if (Test-Path -LiteralPath $d -PathType Container) {
            foreach ($child in @(Get-ChildItem -LiteralPath $d -File | Sort-Object Name)) {
                $list.Add([pscustomobject]@{ Path = $child.FullName; Kind = 'File' })
            }
        }
    }
    return $list
}

function Get-MicNativeType {
    if (-not ('PatchLockMicNative' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PatchLockMicNative {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern uint GetNamedSecurityInfo(string pObjectName, int ObjectType, uint SecurityInfo,
        out IntPtr o, out IntPtr g, out IntPtr d, out IntPtr s, out IntPtr sd);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(IntPtr sd, uint rev, uint si, out IntPtr str, out uint len);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr h);
    public static string GetLabelSddl(string path) {
        IntPtr o, g, d, s, sd;
        uint rc = GetNamedSecurityInfo(path, 1, 0x10u, out o, out g, out d, out s, out sd);
        if (rc != 0) return "ERR:" + rc;
        try {
            IntPtr sp; uint len;
            if (!ConvertSecurityDescriptorToStringSecurityDescriptor(sd, 1, 0x10u, out sp, out len)) return "ERR:SDDL";
            try { return Marshal.PtrToStringUni(sp); } finally { LocalFree(sp); }
        } finally {
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }
}
"@
    }
}

function Test-HighIntegrityLocked([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 'MISSING' }
    Get-MicNativeType
    $sddl = [PatchLockMicNative]::GetLabelSddl($Path)
    if ($sddl.StartsWith('ERR:')) { return $sddl }
    if ($sddl -match '\(ML;[^;]*;[^;]*NW[^;]*;;;HI\)') {
        return 'LOCKED'
    }
    return 'UNLOCKED'
}

function Invoke-SelfElevate([string]$TargetAction) {
    $tempRes = Join-Path $env:TEMP ('patch-lock-' + [Guid]::NewGuid().ToString('N') + '.json')
    try {
        $argStr = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action {1} -ResultFile "{2}"' -f $PSCommandPath, $TargetAction, $tempRes
        $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argStr -Verb RunAs -PassThru -Wait
        $rc = $proc.ExitCode
        if (Test-Path -LiteralPath $tempRes -PathType Leaf) {
            $body = Get-Content -LiteralPath $tempRes -Raw -Encoding UTF8
            Write-Output $body.TrimEnd()
        }
        exit $rc
    } finally {
        if (Test-Path -LiteralPath $tempRes -PathType Leaf) {
            Remove-Item -LiteralPath $tempRes -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-Report($Obj, [int]$ExitCode) {
    $json = $Obj | ConvertTo-Json -Depth 5
    if (-not [string]::IsNullOrWhiteSpace($ResultFile)) {
        [IO.File]::WriteAllText($ResultFile, $json, [Text.UTF8Encoding]::new($false))
    }
    Write-Output $json
    exit $ExitCode
}

$targets = Get-AllTargets

if ($Action -eq 'status') {
    $items = [Collections.Generic.List[object]]::new()
    $lockedCount = 0
    $missingCount = 0
    foreach ($t in $targets) {
        $st = Test-HighIntegrityLocked $t.Path
        if ($st -eq 'LOCKED') { $lockedCount++ }
        elseif ($st -eq 'MISSING') { $missingCount++ }
        $items.Add([pscustomobject]@{ path = $t.Path; kind = $t.Kind; state = $st })
    }
    $allLocked = ($lockedCount -eq $targets.Count -and $missingCount -eq 0)
    Write-Report ([ordered]@{
        action    = 'status'
        total     = $targets.Count
        locked    = $lockedCount
        missing   = $missingCount
        allLocked = $allLocked
        items     = $items
    }) 0
}

if (-not (Test-IsElevated)) {
    Invoke-SelfElevate $Action
}

$failed = [Collections.Generic.List[object]]::new()
$processed = 0

if ($Action -eq 'lock') {
    foreach ($t in $targets) {
        if (-not (Test-Path -LiteralPath $t.Path)) {
            $failed.Add([pscustomobject]@{ path = $t.Path; error = 'MISSING' })
            continue
        }
        $ilArg = if ($t.Kind -eq 'Directory') { '(OI)(CI)H' } else { 'H' }
        $out = (& icacls.exe $t.Path /setintegritylevel $ilArg 2>&1) -join ' '
        if ($LASTEXITCODE -ne 0) {
            $failed.Add([pscustomobject]@{ path = $t.Path; error = "icacls rc=$LASTEXITCODE $out" })
            continue
        }
        $verify = Test-HighIntegrityLocked $t.Path
        if ($verify -ne 'LOCKED') {
            $failed.Add([pscustomobject]@{ path = $t.Path; error = "verify=$verify" })
            continue
        }
        $processed++
    }
} elseif ($Action -eq 'unlock') {
    foreach ($t in $targets) {
        if (-not (Test-Path -LiteralPath $t.Path)) { continue }
        $ilArg = if ($t.Kind -eq 'Directory') { '(OI)(CI)M' } else { 'M' }
        $out = (& icacls.exe $t.Path /setintegritylevel $ilArg 2>&1) -join ' '
        if ($LASTEXITCODE -ne 0) {
            $failed.Add([pscustomobject]@{ path = $t.Path; error = "icacls rc=$LASTEXITCODE $out" })
            continue
        }
        $verify = Test-HighIntegrityLocked $t.Path
        if ($verify -ne 'UNLOCKED') {
            $failed.Add([pscustomobject]@{ path = $t.Path; error = "verify=$verify" })
            continue
        }
        $processed++
    }
}

$rc = if ($failed.Count -eq 0) { 0 } else { 1 }
Write-Report ([ordered]@{
    action    = $Action
    total     = $targets.Count
    processed = $processed
    failed    = $failed
}) $rc
