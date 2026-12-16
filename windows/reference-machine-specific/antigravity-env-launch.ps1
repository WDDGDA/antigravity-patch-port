$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$appPath = 'C:\AntigravityData\Programs\antigravity\Antigravity.exe'
$legacyAppPath = 'D:\AntigravityData\Programs\antigravity\Antigravity.exe'
$appDirectory = 'C:\AntigravityData\Programs\antigravity'
$tempPath = 'D:\AntigravityData\Temp\language-server'
$startMenuLnk = 'C:\Users\<USER>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Antigravity.lnk'
$launcherVbs = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.vbs'
$wscriptExe = 'C:\Windows\System32\wscript.exe'

function New-AntigravityStartInfo {
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $appPath
    $startInfo.WorkingDirectory = $appDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.Arguments = '--force-prefers-reduced-motion --disk-cache-size=67108864 --disable-renderer-accessibility --disable-features=Btm,DIPS'
    $startInfo.Environment['TEMP'] = $tempPath
    $startInfo.Environment['TMP'] = $tempPath
    $startInfo.Environment['PIP_PROGRESS_BAR'] = 'off'
    $startInfo.Environment['UV_NO_PROGRESS'] = '1'
    $startInfo.Environment['TQDM_DISABLE'] = '1'
    $startInfo.Environment['NPM_CONFIG_PROGRESS'] = 'false'
    $startInfo.Environment['GOMEMLIMIT'] = '1536MiB'
    $startInfo.Environment['PYTHONDONTWRITEBYTECODE'] = '1'
    $startInfo
}

function Get-AntigravityHubProcesses {
    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($proc in [System.Diagnostics.Process]::GetProcessesByName('Antigravity')) {
        try {
            if ($proc.HasExited) { continue }
            $procId = $proc.Id
            $procPath = $proc.MainModule.FileName
            $hasWin = ($proc.MainWindowHandle -ne [IntPtr]::Zero)
            if ([System.StringComparer]::OrdinalIgnoreCase.Equals($procPath, $appPath) -or [System.StringComparer]::OrdinalIgnoreCase.Equals($procPath, $legacyAppPath)) {
                $found.Add([pscustomobject]@{ Id = $procId; HasWindow = $hasWin })
            }
        } catch [System.InvalidOperationException] {
        } catch [System.ComponentModel.Win32Exception] {
        } finally {
            $proc.Dispose()
        }
    }
    return $found.ToArray()
}

function Focus-ProcessWindow([int]$TargetPid) {
    $ws = $null
    try {
        $ws = New-Object -ComObject WScript.Shell
        [void]$ws.AppActivate($TargetPid)
    } catch {
    } finally {
        if ($null -ne $ws) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($ws) }
    }
}

function Invoke-AntigravityPatchSentinel {
    try {
        $silentRun = 'C:\Users\<USER>\AppData\Local\CodexGuard\silent-run.exe'
        $sentinelPs1 = 'C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-sentinel.ps1'
        if (-not (Test-Path -LiteralPath $silentRun -PathType Leaf)) { return }
        if (-not (Test-Path -LiteralPath $sentinelPs1 -PathType Leaf)) { return }
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $silentRun
        $psi.Arguments = ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $sentinelPs1)
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -ne $proc) { $proc.Dispose() }
    } catch {
    }
}

function Repair-StartMenuShortcut {
    if (-not (Test-Path -LiteralPath $startMenuLnk -PathType Leaf)) { return }
    if (-not (Test-Path -LiteralPath $launcherVbs -PathType Leaf)) { return }
    $expectedArgs = ('"{0}"' -f $launcherVbs)
    $expectedIcon = ($appPath + ',0')
    $ws = $null
    $sc = $null
    try {
        $ws = New-Object -ComObject WScript.Shell
        $sc = $ws.CreateShortcut($startMenuLnk)
        if ($sc.TargetPath -ne $wscriptExe -or $sc.Arguments -ne $expectedArgs -or $sc.WorkingDirectory -ne $appDirectory -or $sc.IconLocation -ne $expectedIcon) {
            $sc.TargetPath = $wscriptExe
            $sc.Arguments = $expectedArgs
            $sc.WorkingDirectory = $appDirectory
            $sc.IconLocation = $expectedIcon
            $sc.Save()
        }
    } catch {
    } finally {
        if ($null -ne $sc) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($sc) }
        if ($null -ne $ws) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($ws) }
    }
}

$script:AntigravityNativePriorityType = $null

function Get-AntigravityNativePriorityType {
    if ($null -ne $script:AntigravityNativePriorityType) {
        return $script:AntigravityNativePriorityType
    }
    $asmName = [System.Reflection.AssemblyName]::new('AntigravityNativePriorityDyn')
    $ab = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($asmName, [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mb = $ab.DefineDynamicModule('M')
    $tb = $mb.DefineType('NtPriority', [System.Reflection.TypeAttributes]'Public, Abstract, Sealed, BeforeFieldInit')
    $refInt = [int].MakeByRefType()
    $m1 = $tb.DefinePInvokeMethod(
        'NtQueryInformationProcess',
        'ntdll.dll',
        [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
        [System.Reflection.CallingConventions]::Standard,
        [int],
        @([IntPtr], [int], $refInt, [int], $refInt),
        [System.Runtime.InteropServices.CallingConvention]::Winapi,
        [System.Runtime.InteropServices.CharSet]::Auto
    )
    $m1.SetImplementationFlags($m1.GetMethodImplementationFlags() -bor [System.Reflection.MethodImplAttributes]::PreserveSig)
    $m2 = $tb.DefinePInvokeMethod(
        'NtSetInformationProcess',
        'ntdll.dll',
        [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
        [System.Reflection.CallingConventions]::Standard,
        [int],
        @([IntPtr], [int], $refInt, [int]),
        [System.Runtime.InteropServices.CallingConvention]::Winapi,
        [System.Runtime.InteropServices.CharSet]::Auto
    )
    $m2.SetImplementationFlags($m2.GetMethodImplementationFlags() -bor [System.Reflection.MethodImplAttributes]::PreserveSig)
    $script:AntigravityNativePriorityType = $tb.CreateType()
    return $script:AntigravityNativePriorityType
}

function Reset-ProcessPriorityToNormal([System.Diagnostics.Process]$TargetProcess) {
    if ($null -eq $TargetProcess) { return }
    try {
        if ($TargetProcess.HasExited) { return }
        $prio = $TargetProcess.PriorityClass
        if ($prio -eq [System.Diagnostics.ProcessPriorityClass]::BelowNormal -or $prio -eq [System.Diagnostics.ProcessPriorityClass]::Idle) {
            $TargetProcess.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::Normal
        }
        $ntType = Get-AntigravityNativePriorityType
        $handle = $TargetProcess.Handle
        $ioPri = -1
        $retLen = 0
        if ($ntType::NtQueryInformationProcess($handle, 33, [ref]$ioPri, 4, [ref]$retLen) -eq 0 -and $ioPri -lt 2) {
            $normalIo = 2
            [void]$ntType::NtSetInformationProcess($handle, 33, [ref]$normalIo, 4)
        }
        $memPri = -1
        $retLen = 0
        if ($ntType::NtQueryInformationProcess($handle, 39, [ref]$memPri, 4, [ref]$retLen) -eq 0 -and $memPri -lt 5) {
            $normalMem = 5
            [void]$ntType::NtSetInformationProcess($handle, 39, [ref]$normalMem, 4)
        }
    } catch {
    }
}

$appItem = Get-Item -LiteralPath $appPath -Force
if ($appItem.PSIsContainer) { throw [System.IO.FileNotFoundException]::new("Antigravity executable is not a file: $appPath") }
$appDirectoryItem = Get-Item -LiteralPath $appDirectory -Force
if (-not $appDirectoryItem.PSIsContainer) { throw [System.IO.DirectoryNotFoundException]::new("Antigravity working directory is not a directory: $appDirectory") }
if (-not (Test-Path -LiteralPath $tempPath)) {
    [void](New-Item -ItemType Directory -Path $tempPath -Force)
}
$tempItem = Get-Item -LiteralPath $tempPath -Force
if (-not $tempItem.PSIsContainer) { throw [System.IO.DirectoryNotFoundException]::new("Antigravity TEMP is not a directory: $tempPath") }

$hubProcs = @(Get-AntigravityHubProcesses)
if ($hubProcs.Count -gt 0) {
    $visible = @($hubProcs | Where-Object { $_.HasWindow })
    if ($visible.Count -gt 0) {
        Focus-ProcessWindow -TargetPid ([int]$visible[0].Id)
        exit 0
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while ([DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
        $hubProcs = @(Get-AntigravityHubProcesses)
        if ($hubProcs.Count -eq 0) { break }
        $visible = @($hubProcs | Where-Object { $_.HasWindow })
        if ($visible.Count -gt 0) {
            Focus-ProcessWindow -TargetPid ([int]$visible[0].Id)
            exit 0
        }
    }
    if ($hubProcs.Count -gt 0) { exit 0 }
}

Reset-ProcessPriorityToNormal -TargetProcess ([System.Diagnostics.Process]::GetCurrentProcess())

$startInfo = New-AntigravityStartInfo
$started = [System.Diagnostics.Process]::Start($startInfo)
if ($null -eq $started) { throw [System.InvalidOperationException]::new('Antigravity process creation returned no process identity') }
try {
    Reset-ProcessPriorityToNormal -TargetProcess $started
    [System.Console]::Out.WriteLine("Started Antigravity PID=$($started.Id) executable=$appPath")
} finally {
    $started.Dispose()
}

Invoke-AntigravityPatchSentinel
Start-Sleep -Seconds 3
Repair-StartMenuShortcut
Start-Sleep -Seconds 5
Repair-StartMenuShortcut
