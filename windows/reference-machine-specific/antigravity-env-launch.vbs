Option Explicit
Dim shell, command, exitCode
Set shell = CreateObject("WScript.Shell")
command = """C:\Program Files\PowerShell\7\pwsh.exe"" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-env-launch.ps1"""
exitCode = shell.Run(command, 0, True)
WScript.Quit exitCode