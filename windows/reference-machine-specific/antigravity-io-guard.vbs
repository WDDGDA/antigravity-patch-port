Set shell = CreateObject("WScript.Shell")
script = "C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-io-guard.ps1"
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & script & """"
exitCode = shell.Run(cmd, 0, True)
WScript.Quit exitCode
