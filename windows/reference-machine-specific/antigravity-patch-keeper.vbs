' antigravity-patch-keeper.vbs - hidden synchronous launcher.
' Waiting keeps Task Scheduler in Running state until PowerShell exits and
' propagates the real result; rollback can therefore stop/join the task.
Dim rc
rc = CreateObject("Wscript.Shell").Run( _
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""C:\Users\<USER>\AppData\Local\CodexGuard\antigravity-patch-keeper.ps1""", _
    0, True)
WScript.Quit rc
