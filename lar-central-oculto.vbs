' Lar Central - inicia o servidor escondido, sem janela (usado no início do Windows).
' Para abrir o painel: http://localhost:8123  |  Para parar: parar-lar-central.bat
Set fso = CreateObject("Scripting.FileSystemObject")
pasta = fso.GetParentFolderName(WScript.ScriptFullName)
Set sh = CreateObject("WScript.Shell")
sh.CurrentDirectory = pasta
sh.Run "powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & pasta & "\lar-central-server.ps1"" -Background", 0, False
