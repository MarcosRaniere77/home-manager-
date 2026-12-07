@echo off
title Lar Central - iniciar com o Windows
rem Liga ou desliga o inicio automatico do Lar Central (sem janela) quando voce entra no Windows.
rem Para desligar:  iniciar-com-o-windows.bat desligar
set "ATALHO=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Lar Central.lnk"
if /i "%1"=="desligar" (
  del "%ATALHO%" >nul 2>&1
  echo Inicio automatico desligado.
  pause
  exit /b
)
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:ATALHO); $s.TargetPath='wscript.exe'; $s.Arguments='\"%~dp0lar-central-oculto.vbs\"'; $s.WorkingDirectory='%~dp0'; $s.Description='Lar Central (servidor da casa)'; $s.Save()"
echo Pronto: o Lar Central vai ligar sozinho, sem janela, sempre que voce entrar no Windows.
echo Para abrir o painel use o atalho "Lar Central" da Area de Trabalho ou http://localhost:8123
pause
