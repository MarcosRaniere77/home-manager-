@echo off
title Lar Central - parar
echo Parando o Lar Central...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*lar-central-server.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Get-Process go2rtc -ErrorAction SilentlyContinue | Stop-Process -Force"
echo Pronto. As automacoes e as cameras ficam paradas ate o Lar Central ser aberto de novo.
pause
