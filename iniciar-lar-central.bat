@echo off
title Lar Central
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lar-central-server.ps1"
rem se o Lar Central ja estava rodando (por exemplo, escondido), so abre o painel e fecha esta janela
if %errorlevel%==0 exit /b
pause
