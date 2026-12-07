@echo off
title Lar Central - liberar acesso pela rede
rem Roda uma vez. Permite que o Lar Central receba conexoes de outros aparelhos
rem da casa na porta 8123 e abre essa porta no firewall, so para redes privadas.
rem Tambem libera as portas 80 (TCP) e 1900 (UDP) para a Alexa achar o Lar Central.
rem Para desfazer:  liberar-acesso-na-rede.bat desfazer

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Pedindo permissao de administrador...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%1' -Verb RunAs"
  exit /b
)

if /i "%1"=="desfazer" (
  netsh http delete urlacl url=http://+:8123/
  netsh http delete urlacl url=http://+:80/
  netsh advfirewall firewall delete rule name="Lar Central"
  netsh advfirewall firewall delete rule name="Lar Central - video"
  netsh advfirewall firewall delete rule name="Lar Central - Alexa"
  echo.
  echo Acesso pela rede desligado.
  pause
  exit /b
)

netsh http delete urlacl url=http://+:8123/ >nul 2>&1
netsh http add urlacl url=http://+:8123/ sddl=D:(A;;GX;;;WD)
netsh advfirewall firewall delete rule name="Lar Central" >nul 2>&1
netsh advfirewall firewall add rule name="Lar Central" dir=in action=allow protocol=TCP localport=8123 profile=private,domain
rem porta 8555: video ao vivo das cameras (WebRTC do go2rtc) para celulares e outros PCs
netsh advfirewall firewall delete rule name="Lar Central - video" >nul 2>&1
netsh advfirewall firewall add rule name="Lar Central - video" dir=in action=allow protocol=TCP localport=8555 profile=private,domain
netsh advfirewall firewall add rule name="Lar Central - video" dir=in action=allow protocol=UDP localport=8555 profile=private,domain
rem portas 80 e 1900: a Alexa (Echo) acha o Lar Central como uma ponte Philips Hue
netsh http delete urlacl url=http://+:80/ >nul 2>&1
netsh http add urlacl url=http://+:80/ sddl=D:(A;;GX;;;WD)
netsh advfirewall firewall delete rule name="Lar Central - Alexa" >nul 2>&1
netsh advfirewall firewall add rule name="Lar Central - Alexa" dir=in action=allow protocol=TCP localport=80 profile=private,domain
netsh advfirewall firewall add rule name="Lar Central - Alexa" dir=in action=allow protocol=UDP localport=1900 profile=private,domain

echo.
echo Pronto. Reinicie o Lar Central (parar-lar-central.bat e depois
echo iniciar-lar-central.bat) e crie a senha em Ajustes.
echo Se o celular nao conseguir abrir, confira se a rede Wi-Fi deste PC
echo esta marcada como "Privada" nas configuracoes do Windows.
pause
