# Baixa o go2rtc (vídeo ao vivo das câmeras) da página oficial do projeto e confere a assinatura SHA-256.
# Windows (PC novo):  powershell -ExecutionPolicy Bypass -File instalar-go2rtc.ps1
# Linux / CasaOS:     pwsh -File instalar-go2rtc.ps1 -SeFaltar   (o contêiner faz isso sozinho ao ligar)
param([switch]$SeFaltar)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$versao = 'v1.9.14'
$win = $PSVersionTable.PSEdition -ne 'Core' -or $IsWindows

if ($win) {
  $sha256 = 'dd4167d75cb04abe618855b7c71f8658bd009f60c1a71835d134d2c11c939907'
  $pasta = Join-Path $PSScriptRoot 'go2rtc'
  if ($SeFaltar -and (Test-Path (Join-Path $pasta 'go2rtc.exe'))) { return }
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ('go2rtc-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory $tmp | Out-Null
  $zip = Join-Path $tmp 'go2rtc_win64.zip'
  Write-Host "Baixando go2rtc $versao..."
  Invoke-WebRequest "https://github.com/AlexxIT/go2rtc/releases/download/$versao/go2rtc_win64.zip" -OutFile $zip -UseBasicParsing
  if ((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -ne $sha256) { Remove-Item $tmp -Recurse -Force; throw 'A assinatura do arquivo baixado não confere. Nada foi instalado.' }
  New-Item -ItemType Directory -Force $pasta | Out-Null
  Expand-Archive $zip -DestinationPath $pasta -Force
  Remove-Item $tmp -Recurse -Force
  Write-Host "Pronto: $pasta\go2rtc.exe" -ForegroundColor Green
  return
}

# Linux: o programa fica na pasta de dados (o volume do CasaOS), separado por tipo de processador
$dados = if ($env:LAR_DATA) { $env:LAR_DATA } else { $PSScriptRoot }
$arq = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) { 'X64' { 'amd64' } 'Arm64' { 'arm64' } 'Arm' { 'arm' } default { throw "Processador não suportado: $_" } }
$pasta = Join-Path $dados 'go2rtc'
$exe = Join-Path $pasta 'go2rtc'
$marca = Join-Path $pasta "versao-$versao-$arq"
if ($SeFaltar -and (Test-Path $exe) -and (Test-Path $marca)) { return }
$nome = "go2rtc_linux_$arq"
# assinaturas SHA-256 publicadas pelo projeto na versão v1.9.14
$assinaturas = @{
  go2rtc_linux_amd64 = '32d616af226bd731678ffde328b94cfb94e30339bfefc469cfb76323144615a6'
  go2rtc_linux_arm64 = '359fabade8a7a51e81a55fe6df6b0ef81764a5e1d63179577534eaaa71904b50'
  go2rtc_linux_arm   = '4d7e1639af5a2722a28e864468fd8099b3c1682565446c798bf9e3b38fde12e4'
}
try {
  Write-Host "Baixando go2rtc $versao ($arq)..."
  $esperado = $assinaturas[$nome]
  New-Item -ItemType Directory -Force $pasta | Out-Null
  $tmp = "$exe.baixando"
  Invoke-WebRequest "https://github.com/AlexxIT/go2rtc/releases/download/$versao/$nome" -OutFile $tmp
  if ((Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower() -ne $esperado) { Remove-Item $tmp -Force; throw 'A assinatura do arquivo baixado não confere. Nada foi instalado.' }
  Move-Item $tmp $exe -Force; & chmod 755 $exe
  Get-ChildItem $pasta -Filter 'versao-*' | Remove-Item -Force; New-Item -ItemType File $marca | Out-Null
  Write-Host "Pronto: $exe" -ForegroundColor Green
} catch {
  # sem o go2rtc o Lar Central funciona; só o vídeo ao vivo fica de fora até a próxima tentativa
  Write-Host "Aviso: não instalei o go2rtc agora ($($_.Exception.Message)). O vídeo ao vivo fica desligado." -ForegroundColor Yellow
}
