# Cópia de segurança diária do MediaLink (servidor CasaOS -> este PC)
# Baixa o banco de dados do dia e os arquivos (vídeos, logos, miniaturas, fotos das TVs) que ainda não estão aqui.
# Guarda os últimos 30 bancos. Roda sozinho pela tarefa agendada "MediaLink - copia de seguranca".

$ErrorActionPreference = 'Stop'
$servidor = 'http://192.168.254.38:8140'
$destino  = 'D:\Backups\MediaLink'
$arqChave = Join-Path $env:LOCALAPPDATA 'MediaLink\chave-copia.txt'
$log      = Join-Path $destino 'copia.log'

New-Item -ItemType Directory -Force (Join-Path $destino 'banco') | Out-Null
function Escrever($t) { Add-Content -Path $log -Value ("{0:yyyy-MM-dd HH:mm:ss}  {1}" -f (Get-Date), $t) -Encoding utf8 }

try {
  $chave = (Get-Content $arqChave -Raw).Trim()
  $cab = @{ 'X-Chave-Copia' = $chave }

  # 1) banco de dados (cópia consistente gerada pelo servidor)
  $nomeBanco = 'medialink-{0:yyyy-MM-dd}.db' -f (Get-Date)
  $tmp = Join-Path $destino "banco\$nomeBanco.parcial"
  Invoke-WebRequest "$servidor/api/copia/banco" -Headers $cab -OutFile $tmp -UseBasicParsing -TimeoutSec 600
  $ini = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($tmp)[0..14])
  if ($ini -ne 'SQLite format 3') { throw 'O banco baixado veio inválido.' }
  Move-Item $tmp (Join-Path $destino "banco\$nomeBanco") -Force
  Get-ChildItem (Join-Path $destino 'banco') -Filter 'medialink-*.db' | Sort-Object Name -Descending | Select-Object -Skip 30 | Remove-Item -Force

  # 2) arquivos novos ou alterados
  $lista = Invoke-RestMethod "$servidor/api/copia/lista" -Headers $cab -TimeoutSec 120
  $novos = 0
  foreach ($a in @($lista)) {
    if ($a.nome -notmatch '^\w[\w.-]*$' -or $a.pasta -notin @('arquivos','logos','miniaturas','capturas')) { continue }
    $pasta = Join-Path $destino $a.pasta
    New-Item -ItemType Directory -Force $pasta | Out-Null
    $alvo = Join-Path $pasta $a.nome
    if ((Test-Path $alvo) -and (Get-Item $alvo).Length -eq $a.tamanho) { continue }
    $url = "$servidor/api/copia/arquivo?pasta=$($a.pasta)&nome=$([uri]::EscapeDataString($a.nome))"
    Invoke-WebRequest $url -Headers $cab -OutFile "$alvo.parcial" -UseBasicParsing -TimeoutSec 1800
    Move-Item "$alvo.parcial" $alvo -Force
    $novos++
  }
  Escrever "OK: banco $nomeBanco, $novos arquivo(s) novo(s), $(@($lista).Count) no total."
} catch {
  Escrever ("ERRO: " + $_.Exception.Message)
  exit 1
}
