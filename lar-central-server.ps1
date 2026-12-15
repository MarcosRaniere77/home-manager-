<#
  Lar Central - servidor da casa
  Guarda a casa (aparelhos, cenas, automações, histórico), roda as automações,
  fala com a Tuya (Smart Life), a eWeLink (Sonoff) e os ares Gree, e serve o
  painel em http://localhost:8123 e, depois de liberado, em http://IP-do-PC:8123.

  Uso: dois cliques em iniciar-lar-central.bat, ou
       powershell -ExecutionPolicy Bypass -File lar-central-server.ps1 [-Port 8123] [-NoBrowser]

  As chaves ficam em lar-central.config.json, criptografadas com a DPAPI do
  Windows: só o seu usuário, neste PC, consegue lê-las.
#>
param([int]$Port = 8123, [switch]$NoBrowser, [switch]$Background)

$ErrorActionPreference = 'Stop'
# Windows (PowerShell 5.1) ou Linux/CasaOS (PowerShell 7, num contêiner). Sem tela ("headless"),
# ninguém abre o painel "no próprio computador": quem entra com a senha da casa administra.
$IsWin = $PSVersionTable.PSEdition -ne 'Core' -or $IsWindows
$Headless = [bool]$env:LAR_HEADLESS -or -not $IsWin
if ($Headless) { $NoBrowser = $true }
# pasta dos dados (configuração, casa, backup): no contêiner fica no volume do CasaOS
$Data = if ($env:LAR_DATA) { $env:LAR_DATA } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
New-Item -ItemType Directory -Force $Data | Out-Null
if ($Background) {
  # rodando escondido (início com o Windows): o que apareceria na janela vai para lar-central.log
  $log = Join-Path $Data 'lar-central.log'
  if ((Test-Path $log) -and (Get-Item $log).Length -gt 5MB) { Move-Item $log "$log.antigo" -Force }
  try { Start-Transcript -Path $log -Append | Out-Null } catch { }
  $NoBrowser = $true
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Root     = Split-Path -Parent $MyInvocation.MyCommand.Path
$HtmlPath = Join-Path $Root 'lar-central.html'
$CfgPath  = Join-Path $Data 'lar-central.config.json'
$Utf8     = New-Object System.Text.UTF8Encoding($false)

$TuyaEvery = 120  # segundos entre leituras da nuvem Tuya (o plano grátis tem cota mensal)
$EwEvery   = 60   # segundos entre leituras da nuvem eWeLink (50 mil chamadas/mês no plano grátis)
$MinForce  = 10   # intervalo mínimo entre leituras pedidas à mão

# ---------- utilidades ----------
function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Sha256Hex([string]$s) { $a = [Security.Cryptography.SHA256]::Create(); -join ($a.ComputeHash($Utf8.GetBytes($s)) | ForEach-Object { $_.ToString('x2') }) }
function HmacBytes([string]$key, [string]$msg) { $h = [Security.Cryptography.HMACSHA256]::new($Utf8.GetBytes($key)); $h.ComputeHash($Utf8.GetBytes($msg)) }
function Nonce8 { -join ((1..8) | ForEach-Object { 'abcdefghijklmnopqrstuvwxyz0123456789'[(Get-Random -Maximum 36)] }) }
function Has($o, [string]$name) { $null -ne $o -and $null -ne $o.PSObject.Properties[$name] }
function ToNum($v) { $n = 0.0; if ([double]::TryParse([string]$v, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $n } else { $null } }
# Senhas e chaves guardadas: no Windows, DPAPI (só o seu usuário, neste PC). No Linux não existe DPAPI:
# AES-256-CBC + HMAC-SHA256 com uma chave aleatória em lar-central.key (só o dono lê; fica fora do backup).
$KeyPath = Join-Path $Data 'lar-central.key'
$LocalKey = $null
function Local-Key {
  if ($script:LocalKey) { return $script:LocalKey }
  if (-not (Test-Path $KeyPath)) {
    $k = New-Object byte[] 64; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($k)
    [IO.File]::WriteAllBytes($KeyPath, $k)
    if (-not $IsWin) { try { & chmod 600 $KeyPath } catch { } }
  }
  $script:LocalKey = [IO.File]::ReadAllBytes($KeyPath); $script:LocalKey
}
$UseDpapi = $IsWin -and -not $env:LAR_KEYFILE   # LAR_KEYFILE=1 força a chave em arquivo também no Windows (testes)
function Protect([string]$s) {
  if (-not $s) { return '' }
  if ($UseDpapi) { return (ConvertTo-SecureString $s -AsPlainText -Force | ConvertFrom-SecureString) }
  $k = Local-Key; $iv = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($iv)
  $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = [byte[]]$k[0..31]; $aes.IV = $iv
  $p = $Utf8.GetBytes($s); $ct = $aes.CreateEncryptor().TransformFinalBlock($p, 0, $p.Length)
  $mac = ([Security.Cryptography.HMACSHA256]::new([byte[]]$k[32..63])).ComputeHash([byte[]]($iv + $ct))
  'lck1:' + [Convert]::ToBase64String([byte[]]($iv + $ct + $mac))
}
function Unprotect([string]$s) {
  if (-not $s) { return '' }
  if ($s -eq 'chave') { return $s }   # marcador do UniFi com chave de API (não é segredo)
  if ($s.StartsWith('lck1:')) {
    $k = Local-Key; $all = [Convert]::FromBase64String($s.Substring(5))
    $iv = [byte[]]$all[0..15]; $ct = [byte[]]$all[16..($all.Length - 33)]; $mac = [byte[]]$all[($all.Length - 32)..($all.Length - 1)]
    $chk = ([Security.Cryptography.HMACSHA256]::new([byte[]]$k[32..63])).ComputeHash([byte[]]($iv + $ct))
    if ([Convert]::ToBase64String($chk) -ne [Convert]::ToBase64String($mac)) { throw 'Uma senha guardada não abre com a chave deste servidor (lar-central.key). Restaure o backup ou cadastre de novo.' }
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = [byte[]]$k[0..31]; $aes.IV = $iv
    return $Utf8.GetString($aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length))
  }
  if (-not $IsWin) { throw 'Esta senha foi guardada com a proteção do Windows e não abre no Linux. Restaure o backup criptografado (Ajustes → Backup).' }
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR((ConvertTo-SecureString $s))
  try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

# ---------- configuração ----------
$Cfg = @{ tuya = @{}; ewelink = @{}; gree = @{}; access = @{}; cams = @{}; telegram = @{}; unifi = @{}; alexa = @{}; ha = @{}; amp = @{}; tv = @{}; spotify = @{} }
if (Test-Path $CfgPath) {
  try {
    $j = [IO.File]::ReadAllText($CfgPath) | ConvertFrom-Json
    foreach ($k in 'tuya', 'ewelink', 'gree', 'access', 'cams', 'telegram', 'unifi', 'alexa', 'ha', 'amp', 'tv', 'spotify') {
      if (Has $j $k) { $h = @{}; foreach ($p in $j.$k.PSObject.Properties) { $h[$p.Name] = $p.Value }; $Cfg[$k] = $h }
    }
  } catch { Write-Warning "Não consegui ler ${CfgPath}: $($_.Exception.Message)" }
}
function Save-Cfg { [IO.File]::WriteAllText($CfgPath, (ConvertTo-Json -InputObject $Cfg -Depth 5), $Utf8) }

# =====================================================================
#  TUYA / SMART LIFE  (Tuya Cloud OpenAPI)
# =====================================================================
$TuyaHosts = @{
  us = 'https://openapi.tuyaus.com'; ueaz = 'https://openapi-ueaz.tuyaus.com'
  eu = 'https://openapi.tuyaeu.com'; weaz = 'https://openapi-weaz.tuyaeu.com'
  in = 'https://openapi.tuyain.com'; cn = 'https://openapi.tuyacn.com'
}
$Tuya = @{ token = ''; exp = 0; raw = @{}; devices = @(); unsupported = @(); last = 0; tried = 0; error = $null
           rooms = @{}; scenes = @(); autos = @(); rulesLast = 0; rulesError = $null }
$RulesEvery = 1800  # cômodos, cenas e automações da Smart Life mudam pouco: relê a cada 30 min

function Tuya-Call([string]$Method, [string]$Path, [string]$Body = '', [switch]$NoToken) {
  $c = $Cfg.tuya
  if (-not $c.accessId) { throw 'A conta Tuya não está configurada.' }
  $secret = Unprotect $c.secretEnc
  $tok = ''
  if (-not $NoToken) { Tuya-EnsureToken; $tok = $Tuya.token }
  $t = [string](NowMs)
  $stringToSign = "$Method`n$(Sha256Hex $Body)`n`n$Path"
  $sign = -join ((HmacBytes $secret ($c.accessId + $tok + $t + $stringToSign)) | ForEach-Object { $_.ToString('X2') })
  $h = @{ client_id = $c.accessId; sign = $sign; t = $t; sign_method = 'HMAC-SHA256'; lang = 'en' }
  if ($tok) { $h.access_token = $tok }
  $req = @{ Uri = $TuyaHosts[$c.region] + $Path; Method = $Method; Headers = $h; UseBasicParsing = $true; TimeoutSec = 20 }
  if ($Body) { $req.Body = $Utf8.GetBytes($Body); $req.ContentType = 'application/json' }
  $r = Invoke-RestMethod @req
  if (-not $r.success) {
    if ($r.code -eq 1010 -or $r.code -eq 1011) { $Tuya.token = '' }
    $hint = switch ($r.code) {
      1004 { ' Confira o Access Secret.' }
      2009 { ' O Access ID não existe. Copie o código do projeto em iot.tuya.com (Overview); não é o e-mail do app.' }
      1106 { ' Confira se a conta do app foi vinculada ao projeto (Devices > Link App Account).' }
      28841105 { ' O projeto não tem permissão para essa API. Confira os serviços (IoT Core) do projeto.' }
      28841002 { ' O período gratuito do IoT Core expirou. Renove em iot.tuya.com > Cloud > Cloud Services.' }
      default { '' }
    }
    throw "Tuya respondeu: $($r.msg) (código $($r.code)).$hint"
  }
  return $r.result
}
function Tuya-EnsureToken {
  if ($Tuya.token -and (NowMs) -lt $Tuya.exp) { return }
  $r = Tuya-Call 'GET' '/v1.0/token?grant_type=1' -NoToken
  $Tuya.token = [string]$r.access_token
  $Tuya.exp = (NowMs) + [int64]$r.expire_time * 1000 - 60000
}
function TuyaStatus($d) { $m = @{}; foreach ($s in @($d.status)) { if ($s) { $m[[string]$s.code] = $s.value } }; $m }
function TempOf($v) { $v = [double]$v; if ($v -gt 60) { $v / 10 } else { $v } }  # alguns aparelhos mandam 235 = 23,5 °C

function Tuya-Map($d) {
  $s = TuyaStatus $d
  $out = New-Object System.Collections.ArrayList
  $base = @{ source = 'tuya'; vendor = 'Smart Life'; online = [bool]$d.online; vroom = $Tuya.rooms[[string]$d.id] }
  $name = [string]$d.name; $cat = [string]$d.category; $used = @{}
  function New-Dev($role, $nm, $type, $extra) {
    $o = @{ id = "tuya|$($d.id)|$role"; name = $nm; type = $type } + $base
    foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] }
    [void]$out.Add($o)
  }

  # luz
  $lc = @('switch_led', 'switch_led_1') | Where-Object { $s.ContainsKey($_) } | Select-Object -First 1
  if ($lc) {
    $b = 100
    if ($s.ContainsKey('bright_value_v2')) { $b = [double]$s['bright_value_v2'] / 10 }
    elseif ($s.ContainsKey('bright_value')) { $b = ([double]$s['bright_value'] - 25) / 230 * 100 }
    elseif ($s.ContainsKey('bright_value_1')) { $b = [double]$s['bright_value_1'] / 10 }
    $k = 2700
    if ($s.ContainsKey('temp_value_v2')) { $k = 2700 + [math]::Round([double]$s['temp_value_v2'] / 1000 * 38) * 100 }
    elseif ($s.ContainsKey('temp_value')) { $k = 2700 + [math]::Round([double]$s['temp_value'] / 255 * 38) * 100 }
    New-Dev 'light' $name 'light' @{ on = [bool]$s[$lc]; brightness = [int][math]::Max(1, [math]::Min(100, [math]::Round($b))); kelvin = [int]$k }
    $used[$lc] = 1
  }
  # ar-condicionado / termostato
  if ($cat -in 'kt', 'ktkzq', 'wk', 'wkf', 'wkcz', 'qn' -and $s.ContainsKey('temp_set')) {
    $cur = $null; foreach ($c in 'temp_current', 'temp_indoor') { if ($s.ContainsKey($c)) { $cur = TempOf $s[$c]; break } }
    $mode = 'auto'
    if ($s.ContainsKey('mode')) { $mode = @{ cold = 'cool'; hot = 'heat'; auto = 'auto'; wet = 'dry'; wind = 'fan'; manual = 'heat'; smart = 'auto' }[[string]$s['mode']]; if (-not $mode) { $mode = 'auto' } }
    if ($s.ContainsKey('switch') -and -not [bool]$s['switch']) { $mode = 'off' }
    $ex = @{ mode = $mode; target = (TempOf $s['temp_set']); current = $cur }
    if ($s.ContainsKey('fan_speed_enum')) { $fv = @{ auto = 0; low = 1; middle = 3; mid = 3; high = 5; strong = 5 }[[string]$s['fan_speed_enum']]; $ex.fan = if ($null -ne $fv) { $fv } else { 0 } }
    if ($s.ContainsKey('sleep')) { $ex.sleep = [bool]$s['sleep'] }
    New-Dev 'climate' $name 'climate' $ex
    $used['switch'] = 1; $used['temp_current'] = 1
  }
  # cortina / persiana
  if ($cat -in 'cl', 'clkg', 'mc' -or $s.ContainsKey('percent_control')) {
    $pos = $null
    foreach ($c in 'percent_state', 'percent_control') { if ($s.ContainsKey($c)) { $pos = [int]$s[$c]; break } }
    if ($null -eq $pos -and $s.ContainsKey('control')) { $pos = if ([string]$s['control'] -eq 'close') { 0 } else { 100 } }
    if ($null -ne $pos) { New-Dev 'cover' $name 'cover' @{ position = $pos }; $used['control'] = 1 }
  }
  # sensores
  foreach ($c in 'va_temperature', 'temp_current') {
    if ($s.ContainsKey($c) -and -not $used.ContainsKey($c)) { New-Dev 'temperature' "$name · Temperatura" 'sensor' @{ kind = 'temperature'; unit = '°C'; value = [math]::Round((TempOf $s[$c]), 1) }; break }
  }
  foreach ($c in 'va_humidity', 'humidity_value') {
    if ($s.ContainsKey($c)) { $v = [double]$s[$c]; if ($v -gt 100) { $v = $v / 10 }; New-Dev 'humidity' "$name · Umidade" 'sensor' @{ kind = 'humidity'; unit = '%'; value = [math]::Round($v) }; break }
  }
  if ($s.ContainsKey('pir')) { New-Dev 'pir' $name 'binary' @{ kind = 'motion'; on = ([string]$s['pir'] -eq 'pir') } }
  if ($s.ContainsKey('presence_state')) { New-Dev 'presence' $name 'binary' @{ kind = 'motion'; on = ([string]$s['presence_state'] -eq 'presence') } }
  if ($s.ContainsKey('doorcontact_state')) { New-Dev 'door' $name 'binary' @{ kind = 'door'; on = [bool]$s['doorcontact_state'] } }
  if ($s.ContainsKey('watersensor_state')) { New-Dev 'water' "$name · Vazamento" 'binary' @{ kind = 'alarm'; on = ([string]$s['watersensor_state'] -eq 'alarm') } }
  if ($s.ContainsKey('smoke_sensor_status')) { New-Dev 'smoke' "$name · Fumaça" 'binary' @{ kind = 'alarm'; on = ([string]$s['smoke_sensor_status'] -eq 'alarm') } }
  # tomadas, interruptores, réguas (um bloco por canal)
  $sw = @($s.Keys | Where-Object { ($_ -match '^switch(_\d+)?$' -or $_ -match '^switch_usb\d+$') -and -not $used.ContainsKey($_) -and $s[$_] -is [bool] } | Sort-Object)
  $watts = $null; if ($s.ContainsKey('cur_power')) { $watts = [double]$s['cur_power'] / 10 }
  foreach ($c in $sw) {
    $nm = $name
    if ($sw.Count -gt 1) { if ($c -match 'usb(\d+)') { $nm = "$name · USB $($Matches[1])" } elseif ($c -match '_(\d+)$') { $nm = "$name · $($Matches[1])" } }
    $ex = @{ on = [bool]$s[$c]; watts = 0; measured = $false }
    if ($null -ne $watts -and $c -eq $sw[0]) { $ex.watts = [int][math]::Round($watts); $ex.measured = $true }
    New-Dev $c $nm 'switch' $ex
  }
  $out
}
function Tuya-Remap {
  $l = New-Object System.Collections.ArrayList; $u = New-Object System.Collections.ArrayList
  foreach ($d in $Tuya.raw.Values) {
    $n = 0; foreach ($o in (Tuya-Map $d)) { [void]$l.Add($o); $n++ }
    if ($n -eq 0) { [void]$u.Add("$($d.name) ($($d.category))") }
  }
  $Tuya.devices = $l.ToArray(); $Tuya.unsupported = $u.ToArray()
}
function Tuya-Sync {
  $all = New-Object System.Collections.ArrayList; $key = ''
  do {
    $q = if ($key) { "?last_row_key=$key&size=100" } else { '?size=100' }
    $r = Tuya-Call 'GET' "/v1.0/iot-01/associated-users/devices$q"
    foreach ($d in @($r.devices)) { if ($d) { [void]$all.Add($d) } }
    $key = [string]$r.last_row_key
  } while ($r.has_more -and $key)
  $Tuya.raw = @{}
  foreach ($d in $all) { $Tuya.raw[[string]$d.id] = $d }
  Tuya-Remap
  $Tuya.last = NowMs; $Tuya.error = $null
}
# ---------- cômodos, cenas e automações da conta Smart Life ----------
function Short($o) { if ($null -eq $o) { return '' }; if ($o -is [string] -or $o -is [ValueType]) { return [string]$o }; (ConvertTo-Json -InputObject $o -Depth 4 -Compress) -replace '["{}]', '' -replace ',', ', ' -replace ':', ' = ' }
function DevName([string]$id) { $d = $Tuya.raw[$id]; if ($d) { [string]$d.name } else { "aparelho $id" } }
function Describe-Action($a) {
  $ex = [string]$a.action_executor
  switch ($ex) {
    'dpIssue'        { "$(DevName $a.entity_id): $(Short $a.executor_property)" }
    'deviceGroupDpIssue' { "grupo $($a.entity_id): $(Short $a.executor_property)" }
    'ruleTrigger'    { 'executar outra cena' }
    'ruleEnable'     { 'ativar uma automação' }
    'ruleDisable'    { 'desativar uma automação' }
    'delay'          { "esperar $(Short $a.executor_property)" }
    default          { "$ex $(Short $a.executor_property)" }
  }
}
function Describe-Condition($c) {
  $d = $c.display
  switch ([int]$c.entity_type) {
    1 { "$(DevName $c.entity_id): $($d.code) $($d.operator) $($d.value)" }
    3 { "clima: $($d.code) $($d.operator) $($d.value)" }
    6 { "horário: $(Short $d)" }
    default { "condição: $(Short $d)" }
  }
}
function Tuya-SyncRules {
  $errs = New-Object System.Collections.ArrayList
  $uids = @($Tuya.raw.Values | ForEach-Object { [string]$_.uid } | Where-Object { $_ } | Select-Object -Unique)
  $rooms = @{}; $scenes = New-Object System.Collections.ArrayList; $autos = New-Object System.Collections.ArrayList
  foreach ($uid in $uids) {
    try { $homes = @(Tuya-Call 'GET' "/v1.0/users/$uid/homes") } catch { [void]$errs.Add("casas: $($_.Exception.Message)"); continue }
    foreach ($h in $homes) {
      $hid = [string]$h.home_id; if (-not $hid) { continue }
      try {
        $r = Tuya-Call 'GET' "/v1.0/homes/$hid/rooms"
        $list = if (Has $r 'rooms') { @($r.rooms) } else { @($r) }
        foreach ($room in $list) {
          if (-not $room.room_id) { continue }
          foreach ($d in @(Tuya-Call 'GET' "/v1.0/homes/$hid/rooms/$($room.room_id)/devices")) { if ($d.id) { $rooms[[string]$d.id] = [string]$room.name } }
        }
      } catch { [void]$errs.Add("cômodos: $($_.Exception.Message)") }
      try {
        foreach ($sc in @(Tuya-Call 'GET' "/v1.0/homes/$hid/scenes")) {
          if (-not $sc.scene_id) { continue }
          [void]$scenes.Add(@{ id = "tuya|$hid|$($sc.scene_id)"; name = [string]$sc.name; home = [string]$h.name; vendor = 'Smart Life'
                              actions = @(@($sc.actions) | Where-Object { $_ } | ForEach-Object { Describe-Action $_ }) })
        }
      } catch { [void]$errs.Add("cenas: $($_.Exception.Message)") }
      try {
        foreach ($au in @(Tuya-Call 'GET' "/v1.0/homes/$hid/automations")) {
          if (-not $au.automation_id) { continue }
          [void]$autos.Add(@{ id = "tuya|$hid|$($au.automation_id)"; name = [string]$au.name; home = [string]$h.name; vendor = 'Smart Life'
                             enabled = [bool]$au.enabled; match = $(if ([int]$au.match_type -eq 2) { 'todas' } else { 'qualquer uma' })
                             conditions = @(@($au.conditions) | Where-Object { $_ } | ForEach-Object { Describe-Condition $_ })
                             actions = @(@($au.actions) | Where-Object { $_ } | ForEach-Object { Describe-Action $_ }) })
        }
      } catch { [void]$errs.Add("automações: $($_.Exception.Message)") }
    }
  }
  $Tuya.rooms = $rooms; $Tuya.scenes = $scenes.ToArray(); $Tuya.autos = $autos.ToArray()
  $Tuya.rulesLast = NowMs
  $Tuya.rulesError = if ($errs.Count) { ($errs -join ' | ') + ' Se aparecer "permission deny", inclua os serviços "Smart Home Basic Service" e "Smart Home Scene Linkage" no projeto em iot.tuya.com.' } else { $null }
  Tuya-Remap
}
function Split-Rule([string]$id) { $p = $id.Split('|'); if ($p.Count -ne 3 -or $p[0] -ne 'tuya') { throw 'Regra inválida.' }; $p }

function Tuya-Apply([string]$devId, [string]$role, $P) {
  $d = $Tuya.raw[$devId]; if (-not $d) { throw 'Não conheço esse aparelho Tuya. Clique em Sincronizar agora.' }
  $s = TuyaStatus $d
  $cmds = New-Object System.Collections.ArrayList
  function Add-Cmd($code, $value) { [void]$cmds.Add([ordered]@{ code = $code; value = $value }) }
  switch ($role) {
    'light' {
      $lc = if ($s.ContainsKey('switch_led')) { 'switch_led' } else { 'switch_led_1' }
      if ($P.ContainsKey('on')) { Add-Cmd $lc ([bool]$P.on) }
      if ($P.ContainsKey('brightness') -and $P.brightness -gt 0) {
        $v = [int]$P.brightness
        if ($s.ContainsKey('bright_value_v2')) { Add-Cmd 'bright_value_v2' ([int][math]::Max(10, $v * 10)) }
        elseif ($s.ContainsKey('bright_value')) { Add-Cmd 'bright_value' ([int](25 + $v * 2.3)) }
        elseif ($s.ContainsKey('bright_value_1')) { Add-Cmd 'bright_value_1' ([int][math]::Max(10, $v * 10)) }
      }
      if ($P.ContainsKey('kelvin')) {
        $f = [math]::Min([double]1, [math]::Max([double]0, ([double]$P.kelvin - 2700) / 3800))
        if ($s.ContainsKey('temp_value_v2')) { Add-Cmd 'temp_value_v2' ([int]($f * 1000)) }
        elseif ($s.ContainsKey('temp_value')) { Add-Cmd 'temp_value' ([int]($f * 255)) }
      }
    }
    'cover' {
      if ($P.ContainsKey('position')) {
        $v = [int]$P.position
        if ($s.ContainsKey('percent_control')) { Add-Cmd 'percent_control' $v }
        elseif ($s.ContainsKey('control')) { Add-Cmd 'control' $(if ($v -ge 50) { 'open' } else { 'close' }) }
      }
    }
    'climate' {
      if ($P.ContainsKey('mode')) {
        if ($P.mode -eq 'off') { Add-Cmd 'switch' $false }
        else {
          Add-Cmd 'switch' $true
          if ($s.ContainsKey('mode')) { $m = @{ cool = 'cold'; heat = 'hot'; auto = 'auto'; dry = 'wet'; fan = 'wind' }[[string]$P.mode]; if ($m) { Add-Cmd 'mode' $m } }
        }
      }
      if ($P.ContainsKey('target')) { $mult = if ([double]$s['temp_set'] -gt 60) { 10 } else { 1 }; Add-Cmd 'temp_set' ([int][math]::Round([double]$P.target * $mult)) }
      if ($P.ContainsKey('fan') -and $s.ContainsKey('fan_speed_enum')) { Add-Cmd 'fan_speed_enum' (@('auto', 'low', 'low', 'middle', 'high', 'high')[[int](Clamp $P.fan 0 5)]) }
      if ($P.ContainsKey('sleep') -and $s.ContainsKey('sleep')) { Add-Cmd 'sleep' ([bool]$P.sleep) }
    }
    default { if ($P.ContainsKey('on')) { Add-Cmd $role ([bool]$P.on) } }
  }
  if ($cmds.Count -eq 0) { throw 'Esse aparelho não aceita essa mudança.' }
  $body = ConvertTo-Json -InputObject @{ commands = $cmds.ToArray() } -Depth 5 -Compress
  [void](Tuya-Call 'POST' "/v1.0/iot-03/devices/$devId/commands" $body)
  foreach ($c in $cmds) {  # reflete no cache para o painel não "voltar" até a próxima leitura
    $st = @($d.status) | Where-Object { $_.code -eq $c.code } | Select-Object -First 1
    if ($st) { $st.value = $c.value }
  }
  Tuya-Remap
}
# ---------- cenas originais das lâmpadas Tuya (as mesmas do app Smart Life) ----------
# O Home Assistant não passa o modo "cena" das lâmpadas Tuya; por isso a cena vai direto pela nuvem Tuya.
function SceneUnit($mode, $h, $s, $v, $bright, $temp, $dur) { [ordered]@{ unit_change_mode = $mode; unit_switch_duration = $dur; unit_gradient_duration = $dur; bright = $bright; temperature = $temp; h = $h; s = $s; v = $v } }
$TuyaScenes = [ordered]@{
  '1' = @{ name = 'Noite';        units = @(SceneUnit 'static' 0 0 0 200 0 14) }
  '2' = @{ name = 'Leitura';      units = @(SceneUnit 'static' 0 0 0 1000 500 14) }
  '3' = @{ name = 'Trabalho';     units = @(SceneUnit 'static' 0 0 0 1000 1000 14) }
  '4' = @{ name = 'Lazer';        units = @(SceneUnit 'static' 0 0 0 500 500 14) }
  '5' = @{ name = 'Suave';        units = @(foreach ($h in 0, 120, 240) { SceneUnit 'gradient' $h 1000 1000 0 0 70 }) }
  '6' = @{ name = 'Colorido';     units = @(foreach ($h in 0, 120, 240, 61, 174, 275) { SceneUnit 'jump' $h 1000 1000 0 0 70 }) }
  '7' = @{ name = 'Deslumbrante'; units = @(foreach ($h in 0, 120, 240, 61, 174, 275) { SceneUnit 'jump' $h 1000 1000 0 0 40 }) }
  '8' = @{ name = 'Lindo';        units = @(foreach ($h in 0, 120, 240, 61, 174, 275) { SceneUnit 'gradient' $h 1000 1000 0 0 60 }) }
}
$TuyaPtzDir = @{ up = '0'; upright = '1'; right = '2'; downright = '3'; down = '4'; downleft = '5'; left = '6'; upleft = '7' }
function Tuya-Ptz([string]$name, [string]$dir) {
  if (-not $Cfg.tuya.accessId) { throw 'Para girar a câmera, o Lar Central precisa da conexão direta com a Tuya (o Home Assistant não passa esse comando). Em Integrações → Smart Life · Tuya → "Conexão direta", cole o Access ID e o Access Secret do projeto em iot.tuya.com.' }
  if ($Tuya.error) { throw "A conexão direta com a Tuya está com erro: $($Tuya.error)" }
  $d = $Tuya.raw.Values | Where-Object { ([string]$_.name).Trim() -eq $name.Trim() } | Select-Object -First 1
  if (-not $d) { throw "Não achei a câmera «$name» na conta Tuya. O nome precisa ser o mesmo do app Smart Life." }
  $s = TuyaStatus $d
  if (-not $s.ContainsKey('ptz_control')) { throw "A câmera «$name» não informa controle de giro (ptz_control)." }
  $cmds = if ($dir -eq 'stop') { @([ordered]@{ code = 'ptz_stop'; value = $true }) } else { @([ordered]@{ code = 'ptz_control'; value = $TuyaPtzDir[$dir] }) }
  [void](Tuya-Call 'POST' "/v1.0/iot-03/devices/$($d.id)/commands" (ConvertTo-Json -InputObject @{ commands = $cmds } -Depth 5 -Compress))
}
function Tuya-LightScene([string]$name, [int]$num) {
  if (-not $Cfg.tuya.accessId) { throw 'As cenas originais da lâmpada precisam da conexão direta com a Tuya. Em Integrações → Smart Life · Tuya → "Conexão direta", cole o Access ID e o Access Secret do projeto em iot.tuya.com.' }
  if ($Tuya.error) { throw "A conexão direta com a Tuya está com erro: $($Tuya.error)" }
  $sc = $TuyaScenes[[string]$num]; if (-not $sc) { throw 'Cena desconhecida.' }
  $d = $Tuya.raw.Values | Where-Object { ([string]$_.name).Trim() -eq $name.Trim() } | Select-Object -First 1
  if (-not $d) { throw "Não achei a lâmpada «$name» na conta Tuya. O nome precisa ser o mesmo do app Smart Life." }
  $s = TuyaStatus $d
  $code = if ($s.ContainsKey('scene_data_v2')) { 'scene_data_v2' } elseif ($s.ContainsKey('scene_data')) { 'scene_data' } else { throw "A «$name» não tem modo cena." }
  $lc = if ($s.ContainsKey('switch_led')) { 'switch_led' } else { 'switch_led_1' }
  $cmds = @([ordered]@{ code = $lc; value = $true }, [ordered]@{ code = 'work_mode'; value = 'scene' }, [ordered]@{ code = $code; value = [ordered]@{ scene_num = $num; scene_units = @($sc.units) } })
  [void](Tuya-Call 'POST' "/v1.0/iot-03/devices/$($d.id)/commands" (ConvertTo-Json -InputObject @{ commands = $cmds } -Depth 8 -Compress))
  $sc.name
}

# =====================================================================
#  EWELINK / SONOFF  (eWeLink Cloud API v2, OAuth 2.0)
# =====================================================================
$EwHosts = @{ cn = 'https://cn-apia.coolkit.cn'; as = 'https://as-apia.coolkit.cc'; us = 'https://us-apia.coolkit.cc'; eu = 'https://eu-apia.coolkit.cc' }
$Ew = @{ raw = @{}; devices = @(); unsupported = @(); last = 0; tried = 0; error = $null }
# quantos canais cada modelo multicanal usa (o vetor "switches" costuma vir com 4)
$EwChannels = @{ 2 = 2; 3 = 3; 4 = 4; 7 = 2; 8 = 3; 9 = 4; 29 = 2; 30 = 3; 31 = 4; 82 = 2; 83 = 3; 84 = 4; 126 = 2 }

function Ew-Sign([string]$msg) { [Convert]::ToBase64String((HmacBytes (Unprotect $Cfg.ewelink.secretEnc) $msg)) }
function Ew-Call([string]$Method, [string]$Path, [string]$Body = '', [switch]$Signed) {
  $c = $Cfg.ewelink
  if (-not $c.appId) { throw 'A conta eWeLink não está configurada.' }
  $h = @{ 'X-CK-Appid' = $c.appId; 'X-CK-Nonce' = (Nonce8) }
  if ($Signed) { $h.Authorization = 'Sign ' + (Ew-Sign $Body) }
  else { Ew-EnsureToken; $h.Authorization = 'Bearer ' + (Unprotect $c.atEnc) }
  $req = @{ Uri = $EwHosts[[string]$c.region] + $Path; Method = $Method; Headers = $h; UseBasicParsing = $true; TimeoutSec = 20 }
  if ($Body) { $req.Body = $Utf8.GetBytes($Body); $req.ContentType = 'application/json' }
  $r = Invoke-RestMethod @req
  if ($r.error -ne 0) {
    $hint = switch ($r.error) {
      401 { ' A sessão foi encerrada (talvez por outro login). Entre de novo.' }
      402 { ' A sessão expirou. Entre de novo.' }
      405 { ' O código expirou (vale 30 segundos). Clique em Entrar com eWeLink de novo.' }
      407 { ' O App ID não tem permissão para essa chamada.' }
      default { '' }
    }
    if ($r.error -in 401, 402) { $c.atEnc = ''; Save-Cfg }
    throw "eWeLink respondeu: $($r.msg) (erro $($r.error)).$hint"
  }
  return $r.data
}
function Ew-EnsureToken {
  $c = $Cfg.ewelink
  if (-not $c.atEnc) { throw 'Falta entrar na conta eWeLink.' }
  if ((NowMs) -lt ([int64]$c.atExp - 86400000)) { return }
  $body = ConvertTo-Json -InputObject ([ordered]@{ rt = (Unprotect $c.rtEnc) }) -Compress
  $d = Ew-Call 'POST' '/v2/user/refresh' $body -Signed
  $c.atEnc = Protect $d.at; $c.rtEnc = Protect $d.rt; $c.atExp = (NowMs) + [int64]2592000000
  Save-Cfg
}
function Ew-LoginUrl {
  $c = $Cfg.ewelink; $seq = [string](NowMs)
  $q = [ordered]@{
    clientId = $c.appId; seq = $seq; authorization = (Ew-Sign "$($c.appId)_$seq"); redirectUrl = $c.redirectUrl
    grantType = 'authorization_code'; state = (Nonce8); nonce = (Nonce8); showQRCode = 'false'
  }
  'https://c2ccdn.coolkit.cc/oauth/index.html?' + (($q.Keys | ForEach-Object { $_ + '=' + [Uri]::EscapeDataString([string]$q[$_]) }) -join '&')
}
function Ew-Exchange([string]$text) {
  $code = $null; $region = 'us'
  if ($text -match '[?&]code=([^&#\s]+)') { $code = [Uri]::UnescapeDataString($Matches[1]) }
  elseif ($text -match '^\s*([A-Za-z0-9-]{16,})\s*$') { $code = $Matches[1] }
  if ($text -match '[?&]region=([a-z]+)') { $region = $Matches[1] }
  if (-not $code) { throw 'Não achei o código no endereço colado. Copie o endereço inteiro da barra do navegador.' }
  if (-not $EwHosts.ContainsKey($region)) { throw "Região desconhecida: $region" }
  $c = $Cfg.ewelink; $c.region = $region
  $body = ConvertTo-Json -InputObject ([ordered]@{ code = $code; redirectUrl = $c.redirectUrl; grantType = 'authorization_code' }) -Compress
  $d = Ew-Call 'POST' '/v2/user/oauth/token' $body -Signed
  $c.atEnc = Protect $d.accessToken; $c.rtEnc = Protect $d.refreshToken
  $c.atExp = if ($d.atExpiredTime) { [int64]$d.atExpiredTime } else { (NowMs) + [int64]2592000000 }
  Save-Cfg
}
function Ew-Map($x) {
  $p = $x.params; $id = [string]$x.deviceid; $name = [string]$x.name
  $base = @{ source = 'ewelink'; vendor = 'Sonoff'; online = [bool]$x.online }
  $uiid = 0; if ((Has $x 'extra') -and (Has $x.extra 'uiid')) { $uiid = [int]$x.extra.uiid }
  if (Has $p 'switches') {
    $arr = @($p.switches); $n = $EwChannels[$uiid]; if (-not $n) { $n = $arr.Count }
    for ($i = 0; $i -lt $n -and $i -lt $arr.Count; $i++) {
      $nm = if ($n -gt 1) { "$name · $([int]$arr[$i].outlet + 1)" } else { $name }
      @{ id = "ewelink|$id|$($arr[$i].outlet)"; name = $nm; type = 'switch'; on = ($arr[$i].switch -eq 'on'); watts = 0; measured = $false } + $base
    }
  } elseif (Has $p 'switch') {
    $bk = @('brightness', 'bright') | Where-Object { Has $p $_ } | Select-Object -First 1
    if ($bk) { @{ id = "ewelink|$id|light"; name = $name; type = 'light'; on = ($p.switch -eq 'on'); brightness = [int]$p.$bk; kelvin = 2700 } + $base }
    else {
      $o = @{ id = "ewelink|$id|switch"; name = $name; type = 'switch'; on = ($p.switch -eq 'on'); watts = 0; measured = $false } + $base
      if (Has $p 'power') { $w = ToNum $p.power; if ($null -ne $w) { $o.watts = [int][math]::Round($w); $o.measured = $true } }
      $o
    }
  }
  if (Has $p 'currentTemperature') { $v = ToNum $p.currentTemperature; if ($null -ne $v) { @{ id = "ewelink|$id|temperature"; name = "$name · Temperatura"; type = 'sensor'; kind = 'temperature'; unit = '°C'; value = $v } + $base } }
  if (Has $p 'currentHumidity') { $v = ToNum $p.currentHumidity; if ($null -ne $v) { @{ id = "ewelink|$id|humidity"; name = "$name · Umidade"; type = 'sensor'; kind = 'humidity'; unit = '%'; value = $v } + $base } }
}
function Ew-Remap {
  $l = New-Object System.Collections.ArrayList; $u = New-Object System.Collections.ArrayList
  foreach ($x in $Ew.raw.Values) {
    $n = 0; foreach ($o in (Ew-Map $x)) { [void]$l.Add($o); $n++ }
    if ($n -eq 0) { [void]$u.Add("$($x.name) (uiid $($x.extra.uiid))") }
  }
  $Ew.devices = $l.ToArray(); $Ew.unsupported = $u.ToArray()
}
function Ew-Sync {
  $d = Ew-Call 'GET' '/v2/device/thing?lang=en&num=0'
  $Ew.raw = @{}
  foreach ($it in @($d.thingList)) { if ($it -and ($it.itemType -eq 1 -or $it.itemType -eq 2)) { $Ew.raw[[string]$it.itemData.deviceid] = $it.itemData } }
  Ew-Remap
  $Ew.last = NowMs; $Ew.error = $null
}
function Ew-Apply([string]$devId, [string]$role, $P) {
  $x = $Ew.raw[$devId]; if (-not $x) { throw 'Não conheço esse aparelho Sonoff. Clique em Sincronizar agora.' }
  $params = [ordered]@{}; $bk = $null
  if ($role -match '^\d+$') {
    if (-not $P.ContainsKey('on')) { throw 'Esse canal só liga e desliga.' }
    $params['switches'] = @([ordered]@{ switch = $(if ($P.on) { 'on' } else { 'off' }); outlet = [int]$role })
  } else {
    if ($P.ContainsKey('on')) { $params['switch'] = $(if ($P.on) { 'on' } else { 'off' }) }
    if ($role -eq 'light' -and $P.ContainsKey('brightness') -and $P.brightness -gt 0) {
      $bk = if (Has $x.params 'brightness') { 'brightness' } else { 'bright' }
      $params[$bk] = [int]$P.brightness
    }
    if ($params.Count -eq 0) { throw 'Esse aparelho não aceita essa mudança.' }
  }
  $body = ConvertTo-Json -InputObject ([ordered]@{ type = 1; id = $devId; params = $params }) -Depth 6 -Compress
  [void](Ew-Call 'POST' '/v2/device/thing/status' $body)
  if ($params.Contains('switches')) { foreach ($sw in @($x.params.switches)) { if ([int]$sw.outlet -eq [int]$role) { $sw.switch = $params['switches'][0].switch } } }
  if ($params.Contains('switch')) { $x.params.switch = $params['switch'] }
  if ($bk) { $x.params.$bk = $params[$bk] }
  Ew-Remap
}

# =====================================================================
#  HOME ASSISTANT: lê e comanda as entidades de um Home Assistant da
#  casa (API REST + token de longa duração). Serve, por exemplo, para os
#  Sonoff entrarem pela integração SonoffLAN do HA (conta eWeLink normal,
#  sem app de desenvolvedor).
# =====================================================================
$Ha = @{ states = @{}; meta = @{}; metaAt = 0; devices = @(); last = 0; tried = 0; error = $null; version = ''; sonoff = 0; tuya = 0; camIds = @() }
$HaEvery = 5000
function Ha-Call([string]$method, [string]$path, $body = $null, [string]$url = '', [string]$tok = '') {
  if (-not $url) { $url = [string]$Cfg.ha.url }; if (-not $tok) { $tok = Unprotect ([string]$Cfg.ha.tokenEnc) }
  $p = @{ Uri = $url.TrimEnd('/') + $path; Method = $method; Headers = @{ Authorization = "Bearer $tok" }; UseBasicParsing = $true; TimeoutSec = 8 }
  if ($null -ne $body) { $p.Body = $Utf8.GetBytes($(if ($body -is [string]) { $body } else { ConvertTo-Json -InputObject $body -Depth 6 -Compress })); $p.ContentType = 'application/json' }
  try { $r = Invoke-WebRequest @p }
  catch {
    $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
    if ($code -eq 401) { throw 'O Home Assistant recusou o token (401). Crie um token novo no seu perfil do HA e cole de novo.' }
    if ($code) { throw "O Home Assistant respondeu HTTP $code em $path." }
    throw "Não consegui falar com o Home Assistant em ${url}: $($_.Exception.Message)"
  }
  $Utf8.GetString($r.RawContentStream.ToArray())
}
$HaBrands = [ordered]@{ sonoff = 'Sonoff'; tuya = 'Tuya' }   # integrações do HA que entram por padrão (domínio → marca)
function Ha-Meta {   # área (cômodo) de cada entidade e de qual integração ela vem (Sonoff, Tuya…)
  $sets = ($HaBrands.Keys | ForEach-Object { "{% set i_$_ = integration_entities('$_') %}" }) -join ''
  $which = ($HaBrands.Keys | ForEach-Object { "{% if s.entity_id in i_$_ %}$_{% endif %}" }) -join ''
  $tpl = "$sets{% for s in states %}{{ s.entity_id }}`t{{ area_name(s.entity_id) or '' }}`t$which`n{% endfor %}"
  $txt = Ha-Call 'POST' '/api/template' @{ template = $tpl }
  $m = @{}; foreach ($ln in ($txt -split "`n")) { $f = $ln.Split("`t"); if ($f.Count -ge 3 -and $f[0]) { $src = $f[2].Trim(); $m[$f[0].Trim()] = @{ area = $f[1].Trim(); src = $src; sonoff = $src -eq 'sonoff' } } }
  $Ha.meta = $m; $Ha.metaAt = NowMs
  $Ha.sonoff = @($m.Values | Where-Object { $_.src -eq 'sonoff' }).Count; $Ha.tuya = @($m.Values | Where-Object { $_.src -eq 'tuya' }).Count
}
$HaModes = @{ off = 'off'; cool = 'cool'; heat = 'heat'; auto = 'auto'; heat_cool = 'auto'; dry = 'dry'; fan_only = 'fan' }
function Ha-Map($s) {
  $e = [string]$s.entity_id; $dom = $e.Split('.')[0]; $a = $s.attributes; $st = [string]$s.state
  $m = $Ha.meta[$e]; $src = if ($m) { [string]$m.src } else { '' }
  if ($Cfg.ha.mode -ne 'all' -and -not $src) { return }
  $base = @{ id = "ha|$e|e"; name = [string]$(if ($a.friendly_name) { $a.friendly_name } else { $e }); source = 'ha'; vendor = $(if ($src) { $HaBrands[$src] } else { 'Home Assistant' })
             online = $st -notin 'unavailable', 'unknown' }
  if ($m -and $m.area) { $base.vroom = $m.area }
  # ajustes de uma câmera (ex.: switch.monitoramento_gravacao_de_video da camera.monitoramento) ganham o ícone de câmera
  $obj = $e.Substring($dom.Length + 1)
  foreach ($c in $Ha.camIds) { if ($obj.StartsWith("${c}_")) { $base.kind = 'camera'; break } }
  $on = $st -eq 'on'
  switch ($dom) {
    'switch' { return (@{ type = 'switch'; on = $on; watts = 0; measured = $false } + $base) }
    'fan'    { return (@{ type = 'switch'; on = $on; watts = 0; measured = $false } + $base) }
    'light'  { $o = @{ type = 'light'; on = $on; brightness = $(if ($null -ne $a.brightness) { [int][math]::Round([double]$a.brightness * 100 / 255) } else { 100 }); kelvin = $(if ($a.color_temp_kelvin) { [int]$a.color_temp_kelvin } else { 2700 }) } + $base
      # lâmpada colorida: cor (matiz,saturação) e modos que ela aceita, em texto (comparação simples entre leituras)
      $modes = @($a.supported_color_modes | ForEach-Object { [string]$_ })
      if ($modes.Count) { $o.cmodes = ($modes -join ','); $o.cmode = [string]$a.color_mode }
      if ($a.hs_color) { $hh = ([double]$a.hs_color[0] % 360 + 360) % 360; $o.color = "$([int][math]::Round($hh)),$([int][math]::Round([double]$a.hs_color[1]))" }
      return $o }
    'cover'  { return (@{ type = 'cover'; position = $(if ($null -ne $a.current_position) { [int]$a.current_position } elseif ($st -eq 'open') { 100 } else { 0 }) } + $base) }
    'climate' { $md = $HaModes[$st]; if (-not $md) { $md = 'auto' }
      return (@{ type = 'climate'; mode = $md; target = $(if ($null -ne $a.temperature) { [double]$a.temperature } else { 24 }); current = $(if ($null -ne $a.current_temperature) { [double]$a.current_temperature } else { $null }) } + $base) }
    'sensor' {
      $dc = [string]$a.device_class; $v = ToNum $st
      if ($null -eq $v -or $dc -notin 'temperature', 'humidity') { return }
      return (@{ type = 'sensor'; kind = $dc; unit = $(if ($dc -eq 'temperature') { '°C' } else { '%' }); value = $v } + $base)
    }
    'binary_sensor' {
      $dc = [string]$a.device_class
      $kind = if ($dc -in 'door', 'window', 'opening', 'garage_door') { 'door' } elseif ($dc -in 'motion', 'occupancy', 'presence') { 'motion' } else { $null }
      if (-not $kind) { return }
      return (@{ type = 'binary'; kind = $kind; on = $on } + $base)
    }
  }
}
function Ha-Sync {
  if ((NowMs) - $Ha.metaAt -gt 300000) { Ha-Meta }   # cômodos e origem: a cada 5 min
  $list = Ha-Call 'GET' '/api/states' | ConvertFrom-Json
  $h = @{}; foreach ($s in @($list)) { $h[[string]$s.entity_id] = $s }
  $Ha.states = $h
  $Ha.camIds = @($h.Keys | Where-Object { $_ -like 'camera.*' } | ForEach-Object { $_.Substring(7) })
  $Ha.devices = @(foreach ($s in @($list)) { Ha-Map $s })
  $Ha.last = NowMs; $Ha.error = $null
  if (-not $Ha.irLog) {   # diagnóstico (uma vez por partida): o que o HA mostra do controle infravermelho / JBL
    $Ha.irLog = $true
    foreach ($k in ($h.Keys | Sort-Object)) { $m = $Ha.meta[$k]; $fn = [string]$h[$k].attributes.friendly_name
      if (($m -and $m.src -eq 'tuya') -or "$k $fn" -match '(?i)jbl|infra|remote|controle|soundbar|cinema|\bir\b') { Write-Host "  HA-IR: $k | $fn | $([string]$h[$k].state)" } }
  }
}
function Try-HaSync { $Ha.tried = NowMs; try { Ha-Sync } catch { $Ha.error = $_.Exception.Message; $Ha.tried = (NowMs) + 25000; Write-Host "  Home Assistant: $($Ha.error)" -ForegroundColor Yellow } }
function Ha-Apply([string]$e, $P) {
  $dom = $e.Split('.')[0]; $s = $Ha.states[$e]
  if (-not $s) { throw 'Essa entidade não existe mais no Home Assistant.' }
  $call = { param($svc, $data) $data.entity_id = $e; [void](Ha-Call 'POST' "/api/services/$svc" $data) }
  switch ($dom) {
    'light' {
      if ($P.ContainsKey('on') -and -not $P.on) { & $call 'light/turn_off' @{} }
      elseif ($P.ContainsKey('on') -or $P.ContainsKey('brightness') -or $P.ContainsKey('kelvin') -or $P.ContainsKey('color') -or $P.ContainsKey('cmode')) {
        $d = @{}; if ($P.ContainsKey('brightness') -and $P.brightness -gt 0) { $d.brightness_pct = [int]$P.brightness }
        if ($P.ContainsKey('cmode') -and $P.cmode -eq 'white' -and @($s.attributes.supported_color_modes) -contains 'white') {
          $d.white = [int][math]::Round(255 * $(if ($P.ContainsKey('brightness')) { [double]$P.brightness } else { [double]$s.attributes.brightness / 2.55 }) / 100); $d.Remove('brightness_pct')
        } elseif ($P.ContainsKey('color')) { $hs = ([string]$P.color).Split(','); $d.hs_color = @([double]$hs[0], [double]$hs[1]) }
        elseif ($P.ContainsKey('kelvin') -and @($s.attributes.supported_color_modes) -contains 'color_temp') { $d.color_temp_kelvin = [int]$P.kelvin }
        & $call 'light/turn_on' $d
      }
    }
    'cover' {
      if ($P.ContainsKey('position')) {
        if ($null -ne $s.attributes.current_position) { & $call 'cover/set_cover_position' @{ position = [int]$P.position } }
        elseif ([int]$P.position -gt 0) { & $call 'cover/open_cover' @{} } else { & $call 'cover/close_cover' @{} }
      }
    }
    'climate' {
      if ($P.ContainsKey('mode')) { $hm = switch ([string]$P.mode) { 'fan' { 'fan_only' } 'auto' { if (@($s.attributes.hvac_modes) -contains 'auto') { 'auto' } else { 'heat_cool' } } default { [string]$P.mode } }; & $call 'climate/set_hvac_mode' @{ hvac_mode = $hm } }
      if ($P.ContainsKey('target')) { & $call 'climate/set_temperature' @{ temperature = [double]$P.target } }
    }
    default {   # switch, fan
      if (-not $P.ContainsKey('on')) { throw 'Esse aparelho só liga e desliga.' }
      & $call "$dom/$(if ($P.on) { 'turn_on' } else { 'turn_off' })" @{}
    }
  }
  $Ha.tried = 0   # lê de novo logo, para confirmar o estado
}

# =====================================================================
#  GREE (ar-condicionado, protocolo local na porta UDP 7000 - o mesmo
#  que a integração "Gree Climate" do Home Assistant usa). Não usa nuvem.
# =====================================================================
Add-Type -IgnoreWarnings -TypeDefinition @'
using System;
using System.Security.Cryptography;
// AES-ECB (Gree v1) e AES-GCM (Gree v2). O .NET Framework do PowerShell 5.1 não tem AES-GCM,
// então ele é montado com AES-CTR + GHASH (conferido com os vetores de teste do NIST).
public static class GreeCrypto {
  static byte[] Ecb(byte[] key, byte[] data, bool enc) {
    using (var a = Aes.Create()) {
      a.Mode = CipherMode.ECB; a.Padding = PaddingMode.None; a.Key = key;
      using (var t = enc ? a.CreateEncryptor() : a.CreateDecryptor()) return t.TransformFinalBlock(data, 0, data.Length);
    }
  }
  public static byte[] EcbEncrypt(byte[] key, byte[] plain) {
    int n = 16 - plain.Length % 16;
    var p = new byte[plain.Length + n];
    Buffer.BlockCopy(plain, 0, p, 0, plain.Length);
    for (int i = plain.Length; i < p.Length; i++) p[i] = (byte)n;
    return Ecb(key, p, true);
  }
  public static byte[] EcbDecrypt(byte[] key, byte[] c) { return Ecb(key, c, false); }
  static void Inc32(byte[] c) { for (int i = 15; i >= 12; i--) { if (++c[i] != 0) break; } }
  static byte[] Ctr(byte[] key, byte[] nonce, byte[] data) {
    var ctr = new byte[16]; Buffer.BlockCopy(nonce, 0, ctr, 0, 12); ctr[15] = 1;
    var o = new byte[data.Length];
    for (int i = 0; i < data.Length; i += 16) {
      Inc32(ctr);
      var ks = Ecb(key, ctr, true);
      for (int j = 0; j < 16 && i + j < data.Length; j++) o[i + j] = (byte)(data[i + j] ^ ks[j]);
    }
    return o;
  }
  static byte[] Mul(byte[] X, byte[] Y) {
    var Z = new byte[16]; var V = (byte[])Y.Clone();
    for (int i = 0; i < 128; i++) {
      if (((X[i >> 3] >> (7 - (i & 7))) & 1) == 1) for (int j = 0; j < 16; j++) Z[j] ^= V[j];
      bool lsb = (V[15] & 1) == 1;
      for (int j = 15; j > 0; j--) V[j] = (byte)((V[j] >> 1) | ((V[j - 1] & 1) << 7));
      V[0] >>= 1;
      if (lsb) V[0] ^= 0xE1;
    }
    return Z;
  }
  static byte[] Absorb(byte[] Y, byte[] H, byte[] D) {
    for (int i = 0; i < D.Length; i += 16) {
      for (int j = 0; j < 16 && i + j < D.Length; j++) Y[j] ^= D[i + j];
      Y = Mul(Y, H);
    }
    return Y;
  }
  static byte[] Ghash(byte[] H, byte[] A, byte[] C) {
    var Y = Absorb(new byte[16], H, A);
    Y = Absorb(Y, H, C);
    ulong a = (ulong)A.Length * 8, c = (ulong)C.Length * 8;
    for (int i = 0; i < 8; i++) { Y[7 - i] ^= (byte)(a >> (8 * i)); Y[15 - i] ^= (byte)(c >> (8 * i)); }
    return Mul(Y, H);
  }
  public static byte[][] GcmEncrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plain) {
    var c = Ctr(key, nonce, plain);
    var S = Ghash(Ecb(key, new byte[16], true), aad, c);
    var j0 = new byte[16]; Buffer.BlockCopy(nonce, 0, j0, 0, 12); j0[15] = 1;
    var ek = Ecb(key, j0, true);
    var tag = new byte[16];
    for (int i = 0; i < 16; i++) tag[i] = (byte)(ek[i] ^ S[i]);
    return new byte[][] { c, tag };
  }
  public static byte[] GcmDecrypt(byte[] key, byte[] nonce, byte[] c) { return Ctr(key, nonce, c); }
}
'@

$GreeKeyV1 = 'a3K8Bx%2r8Y7#xDh'      # chave genérica do protocolo v1 (pública, igual em todo aparelho)
$GreeKeyV2 = '{yxAHAY_Lm6pbC/<'      # chave genérica do protocolo v2 (firmware mais novo)
$GreeNonce = [byte[]](0x54, 0x40, 0x78, 0x44, 0x49, 0x67, 0x5a, 0x51, 0x6c, 0x5e, 0x63, 0x13)
$GreeAad   = $Utf8.GetBytes('qualcomm-test')
$GreeEvery = 10     # o Gree é local, sem cota: lê o estado a cada 10 s
# WdSpd: 0 = auto, 1-5; SwhSlp: modo sono; Tur: turbo; SwUpDn: direção vertical (0 parado, 1 oscilar, 2-6 posições); Blo: X-Fan (seca a serpentina ao desligar)
# Lig: luz do painel do ar; SvSt: economia de energia; Buzzer_ON_OFF: bipe (1 = silencioso)
$GreeCols  = @('Pow', 'Mod', 'SetTem', 'TemUn', 'TemSen', 'WdSpd', 'SwhSlp', 'Tur', 'SwUpDn', 'Blo', 'Lig', 'SvSt', 'Buzzer_ON_OFF')
$GreeModes = @{ 0 = 'auto'; 1 = 'cool'; 2 = 'dry'; 3 = 'fan'; 4 = 'heat' }
$GreeModeN = @{ auto = 0; cool = 1; dry = 2; fan = 3; heat = 4 }
$Gree = @{ devs = @{}; last = 0; lastScan = 0; error = $null }

if ($Cfg.gree -and $Cfg.gree.devices) {
  foreach ($x in @($Cfg.gree.devices)) {
    $Gree.devs[[string]$x.mac] = @{ mac = [string]$x.mac; ip = [string]$x.ip; name = [string]$x.name; ver = [string]$x.ver; v = [int]$x.v
                                   key = (Unprotect ([string]$x.keyEnc)); status = $null; online = $false; fails = 0; polled = 0; error = $null }
  }
}
function Gree-SaveCfg {
  $Cfg.gree = @{ enabled = $true; devices = @($Gree.devs.Values | ForEach-Object { @{ mac = $_.mac; ip = $_.ip; name = $_.name; ver = $_.ver; v = $_.v; keyEnc = (Protect $_.key) } }) }
  Save-Cfg
}
function Gree-Enc([string]$json, [string]$key, [int]$v) {
  $b = $Utf8.GetBytes($json); $k = $Utf8.GetBytes($key)
  if ($v -eq 2) { $r = [GreeCrypto]::GcmEncrypt($k, $GreeNonce, $GreeAad, $b); @{ pack = [Convert]::ToBase64String($r[0]); tag = [Convert]::ToBase64String($r[1]) } }
  else { @{ pack = [Convert]::ToBase64String([GreeCrypto]::EcbEncrypt($k, $b)); tag = $null } }
}
function Gree-Dec([string]$pack, [string]$key, [int]$v) {
  $c = [Convert]::FromBase64String($pack); $k = $Utf8.GetBytes($key)
  [byte[]]$p = if ($v -eq 2) { [GreeCrypto]::GcmDecrypt($k, $GreeNonce, $c) } else { [GreeCrypto]::EcbDecrypt($k, $c) }
  $s = $Utf8.GetString($p); $i = $s.LastIndexOf('}')
  if ($i -lt 0) { throw 'Pacote ilegível.' }
  $s.Substring(0, $i + 1) | ConvertFrom-Json
}
function Gree-Udp([string]$ip, $obj, [int]$timeout = 2500) {
  $u = New-Object Net.Sockets.UdpClient(0)
  try {
    $u.Client.ReceiveTimeout = $timeout
    $b = $Utf8.GetBytes((ConvertTo-Json -InputObject $obj -Depth 5 -Compress))
    [void]$u.Send($b, $b.Length, $ip, 7000)
    $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
    $Utf8.GetString($u.Receive([ref]$ep)) | ConvertFrom-Json
  } finally { $u.Close() }
}
function Gree-Packet($d, $inner, [string]$key, [int]$v, [int]$i = 0, [int]$timeout = 2500) {
  $e = Gree-Enc (ConvertTo-Json -InputObject $inner -Depth 5 -Compress) $key $v
  $pkt = [ordered]@{ cid = 'app'; i = $i; t = 'pack'; uid = 0; tcid = $d.mac; pack = $e.pack }
  if ($e.tag) { $pkt.tag = $e.tag }
  $r = Gree-Udp $d.ip $pkt $timeout
  Gree-Dec $r.pack $key $v
}
function Gree-Broadcasts {
  $l = New-Object System.Collections.ArrayList; [void]$l.Add('255.255.255.255')
  foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($ni.OperationalStatus -ne 'Up') { continue }
    foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
      if ($ua.Address.AddressFamily -ne 'InterNetwork' -or -not $ua.IPv4Mask) { continue }
      $a = $ua.Address.GetAddressBytes(); $m = $ua.IPv4Mask.GetAddressBytes()
      if ($a[0] -eq 127 -or $m[0] -eq 0) { continue }
      $bc = [byte[]](0..3 | ForEach-Object { $a[$_] -bor (255 -bxor $m[$_]) })
      [void]$l.Add(([Net.IPAddress]::new($bc)).ToString())
    }
  }
  $l | Select-Object -Unique
}
function Gree-ReadScan($raw, [string]$ip) {
  $j = $raw | ConvertFrom-Json
  foreach ($try in @(@(1, $GreeKeyV1), @(2, $GreeKeyV2))) {
    try { $info = Gree-Dec $j.pack $try[1] $try[0]; if ($info.mac) { return @{ mac = [string]$info.mac; ip = $ip; name = [string]$info.name; ver = [string]$info.ver; v = $try[0] } } } catch { }
  }
  $null
}
function Gree-Scan([string]$only = '') {
  $u = New-Object Net.Sockets.UdpClient(0)
  $found = @{}
  try {
    $u.EnableBroadcast = $true; $u.Client.ReceiveTimeout = 400
    $msg = $Utf8.GetBytes('{"t":"scan"}')
    $targets = if ($only) { @($only) } else { Gree-Broadcasts }
    foreach ($t in $targets) { try { [void]$u.Send($msg, $msg.Length, $t, 7000) } catch { } }
    $end = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $end) {
      try {
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $info = Gree-ReadScan ($Utf8.GetString($u.Receive([ref]$ep))) $ep.Address.ToString()
        if ($info) { $found[$info.mac] = $info }
      } catch { }
    }
  } finally { $u.Close() }
  $found
}
function Gree-Bind($d) {
  foreach ($v in @($d.v, (3 - $d.v))) {   # tenta primeiro a versão que respondeu à busca
    $key = if ($v -eq 2) { $GreeKeyV2 } else { $GreeKeyV1 }
    try {
      $p = Gree-Packet $d ([ordered]@{ mac = $d.mac; t = 'bind'; uid = 0 }) $key $v 1
      if ($p.t -eq 'bindok' -and $p.key) { $d.key = [string]$p.key; $d.v = $v; $d.error = $null; return }
    } catch { }
  }
  $d.error = 'O aparelho respondeu à busca mas recusou o pareamento.'
}
function Gree-Status($d) {
  try {
    $p = Gree-Packet $d ([ordered]@{ cols = $GreeCols; mac = $d.mac; t = 'status' }) $d.key $d.v 0 900
    $st = @{}; $cols = @($p.cols); $dat = @($p.dat)
    for ($i = 0; $i -lt $cols.Count; $i++) { $st[[string]$cols[$i]] = $dat[$i] }
    $d.status = $st; $d.online = $true; $d.fails = 0; $d.error = $null
  } catch {
    $d.fails++; if ($d.fails -ge 2) { $d.online = $false }
  }
  $d.polled = NowMs
}
function Gree-Map($d) {
  $s = $d.status
  $o = @{ id = "gree|$($d.mac)|climate"; name = $(if ($d.name) { $d.name } else { "Ar Gree $($d.mac)" }); type = 'climate'; source = 'gree'; vendor = 'Gree'
          online = [bool]$d.online; mode = 'off'; target = 24; current = $null; fan = 0; sleep = $false; turbo = $false; swing = 0; clean = $false }
  if ($s) {
    $o.mode = if ([int]$s['Pow'] -eq 0) { 'off' } else { $m = $GreeModes[[int]$s['Mod']]; if ($m) { $m } else { 'auto' } }
    if ($null -ne $s['SetTem']) { $o.target = [int]$s['SetTem'] }
    if ($null -ne $s['WdSpd']) { $o.fan = [int]$s['WdSpd'] }
    if ($null -ne $s['SwhSlp']) { $o.sleep = [int]$s['SwhSlp'] -eq 1 }
    if ($null -ne $s['Tur']) { $o.turbo = [int]$s['Tur'] -eq 1 }
    if ($null -ne $s['SwUpDn']) { $o.swing = [int]$s['SwUpDn'] }
    if ($null -ne $s['Blo']) { $o.clean = [int]$s['Blo'] -eq 1 }
    if ($null -ne $s['Lig']) { $o.display = [int]$s['Lig'] -eq 1 }
    if ($null -ne $s['SvSt']) { $o.eco = [int]$s['SvSt'] -eq 1 }
    if ($null -ne $s['Buzzer_ON_OFF']) { $o.beep = [int]$s['Buzzer_ON_OFF'] -eq 0 }
    $t = [double]$s['TemSen']
    if ($t -ne 0) {
      $major = 0; if ($d.ver -match '(\d+)') { $major = [int]$Matches[1] }
      $o.current = if ($major -eq 4 -or $t -lt 20) { $t } else { $t - 40 }   # a maioria soma 40 à leitura
    }
  }
  $o
}
function Gree-Devices { foreach ($d in $Gree.devs.Values) { if ($d.key) { Gree-Map $d } } }

# =====================================================================
#  AMPLIFICADOR (LinkPlay: iEast, Arylic, WiiM…) — API HTTP na rede de casa, sem senha
# =====================================================================
# getPlayerStatus.mode → entrada (41 bluetooth, 40/47 auxiliar, 43 óptica, o resto é Wi-Fi/streaming); switchmode aceita os mesmos nomes
$AmpInputs = [ordered]@{ wifi = 'Wi-Fi / streaming'; bluetooth = 'Bluetooth'; 'line-in' = 'Entrada auxiliar'; optical = 'Óptica' }
$AmpSvc = @{ 1 = 'AirPlay'; 2 = 'DLNA'; 31 = 'Spotify'; 32 = 'Tidal'; 36 = 'Qobuz'; 99 = 'Multiroom' }   # mode → serviço que está tocando
$Amp = @{ devs = @{}; radios = [Collections.ArrayList]@(); presets = @(1..9 | ForEach-Object { '' }) }
foreach ($x in @($Cfg.amp.devices)) { if ($x -and $x.uuid) { $Amp.devs[[string]$x.uuid] = @{ uuid = [string]$x.uuid; ip = [string]$x.ip; name = [string]$x.name; online = $false; polled = 0; st = $null; error = $null } } }
foreach ($x in @($Cfg.amp.radios)) { if ($x -and $x.url) { [void]$Amp.radios.Add(@{ name = [string]$x.name; url = [string]$x.url; icon = [string]$x.icon }) } }   # rádios favoritas
$ai = 0; foreach ($x in @($Cfg.amp.presets)) { if ($ai -lt 9) { $Amp.presets[$ai] = [string]$x }; $ai++ }   # nomes dos favoritos 1-9 do app
function Amp-SaveCfg { $Cfg.amp = @{ devices = @($Amp.devs.Values | ForEach-Object { @{ uuid = $_.uuid; ip = $_.ip; name = $_.name } }); radios = @($Amp.radios); presets = @($Amp.presets) }; Save-Cfg }
function Amp-ById([string]$id) { $a = $Amp.devs[$id.Split('|')[1]]; if (-not $a) { throw 'Amplificador não encontrado.' }; $a }
function Amp-Get([string]$ip, [string]$cmd) { (Invoke-WebRequest "http://$ip/httpapi.asp?command=$cmd" -UseBasicParsing -TimeoutSec 5).Content }   # o amplificador às vezes demora a responder
function Amp-Hex([string]$h) {   # título e artista vêm em hexadecimal
  if (-not $h -or $h.Length % 2 -or $h -notmatch '^[0-9A-Fa-f]+$') { return $h }
  $b = New-Object byte[] ($h.Length / 2); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) }
  $s = $Utf8.GetString($b); if ($s -in 'Unknow', 'Unknown') { '' } else { $s }
}
function Amp-Input($m) { switch ([int]$m) { 41 { 'bluetooth' } 40 { 'line-in' } 47 { 'line-in' } 43 { 'optical' } default { 'wifi' } } }
function Amp-Poll {
  $now = NowMs
  foreach ($a in $Amp.devs.Values) {
    if ($now - $a.polled -lt $(if ($a.online) { 5000 } else { 30000 })) { continue }   # fora do ar: tenta a cada 30 s
    $a.polled = $now
    try { $a.st = Amp-Get $a.ip 'getPlayerStatus' | ConvertFrom-Json; $a.online = $true; $a.error = $null; $a.fails = 0 }
    catch { $a.fails = 1 + [int]$a.fails; $a.error = $_.Exception.Message; if ($a.fails -ge 3) { $a.online = $false } }   # só some da tela depois de 3 falhas seguidas
  }
}
function Amp-Devices {
  foreach ($a in $Amp.devs.Values) {
    $o = @{ id = "amp|$($a.uuid)|media"; name = $(if ($a.name) { $a.name } else { 'Amplificador' }); type = 'media'; source = 'amp'; vendor = 'iEast'; online = [bool]$a.online; inputs = $AmpInputs }
    $s = $a.st
    if ($s) { $o.on = [string]$s.status -eq 'play'; $o.volume = [int]$s.vol; $o.muted = [string]$s.mute -eq '1'; $o.input = Amp-Input $s.mode; $o.title = Amp-Hex ([string]$s.Title); $o.artist = Amp-Hex ([string]$s.Artist); $o.service = [string]$AmpSvc[[int]$s.mode]; $o.pos = [int]([double]$s.curpos / 1000) }
    $o
  }
}
function Amp-Apply([string]$uuid, $P) {
  $a = $Amp.devs[$uuid]; if (-not $a) { throw 'Esse amplificador não está mais cadastrado.' }
  if ($P.ContainsKey('input')) { if (-not $AmpInputs.Contains([string]$P.input)) { throw 'Entrada desconhecida.' }; [void](Amp-Get $a.ip "setPlayerCmd:switchmode:$($P.input)") }
  if ($P.ContainsKey('volume')) { [void](Amp-Get $a.ip "setPlayerCmd:vol:$([int](Clamp $P.volume 0 100))") }
  if ($P.ContainsKey('muted')) { [void](Amp-Get $a.ip "setPlayerCmd:mute:$(if ($P.muted) { 1 } else { 0 })") }
  if ($P.ContainsKey('on')) { [void](Amp-Get $a.ip "setPlayerCmd:$(if ($P.on) { 'resume' } else { 'pause' })") }
  $a.polled = 0   # lê de novo no próximo ciclo
}
. (Join-Path $PSScriptRoot 'lar-central-tv.ps1')   # TV LG (webOS)

# ---------- Soundbar JBL Cinema (controle infravermelho "Sala de Cinema" da Tuya) ----------
# O Home Assistant não traz o controle IR da Tuya; cada tecla é uma cena "Toque para executar" do Smart Life
# chamada "JBL <tecla>", que o HA expõe como scene.*. A tecla do Lar Central dispara a cena.
$JblKeys = [ordered]@{ power = '^(ligar|desligar|power|liga)'; volup = '^vol(ume)?\s*\+|^aumentar'; voldown = '^vol(ume)?\s*-|^diminuir'; mute = '^mud[oa]|^mute'
  tv = '^tv\b|^[oó]ptic|^hdmi'; bt = '^bluetooth|^bt\b'; aux = '^aux'; movie = '^filme|^movie|^cinema'; music = '^m[uú]sica'; voice = '^voz|^voice'; bassup = '^grave\s*\+|^bass\s*\+'; bassdown = '^grave\s*-|^bass\s*-' }
function Jbl-Scenes {   # tecla → entidade scene.* do HA
  $o = @{}
  foreach ($k in @($Ha.states.Keys)) {
    if ($k -notlike 'scene.*') { continue }
    $n = ([string]$Ha.states[$k].attributes.friendly_name).Trim()
    if ($n -match '(?i)\bjbl\b') { $rest = (($n -replace '(?i)\bjbl\b', '') -replace '\s+', ' ').Trim() }   # "JBL Ligar", "Ligar Jbl"…
    elseif ($n -match '(?i)^(vol(ume)?\s*[+-]|mud[oa]|mute)$') { $rest = $n }   # cena só com a tecla, sem "JBL" (ex.: "Volume +")
    else { continue }
    foreach ($key in $JblKeys.Keys) { if (-not $o.Contains($key) -and $rest -match "(?i)$($JblKeys[$key])") { $o[$key] = $k } }
  }
  $o
}
function Jbl-Devices { if ($Cfg.ha.url -and $Cfg.ha.tokenEnc) { @{ id = 'jbl|cinema|media'; name = 'JBL Cinema'; type = 'media'; source = 'jbl'; vendor = 'Tuya'; online = $true } } }
function Jbl-Key([string]$key) {
  $e = (Jbl-Scenes)[$key]; if (-not $e) { throw "Falta a cena «JBL $key» no app Smart Life." }
  [void](Ha-Call 'POST' '/api/services/scene/turn_on' @{ entity_id = $e })
}
function Jbl-Apply($P) { if ($P.ContainsKey('on')) { Jbl-Key 'power' } }   # IR não informa estado: ligar e desligar são a mesma tecla
. (Join-Path $PSScriptRoot 'lar-central-spotify.ps1')   # Spotify
function Gree-Discover([string]$only = '') {
  $found = Gree-Scan $only
  foreach ($f in $found.Values) {
    $d = $Gree.devs[$f.mac]
    if ($d) { $d.ip = $f.ip; $d.ver = $f.ver; if (-not $d.name) { $d.name = $f.name } }
    else { $d = @{ mac = $f.mac; ip = $f.ip; name = $f.name; ver = $f.ver; v = $f.v; key = ''; status = $null; online = $false; fails = 0; polled = 0; error = $null }; $Gree.devs[$f.mac] = $d }
    if (-not $d.key) { Gree-Bind $d }
    if ($d.key) { Gree-Status $d }
    # respondeu à busca mas não à leitura: o módulo Wi-Fi pode ter trocado a chave (ex.: depois de ficar sem energia). Pareia de novo.
    if (-not $d.online) { $old = $d.key; $d.key = ''; Gree-Bind $d; if ($d.key) { $d.fails = 0; Gree-Status $d; if (-not $d.online) { Gree-Status $d } } else { $d.key = $old } }
  }
  $Gree.lastScan = NowMs
  $Gree.error = if ($found.Count -eq 0) {
    if ($only) { "Nenhum ar Gree respondeu em $only." } else { 'Nenhum ar Gree respondeu na rede. Confira se o ar está ligado na tomada, conectado ao Wi-Fi pelo app Gree+ e na mesma rede deste PC.' }
  } else { $null }
  Gree-SaveCfg
  $found.Count
}
function Gree-Poll {
  $now = NowMs
  foreach ($d in @($Gree.devs.Values)) {
    if (-not $d.key) { continue }
    $every = if ($d.online) { $GreeEvery } else { 45 }   # aparelho fora do ar: tenta a cada 45 s (espera curta, não trava o servidor)
    if (($now - $d.polled) / 1000 -ge $every) { Gree-Status $d }
  }
  # se algum sumiu (o roteador pode ter trocado o IP), procura de novo a cada 5 min
  if (@($Gree.devs.Values | Where-Object { $_.key -and -not $_.online }).Count -gt 0 -and ($now - $Gree.lastScan) / 1000 -ge 600) { [void](Gree-Discover) }
  $Gree.last = $now
}
function Gree-Apply([string]$mac, $P) {
  $d = $Gree.devs[$mac]; if (-not $d -or -not $d.key) { throw 'Não conheço esse ar Gree. Clique em Procurar na rede.' }
  $opt = New-Object System.Collections.ArrayList; $val = New-Object System.Collections.ArrayList
  if ($P.ContainsKey('mode')) {
    if ($P.mode -eq 'off') { [void]$opt.Add('Pow'); [void]$val.Add(0) }
    else { [void]$opt.Add('Pow'); [void]$val.Add(1); $n = $GreeModeN[[string]$P.mode]; if ($null -ne $n) { [void]$opt.Add('Mod'); [void]$val.Add($n) } }
  }
  if ($P.ContainsKey('target')) { [void]$opt.Add('SetTem'); [void]$val.Add([int][math]::Round([double]$P.target, [MidpointRounding]::AwayFromZero)); [void]$opt.Add('TemUn'); [void]$val.Add(0) }
  if ($P.ContainsKey('fan')) { [void]$opt.Add('WdSpd'); [void]$val.Add([int](Clamp $P.fan 0 5)) }
  if ($P.ContainsKey('sleep')) { $sv = if ($P.sleep) { 1 } else { 0 }; [void]$opt.Add('SwhSlp'); [void]$val.Add($sv); [void]$opt.Add('SlpMod'); [void]$val.Add($sv) }
  if ($P.ContainsKey('turbo')) { [void]$opt.Add('Tur'); [void]$val.Add($(if ($P.turbo) { 1 } else { 0 })) }
  if ($P.ContainsKey('swing')) { [void]$opt.Add('SwUpDn'); [void]$val.Add([int](Clamp $P.swing 0 11)) }
  if ($P.ContainsKey('clean')) { [void]$opt.Add('Blo'); [void]$val.Add($(if ($P.clean) { 1 } else { 0 })) }
  if ($P.ContainsKey('display')) { [void]$opt.Add('Lig'); [void]$val.Add($(if ($P.display) { 1 } else { 0 })) }
  if ($P.ContainsKey('eco')) { [void]$opt.Add('SvSt'); [void]$val.Add($(if ($P.eco) { 1 } else { 0 })) }
  if ($P.ContainsKey('beep')) { [void]$opt.Add('Buzzer_ON_OFF'); [void]$val.Add($(if ($P.beep) { 0 } else { 1 })) }
  if ($opt.Count -eq 0) { throw 'Esse aparelho não aceita essa mudança.' }
  $r = Gree-Packet $d ([ordered]@{ opt = $opt.ToArray(); p = $val.ToArray(); t = 'cmd'; mac = $d.mac }) $d.key $d.v
  if ($r.r -and [int]$r.r -ne 200) { throw "O ar Gree recusou o comando (código $($r.r))." }
  if (-not $d.status) { $d.status = @{} }
  for ($i = 0; $i -lt $opt.Count; $i++) { $d.status[$opt[$i]] = $val[$i] }
  $d.online = $true
}

# =====================================================================
#  CÂMERAS INTELBRAS (câmeras IP, DVR e NVR com a interface HTTP da
#  Dahua): fotos, canais com nome e detecção de movimento. Tudo local.
# =====================================================================
$Cams = @{ devs = @{}; snap = @{}; last = 0; changed = $false }
if ($Cfg.cams -and $Cfg.cams.devices) {
  foreach ($x in @($Cfg.cams.devices)) {
    $chs = New-Object System.Collections.ArrayList
    foreach ($c in @($x.channels)) { if ($c) { [void]$chs.Add(@{ n = [int]$c.n; name = [string]$c.name }) } }
    $Cams.devs[[string]$x.id] = @{ id = [string]$x.id; name = [string]$x.name; ip = [string]$x.ip; port = [int]$x.port; user = [string]$x.user; passEnc = [string]$x.passEnc
                                   model = [string]$x.model; channels = $chs; online = $false; error = $null; motion = @{}; polled = 0; fails = 0 }
  }
}
function Cam-SaveCfg {
  $Cfg.cams = @{ devices = @($Cams.devs.Values | ForEach-Object { @{ id = $_.id; name = $_.name; ip = $_.ip; port = $_.port; user = $_.user; passEnc = $_.passEnc; model = $_.model; channels = @($_.channels) } }) }
  Save-Cfg
}
function Cam-Request($c, [string]$path, [int]$timeout = 4000) {
  # HttpWebRequest responde sozinho ao desafio Digest que as câmeras Intelbras usam
  $req = [Net.HttpWebRequest]::Create("http://$($c.ip):$($c.port)$path")
  $req.Credentials = New-Object Net.NetworkCredential($c.user, (Unprotect $c.passEnc))
  $req.Timeout = $timeout; $req.ReadWriteTimeout = $timeout; $req.KeepAlive = $false
  $res = $req.GetResponse()
  try { $ms = New-Object IO.MemoryStream; $res.GetResponseStream().CopyTo($ms); @{ bytes = $ms.ToArray(); type = [string]$res.ContentType } }
  finally { $res.Close() }
}
function Cam-Text($c, [string]$path, [int]$timeout = 4000) { $Utf8.GetString((Cam-Request $c $path $timeout).bytes) }
function Cam-Error($e) {
  $m = $e.Exception.Message
  if ($e.Exception.InnerException) { $m = $e.Exception.InnerException.Message }
  if ($m -match '401') { return 'Usuário ou senha da câmera incorretos.' }
  if ($m -match 'tempo limite|timed out|timeout') { return 'A câmera não respondeu. Confira o IP e se ela está na mesma rede.' }
  if ($m -match 'recusou|refused|conectar') { return 'Não consegui conectar nesse IP e porta. A porta HTTP costuma ser 80.' }
  $m
}
function Cam-Probe($c) {
  $c.model = ''; $answered = $false; $lastErr = $null
  try { $t = Cam-Text $c '/cgi-bin/magicBox.cgi?action=getDeviceType'; $answered = $true; if ($t -match 'type=(.+)') { $c.model = $Matches[1].Trim() } }
  catch { if ($_.Exception.Message -match '401') { throw }; if ($_.Exception.Message -match '\((4|5)\d\d\)') { $answered = $true } else { $lastErr = $_ } }
  $chs = New-Object System.Collections.ArrayList
  try {
    $t = Cam-Text $c '/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle'; $answered = $true
    foreach ($line in ($t -split "`n")) { if ($line -match 'ChannelTitle\[(\d+)\]\.Name=(.*)') { [void]$chs.Add(@{ n = [int]$Matches[1] + 1; name = $Matches[2].Trim() }) } }
  } catch { if ($_.Exception.Message -match '401') { throw }; if ($_.Exception.Message -match '\((4|5)\d\d\)') { $answered = $true } else { $lastErr = $_ } }
  if (-not $answered) { throw $lastErr }   # ninguém respondeu nesse IP e porta
  if ($chs.Count -eq 0) { [void]$chs.Add(@{ n = 1; name = $c.name }) }   # câmera de um canal só
  $c.channels = $chs; $c.online = $true; $c.error = $null
}
# Vigia das câmeras: roda em paralelo, sem nunca travar o servidor. Lê movimento a cada ~1,5 s,
# canais sem câmera (perda de vídeo) e modo de gravação a cada 30 s, e o HD a cada 10 min.
$CamShared = [hashtable]::Synchronized(@{ list = @(); info = [hashtable]::Synchronized(@{}); stop = $false })
$CamWatcher = {
  param($sh)
  function Get-Text($c, [string]$path, [int]$to) {
    $req = [Net.HttpWebRequest]::Create("http://$($c.ip):$($c.port)$path"); $req.Credentials = New-Object Net.NetworkCredential($c.user, $c.pass)
    $req.Timeout = $to; $req.ReadWriteTimeout = $to; $req.KeepAlive = $false
    $res = $req.GetResponse(); try { (New-Object IO.StreamReader($res.GetResponseStream())).ReadToEnd() } finally { $res.Close() }
  }
  function Idx($c, [string]$code) {
    $set = @{}
    try { $t = Get-Text $c "/cgi-bin/eventManager.cgi?action=getEventIndexes&code=$code" 6000
          foreach ($l in ($t -split "`n")) { if ($l -match 'channels\[\d+\]=(\d+)') { $set[[int]$Matches[1] + 1] = $true } }; @{ ok = $true; set = $set } }
    catch { if ($_.Exception.Message -match '\(400\)') { @{ ok = $true; set = $set } } else { @{ ok = $false; err = $_.Exception.Message } } }   # 400 = nenhum canal nesse evento
  }
  while (-not $sh.stop) {
    foreach ($c in @($sh.list)) {
      if ($sh.stop) { break }
      $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
      $inf = $sh.info[$c.id]
      if (-not $inf) { $inf = [hashtable]::Synchronized(@{ motion = @{}; loss = $null; online = $true; err = $null; t = 0; fails = 0; slowT = 0; storeT = 0; rec = @(); storage = $null }); $sh.info[$c.id] = $inf }
      if (-not $inf.online -and $now - $inf.t -lt 20000) { continue }   # fora do ar: tenta a cada 20 s
      $inf.t = $now
      $m = Idx $c 'VideoMotion'
      if ($m.ok) { $inf.motion = $m.set; $inf.online = $true; $inf.err = $null; $inf.fails = 0 }
      else { $inf.fails++; if ($inf.fails -ge 4) { $inf.online = $false; $inf.err = $m.err }; continue }   # gravador ocupado responde devagar: só desiste depois de 4 tentativas
      if ($now - $inf.slowT -ge 30000) {
        $inf.slowT = $now
        $l = Idx $c 'VideoLoss'; if ($l.ok) { $inf.loss = $l.set }
        try { $t = Get-Text $c '/cgi-bin/configManager.cgi?action=getConfig&name=RecordMode' 4000
              $inf.rec = @($t -split "`n" | ForEach-Object { if ($_ -match 'RecordMode\[\d+\]\.Mode=(\d+)') { [int]$Matches[1] } }) } catch { }
      }
      if ($now - $inf.storeT -ge 600000) {
        $inf.storeT = $now
        try { $t = Get-Text $c '/cgi-bin/storageDevice.cgi?action=getDeviceAllInfo' 6000; $tot = 0.0; $used = 0.0
              foreach ($l in ($t -split "`n")) { if ($l -match '\.TotalBytes=([\d.]+)') { $tot += [double]$Matches[1] } elseif ($l -match '\.UsedBytes=([\d.]+)') { $used += [double]$Matches[1] } }
              if ($tot -gt 0) { $inf.storage = @{ total = $tot; used = $used } } } catch { }
      }
    }
    Start-Sleep -Milliseconds 1200
  }
}
function Cam-Share {   # passa ao vigia a lista atual de câmeras (com a senha já aberta, só em memória)
  $CamShared.list = @($Cams.devs.Values | ForEach-Object { @{ id = $_.id; ip = $_.ip; port = $_.port; user = $_.user; pass = (Unprotect $_.passEnc) } })
  foreach ($k in @($CamShared.info.Keys)) { if (-not $Cams.devs.ContainsKey($k)) { $CamShared.info.Remove($k) } }
}
$CamWatchPs = [powershell]::Create(); [void]$CamWatchPs.AddScript($CamWatcher).AddArgument($CamShared); $CamWatchH = $CamWatchPs.BeginInvoke()
Cam-Share
function Cam-Poll {   # só lê o que o vigia já trouxe: nada aqui espera pela rede
  foreach ($c in @($Cams.devs.Values)) {
    $inf = $CamShared.info[$c.id]; if (-not $inf) { continue }
    if ([bool]$c.online -ne [bool]$inf.online) { $c.online = [bool]$inf.online; $Cams.changed = $true }
    $c.error = if ($inf.online) { $null } elseif ($inf.err -match '401') { 'Usuário ou senha da câmera incorretos.' } else { 'A câmera não respondeu.' }
    foreach ($ch in $c.channels) {
      $m = $c.online -and [bool]$inf.motion[$ch.n]
      if ([bool]$c.motion[$ch.n] -ne $m) { $c.motion[$ch.n] = $m; $Cams.changed = $true; if ($m) { Tg-Motion $c $ch } }
    }
  }
  $Cams.last = NowMs
}
function Cam-Devices {
  foreach ($c in $Cams.devs.Values) {
    foreach ($ch in $c.channels) {
      $nm = if ($c.channels.Count -gt 1 -and $ch.name) { $ch.name } else { $c.name }
      @{ id = "cam|$($c.id)|$($ch.n)|motion"; name = "$nm · Movimento"; type = 'binary'; kind = 'motion'; on = [bool]$c.motion[$ch.n]
         source = 'cam'; vendor = 'Intelbras'; vroom = 'Câmeras'; online = [bool]$c.online }
    }
  }
}
# ---------- vídeo ao vivo: o go2rtc (o mesmo que o Home Assistant usa) converte o RTSP das câmeras em WebRTC ----------
$G2Dir = Join-Path $Data 'go2rtc'
$G2rb = New-Object byte[] 18; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($G2rb); $G2Pass = [Convert]::ToBase64String($G2rb) -replace '[^A-Za-z0-9]', 'x'   # senha nova a cada vez que o Lar Central liga
$env:LAR_G2_BASIC = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("lar:$G2Pass"))
$G2 = @{ exe = $(if ($IsWin) { [IO.Path]::Combine($Root, 'go2rtc', 'go2rtc.exe') } elseif ($env:GO2RTC_BIN) { $env:GO2RTC_BIN } else { [IO.Path]::Combine($G2Dir, 'go2rtc') })
         cfg = [IO.Path]::Combine($G2Dir, 'go2rtc.yaml'); proc = $null; sig = ''; checked = 0; error = $null }
function G2-Name([string]$id, [int]$n, [bool]$hd) { "c_$($id)_$n" + $(if ($hd) { '_hd' } else { '' }) }
function G2-Yaml {
  $q = { param($s) "'" + ([string]$s).Replace("'", "''") + "'" }
  $lines = New-Object System.Collections.ArrayList
  [void]$lines.Add('api:'); [void]$lines.Add("  listen: `"127.0.0.1:$(if ($env:LAR_G2_API) { $env:LAR_G2_API } else { '1984' })`"")   # só este PC fala com ele; os outros passam pelo Lar Central
  [void]$lines.Add('  username: "lar"'); [void]$lines.Add("  password: `"$G2Pass`""); [void]$lines.Add('  local_auth: true')   # outros apps do mesmo servidor não leem as câmeras
  [void]$lines.Add('rtsp:'); [void]$lines.Add('  listen: ""')
  [void]$lines.Add('webrtc:'); [void]$lines.Add("  listen: `":$(if ($env:LAR_G2_WEBRTC) { $env:LAR_G2_WEBRTC } else { '8555' })`"")
  [void]$lines.Add('log:'); [void]$lines.Add('  level: warn')
  [void]$lines.Add('streams:')
  foreach ($c in ($Cams.devs.Values | Sort-Object id)) {
    $cred = [Uri]::EscapeDataString($c.user) + ':' + [Uri]::EscapeDataString((Unprotect $c.passEnc))
    foreach ($ch in $c.channels) {
      foreach ($hd in $false, $true) {
        $url = "rtsp://$cred@$($c.ip):554/cam/realmonitor?channel=$($ch.n)&subtype=$(if ($hd) { 0 } else { 1 })"
        [void]$lines.Add("  $(G2-Name $c.id $ch.n $hd): $(& $q $url)")
      }
    }
  }
  ($lines -join "`n") + "`n"
}
function G2-Stop { if ($G2.proc -and -not $G2.proc.HasExited) { try { $G2.proc.Kill(); $G2.proc.WaitForExit(3000) } catch { } }; $G2.proc = $null }
function G2-Sync([bool]$force = $false) {
  if (-not (Test-Path $G2.exe)) { return }
  if ($Cams.devs.Count -eq 0) { G2-Stop; $G2.sig = ''; return }
  $yaml = G2-Yaml; $sig = Sha256Hex $yaml
  $alive = $G2.proc -and -not $G2.proc.HasExited
  if ($alive -and $sig -eq $G2.sig -and -not $force) { return }
  G2-Stop
  New-Item -ItemType Directory -Force $G2Dir | Out-Null
  [IO.File]::WriteAllText($G2.cfg, $yaml, $Utf8)
  # o arquivo tem as senhas das câmeras: só o usuário atual pode ler
  if ($IsWin) {
    try { $acl = New-Object Security.AccessControl.FileSecurity; $acl.SetAccessRuleProtection($true, $false)
          $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().User, 'FullControl', 'Allow')))
          [IO.File]::SetAccessControl($G2.cfg, $acl) } catch { Write-Host "  Aviso: não consegui proteger $($G2.cfg): $($_.Exception.Message)" -ForegroundColor DarkYellow }
  } else { try { & chmod 600 $G2.cfg } catch { } }
  try {
    $G2.proc = if ($IsWin) { Start-Process -FilePath $G2.exe -ArgumentList '-config', "`"$($G2.cfg)`"" -WorkingDirectory $G2Dir -WindowStyle Hidden -PassThru }
               else { Start-Process -FilePath $G2.exe -ArgumentList '-config', $G2.cfg -WorkingDirectory $G2Dir -PassThru }
    $G2.sig = $sig; $G2.error = $null
  } catch { $G2.error = "Não consegui iniciar o go2rtc: $($_.Exception.Message)" }
}
function G2-Live { [bool]($G2.proc -and -not $G2.proc.HasExited) }
# um go2rtc que ficou aberto de uma execução anterior seguraria a porta: fecha antes de começar
if ($IsWin) { Get-CimInstance Win32_Process -Filter "Name='go2rtc.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $G2.exe } | ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force } catch { } } }
else { Get-Process go2rtc -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch { } } }

# ---------- pedidos demorados (fotos e vídeo) rodam em paralelo, sem travar o servidor ----------
$Pool = [runspacefactory]::CreateRunspacePool(1, 12); $Pool.Open()
$Jobs = New-Object System.Collections.ArrayList
$SnapCache = [hashtable]::Synchronized(@{})
$WorkerReply = @'
  function Reply($ctx, [int]$code, [byte[]]$bytes, [string]$type) {
    $r = $ctx.Response; $r.StatusCode = $code; $r.ContentType = $type; $r.Headers['Cache-Control'] = 'no-store'
    $r.ContentLength64 = $bytes.Length; $r.OutputStream.Write($bytes, 0, $bytes.Length); $r.OutputStream.Close()
  }
  function ReplyJson($ctx, [int]$code, $obj) { Reply $ctx $code ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $obj -Compress))) 'application/json; charset=utf-8' }
'@
# o param() precisa ser a primeira linha do script do ajudante; as funções de resposta vêm logo depois
$SnapWorker = [scriptblock]::Create('param($ctx, $url, $user, $pass, $cache, $key)' + "`n" + $WorkerReply + {
  try {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); $hit = $cache[$key]
    if ($hit -and $now - $hit.t -lt 700) { Reply $ctx 200 $hit.bytes $hit.type; return }   # vários aparelhos olhando a mesma câmera dividem a foto
    $req = [Net.HttpWebRequest]::Create($url); $req.Credentials = New-Object Net.NetworkCredential($user, $pass)
    $req.Timeout = 15000; $req.ReadWriteTimeout = 15000; $req.KeepAlive = $false   # o gravador (DVR) às vezes leva mais de 5 s para montar a foto
    $res = $req.GetResponse(); $ms = New-Object IO.MemoryStream; $res.GetResponseStream().CopyTo($ms); $type = [string]$res.ContentType; $res.Close()
    if ($type -notlike 'image/*') { $type = 'image/jpeg' }
    $bytes = $ms.ToArray(); $cache[$key] = @{ t = $now; bytes = $bytes; type = $type }
    Reply $ctx 200 $bytes $type
  } catch { try { ReplyJson $ctx 502 @{ error = 'Sem imagem neste canal.' } } catch { } }
}.ToString())
$RtcWorker = [scriptblock]::Create('param($ctx, $src, $sdp)' + "`n" + $WorkerReply + {
  try {
    $r = Invoke-WebRequest "http://127.0.0.1:$(if ($env:LAR_G2_API) { $env:LAR_G2_API } else { '1984' })/api/webrtc?src=$src" -Headers @{ Authorization = "Basic $env:LAR_G2_BASIC" } -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($sdp)) -ContentType 'application/sdp' -UseBasicParsing -TimeoutSec 20
    ReplyJson $ctx 200 @{ sdp = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) }
  } catch { try { ReplyJson $ctx 502 @{ error = "A câmera não mandou vídeo: $($_.Exception.Message)" } } catch { } }
}.ToString())
# foto de uma câmera que está no Home Assistant (ex.: câmera Tuya), pela API camera_proxy do HA
$HaSnapWorker = [scriptblock]::Create('param($ctx, $url, $tok, $cache, $key)' + "`n" + $WorkerReply + {
  try {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); $hit = $cache[$key]
    if ($hit -and $now - $hit.t -lt 1500) { Reply $ctx 200 $hit.bytes $hit.type; return }
    $req = [Net.HttpWebRequest]::Create($url); $req.Headers['Authorization'] = "Bearer $tok"
    $req.Timeout = 12000; $req.ReadWriteTimeout = 12000; $req.KeepAlive = $false
    $res = $req.GetResponse(); $ms = New-Object IO.MemoryStream; $res.GetResponseStream().CopyTo($ms); $type = [string]$res.ContentType; $res.Close()
    if ($type -notlike 'image/*') { $type = 'image/jpeg' }
    $bytes = $ms.ToArray(); $cache[$key] = @{ t = $now; bytes = $bytes; type = $type }
    Reply $ctx 200 $bytes $type
  } catch { try { if ($hit) { Reply $ctx 200 $hit.bytes $hit.type } else { ReplyJson $ctx 502 @{ error = 'A câmera não mandou imagem agora.' } } } catch { } }
}.ToString())
# busca de gravações no gravador (pode levar alguns segundos: roda em paralelo)
$RecWorker = [scriptblock]::Create('param($ctx, $ip, $port, $user, $pass, $ch, $day)' + "`n" + $WorkerReply + {
  function Get-T($path) {
    $req = [Net.HttpWebRequest]::Create("http://${ip}:$port$path"); $req.Credentials = New-Object Net.NetworkCredential($user, $pass)
    $req.Timeout = 20000; $req.ReadWriteTimeout = 20000; $req.KeepAlive = $false
    $res = $req.GetResponse(); try { (New-Object IO.StreamReader($res.GetResponseStream())).ReadToEnd() } finally { $res.Close() }
  }
  $id = $null
  try {
    $o = Get-T '/cgi-bin/mediaFileFind.cgi?action=factory.create'
    if ($o -notmatch 'result=(\d+)') { throw 'O gravador não aceitou a busca.' }
    $id = $Matches[1]
    $items = New-Object System.Collections.ArrayList
    $okFind = $true
    $t0 = [Uri]::EscapeDataString("$day 00:00:00"); $t1 = [Uri]::EscapeDataString("$day 23:59:59")
    try { [void](Get-T "/cgi-bin/mediaFileFind.cgi?action=findFile&object=$id&condition.Channel=$ch&condition.StartTime=$t0&condition.EndTime=$t1") }
    catch { if ($_.Exception.Message -match '\(400\)') { $okFind = $false } else { throw } }   # 400 = nada gravado nesse dia
    for ($round = 0; $okFind -and $round -lt 20; $round++) {
      $t = Get-T "/cgi-bin/mediaFileFind.cgi?action=findNextFile&object=$id&count=100"
      $cur = @{}
      foreach ($l in ($t -split "`n")) {
        if ($l -match '^items\[(\d+)\]\.(StartTime|EndTime|Length|Flags\[0\]|FilePath)=(.*)$') {
          $i = [int]$Matches[1]; if (-not $cur.ContainsKey($i)) { $cur[$i] = @{ start = ''; end = ''; size = 0; flag = ''; path = '' } }
          $v = $Matches[3].Trim()
          switch ($Matches[2]) { 'StartTime' { $cur[$i].start = $v } 'EndTime' { $cur[$i].end = $v } 'Length' { $cur[$i].size = [double]$v } 'Flags[0]' { $cur[$i].flag = $v } 'FilePath' { $cur[$i].path = $v } }
        }
      }
      foreach ($k in ($cur.Keys | Sort-Object)) { [void]$items.Add($cur[$k]) }
      if ($t -match 'found=(\d+)' -and [int]$Matches[1] -lt 100) { break }
      if ($cur.Count -eq 0) { break }
    }
    ReplyJson $ctx 200 @{ items = @($items) }
  } catch { try { ReplyJson $ctx 502 @{ error = "Não consegui buscar as gravações: $($_.Exception.Message)" } } catch { } }
  finally { if ($id) { try { [void](Get-T "/cgi-bin/mediaFileFind.cgi?action=close&object=$id"); [void](Get-T "/cgi-bin/mediaFileFind.cgi?action=destroy&object=$id") } catch { } } }
}.ToString())
$Playbacks = New-Object System.Collections.ArrayList   # trechos de gravação abertos no go2rtc (os mais antigos são fechados)
# baixar um arquivo de gravação: o servidor repassa do gravador para o navegador, em pedaços, sem guardar nada
$DlTokens = @{}
$DlWorker = {
  param($ctx, $ip, $port, $user, $pass, $ch, $start, $end, $fname)
  try {
    # o gravador entrega o trecho já em MP4 (abre em qualquer celular ou PC)
    $q = "channel=$ch&startTime=$([Uri]::EscapeDataString($start))&endTime=$([Uri]::EscapeDataString($end))&subtype=0"
    $req = [Net.HttpWebRequest]::Create("http://${ip}:$port/cgi-bin/loadfile.cgi?action=startLoad&$q")
    $req.Credentials = New-Object Net.NetworkCredential($user, $pass); $req.Timeout = 30000; $req.ReadWriteTimeout = 120000; $req.KeepAlive = $false
    $res = $req.GetResponse()
    $out = $ctx.Response; $out.StatusCode = 200; $out.ContentType = 'video/mp4'
    $out.AddHeader('Content-Disposition', "attachment; filename=`"$fname`"")
    if ($res.ContentLength -gt 0) { $out.ContentLength64 = $res.ContentLength } else { $out.SendChunked = $true }
    $res.GetResponseStream().CopyTo($out.OutputStream, 1048576)
    $out.OutputStream.Close(); $res.Close()
  } catch {
    try { $b = [Text.Encoding]::UTF8.GetBytes("Não consegui baixar a gravação: $($_.Exception.Message)"); $ctx.Response.StatusCode = 502; $ctx.Response.ContentType = 'text/plain; charset=utf-8'; $ctx.Response.OutputStream.Write($b, 0, $b.Length); $ctx.Response.OutputStream.Close() } catch { }
  }
}
# ---------- avisos no Telegram (o robô é do próprio usuário; os avisos vão só para a conversa dele) ----------
$TgWorker = {
  param($token, $chat, $text, $ip, $port, $user, $pass, $ch)
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $img = $null
  if ($ip) {   # com câmera: manda a foto do momento junto
    try { $req = [Net.HttpWebRequest]::Create("http://${ip}:$port/cgi-bin/snapshot.cgi?channel=$ch"); $req.Credentials = New-Object Net.NetworkCredential($user, $pass)
          $req.Timeout = 8000; $req.ReadWriteTimeout = 8000; $res = $req.GetResponse(); $ms = New-Object IO.MemoryStream; $res.GetResponseStream().CopyTo($ms); $res.Close(); $img = $ms.ToArray() } catch { }
  }
  try {
    if ($img) {
      $bd = '----larcentral' + [guid]::NewGuid().ToString('N'); $ms = New-Object IO.MemoryStream
      $w = { param($s) $b = [Text.Encoding]::UTF8.GetBytes($s); $ms.Write($b, 0, $b.Length) }
      & $w "--$bd`r`nContent-Disposition: form-data; name=`"chat_id`"`r`n`r`n$chat`r`n"
      & $w "--$bd`r`nContent-Disposition: form-data; name=`"caption`"`r`n`r`n$text`r`n"
      & $w "--$bd`r`nContent-Disposition: form-data; name=`"photo`"; filename=`"camera.jpg`"`r`nContent-Type: image/jpeg`r`n`r`n"
      $ms.Write($img, 0, $img.Length); & $w "`r`n--$bd--`r`n"
      [void](Invoke-WebRequest "https://api.telegram.org/bot$token/sendPhoto" -Method Post -Body $ms.ToArray() -ContentType "multipart/form-data; boundary=$bd" -UseBasicParsing -TimeoutSec 30)
    } else {
      $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{ chat_id = $chat; text = $text } -Compress))
      [void](Invoke-WebRequest "https://api.telegram.org/bot$token/sendMessage" -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 20)
    }
  } catch { }
}
$TgLast = @{}   # último aviso por câmera, para não mandar dezenas seguidas
function Tg-Call([string]$method, $params) {
  $tok = Unprotect $Cfg.telegram.tokenEnc; if (-not $tok) { throw 'Conecte o robô do Telegram primeiro.' }
  $body = $Utf8.GetBytes((ConvertTo-Json -InputObject $params -Compress))
  try { $r = Invoke-RestMethod "https://api.telegram.org/bot$tok/$method" -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 20 }
  catch { if ($_.Exception.Message -match '401|404') { throw 'O Telegram não reconheceu o código do robô. Copie de novo a mensagem do BotFather.' }; throw "O Telegram não respondeu: $($_.Exception.Message)" }
  if (-not $r.ok) { throw "O Telegram recusou: $($r.description)" }
  $r.result
}
function Tg-Ready { [bool]($Cfg.telegram.tokenEnc -and $Cfg.telegram.chatId) }
function Tg-Send([string]$text, $cam = $null, [int]$ch = 0) {
  if (-not (Tg-Ready)) { return $false }
  $a = @((Unprotect $Cfg.telegram.tokenEnc), [string]$Cfg.telegram.chatId, $text)
  if ($cam) { $a += @($cam.ip, $cam.port, $cam.user, (Unprotect $cam.passEnc), $ch) } else { $a += @($null, $null, $null, $null, $null) }
  Start-Worker $TgWorker $a; $true
}
function Tg-Motion($c, $ch) {   # chamado quando uma câmera começa a detectar movimento
  $t = $Cfg.telegram
  if (-not (Tg-Ready) -or -not $t.enabled) { return }
  $key = "$($c.id)|$($ch.n)"
  if ($House.st -and $House.st.camHidden -and $House.st.camHidden.Contains($key)) { return }   # canal oculto não avisa
  if ($t.winEnabled -and -not (In-Window @{ enabled = $true; after = $t.after; before = $t.before })) { return }
  $gap = [math]::Max(1, [int]$t.cooldown) * 60000
  if ((NowMs) - [int64]$TgLast[$key] -lt $gap) { return }
  $TgLast[$key] = NowMs
  $nm = if ($c.channels.Count -gt 1 -and $ch.name) { $ch.name } else { $c.name }
  [void](Tg-Send "🚶 Movimento em $nm às $((Get-Date).ToString('HH:mm')) ($((Get-Date).ToString('dd/MM')))" $c $ch.n)
}
function Start-Worker($script, [object[]]$args2) {
  $ps = [powershell]::Create(); $ps.RunspacePool = $Pool; [void]$ps.AddScript($script)
  foreach ($a in $args2) { [void]$ps.AddArgument($a) }
  [void]$Jobs.Add(@{ ps = $ps; h = $ps.BeginInvoke() })
}
function Reap-Workers { foreach ($j in @($Jobs)) { if ($j.h.IsCompleted) { try { [void]$j.ps.EndInvoke($j.h) } catch { }; $j.ps.Dispose(); $Jobs.Remove($j) } } }

function Cam-Discover {
  $found = @{}
  $mine = @(Local-IPv4)
  # 1) ONVIF WS-Discovery: as câmeras respondem com endereço, nome e modelo
  $probe = '<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:' + [guid]::NewGuid() + '</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>'
  $pb = $Utf8.GetBytes($probe)
  $socks = New-Object System.Collections.ArrayList
  foreach ($ip in $mine) {   # um envio por placa de rede, para achar câmeras em qualquer uma delas
    try { $u = New-Object Net.Sockets.UdpClient((New-Object Net.IPEndPoint([Net.IPAddress]::Parse($ip), 0))); $u.Client.ReceiveTimeout = 200; [void]$u.Send($pb, $pb.Length, '239.255.255.250', 3702); [void]$socks.Add($u) } catch { }
  }
  # 2) enquanto as respostas chegam, testa a porta 37777 (própria dos aparelhos Intelbras/Dahua) na faixa de cada rede
  $tasks = @{}
  foreach ($ip in $mine) {
    $pre = $ip.Substring(0, $ip.LastIndexOf('.') + 1)
    for ($i = 1; $i -le 254; $i++) {
      $t = "$pre$i"; if ($t -in $mine -or $tasks.ContainsKey($t)) { continue }
      $tc = New-Object Net.Sockets.TcpClient
      $tasks[$t] = @{ c = $tc; task = $tc.ConnectAsync($t, 37777) }
    }
  }
  $end = (Get-Date).AddMilliseconds(2500)
  while ((Get-Date) -lt $end) {
    foreach ($u in $socks) {
      try {
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $x = $Utf8.GetString($u.Receive([ref]$ep))
        if ($x -match 'XAddrs>\s*([^<]+)<') {
          $addr = ($Matches[1] -split '\s+' | Where-Object { $_ -match '^http://(\d+\.\d+\.\d+\.\d+)(:(\d+))?' } | Select-Object -First 1)
          if ($addr -and $addr -match '^http://(\d+\.\d+\.\d+\.\d+)(:(\d+))?') {
            $dip = $Matches[1]; $dport = if ($Matches[3]) { [int]$Matches[3] } else { 80 }
            $scopes = if ($x -match 'Scopes>\s*([^<]+)<') { [Uri]::UnescapeDataString($Matches[1]) } else { '' }
            $hw = if ($scopes -match 'onvif://www\.onvif\.org/hardware/(\S+)') { $Matches[1] } else { '' }
            $nm = if ($scopes -match 'onvif://www\.onvif\.org/name/(\S+)') { $Matches[1] } else { '' }
            $found[$dip] = @{ ip = $dip; port = $dport; model = $hw; name = $nm; onvif = $true }
          }
        }
      } catch { }
    }
    if (-not $socks.Count) { Start-Sleep -Milliseconds 100 }
  }
  foreach ($u in $socks) { $u.Close() }
  foreach ($t in $tasks.Keys) {
    $e = $tasks[$t]
    if ($e.task.IsCompleted -and -not $e.task.IsFaulted -and $e.c.Connected -and -not $found.ContainsKey($t)) { $found[$t] = @{ ip = $t; port = 80; model = ''; name = ''; onvif = $false } }
    try { $e.c.Close() } catch { }
  }
  # 3) confirma cada um: os aparelhos Intelbras/Dahua pedem login com "Login to <número de série>"
  $out = New-Object System.Collections.ArrayList
  foreach ($f in $found.Values) {
    $brand = $false; $serial = ''
    try {
      $req = [Net.HttpWebRequest]::Create("http://$($f.ip):$($f.port)/cgi-bin/magicBox.cgi?action=getDeviceType")
      $req.Timeout = 1500; $req.KeepAlive = $false
      $res = $req.GetResponse(); $res.Close(); $brand = $true
    } catch [Net.WebException] {
      $r = $_.Exception.Response
      if ($r) { $wa = [string]$r.Headers['WWW-Authenticate']; if ($wa -match 'Login to ([^"]+)') { $brand = $true; $serial = $Matches[1] } elseif ([int]$r.StatusCode -eq 401) { $brand = $f.onvif } }
    } catch { }
    if (-not $brand) { continue }
    $already = @($Cams.devs.Values | Where-Object { $_.ip -eq $f.ip }).Count -gt 0
    [void]$out.Add(@{ ip = $f.ip; port = $f.port; model = $f.model; name = $f.name; serial = $serial; added = $already })
  }
  @($out | Sort-Object { [version]$_.ip })
}
function Cam-Snapshot([string]$id, [int]$ch) {
  $c = $Cams.devs[$id]; if (-not $c) { throw 'Câmera não encontrada.' }
  $key = "$id|$ch"; $hit = $Cams.snap[$key]; $now = NowMs
  if ($hit -and $now - $hit.t -lt 700) { return $hit }   # vários aparelhos olhando a mesma câmera dividem a foto
  $r = Cam-Request $c "/cgi-bin/snapshot.cgi?channel=$ch" 5000
  $r.t = $now; $Cams.snap[$key] = $r
  $r
}

# =====================================================================
#  UNIFI (rede): presença por celular, internet, aparelhos conectados,
#  bloqueio de internet por aparelho e Wi-Fi de convidados. Fala direto
#  com o console UniFi OS da casa (ex.: Dream Router), sem nuvem.
# =====================================================================
# O console usa certificado próprio: na primeira conexão o Lar Central guarda a impressão digital
# dele e, daí em diante, só aceita esse mesmo certificado (nunca "qualquer um").
Add-Type -IgnoreWarnings -TypeDefinition @'
using System; using System.Net; using System.Net.Security; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public static class UnifiCert {
  public static string Pinned = ""; public static string Seen = "";
  public static bool Check(object s, X509Certificate cert, X509Chain chain, SslPolicyErrors e) {
    if (cert == null) return false;
    string h = BitConverter.ToString(SHA256.Create().ComputeHash(cert.GetRawCertData())).Replace("-", "");
    Seen = h;
    if (e == SslPolicyErrors.None) return true;
    if (string.IsNullOrEmpty(Pinned)) return true;
    return string.Equals(h, Pinned, StringComparison.OrdinalIgnoreCase);
  }
  public static RemoteCertificateValidationCallback Callback = Check;
}
'@
$Uni = @{ classic = $null; siteId = ''; cookies = $null; csrf = ''; logged = $false; last = 0; tried = 0; error = $null; clients = @(); users = @(); usersAt = 0; wlans = @(); wlanAt = 0
          seen = @{}; wanOk = $null; model = ''; name = '' }
$UniHome = 180000   # celular sumido do Wi-Fi há mais de 3 min = fora de casa (evita "piscar" quando o celular economiza bateria)
function Uni-Http([string]$method, [string]$path, $body = $null, [string]$hostName = '') {
  $h = if ($hostName) { $hostName } else { [string]$Cfg.unifi.host }
  [UnifiCert]::Pinned = if ($hostName) { '' } else { [string]$Cfg.unifi.pin }
  $req = [Net.HttpWebRequest]::Create("https://$h$path")
  $req.Method = $method; $req.ServerCertificateValidationCallback = [UnifiCert]::Callback
  $req.KeepAlive = $false; $req.ConnectionGroupName = [guid]::NewGuid().ToString()   # conexão nova: o certificado é conferido toda vez
  $req.Timeout = 7000; $req.ReadWriteTimeout = 7000; $req.Accept = 'application/json'
  if ($Cfg.unifi.keyEnc -and -not $hostName) { $req.Headers['X-API-KEY'] = Unprotect $Cfg.unifi.keyEnc }   # chave de API da conta do usuário
  else {
    if (-not $Uni.cookies) { $Uni.cookies = New-Object Net.CookieContainer }
    $req.CookieContainer = $Uni.cookies
    if ($Uni.csrf) { $req.Headers['X-Csrf-Token'] = $Uni.csrf }
  }
  if ($null -ne $body) {
    $bytes = $Utf8.GetBytes((ConvertTo-Json -InputObject $body -Compress -Depth 6)); $req.ContentType = 'application/json'; $req.ContentLength = $bytes.Length
    $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
  }
  $res = $null
  try { $res = $req.GetResponse() } catch {
    $we = $_.Exception; while ($we -and -not ($we -is [Net.WebException])) { $we = $we.InnerException }
    if ($we -and $we.Response) { $res = $we.Response }
    elseif ($we -and $we.Status -eq 'TrustFailure') { throw 'O certificado do console UniFi mudou desde a primeira conexão. Se você trocou ou reiniciou o equipamento, desconecte e conecte o UniFi de novo.' }
    else { throw 'O console UniFi não respondeu. Confira o endereço e se o PC está na mesma rede.' }
  }
  try {
    $tok = $res.Headers['X-Updated-Csrf-Token']; if (-not $tok) { $tok = $res.Headers['X-Csrf-Token'] }; if ($tok) { $Uni.csrf = $tok }
    @{ code = [int]$res.StatusCode; text = (New-Object IO.StreamReader($res.GetResponseStream())).ReadToEnd() }
  } finally { $res.Close() }
}
function Uni-Login {
  if ($Cfg.unifi.keyEnc) { $Uni.logged = $true; return }   # com chave de API não existe login
  $Uni.cookies = New-Object Net.CookieContainer; $Uni.csrf = ''; $Uni.logged = $false
  $r = Uni-Http 'POST' '/api/auth/login' @{ username = [string]$Cfg.unifi.user; password = (Unprotect $Cfg.unifi.passEnc); rememberMe = $true }
  if ($r.code -in 400, 401, 403) { throw 'Usuário ou senha do UniFi incorretos. Use uma conta local do console (sem verificação em duas etapas).' }
  if ($r.code -eq 429) { throw 'O UniFi bloqueou o login por muitas tentativas. Espere alguns minutos e tente de novo.' }
  if ($r.code -eq 499) { throw 'Essa conta pede verificação em duas etapas (é a conta da nuvem UI.com). Crie no console uma conta LOCAL só para o Lar Central (Admins & Users > marcar "Restringir a acesso local") e use o usuário dela, não o e-mail.' }
  if ($r.code -ge 300) { throw "O UniFi recusou o login (código $($r.code))." }
  $Uni.logged = $true
}
function Uni-Site { if ($Cfg.unifi.site) { [string]$Cfg.unifi.site } else { 'default' } }
function Uni-Api([string]$method, [string]$path, $body = $null) {
  if (-not $Uni.logged) { Uni-Login }
  $r = Uni-Http $method "/proxy/network$path" $body
  if ($r.code -eq 401) { Uni-Login; $r = Uni-Http $method "/proxy/network$path" $body }
  if ($r.code -eq 403) { throw 'A conta do UniFi não tem permissão para isso. Dê a ela a função de administrador do site.' }
  if ($r.code -ge 300) { throw "O UniFi respondeu $($r.code) em $path." }
  ($r.text | ConvertFrom-Json).data
}
# API oficial (chave de API): /proxy/network/integration/v1/...
function Uni-V1([string]$method, [string]$path, $body = $null) {
  $r = Uni-Http $method "/proxy/network/integration$path" $body
  if ($r.code -in 401, 403) { throw 'O UniFi recusou a chave de API. Confira se ela foi copiada inteira e se não expirou (Integrações, no console).' }
  if ($r.code -ge 300) { throw "O UniFi respondeu $($r.code) em $path." }
  if ($r.text) { $r.text | ConvertFrom-Json } else { $null }
}
function Test-Internet {   # o próprio Lar Central confere se há internet (usado quando a chave não dá acesso ao status do UniFi)
  foreach ($t in @(@('1.1.1.1', 443), @('8.8.8.8', 53))) {
    $c = New-Object Net.Sockets.TcpClient
    try { if ($c.ConnectAsync($t[0], $t[1]).Wait(2500) -and $c.Connected) { return $true } } catch { } finally { $c.Close() }
  }
  $false
}
function Uni-SyncV1 {
  $now = NowMs
  if (-not $Uni.siteId) {
    $sites = @((Uni-V1 'GET' '/v1/sites?limit=50').data)
    $site = $sites | Where-Object { $_.internalReference -eq (Uni-Site) } | Select-Object -First 1
    if (-not $site) { $site = $sites | Select-Object -First 1 }
    if (-not $site) { throw 'O UniFi não informou nenhum site.' }
    $Uni.siteId = [string]$site.id
  }
  $list = New-Object System.Collections.ArrayList; $off = 0
  do {
    $pg = Uni-V1 'GET' "/v1/sites/$($Uni.siteId)/clients?offset=$off&limit=200"
    foreach ($x in @($pg.data)) { if ($x -and $x.macAddress) {
      $mac = ([string]$x.macAddress).ToLower(); $Uni.seen[$mac] = $now
      [void]$list.Add(@{ mac = $mac; id = [string]$x.id; name = [string]$(if ($x.name) { $x.name } else { $mac }); ip = [string]$x.ipAddress; wired = ([string]$x.type -eq 'WIRED'); ssid = ''; blocked = $false }) } }
    $off += 200
  } while ($pg -and $pg.totalCount -gt $off -and $off -lt 2000)
  $Uni.clients = $list.ToArray(); $Uni.users = @(); $Uni.wlans = @()
  $Uni.wanOk = Test-Internet
  $Uni.last = $now; $Uni.error = $null
}
function Uni-Sync {
  # com chave de API: tenta primeiro o caminho completo; se o console não aceitar a chave nele, usa a API oficial
  if ($Cfg.unifi.keyEnc -and $Uni.classic -eq $false) { Uni-SyncV1; return }
  if ($Cfg.unifi.keyEnc) {
    try { Uni-SyncClassic; $Uni.classic = $true; return }
    catch { if ($_.Exception.Message -match 'respondeu (401|403|404)|permissão') { $Uni.classic = $false; Uni-SyncV1; return } else { throw } }
  }
  Uni-SyncClassic
}
function Uni-SyncClassic {
  $s = Uni-Site; $now = NowMs
  $sta = @(Uni-Api 'GET' "/api/s/$s/stat/sta")
  $Uni.clients = @(foreach ($x in $sta) { if (-not $x.mac) { continue }
    $Uni.seen[[string]$x.mac] = $now
    @{ mac = [string]$x.mac; name = [string]$(if ($x.name) { $x.name } elseif ($x.hostname) { $x.hostname } else { $x.mac }); ip = [string]$x.ip
       wired = [bool]$x.is_wired; ssid = [string]$x.essid; blocked = [bool]$x.blocked; vendor = [string]$x.oui; hostname = [string]$x.hostname
       signal = $(if ($x.signal) { [int]$x.signal } elseif ($x.rssi) { [int]$x.rssi - 95 } else { $null }); uptime = [int64]$x.uptime
       rx = [double]$x.'rx_bytes-r'; tx = [double]$x.'tx_bytes-r'; network = [string]$x.network; id = [string]$x.user_id } })
  $health = @(Uni-Api 'GET' "/api/s/$s/stat/health")
  $wan = $health | Where-Object { $_.subsystem -eq 'wan' } | Select-Object -First 1
  $www = $health | Where-Object { $_.subsystem -eq 'www' } | Select-Object -First 1
  $Uni.wanOk = if ($www -and $www.status) { $www.status -eq 'ok' } elseif ($wan) { $wan.status -eq 'ok' } else { $null }
  $Uni.wanInfo = @{ isp = [string]$(if ($wan.isp_name) { $wan.isp_name } elseif ($wan.isp_organization) { $wan.isp_organization } else { '' }); ip = [string]$wan.wan_ip
                    latency = $(if ($www.latency) { [int]$www.latency } else { $null }); rx = [double]$wan.'rx_bytes-r'; tx = [double]$wan.'tx_bytes-r'
                    uptime = $(if ($www.uptime) { [int64]$www.uptime } else { $null }) }
  if ($now - [int64]$Uni.devAt -ge 60000) {   # equipamentos UniFi (roteador, pontos de acesso, switches)
    $Uni.devs = @(Uni-Api 'GET' "/api/s/$s/stat/device" | ForEach-Object { @{ name = [string]$(if ($_.name) { $_.name } else { $_.model }); model = [string]$_.model; type = [string]$_.type
      online = ([int]$_.state -eq 1); clients = [int]$_.num_sta; ip = [string]$_.ip; uptime = [int64]$_.uptime; mac = [string]$_.mac; version = [string]$_.version } }); $Uni.devAt = $now }
  if ($now - $Uni.usersAt -ge 120000) { $Uni.users = @(Uni-Api 'GET' "/api/s/$s/rest/user"); $Uni.usersAt = $now }   # aparelhos conhecidos, mesmo os fora de casa
  if ($now - $Uni.wlanAt -ge 300000) { $Uni.wlans = @(Uni-Api 'GET' "/api/s/$s/rest/wlanconf"); $Uni.wlanAt = $now }
  $Uni.last = $now; $Uni.error = $null
}
function Uni-LastSeen([string]$mac) {
  $t = [int64]$Uni.seen[$mac]
  $u = $Uni.users | Where-Object { $_.mac -eq $mac } | Select-Object -First 1
  if ($u -and $u.last_seen) { $t = [math]::Max($t, [int64]$u.last_seen * 1000) }
  $t
}
function Uni-Blocked([string]$mac) {
  $c = $Uni.clients | Where-Object { $_.mac -eq $mac } | Select-Object -First 1; if ($c) { return [bool]$c.blocked }
  $u = $Uni.users | Where-Object { $_.mac -eq $mac } | Select-Object -First 1; [bool]($u -and $u.blocked)
}
function Uni-Devices {
  if (-not $Uni.last -or -not $Cfg.unifi.host) { return }
  $base = @{ source = 'unifi'; vendor = 'UniFi'; online = $true }
  $now = NowMs
  foreach ($t in @($Cfg.unifi.track)) { if (-not $t -or -not $t.mac) { continue }
    $mac = [string]$t.mac; $nm = [string]$t.name
    @{ id = "unifi|$mac|presence"; name = $nm; type = 'binary'; kind = 'presence'; on = ($now - (Uni-LastSeen $mac)) -lt $UniHome; vroom = 'Pessoas' } + $base
    if ($Uni.classic -ne $false) {   # bloquear só existe no caminho completo (usuário/senha, ou chave aceita nele)
      @{ id = "unifi|$mac|net"; name = "Internet · $nm"; type = 'switch'; on = -not (Uni-Blocked $mac); watts = 0; measured = $false; vroom = 'Rede' } + $base }
  }
  if ($null -ne $Uni.wanOk) { @{ id = 'unifi|wan|internet'; name = 'Internet'; type = 'binary'; kind = 'net'; on = [bool]$Uni.wanOk; vroom = 'Rede' } + $base }
  @{ id = 'unifi|site|clients'; name = 'Aparelhos na rede'; type = 'sensor'; kind = 'count'; unit = ''; value = @($Uni.clients).Count; vroom = 'Rede' } + $base
  foreach ($w in @($Uni.wlans)) { if ($w -and $w.is_guest) {   # só Wi-Fi de convidados: desligar a rede principal derrubaria a casa toda
    @{ id = "unifi|wlan|$($w._id)"; name = "Wi-Fi $($w.name)"; type = 'switch'; on = [bool]$w.enabled; watts = 0; measured = $false; vroom = 'Rede' } + $base } }
}
function Uni-Apply([string]$a, [string]$b2, $P) {
  if (-not $P.ContainsKey('on')) { throw 'Esse item só liga e desliga.' }
  if ($Uni.classic -eq $false) { throw 'Com a chave de API, o seu UniFi não deixa bloquear aparelhos por aqui.' }
  $s = Uni-Site
  if ($a -eq 'wlan') {
    [void](Uni-Api 'PUT' "/api/s/$s/rest/wlanconf/$b2" @{ enabled = [bool]$P.on })
    foreach ($w in $Uni.wlans) { if ($w._id -eq $b2) { $w.enabled = [bool]$P.on } }
  } elseif ($b2 -eq 'net') {
    [void](Uni-Api 'POST' "/api/s/$s/cmd/stamgr" @{ cmd = $(if ($P.on) { 'unblock-sta' } else { 'block-sta' }); mac = $a })
    foreach ($c in $Uni.clients) { if ($c.mac -eq $a) { $c.blocked = -not $P.on } }
    foreach ($u in $Uni.users) { if ($u.mac -eq $a) { $u | Add-Member -NotePropertyName blocked -NotePropertyValue (-not $P.on) -Force } }
  } else { throw 'Esse item do UniFi não aceita comandos.' }
}
function Try-UniSync {
  $Uni.tried = NowMs
  try { Uni-Sync } catch { $Uni.error = $_.Exception.Message; $Uni.tried = (NowMs) + 40000; Write-Host "  UniFi: $($Uni.error)" -ForegroundColor Yellow }   # erro: espera 1 min
}

# =====================================================================
#  A CASA: estado, motor de automações e simulação. Tudo roda aqui no
#  servidor, então funciona com qualquer navegador (ou nenhum) aberto.
# =====================================================================
$StatePath = Join-Path $Data 'lar-central.state.json'
$House = @{ st = $null; rev = 0; dirty = $false; saved = 0; json = ''; jsonRev = -1 }
$Eng = @{ depth = 0; lastHM = (Get-Date).ToString('HH:mm'); lastTick = 0; lastSync = 0; rulesSeen = -1 }

function To-HT($o) {  # JSON lido -> hashtables e listas que dá para alterar
  if ($null -eq $o) { return $null }
  if ($o -is [System.Management.Automation.PSCustomObject]) { $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = To-HT $p.Value }; return $h }
  if ($o -is [hashtable]) { $h = @{}; foreach ($k in $o.Keys) { $h[$k] = To-HT $o[$k] }; return $h }
  if ($o -is [Array] -or $o -is [System.Collections.ArrayList]) { $l = New-Object System.Collections.ArrayList; foreach ($x in $o) { [void]$l.Add((To-HT $x)) }; return , $l }
  return $o
}
function New-List { , (New-Object System.Collections.ArrayList) }
function Normalize-State($s) {
  if (-not $s) { $s = @{} }
  foreach ($k in 'rooms', 'devices', 'scenes', 'automations', 'log', 'samples', 'camHidden', 'removed') { if (-not ($s[$k] -is [System.Collections.ArrayList])) { $s[$k] = New-List } }
  if (-not ($s.energy -is [hashtable])) { $s.energy = @{ day = ''; wh = 0.0 } }
  if (-not ($s.cloud -is [hashtable])) { $s.cloud = @{ scenes = @(); automations = @() } }
  foreach ($d in $s.devices) { $d.Remove('pending') }
  $s
}
function Mark-Changed { $House.rev++; $House.dirty = $true }
function State-Json {
  if ($House.jsonRev -ne $House.rev) { $House.json = ConvertTo-Json -InputObject $House.st -Depth 12 -Compress; $House.jsonRev = $House.rev }
  $House.json
}
$StateBackups = Join-Path $Data 'backup'
function Save-State {   # grava a casa de um jeito que aguenta falta de luz: escreve e força o disco, guarda a versão anterior e uma cópia por dia
  if (-not $House.st) { return }
  $tmp = "$StatePath.tmp"
  $bytes = $Utf8.GetBytes((State-Json))
  $fs = [IO.File]::Create($tmp); try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Close() }
  if (Test-Path $StatePath) { Copy-Item -LiteralPath $StatePath -Destination "$StatePath.bak" -Force }
  Move-Item -LiteralPath $tmp -Destination $StatePath -Force
  $House.dirty = $false; $House.saved = NowMs
  try {
    if (-not (Test-Path $StateBackups)) { [void](New-Item -ItemType Directory -Path $StateBackups) }
    $snap = Join-Path $StateBackups "casa-$((Get-Date).ToString('yyyy-MM-dd')).json"
    if (-not (Test-Path $snap)) {
      Copy-Item -LiteralPath $StatePath -Destination $snap -Force
      Get-ChildItem $StateBackups -Filter 'casa-*.json' | Sort-Object Name -Descending | Select-Object -Skip 14 | Remove-Item -Force   # guarda 14 dias
    }
  } catch { }
}
# lê a casa; se o arquivo estiver estragado (ex.: faltou luz na hora de gravar), usa a versão anterior ou a cópia do dia
$stateTry = @($StatePath, "$StatePath.bak") + @(if (Test-Path $StateBackups) { Get-ChildItem $StateBackups -Filter 'casa-*.json' | Sort-Object Name -Descending | ForEach-Object { $_.FullName } })
foreach ($f in $stateTry) {
  if ($House.st -or -not (Test-Path $f)) { continue }
  try {
    $txt = [IO.File]::ReadAllText($f); if (-not $txt.Trim()) { throw 'arquivo vazio' }
    $House.st = Normalize-State (To-HT ($txt | ConvertFrom-Json)); $House.rev = 1
    if ($f -ne $StatePath) { Write-Host "  Casa recuperada da cópia $f" -ForegroundColor Yellow; $House.dirty = $true }
  } catch {
    Write-Warning "Não consegui ler ${f}: $($_.Exception.Message)"
    if ($f -eq $StatePath) { try { Copy-Item -LiteralPath $f -Destination "$f.estragado-$((Get-Date).ToString('yyyyMMdd-HHmmss'))" -Force } catch { } }   # guarda o estragado para análise
  }
}

$ModeLabel = @{ off = 'Desligado'; cool = 'Resfriar'; heat = 'Aquecer'; auto = 'Automático'; dry = 'Desumidificar'; fan = 'Ventilar' }
$PtBR = [Globalization.CultureInfo]::GetCultureInfo('pt-BR')
$FanLabel = @('Auto', 'Mínima', 'Baixa', 'Média', 'Alta', 'Máxima')
function NowHM { (Get-Date).ToString('HH:mm') }
function Fmt1($v) { if ($null -eq $v -or "$v" -eq '') { '—' } else { ([double]$v).ToString('0.0', $PtBR) } }
# tudo em double: com inteiros o PowerShell escolhe Math.Max(int,int) e perde o meio grau
function Clamp($v, $a, $b) { [math]::Min([double]$b, [math]::Max([double]$a, [double]$v)) }
function Jit($a) { ((Get-Random -Maximum 1.0) - 0.5) * $a }
function DevById($id) { foreach ($d in $House.st.devices) { if ($d.id -eq $id) { return $d } }; $null }
function Find-Auto($id) { foreach ($a in $House.st.automations) { if ($a.id -eq $id) { return $a } }; throw 'Automação não encontrada.' }
function IsActive($d) {
  switch ([string]$d.type) {
    'lock' { [bool]$d.locked } 'cover' { [double]$d.position -gt 0 } 'climate' { $d.mode -ne 'off' } 'sensor' { $false }
    default { [bool]$d.on }
  }
}
function NumVal($d) {
  switch ([string]$d.type) {
    'sensor' { $d.value } 'climate' { $d.current } 'light' { $d.brightness } 'cover' { $d.position } 'media' { $d.volume } default { $null }
  }
}
function StateText($d) {
  switch ([string]$d.type) {
    'light'   { if ($d.on) { "Acesa · $($d.brightness)%" } else { 'Apagada' } }
    'media'   { if ($d.on) { "Ligada · volume $($d.volume)" } else { 'Desligada' } }
    'cover'   { if ([double]$d.position -eq 0) { 'Fechada' } elseif ([double]$d.position -eq 100) { 'Aberta' } else { "$($d.position)% aberta" } }
    'lock'    { if ($d.locked) { 'Trancada' } else { 'Destrancada' } }
    'climate' {
      $extra = ''
      if ($d.mode -ne 'off') { if ($null -ne $d.fan) { $extra += " · ventilação $($FanLabel[[int]$d.fan])" }; if ($d.turbo) { $extra += ' · turbo' }; if ($d.sleep) { $extra += ' · modo sono' } }
      if ($d.mode -eq 'off') { "Desligado · $(Fmt1 $d.current) °C" }
      elseif ($d.mode -in 'fan', 'dry') { "$($ModeLabel[[string]$d.mode])$extra · $(Fmt1 $d.current) °C" }
      else { "$($ModeLabel[[string]$d.mode]) até $(Fmt1 $d.target) °C$extra · $(Fmt1 $d.current) °C" }
    }
    'sensor'  { if ($d.kind -eq 'count') { "$($d.value) aparelhos" } elseif ($d.kind -eq 'humidity') { "$([math]::Round([double]$d.value)) $($d.unit)" } else { "$(Fmt1 $d.value) $($d.unit)" } }
    'binary'  {
      if ($d.kind -eq 'presence') { if ($d.on) { 'Em casa' } else { 'Fora de casa' } }
      elseif ($d.kind -eq 'net') { if ($d.on) { 'Online' } else { 'Sem internet' } }
      elseif ($d.kind -eq 'motion') { if ($d.on) { 'Movimento detectado' } else { 'Sem movimento' } }
      elseif ($d.kind -eq 'alarm') { if ($d.on) { 'Alerta!' } else { 'Normal' } }
      else { if ($d.on) { 'Aberta' } else { 'Fechada' } }
    }
    default   { if ($d.on) { "Ligado · $($d.watts) W" } else { 'Desligado' } }
  }
}
function Log-Event([string]$msg, [string]$kind = 'user', $by = $null) {
  $e = @{ t = (NowMs); msg = $msg; kind = $kind }; if ($by) { $e.by = [string]$by }
  $House.st.log.Insert(0, $e)
  while ($House.st.log.Count -gt 300) { $House.st.log.RemoveAt($House.st.log.Count - 1) }
  Mark-Changed
}
$Holds = @{}   # comando recém-enviado: a nuvem leva alguns segundos para confirmar
$PushKeys = 'on', 'brightness', 'kelvin', 'color', 'cmode', 'position', 'mode', 'target', 'fan', 'sleep', 'turbo', 'swing', 'clean', 'display', 'eco', 'beep', 'volume', 'muted', 'input', 'app'
function Push-Remote($d, $patch, $before) {
  $P = @{}; foreach ($k in $PushKeys) { if ($patch.ContainsKey($k)) { $P[$k] = $patch[$k] } }
  if ($P.Count -eq 0) { return $false }
  $parts = ([string]$d.id).Split('|')
  try {
    if ($parts[0] -eq 'tuya') { Tuya-Apply $parts[1] $parts[2] $P }
    elseif ($parts[0] -eq 'ewelink') { Ew-Apply $parts[1] $parts[2] $P }
    elseif ($parts[0] -eq 'gree') { Gree-Apply $parts[1] $P }
    elseif ($parts[0] -eq 'unifi') { Uni-Apply $parts[1] $parts[2] $P }
    elseif ($parts[0] -eq 'ha') { Ha-Apply $parts[1] $P }
    elseif ($parts[0] -eq 'amp') { Amp-Apply $parts[1] $P }
    elseif ($parts[0] -eq 'tv') { Tv-Apply $parts[1] $P }
    elseif ($parts[0] -eq 'jbl') { Jbl-Apply $P }
    elseif ($parts[0] -eq 'spotify') { Sp-Apply $P }
  } catch {
    foreach ($k in $P.Keys) { $d[$k] = $before[$k] }   # o aparelho não aceitou: volta ao estado anterior
    Log-Event "Não consegui enviar o comando para $($d.name): $($_.Exception.Message)" 'system'
    return $false
  }
  $true
}
function Set-DevState($d, [hashtable]$patch, $src, [bool]$quiet = $false) {
  if (-not $d) { return }
  $before = $d.Clone(); $changed = $false
  foreach ($k in @($patch.Keys)) { if ($d[$k] -ne $patch[$k]) { $changed = $true }; $d[$k] = $patch[$k] }
  if (-not $changed) { return }
  if ($patch.ContainsKey('mode') -and $patch.mode -ne 'off') { $d.lastMode = $patch.mode }   # para religar no último modo
  if ($d.source -and $src.kind -ne 'device') {
    if (Push-Remote $d $patch $before) { $h = @{ until = (NowMs) + 12000; keys = @{} }; foreach ($k in $patch.Keys) { $h.keys[$k] = $patch[$k] }; $Holds[[string]$d.id] = $h }
  }
  if (-not $quiet) { Log-Event "$($d.name) ($($d.room)): $(StateText $d)" $src.kind $src.by }
  Check-Triggers $d $before
  Mark-Changed
}
function Run-Command($d, [string]$cmd, $value, $src) {
  if (-not $d) { return }
  $v = 0.0; if ($null -ne $value -and "$value" -ne '') { $v = [double]$value }
  $p = @{}
  $flip = { param($cur) if ($cmd -eq 'on') { $true } elseif ($cmd -eq 'off') { $false } else { -not $cur } }
  switch ([string]$d.type) {
    'light' {
      if ($cmd -eq 'set') { $b = [int](Clamp ([math]::Round($v)) 0 100); if ($b -gt 0) { $p.brightness = $b; $p.on = $true } else { $p.on = $false } }
      elseif ($cmd -in 'on', 'off', 'toggle') { $p.on = & $flip $d.on }
      if ($p.on -and [double]$d.brightness -eq 0 -and -not $p.ContainsKey('brightness')) { $p.brightness = 50 }
    }
    'media' { if ($cmd -eq 'set') { $p.volume = [int](Clamp ([math]::Round($v)) 0 100); if ($d.source -notin 'amp', 'tv', 'spotify') { $p.on = $true } } else { $p.on = & $flip $d.on } }
    'cover' { $p.position = if ($cmd -eq 'open') { 100 } elseif ($cmd -eq 'close') { 0 } elseif ($cmd -eq 'toggle') { if ([double]$d.position -gt 0) { 0 } else { 100 } } else { [int](Clamp ([math]::Round($v)) 0 100) } }
    'lock' { $p.locked = if ($cmd -eq 'lock') { $true } elseif ($cmd -eq 'unlock') { $false } else { -not $d.locked } }
    'climate' {
      if ($cmd -eq 'set') { $p.target = Clamp ([math]::Round($v * 2) / 2) 16 30 }
      elseif ($cmd -eq 'toggle') { $p.mode = if ($d.mode -eq 'off') { 'auto' } else { 'off' } }
      elseif ($cmd -eq 'on') { $p.mode = 'auto' }
      else { $p.mode = $cmd }
    }
    'sensor' { if ($cmd -eq 'set') { $p.value = $v } }
    default { $p.on = & $flip $d.on }   # tomadas, interruptores e sensores binários simulados
  }
  if ($d.type -eq 'binary' -and $d.kind -eq 'motion' -and $p.on) { $d.until = (NowMs) + 15000 }
  Set-DevState $d $p $src
}
function In-Window($c) {
  if (-not $c -or -not $c.enabled) { return $true }
  $n = NowHM
  if ($c.after -le $c.before) { $n -ge $c.after -and $n -le $c.before } else { $n -ge $c.after -or $n -le $c.before }
}
function Run-Automation($a, [bool]$force = $false) {
  if (-not $force -and -not (In-Window $a.cond)) { Log-Event "«$($a.name)» disparou, mas ficou fora do horário ($($a.cond.after)–$($a.cond.before))" 'auto' $a.name; return }
  $a.last = NowMs
  $src = @{ kind = 'auto'; by = $a.name }
  $Eng.depth++
  try {
    foreach ($x in @($a.actions)) {
      $t = [string]$x.target
      if ($t -eq 'notify:telegram') {
        $txt = if ([string]$x.value) { [string]$x.value } else { "Automação «$($a.name)» disparou" }
        if (Tg-Send "🏠 $txt") { Log-Event "Aviso enviado no Telegram: $txt" 'auto' $a.name } else { Log-Event "Não mandei o aviso: o Telegram não está conectado" 'system' }
      }
      elseif ($t.StartsWith('cloud:')) { Run-CloudScene $t.Substring(6) $src }
      elseif ($t.StartsWith('scene:')) { Activate-Scene $t.Substring(6) $src }
      else { Run-Command (DevById $t) ([string]$x.cmd) $x.value $src }
    }
  } finally { $Eng.depth-- }
  Mark-Changed
}
function Check-Triggers($d, $before) {
  if ($Eng.depth -gt 4) { return }
  foreach ($a in @($House.st.automations)) {
    if (-not $a.enabled) { continue }
    $t = $a.trigger
    if ($t.device -ne $d.id) { continue }
    if ($t.kind -eq 'state') {
      $was = IsActive $before; $now = IsActive $d
      if ($was -ne $now -and $now -eq ($t.to -eq 'on')) { Run-Automation $a }
    } elseif ($t.kind -eq 'numeric') {
      $v0 = NumVal $before; $v1 = NumVal $d
      if ($null -eq $v0 -or $null -eq $v1) { continue }
      $v0 = [double]$v0; $v1 = [double]$v1; $lim = [double]$t.value
      $hit = if ($t.op -eq 'above') { $v0 -le $lim -and $v1 -gt $lim } else { $v0 -ge $lim -and $v1 -lt $lim }
      if ($hit) { Run-Automation $a }
    }
  }
}
# é lâmpada? (o mesmo critério do ícone de lâmpada do painel) — usado por cenas como "Dormir: apagar todas as luzes"
function Is-Lamp($d) {
  if ($d.hidden -or $d.kind -eq 'camera') { return $false }
  if ($d.type -eq 'light') { return $true }
  if ($d.type -ne 'switch') { return $false }
  $n = [string]$d.name
  if ($d.icon) { return $d.icon -eq 'bulb' }
  if ($n -match '(?i)ventilador') { return $false }
  if ($n -match '(?i)espelho|\bluz\b|l[aâ]mpada|\bled\b|spot|sanca|abaj|lumin|lustre|arandela|pendente') { return $true }
  ($d.vendor -eq 'Sonoff') -and ("$n $($d.id)" -notmatch '(?i)nspanel|painel')
}
function Lights-All([bool]$on, $src) {   # acende ou apaga todas as lâmpadas (inclusive as novas)
  $Eng.depth++
  try { foreach ($d in @($House.st.devices | Where-Object { (Is-Lamp $_) -and $_.online -ne $false })) { Set-DevState $d @{ on = $on } $src } } finally { $Eng.depth-- }
}
function Activate-Scene([string]$id, $src = $null) {
  $sc = $null; foreach ($s in $House.st.scenes) { if ($s.id -eq $id) { $sc = $s } }
  if (-not $sc) { return }
  if (-not $src) { $src = @{ kind = 'scene'; by = $sc.name }; Log-Event "Cena «$($sc.name)» ativada" 'scene' $sc.name }
  $Eng.depth++
  try {
    $done = @{}
    if ($sc.allLightsOff) { foreach ($d in @($House.st.devices)) { if (Is-Lamp $d) { Set-DevState $d @{ on = $false } $src; $done[[string]$d.id] = 1 } } }   # todas as lâmpadas, inclusive as novas
    if ($sc.lightsToggle) {   # uma tecla só: se alguma lâmpada está acesa, apaga todas; se está tudo apagado, acende todas
      $lamps = @($House.st.devices | Where-Object { (Is-Lamp $_) -and $_.online -ne $false })
      $on = -not @($lamps | Where-Object { $_.on }).Count
      foreach ($d in $lamps) { Set-DevState $d @{ on = $on } $src; $done[[string]$d.id] = 1 }
    }
    foreach ($k in @($sc.states.Keys)) { if ($done.ContainsKey([string]$k)) { continue }; $d = DevById $k; if ($d) { Set-DevState $d ($sc.states[$k].Clone()) $src } }
  } finally { $Eng.depth-- }
}
function Run-CloudScene([string]$id, $src = $null) {
  $sc = $null; foreach ($s in @($House.st.cloud.scenes)) { if ($s.id -eq $id) { $sc = $s } }
  $name = if ($sc) { $sc.name } else { '(cena removida)' }
  try {
    $p = Split-Rule $id
    [void](Tuya-Call 'POST' "/v1.0/homes/$($p[1])/scenes/$($p[2])/trigger")
    Log-Event "Cena «$name» da Smart Life executada" $(if ($src) { $src.kind } else { 'scene' }) $(if ($src) { $src.by } else { $name })
    $Tuya.last = 0; $Tuya.tried = 0   # relê os aparelhos logo para mostrar o efeito
  } catch { Log-Event "A Smart Life recusou a cena «$name»: $($_.Exception.Message)" 'system' }
}
function Snapshot($d) {
  switch ([string]$d.type) {
    'light' { @{ on = $d.on; brightness = $d.brightness } } 'media' { @{ on = $d.on; volume = $d.volume } }
    'cover' { @{ position = $d.position } } 'lock' { @{ locked = $d.locked } } 'climate' { @{ mode = $d.mode; target = $d.target } }
    default { if ($d.type -eq 'switch') { @{ on = $d.on } } else { $null } }
  }
}
$BaseW = 140  # geladeira, roteador, standby
function Power-Of($d) {
  switch ([string]$d.type) {
    'light' { if ($d.on) { [int][math]::Round(1 + 9 * [double]$d.brightness / 100) } else { 0 } }
    'media' { if ($d.on) { 95 } else { 3 } }
    'climate' { if ($d.mode -eq 'off') { 0 } elseif ([math]::Abs([double]$d.current - [double]$d.target) -gt 0.3) { 1100 } else { 340 } }
    default { if ($d.type -eq 'switch' -and $d.on) { [int]$d.watts } else { 0 } }
  }
}
function Total-Watts { $s = $BaseW; foreach ($d in $House.st.devices) { $s += (Power-Of $d) }; $s }

$MergeFields = @{ 'light' = @('on', 'brightness', 'kelvin', 'color', 'cmode', 'cmodes'); 'switch' = @('on', 'watts', 'measured'); 'cover' = @('position'); 'climate' = @('mode', 'target', 'current', 'fan', 'sleep', 'turbo', 'swing', 'clean', 'display', 'eco', 'beep'); 'sensor' = @('value'); 'binary' = @('on'); 'media' = @('on', 'volume', 'muted', 'input', 'title', 'artist', 'service', 'app', 'appTitle', 'pos', 'album', 'art', 'device', 'dur', 'shuffle', 'repeat') }
$QuietKeys = @('watts', 'measured', 'current', 'value', 'cmodes', 'volume', 'title', 'artist', 'service', 'app', 'appTitle', 'pos', 'album', 'art', 'device', 'dur', 'shuffle', 'repeat')
function Merge-Remote($list) {
  $st = $House.st
  foreach ($r in @($list)) {
    if (-not $r -or -not $r.id) { continue }
    if ($st.removed.Contains([string]$r.id)) { continue }   # removido à mão: não volta sozinho na próxima leitura
    $d = DevById $r.id
    if (-not $d) {
      $room = if ($r.vroom) { [string]$r.vroom } else { [string]$r.vendor }
      if (-not $st.rooms.Contains($room)) { [void]$st.rooms.Add($room) }
      $n = $r.Clone(); $n.Remove('vroom'); $n.room = $room
      [void]$st.devices.Add($n)
      Log-Event "$($r.name) importado da conta $($r.vendor) ($room)" 'system'
      continue
    }
    foreach ($k in 'online', 'source', 'vendor', 'type', 'kind', 'unit') { if ($r.ContainsKey($k) -and $d[$k] -ne $r[$k]) { $d[$k] = $r[$k]; Mark-Changed } }
    if (-not $d.nameSet -and $d.name -ne $r.name) { $d.name = $r.name; Mark-Changed }
    if ($r.vroom -and -not $d.roomSet -and $d.room -ne $r.vroom) { if (-not $st.rooms.Contains($r.vroom)) { [void]$st.rooms.Add($r.vroom) }; $d.room = $r.vroom; Mark-Changed }
    $p = @{}
    $hold = $Holds[[string]$r.id]; if ($hold -and (NowMs) -gt $hold.until) { $Holds.Remove([string]$r.id); $hold = $null }
    foreach ($k in @($MergeFields[[string]$r.type])) {
      if (-not $r.ContainsKey($k) -or $null -eq $r[$k] -or $d[$k] -eq $r[$k]) { continue }
      if ($hold -and $hold.keys.ContainsKey($k)) { continue }   # ainda é a leitura de antes do comando
      $p[$k] = $r[$k]
    }
    if ($hold) { $same = $true; foreach ($k in $hold.keys.Keys) { if ($r.ContainsKey($k) -and $r[$k] -ne $hold.keys[$k]) { $same = $false } }; if ($same) { $Holds.Remove([string]$r.id) } }   # a nuvem confirmou
    if ($p.Count) {
      $quiet = @($p.Keys | Where-Object { $QuietKeys -notcontains $_ }).Count -eq 0
      Set-DevState $d $p @{ kind = 'device'; by = $r.vendor } $quiet
    }
  }
}
function Sync-Cloud {
  if ($Tuya.rulesLast -ne $Eng.rulesSeen) {
    $Eng.rulesSeen = $Tuya.rulesLast
    $House.st.cloud = @{ scenes = @($Tuya.scenes); automations = @($Tuya.autos) }
    Mark-Changed
  }
}
function Engine-Merge { Merge-Remote (All-Remote); Sync-Cloud }
function Sim-Tick {
  $now = NowMs; $dt = if ($Eng.lastTick) { ($now - $Eng.lastTick) / 1000 } else { 2 }; $Eng.lastTick = $now
  $t = Get-Date; $h = $t.Hour + $t.Minute / 60
  $ext = 20 + 6 * [math]::Sin(($h - 9) / 24 * 2 * [math]::PI)
  $sim = @{ kind = 'sim'; by = 'Simulação' }
  foreach ($d in @($House.st.devices)) {
    if ($d.source) { continue }   # aparelhos reais não são simulados
    if ($d.type -eq 'sensor' -and $d.kind -eq 'temperature') {
      $goal = if ($d.room -eq 'Jardim') { $ext } else { 22.5 + ($ext - 20) * 0.35 }
      $v = [double]$d.value; Set-DevState $d @{ value = [math]::Round($v + ($goal - $v) * 0.04 + (Jit 0.08), 1) } $sim $true
    } elseif ($d.type -eq 'sensor' -and $d.kind -eq 'humidity') {
      $v = [double]$d.value; Set-DevState $d @{ value = [int](Clamp ([math]::Round($v + (58 - $v) * 0.02 + (Jit 2))) 35 85) } $sim $true
    } elseif ($d.type -eq 'climate') {
      $amb = 24.5 + ($ext - 20) * 0.45; $c = [double]$d.current; $tg = [double]$d.target
      if ($d.mode -eq 'cool' -and $c -gt $tg) { $c -= 0.06 } elseif ($d.mode -eq 'heat' -and $c -lt $tg) { $c += 0.06 }
      elseif ($d.mode -eq 'auto') { $c += ($tg - $c) * 0.04 } elseif ($d.mode -eq 'off') { $c += ($amb - $c) * 0.015 + (Jit 0.04) }
      Set-DevState $d @{ current = [math]::Round($c, 2) } $sim $true
    } elseif ($d.type -eq 'binary' -and $d.kind -eq 'motion') {
      if ($d.on -and $now -gt [double]$d.until) { Set-DevState $d @{ on = $false } $sim }
      elseif (-not $d.on -and (Get-Random -Maximum 1.0) -lt 0.025) { $d.until = $now + 15000; Set-DevState $d @{ on = $true } $sim }
    }
  }
  $W = Total-Watts; $today = $t.ToString('yyyy-MM-dd')
  if ($House.st.energy.day -ne $today) { $House.st.energy = @{ day = $today; wh = 0.0 } }
  $House.st.energy.wh = [double]$House.st.energy.wh + $W * $dt / 3600
  [void]$House.st.samples.Add(@($now, $W))
  while ($House.st.samples.Count -gt 180) { $House.st.samples.RemoveAt(0) }
  Mark-Changed
}
function Clock-Tick {
  $n = NowHM
  if ($n -eq $Eng.lastHM) { return }
  $Eng.lastHM = $n
  foreach ($a in @($House.st.automations)) { if ($a.enabled -and $a.trigger.kind -eq 'time' -and $a.trigger.at -eq $n) { Run-Automation $a } }
}
function Engine-Step {
  if (-not $House.st) { return }
  $now = NowMs
  Clock-Tick
  if ($now - $Eng.lastTick -ge 2000) { Sim-Tick }
  if ($now - $Eng.lastSync -ge 5000) { $Eng.lastSync = $now; Sync-IfDue $false; Engine-Merge }
  if ($Cams.devs.Count -and $now - $Cams.last -ge 1000) { Cam-Poll; if ($Cams.changed) { $Cams.changed = $false; Engine-Merge } }
  if ($now - $G2.checked -ge 10000) { $G2.checked = $now; G2-Sync }   # religa o go2rtc se ele cair
  if ($Jobs.Count) { Reap-Workers }
  if ($House.dirty -and $now - $House.saved -ge 10000) { Save-State }
}
function Do-Action($b) {
  $st = $House.st; $user = @{ kind = 'user'; by = $(if ($script:Me -and $script:Me.id) { [string]$script:Me.name } else { $null }) }
  $d = if ($b.id) { DevById ([string]$b.id) } else { $null }
  switch ([string]$b.type) {
    'command' {
      if (-not $d) { throw 'Aparelho não encontrado.' }
      $src = if ($d.type -eq 'binary') { @{ kind = 'sim'; by = 'Simulado por você' } } else { $user }
      Run-Command $d ([string]$b.cmd) $b.value $src
    }
    'set' { if (-not $d) { throw 'Aparelho não encontrado.' }; Set-DevState $d (Props $b.patch) $user }
    'edit-device' {
      if (-not $d) { throw 'Aparelho não encontrado.' }
      if ($b.name -and $b.name -ne $d.name) { Log-Event "$($d.name) renomeado para $($b.name)" 'system'; $d.name = [string]$b.name; $d.nameSet = $true }
      if ($null -ne $b.model) { $d.model = ([string]$b.model).Trim() }
      if ($b.room) { if (-not $st.rooms.Contains([string]$b.room)) { [void]$st.rooms.Add([string]$b.room) }; $d.room = [string]$b.room; $d.roomSet = $true; Log-Event "$($d.name) movido para $($b.room)" 'system' }
      if ($null -ne $b.watts) { $d.watts = [int][math]::Max(0, [double]$b.watts) }
      if ($null -ne $b.icon) { if ([string]$b.icon) { $d.icon = [string]$b.icon } else { $d.Remove('icon') } }   # ícone escolhido à mão
      if ($null -ne $b.alsoIn) { $d.alsoIn = @(@($b.alsoIn) | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -ne $d.room }) }   # aparece também (cópia) nesses cômodos
      if ($null -ne $b.hidden) { $d.hidden = [bool]$b.hidden; if ($d.hidden) { Log-Event "$($d.name) ocultado do painel" 'system' } }
    }
    'delete-device' {
      if (-not $d) { throw 'Aparelho não encontrado.' }
      $st.devices.Remove($d); foreach ($s in $st.scenes) { if ($s.states) { $s.states.Remove([string]$b.id) } }
      if ($d.source -and -not $st.removed.Contains([string]$d.id)) { [void]$st.removed.Add([string]$d.id) }
      Log-Event "$($d.name) removido" 'system'
    }
    'unhide-all' { foreach ($x in $st.devices) { $x.Remove('hidden') } }
    'remove-offline' {   # tira de uma vez os aparelhos das contas que estão sem conexão
      $gone = @($st.devices | Where-Object { $_.source -and $_.online -eq $false })
      foreach ($x in $gone) { $st.devices.Remove($x); foreach ($s in $st.scenes) { if ($s.states) { $s.states.Remove([string]$x.id) } }; if (-not $st.removed.Contains([string]$x.id)) { [void]$st.removed.Add([string]$x.id) } }
      Log-Event "$($gone.Count) aparelho(s) sem conexão removido(s): $(($gone | ForEach-Object { $_.name }) -join ', ')" 'system'
    }
    'set-rooms' {   # nova lista/ordem de cômodos; cômodo que ainda tem aparelho nunca some
      $new = New-List; foreach ($r in @($b.rooms)) { $r = ([string]$r).Trim(); if ($r -and -not $new.Contains($r)) { [void]$new.Add($r) } }
      foreach ($x in $st.devices) { if ($x.room -and -not $new.Contains([string]$x.room)) { [void]$new.Add([string]$x.room) } }
      $st.rooms = $new; Log-Event "Cômodos: $($new -join ', ')" 'system'
    }
    'restore-device' {   # libera um aparelho removido para voltar na próxima leitura
      $id = [string]$b.id
      if ($st.removed.Contains($id)) { $st.removed.Remove($id); Log-Event "$(if ($b.name) { $b.name } else { $id }) liberado para voltar" 'system' }
    }
    'restore-removed' { $n = $st.removed.Count; $st.removed.Clear(); Log-Event "$n aparelho(s) removido(s) liberados para voltar na próxima leitura" 'system' }
    'add-device' {
      $n = To-HT $b.device
      if (-not $st.rooms.Contains([string]$n.room)) { [void]$st.rooms.Add([string]$n.room) }
      [void]$st.devices.Add($n); Log-Event "$($n.name) adicionado em $($n.room)" 'system'
    }
    'scene-activate' { Activate-Scene ([string]$b.id) }
    'scene-create' {
      $states = @{}; foreach ($i in @($b.ids)) { $x = DevById $i; if ($x) { $snap = Snapshot $x; if ($snap) { $states[[string]$i] = $snap } } }
      if (-not $b.name -or $states.Count -eq 0) { throw 'Dê um nome e marque pelo menos um aparelho.' }
      [void]$st.scenes.Add(@{ id = 'c_' + (Nonce8); name = [string]$b.name; states = $states })
      Log-Event "Cena «$($b.name)» criada com $($states.Count) dispositivos" 'system'
    }
    'scene-save' {   # cena com o estado exato de cada aparelho (ex.: "Dormir" = todas as lâmpadas apagadas)
      $name = ([string]$b.name).Trim(); if (-not $name) { throw 'Dê um nome à cena.' }
      $states = @{}; foreach ($p in (Props $b.states).GetEnumerator()) { if (DevById $p.Key) { $states[[string]$p.Key] = Props $p.Value } }
      if ($states.Count -eq 0 -and -not $b.allLightsOff -and -not $b.lightsToggle) { throw 'Marque pelo menos um aparelho.' }
      $sc = $st.scenes | Where-Object { ($b.id -and $_.id -eq [string]$b.id) -or $_.name -eq $name } | Select-Object -First 1
      if (-not $sc) { $sc = @{ id = 'c_' + (Nonce8) }; [void]$st.scenes.Add($sc) }
      $sc.name = $name; $sc.states = $states; $sc.allLightsOff = [bool]$b.allLightsOff; $sc.lightsToggle = [bool]$b.lightsToggle
      Log-Event "Cena «$name» salva com $($states.Count) dispositivos" 'system'
    }
    'scene-quick' {   # mostrar (ou não) a cena em "Cenas rápidas" da tela principal; a ordem é a de quando entrou
      $sc = $st.scenes | Where-Object { $_.id -eq [string]$b.id } | Select-Object -First 1; if (-not $sc) { throw 'Cena não encontrada.' }
      if ($b.on) { $mx = 0; foreach ($x in $st.scenes) { if ([int]$x.quick -gt $mx) { $mx = [int]$x.quick } }; $sc.quick = $mx + 1 } else { $sc.quick = 0 }
      Log-Event "Cena «$($sc.name)» $(if ($b.on) { 'adicionada às' } else { 'tirada das' }) cenas rápidas" 'system'
    }
    'scene-delete' { foreach ($s in @($st.scenes)) { if ($s.id -eq $b.id) { $st.scenes.Remove($s); Log-Event "Cena «$($s.name)» excluída" 'system' } } }
    'auto-toggle' { $a = Find-Auto $b.id; $a.enabled = -not $a.enabled; Log-Event "Automação «$($a.name)» $(if ($a.enabled) { 'ativada' } else { 'desativada' })" 'system' }
    'auto-run' { Run-Automation (Find-Auto $b.id) $true }
    'auto-save' {
      $a = To-HT $b.automation; $done = $false
      for ($i = 0; $i -lt $st.automations.Count; $i++) { if ($st.automations[$i].id -eq $a.id) { $st.automations[$i] = $a; $done = $true } }
      if (-not $done) { [void]$st.automations.Add($a) }
      Log-Event "Automação «$($a.name)» salva" 'system'
    }
    'auto-delete' { foreach ($a in @($st.automations)) { if ($a.id -eq $b.id) { $st.automations.Remove($a) } } }
    'cloud-scene' { Run-CloudScene ([string]$b.id) }
    'cloud-auto' {
      $p = Split-Rule ([string]$b.id); $on = [bool]$b.enabled
      [void](Tuya-Call 'PUT' "/v1.0/homes/$($p[1])/automations/$($p[2])/actions/$(if ($on) { 'enable' } else { 'disable' })")
      foreach ($a in @($Tuya.autos) + @($st.cloud.automations)) { if ($a.id -eq $b.id) { $a.enabled = $on; $nm = $a.name } }
      Log-Event "Automação «$nm» da Smart Life $(if ($on) { 'ativada' } else { 'desativada' })" 'system'
    }
    'clear-log' { $st.log.Clear() }
    'owner' { $st.owner = ([string]$b.name).Trim() }   # nome para a saudação da tela Casa
    'cam-hide' {   # canais de câmera escondidos da tela (ex.: entradas do gravador sem câmera ligada)
      foreach ($k in @($b.keys)) { $k = [string]$k
        if ($b.hidden) { if (-not $st.camHidden.Contains($k)) { [void]$st.camHidden.Add($k) } } else { $st.camHidden.Remove($k) } }
    }
    'remove-examples' {
      $keep = New-List; foreach ($x in $st.devices) { if ($x.source) { [void]$keep.Add($x) } }
      $st.devices = $keep; $st.scenes = New-List; $st.automations = New-List
      $rooms = New-List; foreach ($r in $st.rooms) { foreach ($x in $keep) { if ($x.room -eq $r -and -not $rooms.Contains($r)) { [void]$rooms.Add($r) } } }
      $st.rooms = $rooms; Log-Event 'Exemplos removidos' 'system'
    }
    'import' {
      $c = To-HT $b.config
      if (-not ($c.devices -is [System.Collections.ArrayList]) -or -not ($c.rooms -is [System.Collections.ArrayList])) { throw 'Faltam rooms ou devices no JSON.' }
      $st.rooms = $c.rooms; $st.devices = $c.devices
      $st.scenes = if ($c.scenes) { $c.scenes } else { New-List }; $st.automations = if ($c.automations) { $c.automations } else { New-List }
      Log-Event 'Configuração importada' 'system'
    }
    'replace-state' { $House.st = Normalize-State (To-HT $b.state); Log-Event 'Casa de exemplo restaurada' 'system' }
    default { throw 'Ação desconhecida.' }
  }
  Mark-Changed
}

# =====================================================================
#  BACKUP CRIPTOGRAFADO: a casa + configurações + senhas, num arquivo
#  protegido por uma senha do usuário (AES-256 + HMAC-SHA256, chave
#  derivada com PBKDF2-SHA256). Pode ir para o GitHub com segurança.
# =====================================================================
$BackupDir = Join-Path $Data 'backup'
$BackupPath = Join-Path $BackupDir 'lar-central-backup.lcb'
function Open-Secrets($o) {   # troca cada campo "...Enc" (DPAPI, só abre neste PC) pelo valor aberto "...Plain"
  if ($o -is [hashtable]) { $h = @{}; foreach ($k in $o.Keys) { if ($k -like '*Enc' -and $o[$k]) { $h[$k.Substring(0, $k.Length - 3) + 'Plain'] = Unprotect ([string]$o[$k]) } elseif ($k -ne 'sessions') { $h[$k] = Open-Secrets $o[$k] } }; return $h }
  if ($o -is [System.Collections.IList]) { $l = New-Object System.Collections.ArrayList; foreach ($x in $o) { [void]$l.Add((Open-Secrets $x)) }; return , $l }
  $o
}
function Close-Secrets($o) {  # o contrário: "...Plain" volta a ser "...Enc", protegido com a DPAPI deste PC
  if ($o -is [hashtable]) { $h = @{}; foreach ($k in $o.Keys) { if ($k -like '*Plain') { $h[$k.Substring(0, $k.Length - 5) + 'Enc'] = Protect ([string]$o[$k]) } else { $h[$k] = Close-Secrets $o[$k] } }; return $h }
  if ($o -is [System.Collections.IList]) { $l = New-Object System.Collections.ArrayList; foreach ($x in $o) { [void]$l.Add((Close-Secrets $x)) }; return , $l }
  $o
}
function Backup-Keys([string]$pw, [byte[]]$salt, [int]$iter) {
  $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new($pw, $salt, $iter, [Security.Cryptography.HashAlgorithmName]::SHA256)
  $k = $kdf.GetBytes(64); @{ enc = $k[0..31]; mac = $k[32..63] }
}
function Backup-Create([string]$pw) {
  if ($pw.Length -lt 8) { throw 'Use uma senha de backup com pelo menos 8 caracteres.' }
  $cfgPlain = Open-Secrets (To-HT ($Cfg | ConvertTo-Json -Depth 10 | ConvertFrom-Json))
  $bundle = @{ app = 'lar-central'; created = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); pc = [Environment]::MachineName; config = $cfgPlain; state = $House.st }
  $plain = $Utf8.GetBytes((ConvertTo-Json -InputObject $bundle -Depth 14 -Compress))
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $salt = New-Object byte[] 16; $rng.GetBytes($salt); $iv = New-Object byte[] 16; $rng.GetBytes($iv)
  $iter = 200000; $k = Backup-Keys $pw $salt $iter
  $aes = [Security.Cryptography.Aes]::Create(); $aes.KeySize = 256; $aes.Key = [byte[]]$k.enc; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
  $ct = $aes.CreateEncryptor().TransformFinalBlock($plain, 0, $plain.Length)
  $mac = ([Security.Cryptography.HMACSHA256]::new([byte[]]$k.mac)).ComputeHash([byte[]]($iv + $ct))
  $file = [ordered]@{ app = 'lar-central-backup'; v = 1; created = $bundle.created; kdf = 'pbkdf2-sha256'; iter = $iter
                      salt = [Convert]::ToBase64String($salt); iv = [Convert]::ToBase64String($iv); mac = [Convert]::ToBase64String($mac); data = [Convert]::ToBase64String($ct) }
  New-Item -ItemType Directory -Force $BackupDir | Out-Null
  [IO.File]::WriteAllText($BackupPath, (ConvertTo-Json -InputObject $file -Compress), $Utf8)
  @{ created = $bundle.created; size = (Get-Item $BackupPath).Length; path = $BackupPath }
}
function Backup-Read([string]$pw) {
  if (-not (Test-Path $BackupPath)) { throw "Não achei o arquivo de backup em $BackupPath." }
  $f = [IO.File]::ReadAllText($BackupPath) | ConvertFrom-Json
  if ($f.app -ne 'lar-central-backup') { throw 'Esse arquivo não é um backup do Lar Central.' }
  $salt = [Convert]::FromBase64String($f.salt); $iv = [Convert]::FromBase64String($f.iv); $ct = [Convert]::FromBase64String($f.data)
  $k = Backup-Keys $pw $salt ([int]$f.iter)
  $mac = ([Security.Cryptography.HMACSHA256]::new([byte[]]$k.mac)).ComputeHash([byte[]]($iv + $ct))
  if ([Convert]::ToBase64String($mac) -ne $f.mac) { throw 'Senha do backup incorreta (ou o arquivo foi alterado).' }
  $aes = [Security.Cryptography.Aes]::Create(); $aes.KeySize = 256; $aes.Key = [byte[]]$k.enc; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
  $Utf8.GetString($aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)) | ConvertFrom-Json
}
$PkgTokens = @{}
function Backup-Package([string]$pw) {
  # monta o pacote para pen drive: o sistema + go2rtc + o backup criptografado + o LEIA-ME (nada com senha em texto aberto)
  [void](Backup-Create $pw)
  $stamp = (Get-Date).ToString('yyyy-MM-dd_HH-mm')
  $stage = Join-Path ([IO.Path]::GetTempPath()) "LarCentral-pacote-$stamp"
  if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
  New-Item -ItemType Directory -Force (Join-Path $stage 'backup'), (Join-Path $stage 'go2rtc') | Out-Null
  foreach ($f in 'lar-central-server.ps1', 'lar-central.html', 'iniciar-lar-central.bat', 'iniciar-com-o-windows.bat', 'parar-lar-central.bat',
                 'liberar-acesso-na-rede.bat', 'lar-central-oculto.vbs', 'instalar-go2rtc.ps1', 'LEIA-ME.txt', 'casaos') {
    $src = Join-Path $Root $f; if (Test-Path $src) { Copy-Item $src $stage -Recurse }
  }
  if ($IsWin -and (Test-Path $G2.exe)) { Copy-Item $G2.exe (Join-Path $stage 'go2rtc') }   # só o programa; o .yaml (com a senha da câmera) fica de fora
  Copy-Item $BackupPath (Join-Path $stage 'backup')
  $zip = Join-Path $BackupDir "LarCentral-pacote-$stamp.zip"
  Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
  Remove-Item $stage -Recurse -Force
  # guarda só os 5 pacotes mais recentes
  Get-ChildItem $BackupDir -Filter 'LarCentral-pacote-*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -Skip 5 | Remove-Item -Force
  $tok = Random-Token; $PkgTokens[$tok] = @{ path = $zip; exp = (NowMs) + 300000 }
  @{ name = (Split-Path $zip -Leaf); size = (Get-Item $zip).Length; url = "/api/backup/pkg?t=$tok"; folder = $BackupDir }
}
function Backup-Info { if (Test-Path $BackupPath) { $f = [IO.File]::ReadAllText($BackupPath) | ConvertFrom-Json; @{ exists = $true; created = $f.created; size = (Get-Item $BackupPath).Length } } else { @{ exists = $false } } }

# =====================================================================
#  ALEXA: o Lar Central se apresenta na rede como uma ponte Philips Hue
#  (como o "emulated_hue" do Home Assistant). O Echo acha sozinho, sem
#  nuvem e sem skill: "Alexa, descobrir dispositivos".
#  Precisa da porta 80 (TCP) e 1900 (UDP): liberar-acesso-na-rede.bat.
# =====================================================================
$Hue = @{ sock = $null; ids = @{}; pend = @{}; lastHit = 0; lastFrom = ''; error = $null }
if ($Cfg.alexa.ids) { foreach ($p in $Cfg.alexa.ids.PSObject.Properties) { $Hue.ids[$p.Name] = [int]$p.Value } }   # número fixo de cada aparelho (o Echo guarda por ele)
$HueMd5 = { param($s) -join ([Security.Cryptography.MD5]::Create().ComputeHash($Utf8.GetBytes($s)) | ForEach-Object { $_.ToString('x2') }) }
$HueBridge = ('001788FFFE' + (& $HueMd5 ([Environment]::MachineName)).Substring(0, 6)).ToUpper()
$HueUuid = "2f402f80-da50-11e1-9b23-$($HueBridge.Substring(0, 6).ToLower())$($HueBridge.Substring(10).ToLower())"
$HueTypes = 'light', 'switch', 'media', 'cover', 'climate'   # fechaduras ficam de fora de propósito (abrir porta por voz)
function Hue-Default($d) { $d.type -in $HueTypes -and $d.source -and $d.source -ne 'unifi' -and -not $d.hidden }   # de início, só os aparelhos de verdade (os de exemplo, se quiser, marca na tela)
function Hue-Items {
  if (-not $House.st) { return @() }
  $pick = $null; if ($null -ne $Cfg.alexa.pick) { $pick = @{}; foreach ($k in @($Cfg.alexa.pick)) { if ($k) { $pick[[string]$k] = 1 } } }
  $all = @(foreach ($d in @($House.st.devices)) { if ($d.type -in $HueTypes) { @{ key = "d:$($d.id)"; d = $d; name = [string]$d.name; room = [string]$d.room; def = (Hue-Default $d) } } }) +
         @(foreach ($s in @($House.st.scenes)) { @{ key = "s:$($s.id)"; s = $s; name = [string]$s.name; room = 'Cenas'; def = $true } })
  $cnt = @{}; foreach ($x in $all) { $cnt[$x.name.ToLower()] = 1 + [int]$cnt[$x.name.ToLower()] }
  $new = $false
  foreach ($x in $all) {
    $x.on = if ($pick) { $pick.ContainsKey($x.key) } else { $x.def }
    $x.alexa = if ($cnt[$x.name.ToLower()] -gt 1 -and $x.room) { "$($x.name) $($x.room)" } else { $x.name }   # nomes repetidos ganham o cômodo
    if (-not $Hue.ids.ContainsKey($x.key)) { $mx = 0; foreach ($v in $Hue.ids.Values) { if ($v -gt $mx) { $mx = $v } }; $Hue.ids[$x.key] = $mx + 1; $new = $true }
    $x.n = $Hue.ids[$x.key]
  }
  if ($new) { $Cfg.alexa.ids = $Hue.ids.Clone(); Save-Cfg }
  $all
}
function Hue-Bri([double]$pct) { [int][math]::Max(1, [math]::Min(254, [math]::Round($pct * 254 / 100))) }
function Hue-Light($x) {
  $on = $false; $bri = 254; $dim = $true
  if ($x.s) { $dim = $false; if ($x.s.lightsToggle) { $on = @($House.st.devices | Where-Object { (Is-Lamp $_) -and $_.online -ne $false -and $_.on }).Count -gt 0 } }   # Iluminação: ligada = alguma luz acesa
  else {
    $d = $x.d
    switch ([string]$d.type) {
      'light'   { $on = [bool]$d.on; $bri = Hue-Bri ([double]$d.brightness) }
      'media'   { $on = [bool]$d.on; $bri = Hue-Bri ([double]$d.volume) }
      'cover'   { $on = [double]$d.position -gt 0; $bri = Hue-Bri ([double]$d.position) }
      'climate' { $on = [string]$d.mode -ne 'off'; $bri = Hue-Bri ([double]$d.target) }
      default   { $on = [bool]$d.on; $dim = $false }
    }
  }
  $p = $Hue.pend[[string]$x.n]   # o Echo confere o estado logo depois do comando: responde o que foi pedido
  if ($p -and (NowMs) - $p.at -lt 6000) { if ($null -ne $p.on) { $on = $p.on }; if ($null -ne $p.bri) { $bri = $p.bri } }
  $h = [ordered]@{
    state = [ordered]@{ on = $on; bri = $bri; alert = 'none'; mode = 'homeautomation'; reachable = $true }
    type = $(if ($dim) { 'Dimmable light' } else { 'On/Off plug-in unit' }); name = $x.alexa
    modelid = $(if ($dim) { 'LWB010' } else { 'LOM001' }); manufacturername = $(if ($dim) { 'Philips' } else { 'Signify Netherlands B.V.' })
    productname = $(if ($dim) { 'Hue white lamp' } else { 'Hue Smart plug' })
    uniqueid = ('00:17:88:01:' + (((& $HueMd5 $x.key).Substring(0, 8)) -replace '(..)(?!$)', '$1:') + '-0b'); swversion = '1.50.2_r30933'
  }
  if (-not $dim) { $h.state.Remove('bri') }
  $h
}
function Hue-Lights { $o = [ordered]@{}; foreach ($x in (Hue-Items | Where-Object { $_.on } | Sort-Object n)) { $o[[string]$x.n] = Hue-Light $x }; $o }
function Hue-Ip([string]$from) {
  $ips = @(Local-IPv4)
  if ($from) { $pre = $from.Substring(0, $from.LastIndexOf('.') + 1); foreach ($i in $ips) { if ($i.StartsWith($pre)) { return $i } } }
  $ips | Select-Object -First 1
}
function Hue-Config([string]$ip) {
  [ordered]@{ name = 'Lar Central'; bridgeid = $HueBridge; mac = (($HueBridge.Substring(0, 6) + $HueBridge.Substring(10)) -replace '(..)(?!$)', '$1:').ToLower()
              modelid = 'BSB002'; apiversion = '1.41.0'; swversion = '1941132080'; ipaddress = $ip; netmask = '255.255.255.0'; gateway = ''
              dhcp = $true; linkbutton = $true; portalservices = $false; zigbeechannel = 15; datastoreversion = '98'; factorynew = $false
              UTC = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss'); whitelist = @{} }
}
function Hue-Description([string]$ip) {
@"
<?xml version="1.0" encoding="UTF-8" ?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<URLBase>http://${ip}:80/</URLBase>
<device>
<deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType>
<friendlyName>Lar Central (${ip})</friendlyName>
<manufacturer>Royal Philips Electronics</manufacturer>
<manufacturerURL>http://www.philips.com</manufacturerURL>
<modelDescription>Philips hue Personal Wireless Lighting</modelDescription>
<modelName>Philips hue bridge 2015</modelName>
<modelNumber>BSB002</modelNumber>
<modelURL>http://www.meethue.com</modelURL>
<serialNumber>$($HueBridge.Substring(0, 6).ToLower())$($HueBridge.Substring(10).ToLower())</serialNumber>
<UDN>uuid:$HueUuid</UDN>
</device>
</root>
"@
}
function Hue-Apply($x, $body) {
  $src = @{ kind = 'user'; by = 'Alexa' }; $res = New-Object System.Collections.ArrayList
  $hasOn = $null -ne $body.on; $hasBri = $null -ne $body.bri
  $pct = if ($hasBri) { [math]::Round([double]$body.bri * 100 / 254) } else { $null }
  if ($x.s.lightsToggle) {   # cena "Iluminação": "Alexa, ligar iluminação" acende todas, "desligar" apaga todas (sem alternar)
    if ($hasOn) { Log-Event "Iluminação $(if ($body.on) { 'ligada' } else { 'desligada' }) pela Alexa" 'scene' 'Alexa'; Lights-All ([bool]$body.on) @{ kind = 'scene'; by = 'Alexa' }; Mark-Changed }
  } elseif ($x.s) {
    if ($hasOn -and $body.on) { Log-Event "Cena «$($x.s.name)» ativada pela Alexa" 'scene' 'Alexa'; Activate-Scene $x.s.id @{ kind = 'scene'; by = 'Alexa' }; Mark-Changed }
  } else {
    $d = $x.d; $t = [string]$d.type
    if ($hasBri -and $t -in 'light', 'media', 'cover', 'climate' -and -not ($hasOn -and -not $body.on)) {
      if ($t -eq 'climate') {
        if ($d.mode -eq 'off') { Run-Command $d $(if ($d.lastMode) { [string]$d.lastMode } else { 'cool' }) $null $src }
        Run-Command $d 'set' ([math]::Max(16, [math]::Min(30, $pct))) $src
      } else { Run-Command $d 'set' ([math]::Max(1, $pct)) $src }
    } elseif ($hasOn) {
      $cmd = if ($t -eq 'cover') { if ($body.on) { 'open' } else { 'close' } }
             elseif ($t -eq 'climate') { if ($body.on) { if ($d.lastMode -and $d.lastMode -ne 'off') { [string]$d.lastMode } else { 'cool' } } else { 'off' } }
             else { if ($body.on) { 'on' } else { 'off' } }
      Run-Command $d $cmd $null $src
    }
  }
  $Hue.pend[[string]$x.n] = @{ at = NowMs; on = $(if ($hasOn) { [bool]$body.on } elseif ($hasBri) { $true } else { $null }); bri = $(if ($hasBri) { [int]$body.bri } else { $null }) }
  foreach ($k in 'on', 'bri') { if ($null -ne $body.$k) { [void]$res.Add(@{ success = @{ "/lights/$($x.n)/state/$k" = $body.$k } }) } }
  , $res
}
function Hue-Private($ip) {
  if ([Net.IPAddress]::IsLoopback($ip)) { return $true }
  $b = $ip.MapToIPv4().GetAddressBytes()
  $b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)
}
function Hue-Handle($ctx, [string]$path) {
  $req = $ctx.Request; $path = $path.TrimEnd('/'); $m = $req.HttpMethod; $from = $req.RemoteEndPoint.Address
  if (-not $Cfg.alexa.enabled -or -not (Hue-Private $from)) { Send $ctx 404 @{ error = 'Não encontrado.' }; return }
  $ip = if ([Net.IPAddress]::IsLoopback($req.LocalEndPoint.Address)) { Hue-Ip '' } else { [string]$req.LocalEndPoint.Address.MapToIPv4() }
  if ($path -eq '/description.xml') { Send $ctx 200 ($Utf8.GetBytes((Hue-Description $ip))) 'text/xml; charset=utf-8'; return }
  if ($path -notmatch '^/api(?:/([^/]+))?(?:/(.*))?$') { Send $ctx 404 @{ error = 'Não encontrado.' }; return }
  $rest = [string]$Matches[2]; $userPart = [string]$Matches[1]
  if (-not [Net.IPAddress]::IsLoopback($from)) { $Hue.lastHit = NowMs; $Hue.lastFrom = [string]$from.MapToIPv4() }   # testes neste PC não contam como "a Alexa chegou"
  $body = $null
  if ($m -in 'POST', 'PUT') { $txt = Read-Body $ctx 64KB 5000; if ($null -eq $txt) { return }; if ($txt) { try { $body = $txt | ConvertFrom-Json } catch { } } }
  if (-not $userPart) {   # pareamento: a ponte aceita sem apertar botão (só na rede de casa)
    if ($m -eq 'POST') { Send $ctx 200 @(@{ success = @{ username = 'larcentral' + (& $HueMd5 ([string]$from)).Substring(0, 24) } }); return }
    Send $ctx 200 @(@{ error = @{ type = 1; address = '/'; description = 'unauthorized user' } }); return
  }
  if ($userPart -eq 'config' -and -not $rest) { Send $ctx 200 (Hue-Config $ip); return }
  $parts = @($rest -split '/' | Where-Object { $_ })
  if ($parts.Count -eq 0) { Send $ctx 200 ([ordered]@{ lights = (Hue-Lights); groups = @{}; config = (Hue-Config $ip); schedules = @{}; scenes = @{}; rules = @{}; sensors = @{}; resourcelinks = @{} }); return }
  switch ($parts[0]) {
    'lights' {
      if ($parts.Count -eq 1) { Send $ctx 200 (Hue-Lights); return }
      $x = Hue-Items | Where-Object { $_.on -and [string]$_.n -eq $parts[1] } | Select-Object -First 1
      if (-not $x) { Send $ctx 200 @(@{ error = @{ type = 3; address = "/lights/$($parts[1])"; description = "resource, /lights/$($parts[1]), not available" } }); return }
      if ($parts.Count -ge 3 -and $parts[2] -eq 'state' -and $m -eq 'PUT') { $r = Hue-Apply $x $body; Send $ctx 200 @($r); return }
      Send $ctx 200 (Hue-Light $x); return
    }
    'config' { Send $ctx 200 (Hue-Config $ip); return }
    'groups' { if ($parts.Count -ge 2 -and $parts[1] -eq '0') { Send $ctx 200 ([ordered]@{ name = 'Group 0'; lights = @((Hue-Lights).Keys); type = 'LightGroup'; action = @{ on = $false } }); return }; Send $ctx 200 @{}; return }
    default { Send $ctx 200 @{}; return }
  }
}
# SSDP: responde ao "quem é ponte Hue?" que o Echo manda por multicast na rede
function Ssdp-Open {
  if ($Hue.sock) { return }
  try {
    $s = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
    $s.ExclusiveAddressUse = $false
    $s.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $s.Bind((New-Object Net.IPEndPoint([Net.IPAddress]::Any, 1900)))
    $grp = [Net.IPAddress]::Parse('239.255.255.250')
    foreach ($ip in Local-IPv4) { try { $s.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]::AddMembership, (New-Object Net.Sockets.MulticastOption($grp, [Net.IPAddress]::Parse($ip)))) } catch { } }
    $s.Blocking = $false
    $Hue.sock = $s; $Hue.error = $null
  } catch { $Hue.error = "Não consegui ouvir a busca da Alexa (porta 1900): $($_.Exception.Message)" }
}
function Ssdp-Close { if ($Hue.sock) { try { $Hue.sock.Close() } catch { }; $Hue.sock = $null } }
function Ssdp-Poll {
  $s = $Hue.sock; if (-not $s) { return }
  $buf = New-Object byte[] 2048
  for ($i = 0; $i -lt 20 -and $s.Available -gt 0; $i++) {
    $ep = [Net.EndPoint](New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0))
    try { $n = $s.ReceiveFrom($buf, [ref]$ep) } catch { return }
    $txt = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
    if ($txt -notmatch '^M-SEARCH' -or $txt -notmatch 'ssdp:discover') { continue }
    $st = if ($txt -match '(?i)urn:schemas-upnp-org:device:basic:1') { 'urn:schemas-upnp-org:device:basic:1' } elseif ($txt -match '(?i)upnp:rootdevice') { 'upnp:rootdevice' } elseif ($txt -match '(?i)ssdp:all') { 'upnp:rootdevice' } else { $null }
    if (-not $st -or -not (Hue-Private $ep.Address)) { continue }
    $ip = Hue-Ip ([string]$ep.Address)
    $msg = "HTTP/1.1 200 OK`r`nHOST: 239.255.255.250:1900`r`nEXT:`r`nCACHE-CONTROL: max-age=100`r`nLOCATION: http://${ip}:80/description.xml`r`nSERVER: Linux/3.14.0 UPnP/1.0 IpBridge/1.41.0`r`nhue-bridgeid: $HueBridge`r`nST: $st`r`nUSN: uuid:${HueUuid}::$st`r`n`r`n"
    $out = [Text.Encoding]::ASCII.GetBytes($msg)
    try { [void]$s.SendTo($out, $ep) } catch { }
  }
}

# =====================================================================
#  ACESSO PELA REDE: senha, sessões e endereços permitidos
# =====================================================================
$Net = @{ lan = $false; hosts = @{}; hostsAt = 0 }
$Fails = @{}
function Local-IPv4 {
  foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($ni.OperationalStatus -ne 'Up' -or $ni.NetworkInterfaceType -eq 'Loopback') { continue }
    foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
      $ip = $ua.Address
      if ($ip.AddressFamily -eq 'InterNetwork' -and -not $ip.ToString().StartsWith('169.254.')) { $ip.ToString() }
    }
  }
}
function Host-Allowed([string]$h) {
  if ((NowMs) - $Net.hostsAt -gt 60000) {   # protege contra "DNS rebinding": só aceita nomes e IPs deste PC
    $set = @{}; $mn = [Environment]::MachineName.ToLower()
    foreach ($x in @('localhost', '127.0.0.1', '[::1]', $mn, "$mn.local", "$mn.lan", "$mn.home") + @(Local-IPv4)) { $set[$x] = 1 }
    $Net.hosts = $set; $Net.hostsAt = NowMs
  }
  $Net.hosts.ContainsKey($h.ToLower())
}
function Random-Token { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
function Hash-Password([string]$pw, [string]$saltB64) {
  $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new($pw, [Convert]::FromBase64String($saltB64), 120000, [Security.Cryptography.HashAlgorithmName]::SHA256)
  [Convert]::ToBase64String($kdf.GetBytes(32))
}
# ---------- usuários: cada pessoa da casa com login e senha próprios (Administrador ou Morador) ----------
function Users { @(@($Cfg.access.users) | Where-Object { $_ -and $_.id }) }
function User-ById([string]$id) { Users | Where-Object { [string]$_.id -eq $id } | Select-Object -First 1 }
function User-Public($u) { @{ id = [string]$u.id; name = [string]$u.name; login = [string]$u.login; role = [string]$u.role; last = [int64]$u.last; created = [int64]$u.created; totp = [bool]$u.totpOn } }
# ---------- verificação em duas etapas (Google Authenticator e parecidos; RFC 6238) ----------
$B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
function B32-Enc([byte[]]$b) { $bits = ($b | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') }) -join ''; -join (0..([math]::Ceiling($bits.Length / 5) - 1) | ForEach-Object { $c = $bits.Substring($_ * 5, [math]::Min(5, $bits.Length - $_ * 5)).PadRight(5, '0'); $B32[[Convert]::ToInt32($c, 2)] }) }
function B32-Dec([string]$s) { $s = $s.ToUpper() -replace '[^A-Z2-7]', ''; $bits = -join ($s.ToCharArray() | ForEach-Object { [Convert]::ToString($B32.IndexOf($_), 2).PadLeft(5, '0') }); [byte[]](0..([math]::Floor($bits.Length / 8) - 1) | ForEach-Object { [Convert]::ToByte($bits.Substring($_ * 8, 8), 2) }) }
function Totp-Code([byte[]]$key, [int64]$counter) {
  $msg = [BitConverter]::GetBytes($counter); if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($msg) }
  $h = ([Security.Cryptography.HMACSHA1]::new($key)).ComputeHash($msg); $o = $h[19] -band 15
  $n = (([int]$h[$o] -band 127) -shl 24) -bor ([int]$h[$o + 1] -shl 16) -bor ([int]$h[$o + 2] -shl 8) -bor [int]$h[$o + 3]   # [int]: deslocar um byte puro perde os bits
  ($n % 1000000).ToString('000000')
}
function Totp-Check([string]$secretB32, [string]$code, [int64]$after = -1) {   # devolve o passo usado (ou -1); aceita 30 s de diferença no relógio
  $code = $code -replace '\s', ''; if ($code -notmatch '^\d{6}$') { return -1 }
  $key = B32-Dec $secretB32; $now = [int64][math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30)
  foreach ($c in ($now - 1), $now, ($now + 1)) { if ($c -gt $after -and (Totp-Code $key $c) -eq $code) { return $c } }
  -1
}
$TotpPending = @{}   # segredo novo esperando a confirmação do primeiro código (10 min)
# recuperação: um arquivo "desligar-2fa.txt" na pasta de dados desliga as duas etapas de todos ao ligar o servidor
$MoradorRoutes = @('GET /api/state', 'POST /api/action', 'POST /api/logout', 'GET /api/status', 'GET /api/devices', 'GET /api/me', 'POST /api/me/password', 'POST /api/me/2fa/start', 'POST /api/me/2fa/confirm', 'POST /api/me/2fa/disable', 'POST /api/me/logout-others', 'GET /api/me/sessions', 'POST /api/clientlog',
  'GET /api/cam/snap', 'POST /api/cam/records', 'POST /api/cam/playback', 'POST /api/cam/dl-token', 'POST /api/cam/webrtc', 'GET /api/ha/snap',
  'POST /api/light/scene', 'GET /api/light/scenes', 'POST /api/cam/ptz', 'GET /api/ha/camctl', 'POST /api/ha/camset', 'GET /api/unifi/overview', 'POST /api/tuya/scene', 'POST /api/amp/cmd',
  'GET /api/amp/info', 'GET /api/amp/radios', 'POST /api/amp/play', 'POST /api/amp/preset', 'POST /api/amp/fav', 'POST /api/tv/cmd', 'GET /api/tv/info', 'POST /api/tv/remote', 'GET /api/jbl/info', 'POST /api/jbl/key',
  'POST /api/spotify/cmd', 'GET /api/spotify/devices', 'POST /api/spotify/transfer',
  'GET /api/spotify/library', 'GET /api/spotify/search', 'POST /api/spotify/play', 'POST /api/spotify/seek')
$MoradorActions = @('command', 'set', 'scene-activate', 'auto-run', 'cloud-scene')
$Me = $null
$ClientLog = @{ t = 0; n = 0 }
function Session-Get($req) {   # a sessão do navegador (ou $null)
  $c = $req.Cookies['lar_sess']; if (-not $c -or -not $c.Value) { return $null }
  $h = Sha256Hex $c.Value; $now = NowMs
  foreach ($s in @($Cfg.access.sessions)) { if ($s -and $s.h -eq $h -and [int64]$s.exp -gt $now) { return $s } }
  $null
}
function Access-Info([bool]$local) {
  @{ local = $local; lan = $Net.lan; passwordSet = [bool]($Cfg.access.hash -or @(Users).Count); users = @(Users).Count; me = $Me; urls = @(if ($Net.lan) { Local-IPv4 | ForEach-Object { "http://${_}:$Port/" } }) }
}
function State-Response([int]$since, [bool]$local) {
  $meta = ConvertTo-Json -InputObject @{ status = (Status); access = (Access-Info $local) } -Depth 8 -Compress
  $inner = $meta.Substring(1, $meta.Length - 2)
  if (-not $House.st) { return '{"initialized":false,"rev":0,' + $inner + '}' }
  $s = '{"initialized":true,"rev":' + $House.rev + ',' + $inner
  if ($since -ne $House.rev) { $s += ',"state":' + (State-Json) }
  $s + '}'
}
$LoginHtml = @'
<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
__APPHEAD__<title>Lar Central</title>
<style>
:root{--bg:#0a1424;--surface:#0f1c30;--ink:#e8eef8;--muted:#8a9bb6;--line:#1c2e4a;--lamp:#2f95ff;--bad:#f06262;color-scheme:dark}

body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:15px/1.45 "Segoe UI",system-ui,sans-serif;padding:16px;box-sizing:border-box}
form{background:var(--surface);border:1px solid var(--line);border-radius:18px;padding:24px;width:min(360px,100%);display:flex;flex-direction:column;gap:14px;box-sizing:border-box}
h1{margin:0;font-size:22px;display:flex;align-items:center;gap:10px}
h1 i{width:30px;height:30px;background:url(/icon-192.png) center/cover;border-radius:8px}
p{margin:0;color:var(--muted)}
input{font:inherit;padding:11px 12px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--ink)}
button{font:inherit;font-weight:600;padding:12px;border:0;border-radius:10px;background:linear-gradient(180deg,#2563eb,#1d4ed8);color:#fff;cursor:pointer}
#err{color:var(--bad);min-height:1.4em}
</style></head><body>
<form id="f"><h1><i></i>Lar Central</h1>__BODY__</form>
<script>
const f=document.getElementById('f'),e=document.getElementById('err');
if(e)f.addEventListener('submit',async ev=>{ev.preventDefault();const p2=document.getElementById('pw2');
  if(p2&&p2.value!==document.getElementById('pw').value){e.textContent='As duas senhas não são iguais.';return}
  e.textContent='Entrando…';
  try{const r=await fetch(p2?'/api/access/setup':'/api/login',{method:'POST',credentials:'same-origin',headers:{'X-Lar':'1','Content-Type':'application/json'},body:JSON.stringify({user:(document.getElementById('usr')||{}).value||'',password:document.getElementById('pw').value,code:(document.getElementById('otp')||{}).value||''})});
    const j=await r.json();if(r.ok&&!j.error)location.reload();else{e.textContent=j.error||'Não deu certo.';const o=document.getElementById('otp');if(j.need2fa&&o){o.hidden=false;o.focus();o.select()}}}catch(x){e.textContent='Sem resposta do servidor.'}});
</script></body></html>
'@
function Login-Page {
  $body = if (@(Users).Count) {
    '<p>Entre com o seu usuário e a sua senha.</p><input id="usr" autocomplete="username" autocapitalize="none" spellcheck="false" autofocus aria-label="Usuário" placeholder="Usuário"><input id="pw" type="password" autocomplete="current-password" aria-label="Senha" placeholder="Senha"><input id="otp" hidden inputmode="numeric" autocomplete="one-time-code" maxlength="9" aria-label="Código do autenticador" placeholder="Código de 6 dígitos"><button>Entrar</button><div id="err" role="alert"></div>'
  } elseif ($Cfg.access.hash) {
    '<p>Digite a senha da casa para continuar.</p><input id="pw" type="password" autocomplete="current-password" autofocus aria-label="Senha"><button>Entrar</button><div id="err" role="alert"></div>'
  } elseif ($Headless) {
    '<p>Primeira vez aqui. Crie a <b>senha da casa</b>: ela protege o painel e será pedida em cada aparelho.</p><input id="pw" type="password" autocomplete="new-password" autofocus aria-label="Nova senha" placeholder="Nova senha (6 ou mais caracteres)"><input id="pw2" type="password" autocomplete="new-password" aria-label="Repita a senha" placeholder="Repita a senha"><button>Criar senha e entrar</button><div id="err" role="alert"></div>'
  } else {
    '<p>O acesso pela rede ainda não foi liberado.</p><p>No computador onde o Lar Central está instalado, abra o painel, vá em <b>Ajustes</b> e defina uma senha.</p>'
  }
  $LoginHtml.Replace('__BODY__', $body).Replace('__APPHEAD__', $AppHead)
}

# =====================================================================
#  SERVIDOR HTTP
# =====================================================================
function Status {
  @{
    tuya    = @{ configured = [bool]$Cfg.tuya.accessId; accessId = [string]$Cfg.tuya.accessId; region = [string]$Cfg.tuya.region
                 count = @($Tuya.devices).Count; unsupported = @($Tuya.unsupported); last = $Tuya.last; error = $Tuya.error; every = $TuyaEvery
                 scenes = @($Tuya.scenes).Count; automations = @($Tuya.autos).Count; rooms = @($Tuya.rooms.Values | Select-Object -Unique).Count
                 rulesLast = $Tuya.rulesLast; rulesError = $Tuya.rulesError }
    ewelink = @{ configured = [bool]$Cfg.ewelink.appId; appId = [string]$Cfg.ewelink.appId; redirectUrl = [string]$Cfg.ewelink.redirectUrl
                 loggedIn = [bool]$Cfg.ewelink.atEnc; region = [string]$Cfg.ewelink.region
                 count = @($Ew.devices).Count; unsupported = @($Ew.unsupported); last = $Ew.last; error = $Ew.error; every = $EwEvery }
    unifi    = @{ configured = [bool]($Cfg.unifi.host -and $Cfg.unifi.passEnc); host = [string]$Cfg.unifi.host; user = [string]$Cfg.unifi.user
                  name = [string]$Cfg.unifi.name; model = [string]$Cfg.unifi.model; error = $Uni.error; last = $Uni.last; wan = $Uni.wanOk
                  mode = $(if ($Cfg.unifi.keyEnc) { 'key' } else { 'login' }); canBlock = ($Uni.classic -ne $false)
                  clients = @($Uni.clients).Count; tracked = @($Cfg.unifi.track | Where-Object { $_ }).Count; pin = $(if ($Cfg.unifi.pin) { ([string]$Cfg.unifi.pin).Substring(0, 16) } else { '' }) }
    telegram = @{ configured = [bool]$Cfg.telegram.tokenEnc; bot = [string]$Cfg.telegram.bot; chat = [string]$Cfg.telegram.chatName; ready = (Tg-Ready)
                  enabled = [bool]$Cfg.telegram.enabled; cooldown = [int]$Cfg.telegram.cooldown; winEnabled = [bool]$Cfg.telegram.winEnabled
                  after = [string]$Cfg.telegram.after; before = [string]$Cfg.telegram.before }
    ha      = @{ configured = [bool]($Cfg.ha.url -and $Cfg.ha.tokenEnc); url = [string]$Cfg.ha.url; mode = $(if ($Cfg.ha.mode -eq 'all') { 'all' } else { 'sonoff' })
                 version = $Ha.version; last = $Ha.last; error = $Ha.error; count = @($Ha.devices).Count; sonoff = $Ha.sonoff; tuya = $Ha.tuya
                 cams = @(foreach ($c in $Ha.camIds) { $s = $Ha.states["camera.$c"]; $m = $Ha.meta["camera.$c"]; @{ id = "camera.$c"; key = $c; name = [string]$s.attributes.friendly_name; state = [string]$s.state; area = $(if ($m) { [string]$m.area } else { '' }); vendor = $(if ($m -and $m.src) { $HaBrands[$m.src] } else { 'Home Assistant' }) } }) }
    alexa   = @{ enabled = [bool]$Cfg.alexa.enabled; port80 = [bool]$Net.hue; ssdp = [bool]$Hue.sock; error = $Hue.error; lastHit = $Hue.lastHit; lastFrom = $Hue.lastFrom
                 count = @(Hue-Items | Where-Object { $_.on }).Count }
    cams    = @{ configured = $Cams.devs.Count -gt 0; live = (G2-Live); liveInstalled = (Test-Path $G2.exe); liveError = $G2.error
                 list = @($Cams.devs.Values | Sort-Object name | ForEach-Object { $inf = $CamShared.info[$_.id]
                          @{ id = $_.id; name = $_.name; ip = $_.ip; port = $_.port; user = $_.user; model = $_.model; online = [bool]$_.online; error = $_.error
                          loss = $(if ($inf -and $null -ne $inf.loss) { @($inf.loss.Keys) } else { $null }); rec = $(if ($inf) { @($inf.rec) } else { @() }); storage = $(if ($inf) { $inf.storage } else { $null })
                          channels = @($_.channels | ForEach-Object { @{ n = $_.n; name = $_.name } }) } }) }
    spotify = (Sp-Status)
    gree    = @{ configured = [bool]$Cfg.gree.enabled; count = @(Gree-Devices).Count; last = $Gree.last; error = $Gree.error; every = $GreeEvery
                 list = @($Gree.devs.Values | ForEach-Object { @{ name = $_.name; ip = $_.ip; mac = $_.mac; paired = [bool]$_.key; online = [bool]$_.online; error = $_.error; v = $_.v } }) }
  }
}
function All-Remote { @($(if (@($Ha.devices | Where-Object { $_.vendor -eq 'Tuya' }).Count) { @() } else { @($Tuya.devices) }) + @($Ew.devices) + @(Gree-Devices) + @(Cam-Devices) + @(Uni-Devices) + @(Amp-Devices) + @(Tv-Devices) + @(Jbl-Devices) + @(Sp-Devices) + @($Ha.devices)) }
function All-Devices { if ($House.st) { Engine-Merge }; @{ devices = (All-Remote); cloudScenes = @($Tuya.scenes); cloudAutomations = @($Tuya.autos); status = (Status) } }
function Try-TuyaSync([bool]$rules = $false) {
  $Tuya.tried = NowMs
  try {
    Tuya-Sync
    if ($rules -or ((NowMs) - $Tuya.rulesLast) / 1000 -ge $RulesEvery) { Tuya-SyncRules }
  } catch {
    $Tuya.error = $_.Exception.Message; Write-Host "  Tuya: $($Tuya.error)" -ForegroundColor Yellow
    # chave errada não se resolve sozinha: espera 30 min antes de tentar de novo (ou até salvar chaves novas)
    if ($Tuya.error -match 'código (1004|2009|1106)') { $Tuya.tried = (NowMs) + 1800000 }
  }
}
function Try-EwSync { $Ew.tried = NowMs; try { Ew-Sync } catch { $Ew.error = $_.Exception.Message; Write-Host "  eWeLink: $($Ew.error)" -ForegroundColor Yellow } }
function Sync-IfDue([bool]$force) {
  $now = NowMs
  if ($Cfg.tuya.accessId -and ($now - $Tuya.tried) / 1000 -ge $MinForce) {
    $age = ($now - $Tuya.last) / 1000
    if ($age -ge $TuyaEvery -or $force) { Try-TuyaSync }
  }
  if ($Cfg.ewelink.atEnc -and ($now - $Ew.tried) / 1000 -ge $MinForce) {
    $age = ($now - $Ew.last) / 1000
    if ($age -ge $EwEvery -or $force) { Try-EwSync }
  }
  if ($Cfg.gree.enabled) { try { Gree-Poll } catch { $Gree.error = $_.Exception.Message } }
  if ($Amp.devs.Count) { Amp-Poll }   # amplificador: a cada 5 s
  if ($Tv.pair) { Tv-PairTick }
  if ($Tv.devs.Count) { Tv-Poll }   # TV LG: a cada 8 s
  if (Sp-Ready) { Sp-Poll }   # Spotify: a cada 5 s
  if ($Cfg.unifi.host -and $Cfg.unifi.passEnc -and ($now - $Uni.tried) -ge 20000) { Try-UniSync }   # rede: a cada 20 s
  if ($Cfg.ha.url -and $Cfg.ha.tokenEnc -and ($now - $Ha.tried) -ge $HaEvery) { Try-HaSync }   # Home Assistant: a cada 5 s (rede de casa)
}
function Send($ctx, [int]$code, $obj, [string]$type = 'application/json; charset=utf-8') {
  $bytes = if ($obj -is [byte[]]) { $obj } elseif ($obj -is [string]) { $Utf8.GetBytes($obj) } else { $Utf8.GetBytes((ConvertTo-Json -InputObject $obj -Depth 8 -Compress)) }
  $res = $ctx.Response
  $res.StatusCode = $code; $res.ContentType = $type
  $res.Headers['Cache-Control'] = 'no-store'
  $res.Headers['X-Content-Type-Options'] = 'nosniff'; $res.Headers['X-Frame-Options'] = 'DENY'; $res.Headers['Referrer-Policy'] = 'no-referrer'
  $res.ContentLength64 = $bytes.Length
  $res.OutputStream.Write($bytes, 0, $bytes.Length); $res.OutputStream.Close()
}
# lê o corpo do pedido com limite de tamanho e de tempo: o servidor atende um pedido por vez, então quem manda devagar (ou demais) é desconectado
function Read-Body($ctx, [int64]$max = 8MB, [int]$ms = 10000) {
  $req = $ctx.Request
  if ($req.ContentLength64 -gt $max) { Send $ctx 413 @{ error = 'Pedido grande demais.' }; return $null }
  $mem = New-Object IO.MemoryStream; $buf = New-Object byte[] 65536; $sw = [Diagnostics.Stopwatch]::StartNew(); $s = $req.InputStream
  while ($true) {
    $left = $ms - $sw.ElapsedMilliseconds
    if ($left -le 0) { $ctx.Response.Abort(); return $null }
    $t = $s.ReadAsync($buf, 0, $buf.Length)
    if (-not $t.Wait([int]$left)) { $ctx.Response.Abort(); return $null }
    $n = $t.Result; if ($n -le 0) { break }
    if ($mem.Length + $n -gt $max) { $ctx.Response.Abort(); return $null }   # envio em partes (chunked) não informa o tamanho
    $mem.Write($buf, 0, $n)
  }
  $Utf8.GetString($mem.ToArray())
}
function Props($o) { $h = @{}; if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }; $h }

# cabeçalho do painel: também faz o Lar Central virar "aplicativo" no tablet (adicionar à tela inicial abre em tela cheia)
$AppHead = '<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#0a1424"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"><meta name="apple-mobile-web-app-title" content="Lar Central"><link rel="apple-touch-icon" href="/icon-192.png"><link rel="icon" href="/icon-192.png">'
$Preface = '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' + $AppHead + '<script>window.LAR_SERVER=true</script>'
$AppIcons = @{ '192' = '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'; '512' = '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BRkAALAgAwAAFmQAAMCCDAAAWJABAAALMgAAYEEGAAAsyAAAgAUZAACwIAMAABZkAADAggwAAFiQAQAACzIAAGBBBgAALMgAAIAFGQAAsCADAAAWZAAAwIIMAABYkAEAAAsyAABgQQYAACzIAACABRkAALAgAwAAFmQAAMCCDAAAWJABAAALMgAAYEEGAAAsyAAAgAUZAACwIAMAABZkAADAggwAAFiQAQAACzIAAGBBBgAALMgAAIAFGQAAsCADAAAWZAAAwIIMAABYkAEAAAsyAABgQQYAACzIAACABRkAALAgAwAAFmQAAMCCDAAAWJABAAALMgAAYEEGAAAsyAAAgAUZAACwIAMAABZkAADAggwAAFiQAQAACzIAAGBBBgAALMgAAIAFGQAAsCADAAAWZAAAwIIMAABYkAEAAAsyAABgQQYAACzIAACABRkAALAgAwAAFmQAAMCCDAAAWJABAAALMgAAYEEGAAAsyAAAgAUZAACwIAMAABZkAADAggwAAFiQAQAACzIAAGBBBgAALMgAAIAFGQAAsCADAAAWZAAAwIIMAABYkAEAAAsyAABgQQYAACzIAACABRkAALAgAwAAFmQAAMCCDAAAWJABAAALMgAAYEEGAAAsyAAAgAUZAACwIAMAABZkAADAggwAAFiQAQAACzIAAGBBBgAALMgAAIAFGQAAsCADAAAWZAAAwIIMAABYkAEAAAsyAABgQQYAACzIAACABRkAALAgAwAAFmQAAMCCDAAAWJABAAALMgAAYEEGAAAsyAAAgAUZAACwIAMAABZkAADAggwAAFjQ/wcQa5xNbv5l+QAAAABJRU5ErkJggg==' }
$AppManifest = '{"name":"Lar Central","short_name":"Lar Central","description":"Automação da casa","start_url":"/","scope":"/","display":"fullscreen","display_override":["fullscreen","standalone"],"orientation":"any","background_color":"#0a1424","theme_color":"#0a1424","lang":"pt-BR","icons":[{"src":"/icon-192.png","sizes":"192x192","type":"image/png","purpose":"any maskable"},{"src":"/icon-512.png","sizes":"512x512","type":"image/png","purpose":"any maskable"}]}'
function Handle($ctx) {
  $req = $ctx.Request; $path = $req.Url.AbsolutePath; $m = $req.HttpMethod
  if ($req.LocalEndPoint.Port -eq 80) { Hue-Handle $ctx $path; return }   # porta 80 = só a ponte da Alexa
  if ($path -like '/hue/*' -and -not $Headless -and [Net.IPAddress]::IsLoopback($req.RemoteEndPoint.Address)) { Hue-Handle $ctx $path.Substring(4); return }   # teste da ponte, só neste PC
  $hostName = ([string]$req.Headers['Host']) -replace ':\d+$', ''
  if (-not (Host-Allowed $hostName)) { Send $ctx 403 @{ error = 'Endereço não permitido.' }; return }
  # manifesto e ícones do "aplicativo" (públicos, sem dados da casa)
  if ($m -eq 'GET' -and $path -eq '/manifest.webmanifest') { Send $ctx 200 $AppManifest 'application/manifest+json; charset=utf-8'; return }
  if ($m -eq 'GET' -and $path -match '^/icon-(192|512)\.png$') { Send $ctx 200 ([Convert]::FromBase64String($AppIcons[$Matches[1]])) 'image/png'; return }
  $remoteIp = $req.RemoteEndPoint.Address
  # no CasaOS (rede do host), "localhost" também pode ser outro app do mesmo servidor: lá ninguém entra sem senha
  $loop = [Net.IPAddress]::IsLoopback($remoteIp) -and -not $env:LAR_NOLOOP -and -not $Headless   # LAR_NOLOOP=1: testes tratam este PC como um aparelho da rede
  $sess = if ($loop) { $null } else { Session-Get $req }
  $script:Me = $null
  if ($loop) { $script:Me = @{ id = ''; name = 'Este computador'; role = 'admin'; login = '' } }
  elseif ($sess) {
    if ($sess.u) { $u = User-ById ([string]$sess.u); if ($u) { $script:Me = @{ id = [string]$u.id; name = [string]$u.name; role = [string]$u.role; login = [string]$u.login; totp = [bool]$u.totpOn } } }
    elseif (@(Users).Count -eq 0) { $script:Me = @{ id = ''; name = 'Casa'; role = 'admin'; login = '' } }   # senha antiga da casa: vale até criar os usuários
  }
  $authed = [bool]$script:Me
  # "local" = pode administrar (senha, backup, usuários). No Windows: só no próprio PC ou administrador no contêiner.
  $local = $loop -or ($Headless -and $authed -and $script:Me.role -eq 'admin')

  if ($m -eq 'GET' -and ($path -eq '/' -or $path -eq '/index.html')) {
    if (-not $authed) { Send $ctx 200 ($Utf8.GetBytes((Login-Page))) 'text/html; charset=utf-8'; return }
    if (-not (Test-Path $HtmlPath)) { Send $ctx 404 @{ error = 'lar-central.html não está na mesma pasta do servidor.' }; return }
    Send $ctx 200 ($Utf8.GetBytes($Preface + [IO.File]::ReadAllText($HtmlPath, $Utf8))) 'text/html; charset=utf-8'; return
  }
  if ($m -eq 'GET' -and $path -eq '/painel') {   # painel leve para tablets antigos (Android 4.4): mesmo login, tela simples
    if (-not $authed) { Send $ctx 200 ($Utf8.GetBytes((Login-Page))) 'text/html; charset=utf-8'; return }
    $pp = Join-Path $Root 'lar-central-painel.html'; if (-not (Test-Path $pp)) { Send $ctx 404 @{ error = 'lar-central-painel.html não está na pasta do servidor.' }; return }
    $head = '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="mobile-web-app-capable" content="yes"><meta name="theme-color" content="#0b1629"><link rel="icon" href="/icon-192.png"><title>Lar Central</title></head><body>'
    Send $ctx 200 ($Utf8.GetBytes($head + [IO.File]::ReadAllText($pp, $Utf8) + '</body></html>')) 'text/html; charset=utf-8'; return
  }  if ($path -notlike '/api/*') { Send $ctx 404 @{ error = 'Não encontrado.' }; return }
  # pacote de backup: também é um link comum, com código de uso único, e só neste PC
  if ($m -eq 'GET' -and $path -eq '/api/backup/pkg') {
    $t = [string]$req.QueryString['t']; $d = $PkgTokens[$t]; $PkgTokens.Remove($t)
    if (-not $local -or -not $d -or $d.exp -lt (NowMs) -or -not (Test-Path $d.path)) { Send $ctx 403 @{ error = 'Link vencido. Gere o pacote de novo.' }; return }
    $res = $ctx.Response; $res.ContentType = 'application/zip'; $res.AddHeader('Content-Disposition', "attachment; filename=`"$(Split-Path $d.path -Leaf)`"")
    $fs = [IO.File]::OpenRead($d.path); try { $res.ContentLength64 = $fs.Length; $fs.CopyTo($res.OutputStream) } finally { $fs.Close(); $res.OutputStream.Close() }
    return
  }
  # download de gravação: é aberto como link comum (sem o cabeçalho X-Lar), então exige um código de uso único
  if ($m -eq 'GET' -and $path -eq '/api/cam/dl') {
    $t = [string]$req.QueryString['t']; $d = $DlTokens[$t]; $DlTokens.Remove($t)
    if (-not $authed -or -not $d -or $d.exp -lt (NowMs)) { Send $ctx 403 @{ error = 'Link de download vencido. Toque em Baixar de novo.' }; return }
    $c = $Cams.devs[$d.id]; if (-not $c) { Send $ctx 404 @{ error = 'Câmera não encontrada.' }; return }
    Start-Worker $DlWorker @($ctx, $c.ip, $c.port, $c.user, (Unprotect $c.passEnc), $d.ch, $d.start, $d.end, $d.name)
    return
  }
  # o cabeçalho X-Lar impede que outros sites mandem comandos para cá pelo seu navegador
  if ($req.Headers['X-Lar'] -ne '1') { Send $ctx 403 @{ error = 'Requisição recusada.' }; return }
  $b = @{}
  if ($m -eq 'POST') {
    $txt = Read-Body $ctx; if ($null -eq $txt) { return }
    if ($txt) { $b = Props ($txt | ConvertFrom-Json) }
  }

  # primeira vez no contêiner (sem tela): quem abrir o painel cria a senha da casa
  if ("$m $path" -eq 'POST /api/access/setup') {
    if (-not $Headless -or $Cfg.access.hash -or @(Users).Count) { Send $ctx 403 @{ error = 'A senha da casa já foi criada. Entre com ela.' }; return }
    $pw = [string]$b.password; if ($pw.Length -lt 8) { Send $ctx 400 @{ error = 'Use pelo menos 8 caracteres.' }; return }
    $salt = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
    $Cfg.access.salt = [Convert]::ToBase64String($salt); $Cfg.access.hash = Hash-Password $pw $Cfg.access.salt
    $tok = Random-Token; $Cfg.access.sessions = @(@{ h = (Sha256Hex $tok); exp = (NowMs) + [int64]7776000000 }); Save-Cfg
    $ctx.Response.Headers.Add('Set-Cookie', "lar_sess=$tok; Path=/; HttpOnly; SameSite=Strict; Max-Age=7776000")
    Write-Host "  Senha da casa criada por $remoteIp" -ForegroundColor Cyan
    Send $ctx 200 @{ ok = $true }; return
  }
  if ("$m $path" -eq 'POST /api/login') {
    $ip = [string]$remoteIp; $now = NowMs; $f = $Fails[$ip]
    if ($f -and $f.until -gt $now) { Send $ctx 429 @{ error = "Muitas tentativas. Espere $([math]::Ceiling(($f.until - $now) / 1000)) segundos." }; return }
    $usr = $null
    if (@(Users).Count) {
      $lg = ([string]$b.user).Trim().ToLower()
      $usr = Users | Where-Object { ([string]$_.login).ToLower() -eq $lg } | Select-Object -First 1
      if ($usr) { $okPw = (Hash-Password ([string]$b.password) $usr.salt) -eq $usr.hash }
      else { [void](Hash-Password ([string]$b.password) 'AAAAAAAAAAAAAAAAAAAAAA=='); $okPw = $false }   # mesmo tempo com ou sem usuário
    } else {
      if (-not $Cfg.access.hash) { Send $ctx 403 @{ error = 'O acesso pela rede ainda não foi liberado.' }; return }
      $okPw = (Hash-Password ([string]$b.password) $Cfg.access.salt) -eq $Cfg.access.hash
    }
    if (-not $okPw) {
      if (-not $f) { $f = @{ n = 0; until = 0 }; $Fails[$ip] = $f }
      $f.n++; if ($f.n -ge 5) { $f.until = $now + 60000 * [math]::Pow(2, [math]::Min(6, $f.n - 5)); }
      Send $ctx 401 @{ error = $(if (@(Users).Count) { 'Usuário ou senha incorretos.' } else { 'Senha incorreta.' }) }; return
    }
    if ($usr -and $usr.totpOn) {
      $code = ([string]$b.code) -replace '\s', ''
      if (-not $code) { Send $ctx 401 @{ need2fa = $true; error = 'Digite o código de 6 dígitos do aplicativo autenticador.' }; return }
      $step = Totp-Check (Unprotect ([string]$usr.totpEnc)) $code ([int64]$usr.totpLast)
      $okRec = $false
      if ($step -lt 0) {   # código de emergência (uso único)
        $hc = Sha256Hex ($code.ToUpper() -replace '[^A-Z0-9]', '')
        if (@($usr.recovery) -contains $hc) { $okRec = $true; $usr.recovery = @(@($usr.recovery) | Where-Object { $_ -ne $hc }) }
      }
      if ($step -lt 0 -and -not $okRec) {
        if (-not $f) { $f = @{ n = 0; until = 0 }; $Fails[$ip] = $f }
        $f.n++; if ($f.n -ge 5) { $f.until = $now + 60000 * [math]::Pow(2, [math]::Min(6, $f.n - 5)) }
        Send $ctx 401 @{ need2fa = $true; error = 'Código incorreto ou vencido. Use o código que está aparecendo agora no aplicativo.' }; return
      }
      if ($step -ge 0) { $usr.totpLast = $step }
      if ($okRec) { Write-Host "  $($usr.name) entrou com um código de emergência" -ForegroundColor Yellow }
    }
    $Fails.Remove($ip)
    $tok = Random-Token
    $keep = @(@($Cfg.access.sessions) | Where-Object { $_ -and [int64]$_.exp -gt $now })
    $Cfg.access.sessions = @($keep) + @(@{ h = (Sha256Hex $tok); exp = $now + [int64]7776000000; u = $(if ($usr) { [string]$usr.id } else { '' }) })
    if ($usr) { $usr.last = $now }
    Save-Cfg
    $ctx.Response.Headers.Add('Set-Cookie', "lar_sess=$tok; Path=/; HttpOnly; SameSite=Strict; Max-Age=7776000")
    Write-Host "  Novo acesso pela rede: $ip$(if ($usr) { " ($($usr.name))" })" -ForegroundColor Cyan
    Send $ctx 200 @{ ok = $true }; return
  }
  if (-not $authed) { Send $ctx 401 @{ error = 'Entre com a senha da casa.' }; return }
  # morador usa a casa, mas não muda configurações
  if ($script:Me.role -ne 'admin') {
    if ($MoradorRoutes -notcontains "$m $path") { Send $ctx 403 @{ error = 'Só um administrador pode fazer isso.' }; return }
    if ("$m $path" -eq 'POST /api/action' -and $MoradorActions -notcontains [string]$b.type) { Send $ctx 403 @{ error = 'Só um administrador pode mudar aparelhos, cômodos, cenas e automações.' }; return }
  }

  switch ("$m $path") {
    'GET /api/state' { $since = -1; [void][int]::TryParse([string]$req.QueryString['since'], [ref]$since); Send $ctx 200 (State-Response $since $local); return }
    'POST /api/state/init' {
      if (-not $House.st) { $House.st = Normalize-State (To-HT $b.state); Log-Event 'A casa passou a ser guardada neste computador' 'system'; Engine-Merge; Save-State }
      Send $ctx 200 (State-Response -1 $local); return
    }
    'POST /api/action' {
      if (-not $House.st) { throw 'A casa ainda não foi carregada.' }
      Do-Action $b; Send $ctx 200 (State-Response -1 $local); return
    }
    'POST /api/logout' {
      $c = $req.Cookies['lar_sess']
      if ($c) { $h = Sha256Hex $c.Value; $Cfg.access.sessions = @(@($Cfg.access.sessions) | Where-Object { $_ -and $_.h -ne $h }); Save-Cfg }
      $ctx.Response.Headers.Add('Set-Cookie', 'lar_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0')
      Send $ctx 200 @{ ok = $true }; return
    }
    'GET /api/me' { Send $ctx 200 @{ me = $script:Me }; return }
    'POST /api/me/password' {
      if (-not $script:Me.id) { throw 'Esta sessão não tem usuário próprio.' }
      $u = User-ById $script:Me.id
      if ((Hash-Password ([string]$b.old) $u.salt) -ne $u.hash) { throw 'A senha atual não confere.' }
      if (([string]$b.password).Length -lt 8) { throw 'Use pelo menos 8 caracteres.' }
      $salt = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
      $u.salt = [Convert]::ToBase64String($salt); $u.hash = Hash-Password ([string]$b.password) $u.salt; Save-Cfg
      Log-Event "$($u.name) trocou a própria senha" 'system'; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/me/2fa/start' {
      if (-not $script:Me.id) { throw 'Crie o seu usuário em Ajustes → Usuários antes de ativar as duas etapas.' }
      $key = New-Object byte[] 20; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key); $sec = B32-Enc $key
      $TotpPending[$script:Me.id] = @{ secret = $sec; exp = (NowMs) + 600000 }
      $label = [Uri]::EscapeDataString("Lar Central:$($script:Me.login)")
      Send $ctx 200 @{ secret = $sec; uri = "otpauth://totp/${label}?secret=$sec&issuer=Lar%20Central&digits=6&period=30" }; return
    }
    'POST /api/me/2fa/confirm' {
      $pend = $TotpPending[[string]$script:Me.id]
      if (-not $pend -or $pend.exp -lt (NowMs)) { throw 'O QR code venceu. Toque em Ativar de novo.' }
      $step = Totp-Check $pend.secret ([string]$b.code)
      if ($step -lt 0) { throw 'Código incorreto. Confira se o relógio do celular está certo e use o código que está aparecendo agora.' }
      $u = User-ById $script:Me.id
      $codes = @(1..8 | ForEach-Object { $r = (Random-Token).ToUpper() -replace '[^A-Z0-9]', ''; $r.Substring(0, 4) + '-' + $r.Substring(4, 4) })
      $set = @{ totpEnc = (Protect $pend.secret); totpOn = $true; totpLast = $step; recovery = @($codes | ForEach-Object { Sha256Hex ($_ -replace '-', '') }) }
      foreach ($k in $set.Keys) { if ($u -is [hashtable]) { $u[$k] = $set[$k] } else { $u | Add-Member -NotePropertyName $k -NotePropertyValue $set[$k] -Force } }
      $TotpPending.Remove([string]$script:Me.id)
      # os outros aparelhos dessa pessoa precisam entrar de novo, agora com o código
      $Cfg.access.sessions = @(@($Cfg.access.sessions) | Where-Object { $_ -and ([string]$_.u -ne [string]$u.id -or ($sess -and $_.h -eq $sess.h)) })
      Save-Cfg
      Log-Event "$($u.name) ativou a verificação em duas etapas (os outros aparelhos saíram)" 'system'
      Send $ctx 200 @{ ok = $true; recovery = $codes }; return
    }
    'POST /api/me/2fa/disable' {
      $u = User-ById $script:Me.id; if (-not $u) { throw 'Usuário não encontrado.' }
      if ((Hash-Password ([string]$b.password) $u.salt) -ne $u.hash) { throw 'Senha incorreta.' }
      foreach ($k in 'totpOn', 'totpEnc', 'recovery', 'totpLast') { if ($u -is [hashtable]) { $u.Remove($k) } else { $u.PSObject.Properties.Remove($k) } }
      Save-Cfg; Log-Event "$($u.name) desligou a verificação em duas etapas" 'system'; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/clientlog' {
      $cut = { param($s, $n) $s = [string]$s -replace '[\r\n]', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
      $now = NowMs; if ($now - [int64]$ClientLog.t -gt 60000) { $ClientLog.t = $now; $ClientLog.n = 0 }
      $ClientLog.n++; if ($ClientLog.n -le 30) { Write-Host "  Erro no navegador de $($script:Me.name) [$(& $cut $b.ua 160)] tela $(& $cut $b.view 20): $(& $cut $b.msg 300) @ $(& $cut $b.where 120)" -ForegroundColor Yellow }
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/me/logout-others' {
      if (-not $script:Me.id) { throw 'Esta sessão não tem usuário próprio.' }
      $before = @($Cfg.access.sessions).Count
      $Cfg.access.sessions = @(@($Cfg.access.sessions) | Where-Object { $_ -and ([string]$_.u -ne [string]$script:Me.id -or ($sess -and $_.h -eq $sess.h)) })
      Save-Cfg; $n = $before - @($Cfg.access.sessions).Count
      Log-Event "$($script:Me.name) saiu de $n outro(s) aparelho(s)" 'system'
      Send $ctx 200 @{ ok = $true; count = $n }; return
    }
    'GET /api/me/sessions' {
      $now = NowMs
      Send $ctx 200 @{ count = @(@($Cfg.access.sessions) | Where-Object { $_ -and [string]$_.u -eq [string]$script:Me.id -and [int64]$_.exp -gt $now }).Count }; return
    }
    'POST /api/users/2fa-reset' {
      if (-not $local) { throw 'Só um administrador pode fazer isso.' }
      $u = User-ById ([string]$b.id); if (-not $u) { throw 'Usuário não encontrado.' }
      foreach ($k in 'totpOn', 'totpEnc', 'recovery', 'totpLast') { if ($u -is [hashtable]) { $u.Remove($k) } else { $u.PSObject.Properties.Remove($k) } }
      Save-Cfg; Log-Event "Verificação em duas etapas de $($u.name) desligada por $($script:Me.name)" 'system'
      Send $ctx 200 @{ users = @(Users | Sort-Object { $_.name } | ForEach-Object { User-Public $_ }) }; return
    }
    'GET /api/users' {
      if (-not $local) { throw 'Só um administrador pode ver os usuários.' }
      Send $ctx 200 @{ users = @(Users | Sort-Object { $_.name } | ForEach-Object { User-Public $_ }); me = $script:Me }; return
    }
    'POST /api/users/save' {
      if (-not $local) { throw 'Só um administrador pode cadastrar usuários.' }
      $name = ([string]$b.name).Trim(); $login = ([string]$b.login).Trim().ToLower(); $role = $(if ($b.role -eq 'morador') { 'morador' } else { 'admin' })
      if (-not $name) { throw 'Informe o nome.' }
      if ($login -notmatch '^[a-z0-9._-]{3,32}$') { throw 'O usuário precisa ter de 3 a 32 letras, números, ponto, traço ou sublinhado, sem espaço nem acento.' }
      $list = New-Object System.Collections.ArrayList; foreach ($x in Users) { [void]$list.Add($x) }
      $u = if ($b.id) { $list | Where-Object { [string]$_.id -eq [string]$b.id } | Select-Object -First 1 } else { $null }
      if ($b.id -and -not $u) { throw 'Usuário não encontrado.' }
      if ($list | Where-Object { ([string]$_.login).ToLower() -eq $login -and [string]$_.id -ne [string]$b.id }) { throw "Já existe alguém com o usuário «$login»." }
      if (-not $u -and $list.Count -eq 0 -and $role -ne 'admin') { throw 'O primeiro usuário precisa ser administrador.' }
      if ($u -and $u.role -eq 'admin' -and $role -ne 'admin' -and @($list | Where-Object { $_.role -eq 'admin' }).Count -le 1) { throw 'Precisa sobrar pelo menos um administrador.' }
      $pw = [string]$b.password
      if (-not $u -and $pw.Length -lt 8) { throw 'A senha precisa ter pelo menos 8 caracteres.' }
      if ($u -and $pw -and $pw.Length -lt 8) { throw 'A senha nova precisa ter pelo menos 8 caracteres.' }
      if (-not $u) { $u = @{ id = (Random-Token).Substring(0, 12); created = NowMs; last = 0 }; [void]$list.Add($u) }
      $u.name = $name; $u.login = $login; $u.role = $role
      if ($pw) { $salt = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt); $u.salt = [Convert]::ToBase64String($salt); $u.hash = Hash-Password $pw $u.salt
                 $Cfg.access.sessions = @(@($Cfg.access.sessions) | Where-Object { $_ -and [string]$_.u -ne [string]$u.id }) }   # senha nova: sai dos outros aparelhos
      $Cfg.access.users = @($list); Save-Cfg
      Log-Event "Usuário «$name» ($(if ($role -eq 'admin') { 'administrador' } else { 'morador' })) salvo por $($script:Me.name)" 'system'
      Send $ctx 200 @{ users = @(Users | Sort-Object { $_.name } | ForEach-Object { User-Public $_ }) }; return
    }
    'POST /api/users/delete' {
      if (-not $local) { throw 'Só um administrador pode remover usuários.' }
      $u = User-ById ([string]$b.id); if (-not $u) { throw 'Usuário não encontrado.' }
      if ($u.role -eq 'admin' -and @(Users | Where-Object { $_.role -eq 'admin' }).Count -le 1) { throw 'Não dá para remover o último administrador.' }
      $Cfg.access.users = @(Users | Where-Object { [string]$_.id -ne [string]$u.id })
      $Cfg.access.sessions = @(@($Cfg.access.sessions) | Where-Object { $_ -and [string]$_.u -ne [string]$u.id })
      Save-Cfg; Log-Event "Usuário «$($u.name)» removido por $($script:Me.name)" 'system'
      Send $ctx 200 @{ users = @(Users | Sort-Object { $_.name } | ForEach-Object { User-Public $_ }) }; return
    }
    'POST /api/access/password' {
      if (-not $local) { throw 'A senha só pode ser trocada no próprio computador do servidor.' }
      $pw = [string]$b.password
      if ($pw.Length -lt 8) { throw 'Use pelo menos 8 caracteres.' }
      $salt = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
      $Cfg.access.salt = [Convert]::ToBase64String($salt); $Cfg.access.hash = Hash-Password $pw $Cfg.access.salt
      $Cfg.access.sessions = @()   # senha nova: quem estava conectado pela rede precisa entrar de novo
      Save-Cfg; Send $ctx 200 @{ access = (Access-Info $local) }; return
    }
    'GET /api/backup/info' { Send $ctx 200 @{ backup = (Backup-Info) }; return }
    'POST /api/backup/create' {
      if (-not $local) { throw 'O backup só pode ser feito no próprio computador do servidor.' }
      if ($House.dirty) { Save-State }
      $r = Backup-Create ([string]$b.password); Log-Event 'Backup criptografado criado' 'system'
      Send $ctx 200 @{ backup = (Backup-Info) }; return
    }
    'POST /api/backup/package' {
      if (-not $local) { throw 'O pacote só pode ser gerado no próprio computador do servidor.' }
      if ($House.dirty) { Save-State }
      $r = Backup-Package ([string]$b.password); Log-Event "Pacote de backup criado: $($r.name)" 'system'
      Send $ctx 200 @{ pkg = $r; backup = (Backup-Info) }; return
    }
    'POST /api/backup/upload' {
      # traz para cá um backup feito em outro computador (o arquivo .lcb, ainda criptografado)
      if (-not $local) { throw 'Só quem administra o servidor pode enviar um backup.' }
      $txt = [string]$b.file; $f = $null
      try { $f = $txt | ConvertFrom-Json } catch { }
      if (-not $f -or $f.app -ne 'lar-central-backup' -or -not $f.data) { throw 'Esse arquivo não é um backup do Lar Central (.lcb).' }
      New-Item -ItemType Directory -Force $BackupDir | Out-Null
      if (Test-Path $BackupPath) { Copy-Item $BackupPath "$BackupPath.anterior" -Force }
      [IO.File]::WriteAllText($BackupPath, $txt, $Utf8)
      Send $ctx 200 @{ backup = (Backup-Info) }; return
    }
    'POST /api/backup/restore' {
      if (-not $local) { throw 'A restauração só pode ser feita no próprio computador do servidor.' }
      $bk = Backup-Read ([string]$b.password)
      # devolve as senhas à proteção deste PC e grava tudo; depois o servidor se reinicia sozinho
      $newCfg = Close-Secrets (To-HT $bk.config)
      if ($Headless -and $Cfg.access.hash) { $newCfg.access = $Cfg.access }   # no contêiner, continua valendo a senha da casa que você já criou aqui
      [IO.File]::WriteAllText($CfgPath, (ConvertTo-Json -InputObject $newCfg -Depth 10), $Utf8)
      $House.st = Normalize-State (To-HT $bk.state); Log-Event "Casa restaurada do backup de $($bk.created)" 'system'; Save-State
      Send $ctx 200 @{ ok = $true; created = [string]$bk.created }
      if ($IsWin -and -not $Headless) {
        $vbs = Join-Path $Root 'lar-central-oculto.vbs'
        Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', "Start-Sleep 4; Start-Process wscript.exe -ArgumentList '`"$vbs`"'"
      }   # no contêiner, o Docker (restart: unless-stopped) liga de novo sozinho
      $CamShared.stop = $true; G2-Stop; $listener.Stop(); exit 0
    }
    'POST /api/access/clear' {
      if (-not $local) { throw 'Isso só pode ser feito no próprio computador do servidor.' }
      if ($Headless) { throw 'No servidor (CasaOS) o acesso não pode ser apagado: quem abrisse o painel primeiro viraria o dono da casa. Para recuperar, use o arquivo desligar-2fa.txt ou troque as senhas em Usuários.' }
      $Cfg.access = @{}; Save-Cfg; Send $ctx 200 @{ access = (Access-Info $local) }; return
    }
    'GET /api/devices' { Sync-IfDue ($req.QueryString['force'] -eq '1'); Send $ctx 200 (All-Devices); return }
    'GET /api/status'  { Send $ctx 200 @{ status = (Status) }; return }

    'POST /api/tuya/config' {
      $id = ([string]$b.accessId).Trim(); $sec = ([string]$b.accessSecret).Trim(); $rg = [string]$b.region
      if (-not $id) { throw 'Informe o Access ID.' }
      if ($id -match '@' -or $id -notmatch '^[A-Za-z0-9]{10,40}$') { throw 'O Access ID não é o e-mail do app. É o código do projeto em iot.tuya.com (Cloud > seu projeto > Overview), só letras e números.' }
      if ($sec -and $sec -notmatch '^[A-Za-z0-9]{16,64}$') { throw 'O Access Secret não é a senha do app Smart Life. É o código do projeto em iot.tuya.com (Overview), só letras e números.' }
      if (-not $TuyaHosts.ContainsKey($rg)) { throw 'Escolha um data center.' }
      if (-not $sec -and -not $Cfg.tuya.secretEnc) { throw 'Informe o Access Secret.' }
      $Cfg.tuya.accessId = $id; $Cfg.tuya.region = $rg
      if ($sec) { $Cfg.tuya.secretEnc = Protect $sec }
      Save-Cfg; $Tuya.token = ''; Try-TuyaSync $true
      Send $ctx 200 (All-Devices); return
    }
    'POST /api/tuya/sync' { Try-TuyaSync $true; Send $ctx 200 (All-Devices); return }
    'POST /api/tuya/scene' {
      $p = Split-Rule ([string]$b.id)
      [void](Tuya-Call 'POST' "/v1.0/homes/$($p[1])/scenes/$($p[2])/trigger")
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/tuya/automation' {
      $p = Split-Rule ([string]$b.id); $on = [bool]$b.enabled
      [void](Tuya-Call 'PUT' "/v1.0/homes/$($p[1])/automations/$($p[2])/actions/$(if ($on) { 'enable' } else { 'disable' })")
      foreach ($a in $Tuya.autos) { if ($a.id -eq $b.id) { $a.enabled = $on } }
      Send $ctx 200 (All-Devices); return
    }
    'POST /api/tuya/disconnect' {
      $Cfg.tuya = @{}; Save-Cfg
      $Tuya.token = ''; $Tuya.raw = @{}; $Tuya.devices = @(); $Tuya.unsupported = @(); $Tuya.last = 0; $Tuya.error = $null
      $Tuya.rooms = @{}; $Tuya.scenes = @(); $Tuya.autos = @(); $Tuya.rulesLast = 0; $Tuya.rulesError = $null
      Send $ctx 200 (All-Devices); return
    }

    'POST /api/ewelink/config' {
      $id = ([string]$b.appId).Trim(); $sec = ([string]$b.appSecret).Trim(); $ru = ([string]$b.redirectUrl).Trim()
      if (-not $id) { throw 'Informe o App ID.' }
      if (-not $sec -and -not $Cfg.ewelink.secretEnc) { throw 'Informe o App Secret.' }
      if ($ru -notmatch '^https://') { throw 'A Redirect URL precisa começar com https://' }
      if ($id -ne $Cfg.ewelink.appId) { $Cfg.ewelink.atEnc = ''; $Cfg.ewelink.rtEnc = '' }
      $Cfg.ewelink.appId = $id; $Cfg.ewelink.redirectUrl = $ru
      if ($sec) { $Cfg.ewelink.secretEnc = Protect $sec }
      Save-Cfg; Send $ctx 200 (All-Devices); return
    }
    'POST /api/ewelink/login-url' { if (-not $Cfg.ewelink.appId) { throw 'Salve o App ID e o App Secret primeiro.' }; Send $ctx 200 @{ url = (Ew-LoginUrl) }; return }
    'POST /api/ewelink/code' { Ew-Exchange ([string]$b.text); Try-EwSync; Send $ctx 200 (All-Devices); return }
    'POST /api/ewelink/sync' { Try-EwSync; Send $ctx 200 (All-Devices); return }
    'POST /api/ewelink/disconnect' {
      $Cfg.ewelink = @{}; Save-Cfg
      $Ew.raw = @{}; $Ew.devices = @(); $Ew.unsupported = @(); $Ew.last = 0; $Ew.error = $null
      Send $ctx 200 (All-Devices); return
    }

    'POST /api/gree/scan' {
      $ip = ([string]$b.ip).Trim()
      if ($ip -and -not [Net.IPAddress]::TryParse($ip, [ref]$null)) { throw "O endereço $ip não é um IP válido." }
      [void](Gree-Discover $ip)
      Send $ctx 200 (All-Devices); return
    }
    'GET /api/cam/snap' {
      $id = [string]$req.QueryString['id']; $ch = 1; [void][int]::TryParse([string]$req.QueryString['ch'], [ref]$ch)
      $c = $Cams.devs[$id]; if (-not $c) { Send $ctx 404 @{ error = 'Câmera não encontrada.' }; return }
      # quem responde é um ajudante em paralelo; o servidor segue livre
      Start-Worker $SnapWorker @($ctx, "http://$($c.ip):$($c.port)/cgi-bin/snapshot.cgi?channel=$ch", $c.user, (Unprotect $c.passEnc), $SnapCache, "$id|$ch")
      return
    }
    'POST /api/cam/discover' { Send $ctx 200 @{ found = @(Cam-Discover) }; return }
    'POST /api/cam/records' {
      $c = $Cams.devs[[string]$b.id]; if (-not $c) { throw 'Câmera não encontrada.' }
      $day = [string]$b.day; if ($day -notmatch '^\d{4}-\d{2}-\d{2}$') { throw 'Data inválida.' }
      Start-Worker $RecWorker @($ctx, $c.ip, $c.port, $c.user, (Unprotect $c.passEnc), [int]$b.ch, $day)
      return
    }
    'POST /api/cam/playback' {
      # abre um trecho gravado como uma "câmera" temporária no go2rtc, tocada pelo mesmo caminho do ao vivo
      $c = $Cams.devs[[string]$b.id]; if (-not $c) { throw 'Câmera não encontrada.' }
      $fmt = { param($s) if ([string]$s -notmatch '^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$') { throw 'Horário inválido.' }; "$($Matches[1])_$($Matches[2])_$($Matches[3])_$($Matches[4])_$($Matches[5])_$($Matches[6])" }
      $st = & $fmt $b.start; $en = & $fmt $b.end
      if (-not (G2-Live)) { G2-Sync $true; Start-Sleep -Milliseconds 800; if (-not (G2-Live)) { throw 'O vídeo não está disponível (go2rtc parado).' } }
      $cred = [Uri]::EscapeDataString($c.user) + ':' + [Uri]::EscapeDataString((Unprotect $c.passEnc))
      $url = "rtsp://$cred@$($c.ip):554/cam/playback?channel=$([int]$b.ch)&starttime=$st&endtime=$en"
      # o gravador aceita poucas reproduções ao mesmo tempo: fecha as anteriores antes de abrir a nova
      foreach ($old in @($Playbacks)) { try { [void](Invoke-WebRequest "http://127.0.0.1:$(if ($env:LAR_G2_API) { $env:LAR_G2_API } else { '1984' })/api/streams?src=$old" -Headers @{ Authorization = "Basic $env:LAR_G2_BASIC" } -Method Delete -UseBasicParsing -TimeoutSec 3) } catch { } }
      $Playbacks.Clear()
      $name = 'pb_' + (Nonce8)
      [void](Invoke-WebRequest "http://127.0.0.1:$(if ($env:LAR_G2_API) { $env:LAR_G2_API } else { '1984' })/api/streams?name=$name&src=$([Uri]::EscapeDataString($url))" -Headers @{ Authorization = "Basic $env:LAR_G2_BASIC" } -Method Put -UseBasicParsing -TimeoutSec 5)
      [void]$Playbacks.Add($name)
      Send $ctx 200 @{ src = $name }; return
    }
    'POST /api/cam/dl-token' {
      $c = $Cams.devs[[string]$b.id]; if (-not $c) { throw 'Câmera não encontrada.' }
      $st = [string]$b.start; $en = [string]$b.end
      if ($st -notmatch '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$' -or $en -notmatch '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$') { throw 'Horário inválido.' }
      $nm = ([string]$b.name) -replace '[^A-Za-z0-9_\-. ]', '_'; if (-not $nm) { $nm = 'gravacao.mp4' }
      $tok = Random-Token; $DlTokens[$tok] = @{ id = $c.id; ch = [int]$b.ch; start = $st; end = $en; name = $nm; exp = (NowMs) + 120000 }
      foreach ($k in @($DlTokens.Keys)) { if ($DlTokens[$k].exp -lt (NowMs)) { $DlTokens.Remove($k) } }
      Send $ctx 200 @{ url = "/api/cam/dl?t=$tok" }; return
    }
    'POST /api/unifi/detect' {
      # o console UniFi costuma ser o próprio roteador: pergunta ao gateway se ele é um UniFi OS
      $found = New-Object System.Collections.ArrayList
      $gws = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | ForEach-Object { [string]$_.NextHop } | Where-Object { $_ -and $_ -ne '0.0.0.0' } | Select-Object -Unique)
      foreach ($g in $gws) {
        try { $r = Uni-Http 'GET' '/api/system' $null $g
              if ($r.code -eq 200) { $j = $r.text | ConvertFrom-Json; if ($j.hardware) { [void]$found.Add(@{ host = $g; name = [string]$j.name; model = [string]$j.hardware.shortname }) } } } catch { }
      }
      Send $ctx 200 @{ found = @($found) }; return
    }
    'POST /api/unifi/config' {
      $h = ([string]$b.host).Trim(); $u = ([string]$b.user).Trim(); $pw = [string]$b.password; $key = ([string]$b.key) -replace '\s', ''
      if ($h -notmatch '^[A-Za-z0-9.\-]+(:\d+)?$') { throw 'Informe o endereço do console UniFi, por exemplo 192.168.1.1.' }
      if ($key) {
        # chave de API criada com a conta do usuário (Integrações, no console): não precisa de conta local nem de código
        if ($key.Length -lt 20) { throw "A chave colada tem só $($key.Length) caracteres; parece incompleta. Copie de novo a chave inteira no UniFi (ela só aparece uma vez ao criar; se perdeu, crie outra)." }
        $old = $Cfg.unifi; $info = $null
        try { $r = Uni-Http 'GET' '/api/system' $null $h; if ($r.code -eq 200) { $info = $r.text | ConvertFrom-Json } } catch { throw "Não encontrei um console UniFi em $h. $($_.Exception.Message)" }
        $Cfg.unifi = @{ host = $h; user = 'chave de API'; keyEnc = (Protect $key); passEnc = 'chave'; site = 'default'; pin = [UnifiCert]::Seen
                        name = $(if ($info) { [string]$info.name } else { '' }); model = $(if ($info -and $info.hardware) { [string]$info.hardware.shortname } else { '' })
                        track = @($old.track | Where-Object { $_ }) }
        $Uni.logged = $false; $Uni.classic = $null; $Uni.siteId = ''; $Uni.usersAt = 0; $Uni.wlanAt = 0
        try { Uni-Sync } catch { $Cfg.unifi = $old; throw }
        Save-Cfg; Send $ctx 200 (All-Devices); return
      }
      if (-not $u) { throw 'Informe o usuário do UniFi.' }
      if (-not $pw -and -not $Cfg.unifi.passEnc) { throw 'Informe a senha do UniFi.' }
      $old = $Cfg.unifi
      $info = $null; try { $r = Uni-Http 'GET' '/api/system' $null $h; if ($r.code -eq 200) { $info = $r.text | ConvertFrom-Json } } catch { throw "Não encontrei um console UniFi em $h. $($_.Exception.Message)" }
      $fp = [UnifiCert]::Seen   # primeira conexão: guarda a impressão digital do certificado
      $Cfg.unifi = @{ host = $h; user = $u; passEnc = $(if ($pw) { Protect $pw } else { $old.passEnc }); site = 'default'; pin = $fp
                      name = $(if ($info) { [string]$info.name } else { '' }); model = $(if ($info -and $info.hardware) { [string]$info.hardware.shortname } else { '' })
                      track = @($old.track | Where-Object { $_ }) }
      $Uni.logged = $false; $Uni.usersAt = 0; $Uni.wlanAt = 0
      try { Uni-Sync } catch { $Cfg.unifi = $old; $Uni.logged = $false; throw }
      Save-Cfg; Send $ctx 200 (All-Devices); return
    }
    'GET /api/unifi/clients' {
      if (-not $Cfg.unifi.host) { throw 'Conecte o UniFi primeiro.' }
      $Uni.usersAt = 0; Uni-Sync
      $tracked = @{}; foreach ($t in @($Cfg.unifi.track)) { if ($t) { $tracked[[string]$t.mac] = [string]$t.name } }
      $now = NowMs; $list = @{}
      foreach ($c in $Uni.clients) { $list[$c.mac] = @{ mac = $c.mac; name = $c.name; ip = $c.ip; online = $true; wired = $c.wired } }
      foreach ($x in $Uni.users) { if ($x.mac -and -not $list.ContainsKey([string]$x.mac)) {
        $ls = if ($x.last_seen) { [int64]$x.last_seen * 1000 } else { 0 }
        if ($now - $ls -lt 30 * 86400000) { $list[[string]$x.mac] = @{ mac = [string]$x.mac; name = [string]$(if ($x.name) { $x.name } elseif ($x.hostname) { $x.hostname } else { $x.mac }); ip = ''; online = $false; wired = [bool]$x.is_wired } } } }
      $out = @($list.Values | ForEach-Object { $_.tracked = $tracked.ContainsKey($_.mac); if ($_.tracked) { $_.label = $tracked[$_.mac] }; $_ } | Sort-Object @{ e = { -not $_.tracked } }, @{ e = { -not $_.online } }, @{ e = { $_.name } })
      Send $ctx 200 @{ clients = $out }; return
    }
    'POST /api/unifi/track' {
      $sel = New-Object System.Collections.ArrayList
      foreach ($t in @($b.track)) { if ($t -and [string]$t.mac -match '^[0-9a-f:]{17}$') { [void]$sel.Add(@{ mac = [string]$t.mac; name = $(if ([string]$t.name) { ([string]$t.name).Trim() } else { [string]$t.mac }) }) } }
      # quem deixou de ser acompanhado sai da tela Casa
      $keep = @{}; foreach ($t in $sel) { $keep[$t.mac] = 1 }
      foreach ($d in @($House.st.devices)) { if ($d.id -match '^unifi\|([0-9a-f:]{17})\|' -and -not $keep.ContainsKey($Matches[1])) { $House.st.devices.Remove($d) } }
      $Cfg.unifi.track = @($sel); Save-Cfg; Mark-Changed
      Send $ctx 200 (All-Devices); return
    }
    'GET /api/unifi/overview' {
      if (-not $Cfg.unifi.host) { throw 'Conecte o UniFi em Integrações primeiro.' }
      if ((NowMs) - $Uni.last -gt 8000) { Try-UniSync }   # tela aberta: dados mais frescos
      $tracked = @{}; foreach ($t in @($Cfg.unifi.track)) { if ($t) { $tracked[[string]$t.mac] = [string]$t.name } }
      $now = NowMs
      $online = @($Uni.clients | ForEach-Object { $c = $_.Clone(); $c.online = $true; $c.tracked = $tracked.ContainsKey($c.mac); if ($c.tracked) { $c.person = $tracked[$c.mac] }; $c })
      $onl = @{}; foreach ($c in $online) { $onl[$c.mac] = 1 }
      # aparelhos fora da rede que estão bloqueados ou são de pessoas acompanhadas (para poder liberar/ver)
      $offline = @($Uni.users | Where-Object { $_.mac -and -not $onl.ContainsKey([string]$_.mac) -and ($_.blocked -or $tracked.ContainsKey([string]$_.mac)) } | ForEach-Object {
        @{ mac = [string]$_.mac; name = [string]$(if ($_.name) { $_.name } elseif ($_.hostname) { $_.hostname } else { $_.mac }); online = $false; blocked = [bool]$_.blocked
           tracked = $tracked.ContainsKey([string]$_.mac); person = $tracked[[string]$_.mac]; lastSeen = $(if ($_.last_seen) { [int64]$_.last_seen * 1000 } else { 0 }); vendor = [string]$_.oui } })
      $people = @(foreach ($t in @($Cfg.unifi.track)) { if ($t) { $ls = Uni-LastSeen ([string]$t.mac); @{ mac = [string]$t.mac; name = [string]$t.name; home = ($now - $ls) -lt $UniHome; lastSeen = $ls } } })
      $wl = @($Uni.wlans | ForEach-Object { @{ id = [string]$_._id; name = [string]$_.name; enabled = [bool]$_.enabled; guest = [bool]$_.is_guest; clients = 0 } })
      foreach ($w in $wl) { $nm = $w.name; $w.clients = @($Uni.clients | Where-Object { $_.ssid -eq $nm }).Count }
      Send $ctx 200 @{ name = [string]$Cfg.unifi.name; model = [string]$Cfg.unifi.model; host = [string]$Cfg.unifi.host; error = $Uni.error; last = $Uni.last
        wan = $Uni.wanOk; wanInfo = $Uni.wanInfo; canBlock = ($Uni.classic -ne $false); clients = @($online); offline = @($offline); people = @($people); wlans = @($wl); devices = @($Uni.devs) }
      return
    }
    'POST /api/unifi/block' {
      $mac = ([string]$b.mac).ToLower(); if ($mac -notmatch '^[0-9a-f:]{17}$') { throw 'Aparelho inválido.' }
      Uni-Apply $mac 'net' @{ on = -not [bool]$b.blocked }
      $nm = (@($Uni.clients) + @($Uni.users) | Where-Object { $_.mac -eq $mac } | Select-Object -First 1).name; if (-not $nm) { $nm = $mac }
      Log-Event "Internet de $nm $(if ($b.blocked) { 'bloqueada' } else { 'liberada' }) pelo UniFi" 'user'
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/unifi/rename' {
      $mac = ([string]$b.mac).ToLower(); $nm = ([string]$b.name).Trim()
      if ($mac -notmatch '^[0-9a-f:]{17}$' -or -not $nm) { throw 'Informe o nome.' }
      $s = Uni-Site
      $u = @(Uni-Api 'GET' "/api/s/$s/rest/user") | Where-Object { $_.mac -eq $mac } | Select-Object -First 1
      if ($u) { [void](Uni-Api 'PUT' "/api/s/$s/rest/user/$($u._id)" @{ name = $nm }) } else { [void](Uni-Api 'POST' "/api/s/$s/rest/user" @{ mac = $mac; name = $nm }) }
      foreach ($c in $Uni.clients) { if ($c.mac -eq $mac) { $c.name = $nm } }
      $Uni.usersAt = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/unifi/track-one' {
      $mac = ([string]$b.mac).ToLower(); if ($mac -notmatch '^[0-9a-f:]{17}$') { throw 'Aparelho inválido.' }
      $list = New-Object System.Collections.ArrayList; foreach ($t in @($Cfg.unifi.track)) { if ($t -and [string]$t.mac -ne $mac) { [void]$list.Add(@{ mac = [string]$t.mac; name = [string]$t.name }) } }
      if ($b.on) { [void]$list.Add(@{ mac = $mac; name = $(if ([string]$b.name) { ([string]$b.name).Trim() } else { $mac }) }) }
      else { foreach ($d in @($House.st.devices)) { if ($d.id -like "unifi|$mac|*") { $House.st.devices.Remove($d) } }; Mark-Changed }
      $Cfg.unifi.track = @($list); Save-Cfg; Engine-Merge
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/unifi/wlan' {
      $id = [string]$b.id; $w = $Uni.wlans | Where-Object { $_._id -eq $id } | Select-Object -First 1
      if (-not $w) { throw 'Rede Wi-Fi não encontrada.' }
      if (-not $w.is_guest -and -not $b.confirm) { throw 'Essa é uma rede principal. Desligá-la desconecta os aparelhos da casa (inclusive os de automação). Confirme para continuar.' }
      Uni-Apply 'wlan' $id @{ on = [bool]$b.enabled }
      Log-Event "Wi-Fi $($w.name) $(if ($b.enabled) { 'ligado' } else { 'desligado' })" 'user'
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/unifi/disconnect' {
      $Cfg.unifi = @{}; Save-Cfg; $Uni.last = 0; $Uni.error = $null; $Uni.logged = $false; $Uni.clients = @(); $Uni.users = @(); $Uni.wlans = @(); $Uni.classic = $null; $Uni.siteId = ''
      foreach ($d in @($House.st.devices)) { if ($d.id -like 'unifi|*') { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 (All-Devices); return
    }
    'POST /api/tg/config' {
      $tok = ([string]$b.token).Trim()
      if ($tok -notmatch '^\d{6,12}:[A-Za-z0-9_-]{30,}$') { throw 'Isso não parece o código do robô. Ele tem o formato 123456789:ABC..., e vem na mensagem do BotFather.' }
      $old = $Cfg.telegram; $Cfg.telegram = @{ tokenEnc = (Protect $tok); enabled = $true; cooldown = 2; winEnabled = $false; after = '22:00'; before = '06:00' }
      try { $me = Tg-Call 'getMe' @{} } catch { $Cfg.telegram = $old; throw }
      $Cfg.telegram.bot = [string]$me.username; Save-Cfg
      Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/tg/find-chat' {
      $u = @(Tg-Call 'getUpdates' @{ limit = 50; timeout = 0 })
      $msg = $u | Where-Object { $_.message -and $_.message.chat } | Select-Object -Last 1
      if (-not $msg) { throw "Ainda não chegou nenhuma mensagem. No Telegram, abra @$($Cfg.telegram.bot), toque em Começar (ou mande um oi) e tente de novo." }
      $chat = $msg.message.chat
      $Cfg.telegram.chatId = [string]$chat.id
      $Cfg.telegram.chatName = (@($chat.first_name, $chat.last_name, $chat.title) | Where-Object { $_ }) -join ' '
      Save-Cfg
      [void](Tg-Call 'sendMessage' @{ chat_id = $Cfg.telegram.chatId; text = '✅ Lar Central conectado. Os avisos de movimento das câmeras vão chegar aqui.' })
      Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/tg/test' {
      if (-not (Tg-Ready)) { throw 'Termine de conectar o Telegram primeiro.' }
      $c = @($Cams.devs.Values)[0]; $ch = if ($c) { ($c.channels | Select-Object -First 1).n } else { 0 }
      foreach ($cc in $Cams.devs.Values) { foreach ($x in $cc.channels) { $k = "$($cc.id)|$($x.n)"; if (-not ($House.st.camHidden -and $House.st.camHidden.Contains($k))) { $c = $cc; $ch = $x.n; break } }; if ($ch) { break } }
      [void](Tg-Send "🔔 Teste do Lar Central: é assim que os avisos vão chegar." $c $ch)
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/tg/options' {
      foreach ($k in 'enabled', 'winEnabled') { if ($null -ne $b[$k]) { $Cfg.telegram[$k] = [bool]$b[$k] } }
      if ($null -ne $b.cooldown) { $Cfg.telegram.cooldown = [int][math]::Max(1, [math]::Min(60, [int]$b.cooldown)) }
      foreach ($k in 'after', 'before') { if ([string]$b[$k] -match '^\d{2}:\d{2}$') { $Cfg.telegram[$k] = [string]$b[$k] } }
      Save-Cfg; Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/ha/config' {
      $u = ([string]$b.url).Trim().TrimEnd('/'); $tok = ([string]$b.token) -replace '\s', ''
      if ($u -notmatch '^https?://[A-Za-z0-9.\-]+(:\d+)?$') { throw 'Informe o endereço do Home Assistant, por exemplo http://192.168.254.40:8123' }
      if (-not $tok -and $Cfg.ha.tokenEnc -and $u -eq $Cfg.ha.url) { $tok = Unprotect ([string]$Cfg.ha.tokenEnc) }
      if ($tok.Length -lt 100) { throw "O token colado tem só $($tok.Length) caracteres; parece incompleto. No HA: seu perfil → Segurança → Tokens de acesso de longa duração → Criar token, e copie o token inteiro." }
      $info = Ha-Call 'GET' '/api/config' $null $u $tok | ConvertFrom-Json
      $Cfg.ha = @{ url = $u; tokenEnc = (Protect $tok); mode = $(if ($b.mode -eq 'all') { 'all' } else { 'sonoff' }) }
      $Ha.version = [string]$info.version; $Ha.metaAt = 0
      try { Ha-Sync } catch { $Ha.error = $_.Exception.Message }
      Save-Cfg; Send $ctx 200 (All-Devices); return
    }
    'POST /api/ha/mode' {
      if (-not $Cfg.ha.url) { throw 'Conecte o Home Assistant primeiro.' }
      $Cfg.ha.mode = $(if ($b.mode -eq 'all') { 'all' } else { 'sonoff' }); Save-Cfg
      try { Ha-Sync } catch { $Ha.error = $_.Exception.Message }
      $keep = @{}; foreach ($x in $Ha.devices) { $keep[$x.id] = 1 }
      foreach ($d in @($House.st.devices)) { if ($d.id -like 'ha|*' -and -not $keep.ContainsKey($d.id)) { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 (All-Devices); return
    }
    'GET /api/ha/snap' {
      $e = [string]$req.QueryString['e']
      if ($e -notmatch '^camera\.[a-z0-9_]+$' -or -not $Ha.states.ContainsKey($e)) { Send $ctx 404 @{ error = 'Câmera não encontrada no Home Assistant.' }; return }
      Start-Worker $HaSnapWorker @($ctx, "$(([string]$Cfg.ha.url).TrimEnd('/'))/api/camera_proxy/$e", (Unprotect ([string]$Cfg.ha.tokenEnc)), $SnapCache, "ha|$e")
      return
    }
    'POST /api/light/scene' {
      $d = DevById ([string]$b.id); if (-not $d -or $d.type -ne 'light') { throw 'Lâmpada não encontrada.' }
      $tn = [string]$d.name; if ($d.id -match '^ha\|([^|]+)\|' -and $Ha.states[$Matches[1]]) { $tn = [string]$Ha.states[$Matches[1]].attributes.friendly_name }   # nome original (o do app)
      $nm = Tuya-LightScene $tn ([int]$b.scene)
      $d.on = $true; $d.cmode = 'scene'; $d.scene = $nm; Mark-Changed
      Log-Event "$($d.name): cena «$nm»" 'user'
      Send $ctx 200 (State-Response -1 $local); return
    }
    'POST /api/cam/ptz' {
      $e = [string]$b.e; $dir = [string]$b.dir
      if ($dir -ne 'stop' -and -not $TuyaPtzDir.ContainsKey($dir)) { throw 'Direção inválida.' }
      $s = $Ha.states[$e]; if (-not $s -or $e -notlike 'camera.*') { throw 'Câmera não encontrada.' }
      Tuya-Ptz ([string]$s.attributes.friendly_name) $dir
      Send $ctx 200 @{ ok = $true }; return
    }
    'GET /api/ha/camctl' {   # opções (select) e sirene que pertencem a uma câmera do HA
      $e = [string]$req.QueryString['e']; if ($e -notmatch '^camera\.([a-z0-9_]+)$' -or -not $Ha.states[$e]) { throw 'Câmera não encontrada.' }
      $key = $Matches[1]
      $sel = @($Ha.states.Values | Where-Object { [string]$_.entity_id -like "select.${key}_*" } | Sort-Object entity_id | ForEach-Object {
        @{ id = [string]$_.entity_id; name = [string]$_.attributes.friendly_name; state = [string]$_.state; options = @($_.attributes.options) } })
      $sir = $Ha.states["siren.$key"]
      Send $ctx 200 @{ selects = $sel; siren = $(if ($sir) { @{ id = "siren.$key"; on = ([string]$sir.state -eq 'on') } } else { $null }); ptz = [bool]($Cfg.tuya.accessId -and -not $Tuya.error) }; return
    }
    'POST /api/ha/camset' {
      $e = [string]$b.entity
      if ($e -notmatch '^(select|siren)\.[a-z0-9_]+$' -or -not $Ha.states[$e]) { throw 'Controle não encontrado.' }
      if ($e -like 'select.*') {
        if ($script:Me.role -ne 'admin') { throw 'Só um administrador pode mudar os ajustes da câmera.' }
        if (@($Ha.states[$e].attributes.options) -notcontains [string]$b.option) { throw 'Opção inválida.' }
        [void](Ha-Call 'POST' '/api/services/select/select_option' @{ entity_id = $e; option = [string]$b.option })
      } else { [void](Ha-Call 'POST' "/api/services/siren/$(if ($b.on) { 'turn_on' } else { 'turn_off' })" @{ entity_id = $e }) }
      Log-Event "Câmera: $([string]$Ha.states[$e].attributes.friendly_name) → $(if ($e -like 'select.*') { [string]$b.option } elseif ($b.on) { 'ligada' } else { 'desligada' })$(if ($script:Me.id) { " (por $($script:Me.name))" })" 'user'
      $Ha.tried = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'GET /api/light/scenes' { Send $ctx 200 @{ scenes = @($TuyaScenes.Keys | ForEach-Object { @{ n = [int]$_; name = $TuyaScenes[$_].name } }); direct = [bool]($Cfg.tuya.accessId -and -not $Tuya.error) }; return }
    'GET /api/ha/entity' {   # uma entidade com todos os atributos (para montar os controles dela)
      $e = [string]$req.QueryString['e']; $s = $Ha.states[$e]
      if (-not $s) { Send $ctx 404 @{ error = 'Entidade não encontrada no Home Assistant.' }; return }
      Send $ctx 200 @{ entity = $s }; return
    }
    'GET /api/ha/entities' {   # lista crua das entidades do HA (para escolher e para diagnóstico)
      Send $ctx 200 @{ entities = @($Ha.states.Values | Sort-Object entity_id | ForEach-Object { $m = $Ha.meta[[string]$_.entity_id]
        @{ id = [string]$_.entity_id; name = [string]$_.attributes.friendly_name; state = [string]$_.state; src = $(if ($m) { [string]$m.src } else { '' }); area = $(if ($m) { [string]$m.area } else { '' }) } }) }; return
    }
    'POST /api/ha/sync' { $Ha.metaAt = 0; Try-HaSync; Send $ctx 200 (All-Devices); return }
    'POST /api/ha/reload' {   # recarrega as integrações Sonoff e Tuya no HA (ele busca na conta os aparelhos novos) e lê tudo de novo
      if (-not $Cfg.ha.url) { throw 'Conecte o Home Assistant primeiro.' }
      $n = 0
      try { foreach ($e in @(Ha-Call 'GET' '/api/config/config_entries/entry' | ConvertFrom-Json)) {
        if ([string]$e.domain -in @($HaBrands.Keys)) { try { [void](Ha-Call 'POST' "/api/config/config_entries/entry/$($e.entry_id)/reload"); $n++ } catch { if ("$_" -match 'Timeout') { $n++ } else { Write-Host "  HA reload $($e.domain): $($_.Exception.Message)" -ForegroundColor Yellow } } } } }   # a Tuya demora mais que 8 s para recarregar, mas recarrega
      catch { Write-Host "  HA reload: $($_.Exception.Message)" -ForegroundColor Yellow }
      if ($n) { Start-Sleep -Seconds 5 }   # tempo para o HA criar as entidades novas
      $Ha.metaAt = 0; Try-HaSync; Engine-Merge
      Log-Event "Home Assistant recarregado ($n integração(ões))" 'system'
      Send $ctx 200 @{ reloaded = $n; status = (Status); devices = @(All-Devices) }; return
    }
    'POST /api/ha/disconnect' {
      $Cfg.ha = @{}; Save-Cfg; $Ha.devices = @(); $Ha.states = @{}; $Ha.error = $null; $Ha.last = 0
      foreach ($d in @($House.st.devices)) { if ($d.id -like 'ha|*') { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 (All-Devices); return
    }
    'GET /api/alexa' {
      Send $ctx 200 @{ status = (Status); items = @(Hue-Items | Sort-Object { $_.room }, { $_.name } | ForEach-Object {
        @{ key = $_.key; name = $_.name; alexa = $_.alexa; room = $_.room; on = [bool]$_.on; scene = [bool]$_.s; type = $(if ($_.d) { [string]$_.d.type } else { 'scene' }) } }) }; return
    }
    'POST /api/alexa/config' {
      $Cfg.alexa.enabled = [bool]$b.enabled; Save-Cfg
      if ($Cfg.alexa.enabled) { Ssdp-Open }
$Rescue = Join-Path $Data 'desligar-2fa.txt'
if (Test-Path $Rescue) {
  foreach ($u in @($Cfg.access.users)) { if ($u) { foreach ($k in 'totpOn', 'totpEnc', 'recovery', 'totpLast') { if ($u -is [hashtable]) { $u.Remove($k) } else { $u.PSObject.Properties.Remove($k) } } } }
  Save-Cfg; Remove-Item $Rescue -Force; Write-Host '  Verificação em duas etapas desligada para todos (arquivo desligar-2fa.txt).' -ForegroundColor Yellow
} else { Ssdp-Close }
      Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/alexa/expose' {
      if ($b.reset) { $Cfg.alexa.Remove('pick') }   # volta ao padrão: aparelhos de verdade e cenas, e os novos entram sozinhos
      else { $Cfg.alexa.pick = @(@($b.keys) | Where-Object { $_ -is [string] -and $_ -match '^[ds]:' }) }
      Save-Cfg
      Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/tg/disconnect' { $Cfg.telegram = @{}; Save-Cfg; Send $ctx 200 @{ status = (Status) }; return }
    'POST /api/cam/live-restart' { G2-Sync $true; Start-Sleep -Milliseconds 800; Send $ctx 200 (All-Devices); return }
    'POST /api/cam/webrtc' {
      # repassa o pedido de vídeo do navegador ao go2rtc (que só aceita conexões deste PC)
      $src = [string]$b.src
      if ($src -notmatch '^(c_[a-z0-9]+_\d+(_hd)?|pb_[a-z0-9]+)$') { throw 'Câmera inválida.' }
      if (-not (G2-Live)) { G2-Sync $true; Start-Sleep -Milliseconds 800; if (-not (G2-Live)) { throw 'O vídeo ao vivo não está disponível (go2rtc parado).' } }
      Start-Worker $RtcWorker @($ctx, $src, [string]$b.sdp)
      return
    }
    'POST /api/cam/add' {
      $ip = ([string]$b.ip).Trim(); $port = 80; if ($b.port) { $port = [int]$b.port }
      if (-not [Net.IPAddress]::TryParse($ip, [ref]$null)) { throw 'Informe o IP da câmera ou do gravador, por exemplo 192.168.0.108.' }
      if (-not $b.user -or -not $b.password) { throw 'Informe o usuário e a senha da câmera (os mesmos do app ou do gravador).' }
      $c = @{ id = 'c' + (Nonce8); name = $(if ($b.name) { ([string]$b.name).Trim() } else { "Câmera $ip" }); ip = $ip; port = $port; user = ([string]$b.user).Trim()
              passEnc = (Protect ([string]$b.password)); model = ''; channels = @(); online = $false; error = $null; motion = @{}; polled = 0; fails = 0 }
      try { Cam-Probe $c } catch { throw (Cam-Error $_) }
      $Cams.devs[$c.id] = $c; Cam-SaveCfg; Cam-Share; G2-Sync
      Send $ctx 200 (All-Devices); return
    }
    'POST /api/cam/remove' {
      $Cams.devs.Remove([string]$b.id); Cam-SaveCfg; Cam-Share; G2-Sync
      foreach ($d in @($House.st.devices)) { if ($d.id -like "cam|$($b.id)|*") { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 (All-Devices); return
    }
    'POST /api/cam/refresh' {
      $c = $Cams.devs[[string]$b.id]; if (-not $c) { throw 'Câmera não encontrada.' }
      try { Cam-Probe $c } catch { $c.error = Cam-Error $_; throw $c.error }
      Cam-SaveCfg; Cam-Share; G2-Sync; Send $ctx 200 (All-Devices); return
    }
    'POST /api/system/restart' {   # reinicia o Lar Central: no CasaOS o contêiner volta sozinho (restart: unless-stopped)
      if (-not $Headless) { throw 'Neste PC o Lar Central não reinicia sozinho: feche a janela e abra de novo.' }
      Log-Event "Lar Central reiniciado por $($script:Me.name)" 'system'; Save-State
      Send $ctx 200 @{ ok = $true }
      try { $listener.Stop() } catch { }; [Environment]::Exit(0)
    }
    'POST /api/spotify/config' {
      $id = ([string]$b.clientId).Trim(); if ($id -notmatch '^[0-9a-f]{32}$') { throw 'O Client ID tem 32 letras e números (copie do painel do app no Spotify).' }
      if (-not $Cfg.spotify) { $Cfg.spotify = @{} }
      if ($Cfg.spotify.clientId -ne $id) { $Cfg.spotify.refreshEnc = $null; $Sp.at = '' }   # app novo: precisa entrar de novo
      $Cfg.spotify.clientId = $id
      $sec = ([string]$b.clientSecret).Trim(); if ($sec) { $Cfg.spotify.secretEnc = Protect $sec; $Sp.at = '' }
      if (-not $Cfg.spotify.secretEnc) { throw 'Cole também o Client Secret.' }
      Save-Cfg; Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/spotify/login-url' {
      if (-not $Cfg.spotify.clientId) { throw 'Salve o Client ID e o Client Secret primeiro.' }
      $Sp.state = Nonce8
      Send $ctx 200 @{ url = "https://accounts.spotify.com/authorize?client_id=$($Cfg.spotify.clientId)&response_type=code&redirect_uri=$([Uri]::EscapeDataString($SpRedirect))&scope=$([Uri]::EscapeDataString($SpScopes))&state=$($Sp.state)&show_dialog=true" }; return
    }
    'POST /api/spotify/code' {   # o endereço da página de erro traz ?code=…&state=…
      $txt = [string]$b.text; if ($txt -notmatch '[?&]code=([^&\s#]+)') { throw 'Não achei o código no endereço. Copie o endereço inteiro da barra do navegador.' }
      $code = [Uri]::UnescapeDataString($Matches[1])
      if ($Sp.state -and $txt -match '[?&]state=([^&\s#]+)' -and $Matches[1] -ne $Sp.state) { throw 'Esse endereço é de um login antigo. Clique em Entrar com Spotify de novo.' }
      $r = Sp-TokenReq @{ grant_type = 'authorization_code'; code = $code; redirect_uri = $SpRedirect }
      $Cfg.spotify.refreshEnc = Protect ([string]$r.refresh_token); $Cfg.spotify.scope = [string]$r.scope; Save-Cfg
      $Sp.at = [string]$r.access_token; $Sp.atExp = (NowMs) + ([int]$r.expires_in - 60) * 1000; $Sp.polled = 0; $Sp.error = $null
      Log-Event 'Spotify conectado ao Lar Central' 'system'; Sp-Poll; Send $ctx 200 @{ status = (Status) }; return
    }
    'POST /api/spotify/disconnect' {
      $Cfg.spotify = @{}; Save-Cfg; $Sp.at = ''; $Sp.st = $null; $Sp.error = $null
      foreach ($d in @($House.st.devices)) { if ($d.id -eq 'spotify|me|media') { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 @{ status = (Status) }; return
    }
    'GET /api/spotify/library' { if (-not (Sp-HasLib)) { throw 'Para ver suas playlists, entre de novo em Integrações → Spotify (Entrar com Spotify).' }; Send $ctx 200 (Sp-Library); return }
    'GET /api/spotify/search' { $q = ([string]$req.QueryString['q']).Trim(); if (-not $q) { throw 'Digite o que procurar.' }; Send $ctx 200 (Sp-Search $q); return }
    'POST /api/spotify/play' { Sp-Play ([string]$b.uri); Send $ctx 200 @{ ok = $true }; return }
    'POST /api/spotify/seek' { Sp-Seek ([int]$b.pos); Send $ctx 200 @{ ok = $true }; return }
    'POST /api/spotify/cmd' { Sp-Cmd ([string]$b.cmd); Send $ctx 200 @{ ok = $true }; return }
    'GET /api/spotify/devices' {
      $l = Sp-Api 'GET' '/me/player/devices'
      Send $ctx 200 @{ list = @(@($l.devices) | Where-Object { $_ } | ForEach-Object { @{ id = [string]$_.id; name = [string]$_.name; type = [string]$_.type; active = [bool]$_.is_active } }) }; return
    }
    'POST /api/spotify/transfer' {   # passa a tocar em outro aparelho
      $dev = ([string]$b.device).Trim(); if (-not $dev) { throw 'Escolha um aparelho.' }
      [void](Sp-Api 'PUT' '/me/player' @{ device_ids = @($dev); play = $true }); $Sp.polled = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'GET /api/jbl/info' { Send $ctx 200 @{ keys = (Jbl-Scenes) }; return }
    'POST /api/jbl/key' {
      $k = [string]$b.k; if (-not $JblKeys.Contains($k)) { throw 'Tecla desconhecida.' }
      Jbl-Key $k; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/tv/pair' {   # começa o pareamento: a TV mostra "Permitir?" e alguém aceita no controle remoto
      $ip = ([string]$b.ip).Trim(); if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw 'Digite o IP da TV (ex.: 192.168.254.144).' }
      try { Tv-PairStart $ip ([string]$b.name).Trim() } catch { throw "A TV não respondeu em $ip. Ela precisa estar ligada." }
      Send $ctx 200 @{ state = 'waiting' }; return
    }
    'GET /api/tv/pair' { $p = $Tv.pair; Send $ctx 200 @{ state = $(if ($p) { $p.state } else { 'none' }); error = $(if ($p) { $p.error } else { $null }) }; return }
    'GET /api/tv/info' {
      $t = Tv-ById ([string]$req.QueryString['id'])
      Send $ctx 200 @{ inputs = @($t.inputs); apps = @($t.apps); model = [string]$t.model; ip = $t.ip; mac = $t.mac; power = $t.st.power; error = $t.error }; return
    }
    'POST /api/tv/cmd' {   # canal, volume e controles de mídia (um toque, não é estado)
      $t = Tv-ById ([string]$b.id); $u = $TvCmds[[string]$b.cmd]; if (-not $u) { throw 'Comando desconhecido.' }
      [void](Tv-Req $t $u); $t.polled = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/tv/remote' {   # controle remoto: teclas (setas, OK, voltar…), ponteiro, clique e rolagem
      $t = Tv-ById ([string]$b.id)
      $msg = switch ([string]$b.k) {
        'button' { $n = ([string]$b.name).ToUpper(); if ($n -notin $TvButtons) { throw 'Tecla desconhecida.' }; "type:button`nname:$n`n`n" }
        'move' { "type:move`ndx:$([int](Clamp ([double]$b.dx) -300 300))`ndy:$([int](Clamp ([double]$b.dy) -300 300))`ndown:0`n`n" }
        'click' { "type:click`n`n" }
        'scroll' { "type:scroll`ndx:0`ndy:$([int](Clamp ([double]$b.dy) -50 50))`n`n" }
        default { throw 'Comando desconhecido.' }
      }
      Tv-Remote $t $msg; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/tv/remove' {
      $t = $Tv.devs[[string]$b.tid]; if ($t -and $t.conn) { $t.conn.Close() }
      $Tv.devs.Remove([string]$b.tid); Tv-SaveCfg
      foreach ($d in @($House.st.devices)) { if ($d.id -eq "tv|$($b.tid)|media") { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 (All-Devices); return
    }
    'POST /api/amp/add' {   # amplificador LinkPlay pelo IP: confere se responde antes de salvar
      $ip = ([string]$b.ip).Trim(); if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw 'Digite o IP do amplificador (ex.: 192.168.254.47).' }
      try { $x = Amp-Get $ip 'getStatusEx' | ConvertFrom-Json } catch { throw "O amplificador não respondeu em $ip." }
      if (-not $x.uuid) { throw "O aparelho em $ip não parece um amplificador LinkPlay." }
      $name = ([string]$b.name).Trim(); if (-not $name) { $name = 'Amplificador' }
      $Amp.devs[[string]$x.uuid] = @{ uuid = [string]$x.uuid; ip = $ip; name = $name; online = $false; polled = 0; st = $null; error = $null }
      Amp-SaveCfg; Amp-Poll; Send $ctx 200 (All-Devices); return
    }
    'POST /api/amp/remove' {
      $Amp.devs.Remove([string]$b.uuid); Amp-SaveCfg
      foreach ($d in @($House.st.devices)) { if ($d.id -eq "amp|$($b.uuid)|media") { $House.st.devices.Remove($d) } }
      Mark-Changed; Send $ctx 200 (All-Devices); return
    }
    'GET /api/amp/settings' {   # o "menu" do aparelho (como no app iEast): nome, desligar em, repetição, avisos, rede e firmware
      $a = Amp-ById ([string]$req.QueryString['id'])
      $x = Amp-Get $a.ip 'getStatusEx' | ConvertFrom-Json
      $sd = 0; [void][int]::TryParse(([string](Amp-Get $a.ip 'getShutdown')).Trim(), [ref]$sd)
      Send $ctx 200 @{ name = [string]$x.DeviceName; firmware = [string]$x.firmware; hardware = [string]$x.hardware; project = [string]$x.project; ip = $a.ip; mac = [string]$x.STA_MAC
        wifi = (Amp-Hex ([string]$x.essid)); rssi = [int]$x.RSSI; prompt = [string]$x.prompt_status -eq '1'; sleep = $sd; loop = $(if ($a.st) { [int]$a.st.loop } else { 0 }); update = [string]$x.VersionUpdate -eq '1' }; return
    }
    'POST /api/amp/setting' {
      $a = Amp-ById ([string]$b.id); $v = $b.v
      switch ([string]$b.k) {
        'name' { $n = (([string]$v).Trim() -replace '[^\w \-]', ''); if (-not $n -or $n.Length -gt 30) { throw 'Use de 1 a 30 letras ou números.' }; [void](Amp-Get $a.ip "setDeviceName:$n") }
        'sleep' { $m = [int]$v; [void](Amp-Get $a.ip "setShutdown:$(if ($m -gt 0) { [math]::Min($m, 720) * 60 } else { -1 })") }   # -1 cancela
        'prompt' { [void](Amp-Get $a.ip $(if ([int]$v) { 'PromptEnable' } else { 'PromptDisable' })) }
        'loop' { $l = [int]$v; if ($l -notin 0, 1, 3, 4) { throw 'Opção inválida.' }; [void](Amp-Get $a.ip "setPlayerCmd:loopmode:$l") }
        'reboot' { try { [void](Amp-Get $a.ip 'reboot') } catch { }; Log-Event "Amplificador $($a.name) reiniciado" 'system' }   # ele cai antes de responder
        default { throw 'Ajuste desconhecido.' }
      }
      $a.polled = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'GET /api/amp/info' { Send $ctx 200 @{ radios = @($Amp.radios); presets = @($Amp.presets) }; return }
    'GET /api/amp/radios' {   # busca no diretório aberto radio-browser.info (sem conta); vazio = as mais ouvidas do Brasil
      $q = ([string]$req.QueryString['q']).Trim()
      $u = 'https://de1.api.radio-browser.info/json/stations/search?limit=40&hidebroken=true&order=clickcount&reverse=true&' + $(if ($q) { 'name=' + [Uri]::EscapeDataString($q) } else { 'countrycode=BR' })
      $raw = (Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 8 -Headers @{ 'User-Agent' = 'LarCentral/1.0' }).RawContentStream.ToArray()
      $list = @($Utf8.GetString($raw) | ConvertFrom-Json | Where-Object { $_.url_resolved -match '^https?://' } | ForEach-Object {
        @{ name = ([string]$_.name).Trim(); url = [string]$_.url_resolved; icon = $(if ([string]$_.favicon -match '^https://') { [string]$_.favicon } else { '' }); where = (@($_.state, $_.countrycode) | Where-Object { $_ }) -join ' · '; codec = [string]$_.codec } })
      Send $ctx 200 @{ list = $list }; return
    }
    'POST /api/amp/play' {   # toca um endereço de rádio/áudio da internet
      $a = Amp-ById ([string]$b.id); $url = ([string]$b.url).Trim()
      if ($url -notmatch '^https?://\S+$') { throw 'Endereço de rádio inválido.' }
      [void](Amp-Get $a.ip ('setPlayerCmd:play:' + ($url -replace '%', '%25' -replace '&', '%26' -replace '#', '%23'))); $a.polled = 0
      Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/amp/preset' {   # favoritos 1-9 salvos no app do amplificador (Spotify, Tidal, Deezer, Amazon, rádios…)
      $a = Amp-ById ([string]$b.id); $n = [int]$b.n; if ($n -lt 1 -or $n -gt 9) { throw 'Favorito de 1 a 9.' }
      [void](Amp-Get $a.ip "MCUKeyShortClick:$n"); $a.polled = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/amp/preset-name' {
      $n = [int]$b.n; if ($n -lt 1 -or $n -gt 9) { throw 'Favorito de 1 a 9.' }
      $Amp.presets[$n - 1] = ([string]$b.name).Trim(); Amp-SaveCfg; Send $ctx 200 @{ radios = @($Amp.radios); presets = @($Amp.presets) }; return
    }
    'POST /api/amp/fav' {   # salva ou tira uma rádio dos favoritos
      $url = ([string]$b.url).Trim(); if ($url -notmatch '^https?://\S+$') { throw 'Endereço de rádio inválido.' }
      foreach ($r in @($Amp.radios)) { if ($r.url -eq $url) { $Amp.radios.Remove($r) } }
      if (-not $b.remove) { [void]$Amp.radios.Add(@{ name = $(if ($b.name) { ([string]$b.name).Trim() } else { $url }); url = $url; icon = $(if ([string]$b.icon -match '^https://') { [string]$b.icon } else { '' }) }) }
      Amp-SaveCfg; Send $ctx 200 @{ radios = @($Amp.radios); presets = @($Amp.presets) }; return
    }
    'POST /api/amp/cmd' {   # próxima / anterior (não são estado, só um toque)
      $a = Amp-ById ([string]$b.id)
      $c = @{ next = 'next'; prev = 'prev'; stop = 'stop' }[[string]$b.cmd]; if (-not $c) { throw 'Comando desconhecido.' }
      [void](Amp-Get $a.ip "setPlayerCmd:$c"); $a.polled = 0; Send $ctx 200 @{ ok = $true }; return
    }
    'POST /api/gree/disconnect' {
      $Gree.devs = @{}; $Gree.error = $null; $Gree.last = 0; $Cfg.gree = @{}; Save-Cfg
      Send $ctx 200 (All-Devices); return
    }
    'POST /api/command' {
      $parts = ([string]$b.id).Split('|')
      if ($parts.Count -ne 3) { throw 'Aparelho inválido.' }
      $P = Props $b.patch
      if ($parts[0] -eq 'tuya') { Tuya-Apply $parts[1] $parts[2] $P }
      elseif ($parts[0] -eq 'ewelink') { Ew-Apply $parts[1] $parts[2] $P }
      elseif ($parts[0] -eq 'gree') { Gree-Apply $parts[1] $P }
      else { throw 'Origem desconhecida.' }
      $dev = @(@($Tuya.devices) + @($Ew.devices) + @(Gree-Devices)) | Where-Object { $_.id -eq $b.id } | Select-Object -First 1
      Send $ctx 200 @{ device = $dev; status = (Status) }; return
    }
  }
  Send $ctx 404 @{ error = 'Rota desconhecida.' }
}

# ---------- partida ----------
# Primeiro tenta ouvir em todos os endereços (acesso pela rede). Isso só funciona depois de
# rodar liberar-acesso-na-rede.bat uma vez; sem isso, fica só neste computador.
# A porta 80 (ponte da Alexa) entra junto quando também foi liberada.
$listener = [Net.HttpListener]::new()
$listener.Prefixes.Add("http://+:$Port/"); $listener.Prefixes.Add('http://+:80/')
try { $listener.Start(); $Net.lan = $true; $Net.hue = $true } catch {
  # porta 80 ocupada (no CasaOS ela é do painel dele) ou não liberada: fecha esta tentativa antes de abrir de novo só a do painel
  try { $listener.Close() } catch { }
  $listener = [Net.HttpListener]::new(); $listener.Prefixes.Add("http://+:$Port/")
  try { $listener.Start(); $Net.lan = $true } catch { try { $listener.Close() } catch { }; $listener = [Net.HttpListener]::new(); $listener.Prefixes.Add("http://localhost:$Port/") }
}
if ($Cfg.alexa.enabled) { Ssdp-Open }
$Rescue = Join-Path $Data 'desligar-2fa.txt'
if (Test-Path $Rescue) {
  foreach ($u in @($Cfg.access.users)) { if ($u) { foreach ($k in 'totpOn', 'totpEnc', 'recovery', 'totpLast') { if ($u -is [hashtable]) { $u.Remove($k) } else { $u.PSObject.Properties.Remove($k) } } } }
  Save-Cfg; Remove-Item $Rescue -Force; Write-Host '  Verificação em duas etapas desligada para todos (arquivo desligar-2fa.txt).' -ForegroundColor Yellow
}
if (-not $Net.lan) { try { $listener.Start() } catch {
  # porta ocupada: se for o próprio Lar Central já rodando, só abre o painel
  $running = $false
  try { $running = [bool](Invoke-RestMethod "http://localhost:$Port/api/status" -Headers @{ 'X-Lar' = '1' } -UseBasicParsing -TimeoutSec 3).status } catch { }
  if ($running) {
    Write-Host 'O Lar Central já está rodando em outra janela. Abrindo o painel...' -ForegroundColor Green
    if (-not $NoBrowser) { Start-Process "http://localhost:$Port/" }
    exit 0
  }
  Write-Host "Não consegui abrir a porta ${Port}, outro programa está usando." -ForegroundColor Red
  Write-Host "Para usar outra porta: powershell -ExecutionPolicy Bypass -File lar-central-server.ps1 -Port 8124"
  exit 1
} }
$url = "http://localhost:$Port/"
Write-Host ''
Write-Host '  Lar Central rodando' -ForegroundColor Green
Write-Host "  Painel:  $url"
if ($Net.lan) {
  foreach ($ip in Local-IPv4) { Write-Host "  Na rede: http://${ip}:$Port/" }
  if (-not $Cfg.access.hash) { Write-Host '  Defina uma senha em Ajustes para liberar o acesso pelos outros aparelhos.' -ForegroundColor Yellow }
} else { Write-Host '  Na rede: desligado (rode liberar-acesso-na-rede.bat uma vez para ligar)' -ForegroundColor DarkGray }
Write-Host "  Tuya:    $(if ($Cfg.tuya.accessId) { 'configurada' } else { 'não configurada' })"
Write-Host "  eWeLink: $(if ($Cfg.ewelink.atEnc) { 'conectada' } elseif ($Cfg.ewelink.appId) { 'falta entrar na conta' } else { 'não configurada' })"
Write-Host "  Gree:    $(if ($Cfg.gree.enabled) { "$($Gree.devs.Count) aparelho(s)" } else { 'não configurado' })"
Write-Host '  Deixe esta janela aberta. Ctrl+C para parar.'
Write-Host ''
if (-not $NoBrowser) { Start-Process $url }

try {
  while ($listener.IsListening) {
    $task = $listener.GetContextAsync()
    # enquanto ninguém pede nada, o motor da casa trabalha: relógio, simulação, leitura dos aparelhos
    while (-not $task.AsyncWaitHandle.WaitOne(250)) {
      try { Ssdp-Poll } catch { }
      try { Engine-Step } catch { Write-Host "  Erro no motor: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    $ctx = $task.GetAwaiter().GetResult()
    try { Handle $ctx }
    catch {
      $msg = $_.Exception.Message
      Write-Host "  Erro em $($ctx.Request.HttpMethod) $($ctx.Request.Url.AbsolutePath): $msg" -ForegroundColor Yellow
      try { Send $ctx 500 @{ error = $msg } } catch { }
    }
    try { Engine-Step } catch { Write-Host "  Erro no motor: $($_.Exception.Message)" -ForegroundColor Yellow }
  }
} finally { $CamShared.stop = $true; if ($House.dirty) { Save-State }; G2-Stop; Ssdp-Close; $listener.Stop() }
