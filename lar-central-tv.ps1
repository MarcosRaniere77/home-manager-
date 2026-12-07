# =====================================================================
#  TV LG (webOS) — controle pela rede de casa (porta 3001 com TLS; 3000 no Windows), sem nuvem.
#  Carregado pelo lar-central-server.ps1. Pareamento: a TV mostra "Permitir?" e alguém aceita no controle.
# =====================================================================
Add-Type -IgnoreWarnings -TypeDefinition @'
using System; using System.IO; using System.Net.Security; using System.Net.WebSockets; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates; using System.Text; using System.Threading; using System.Threading.Tasks;
public class LgTvConn {
  public ClientWebSocket Ws; public string Seen = ""; public string Url = ""; string pinned;
  Task<string> pending;
  public LgTvConn(string ip, string pin, int ms) : this(null, ip, pin, ms) { }
  // url: endereço completo (ex.: o soquete do ponteiro que a TV informa); null = o canal principal da TV
  public LgTvConn(string url, string ip, string pin, int ms) {
    pinned = pin ?? "";
    Ws = new ClientWebSocket();
    var p = typeof(ClientWebSocketOptions).GetProperty("RemoteCertificateValidationCallback");
    if (p != null) p.SetValue(Ws.Options, new RemoteCertificateValidationCallback(Check), null);
    // .NET Framework (Windows): sem como conferir o certificado próprio da TV, usa a porta sem TLS
    Url = url ?? (p != null ? "wss://" + ip + ":3001" : "ws://" + ip + ":3000");
    bool ok = false;
    try { ok = Ws.ConnectAsync(new Uri(Url), CancellationToken.None).Wait(ms); } catch (AggregateException e) { Close(); throw e.InnerException; }
    if (!ok) { Close(); throw new TimeoutException("A TV não respondeu (está ligada e na mesma rede?)."); }
  }
  // a TV usa certificado próprio: no pareamento guardamos a impressão digital e depois só aceitamos esse mesmo
  bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
    if (c == null) return false;
    Seen = BitConverter.ToString(SHA256.Create().ComputeHash(c.GetRawCertData())).Replace("-", "");
    if (pinned == "") return true;
    return string.Equals(Seen, pinned, StringComparison.OrdinalIgnoreCase);
  }
  public bool IsOpen { get { return Ws.State == WebSocketState.Open; } }
  public void Send(string json, int ms) {
    var b = Encoding.UTF8.GetBytes(json);
    if (!Ws.SendAsync(new ArraySegment<byte>(b), WebSocketMessageType.Text, true, CancellationToken.None).Wait(ms)) throw new TimeoutException("A TV não respondeu.");
  }
  async Task<string> Read() {
    var buf = new byte[16384]; var mem = new MemoryStream(); WebSocketReceiveResult r;
    do {
      r = await Ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None);
      if (r.MessageType == WebSocketMessageType.Close) return null;
      mem.Write(buf, 0, r.Count);
    } while (!r.EndOfMessage);
    return Encoding.UTF8.GetString(mem.ToArray());
  }
  // espera até ms por uma mensagem; null = nada ainda (a leitura continua pendente para a próxima chamada)
  public string Receive(int ms) {
    if (pending == null) pending = Read();
    try { if (!pending.Wait(ms)) return null; } catch (AggregateException e) { pending = null; throw e.InnerException; }
    var t = pending.Result; pending = null;
    if (t == null) throw new IOException("A TV fechou a conexão.");
    return t;
  }
  public void Close() { try { Ws.Abort(); Ws.Dispose(); } catch { } }
}
'@
# o mesmo manifesto que os apps de controle remoto usam: pede as permissões de controle no pareamento
$TvManifest = '{"manifestVersion":1,"appVersion":"1.1","signed":{"created":"20140509","appId":"com.lge.test","vendorId":"com.lge","localizedAppNames":{"":"LG Remote App","ko-KR":"리모컨 앱","zxx-XX":"ЛГ Rэmоtэ AПП"},"localizedVendorNames":{"":"LG Electronics"},"permissions":["TEST_SECURE","CONTROL_INPUT_TEXT","CONTROL_MOUSE_AND_KEYBOARD","READ_INSTALLED_APPS","READ_LGE_SDX","READ_NOTIFICATIONS","SEARCH","WRITE_SETTINGS","WRITE_NOTIFICATION_ALERT","CONTROL_POWER","READ_CURRENT_CHANNEL","READ_RUNNING_APPS","READ_UPDATE_INFO","UPDATE_FROM_REMOTE_APP","READ_LGE_TV_INPUT_EVENTS","READ_TV_CURRENT_TIME"],"serial":"2f930e2d2cfe083771f68e4fe7bb07"},"permissions":["LAUNCH","LAUNCH_WEBAPP","APP_TO_APP","CLOSE","TEST_OPEN","TEST_PROTECTED","CONTROL_AUDIO","CONTROL_DISPLAY","CONTROL_INPUT_JOYSTICK","CONTROL_INPUT_MEDIA_RECORDING","CONTROL_INPUT_MEDIA_PLAYBACK","CONTROL_INPUT_TV","CONTROL_POWER","READ_APP_STATUS","READ_CURRENT_CHANNEL","READ_INPUT_DEVICE_LIST","READ_NETWORK_STATE","READ_RUNNING_APPS","READ_TV_CHANNEL_LIST","WRITE_NOTIFICATION_TOAST","READ_POWER_STATE","READ_COUNTRY_INFO","READ_SETTINGS","CONTROL_TV_SCREEN","CONTROL_TV_STANBY","CONTROL_FAVORITE_GROUP","CONTROL_USER_INFO","CHECK_BLUETOOTH_DEVICE","CONTROL_BLUETOOTH","CONTROL_TIMER_INFO","STB_INTERNAL_CONNECTION","CONTROL_RECORDING","READ_RECORDING_STATE","WRITE_RECORDING_LIST","READ_RECORDING_LIST","READ_RECORDING_SCHEDULE","WRITE_RECORDING_SCHEDULE","READ_STORAGE_DEVICE_LIST","READ_TV_PROGRAM_INFO","CONTROL_BOX_CHANNEL","READ_TV_ACR_AUTH_TOKEN","READ_TV_CONTENT_STATE","READ_TV_CURRENT_TIME","ADD_LAUNCHER_CHANNEL","SET_CHANNEL_SKIP","RELEASE_CHANNEL_SKIP","CONTROL_CHANNEL_BLOCK","DELETE_SELECT_CHANNEL","CONTROL_CHANNEL_GROUP","SCAN_TV_CHANNELS","CONTROL_TV_POWER","CONTROL_WOL"],"signatures":[{"signatureVersion":1,"signature":"eyJhbGdvcml0aG0iOiJSU0EtU0hBMjU2Iiwia2V5SWQiOiJ0ZXN0LXNpZ25pbmctY2VydCIsInNpZ25hdHVyZVZlcnNpb24iOjF9.hrVRgjCwXVvE2OOSpDZ58hR+59aFNwYDyjQgKk3auukd7pcegmE2CzPCa0bJ0ZsRAcKkCTJrWo5iDzNhMBWRyaMOv5zWSrthlf7G128qvIlpMT0YNY+n/FaOHE73uLrS/g7swl3/qH/BGFG2Hu4RlL48eb3lLKqTt2xKHdCs6Cd4RMfJPYnzgvI4BNrFUKsjkcu+WD4OO2A27Pq1n50cMchmcaXadJhGrOqH5YmHdOCj5NSHzJYrsW0HPlpuAx/ECMeIZYDh6RMqaFM2DXzdKX9NmmyqzJ3o/0lkk/N97gfVRLW5hA29yeAwaCViZNCP8iC9aO0q9fQojoa7NQnAtw=="}]}'
$Tv = @{ devs = @{}; pair = $null; n = 0 }
foreach ($x in @($Cfg.tv.devices)) {
  if ($x -and $x.id) { $Tv.devs[[string]$x.id] = @{ id = [string]$x.id; ip = [string]$x.ip; mac = [string]$x.mac; name = [string]$x.name; key = (Unprotect ([string]$x.keyEnc)); pin = [string]$x.pin
                                                   conn = $null; online = $false; polled = 0; st = @{}; inputs = @(); apps = @(); error = $null } }
}
function Tv-SaveCfg { $Cfg.tv = @{ devices = @($Tv.devs.Values | ForEach-Object { @{ id = $_.id; ip = $_.ip; mac = $_.mac; name = $_.name; keyEnc = (Protect $_.key); pin = $_.pin } }) }; Save-Cfg }
function Tv-ById([string]$id) { $t = $Tv.devs[$id.Split('|')[1]]; if (-not $t) { throw 'TV não encontrada.' }; $t }
function Tv-Register($c, [string]$key) {
  $Tv.n++; $k = if ($key) { ',"client-key":"' + $key + '"' } else { '' }
  $c.Send('{"type":"register","id":"reg' + $Tv.n + '","payload":{"forcePairing":false,"pairingType":"PROMPT"' + $k + ',"manifest":' + $TvManifest + '}}', 3000)
}
function Tv-Open($t) {   # conexão que fica aberta; reabre quando a TV desliga e volta
  if ($t.conn -and $t.conn.IsOpen) { return $t.conn }
  if ($t.conn) { $t.conn.Close(); $t.conn = $null }
  $c = [LgTvConn]::new($t.ip, $t.pin, 1500)
  try {
    Tv-Register $c $t.key
    $end = (NowMs) + 3000
    while ((NowMs) -lt $end) {
      $m = $c.Receive(500); if (-not $m) { continue }; $j = $m | ConvertFrom-Json
      if ($j.type -eq 'registered') { $t.conn = $c; return $c }
      if ($j.type -eq 'error') { throw 'A TV não aceitou mais o Lar Central. Pareie de novo.' }
    }
    throw 'A TV não confirmou o acesso.'
  } catch { $c.Close(); throw }
}
function Tv-Req($t, [string]$uri, $payload = $null) {
  $c = Tv-Open $t
  $Tv.n++; $id = "r$($Tv.n)"
  $msg = @{ type = 'request'; id = $id; uri = $uri }; if ($null -ne $payload) { $msg.payload = $payload }
  try { $c.Send((ConvertTo-Json -InputObject $msg -Compress -Depth 5), 3000) } catch { $t.conn = $null; $c.Close(); throw }
  $end = (NowMs) + 3000
  while ((NowMs) -lt $end) {
    $m = $c.Receive(300); if (-not $m) { continue }; $j = $m | ConvertFrom-Json
    if ($j.id -ne $id) { continue }
    if ($j.type -eq 'error') { throw "A TV recusou o comando ($($j.error))." }
    return $j.payload
  }
  throw 'A TV não respondeu.'
}
function Tv-Wake($t) {   # Wake-on-LAN: liga a TV desligada (precisa "Ligar via Wi-Fi" ativado na TV)
  if (-not $t.mac) { return }
  $m = [byte[]]($t.mac -split '[:-]' | ForEach-Object { [Convert]::ToByte($_, 16) })
  $pkt = [byte[]](@(0xFF) * 6 + ($m * 16))
  $u = New-Object Net.Sockets.UdpClient; $u.EnableBroadcast = $true
  try { foreach ($dst in '255.255.255.255', (($t.ip -replace '\.\d+$', '.255'))) { foreach ($port in 9, 7) { [void]$u.Send($pkt, $pkt.Length, $dst, $port) } } } finally { $u.Close() }
}
function Tv-Poll {
  $now = NowMs
  foreach ($t in $Tv.devs.Values) {
    if ($now - $t.polled -lt $(if ($t.online) { 8000 } else { 30000 })) { continue }   # desligada de vez: tenta a cada 30 s
    $t.polled = $now
    try {
      $pw = Tv-Req $t 'ssap://com.webos.service.tvpower/power/getPowerState'
      $t.st.power = [string]$pw.state; $on = -not $pw.state -or $pw.state -in 'Active', 'Screen Off'
      $t.st.on = $on; $t.online = $true; $t.error = $null
      if ($on) {
        $v = Tv-Req $t 'ssap://audio/getVolume'
        if ($v.volumeStatus) { $t.st.volume = [int]$v.volumeStatus.volume; $t.st.muted = [bool]$v.volumeStatus.muteStatus } else { $t.st.volume = [int]$v.volume; $t.st.muted = [bool]$v.muted }
        $t.st.app = [string](Tv-Req $t 'ssap://com.webos.applicationManager/getForegroundAppInfo').appId
        if (-not $t.apps.Count -or $now - [int64]$t.listed -gt 600000) {   # entradas e apps mudam pouco: a cada 10 min
          $t.inputs = @((Tv-Req $t 'ssap://tv/getExternalInputList').devices | ForEach-Object { @{ id = [string]$_.id; label = [string]$_.label; app = [string]$_.appId; connected = [bool]$_.connected } })
          try { $t.apps = @((Tv-Req $t 'ssap://com.webos.applicationManager/listLaunchPoints').launchPoints | Where-Object { -not $_.systemApp -or $_.id -match 'livetv|hdmi' } | ForEach-Object { @{ id = [string]$_.id; title = [string]$_.title } }) }
          catch { $t.apps = $TvApps }   # algumas TVs não liberam a lista de apps: usa os mais comuns
          $t.listed = $now
          if (-not $t.mac) { Tv-FindMac $t }
        }
        if ($t.st.app -and -not (@($t.apps | Where-Object { $_.id -eq $t.st.app }).Count) -and $t.st.app -notmatch 'hdmi|livetv|home|launcher|settings') {
          $t.apps = @($t.apps) + @{ id = $t.st.app; title = (Tv-AppTitle $t $t.st.app) }   # app que apareceu na tela e não estava na lista
        }
      }
    } catch {
      $t.online = $false; $t.st.on = $false; $t.error = $_.Exception.Message
      if ($t.conn) { $t.conn.Close(); $t.conn = $null }
      if ($t.ptr) { $t.ptr.Close(); $t.ptr = $null }
    }
  }
}
$TvApps = @(@{ id = 'com.webos.app.livetv'; title = 'TV ao vivo' }, @{ id = 'netflix'; title = 'Netflix' }, @{ id = 'youtube.leanback.v4'; title = 'YouTube' }, @{ id = 'amazon'; title = 'Prime Video' },
             @{ id = 'com.disney.disneyplus-prod'; title = 'Disney+' }, @{ id = 'com.globo.globoplay'; title = 'Globoplay' }, @{ id = 'com.hbo.hbomax'; title = 'Max' }, @{ id = 'spotify-beehive'; title = 'Spotify' },
             @{ id = 'com.apple.appletv'; title = 'Apple TV' }, @{ id = 'com.webos.app.browser'; title = 'Navegador' })
function Tv-FindMac($t) {   # o MAC é preciso para ligar a TV pela rede (Wake-on-LAN)
  try { $ni = Tv-Req $t 'ssap://com.webos.service.connectionmanager/getinfo'; $t.mac = [string]$(if ($ni.wifiInfo.macAddress) { $ni.wifiInfo.macAddress } else { $ni.wiredInfo.macAddress }) } catch { }
  if (-not $t.mac -and (Test-Path '/proc/net/arp')) { foreach ($l in (Get-Content '/proc/net/arp')) { $f = $l -split '\s+'; if ($f[0] -eq $t.ip -and $f[3] -match '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' -and $f[3] -ne '00:00:00:00:00:00') { $t.mac = $f[3] } } }
  if (-not $t.mac -and $IsWin) { try { $t.mac = [string](Get-NetNeighbor -IPAddress $t.ip -ErrorAction Stop).LinkLayerAddress } catch { } }
  if ($t.mac) { Tv-SaveCfg }
}
function Tv-AppTitle($t, [string]$app) {
  foreach ($a in @($t.apps)) { if ($a.id -eq $app -and $a.title -ne $app) { return $a.title } }
  foreach ($i in @($t.inputs)) { if ($i.app -eq $app) { return $i.label } }
  if ($app -match 'livetv') { return 'TV ao vivo' }
  if ($app -match 'home|launcher') { return 'Tela inicial' }
  $known = @{ 'claro' = 'Claro TV+'; 'globo' = 'Globoplay'; 'netflix' = 'Netflix'; 'youtube' = 'YouTube'; 'amazon' = 'Prime Video'; 'disney' = 'Disney+'; 'hbo' = 'Max'; 'spotify' = 'Spotify'; 'pluto' = 'Pluto TV'; 'deezer' = 'Deezer'; 'twitch' = 'Twitch'; 'browser' = 'Navegador'; 'settings' = 'Configurações'; 'hdmi' = 'HDMI' }
  foreach ($k in $known.Keys) { if ($app -match "(?i)$k") { return $known[$k] } }
  # nome do pacote (ex.: com.empresa.nome-do-app) vira "Nome Do App"
  $last = ($app -split '\.')[-1] -replace '[-_]', ' '
  (Get-Culture).TextInfo.ToTitleCase($last)
}
function Tv-Devices {
  foreach ($t in $Tv.devs.Values) {
    $o = @{ id = "tv|$($t.id)|media"; name = $(if ($t.name) { $t.name } else { 'TV LG' }); type = 'media'; source = 'tv'; vendor = 'LG'; online = $true; on = [bool]$t.st.on }
    if ($t.st.on) { $o.volume = [int]$t.st.volume; $o.muted = [bool]$t.st.muted; $o.app = [string]$t.st.app; $o.appTitle = (Tv-AppTitle $t $t.st.app) }
    $o
  }
}
function Tv-Apply([string]$id, $P) {
  $t = $Tv.devs[$id]; if (-not $t) { throw 'Essa TV não está mais cadastrada.' }
  if ($P.ContainsKey('on')) {
    if ($P.on) {
      Tv-Wake $t
      if ($t.st.power -eq 'Screen Off') { try { [void](Tv-Req $t 'ssap://com.webos.service.tvpower/power/turnOnScreen') } catch { } }
    } else { [void](Tv-Req $t 'ssap://system/turnOff') }
  }
  if ($P.ContainsKey('volume')) { [void](Tv-Req $t 'ssap://audio/setVolume' @{ volume = [int](Clamp $P.volume 0 100) }) }
  if ($P.ContainsKey('muted')) { [void](Tv-Req $t 'ssap://audio/setMute' @{ mute = [bool]$P.muted }) }
  if ($P.ContainsKey('app')) { [void](Tv-Req $t 'ssap://system.launcher/launch' @{ id = [string]$P.app }) }
  $t.polled = 0
}
# controle remoto: o "Magic Remote" (ponteiro) e as teclas vão por um segundo soquete que a TV abre sob pedido
$TvButtons = @('UP', 'DOWN', 'LEFT', 'RIGHT', 'ENTER', 'BACK', 'HOME', 'MENU', 'EXIT', 'INFO', 'QMENU', 'DASH', 'RED', 'GREEN', 'YELLOW', 'BLUE') + @(0..9 | ForEach-Object { "$_" })
function Tv-Ptr($t) {
  if ($t.ptr -and $t.ptr.IsOpen) { return $t.ptr }
  if ($t.ptr) { $t.ptr.Close(); $t.ptr = $null }
  $sp = [string](Tv-Req $t 'ssap://com.webos.service.networkinput/getPointerInputSocket').socketPath
  if (-not $sp) { throw 'A TV não liberou o controle remoto.' }
  $t.ptr = [LgTvConn]::new($sp, $t.ip, $t.pin, 2000); $t.ptr
}
function Tv-Remote($t, [string]$msg) {
  try { (Tv-Ptr $t).Send($msg, 2000) }
  catch { if ($t.ptr) { $t.ptr.Close(); $t.ptr = $null }; (Tv-Ptr $t).Send($msg, 2000) }   # o soquete caiu: abre outro e tenta de novo
}
$TvCmds = @{ chup = 'ssap://tv/channelUp'; chdown = 'ssap://tv/channelDown'; volup = 'ssap://audio/volumeUp'; voldown = 'ssap://audio/volumeDown'
             play = 'ssap://media.controls/play'; pause = 'ssap://media.controls/pause'; stop = 'ssap://media.controls/stop'; rew = 'ssap://media.controls/rewind'; ff = 'ssap://media.controls/fastForward' }
# pareamento sem travar o servidor: a TV mostra "Permitir?" e a resposta chega quando alguém aceitar no controle
function Tv-PairStart([string]$ip, [string]$name) {
  if ($Tv.pair -and $Tv.pair.conn) { $Tv.pair.conn.Close() }
  $c = [LgTvConn]::new($ip, '', 3000)
  try { Tv-Register $c '' } catch { $c.Close(); throw }
  $Tv.pair = @{ conn = $c; ip = $ip; name = $name; started = (NowMs); state = 'waiting'; error = $null }
}
function Tv-PairTick {
  $p = $Tv.pair; if (-not $p -or $p.state -ne 'waiting') { return }
  try {
    while ($true) {
      $m = $p.conn.Receive(0); if (-not $m) { break }
      $j = $m | ConvertFrom-Json
      if ($j.type -eq 'registered' -and $j.payload.'client-key') {
        $info = $null; try { $p.conn.Send('{"type":"request","id":"si","uri":"ssap://system/getSystemInfo"}', 3000); $e = (NowMs) + 3000; while ((NowMs) -lt $e -and -not $info) { $r = $p.conn.Receive(300); if ($r) { $rj = $r | ConvertFrom-Json; if ($rj.id -eq 'si') { $info = $rj.payload } } } } catch { }
        $tid = $(if ($info -and $info.serialNumber) { [string]$info.serialNumber } else { $p.ip -replace '\.', '-' })
        $Tv.devs[$tid] = @{ id = $tid; ip = $p.ip; mac = ''; name = $(if ($p.name) { $p.name } else { 'TV LG' }); key = [string]$j.payload.'client-key'; pin = $p.conn.Seen
                            conn = $p.conn; online = $true; polled = 0; st = @{}; inputs = @(); apps = @(); error = $null; model = $(if ($info) { [string]$info.modelName } else { '' }) }
        Tv-SaveCfg; $p.state = 'done'; $p.conn = $null; Log-Event "TV $($Tv.devs[$tid].name) conectada ao Lar Central" 'system'; return
      }
      if ($j.type -eq 'error') { $p.state = 'error'; $p.error = 'A TV recusou o pedido.'; $p.conn.Close(); return }
    }
    if ((NowMs) - $p.started -gt 60000) { $p.state = 'error'; $p.error = 'Ninguém aceitou na TV a tempo. Tente de novo.'; $p.conn.Close() }
  } catch { $p.state = 'error'; $p.error = $_.Exception.Message; $p.conn.Close() }
}
