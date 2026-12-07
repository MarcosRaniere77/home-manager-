# =====================================================================
#  SPOTIFY — o que está tocando na sua conta (em qualquer aparelho) e os controles, pela API oficial.
#  Precisa de um app de desenvolvedor em developer.spotify.com (Client ID e Secret) e de entrar uma vez na conta.
#  Ler o que toca funciona em qualquer conta; tocar, pausar, volume e trocar de aparelho exigem Spotify Premium.
#  Carregado pelo lar-central-server.ps1.
# =====================================================================
$SpRedirect = 'http://127.0.0.1:8888/callback'   # não precisa existir: o navegador mostra erro e o endereço traz o código
$SpScopes = 'user-read-playback-state user-modify-playback-state user-read-currently-playing playlist-read-private playlist-read-collaborative user-library-read user-read-recently-played user-follow-read'
$Sp = @{ at = ''; atExp = 0; st = $null; polled = 0; error = $null; state = '' }
function Sp-Ready { [bool]($Cfg.spotify.clientId -and $Cfg.spotify.secretEnc -and $Cfg.spotify.refreshEnc) }
function Sp-TokenReq($form) {
  $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("$($Cfg.spotify.clientId):$(Unprotect $Cfg.spotify.secretEnc)"))
  $body = ($form.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString([string]$_.Value))" }) -join '&'
  try { Invoke-RestMethod 'https://accounts.spotify.com/api/token' -Method Post -Headers @{ Authorization = "Basic $basic" } -ContentType 'application/x-www-form-urlencoded' -Body $body -TimeoutSec 10 }
  catch { $m = $_.ErrorDetails.Message; throw "O Spotify recusou: $(if ($m) { $m } else { $_.Exception.Message })" }
}
function Sp-Token {
  if ($Sp.at -and (NowMs) -lt $Sp.atExp) { return $Sp.at }
  $r = Sp-TokenReq @{ grant_type = 'refresh_token'; refresh_token = (Unprotect $Cfg.spotify.refreshEnc) }
  $Sp.at = [string]$r.access_token; $Sp.atExp = (NowMs) + ([int]$r.expires_in - 60) * 1000
  if ($r.refresh_token) { $Cfg.spotify.refreshEnc = Protect ([string]$r.refresh_token); Save-Cfg }
  $Sp.at
}
function Sp-Api([string]$method, [string]$path, $body = $null) {
  $p = @{ Uri = "https://api.spotify.com/v1$path"; Method = $method; Headers = @{ Authorization = "Bearer $(Sp-Token)" }; TimeoutSec = 8; UseBasicParsing = $true }
  if ($null -ne $body) { $p.Body = (ConvertTo-Json -InputObject $body -Compress -Depth 5); $p.ContentType = 'application/json' }
  elseif ($method -ne 'GET') { $p.Body = '' }   # PUT/POST sem corpo também precisam de Content-Length
  try { $r = Invoke-WebRequest @p } catch {
    $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
    $det = [string]$_.ErrorDetails.Message
    if ($code -eq 403 -and $det -match '(?i)not registered|developer dashboard|user may not') { throw 'Sua conta não está liberada no app do Spotify: em developer.spotify.com, abra o app Lar Central → Gerenciamento de usuários e adicione o seu e-mail do Spotify.' }
    if ($code -eq 403 -and $path -like '/me/player*' -and $method -ne 'GET') { throw 'O Spotify só deixa controlar com conta Premium.' }
    if ($code -eq 403) { Write-Host "  Spotify 403 em $method $($path -replace '\?.*$', ''): $det" -ForegroundColor Yellow; throw "O Spotify recusou ($($path -replace '\?.*$', '')). Entre de novo em Integrações → Spotify; se continuar, a conta pode não ter Premium." }
    if ($code -eq 404) { throw 'Nenhum aparelho com o Spotify ativo agora. Abra o Spotify em algum aparelho.' }
    if ($code -eq 401) { $Sp.at = ''; throw 'O acesso ao Spotify expirou. Entre de novo em Integrações → Spotify.' }
    throw "Spotify: $($_.Exception.Message)"
  }
  if ($r.Content) { $r.Content | ConvertFrom-Json } else { $null }   # 204 = nada tocando
}
function Sp-Poll {   # o que está tocando: a cada 5 s
  $now = NowMs; if ($now - $Sp.polled -lt 5000) { return }; $Sp.polled = $now
  try { $Sp.st = Sp-Api 'GET' '/me/player'; if ($Sp.error) { Write-Host '  Spotify: voltou a responder' }; $Sp.error = $null; if (-not $Sp.seen) { $Sp.seen = $true; Write-Host "  Spotify: conectado · $(if ($Sp.st) { 'tocando em ' + $Sp.st.device.name } else { 'nada tocando agora' })" } }
  catch { $m = $_.Exception.Message; if ($m -ne $Sp.error) { Write-Host "  Spotify: $m" -ForegroundColor Yellow }; $Sp.error = $m; $Sp.polled = $now + 25000 }   # erro: espera 30 s (e avisa no registro quando muda)
}
function Sp-Devices {
  if (-not (Sp-Ready)) { return }
  $s = $Sp.st
  $o = @{ id = 'spotify|me|media'; name = 'Spotify'; type = 'media'; source = 'spotify'; vendor = 'Spotify'; vroom = 'Sala'; online = $true; on = [bool]($s -and $s.is_playing)
          title = ''; artist = ''; album = ''; art = ''; dur = 0; pos = 0; device = '' }
  if ($s) {
    $o.volume = [int]$s.device.volume_percent; $o.device = [string]$s.device.name; $o.shuffle = [bool]$s.shuffle_state; $o.repeat = [string]$s.repeat_state
    $o.pos = [int]([double]$s.progress_ms / 1000)
    if ($s.item) {
      $o.title = [string]$s.item.name; $o.dur = [int]([double]$s.item.duration_ms / 1000)
      $o.artist = (@($s.item.artists | ForEach-Object { $_.name }) -join ', '); if (-not $o.artist -and $s.item.show) { $o.artist = [string]$s.item.show.name }
      $o.album = [string]$s.item.album.name
      $imgs = @(@($s.item.album.images) + @($s.item.images) | Where-Object { $_ -and $_.url })
      if ($imgs.Count) { $o.art = [string]($imgs | Sort-Object { [math]::Abs([int]$_.width - 300) } | Select-Object -First 1).url }   # capa de ~300 px
    }
  }
  $o
}
function Sp-Apply($P) {
  if ($P.ContainsKey('on')) { [void](Sp-Api 'PUT' $(if ($P.on) { '/me/player/play' } else { '/me/player/pause' })) }
  if ($P.ContainsKey('volume')) { [void](Sp-Api 'PUT' "/me/player/volume?volume_percent=$([int](Clamp $P.volume 0 100))") }
  $Sp.polled = 0
}
function Sp-Cmd([string]$cmd) {
  switch ($cmd) {
    'next' { [void](Sp-Api 'POST' '/me/player/next') }
    'prev' { [void](Sp-Api 'POST' '/me/player/previous') }
    'shuffle' { [void](Sp-Api 'PUT' "/me/player/shuffle?state=$(if ($Sp.st -and $Sp.st.shuffle_state) { 'false' } else { 'true' })") }
    'repeat' { $n = @{ off = 'context'; context = 'track'; track = 'off' }[[string]$Sp.st.repeat_state]; if (-not $n) { $n = 'context' }; [void](Sp-Api 'PUT' "/me/player/repeat?state=$n") }
    default { throw 'Comando desconhecido.' }
  }
  $Sp.polled = 0
}
# biblioteca, busca e tocar algo escolhido (precisam das permissões de playlists/biblioteca: quem entrou antes delas entra de novo)
$SpLibScopes = 'playlist-read-private', 'playlist-read-collaborative', 'user-library-read', 'user-read-recently-played', 'user-follow-read'
function Sp-HasLib { $sc = [string]$Cfg.spotify.scope; $sc -and @($SpLibScopes | Where-Object { $sc -notmatch $_ }).Count -eq 0 }
function Sp-Img($imgs) { $l = @(@($imgs) | Where-Object { $_ -and $_.url }); if ($l.Count) { [string]($l | Sort-Object { [math]::Abs([int]$_.width - 200) } | Select-Object -First 1).url } else { '' } }
function Sp-Item($x, [string]$kind) {
  switch ($kind) {
    'track' { @{ kind = 'track'; uri = [string]$x.uri; name = [string]$x.name; sub = (@($x.artists | ForEach-Object { $_.name }) -join ', '); img = (Sp-Img $x.album.images) } }
    'album' { @{ kind = 'album'; uri = [string]$x.uri; name = [string]$x.name; sub = (@($x.artists | ForEach-Object { $_.name }) -join ', '); img = (Sp-Img $x.images) } }
    'artist' { @{ kind = 'artist'; uri = [string]$x.uri; name = [string]$x.name; sub = 'Artista'; img = (Sp-Img $x.images) } }
    'playlist' { @{ kind = 'playlist'; uri = [string]$x.uri; name = [string]$x.name; sub = $(if ($x.owner) { [string]$x.owner.display_name } else { '' }); img = (Sp-Img $x.images) } }
  }
}
function Sp-Library {
  $pl = @(@((Sp-Api 'GET' '/me/playlists?limit=50').items) | Where-Object { $_ } | ForEach-Object { Sp-Item $_ 'playlist' })
  $seen = @{}; $rec = @(foreach ($i in @((Sp-Api 'GET' '/me/player/recently-played?limit=40').items)) { if ($i -and $i.track -and -not $seen[[string]$i.track.uri]) { $seen[[string]$i.track.uri] = 1; Sp-Item $i.track 'track' } }) | Select-Object -First 20
  $ar = @(); try { $ar = @(@((Sp-Api 'GET' '/me/following?type=artist&limit=50').artists.items) | Where-Object { $_ } | ForEach-Object { Sp-Item $_ 'artist' }) } catch { }
  $liked = 0; try { $liked = [int](Sp-Api 'GET' '/me/tracks?limit=1').total } catch { }
  @{ playlists = $pl; recent = @($rec); artists = $ar; liked = $liked }
}
function Sp-Search([string]$q) {
  $r = Sp-Api 'GET' "/search?type=track,artist,album,playlist&limit=10&q=$([Uri]::EscapeDataString($q))"
  @{ tracks = @(@($r.tracks.items) | Where-Object { $_ } | ForEach-Object { Sp-Item $_ 'track' }); artists = @(@($r.artists.items) | Where-Object { $_ } | ForEach-Object { Sp-Item $_ 'artist' }); albums = @(@($r.albums.items) | Where-Object { $_ } | ForEach-Object { Sp-Item $_ 'album' })
     playlists = @(@($r.playlists.items) | Where-Object { $_ } | ForEach-Object { Sp-Item $_ 'playlist' }) }
}
function Sp-Play([string]$uri) {   # música: toca só ela; álbum/playlist: toca a lista inteira
  if ($uri -ne 'spotify:liked' -and $uri -notmatch '^spotify:(track|album|playlist|artist):[A-Za-z0-9]+$') { throw 'Item inválido.' }
  $body = if ($uri -eq 'spotify:liked') { @{ uris = @(@((Sp-Api 'GET' '/me/tracks?limit=50').items) | Where-Object { $_ -and $_.track } | ForEach-Object { [string]$_.track.uri }) } }   # Músicas curtidas: as 50 mais recentes
           elseif ($uri -like 'spotify:track:*') { @{ uris = @($uri) } } else { @{ context_uri = $uri } }
  try { [void](Sp-Api 'PUT' '/me/player/play' $body) }
  catch {
    if ($_.Exception.Message -notmatch 'Nenhum aparelho') { throw }
    $dev = @(@((Sp-Api 'GET' '/me/player/devices').devices) | Where-Object { $_ -and -not $_.is_restricted }) | Select-Object -First 1   # nada ativo: usa o primeiro aparelho aberto
    if (-not $dev) { throw 'Nenhum aparelho com o Spotify aberto. Abra o Spotify no tablet ou no celular.' }
    [void](Sp-Api 'PUT' "/me/player/play?device_id=$($dev.id)" $body)
  }
  $Sp.polled = 0
}
function Sp-Seek([int]$sec) { [void](Sp-Api 'PUT' "/me/player/seek?position_ms=$([math]::Max(0, $sec) * 1000)"); $Sp.polled = 0 }
function Sp-Status { @{ configured = [bool]($Cfg.spotify.clientId -and $Cfg.spotify.secretEnc); loggedIn = (Sp-Ready); clientId = [string]$Cfg.spotify.clientId; redirect = $SpRedirect; error = $Sp.error; lib = (Sp-HasLib) } }
