# Imagens da newsletter: busca segura, validação e redução. Dot-source depois de Common.ps1.
# Toda URL aqui vem de feed/página de terceiros (não-confiável):
#   - só https, só host com IP público (sem localhost/rede interna/metadata), redirect revalidado a cada salto
#   - teto de bytes lido do stream (não confia em Content-Length)
#   - tipo decidido pelos magic bytes: só JPEG/PNG/WebP (nada de SVG/GIF/HTML disfarçado)
#   - largura mínima descarta pixel de rastreamento, ícone e logo
# Risco residual aceito: DNS rebinding entre a checagem e a conexão (coletor pessoal, sem credenciais na rede).

function Test-PublicAddress([Net.IPAddress]$ip) {
  if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
  if ($ip.AddressFamily -eq 'InterNetwork') {
    $b = $ip.GetAddressBytes()
    if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224) { return $false }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }                 # link-local / metadata de nuvem
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false } # CGNAT
    if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) { return $false }
    if ($b[0] -eq 198 -and ($b[1] -eq 18 -or $b[1] -eq 19)) { return $false }
    return $true
  }
  if ([Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast) { return $false }
  $b6 = $ip.GetAddressBytes()
  if (($b6[0] -band 0xFE) -eq 0xFC) { return $false }                       # ULA fc00::/7
  if ($ip.Equals([Net.IPAddress]::IPv6Any)) { return $false }
  return $true
}

function Test-PublicHost([string]$HostName) {
  try { $ips = [Net.Dns]::GetHostAddresses($HostName) } catch { return $false }
  if (-not $ips -or $ips.Count -eq 0) { return $false }
  foreach ($ip in $ips) { if (-not (Test-PublicAddress $ip)) { return $false } }
  return $true
}

# GET com redirect manual (cada salto revalidado) e teto de bytes. Devolve @{ Bytes; ContentType; Url }.
function Invoke-SafeGet([string]$Url, [int]$MaxBytes, [string]$Accept = '*/*', [int]$TimeoutSec = 20) {
  $u = $null
  if (-not [Uri]::TryCreate($Url, 'Absolute', [ref]$u)) { throw "URL inválida" }
  for ($hop = 0; $hop -le 3; $hop++) {
    if ($u.Scheme -ne 'https') { throw "só https ($($u.Scheme))" }
    if (-not (Test-PublicHost $u.DnsSafeHost)) { throw "host não público: $($u.DnsSafeHost)" }
    $req = [Net.HttpWebRequest]::Create($u)
    $req.Method = 'GET'; $req.AllowAutoRedirect = $false; $req.UserAgent = $script:UserAgent; $req.Accept = $Accept
    $req.Timeout = $TimeoutSec * 1000; $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.AutomaticDecompression = [Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate
    try { $resp = $req.GetResponse() }
    catch [Net.WebException] { if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw } }
    try {
      $code = [int]$resp.StatusCode
      if ($code -ge 300 -and $code -lt 400) {
        $loc = $resp.Headers['Location']; if (-not $loc) { throw "redirect sem Location" }
        $u = New-Object Uri ($u, $loc); continue
      }
      if ($code -ne 200) { throw "HTTP $code" }
      $ms = New-Object IO.MemoryStream
      $st = $resp.GetResponseStream(); $buf = New-Object byte[] 65536
      while (($n = $st.Read($buf, 0, $buf.Length)) -gt 0) {
        $ms.Write($buf, 0, $n)
        if ($ms.Length -gt $MaxBytes) { throw "maior que $MaxBytes bytes" }
      }
      return @{ Bytes = $ms.ToArray(); ContentType = [string]$resp.ContentType; Url = $u.AbsoluteUri }
    } finally { $resp.Close() }
  }
  throw "redirects demais"
}

# og:image / twitter:image da página do artigo (só o <head> interessa; lê no máximo 1,5 MB)
function Get-PageImageUrl([string]$PageUrl) {
  $r = Invoke-SafeGet $PageUrl 1572864 'text/html,application/xhtml+xml'
  $html = $script:Utf8NoBom.GetString($r.Bytes, 0, [Math]::Min($r.Bytes.Length, 400000))
  foreach ($prop in 'og:image:secure_url', 'og:image', 'twitter:image') {
    $p = [regex]::Escape($prop)
    $m = [regex]::Match($html, "(?is)<meta\b[^>]*\b(?:property|name)\s*=\s*[""']$p[""'][^>]*\bcontent\s*=\s*[""']([^""']+)")
    if (-not $m.Success) { $m = [regex]::Match($html, "(?is)<meta\b[^>]*\bcontent\s*=\s*[""']([^""']+)[""'][^>]*\b(?:property|name)\s*=\s*[""']$p[""']") }
    if ($m.Success) {
      $v = [Net.WebUtility]::HtmlDecode($m.Groups[1].Value.Trim()); $abs = $null
      if ([Uri]::TryCreate((New-Object Uri $r.Url), $v, [ref]$abs)) { return $abs.AbsoluteUri }
    }
  }
  return $null
}

# Tipo e dimensões pelos bytes (sem System.Drawing: funciona no pwsh/Linux do Actions)
function Get-ImageInfo([byte[]]$b) {
  if (-not $b -or $b.Length -lt 32) { return $null }
  if ($b[0] -eq 0xFF -and $b[1] -eq 0xD8 -and $b[2] -eq 0xFF) {
    $i = 2
    while ($i + 9 -lt $b.Length) {
      if ($b[$i] -ne 0xFF) { $i++; continue }
      $m = [int]$b[$i + 1]
      if ($m -eq 0xFF) { $i++; continue }
      if ($m -eq 0xD8 -or $m -eq 0x01 -or ($m -ge 0xD0 -and $m -le 0xD7)) { $i += 2; continue }
      if ($m -ge 0xC0 -and $m -le 0xCF -and $m -ne 0xC4 -and $m -ne 0xC8 -and $m -ne 0xCC) {
        return @{ Type = 'jpg'; Height = ([int]$b[$i + 5] -shl 8) -bor $b[$i + 6]; Width = ([int]$b[$i + 7] -shl 8) -bor $b[$i + 8] }
      }
      $i += 2 + (([int]$b[$i + 2] -shl 8) -bor $b[$i + 3])
    }
    return $null
  }
  if ($b[0] -eq 0x89 -and $b[1] -eq 0x50 -and $b[2] -eq 0x4E -and $b[3] -eq 0x47) {
    $w = ([int]$b[16] -shl 24) -bor ([int]$b[17] -shl 16) -bor ([int]$b[18] -shl 8) -bor $b[19]
    $h = ([int]$b[20] -shl 24) -bor ([int]$b[21] -shl 16) -bor ([int]$b[22] -shl 8) -bor $b[23]
    return @{ Type = 'png'; Width = $w; Height = $h }
  }
  $ascii = [Text.Encoding]::ASCII
  if ($ascii.GetString($b, 0, 4) -eq 'RIFF' -and $ascii.GetString($b, 8, 4) -eq 'WEBP') {
    $chunk = $ascii.GetString($b, 12, 4)
    if ($chunk -eq 'VP8 ') { return @{ Type = 'webp'; Width = (([int]$b[27] -shl 8) -bor $b[26]) -band 0x3FFF; Height = (([int]$b[29] -shl 8) -bor $b[28]) -band 0x3FFF } }
    if ($chunk -eq 'VP8L') {
      $bits = [long]$b[21] -bor ([long]$b[22] -shl 8) -bor ([long]$b[23] -shl 16) -bor ([long]$b[24] -shl 24)
      return @{ Type = 'webp'; Width = [int](($bits -band 0x3FFF) + 1); Height = [int]((($bits -shr 14) -band 0x3FFF) + 1) }
    }
    if ($chunk -eq 'VP8X') {
      return @{ Type = 'webp'; Width = 1 + (([int]$b[26] -shl 16) -bor ([int]$b[25] -shl 8) -bor $b[24]); Height = 1 + (([int]$b[29] -shl 16) -bor ([int]$b[28] -shl 8) -bor $b[27]) }
    }
  }
  return $null
}

# Reduz JPEG/PNG largos para JPEG ($MaxWidth px). Só onde houver System.Drawing (Windows); senão devolve o original.
function Resize-ImageBytes([byte[]]$Bytes, $Info, [int]$MaxWidth) {
  if ($Info.Type -eq 'webp' -or $Info.Width -le $MaxWidth) { return @{ Bytes = $Bytes; Type = $Info.Type } }
  try {
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    $in = New-Object IO.MemoryStream (, $Bytes)
    $src = [Drawing.Image]::FromStream($in)
    $w = $MaxWidth; $h = [int][Math]::Round($src.Height * $MaxWidth / $src.Width)
    $bmp = New-Object Drawing.Bitmap $w, $h
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.Clear([Drawing.Color]::White)
    $g.InterpolationMode = 'HighQualityBicubic'; $g.SmoothingMode = 'HighQuality'; $g.PixelOffsetMode = 'HighQuality'
    $g.DrawImage($src, 0, 0, $w, $h)
    $enc = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' }
    $ep = New-Object Drawing.Imaging.EncoderParameters 1
    $ep.Param[0] = New-Object Drawing.Imaging.EncoderParameter ([Drawing.Imaging.Encoder]::Quality, [long]82)
    $out = New-Object IO.MemoryStream
    $bmp.Save($out, $enc, $ep)
    $g.Dispose(); $bmp.Dispose(); $src.Dispose(); $in.Dispose()
    return @{ Bytes = $out.ToArray(); Type = 'jpg' }
  } catch { return @{ Bytes = $Bytes; Type = $Info.Type } }
}

# Baixa, valida e grava em $Dir. Devolve o nome do arquivo (hash da URL de origem + extensão).
function Save-NewsImage([string]$Url, [string]$Dir, $Cfg) {
  $r = Invoke-SafeGet $Url ([int]$Cfg.maxBytes) 'image/avif;q=0,image/webp,image/jpeg,image/png;q=0.9'
  $info = Get-ImageInfo $r.Bytes
  if (-not $info) { throw "não é JPEG/PNG/WebP" }
  if ($info.Width -lt [int]$Cfg.minWidth -or $info.Height -lt [int]($Cfg.minWidth / 3)) { throw "pequena demais ($($info.Width)x$($info.Height))" }
  $ratio = $info.Width / [Math]::Max($info.Height, 1)
  if ($ratio -gt 4 -or $ratio -lt 0.5) { throw "proporção de banner/ícone ($($info.Width)x$($info.Height))" }
  $res = Resize-ImageBytes $r.Bytes $info ([int]$Cfg.maxWidth)
  $sha = [Security.Cryptography.SHA1]::Create()
  $hash = (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Url)) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 16)
  $name = "$hash.$($res.Type)"
  New-Item -ItemType Directory -Force -Path $Dir | Out-Null
  [IO.File]::WriteAllBytes((Join-Path $Dir $name), $res.Bytes)
  return $name
}

# acesso uniforme a itens do arquivo (PSCustomObject lido do JSON ou [ordered] recém-criado)
function Get-ItemField($o, [string]$k) { if ($o -is [Collections.IDictionary]) { return $o[$k] } return $o.$k }
function Set-ItemField($o, [string]$k, $v) {
  if ($o -is [Collections.IDictionary]) { $o[$k] = $v; return }
  if ($o.PSObject.Properties[$k]) { $o.$k = $v } else { $o | Add-Member -NotePropertyName $k -NotePropertyValue $v }
}
