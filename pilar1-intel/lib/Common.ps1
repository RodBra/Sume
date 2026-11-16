# Funções compartilhadas pelos coletores. Dot-source:  . (Join-Path $here 'lib\Common.ps1')
# Compatível com Windows PowerShell 5.1 e PowerShell 7+.

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# PS 5.1: evita que arrays virem {"value":[...],"Count":n} no ConvertTo-Json
Remove-TypeData System.Array -ErrorAction SilentlyContinue

$script:UserAgent = 'Sume-Security-HUB-Collector/0.2 (+personal research digest)'
$script:Inv       = [Globalization.CultureInfo]::InvariantCulture
$script:Utf8NoBom = New-Object Text.UTF8Encoding $false

function Get-RemoteText([string]$Url, [int]$TimeoutSec = 60) {
  $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -UserAgent $script:UserAgent -TimeoutSec $TimeoutSec
  $text = $script:Utf8NoBom.GetString($r.RawContentStream.ToArray())
  return $text.TrimStart([char]0xFEFF)
}

function ConvertTo-UtcDate([string]$s) {
  if ([string]::IsNullOrWhiteSpace($s)) { return $null }
  $s = $s.Trim()
  $s = $s -replace '\s(EST)$', ' -0500' -replace '\s(EDT)$', ' -0400' `
          -replace '\s(CST)$', ' -0600' -replace '\s(CDT)$', ' -0500' `
          -replace '\s(PST)$', ' -0800' -replace '\s(PDT)$', ' -0700' `
          -replace '\s(UT|UTC)$', ' +0000'
  [DateTimeOffset]$d = [DateTimeOffset]::MinValue
  if ([DateTimeOffset]::TryParse($s, $script:Inv, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
    return $d.UtcDateTime
  }
  return $null
}

function Format-IsoDate($d) {
  if ($null -eq $d) { return $null }
  return ([DateTime]$d).ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv)
}

function Get-ChildText($Node, [string[]]$Names) {
  foreach ($n in $Names) {
    $c = $Node.SelectSingleNode("*[local-name()='$n']")
    if ($c -and $c.InnerText.Trim()) { return $c.InnerText.Trim() }
  }
  return ''
}

function Get-CleanText([string]$s, [int]$Max = 300) {
  if (-not $s) { return '' }
  $s = $s -replace '(?s)<(script|style)\b.*?</\1>', ' ' -replace '<[^>]+>', ' '
  $s = [Net.WebUtility]::HtmlDecode($s)
  $s = ($s -replace '\s+', ' ').Trim()
  if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max).TrimEnd() + '…' }
  return $s
}

function Get-SafeMd([string]$s) {
  # conteúdo de feed é não-confiável: neutraliza markdown/HTML ativo
  return ($s -replace '([\[\]\*_`<>|])', '\$1')
}

function Get-SafeUrl([string]$u) {
  if ($u -and $u.Trim() -match '^https?://[^\s<>"]+$') { return $u.Trim() }
  return $null
}

# Imagem declarada no próprio item do feed (media:content/thumbnail, enclosure, link rel=enclosure, ou 1ª <img> do HTML).
# Só devolve URL absoluta http(s); validação de verdade (host, tipo, tamanho) fica em lib/Images.ps1.
function Get-FeedNodeImage($Node, [string]$Html) {
  $cands = New-Object System.Collections.Generic.List[string]
  foreach ($m in @($Node.SelectNodes(".//*[(local-name()='content' or local-name()='thumbnail') and @url]"))) {
    $t = $m.GetAttribute('type'); $md = $m.GetAttribute('medium'); $u = $m.GetAttribute('url')
    if ($m.LocalName -eq 'thumbnail' -or $md -eq 'image' -or $t -like 'image/*' -or $u -match '(?i)\.(jpe?g|png|webp)(\?|$)') { $cands.Add($u) }
  }
  foreach ($e in @($Node.SelectNodes("*[local-name()='enclosure' and starts-with(@type,'image/')]"))) { $cands.Add($e.GetAttribute('url')) }
  foreach ($l in @($Node.SelectNodes("*[local-name()='link' and @rel='enclosure' and starts-with(@type,'image/')]"))) { $cands.Add($l.GetAttribute('href')) }
  if ($Html) { $m = [regex]::Match($Html, '(?i)<img\b[^>]*?\bsrc\s*=\s*["'']([^"'']+)'); if ($m.Success) { $cands.Add([Net.WebUtility]::HtmlDecode($m.Groups[1].Value)) } }
  foreach ($c in $cands) { if ($c -and $c.Trim() -match '^https?://[^\s<>"]+$') { return $c.Trim() } }
  return ''
}

function ConvertFrom-FeedXml([string]$XmlText) {
  $settings = New-Object System.Xml.XmlReaderSettings
  $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
  $settings.XmlResolver   = $null
  $reader = [System.Xml.XmlReader]::Create((New-Object IO.StringReader $XmlText), $settings)
  $doc = New-Object System.Xml.XmlDocument
  $doc.XmlResolver = $null
  $doc.Load($reader); $reader.Close()

  $out   = New-Object System.Collections.Generic.List[object]
  $items = $doc.SelectNodes("//*[local-name()='item']")
  if ($items.Count -gt 0) {
    foreach ($i in $items) {
      $out.Add([pscustomobject]@{
        Title   = Get-ChildText $i 'title'
        Link    = Get-ChildText $i @('link', 'guid')
        Date    = ConvertTo-UtcDate (Get-ChildText $i @('pubDate', 'date', 'published', 'updated'))
        Summary = Get-ChildText $i @('description', 'encoded', 'summary')
        Content = Get-ChildText $i @('encoded')
        Authors = @()
        Image   = Get-FeedNodeImage $i ((Get-ChildText $i @('encoded')) + ' ' + (Get-ChildText $i @('description')))
      })
    }
  } else {
    foreach ($e in $doc.SelectNodes("//*[local-name()='entry']")) {
      $links = @($e.SelectNodes("*[local-name()='link']"))
      $alt = $links | Where-Object { -not $_.GetAttribute('rel') -or $_.GetAttribute('rel') -eq 'alternate' } | Select-Object -First 1
      if (-not $alt) { $alt = $links | Select-Object -First 1 }
      $out.Add([pscustomobject]@{
        Title   = Get-ChildText $e 'title'
        Link    = $(if ($alt) { $alt.GetAttribute('href') } else { '' })
        Date    = ConvertTo-UtcDate (Get-ChildText $e @('published', 'updated'))
        Summary = Get-ChildText $e @('summary', 'content')
        Content = Get-ChildText $e @('content')
        Authors = @($e.SelectNodes("*[local-name()='author']/*[local-name()='name']") | ForEach-Object { $_.InnerText.Trim() })
        Image   = Get-FeedNodeImage $e (Get-ChildText $e @('content', 'summary'))
      })
    }
  }
  return $out
}

function New-WordRegex([string[]]$Words, [switch]$CaseSensitive) {
  $body = ($Words | ForEach-Object { "(?:$_)" }) -join '|'
  $opt  = if ($CaseSensitive) { 'None' } else { 'IgnoreCase' }
  return New-Object regex ("\b(?:$body)\b", $opt)
}

$script:HasDateKind = (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')

# pwsh 7 converte strings ISO em DateTime no ConvertFrom-Json; aqui todas as datas são strings.
function ConvertTo-StringDates($o) {
  if ($null -eq $o) { return $o }
  if ($o -is [DateTime]) {
    if ($o.Kind -eq 'Unspecified' -and $o.TimeOfDay.Ticks -eq 0) { return $o.ToString('yyyy-MM-dd', $script:Inv) }
    return $o.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv)
  }
  if ($o -is [Collections.IList]) { for ($i = 0; $i -lt $o.Count; $i++) { $o[$i] = ConvertTo-StringDates $o[$i] }; return ,$o }
  if ($o -is [Management.Automation.PSCustomObject]) {
    foreach ($p in $o.PSObject.Properties) { $p.Value = ConvertTo-StringDates $p.Value }
  }
  return $o
}

function ConvertFrom-JsonSafe([string]$Text) {
  if ($script:HasDateKind) { return ($Text | ConvertFrom-Json -DateKind String) }
  $o = $Text | ConvertFrom-Json
  if ($PSVersionTable.PSVersion.Major -ge 6) { $o = ConvertTo-StringDates $o }
  return $o
}

function Read-JsonFile([string]$Path) {
  if (-not (Test-Path $Path)) { return $null }
  return (ConvertFrom-JsonSafe (Get-Content -Raw -Encoding UTF8 $Path))
}

# JSON grande (MITRE ATT&CK ~50 MB) → dicionários indexáveis com $o['chave'] em 5.1 e 7+
function ConvertFrom-LargeJson([string]$Text) {
  if ($PSVersionTable.PSVersion.Major -ge 6) { return ($Text | ConvertFrom-Json -AsHashtable) }
  Add-Type -AssemblyName System.Web.Extensions
  $js = New-Object System.Web.Script.Serialization.JavaScriptSerializer
  $js.MaxJsonLength = [int]::MaxValue; $js.RecursionLimit = 1000
  return $js.DeserializeObject($Text)
}

function Write-JsonFile([string]$Path, $Object, [int]$Depth = 8) {
  New-Item -ItemType Directory -Force -Path (Split-Path $Path) | Out-Null
  [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Object -Depth $Depth -Compress), $script:Utf8NoBom)
}

# Gera um .js (window.X = {...}) — funciona em file:// e no GitHub Pages sem servidor
function Write-JsData([string]$Path, [string]$VarName, $Object, [int]$Depth = 10) {
  New-Item -ItemType Directory -Force -Path (Split-Path $Path) | Out-Null
  $json = ConvertTo-Json -InputObject $Object -Depth $Depth -Compress
  [IO.File]::WriteAllText($Path, "window.$VarName = $json;`n", $script:Utf8NoBom)
}
