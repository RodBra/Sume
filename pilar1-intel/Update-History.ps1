<#
.SYNOPSIS
  Acumula o histórico do hub em history\ (JSON Lines por mês, só cresce) para consumo futuro.

.DESCRIPTION
  Roda depois dos coletores (Run-Hub). Fontes: state\news-archive.json, state\ransom-posts.json,
  state\actor-mentions.json e site\data\*.js. Nada é apagado: o estado dos coletores tem retenção
  (90–120 dias); o histórico não.

    history\news\AAAA-MM.jsonl          1 linha por notícia (na primeira vez que aparece)
    history\ransomware\AAAA-MM.jsonl    1 linha por post em leak site (mês da descoberta)
    history\mentions\AAAA-MM.jsonl      1 linha por notícia que cita grupo APT/ransomware
    history\daily\AAAA.jsonl            1 linha por dia: retrato dos indicadores (reescrita no mesmo dia)

  Idempotente: cada registro tem um id estável (hash); rodar de novo não duplica.
  Esquema e exemplos de consulta: history\README.md.
#>
[CmdletBinding()]
param([string]$StateDir, [string]$SiteDir, [string]$HistoryDir, [string]$ThreatsConfig)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'lib/Common.ps1')
if (-not $StateDir)      { $StateDir      = Join-Path $here 'state' }
if (-not $SiteDir)       { $SiteDir       = Join-Path (Split-Path $here) 'site' }
if (-not $HistoryDir)    { $HistoryDir    = Join-Path (Split-Path $here) 'history' }
if (-not $ThreatsConfig) { $ThreatsConfig = Join-Path $here 'threats.json' }

$NowUtc = [DateTime]::UtcNow
$today  = $NowUtc.ToString('yyyy-MM-dd')
$sha    = [Security.Cryptography.SHA1]::Create()
function Get-Id([string]$s) { (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s.ToLowerInvariant())) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 16) }
function Get-Month([string]$iso) { if ($iso -and $iso.Length -ge 7) { $iso.Substring(0, 7) } else { $today.Substring(0, 7) } }
function To-Line($o) { ConvertTo-Json -InputObject $o -Depth 6 -Compress }

# ids já gravados nos meses tocados (cache por arquivo)
$idCache = @{}
function Get-Ids([string]$file) {
  if (-not $idCache.ContainsKey($file)) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    if (Test-Path $file) {
      foreach ($line in [IO.File]::ReadAllLines($file, $Utf8NoBom)) {
        $m = [regex]::Match($line, '"id":"([0-9a-f]+)"'); if ($m.Success) { [void]$set.Add($m.Groups[1].Value) }
      }
    }
    $idCache[$file] = $set
  }
  return , $idCache[$file]   # vírgula: devolve o HashSet inteiro (sem o PowerShell desmontá-lo em itens)
}

# acrescenta registros novos (por id) no arquivo do mês correspondente
function Add-Records([string]$Kind, $Records) {
  $dir = Join-Path $HistoryDir $Kind
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $added = 0; $buf = @{}
  foreach ($r in $Records) {
    $file = Join-Path $dir "$($r.month).jsonl"
    $ids = Get-Ids $file
    if (-not $ids.Add($r.rec.id)) { continue }
    if (-not $buf.ContainsKey($file)) { $buf[$file] = New-Object Text.StringBuilder }
    [void]$buf[$file].Append((To-Line $r.rec)).Append("`n")
    $added++
  }
  foreach ($f in $buf.Keys) { [IO.File]::AppendAllText($f, $buf[$f].ToString(), $Utf8NoBom) }
  return $added
}

function Read-JsData([string]$Path) {
  if (-not (Test-Path $Path)) { return $null }
  $js = Get-Content $Path -Raw -Encoding UTF8
  return ConvertFrom-JsonSafe ($js.Substring($js.IndexOf('{')).TrimEnd().TrimEnd(';'))
}

$cfgT = Read-JsonFile $ThreatsConfig
$keepVictims = -not ($cfgT -and $cfgT.showVictimNames -eq $false)
$out = [ordered]@{}

# ---------------------------------------------------------------- notícias
$news = @(Read-JsonFile (Join-Path $StateDir 'news-archive.json'))
$out['news'] = Add-Records 'news' @($news | Where-Object { $_ } | ForEach-Object {
  $key = if ($_.link) { $_.link } else { "$($_.source)|$($_.title)" }
  @{ month = Get-Month $_.edition; rec = [ordered]@{
      id = Get-Id "news|$key"; first_seen = $_.edition; group = $_.group; source = $_.source; title = $_.title
      link = $_.link; published = $_.published; summary = $_.summary; tags = @($_.tags); team = $_.team } }
})

# ---------------------------------------------------------------- ransomware (posts em leak sites)
$posts = @(Read-JsonFile (Join-Path $StateDir 'ransom-posts.json'))
$out['ransomware'] = Add-Records 'ransomware' @($posts | Where-Object { $_ -and $_.discovered } | ForEach-Object {
  @{ month = Get-Month $_.discovered; rec = [ordered]@{
      id = Get-Id "ransom|$($_.group)|$($_.victim)|$($_.discovered)"; discovered = $_.discovered; group = $_.group
      victim = $(if ($keepVictims) { $_.victim } else { $null }); sector = $_.sector; country = $_.country; first_seen = $today } }
})

# ---------------------------------------------------------------- menções a grupos em notícias
$ment = @(Read-JsonFile (Join-Path $StateDir 'actor-mentions.json'))
$out['mentions'] = Add-Records 'mentions' @($ment | Where-Object { $_ -and $_.link } | ForEach-Object {
  @{ month = Get-Month $_.date; rec = [ordered]@{
      id = Get-Id "mention|$($_.link)"; date = $_.date; source = $_.source; title = $_.title; link = $_.link
      apt = @($_.apt); ransom = @($_.ransom); first_seen = $today } }
})

# ---------------------------------------------------------------- retrato diário (1 linha por dia, reescrita no mesmo dia)
$N = Read-JsData (Join-Path $SiteDir 'data/news.js')
$T = Read-JsData (Join-Path $SiteDir 'data/threats.js')
function Count-By($items, [scriptblock]$key) { $h = [ordered]@{}; foreach ($i in $items) { foreach ($k in @(& $key $i)) { if ($k) { $h[$k] = 1 + [int]$h[$k] } } }; $h }
$ed = @($N.items | Where-Object { $_.edition -eq $today })
$R = $T.ransomware; $A = $T.apt
$snap = [ordered]@{
  date = $today; updated_utc = Format-IsoDate $NowUtc
  news = [ordered]@{
    items_today = $ed.Count
    by_group = Count-By $ed { param($i) $i.group }
    by_team  = Count-By $ed { param($i) $i.team }
    by_tag   = Count-By $ed { param($i) $i.tags } }
  ransomware = $(if ($R) { [ordered]@{
    posts_window = $R.total; posts_prev_window = $R.prevTotal; window_days = $T.windowDays; groups_active = $R.groupsActive
    posts_last_day = $R.daily[-1]
    top = @($R.top | ForEach-Object { [ordered]@{ name = $_.name; count = $_.count } })
    sectors = @($R.sectors); countries = @($R.countries)
    sector_coverage = $R.sectorCoverage; country_coverage = $R.countryCoverage } } else { $null })
  apt = $(if ($A) { [ordered]@{
    mentions_window = $A.mentionsInWindow
    top = @($A.top | ForEach-Object { [ordered]@{ id = $_.id; name = $_.name; count = $_.count } }) } } else { $null })
}
$dailyDir = Join-Path $HistoryDir 'daily'; New-Item -ItemType Directory -Force -Path $dailyDir | Out-Null
$dailyFile = Join-Path $dailyDir "$($today.Substring(0,4)).jsonl"
$lines = @(); if (Test-Path $dailyFile) { $lines = @([IO.File]::ReadAllLines($dailyFile, $Utf8NoBom) | Where-Object { $_ -and $_ -notmatch ('"date":"' + $today + '"') }) }
$lines += (To-Line $snap)
[IO.File]::WriteAllText($dailyFile, (($lines | Sort-Object) -join "`n") + "`n", $Utf8NoBom)
$out['daily'] = $today

Write-Host "Histórico: $HistoryDir"
foreach ($k in $out.Keys) { Write-Host ("  {0,-12} {1}" -f $k, $(if ($k -eq 'daily') { "retrato de $($out[$k])" } else { "+$($out[$k]) registros" })) }
