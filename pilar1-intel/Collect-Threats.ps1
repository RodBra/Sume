<#
.SYNOPSIS
  Coletor de atividade de grupos de ameaça → site\data\threats.js

.DESCRIPTION
  - Ransomware: posts em leak sites via RansomLook (CC BY 4.0) → top 10 por vítimas na janela,
    setores/países estimados, série diária e últimas atividades.
  - APTs: perfis do MITRE ATT&CK (cache semanal) + menções em feeds de notícias de segurança
    (histórico acumulado em state\actor-mentions.json) → top 10 por menções na janela.

  Setor e país das vítimas são HEURÍSTICOS (keywords e ccTLD do domínio); o site rotula como estimativa.
#>
[CmdletBinding()]
param(
  [string]$ConfigPath,
  [string]$StateDir,
  [string]$SiteDir,
  [int]   $MentionRetentionDays = 120,
  [switch]$RefreshAttack
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'lib/Common.ps1')
if (-not $ConfigPath) { $ConfigPath = Join-Path $here 'threats.json' }
if (-not $StateDir)   { $StateDir   = Join-Path $here 'state' }
if (-not $SiteDir)    { $SiteDir    = Join-Path (Split-Path $here) 'site' }

$cfg     = Read-JsonFile $ConfigPath
$Window  = [int]$cfg.windowDays
$NowUtc  = [DateTime]::UtcNow
$WinFrom = $NowUtc.Date.AddDays(-($Window - 1))
$PrevFrom = $WinFrom.AddDays(-$Window)
$failures = New-Object System.Collections.Generic.List[string]
$stats    = [ordered]@{}

$sectorRx = [ordered]@{}
foreach ($p in $cfg.sectors.PSObject.Properties) { $sectorRx[$p.Name] = New-Object regex ($p.Value, 'IgnoreCase') }
# atribuição: exige frase de atribuição perto do país ("attributed to Russia", "China-nexus", "Iran's"),
# senão "targets China" viraria origem China
$originRx = [ordered]@{}
foreach ($p in $cfg.origins.PSObject.Properties) {
  $x = $p.Value
  $pat = "(attributed to|linked to|associated with|sponsored by|backed by|based in|operat\w* (out of|from|on behalf of)|on behalf of|working for|part of|affiliated with|tied to)[^.]{0,70}?$x" +
         "|$x(\s*\(\w+\))?\W{0,3}(based|nexus|sponsored|state-sponsored|linked|aligned|affiliated|backed|origin)" +
         "|$x\s*'s\b|\b(suspected|likely|possibly)\s+$x"
  $originRx[$p.Name] = New-Object regex ($pat, 'IgnoreCase')
}
$ccMap = @{}
foreach ($p in $cfg.ccTLD.PSObject.Properties) { $ccMap[$p.Name] = $p.Value }

function Get-Sectors([string]$text) { @($sectorRx.Keys | Where-Object { $sectorRx[$_].IsMatch($text) }) }

$countryRx = [ordered]@{}
if ($cfg.countryNames) { foreach ($p in $cfg.countryNames.PSObject.Properties) { $countryRx[$p.Name] = New-Object regex ($p.Value, 'None') } }

function Get-Country([string]$title, [string]$desc) {
  # 1) sufixo "(US)"  2) ccTLD do domínio no título  3) nome de país/estado/forma societária no texto
  if ($title -match '\(([A-Z]{2})\)\s*$') { $cc = $Matches[1].ToLower(); if ($ccMap[$cc]) { return $ccMap[$cc] } }
  $m = [regex]::Match($title, '(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:(?:com|co|org|net|gov|edu|ac)\.)?([a-z]{2})\b')
  if ($m.Success) { $cc = $m.Groups[1].Value.ToLower(); if ($cc -eq 'gb') { $cc = 'uk' }; if ($ccMap[$cc]) { return $ccMap[$cc] } }
  foreach ($k in $countryRx.Keys) { if ($countryRx[$k].IsMatch("$title $desc")) { return $k } }
  return $null
}

function Get-TopCounts($values, [int]$n = 5) {
  @($values | Where-Object { $_ } | Group-Object | Sort-Object @{e='Count';Descending=$true}, @{e='Name';Descending=$false} |
    Select-Object -First $n | ForEach-Object { [ordered]@{ name = $_.Name; count = $_.Count } })
}

function Get-DailySeries($dates) {
  $arr = New-Object int[] $Window
  foreach ($d in $dates) {
    $i = [int][Math]::Floor(($d.Date - $WinFrom).TotalDays)
    if ($i -ge 0 -and $i -lt $Window) { $arr[$i]++ }
  }
  return @($arr)
}

# ================================================================ 1. Ransomware (RansomLook)
$ransom = $null
$rTopNames = @()
try {
  $url   = $cfg.ransomlook.postsUrl -replace '\{days\}', ($Window * 2)
  $posts = ConvertFrom-JsonSafe (Get-RemoteText $url 120)
  $parsed = foreach ($p in $posts) {
    $d = ConvertTo-UtcDate $p.discovered
    if (-not $d -or -not $p.group_name) { continue }
    $title = Get-CleanText $p.post_title 140
    $desc  = Get-CleanText $p.description 1500
    $sec   = @(Get-Sectors "$title $desc")
    [pscustomobject]@{
      Group   = ([string]$p.group_name).Trim()
      Date    = $d
      Victim  = $title
      Sector  = $(if ($sec.Count) { $sec[0] } else { $null })
      Country = Get-Country $p.post_title $desc
    }
  }
  $cur  = @($parsed | Where-Object { $_.Date -ge $WinFrom })
  $prev = @($parsed | Where-Object { $_.Date -ge $PrevFrom -and $_.Date -lt $WinFrom })
  $prevByGroup = @{}
  foreach ($g in ($prev | Group-Object Group)) { $prevByGroup[$g.Name] = $g.Count }
  $stats['RansomLook'] = "$($cur.Count) posts em $Window dias"

  $top = New-Object System.Collections.Generic.List[object]
  $rank = 0
  foreach ($g in ($cur | Group-Object Group | Sort-Object Count -Descending | Select-Object -First 10)) {
    $rank++
    $items = @($g.Group | Sort-Object Date -Descending)
    $profile = $null
    try {
      $gj = ConvertFrom-JsonSafe (Get-RemoteText ($cfg.ransomlook.groupApi -replace '\{name\}', [Uri]::EscapeDataString($g.Name)))
      $profile = Get-CleanText (@($gj)[0].meta) 600
      Start-Sleep -Milliseconds 700
    } catch { }
    $top.Add([ordered]@{
      rank      = $rank
      name      = $g.Name
      count     = $g.Count
      prevCount = [int]$prevByGroup[$g.Name]
      daily     = Get-DailySeries ($items | ForEach-Object Date)
      lastSeen  = Format-IsoDate $items[0].Date
      sectors   = Get-TopCounts ($items | ForEach-Object Sector)
      countries = Get-TopCounts ($items | ForEach-Object Country)
      sectorCoverage  = @($items | Where-Object Sector).Count
      countryCoverage = @($items | Where-Object Country).Count
      profile   = $profile
      url       = ($cfg.ransomlook.groupPage -replace '\{name\}', [Uri]::EscapeDataString($g.Name))
      latest    = @($items | Select-Object -First 6 | ForEach-Object {
                    [ordered]@{ date = Format-IsoDate $_.Date; victim = $(if ($cfg.showVictimNames) { $_.Victim } else { $null });
                                sector = $_.Sector; country = $_.Country } })
      news      = @()
    })
  }
  $rTopNames = @($top | ForEach-Object { $_.name })

  $ransom = [ordered]@{
    total       = $cur.Count
    prevTotal   = $prev.Count
    groupsActive = @($cur | Group-Object Group).Count
    daily       = Get-DailySeries ($cur | ForEach-Object Date)
    sectors     = Get-TopCounts ($cur | ForEach-Object Sector) 8
    countries   = Get-TopCounts ($cur | ForEach-Object Country) 8
    sectorCoverage  = @($cur | Where-Object Sector).Count
    countryCoverage = @($cur | Where-Object Country).Count
    top         = $top
    recent      = @($cur | Sort-Object Date -Descending | Select-Object -First 40 | ForEach-Object {
                    [ordered]@{ date = Format-IsoDate $_.Date; group = $_.Group;
                                victim = $(if ($cfg.showVictimNames) { $_.Victim } else { $null });
                                sector = $_.Sector; country = $_.Country } })
  }
} catch {
  $failures.Add("RansomLook: $($_.Exception.Message)")
  $stats['RansomLook'] = 'falhou'
}

# ================================================================ 2. MITRE ATT&CK (cache)
$attackCache = Join-Path $StateDir 'attack-groups.json'
$needRefresh = $RefreshAttack -or -not (Test-Path $attackCache) -or
               ((Get-Item $attackCache).LastWriteTimeUtc -lt $NowUtc.AddDays(-[int]$cfg.attack.refreshDays))
if ($needRefresh) {
  try {
    $bundle = ConvertFrom-LargeJson (Get-RemoteText $cfg.attack.url 180)
    $slim = foreach ($o in $bundle['objects']) {
      if ($o['type'] -ne 'intrusion-set' -or $o['revoked'] -or $o['x_mitre_deprecated']) { continue }
      $ref  = @($o['external_references']) | Where-Object { $_['source_name'] -eq 'mitre-attack' } | Select-Object -First 1
      $desc = [string]$o['description']
      $desc = $desc -replace '\(Citation:[^)]*\)', '' -replace '\[([^\]]+)\]\([^)]+\)', '$1'
      $desc = ($desc -replace '\s+', ' ').Trim()
      [ordered]@{
        id          = $ref['external_id']
        name        = [string]$o['name']
        aliases     = @($o['aliases'] | Where-Object { $_ -ne $o['name'] })
        description = $desc
        url         = $ref['url']
        modified    = [string]$o['modified']
      }
    }
    Write-JsonFile $attackCache @($slim)
    $stats['MITRE ATT&CK'] = "$(@($slim).Count) grupos (atualizado)"
  } catch {
    $failures.Add("MITRE ATT&CK: $($_.Exception.Message)")
    $stats['MITRE ATT&CK'] = 'falhou (usando cache se houver)'
  }
} else { $stats['MITRE ATT&CK'] = 'cache' }

$attack = @(Read-JsonFile $attackCache)
$stop   = @{}; foreach ($s in $cfg.aliasStoplist) { $stop[$s.ToLower()] = $true }
$minLen = [int]$cfg.aliasMinLength
$aptMatchers = foreach ($g in $attack) {
  if (-not $g.id) { continue }
  $names = @($g.name) + @($g.aliases)
  $extra = $cfg.extraAliases.($g.id); if ($extra) { $names += @($extra) }
  $names = @($names | Where-Object { $_ -and $_.Length -ge $minLen -and -not $stop[$_.ToLower()] } | Sort-Object -Unique)
  if (-not $names.Count) { continue }
  [pscustomobject]@{ Id = $g.id; Rx = New-WordRegex ($names | ForEach-Object { [regex]::Escape($_) }) -CaseSensitive }
}
$attackById = @{}; foreach ($g in $attack) { $attackById[$g.id] = $g }

# ================================================================ 3. Menções em notícias
$ransomNewsRx = @{}
foreach ($n in $rTopNames) {
  if ($n.Length -lt 3) { continue }
  $e = [regex]::Escape($n) -replace '\\ ', '\s+'
  $ransomNewsRx[$n] = New-Object regex ("\b$e\b\s+(ransomware|gang|group|operation|operators|affiliates?)\b|\bransomware\s+(group|gang|operation)?\s*$e\b", 'IgnoreCase')
}

$mentionsPath = Join-Path $StateDir 'actor-mentions.json'
$mentions = @{}
$oldM = Read-JsonFile $mentionsPath
if ($oldM) { foreach ($m in @($oldM)) { $mentions[$m.link] = $m } }

$newsCount = 0
foreach ($src in $cfg.news) {
  try {
    $n = 0
    foreach ($it in (ConvertFrom-FeedXml (Get-RemoteText $src.url))) {
      $link = Get-SafeUrl $it.Link
      if (-not $link) { continue }
      $title = Get-CleanText $it.Title 220
      # usa o texto completo (content:encoded) quando o feed oferece — APTs costumam ser citados no corpo
      $text  = "$title $(Get-CleanText $it.Summary 3000) $(Get-CleanText $it.Content 60000)"
      $apt   = @($aptMatchers | Where-Object { $_.Rx.IsMatch($text) } | ForEach-Object Id)
      $rans  = @($ransomNewsRx.Keys | Where-Object { $ransomNewsRx[$_].IsMatch($text) })
      $prevEntry = $mentions[$link]
      if ($prevEntry) {
        # APT: recalcula (regras podem ter mudado). Ransomware: mantém nomes de tops anteriores.
        $rans = @(@($prevEntry.ransom) + $rans | Where-Object { $_ } | Sort-Object -Unique)
      }
      if (-not $apt.Count -and -not $rans.Count) { $mentions.Remove($link); continue }
      $mentions[$link] = [ordered]@{
        link   = $link
        title  = $title
        source = $src.name
        date   = Format-IsoDate $(if ($it.Date) { $it.Date } else { $NowUtc })
        apt    = $apt
        ransom = $rans
      }
      $n++
    }
    $stats[$src.name] = "$n com menção"
    $newsCount++
  } catch {
    $failures.Add("$($src.name): $($_.Exception.Message)")
    $stats[$src.name] = 'falhou'
  }
}

$minDate = Format-IsoDate $NowUtc.AddDays(-$MentionRetentionDays)
$mentionList = @($mentions.Values | Where-Object { $_.date -ge $minDate } | Sort-Object { $_.date } -Descending)
Write-JsonFile $mentionsPath $mentionList

$winIso = Format-IsoDate $WinFrom
$inWin  = @($mentionList | Where-Object { $_.date -ge $winIso })

# notícias por grupo de ransomware do top 10
if ($ransom) {
  foreach ($t in $ransom.top) {
    $t.news = @($inWin | Where-Object { @($_.ransom) -contains $t.name } | Select-Object -First 4 |
                ForEach-Object { [ordered]@{ date = $_.date; title = $_.title; link = $_.link; source = $_.source } })
  }
}

# ================================================================ 4. Top 10 APT por menções
$aptCounts = @{}
foreach ($m in $inWin) { foreach ($id in @($m.apt)) { if ($id) { $aptCounts[$id] = 1 + [int]$aptCounts[$id] } } }
$aptTop = New-Object System.Collections.Generic.List[object]
$rank = 0
foreach ($e in ($aptCounts.GetEnumerator() | Sort-Object @{e='Value';Descending=$true}, @{e='Key';Descending=$false} | Select-Object -First 10)) {
  $g = $attackById[$e.Key]; if (-not $g) { continue }
  $rank++
  $mine   = @($inWin | Where-Object { @($_.apt) -contains $e.Key })
  $head   = if ($g.description.Length -gt 600) { $g.description.Substring(0, 600) } else { $g.description }
  $origin = @($originRx.Keys | Where-Object { $originRx[$_].IsMatch($head) } | Select-Object -First 1)
  $kind   = if ($head -match '(?i)ransomware|extortion') { 'ransomware' } elseif ($head -match '(?i)financially motivated|cybercrim') { 'cybercrime' } else { 'apt' }
  $aptTop.Add([ordered]@{
    rank        = $rank
    id          = $g.id
    name        = $g.name
    aliases     = @($g.aliases | Select-Object -First 8)
    kind        = $kind
    origin      =$(if ($origin.Count) { $origin[0] } else { $null })
    sectors     = @(Get-Sectors $g.description)
    description = Get-CleanText $g.description 520
    url         = $g.url
    count       = $e.Value
    daily       = Get-DailySeries ($mine | ForEach-Object { [DateTime]::Parse($_.date, $Inv).ToUniversalTime() })
    lastSeen    = $mine[0].date
    news        = @($mine | Select-Object -First 5 | ForEach-Object { [ordered]@{ date = $_.date; title = $_.title; link = $_.link; source = $_.source } })
  })
}
$stats['Menções acumuladas'] = "$($mentionList.Count) notícias ($($inWin.Count) na janela)"

# ================================================================ 5. Saída
Write-JsData (Join-Path $SiteDir 'data/threats.js') 'HUB_THREATS' ([ordered]@{
  generated      = Format-IsoDate $NowUtc
  windowDays     = $Window
  windowFrom     = Format-IsoDate $WinFrom
  showVictimNames = [bool]$cfg.showVictimNames
  ransomware     = $ransom
  apt            = [ordered]@{
    top             = $aptTop
    mentionsInWindow = $inWin.Count
    trackedSince    = $(if ($mentionList.Count) { ($mentionList | Sort-Object { $_.date } | Select-Object -First 1).date } else { $null })
    newsSources     = @($cfg.news | ForEach-Object name)
  }
  sources        = $stats
  failures       = @($failures)
})

Write-Host "Threats: $(Join-Path $SiteDir 'data/threats.js')"
foreach ($k in $stats.Keys) { Write-Host ("  {0,-30} {1}" -f $k, $stats[$k]) }
if ($failures.Count) { Write-Warning ("Falhas:`n  " + ($failures -join "`n  ")) }
