<#
.SYNOPSIS
  Coletor do Pilar 1 — newsletter diária de segurança em IA (Markdown + dados do site).

.DESCRIPTION
  Lê sources.json, busca feeds RSS/Atom, arXiv API e o catálogo CISA KEV, filtra por keywords de IA,
  deduplica contra state\seen.json, marca categorias OWASP LLM / classes de bug e escreve:
    - digests\AAAA-MM-DD.md            (edição em Markdown)
    - state\news-archive.json          (histórico das edições, 90 dias)
    - ..\site\data\news.js             (dados da interface web)

.EXAMPLE
  .\Collect-Intel.ps1
  .\Collect-Intel.ps1 -NoState -LookbackDays 14 -OutDir $env:TEMP   # teste sem tocar no estado
#>
[CmdletBinding()]
param(
  [string]$ConfigPath,
  [string]$OutDir,
  [string]$StateDir,
  [string]$SiteDir,
  [int]   $LookbackDays = 7,
  [int]   $StateRetentionDays = 120,
  [int]   $ArchiveDays = 90,
  [switch]$NoState
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here 'lib/Common.ps1')
. (Join-Path $here 'lib/Images.ps1')
. (Join-Path $here 'lib/Teams.ps1')
. (Join-Path $here 'lib/Stories.ps1')
if (-not $ConfigPath) { $ConfigPath = Join-Path $here 'sources.json' }
if (-not $OutDir)     { $OutDir     = Join-Path $here 'digests' }
if (-not $StateDir)   { $StateDir   = Join-Path $here 'state' }
if (-not $SiteDir)    { $SiteDir    = Join-Path (Split-Path $here) 'site' }
$StatePath   = Join-Path $StateDir 'seen.json'
$ArchivePath = Join-Path $StateDir 'news-archive.json'

$NowUtc = [DateTime]::UtcNow
$Cutoff = $NowUtc.AddDays(-$LookbackDays)

# ---------------------------------------------------------------- config + estado
$config     = Read-JsonFile $ConfigPath
$kwRegex    = New-WordRegex $config.keywords
$kevRegex   = New-WordRegex $config.kevKeywords
$excludeRx  = if ($config.excludeTitle) { New-Object regex ($config.excludeTitle, 'IgnoreCase') } else { $null }
$tagRegexes = [ordered]@{}
foreach ($p in $config.tags.PSObject.Properties) { $tagRegexes[$p.Name] = New-Object regex ($p.Value, 'IgnoreCase') }
$teamRules = New-TeamRules $config.teams

$seen = @{}
if (-not $NoState -and (Test-Path $StatePath)) {
  foreach ($p in (Read-JsonFile $StatePath).PSObject.Properties) { $seen[$p.Name] = $p.Value }
}

function Get-Tags([string]$text) {
  @($tagRegexes.Keys | Where-Object { $tagRegexes[$_].IsMatch($text) })
}

# ---------------------------------------------------------------- coleta
$results  = New-Object System.Collections.Generic.List[object]
$failures = New-Object System.Collections.Generic.List[string]
$stats    = [ordered]@{}

foreach ($src in $config.sources) {
  if ($src.enabled -eq $false) { $stats[$src.name] = 'desativada'; continue }
  $count = 0
  try {
    switch ($src.type) {

      'kev' {
        $kev = ConvertFrom-JsonSafe (Get-RemoteText $src.url)
        foreach ($v in $kev.vulnerabilities) {
          $added = [DateTime]::ParseExact($v.dateAdded, 'yyyy-MM-dd', $Inv)
          if ($added -lt $Cutoff.Date) { continue }
          $hay = "$($v.vendorProject) $($v.product) $($v.vulnerabilityName) $($v.shortDescription)"
          if (-not $kevRegex.IsMatch($hay)) { continue }
          $results.Add([pscustomobject]@{
            Key     = "kev:$($v.cveID)"
            Group   = 'kev'
            Source  = $src.name
            Title   = "$($v.cveID) — $($v.vendorProject) $($v.product): $($v.vulnerabilityName)"
            Link    = "https://nvd.nist.gov/vuln/detail/$($v.cveID)"
            Date    = $added
            Summary = "$($v.shortDescription) Prazo federal: $($v.dueDate). Ransomware: $($v.knownRansomwareCampaignUse)."
            Tags    = Get-Tags $hay
          })
          $count++
        }
      }

      'arxiv' {
        $q   = [Uri]::EscapeDataString($src.query)
        $url = "https://export.arxiv.org/api/query?search_query=$q&sortBy=submittedDate&sortOrder=descending&max_results=$($src.max)"
        foreach ($it in (ConvertFrom-FeedXml (Get-RemoteText $url))) {
          if ($it.Date -and $it.Date -lt $Cutoff) { continue }
          $authors = @($it.Authors)
          $byline  = if ($authors.Count -gt 3) { ($authors[0..2] -join ', ') + ' et al.' } else { $authors -join ', ' }
          $results.Add([pscustomobject]@{
            Key     = "url:" + ($it.Link -replace 'v\d+$', '')
            Group   = 'research'
            Source  = $src.name
            Title   = ($it.Title -replace '\s+', ' ')
            Link    = $it.Link
            Date    = $it.Date
            Summary = $(if ($byline) { "[$byline] " } else { '' }) + $it.Summary
            Tags    = Get-Tags "$($it.Title) $($it.Summary)"
          })
          $count++
        }
        Start-Sleep -Seconds 3  # etiqueta da API do arXiv
      }

      'osv' {
        # Avisos de segurança (GitHub Advisories e outros, via OSV.dev) dos pacotes de IA listados.
        # Pacote com mais de collapseOver avisos novos vira UMA notícia (lote), para não inundar a capa.
        $cutOsv   = if ($src.lookbackDays) { $NowUtc.AddDays(-[int]$src.lookbackDays) } else { $Cutoff }
        $collapse = if ($src.collapseOver) { [int]$src.collapseOver } else { 3 }
        $sevPt    = @{ CRITICAL = 'crítica'; HIGH = 'alta'; MODERATE = 'média'; MEDIUM = 'média'; LOW = 'baixa' }
        $sevRank  = @{ CRITICAL = 4; HIGH = 3; MODERATE = 2; MEDIUM = 2; LOW = 1 }
        $pkgFail  = 0
        foreach ($pk in $src.packages) {
          try {
            $body = @{ package = @{ name = $pk.name; ecosystem = $pk.ecosystem } } | ConvertTo-Json -Compress
            $resp = Invoke-RestMethod -Uri 'https://api.osv.dev/v1/query' -Method Post -Body $body -ContentType 'application/json' `
                      -UserAgent $script:UserAgent -TimeoutSec 30
          } catch { $pkgFail++; continue }
          $vulns = @(@($resp.vulns) | Where-Object { $_ -and $_.published -and -not $_.withdrawn } |
                     Where-Object { (ConvertTo-UtcDate $_.published) -ge $cutOsv } |
                     Where-Object { -not $seen.ContainsKey("osv:$($_.id)".ToLowerInvariant()) })
          if (-not $vulns.Count) { continue }
          $short = if ($pk.label) { [string]$pk.label } else { [string]$pk.name }   # nome de exibição (ex.: 'MCP TypeScript SDK')
          $clean = { param($s) Get-CleanText (([string]$s) -replace '(?m)^\s*#{1,6}[^\r\n]*', ' ') 1500 }   # tira '### Summary' etc. do Markdown do GHSA
          $info = foreach ($v in $vulns) {
            $sev = [string]$v.database_specific.severity
            [pscustomobject]@{ V = $v; Sev = $sev.ToUpper(); Rank = [int]$sevRank[$sev.ToUpper()]; Date = ConvertTo-UtcDate $v.published
              Cves = @(@($v.aliases) | Where-Object { $_ -like 'CVE-*' }); Text = "$($v.summary) $(& $clean $v.details)" }
          }
          if ($vulns.Count -gt $collapse) {
            $top = @($info | Sort-Object Rank, Date -Descending)
            $bySev = ($top | Group-Object Sev | Sort-Object { -[int]$sevRank[$_.Name] } | ForEach-Object { "$($_.Count) $(if ($sevPt[$_.Name]) { $sevPt[$_.Name] } else { 'sem severidade' })" }) -join ', '
            $examples = ($top | Select-Object -First 3 | ForEach-Object { "$($_.V.id): $(Get-CleanText $_.V.summary 90)" }) -join ' · '
            $results.Add([pscustomobject]@{
              Key       = "osv-batch:$($pk.ecosystem):$($pk.name):" + (($top | ForEach-Object { $_.V.id } | Sort-Object) -join ',')
              ExtraKeys = @($top | ForEach-Object { "osv:$($_.V.id)" })
              Group     = $src.group
              Source    = 'GitHub Advisory / OSV'
              Title     = "${short}: $($vulns.Count) novos avisos de segurança"
              Link      = "https://osv.dev/list?q=$([Uri]::EscapeDataString($pk.name))&ecosystem=$([Uri]::EscapeDataString($pk.ecosystem))"
              Date      = ($top | Sort-Object Date -Descending | Select-Object -First 1).Date
              Summary   = "$($pk.ecosystem)/$($pk.name) — $bySev. Mais graves: $examples"
              Tags      = Get-Tags (($top | ForEach-Object Text) -join ' ')
            })
            $count++
          } else {
            foreach ($x in $info) {
              $title = [string]$x.V.summary
              if (-not $title) { $title = $x.V.id }
              # prefixa o nome do pacote só se o título do aviso não trouxer o produto ("Produto: problema")
              $hasProduct = $title -match '^[^:]{2,60}:\s' -or $title -match "(?i)$([regex]::Escape($short))|$([regex]::Escape(($pk.name -split '/')[-1]))"
              if (-not $hasProduct) { $title = "${short}: $title" }
              $meta = @(); if ($sevPt[$x.Sev]) { $meta += "Severidade $($sevPt[$x.Sev])" }; if ($x.Cves.Count) { $meta += ($x.Cves -join ', ') }
              $meta += "$($pk.ecosystem)/$($pk.name)"
              $results.Add([pscustomobject]@{
                Key     = "osv:$($x.V.id)"
                Group   = $src.group
                Source  = 'GitHub Advisory / OSV'
                Title   = $title
                Link    = "https://osv.dev/vulnerability/$($x.V.id)"
                Date    = $x.Date
                Summary = ($meta -join ' · ') + '. ' + (Get-CleanText (& $clean $x.V.details) 320)
                Tags    = Get-Tags $x.Text
              })
              $count++
            }
          }
          Start-Sleep -Milliseconds 150
        }
        if ($pkgFail) { $failures.Add("$($src.name): $pkgFail pacote(s) sem resposta") }
      }

      default {
        foreach ($it in (ConvertFrom-FeedXml (Get-RemoteText $src.url))) {
          if ($it.Date -and $it.Date -lt $Cutoff) { continue }
          $text = "$($it.Title) $(Get-CleanText $it.Summary 2000)"
          if ($excludeRx -and $excludeRx.IsMatch($it.Title)) { continue }   # resumos semanais, webinars, patrocinados
          if ($src.filter -and -not $kwRegex.IsMatch($text)) { continue }
          if ($src.mustMatch -and $text -notmatch $src.mustMatch) { continue }
          $results.Add([pscustomobject]@{
            Key     = "url:$($it.Link)"
            Group   = $src.group
            Source  = $src.name
            Title   = $it.Title
            Link    = $it.Link
            Date    = $it.Date
            Summary = $it.Summary
            Tags    = Get-Tags $text
            Image   = $it.Image
          })
          $count++
        }
      }
    }
    $stats[$src.name] = $count
  } catch {
    $failures.Add("$($src.name): $($_.Exception.Message)")
    $stats[$src.name] = 'falhou'
  }
}

# ---------------------------------------------------------------- dedup
$fresh = New-Object System.Collections.Generic.List[object]
$batchKeys = @{}
foreach ($r in $results) {
  $k = $r.Key.ToLowerInvariant().TrimEnd('/')
  if ($seen.ContainsKey($k) -or $batchKeys.ContainsKey($k)) { continue }
  $batchKeys[$k] = $true
  foreach ($ek in @($r.ExtraKeys)) { if ($ek) { $batchKeys[$ek.ToLowerInvariant()] = $true } }   # lote OSV: marca cada aviso como visto
  $fresh.Add($r)
}

# ---------------------------------------------------------------- itens do digest de hoje
# Com execução de hora em hora, o digest do dia é regenerado com TUDO que entrou na edição de hoje
# (execuções anteriores + novidades desta), em vez de criar um arquivo extra por execução.
$today = (Get-Date).ToString('yyyy-MM-dd')
$digestItems = New-Object System.Collections.Generic.List[object]
if (-not $NoState) {
  foreach ($a in @(Read-JsonFile $ArchivePath)) {
    if (-not $a -or $a.edition -ne $today) { continue }
    $digestItems.Add([pscustomobject]@{ Group = $a.group; Source = $a.source; Title = $a.title; Link = $a.link
      Date = ConvertTo-UtcDate $a.published; Summary = $a.summary; Tags = @($a.tags) })
  }
}
foreach ($r in $fresh) { $digestItems.Add($r) }

# ---------------------------------------------------------------- render Markdown
$groups = [ordered]@{
  'kev'        = '🔴 CISA KEV — exploração ativa em tooling de IA'
  'advisory'   = '🛡️ Avisos de segurança — pacotes de IA (GHSA/OSV)'
  'research'   = '📄 Pesquisa (arXiv)'
  'primary'    = '🧭 Fontes primárias'
  'aggregator' = '📰 Agregadores / comunidade'
}

$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine("# Digest de segurança em IA — $today")
[void]$sb.AppendLine()
[void]$sb.AppendLine("> $($digestItems.Count) itens na edição de hoje ($($fresh.Count) novos na última execução) · janela de $LookbackDays dias · atualizado $((Get-Date).ToString('yyyy-MM-dd HH:mm'))")
[void]$sb.AppendLine()

$tagCounts = @{}
foreach ($r in $digestItems) { foreach ($t in $r.Tags) { $tagCounts[$t] = 1 + [int]$tagCounts[$t] } }
if ($tagCounts.Count) {
  $line = ($tagCounts.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "``$($_.Key)`` ×$($_.Value)" }) -join ' · '
  [void]$sb.AppendLine("**Categorias:** $line")
  [void]$sb.AppendLine()
}

foreach ($g in $groups.Keys) {
  $items = @($digestItems | Where-Object Group -eq $g | Sort-Object { if ($_.Date) { $_.Date } else { [DateTime]::MinValue } } -Descending)
  if (-not $items.Count) { continue }
  [void]$sb.AppendLine("## $($groups[$g]) ($($items.Count))")
  [void]$sb.AppendLine()
  foreach ($r in $items) {
    $title = Get-SafeMd (Get-CleanText $r.Title 200)
    $url   = Get-SafeUrl $r.Link
    $head  = if ($url) { "[$title]($url)" } else { $title }
    $meta  = @($r.Source)
    if ($r.Date) { $meta += $r.Date.ToString('yyyy-MM-dd') }
    $team = Get-Team $teamRules $r.Title (Get-CleanText $r.Summary 420) $r.Group
    if ($team) { $meta += ((Get-Culture).TextInfo.ToTitleCase($team) + ' team') }
    $tags  = if ($r.Tags.Count) { ' · ' + (($r.Tags | ForEach-Object { "``$_``" }) -join ' ') } else { '' }
    [void]$sb.AppendLine("- **$head**  ")
    [void]$sb.AppendLine("  <sub>$(Get-SafeMd ($meta -join ' · '))$tags</sub>")
    $sum = Get-SafeMd (Get-CleanText $r.Summary 300)
    if ($sum) { [void]$sb.AppendLine("  $sum") }
  }
  [void]$sb.AppendLine()
}

if (-not $digestItems.Count) { [void]$sb.AppendLine('_Nada novo hoje até agora._'); [void]$sb.AppendLine() }

[void]$sb.AppendLine('---')
[void]$sb.AppendLine('<details><summary>Fontes</summary>')
[void]$sb.AppendLine()
foreach ($k in $stats.Keys) { [void]$sb.AppendLine("- $k — $($stats[$k])") }
if ($failures.Count) {
  [void]$sb.AppendLine()
  [void]$sb.AppendLine('**Falhas:**')
  foreach ($f in $failures) { [void]$sb.AppendLine("- $(Get-SafeMd $f)") }
}
[void]$sb.AppendLine()
[void]$sb.AppendLine('</details>')

# ---------------------------------------------------------------- escrita
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$outFile = Join-Path $OutDir "$today.md"
# um arquivo por dia, reescrito a cada execução (só quando há novidade ou ainda não existe)
if ($fresh.Count -or -not (Test-Path $outFile)) { [IO.File]::WriteAllText($outFile, $sb.ToString(), $Utf8NoBom) }
else { $outFile = "$outFile (sem novidades nesta execução)" }

if (-not $NoState) {
  # estado de dedup
  $stamp = $NowUtc.ToString('yyyy-MM-dd')
  foreach ($k in $batchKeys.Keys) { $seen[$k] = $stamp }
  $keep = [ordered]@{}
  $minKeep = $NowUtc.AddDays(-$StateRetentionDays).ToString('yyyy-MM-dd')
  foreach ($k in $seen.Keys) { if ([string]$seen[$k] -ge $minKeep) { $keep[$k] = $seen[$k] } }
  Write-JsonFile $StatePath $keep 2

  # arquivo de edições (newsletter)
  $archive = New-Object System.Collections.Generic.List[object]
  $old = Read-JsonFile $ArchivePath
  if ($old) { foreach ($i in @($old)) { $archive.Add($i) } }
  foreach ($r in $fresh) {
    $archive.Add([ordered]@{
      edition   = $today
      group     = $r.Group
      source    = $r.Source
      title     = Get-CleanText $r.Title 220
      link      = Get-SafeUrl $r.Link
      published = Format-IsoDate $r.Date
      summary   = Get-CleanText $r.Summary 420
      tags      = @($r.Tags)
      imageSrc  = Get-SafeUrl $r.Image
    })
  }
  $minEdition = (Get-Date).AddDays(-$ArchiveDays).ToString('yyyy-MM-dd')
  $archive = @($archive | Where-Object { $_.edition -ge $minEdition })

  # time (Red/Blue/Purple): recalculado para o arquivo todo a cada execução — mudar as regras vale retroativamente
  foreach ($it in $archive) { Set-ItemField $it 'team' (Get-Team $teamRules (Get-ItemField $it 'title') (Get-ItemField $it 'summary') (Get-ItemField $it 'group')) }

  # mesma história em veículos diferentes → campo "story" (o site junta num bloco com "também em…").
  # Recalcula só as edições recentes (comparação é par a par); fora da janela o agrupamento já gravado fica.
  $recentEd = (Get-Date).AddDays(-4).ToString('yyyy-MM-dd')
  $recent   = @($archive | Where-Object { (Get-ItemField $_ 'edition') -ge $recentEd })
  $storyMap = Get-StoryMap $recent
  foreach ($it in $recent) { Set-ItemField $it 'story' $(if ($storyMap.ContainsKey([string](Get-ItemField $it 'link'))) { $storyMap[[string](Get-ItemField $it 'link')] } else { $null }) }
  $nStories = @($storyMap.Values | Sort-Object -Unique).Count
  $stats['Histórias repetidas (agrupadas)'] = "$nStories história(s), $($storyMap.Count) notícias"

  # imagens: baixadas pelo coletor e servidas do próprio site (sem hotlink; CSP img-src 'self' intacta)
  $imgCfg = $config.images
  $thirdPartyImages = [bool]($imgCfg -and $imgCfg.thirdParty -ne $false)
  if ($thirdPartyImages) {
    $imgDir  = Join-Path $SiteDir 'data/img'
    $minImg  = (Get-Date).AddDays(-[int]$imgCfg.days).ToString('yyyy-MM-dd')
    $skipPat = (@($imgCfg.skipPatterns) | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|'
    if (-not $skipPat) { $skipPat = '(?!)' }   # lista vazia: não pula nada
    $skipRx  = New-Object regex ($skipPat, 'IgnoreCase')
    $budget  = [int]$imgCfg.maxPerRun
    $nOk = 0; $nNo = 0
    foreach ($it in $archive) {
      if ($budget -le 0) { break }
      if ((Get-ItemField $it 'edition') -lt $minImg) { continue }
      if (@($imgCfg.groups) -notcontains (Get-ItemField $it 'group')) { continue }
      $img = Get-ItemField $it 'image'
      if ($img -and (Test-Path (Join-Path $SiteDir $img))) { continue }        # já temos
      if (-not $img -and (Get-ItemField $it 'imageTried')) { continue }       # já tentado, sem imagem útil
      $budget--
      $src = Get-ItemField $it 'imageSrc'
      try {
        if (-not $src -or $skipRx.IsMatch($src)) { $src = Get-PageImageUrl (Get-ItemField $it 'link') }
        if (-not $src) { throw 'sem og:image' }
        if ($skipRx.IsMatch($src)) { throw "imagem genérica ($src)" }
        $name = Save-NewsImage $src $imgDir $imgCfg
        Set-ItemField $it 'image' "data/img/$name"
        Set-ItemField $it 'imageSrc' $src
        Set-ItemField $it 'imageCredit' (Get-ItemField $it 'source')
        $nOk++
      } catch {
        Set-ItemField $it 'image' $null
        $nNo++
        Write-Verbose "imagem: $(Get-ItemField $it 'link') → $($_.Exception.Message)"
      }
      Set-ItemField $it 'imageTried' $NowUtc.ToString('yyyy-MM-dd')
      Start-Sleep -Milliseconds 400
    }
    # remove arquivos que nenhum item referencia mais (edições que saíram do arquivo)
    $used = @{}; foreach ($it in $archive) { $p = Get-ItemField $it 'image'; if ($p) { $used[(Split-Path $p -Leaf)] = $true } }
    if (Test-Path $imgDir) { Get-ChildItem $imgDir -File | Where-Object { -not $used[$_.Name] } | Remove-Item -Force }
    $stats['Imagens (og:image/feed)'] = "$nOk novas, $nNo sem imagem útil"
  }
  Write-JsonFile $ArchivePath $archive

  # dados do site
  $runs = [ordered]@{}
  foreach ($k in $stats.Keys) { $runs[$k] = [string]$stats[$k] }
  Write-JsData (Join-Path $SiteDir 'data/news.js') 'HUB_NEWS' ([ordered]@{
    generated = Format-IsoDate $NowUtc
    thirdPartyImages = $thirdPartyImages
    groups    = $groups
    sources   = $runs
    failures  = @($failures)
    items     = $archive
  })
}

Write-Host "Digest: $outFile ($($fresh.Count) itens novos)"
foreach ($k in $stats.Keys) { Write-Host ("  {0,-45} {1}" -f $k, $stats[$k]) }
if ($failures.Count) { Write-Warning ("Falhas:`n  " + ($failures -join "`n  ")) }
