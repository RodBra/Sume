<#
.SYNOPSIS
  Paridade da newsletter: roda Collect-Intel.ps1 (PowerShell) e "sume news" (Go) sobre cópias idênticas
  do estado e compara tudo o que cada um grava (seen.json, news-archive.json, site/data/news.js, digest .md).

.DESCRIPTION
  Para a comparação ter notícias "novas", algumas fontes são esquecidas de propósito nas cópias (removidas
  do seen.json e do arquivo). O download de imagens fica desligado nos dois lados.
  Sai com código 1 se houver diferença.

.EXAMPLE
  go build -o bin\sume.exe .\cmd\sume ; .\tests\parity-news.ps1
#>
param([string[]]$Forget = @('arXiv (cs.CR)', 'Dark Reading', 'Help Net Security', 'GitHub Advisory / OSV'), [switch]$Keep)
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
. (Join-Path $root 'pilar1-intel\lib\Common.ps1')
$exe = Join-Path $root 'bin\sume.exe'
if (-not (Test-Path $exe)) { throw "compile antes: go build -o bin\sume.exe .\cmd\sume" }

$base = Join-Path $env:TEMP ("sume-parity-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$seed = Join-Path $base 'seed'
New-Item -ItemType Directory -Force (Join-Path $seed 'state'), (Join-Path $seed 'digests'), (Join-Path $seed 'site\data') | Out-Null

# config: mesmas regras, imagens de terceiros desligadas
$cfg = [IO.File]::ReadAllText((Join-Path $root 'pilar1-intel\sources.json'))
$cfg = $cfg -replace '"thirdParty"\s*:\s*true', '"thirdParty": false'
[IO.File]::WriteAllText((Join-Path $seed 'sources.json'), $cfg, $Utf8NoBom)

# estado: esquece as fontes pedidas
$archive = @(Read-JsonFile (Join-Path $root 'pilar1-intel\state\news-archive.json'))
$forgotten = @($archive | Where-Object { $Forget -contains $_.source })
$keptArch  = @($archive | Where-Object { $Forget -notcontains $_.source })
$dropLinks = @{}; foreach ($a in $forgotten) { $dropLinks[("url:" + ($a.link -replace 'v\d+$', '')).ToLowerInvariant().TrimEnd('/')] = 1; $dropLinks[("url:" + $a.link).ToLowerInvariant().TrimEnd('/')] = 1 }
$seen = Read-JsonFile (Join-Path $root 'pilar1-intel\state\seen.json'); $keepSeen = [ordered]@{}
foreach ($p in $seen.PSObject.Properties) { if ($dropLinks.ContainsKey($p.Name) -or (($Forget -contains 'GitHub Advisory / OSV') -and $p.Name -like 'osv*')) { continue }; $keepSeen[$p.Name] = $p.Value }
Write-JsonFile (Join-Path $seed 'state\news-archive.json') $keptArch
Write-JsonFile (Join-Path $seed 'state\seen.json') $keepSeen 2
"semente: $($archive.Count) → $($keptArch.Count) notícias no arquivo ($($forgotten.Count) esquecidas)"

foreach ($side in 'ps', 'go') { Copy-Item $seed (Join-Path $base $side) -Recurse }
$P = Join-Path $base 'ps'; $G = Join-Path $base 'go'

$swP = [Diagnostics.Stopwatch]::StartNew()
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'pilar1-intel\Collect-Intel.ps1') -ConfigPath "$P\sources.json" -OutDir "$P\digests" -StateDir "$P\state" -SiteDir "$P\site" | Out-Null
$swP.Stop(); $swG = [Diagnostics.Stopwatch]::StartNew()
& $exe news -config "$G\sources.json" -digests "$G\digests" -state "$G\state" -site "$G\site" | Out-Null
$swG.Stop()
"PowerShell: $([int]$swP.Elapsed.TotalSeconds)s · Go: $([int]$swG.Elapsed.TotalSeconds)s"

$diffs = New-Object System.Collections.Generic.List[string]
function Note([string]$s) { $diffs.Add($s) }
function ReadJs([string]$p) { $js = Get-Content $p -Raw -Encoding UTF8; ConvertFrom-JsonSafe ($js.Substring($js.IndexOf('{')).TrimEnd().TrimEnd(';')) }
function S($v) { if ($null -eq $v) { '' } else { [string]$v } }

# ---- seen.json
$sp = Read-JsonFile "$P\state\seen.json"; $sg = Read-JsonFile "$G\state\seen.json"
$kp = @($sp.PSObject.Properties.Name | Sort-Object); $kg = @($sg.PSObject.Properties.Name | Sort-Object)
$onlyP = @($kp | Where-Object { $kg -notcontains $_ }); $onlyG = @($kg | Where-Object { $kp -notcontains $_ })
foreach ($k in $onlyP) { Note "seen só no PS: $k" }; foreach ($k in $onlyG) { Note "seen só no Go: $k" }
foreach ($k in $kp) { if ($kg -contains $k -and (S $sp.$k) -ne (S $sg.$k)) { Note "seen[$k]: PS=$($sp.$k) Go=$($sg.$k)" } }
"seen.json: PS $($kp.Count) chaves · Go $($kg.Count)"

# ---- arquivo
$ap = @(Read-JsonFile "$P\state\news-archive.json"); $ag = @(Read-JsonFile "$G\state\news-archive.json")
"arquivo:   PS $($ap.Count) notícias · Go $($ag.Count)"
$bg = @{}; foreach ($a in $ag) { $bg[$a.link] = $a }; $bp = @{}; foreach ($a in $ap) { $bp[$a.link] = $a }
foreach ($a in $ap) { if (-not $bg.ContainsKey($a.link)) { Note "arquivo só no PS: [$($a.source)] $($a.title)" } }
foreach ($a in $ag) { if (-not $bp.ContainsKey($a.link)) { Note "arquivo só no Go: [$($a.source)] $($a.title)" } }
$fields = 'edition', 'group', 'source', 'title', 'link', 'published', 'summary', 'imageSrc', 'team', 'image', 'imageCredit'
$cmp = 0
foreach ($a in $ap) {
  $b = $bg[$a.link]; if (-not $b) { continue }; $cmp++
  foreach ($f in $fields) { if ((S $a.$f) -cne (S $b.$f)) { Note "arquivo [$f] $($a.title.Substring(0,[Math]::Min(45,$a.title.Length)))`n     PS: $((S $a.$f).Substring(0,[Math]::Min(120,(S $a.$f).Length)))`n     Go: $((S $b.$f).Substring(0,[Math]::Min(120,(S $b.$f).Length)))" } }
  if ((@($a.tags) -join '|') -cne (@($b.tags) -join '|')) { Note "arquivo [tags] $($a.title): PS=$(@($a.tags) -join '|') Go=$(@($b.tags) -join '|')" }
}
# ordem das notícias no arquivo
if ((($ap | ForEach-Object link) -join "`n") -cne (($ag | ForEach-Object link) -join "`n")) { Note 'arquivo: ordem das notícias difere' }
# histórias: mesma partição
function Partition($arr) { (($arr | Where-Object story | Group-Object story | ForEach-Object { '[' + (($_.Group | ForEach-Object link | Sort-Object) -join ' | ') + ']' }) | Sort-Object) -join ' ' }
if ((Partition $ap) -cne (Partition $ag)) { Note "histórias: partição difere`n     PS: $(Partition $ap)`n     Go: $(Partition $ag)" }
"           $cmp notícias comparadas campo a campo"

# ---- site/data/news.js
$np = ReadJs "$P\site\data\news.js"; $ng = ReadJs "$G\site\data\news.js"
if ((@($np.groups.PSObject.Properties.Name) -join '|') -cne (@($ng.groups.PSObject.Properties.Name) -join '|')) { Note "news.js: ordem dos cadernos difere: PS=$(@($np.groups.PSObject.Properties.Name) -join ',') Go=$(@($ng.groups.PSObject.Properties.Name) -join ',')" }
foreach ($k in $np.groups.PSObject.Properties.Name) { if ((S $np.groups.$k) -cne (S $ng.groups.$k)) { Note "news.js: rótulo do caderno $k difere" } }
if ((@($np.sources.PSObject.Properties.Name) -join '|') -cne (@($ng.sources.PSObject.Properties.Name) -join '|')) { Note "news.js: ordem/lista de fontes difere`n     PS: $(@($np.sources.PSObject.Properties.Name) -join ', ')`n     Go: $(@($ng.sources.PSObject.Properties.Name) -join ', ')" }
foreach ($k in $np.sources.PSObject.Properties.Name) { if ((S $np.sources.$k) -cne (S $ng.sources.$k)) { Note "news.js: fonte '$k': PS=$($np.sources.$k) Go=$($ng.sources.$k)" } }
if ((S $np.thirdPartyImages) -ne (S $ng.thirdPartyImages)) { Note "news.js: thirdPartyImages PS=$($np.thirdPartyImages) Go=$($ng.thirdPartyImages)" }
if (@($np.failures).Count -ne @($ng.failures).Count) { Note "news.js: failures PS=$(@($np.failures) -join ';') Go=$(@($ng.failures) -join ';')" }
if (@($np.items).Count -ne @($ng.items).Count) { Note "news.js: itens PS=$(@($np.items).Count) Go=$(@($ng.items).Count)" }
"news.js:   PS $(@($np.items).Count) itens, $(@($np.sources.PSObject.Properties).Count) linhas de fonte · Go $(@($ng.items).Count), $(@($ng.sources.PSObject.Properties).Count)"

# ---- digest .md (ignora a linha com a hora; "Categorias" compara como conjunto: no PS o empate tem ordem arbitrária)
$dp = Get-ChildItem "$P\digests" -Filter *.md | Select-Object -First 1; $dg = Get-ChildItem "$G\digests" -Filter *.md | Select-Object -First 1
if (-not $dp -or -not $dg) { Note "digest ausente (PS=$([bool]$dp) Go=$([bool]$dg))" }
else {
  $norm = { param($f) @(([IO.File]::ReadAllText($f.FullName) -replace "`r`n", "`n") -split "`n" | ForEach-Object {
      if ($_ -like '> *itens na edição de hoje*') { $_ -replace 'atualizado \d{4}-\d\d-\d\d \d\d:\d\d', 'atualizado <hora>' }
      elseif ($_ -like '`*`*Categorias:`*`** *') { '**Categorias:** ' + ((($_ -replace '^\*\*Categorias:\*\* ', '') -split ' · ' | Sort-Object) -join ' · ') }
      else { $_ } }) }
  $lp = & $norm $dp; $lg = & $norm $dg
  "digest:    PS $($lp.Count) linhas · Go $($lg.Count) · CRLF: PS=$([IO.File]::ReadAllText($dp.FullName).Contains("`r`n")) Go=$([IO.File]::ReadAllText($dg.FullName).Contains("`r`n"))"
  $max = [Math]::Max($lp.Count, $lg.Count); $shown = 0
  for ($i = 0; $i -lt $max; $i++) { if ((S $lp[$i]) -cne (S $lg[$i])) { if ($shown -lt 6) { Note "digest linha $($i+1)`n     PS: $((S $lp[$i]).Substring(0,[Math]::Min(130,(S $lp[$i]).Length)))`n     Go: $((S $lg[$i]).Substring(0,[Math]::Min(130,(S $lg[$i]).Length)))" }; $shown++ } }
  if ($shown -gt 6) { Note "digest: +$($shown - 6) linhas diferentes" }
}

""
if ($diffs.Count) { "DIFERENÇAS ($($diffs.Count)):"; $diffs | Select-Object -First 30 | ForEach-Object { "  $_" } } else { 'PARIDADE TOTAL: nenhuma diferença entre PowerShell e Go.' }
if ($Keep) { "pastas mantidas em $base" } else { Remove-Item $base -Recurse -Force }
if ($diffs.Count) { exit 1 }
