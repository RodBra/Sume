<#
.SYNOPSIS
  Paridade das ameaças: roda Collect-Threats.ps1 (PowerShell) e "sume threats" (Go) sobre cópias idênticas
  do estado, com os MESMOS posts do RansomLook (baixados uma vez para um arquivo), e compara o que cada um grava:
  state/ransom-posts.json (setor/país/horário por post), state/actor-mentions.json e site/data/threats.js.

.DESCRIPTION
  Os feeds de notícia são buscados pelos dois lados quase ao mesmo tempo; se um veículo publicar no meio,
  aparece como diferença nas menções (rodar de novo). Sai com código 1 se houver diferença.
#>
param([switch]$Keep)
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
. (Join-Path $root 'pilar1-intel\lib\Common.ps1')
$exe = Join-Path $root 'bin\sume.exe'
if (-not (Test-Path $exe)) { throw "compile antes: go build -o bin\sume.exe .\cmd\sume" }

$base = Join-Path $env:TEMP ("sume-tparity-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$seed = Join-Path $base 'seed'; New-Item -ItemType Directory -Force (Join-Path $seed 'state'), (Join-Path $seed 'site\data') | Out-Null
foreach ($f in 'attack-groups.json', 'actor-mentions.json') { Copy-Item (Join-Path $root "pilar1-intel\state\$f") (Join-Path $seed 'state') }
Copy-Item (Join-Path $root 'pilar1-intel\threats.json') $seed
$cfg = Read-JsonFile (Join-Path $seed 'threats.json')
$postsFile = Join-Path $base 'posts.json'
[IO.File]::WriteAllText($postsFile, (Get-RemoteText ($cfg.ransomlook.postsUrl -replace '\{days\}', ($cfg.windowDays * 2)) 120), $Utf8NoBom)
"posts do RansomLook baixados uma vez: $([int]((Get-Item $postsFile).Length / 1KB)) KB"
foreach ($side in 'ps', 'go') { Copy-Item $seed (Join-Path $base $side) -Recurse }
$P = Join-Path $base 'ps'; $G = Join-Path $base 'go'

$swP = [Diagnostics.Stopwatch]::StartNew()
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'pilar1-intel\Collect-Threats.ps1') -ConfigPath "$P\threats.json" -StateDir "$P\state" -SiteDir "$P\site" -PostsFile $postsFile | Out-Null
$swP.Stop(); $swG = [Diagnostics.Stopwatch]::StartNew()
& $exe threats -config "$G\threats.json" -state "$G\state" -site "$G\site" -posts-file $postsFile | Out-Null
$swG.Stop()
"PowerShell: $([int]$swP.Elapsed.TotalSeconds)s · Go: $([int]$swG.Elapsed.TotalSeconds)s"

$diffs = New-Object System.Collections.Generic.List[string]
function Note([string]$s) { $diffs.Add($s) }
function S($v) { if ($null -eq $v) { '' } else { [string]$v } }
function Cut($v, $n) { $s = S $v; $s.Substring(0, [Math]::Min($n, $s.Length)) }
function ReadJs([string]$p) { $js = Get-Content $p -Raw -Encoding UTF8; ConvertFrom-JsonSafe ($js.Substring($js.IndexOf('{')).TrimEnd().TrimEnd(';')) }

# ---- posts classificados (setor, país, horário) — o coração da heurística
$rp = @(Read-JsonFile "$P\state\ransom-posts.json"); $rg = @(Read-JsonFile "$G\state\ransom-posts.json")
"posts:     PS $($rp.Count) · Go $($rg.Count)"
if ($rp.Count -ne $rg.Count) { Note "ransom-posts: quantidade difere" }
$n = [Math]::Min($rp.Count, $rg.Count); $bad = @{ discovered = 0; group = 0; victim = 0; sector = 0; country = 0 }; $shown = 0
for ($i = 0; $i -lt $n; $i++) { foreach ($f in @($bad.Keys)) { if ((S $rp[$i].$f) -cne (S $rg[$i].$f)) { $bad[$f]++; if ($shown -lt 8) { $shown++; Note "post #$i [$f] $(Cut $rp[$i].victim 40)`n     PS: $(Cut $rp[$i].$f 100)`n     Go: $(Cut $rg[$i].$f 100)" } } } }
"           diferenças por campo: " + (($bad.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' · ')

# ---- menções (conjuntos de apt/ransom por link)
$mp = @(Read-JsonFile "$P\state\actor-mentions.json"); $mg = @(Read-JsonFile "$G\state\actor-mentions.json")
"menções:   PS $($mp.Count) · Go $($mg.Count)"
$bm = @{}; foreach ($m in $mg) { $bm[$m.link] = $m }
foreach ($m in $mp) { $x = $bm[$m.link]; if (-not $x) { Note "menção só no PS: $(Cut $m.title 70)"; continue }
  foreach ($f in 'title', 'source', 'date') { if ((S $m.$f) -cne (S $x.$f)) { Note "menção [$f] $(Cut $m.title 50): PS=$(Cut $m.$f 60) Go=$(Cut $x.$f 60)" } }
  foreach ($f in 'apt', 'ransom') { if (((@($m.$f) | Sort-Object) -join ',') -cne ((@($x.$f) | Sort-Object) -join ',')) { Note "menção [$f] $(Cut $m.title 50): PS=$(@($m.$f) -join ',') Go=$(@($x.$f) -join ',')" } } }
$bp = @{}; foreach ($m in $mp) { $bp[$m.link] = 1 }; foreach ($m in $mg) { if (-not $bp[$m.link]) { Note "menção só no Go: $(Cut $m.title 70)" } }

# ---- threats.js
$tp = ReadJs "$P\site\data\threats.js"; $tg = ReadJs "$G\site\data\threats.js"
foreach ($f in 'windowDays', 'windowFrom', 'showVictimNames') { if ((S $tp.$f) -ne (S $tg.$f)) { Note "threats.js [$f]: PS=$($tp.$f) Go=$($tg.$f)" } }
$R = $tp.ransomware; $Q = $tg.ransomware
foreach ($f in 'total', 'prevTotal', 'groupsActive', 'sectorCoverage', 'countryCoverage') { if ((S $R.$f) -ne (S $Q.$f)) { Note "ransomware.$f PS=$($R.$f) Go=$($Q.$f)" } }
if ((@($R.daily) -join ',') -ne (@($Q.daily) -join ',')) { Note "ransomware.daily difere`n     PS: $(@($R.daily) -join ',')`n     Go: $(@($Q.daily) -join ',')" }
foreach ($f in 'sectors', 'countries') { $a = (@($R.$f) | ForEach-Object { "$($_.name)=$($_.count)" }) -join ' · '; $b = (@($Q.$f) | ForEach-Object { "$($_.name)=$($_.count)" }) -join ' · '; if ($a -cne $b) { Note "ransomware.$f`n     PS: $a`n     Go: $b" } }
# top 10: compara por nome (empates de contagem podem ter ordem diferente no PowerShell)
$a = (@($R.top) | ForEach-Object { "$($_.name)=$($_.count)" }) -join ' · '; $b = (@($Q.top) | ForEach-Object { "$($_.name)=$($_.count)" }) -join ' · '
if ($a -cne $b) { $sa = (@($R.top) | ForEach-Object { "$($_.name)=$($_.count)" } | Sort-Object) -join ' · '; $sb = (@($Q.top) | ForEach-Object { "$($_.name)=$($_.count)" } | Sort-Object) -join ' · '
  if ($sa -cne $sb) { Note "ransomware.top difere`n     PS: $a`n     Go: $b" } else { "           (top 10: mesmos grupos e contagens; ordem dos empates difere — ok)" } }
$byName = @{}; foreach ($t in @($Q.top)) { $byName[$t.name] = $t }
foreach ($t in @($R.top)) { $u = $byName[$t.name]; if (-not $u) { continue }
  foreach ($f in 'prevCount', 'lastSeen', 'sectorCoverage', 'countryCoverage', 'profile', 'url') { if ((S $t.$f) -cne (S $u.$f)) { Note "top[$($t.name)].$f PS=$(Cut $t.$f 60) Go=$(Cut $u.$f 60)" } }
  foreach ($f in 'daily') { if ((@($t.$f) -join ',') -ne (@($u.$f) -join ',')) { Note "top[$($t.name)].daily difere" } }
  foreach ($f in 'sectors', 'countries') { if (((@($t.$f) | ForEach-Object { "$($_.name)=$($_.count)" }) -join '|') -cne ((@($u.$f) | ForEach-Object { "$($_.name)=$($_.count)" }) -join '|')) { Note "top[$($t.name)].$f difere: PS=$((@($t.$f) | ForEach-Object { "$($_.name)=$($_.count)" }) -join '|') Go=$((@($u.$f) | ForEach-Object { "$($_.name)=$($_.count)" }) -join '|')" } }
  if (((@($t.latest) | ForEach-Object { "$($_.date)|$($_.victim)|$($_.sector)|$($_.country)" }) -join "`n") -cne ((@($u.latest) | ForEach-Object { "$($_.date)|$($_.victim)|$($_.sector)|$($_.country)" }) -join "`n")) { Note "top[$($t.name)].latest difere" }
  if (((@($t.news) | ForEach-Object link) -join ',') -cne ((@($u.news) | ForEach-Object link) -join ',')) { Note "top[$($t.name)].news difere" } }
if (((@($R.recent) | ForEach-Object { "$($_.date)|$($_.group)|$($_.victim)|$($_.sector)|$($_.country)" }) -join "`n") -cne ((@($Q.recent) | ForEach-Object { "$($_.date)|$($_.group)|$($_.victim)|$($_.sector)|$($_.country)" }) -join "`n")) { Note "ransomware.recent difere" }
# APT
$aptP = $tp.apt; $aptG = $tg.apt  # (nomes distintos: o PowerShell não diferencia $A de $a)
foreach ($f in 'mentionsInWindow', 'trackedSince') { if ((S $aptP.$f) -ne (S $aptG.$f)) { Note "apt.$f PS=$($aptP.$f) Go=$($aptG.$f)" } }
if ((@($aptP.newsSources) -join '|') -cne (@($aptG.newsSources) -join '|')) { Note "apt.newsSources difere" }
$a = (@($aptP.top) | ForEach-Object { "$($_.id)=$($_.count)" }) -join ' · '; $b = (@($aptG.top) | ForEach-Object { "$($_.id)=$($_.count)" }) -join ' · '
if ($a -cne $b) { Note "apt.top difere`n     PS: $a`n     Go: $b" }
$byId = @{}; foreach ($t in @($aptG.top)) { $byId[$t.id] = $t }
foreach ($t in @($aptP.top)) { $u = $byId[$t.id]; if (-not $u) { continue }
  foreach ($f in 'name', 'kind', 'origin', 'description', 'url', 'lastSeen') { if ((S $t.$f) -cne (S $u.$f)) { Note "apt[$($t.id)].$f PS=$(Cut $t.$f 70) Go=$(Cut $u.$f 70)" } }
  foreach ($f in 'aliases', 'sectors', 'daily') { if ((@($t.$f) -join '|') -cne (@($u.$f) -join '|')) { Note "apt[$($t.id)].$f PS=$(@($t.$f) -join '|') Go=$(@($u.$f) -join '|')" } }
  if (((@($t.news) | ForEach-Object link) -join ',') -cne ((@($u.news) | ForEach-Object link) -join ',')) { Note "apt[$($t.id)].news difere" } }
# fontes
if ((@($tp.sources.PSObject.Properties.Name) -join '|') -cne (@($tg.sources.PSObject.Properties.Name) -join '|')) { Note "sources: ordem/lista difere" }
foreach ($k in $tp.sources.PSObject.Properties.Name) { if ((S $tp.sources.$k) -cne (S $tg.sources.$k)) { Note "sources['$k']: PS=$($tp.sources.$k) Go=$($tg.sources.$k)" } }
"threats.js: ransomware top $(@($R.top).Count)/$(@($Q.top).Count) · apt top $(@($aptP.top).Count)/$(@($aptG.top).Count) · fontes $(@($tp.sources.PSObject.Properties).Count)/$(@($tg.sources.PSObject.Properties).Count)"

""
if ($diffs.Count) { "DIFERENÇAS ($($diffs.Count)):"; $diffs | Select-Object -First 40 | ForEach-Object { "  $_" } } else { 'PARIDADE TOTAL: nenhuma diferença entre PowerShell e Go.' }
if ($Keep) { "pastas mantidas em $base" } else { Remove-Item $base -Recurse -Force }
if ($diffs.Count) { exit 1 }
