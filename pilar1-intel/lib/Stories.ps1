# Agrupa a MESMA história publicada por veículos diferentes ("também em…"). Dot-source depois de Common.ps1.
# Similaridade TF-IDF (cosseno) de título (peso 2) + início do resumo (peso 1). Um par é a mesma história quando:
#   - veículos diferentes (matérias distintas do mesmo veículo costumam ser desdobramentos, não repetição)
#   - cosseno >= MinCos  E  pelo menos MinRare termos raros em comum (nomes próprios, versões, CVEs —
#     termo raro = aparece em <= RareDf notícias da janela; padrão ~8% delas, mín. 3), para não juntar por palavras genéricas
#   - publicados a até WindowDays dias um do outro
# Avisos (GHSA/OSV) e papers ficam de fora: são itens distintos por natureza.
# Calibrado em 60 notícias de 16/11/2026: pega Cursor/Fireworks (0,49), Mythos 5.2 (0,36), Barracuda/ARTEX (0,24);
# não junta avisos do mesmo pacote nem matérias diferentes do mesmo veículo.

$script:StoryStop = @('the','a','an','of','to','in','for','on','and','or','with','by','from','at','as','is','are','was','be','its','it',
  'this','that','how','new','via','after','over','into','says','said','can','will','your','you','more','than','about','up','out','not',
  'but','has','have','their','they','we','our','what','why','when','who','de','da','do','e','o','em','para','com','os','um','uma','no',
  'na','ai','security','attack','attacks','hackers','hacker','cyber','cybersecurity','report','data','tool','tools','new','used','using')

function Get-StoryTokens([string]$s) {
  [regex]::Matches($s.ToLowerInvariant(), "[a-z0-9][a-z0-9\-\.]*[a-z0-9]|[a-z0-9]") | ForEach-Object {
    $t = $_.Value.TrimEnd('.') -replace "'s$", ''
    if ($t.Length -gt 4 -and $t.EndsWith('s') -and -not $t.EndsWith('ss')) { $t = $t.Substring(0, $t.Length - 1) }
    $t
  } | Where-Object { $_.Length -gt 1 -and $script:StoryStop -notcontains $_ }
}

# $Items: objetos com title, summary, source, group, published, link. Devolve @{ link = storyId } só para quem tem par.
function Get-StoryMap($Items, [double]$MinCos = 0.2, [int]$MinRare = 2, [int]$RareDf = 0, [int]$WindowDays = 3,
                      [string[]]$SkipGroups = @('research', 'advisory')) {
  $docs = New-Object System.Collections.Generic.List[object]
  foreach ($it in $Items) {
    if (-not $it -or -not $it.link -or ($SkipGroups -contains $it.group)) { continue }
    $sum = ([string]$it.summary -replace '^\[[^\]]*\]\s*', ''); if ($sum.Length -gt 300) { $sum = $sum.Substring(0, 300) }
    $tf = @{}
    foreach ($t in (Get-StoryTokens ([string]$it.title))) { $tf[$t] = 2 + [double]$tf[$t] }
    foreach ($t in (Get-StoryTokens $sum)) { $tf[$t] = 1 + [double]$tf[$t] }
    $d = $null; if ($it.published) { $d = ConvertTo-UtcDate $it.published }
    $docs.Add([pscustomobject]@{ It = $it; Tf = $tf; Date = $d; Vec = $null; Norm = 0 })
  }
  $N = $docs.Count; $map = @{}
  if ($N -lt 2) { return $map }
  $df = @{}; foreach ($d in $docs) { foreach ($k in $d.Tf.Keys) { $df[$k] = 1 + [int]$df[$k] } }
  # termo raro: aparece em no máx. ~8% das notícias da janela (mín. 3) — escala com o volume
  if (-not $RareDf) { $RareDf = [Math]::Max(3, [int][Math]::Ceiling($N * 0.08)) }
  foreach ($d in $docs) {
    $v = @{}; $n2 = 0
    foreach ($k in $d.Tf.Keys) { $w = $d.Tf[$k] * [Math]::Log(($N + 1) / ($df[$k] + 0.5)); $v[$k] = $w; $n2 += $w * $w }
    $d.Vec = $v; $d.Norm = [Math]::Sqrt($n2)
  }
  # union-find sobre os pares que passam
  $parent = @{}; for ($i = 0; $i -lt $N; $i++) { $parent[$i] = $i }
  $find = { param($x) while ($parent[$x] -ne $x) { $parent[$x] = $parent[$parent[$x]]; $x = $parent[$x] }; $x }
  for ($i = 0; $i -lt $N; $i++) {
    for ($k = $i + 1; $k -lt $N; $k++) {
      $a = $docs[$i]; $b = $docs[$k]
      if ($a.It.source -eq $b.It.source) { continue }
      if ($a.Date -and $b.Date -and [Math]::Abs(($a.Date - $b.Date).TotalDays) -gt $WindowDays) { continue }
      if (-not $a.Norm -or -not $b.Norm) { continue }
      $dot = 0; $rare = 0
      foreach ($t in $a.Vec.Keys) { if ($b.Vec.ContainsKey($t)) { $dot += $a.Vec[$t] * $b.Vec[$t]; if ($df[$t] -le $RareDf) { $rare++ } } }
      if (($dot / ($a.Norm * $b.Norm)) -ge $MinCos -and $rare -ge $MinRare) {
        $ra = & $find $i; $rb = & $find $k; if ($ra -ne $rb) { $parent[$ra] = $rb }
      }
    }
  }
  $groups = @{}
  for ($i = 0; $i -lt $N; $i++) { $r = & $find $i; if (-not $groups.ContainsKey($r)) { $groups[$r] = New-Object System.Collections.Generic.List[int] }; $groups[$r].Add($i) }
  $sha = [Security.Cryptography.SHA1]::Create()
  foreach ($g in $groups.Values) {
    if ($g.Count -lt 2) { continue }
    # id estável: hash do link do membro mais antigo (a "matéria original")
    $first = $g | Sort-Object { if ($docs[$_].Date) { $docs[$_].Date } else { [DateTime]::MaxValue } } | Select-Object -First 1
    $id = (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$docs[$first].It.link)) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 12)
    foreach ($i in $g) { $map[[string]$docs[$i].It.link] = $id }
  }
  return $map
}
