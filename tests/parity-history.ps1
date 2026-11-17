<#
.SYNOPSIS
  Paridade do histórico: roda Update-History.ps1 (PowerShell) e "sume history" (Go) sobre cópias idênticas de
  history/ e compara os arquivos byte a byte (no retrato diário, só o carimbo updated_utc pode diferir).

.DESCRIPTION
  Entradas (somente leitura): pilar1-intel/state e site/data reais. Dois cenários:
    vazio        history/ do zero — tudo sai do estado atual;
    incremental  cópia do history/ real sem os últimos ~30% das linhas de cada mês e sem o retrato de hoje.
  Sai com código 1 se houver diferença.
#>
param([switch]$Keep)
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$exe = Join-Path $root 'bin\sume.exe'
if (-not (Test-Path $exe)) { throw "compile antes: go build -o bin\sume.exe .\cmd\sume" }
$state = Join-Path $root 'pilar1-intel\state'; $site = Join-Path $root 'site'; $tcfg = Join-Path $root 'pilar1-intel\threats.json'
$utf8 = New-Object Text.UTF8Encoding $false
$base = Join-Path $env:TEMP ("sume-hparity-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$today = [DateTime]::UtcNow.ToString('yyyy-MM-dd')
$fail = 0

foreach ($scenario in 'vazio', 'incremental') {
  $seed = Join-Path $base "$scenario\seed"; New-Item -ItemType Directory -Force $seed | Out-Null
  if ($scenario -eq 'incremental') {
    Get-ChildItem (Join-Path $root 'history') -Recurse -Filter *.jsonl | ForEach-Object {
      $rel = $_.FullName.Substring((Join-Path $root 'history').Length + 1)
      $lines = [IO.File]::ReadAllLines($_.FullName, $utf8)
      $lines = if ($rel -like 'daily*') { @($lines | Where-Object { $_ -notmatch ('"date":"' + $today + '"') }) }
               else { @($lines | Select-Object -First ([int][Math]::Floor($lines.Count * 0.7))) }
      $dst = Join-Path $seed $rel; New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
      if ($lines.Count) { [IO.File]::WriteAllText($dst, (($lines -join "`n") + "`n"), $utf8) }
    }
  }
  $P = Join-Path $base "$scenario\ps"; $G = Join-Path $base "$scenario\go"
  Copy-Item $seed $P -Recurse; Copy-Item $seed $G -Recurse

  $sw = [Diagnostics.Stopwatch]::StartNew()
  $outP = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'pilar1-intel\Update-History.ps1') -StateDir $state -SiteDir $site -HistoryDir $P -ThreatsConfig $tcfg *>&1
  $tP = $sw.Elapsed.TotalSeconds; $sw.Restart()
  $outG = & $exe history -state $state -site $site -history $G -threats-config $tcfg 2>&1
  $tG = $sw.Elapsed.TotalSeconds
  "== $scenario  (PowerShell $([Math]::Round($tP,1))s · Go $([Math]::Round($tG,1))s)"
  "   PS: " + (($outP | Select-Object -Skip 1 | ForEach-Object { "$_".Trim() }) -join ' | ')
  "   Go: " + (($outG | Select-Object -Skip 1 | ForEach-Object { "$_".Trim() }) -join ' | ')

  $files = @(Get-ChildItem $P, $G -Recurse -Filter *.jsonl | ForEach-Object {
    $_.FullName.Substring($(if ($_.FullName.StartsWith($P)) { $P.Length } else { $G.Length }) + 1) } | Sort-Object -Unique)
  $lines = 0
  foreach ($rel in $files) {
    $a = Join-Path $P $rel; $b = Join-Path $G $rel
    if (-not (Test-Path $a) -or -not (Test-Path $b)) { "   DIFERENÇA: $rel só existe de um lado"; $fail++; continue }
    $x = [IO.File]::ReadAllText($a, $utf8); $y = [IO.File]::ReadAllText($b, $utf8)
    if ($rel -like 'daily*') { $re = '"updated_utc":"[^"]*"'; $x = $x -replace $re, ''; $y = $y -replace $re, '' }
    $lines += ($x -split "`n").Count - 1
    if ($x -ceq $y) { continue }
    $fail++
    $lx = $x -split "`n"; $ly = $y -split "`n"
    for ($i = 0; $i -lt [Math]::Max($lx.Count, $ly.Count); $i++) {
      if ($lx[$i] -cne $ly[$i]) { "   DIFERENÇA: $rel linha $($i+1)`n     PS: $($lx[$i])`n     Go: $($ly[$i])"; break }
    }
  }
  "   $($files.Count) arquivos · $lines linhas comparadas"
}
if (-not $Keep) { Remove-Item $base -Recurse -Force } else { "mantido em $base" }
if ($fail) { "FALHOU: $fail arquivo(s) diferentes"; exit 1 }
"PARIDADE TOTAL"
