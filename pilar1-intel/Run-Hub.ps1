<#
.SYNOPSIS
  Executa todos os coletores do hub (newsletter de IA + grupos de ameaça) e atualiza site\data\.
  É o que a tarefa agendada (e o workflow do GitHub) chama.

.DESCRIPTION
  Cada coletor roda em um processo PowerShell separado: se um morrer (erro, travamento, processo
  encerrado), o outro roda do mesmo jeito. A saída de cada um vai para state\<coletor>.log e o
  código de saída aparece no resumo.
#>
param([switch]$SkipNews, [switch]$SkipThreats)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe  = (Get-Process -Id $PID).Path          # powershell.exe (Windows) ou pwsh (Actions/Linux)
$ok   = $true
Write-Host "=== Sumé Security HUB — $(Get-Date -Format 'yyyy-MM-dd HH:mm') ==="

function Invoke-Collector([string]$Name, [string]$Script) {
  $log = Join-Path $here "state/$Name.log"
  $sw  = [Diagnostics.Stopwatch]::StartNew()
  & $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here $Script) *> $log
  $code = $LASTEXITCODE
  Write-Host ("--- {0}: exit {1} (0x{1:X}) em {2}s" -f $Name, $code, [int]$sw.Elapsed.TotalSeconds)
  if (Test-Path $log) { Get-Content $log | ForEach-Object { Write-Host "    $_" } }
  return ($code -eq 0)
}

if (-not $SkipNews)    { if (-not (Invoke-Collector 'news'    'Collect-Intel.ps1'))   { $ok = $false } }
if (-not $SkipThreats) { if (-not (Invoke-Collector 'threats' 'Collect-Threats.ps1')) { $ok = $false } }
Write-Host "=== fim $(Get-Date -Format 'HH:mm:ss') · $(if ($ok) { 'ok' } else { 'COM FALHAS' }) ==="
if (-not $ok) { exit 1 }
