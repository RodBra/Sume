<#
.SYNOPSIS
  Executa todos os coletores do hub (newsletter de IA + grupos de ameaça) e atualiza site\data\.
  É o que a tarefa agendada chama.
#>
param([switch]$SkipNews, [switch]$SkipThreats)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$ok = $true
Write-Host "=== Sumé Security HUB — $(Get-Date -Format 'yyyy-MM-dd HH:mm') ==="

if (-not $SkipNews) {
  try { & (Join-Path $here 'Collect-Intel.ps1') } catch { $ok = $false; Write-Warning "Collect-Intel falhou: $($_.Exception.Message)" }
}
if (-not $SkipThreats) {
  try { & (Join-Path $here 'Collect-Threats.ps1') } catch { $ok = $false; Write-Warning "Collect-Threats falhou: $($_.Exception.Message)" }
}
if (-not $ok) { exit 1 }
