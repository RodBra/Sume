<#
.SYNOPSIS
  Registra (ou remove) a tarefa do coletor no Agendador de Tarefas do Windows.
  Roda como o usuário atual, sem privilégio elevado.

.DESCRIPTION
  Padrão: de hora em hora (a partir da próxima hora cheia). Com -Daily, uma vez por dia no horário -At.
  - Motor: se existir bin\sume-task.exe (build sem console:
      go build -ldflags "-H=windowsgui" -o bin\sume-task.exe .\cmd\sume)
    a tarefa chama "sume-task run" direto — sem PowerShell e sem janela. Sem ele (ou com -PowerShell),
    roda o Run-Hub.ps1 via "conhost --headless" (Windows 11), que também não pisca na tela.
  - Sem sobreposição: se uma execução ainda estiver rodando, a seguinte é ignorada (MultipleInstances=IgnoreNew).
  - StartWhenAvailable: se o PC estava desligado/dormindo no horário, roda assim que voltar.

.EXAMPLE
  .\Register-IntelTask.ps1                    # de hora em hora
  .\Register-IntelTask.ps1 -EveryHours 3      # a cada 3 horas
  .\Register-IntelTask.ps1 -Daily -At '08:00' # uma vez por dia
  .\Register-IntelTask.ps1 -NoCommit          # sem commit/push automático dos dados
  .\Register-IntelTask.ps1 -Unregister
#>
param(
  [int]$EveryHours = 1,
  [switch]$Daily,
  [string]$At = '08:00',
  [string]$TaskName = 'Sume-Security-HUB Digest',
  [switch]$NoCommit,          # padrão: commita e faz push só dos dados a cada execução (ver Run-Hub.ps1)
  [switch]$PowerShell,        # força o Run-Hub.ps1 mesmo com bin\sume-task.exe presente
  [switch]$Unregister
)
$ErrorActionPreference = 'Stop'

if ($Unregister) {
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  Write-Host "Tarefa '$TaskName' removida."
  return
}

$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $here 'Run-Hub.ps1'
$log    = Join-Path $here 'state\last-run.log'

$runArgs = if ($NoCommit) { '' } else { ' -Commit' }
$psArgs  = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"& '$script'$runArgs *> '$log'`""
$goExe   = Join-Path (Split-Path $here) 'bin\sume-task.exe'
$goArgs  = if ($NoCommit) { '' } else { ' -commit' }
$conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
if (-not $PowerShell -and (Test-Path $goExe)) {
  $action = New-ScheduledTaskAction -Execute $goExe -Argument "run$goArgs -log `"$log`"" -WorkingDirectory (Split-Path $here)
  $motor  = 'sume-task.exe (Go)'
} elseif (Test-Path $conhost) {
  $action = New-ScheduledTaskAction -Execute $conhost -Argument "--headless powershell.exe $psArgs" -WorkingDirectory $here
  $motor  = 'Run-Hub.ps1 (PowerShell)'
} else {
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $psArgs -WorkingDirectory $here
  $motor  = 'Run-Hub.ps1 (PowerShell)'
}

if ($Daily) {
  $trigger = New-ScheduledTaskTrigger -Daily -At $At
  $quando  = "diariamente às $At"
} else {
  $start   = (Get-Date).Date.AddHours((Get-Date).Hour + 1)   # próxima hora cheia
  $trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Hours $EveryHours)
  $quando  = "a cada $EveryHours h (primeira: $($start.ToString('dd/MM HH:mm')))"
}
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
  -Description "Coletor do Sumé Security HUB (newsletter + grupos de ameaça) — $quando" -Force | Out-Null
Write-Host "Tarefa '$TaskName' registrada: $quando, via $motor. Log: $log"
