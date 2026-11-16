<#
.SYNOPSIS
  Registra (ou remove) a tarefa diária do coletor no Agendador de Tarefas do Windows.
  Roda como o usuário atual, sem privilégio elevado.

.EXAMPLE
  .\Register-IntelTask.ps1                 # todo dia às 08:00
  .\Register-IntelTask.ps1 -At '07:30'
  .\Register-IntelTask.ps1 -Unregister
#>
param(
  [string]$At = '08:00',
  [string]$TaskName = 'Sume-Security-HUB Digest',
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

$cmd    = "& '$script' *> '$log'"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
            -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$cmd`"" `
            -WorkingDirectory $here
$trigger  = New-ScheduledTaskTrigger -Daily -At $At
# StartWhenAvailable: se o PC estava desligado no horário, roda assim que ligar
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
  -Description 'Coletor diário do Sumé Security HUB (newsletter + grupos de ameaça)' -Force | Out-Null
Write-Host "Tarefa '$TaskName' registrada: diariamente às $At. Log: $log"
