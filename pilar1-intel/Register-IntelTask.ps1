<#
.SYNOPSIS
  Registra (ou remove) a tarefa do coletor no Agendador de Tarefas do Windows.
  Roda como o usuário atual, sem privilégio elevado.

.DESCRIPTION
  Padrão: de hora em hora (a partir da próxima hora cheia). Com -Daily, uma vez por dia no horário -At.
  - A tarefa chama "bin\sume-task.exe run -commit" direto: build do sume sem console (-H=windowsgui), então
    nada pisca na tela. Se o executável não existir (ou com -Build), compila antes com o Go instalado.
  - Sem sobreposição: se uma execução ainda estiver rodando, a seguinte é ignorada (MultipleInstances=IgnoreNew).
  - StartWhenAvailable: se o PC estava desligado no horário, roda assim que voltar.
  - WakeToRun: acorda o PC da suspensão para rodar de hora em hora (exige "Permitir temporizadores de
    ativação" ligado no plano de energia; em bateria o Windows pode adiar).

.EXAMPLE
  .\Register-IntelTask.ps1                    # de hora em hora
  .\Register-IntelTask.ps1 -EveryHours 3      # a cada 3 horas
  .\Register-IntelTask.ps1 -Daily -At '08:00' # uma vez por dia
  .\Register-IntelTask.ps1 -NoCommit          # sem commit/push automático dos dados
  .\Register-IntelTask.ps1 -Build             # recompila o bin\sume-task.exe antes de registrar
  .\Register-IntelTask.ps1 -Unregister
#>
param(
  [int]$EveryHours = 1,
  [switch]$Daily,
  [string]$At = '08:00',
  [string]$TaskName = 'Sume-Security-HUB Digest',
  [switch]$NoCommit,          # padrão: commita e faz push só dos dados a cada execução (ver "sume run -commit")
  [switch]$Build,
  [switch]$Unregister
)
$ErrorActionPreference = 'Stop'

if ($Unregister) {
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  Write-Host "Tarefa '$TaskName' removida."
  return
}

$here  = Split-Path -Parent $MyInvocation.MyCommand.Path
$root  = Split-Path $here
$log   = Join-Path $here 'state\last-run.log'
$goExe = Join-Path $root 'bin\sume-task.exe'

if ($Build -or -not (Test-Path $goExe)) {
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw "bin\sume-task.exe não existe e o Go não está instalado (winget install GoLang.Go)." }
  Push-Location $root
  try { & go build -ldflags '-H=windowsgui' -o $goExe ./cmd/sume; if ($LASTEXITCODE -ne 0) { throw "go build falhou (exit $LASTEXITCODE)" } }
  finally { Pop-Location }
  Write-Host "Compilado: $goExe"
}

$goArgs = if ($NoCommit) { '' } else { ' -commit' }
$action = New-ScheduledTaskAction -Execute $goExe -Argument "run$goArgs -log `"$log`"" -WorkingDirectory $root


if ($Daily) {
  $trigger = New-ScheduledTaskTrigger -Daily -At $At
  $quando  = "diariamente às $At"
} else {
  $start   = (Get-Date).Date.AddHours((Get-Date).Hour + 1)   # próxima hora cheia
  $trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Hours $EveryHours)
  $quando  = "a cada $EveryHours h (primeira: $($start.ToString('dd/MM HH:mm')))"
}
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -WakeToRun -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
  -Description "Coletor do Sumé Security HUB (newsletter + grupos de ameaça) — $quando" -Force | Out-Null
Write-Host "Tarefa '$TaskName' registrada: $quando. Log: $log"
