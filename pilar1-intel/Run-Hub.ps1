<#
.SYNOPSIS
  Executa os coletores do hub (newsletter de IA + grupos de ameaça), acumula o histórico e,
  com -Commit, versiona os dados no git. É o que a tarefa agendada (e o workflow do GitHub) chama.

.DESCRIPTION
  Cada etapa roda em um processo PowerShell separado: se uma morrer (erro, travamento, processo
  encerrado), as outras rodam do mesmo jeito. Saída de cada uma em state\<etapa>.log.

  -Commit (tarefa local): commita e faz push SÓ dos dados (site/data, pilar1-intel/state,
  pilar1-intel/digests, history) — nunca código, nem o que estiver no stage. Regras:
    - só no branch -Branch (main) e sem merge/rebase em andamento;
    - site/data/*.js cujo único diff é o carimbo "generated" não entra (sem commit vazio de sentido);
    - push sem prompt de credencial; se falhar, o commit fica local e o push é retentado na próxima execução.
  O workflow do GitHub não usa -Commit (ele mesmo commita).
#>
param([switch]$SkipNews, [switch]$SkipThreats, [switch]$SkipHistory, [switch]$Commit, [string]$Branch = 'main')
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path $here
$exe  = (Get-Process -Id $PID).Path          # powershell.exe (Windows) ou pwsh (Actions/Linux)
$ok   = $true
Write-Host "=== Sumé Security HUB — $(Get-Date -Format 'yyyy-MM-dd HH:mm') ==="

function Invoke-Step([string]$Name, [string]$Script) {
  $log = Join-Path $here "state/$Name.log"
  $sw  = [Diagnostics.Stopwatch]::StartNew()
  & $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here $Script) *> $log
  $code = $LASTEXITCODE
  Write-Host ("--- {0}: exit {1} (0x{1:X}) em {2}s" -f $Name, $code, [int]$sw.Elapsed.TotalSeconds)
  if (Test-Path $log) { Get-Content $log | ForEach-Object { Write-Host "    $_" } }
  return ($code -eq 0)
}

# Migração para Go: newsletter e ameaças rodam pelo executável "sume" quando ele existe (bin/sume[.exe], compilado com
# "go build -o bin/sume.exe ./cmd/sume"); sem ele, cai no script PowerShell equivalente. Mesmos arquivos de
# entrada e saída — paridade verificada por tests/parity-{news,threats,history}.ps1. A tarefa agendada local usa
# direto o "sume run" (bin/sume-task.exe, ver Register-IntelTask.ps1); este script segue para o Actions e de fallback.
function Invoke-GoStep([string]$Name, [string[]]$GoArgs) {
  $log = Join-Path $here "state/$Name.log"
  $sw  = [Diagnostics.Stopwatch]::StartNew()
  $prevEnc = [Console]::OutputEncoding
  try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }   # o sume escreve UTF-8
  & $sume @GoArgs *> $log
  $code = $LASTEXITCODE
  try { [Console]::OutputEncoding = $prevEnc } catch { }
  Write-Host ("--- {0} (Go): exit {1} (0x{1:X}) em {2}s" -f $Name, $code, [int]$sw.Elapsed.TotalSeconds)
  if (Test-Path $log) { Get-Content $log -Encoding UTF8 | ForEach-Object { Write-Host "    $_" } }
  return ($code -eq 0)
}
$sume = @((Join-Path $root 'bin/sume.exe'), (Join-Path $root 'bin/sume')) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $SkipNews) {
  $newsOk = if ($sume) {
    Invoke-GoStep 'news' @('news', '-config', (Join-Path $here 'sources.json'), '-digests', (Join-Path $here 'digests'),
                           '-state', (Join-Path $here 'state'), '-site', (Join-Path $root 'site'))
  } else { Invoke-Step 'news' 'Collect-Intel.ps1' }
  if (-not $newsOk) { $ok = $false }
}
if (-not $SkipThreats) {
  $thrOk = if ($sume) {
    Invoke-GoStep 'threats' @('threats', '-config', (Join-Path $here 'threats.json'), '-state', (Join-Path $here 'state'), '-site', (Join-Path $root 'site'))
  } else { Invoke-Step 'threats' 'Collect-Threats.ps1' }
  if (-not $thrOk) { $ok = $false }
}
if (-not $SkipHistory) {
  $histOk = if ($sume) {
    Invoke-GoStep 'history' @('history', '-state', (Join-Path $here 'state'), '-site', (Join-Path $root 'site'),
                              '-history', (Join-Path $root 'history'), '-threats-config', (Join-Path $here 'threats.json'))
  } else { Invoke-Step 'history' 'Update-History.ps1' }
  if (-not $histOk) { $ok = $false }
}

# ---------------------------------------------------------------- commit automático dos dados
function Invoke-DataCommit {
  $git = Get-Command git -ErrorAction SilentlyContinue
  if (-not $git) { Write-Host '--- commit: git não encontrado — pulado'; return $true }
  $env:GIT_TERMINAL_PROMPT = '0'; $env:GCM_INTERACTIVE = 'never'   # nunca abrir prompt/janela de login
  Push-Location $root
  try {
    $gitDir = (git rev-parse --git-dir 2>$null)
    if (-not $gitDir) { Write-Host '--- commit: não é um repositório git — pulado'; return $true }
    $br = (git rev-parse --abbrev-ref HEAD 2>$null)
    if ($br -ne $Branch) { Write-Host "--- commit: branch atual '$br' (esperado '$Branch') — pulado"; return $true }
    foreach ($m in 'MERGE_HEAD', 'rebase-merge', 'rebase-apply', 'CHERRY_PICK_HEAD') {
      if (Test-Path (Join-Path $gitDir $m)) { Write-Host "--- commit: $m em andamento — pulado"; return $true }
    }

    $paths = @('site/data', 'pilar1-intel/state', 'pilar1-intel/digests', 'history') | Where-Object { Test-Path (Join-Path $root $_) }
    # candidatos: modificados + novos (não ignorados) dentro das pastas de dados
    $changed = @(git status --porcelain --untracked-files=all -- $paths 2>$null | ForEach-Object { $_.Substring(3).Trim('"') })
    # tira os .js de site/data cuja única diferença é o carimbo "generated"
    $strip = { param($s) [regex]::Replace([string]$s, '"generated":"[^"]*",?', '') }
    $files = @($changed | Where-Object {
      if ($_ -notmatch '^site/data/.+\.js$') { return $true }
      $head = (git show "HEAD:$_" 2>$null) -join "`n"
      if (-not $head) { return $true }
      $now = (Get-Content (Join-Path $root $_) -Raw -Encoding UTF8).TrimEnd()
      return ((& $strip $head.TrimEnd()) -ne (& $strip $now))
    })
    if (-not $files.Count) { Write-Host '--- commit: sem mudança relevante nos dados'; }
    else {
      git add -- $files 2>$null
      $msg = "data: atualização $(Get-Date -Format 'yyyy-MM-dd HH:mm') (auto)"
      git commit -q -m $msg --only -- $files 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { Write-Host "--- commit: falhou (exit $LASTEXITCODE)"; return $false }
      Write-Host "--- commit: $(git rev-parse --short HEAD) · $($files.Count) arquivo(s)"
    }

    # push (inclui commits locais que ficaram de execuções anteriores)
    $ahead = [int](git rev-list --count "origin/$Branch..HEAD" 2>$null)
    if ($ahead -gt 0) {
      git push -q origin $Branch 2>&1 | ForEach-Object { Write-Host "    $_" }
      if ($LASTEXITCODE -eq 0) { Write-Host "--- push: ok ($ahead commit(s))" }
      else { Write-Host "--- push: falhou — $ahead commit(s) ficam locais e o push é retentado na próxima execução" }
    }
    return $true
  } finally { Pop-Location }
}

if ($Commit) { if (-not (Invoke-DataCommit)) { $ok = $false } }

Write-Host "=== fim $(Get-Date -Format 'HH:mm:ss') · $(if ($ok) { 'ok' } else { 'COM FALHAS' }) ==="
if (-not $ok) { exit 1 }
