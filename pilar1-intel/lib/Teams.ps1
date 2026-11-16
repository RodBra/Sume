# Lente por time (Red / Blue / Purple) para as notícias. Dot-source depois de Common.ps1.
# Regras em sources.json → "teams". Ordem de decisão (o título pesa mais que o resumo):
#   1. padrão do caderno (ex.: KEV → blue: a ação é aplicar patch)
#   2. título de resumo/anúncio (ex.: "Week in review") → sem time
#   3. título de avaliação/benchmark/medição → purple (serve aos dois lados)
#   4. título só com termos de defesa → blue; só de ataque → red
#   5. título com os dois: "attacks and defenses" → purple; enquadramento de defesa ("defending … against X",
#      "injection robustness/defense") → blue; senão o lado com mais termos; empate → purple
#   6. resumo: "propomos uma defesa…" / "propomos um ataque…"; senão contagem com folga (2×) → red/blue;
#      os dois fortes → purple; sinal fraco → sem time (melhor sem selo do que selo errado)

function New-TeamRules($cfg) {
  if (-not $cfg) { return $null }
  $rx = { param($p) if ($p) { New-Object regex ($p, 'IgnoreCase') } else { $null } }
  $defaults = @{}
  if ($cfg.groupDefaults) { foreach ($p in $cfg.groupDefaults.PSObject.Properties) { $defaults[$p.Name] = $p.Value } }
  return @{
    Defaults   = $defaults
    Skip       = & $rx $cfg.skipTitle
    PurpleT    = & $rx $cfg.purpleTitle
    BlueT      = & $rx $cfg.blueTitle
    RedT       = & $rx $cfg.redTitle
    DefF       = & $rx $cfg.defenseFrame
    BothF      = & $rx $cfg.bothFrame
    BlueV      = & $rx $cfg.blueVerbs
    RedV       = & $rx $cfg.redVerbs
    BlueClaim  = & $rx $cfg.blueClaim
    RedClaim   = & $rx $cfg.redClaim
    BlueB      = & $rx $cfg.blueBody
    RedB       = & $rx $cfg.redBody
  }
}

function Get-Team($Rules, [string]$Title, [string]$Summary, [string]$Group) {
  if (-not $Rules) { return $null }
  if ($Rules.Defaults.ContainsKey($Group)) { return $Rules.Defaults[$Group] }
  if ($Rules.Skip -and $Rules.Skip.IsMatch($Title)) { return $null }
  if ($Rules.PurpleT -and $Rules.PurpleT.IsMatch($Title)) { return 'purple' }
  # título com termos dos dois lados: decide pelo enquadramento, não pela presença
  $bT = if ($Rules.BlueT) { $Rules.BlueT.Matches($Title).Count } else { 0 }
  $rT = if ($Rules.RedT)  { $Rules.RedT.Matches($Title).Count }  else { 0 }
  if ($bT -and -not $rT) { return 'blue' }
  if ($rT -and -not $bT) { return 'red' }
  if ($bT -and $rT) {
    if ($Rules.BothF -and $Rules.BothF.IsMatch($Title)) { return 'purple' }     # "attacks and defenses"
    if ($Rules.DefF  -and $Rules.DefF.IsMatch($Title))  { return 'blue' }       # "defending … against X", "injection defense"
    # termo de defesa antes de "against" ("Policy Enforcement … Against Prompt Injection")
    $ag = [regex]::Match($Title, '(?i)\bagainst\b')
    if ($ag.Success -and $Rules.BlueT.IsMatch($Title.Substring(0, $ag.Index))) { return 'blue' }
    if ($rT -gt $bT) { return 'red' }
    if ($bT -gt $rT) { return 'blue' }
    # empate: decide o verbo ("Mitigating Role Spoofing" → blue; "Exploiting … Blind Spots" → red)
    if ($Rules.BlueV -and $Rules.BlueV.IsMatch($Title)) { return 'blue' }
    if ($Rules.RedV  -and $Rules.RedV.IsMatch($Title))  { return 'red' }
    return 'purple'
  }
  # resumo: tira o "[Autores et al.] " do arXiv
  $body = $Summary -replace '^\[[^\]]{1,240}\]\s*', ''
  $bc = $Rules.BlueClaim -and $Rules.BlueClaim.IsMatch($body)
  $rc = $Rules.RedClaim -and $Rules.RedClaim.IsMatch($body)
  if ($bc -and -not $rc) { return 'blue' }
  if ($rc -and -not $bc) { return 'red' }
  if ($bc -and $rc) { return 'purple' }
  $r = if ($Rules.RedB) { $Rules.RedB.Matches($body).Count } else { 0 }
  $b = if ($Rules.BlueB) { $Rules.BlueB.Matches($body).Count } else { 0 }
  if ($r -ge 3 -and $r -ge 2 * $b) { return 'red' }
  if ($b -ge 3 -and $b -ge 2 * $r) { return 'blue' }
  if ($r -ge 3 -and $b -ge 3) { return 'purple' }
  return $null
}
