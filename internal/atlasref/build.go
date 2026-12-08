package atlasref

import (
	"regexp"
	"sort"
)

// catálogo curado de técnicas MITRE ATLAS (AML.T*) relevantes ao corpus da Sumé
// (segurança de LLM/agentes + CVEs de tooling de IA). Não são as 101 técnicas do
// matrix inteiro — mapear todas viraria ruído; estas são as que os nossos feeds
// de fato carregam e que a regex pega com precisão dentro do corpus já filtrado por IA.
// Ordem = ordem de exibição. Os nomes são os oficiais do MITRE ATLAS (dist/ATLAS.yaml).
type techDef struct {
	ID, Name, Tactic, Pattern string
}

var catalog = []techDef{
	{"AML.T0051", "LLM Prompt Injection", "Initial Access", `prompt[- ]?injection|indirect injection|injected prompt`},
	{"AML.T0054", "LLM Jailbreak", "Defense Evasion", `jailbreak|jailbroken|crescendo attack|many[- ]shot jailbreak`},
	{"AML.T0056", "Extract LLM System Prompt", "Discovery", `system[- ]prompt (leak|extract|disclos|exposure|theft)|(leak|extract|steal|reveal)[a-z ]{0,20}system[- ]prompt|\bmeta[- ]?prompt\b`},
	{"AML.T0057", "LLM Data Leakage", "Exfiltration", `training[- ]data (extraction|leak)|data (leak|leakage|exfiltrat)|(leak|exfiltrat)[a-z ]{0,20}(sensitive|private|training) (data|information)|memoriz(ation|ed) (attack|training)`},
	{"AML.T0053", "AI Agent Tool Invocation", "Execution", `tool[- ]calling|function[- ]calling|tool invocation|invoke[a-z ]{0,12}tool`},
	{"AML.T0080", "AI Agent Context Poisoning", "Persistence", `context poisoning|poison[a-z ]{0,12}context|memory poisoning`},
	{"AML.T0110", "AI Agent Tool Poisoning", "Persistence", `tool poisoning|poison(ed|ing)?[a-z ]{0,8}(tool|MCP)|MCP[a-z ]{0,12}poison|rug[- ]pull`},
	{"AML.T0070", "RAG Poisoning", "Persistence", `RAG poisoning|poison[a-z ]{0,12}RAG|retrieval[a-z ]{0,20}poison|knowledge[- ]base poisoning`},
	{"AML.T0020", "Poison Training Data", "Resource Development", `data poisoning|poison(ing|ed)?[a-z ]{0,12}(training|dataset|data set)|dataset poisoning`},
	{"AML.T0018", "Manipulate AI Model", "Persistence", `backdoor(ed|ing|s)?|trojan(ized)?[a-z ]{0,10}model|model (tampering|manipulation)|weight poisoning`},
	{"AML.T0010", "AI Supply Chain Compromise", "Initial Access", `supply[- ]chain|malicious (model|package|dataset|pickle)|typosquat|pickle (file|deserial|exploit)|poisoned (model|package|dependenc)`},
	{"AML.T0015", "Evade AI Model", "Defense Evasion", `adversarial (example|perturbation|patch|attack|input)|evasion attack|evade[a-z ]{0,14}(model|classifier|detection|filter)`},
	{"AML.T0029", "Denial of AI Service", "Impact", `denial of (ai |ml )?service|resource exhaustion|service (disruption|degradation)`},
	{"AML.T0034", "Cost Harvesting", "Impact", `denial of wallet|cost harvesting|\bDoW\b`},
	{"AML.T0061", "LLM Prompt Self-Replication", "Impact", `self[- ]replicat|prompt worm|\bAI worm\b|morris[- ]?(ii|2|worm)`},
	{"AML.T0060", "Publish Hallucinated Entities", "Resource Development", `slopsquat|hallucinated (package|dependenc|librar|entit)|package hallucination`},
	{"AML.T0049", "Exploit Public-Facing Application", "Initial Access", `remote code execution|\bRCE\b|server[- ]side request forgery|\bSSRF\b|path traversal|directory traversal|arbitrary (code|command|file) (execution|read|write|upload)|sandbox escape|deserializ`},
}

// compiledTech é uma técnica do catálogo com a regex já compilada (case-insensitive).
type compiledTech struct {
	techDef
	re *regexp.Regexp
}

var compiled = func() []compiledTech {
	out := make([]compiledTech, 0, len(catalog))
	for _, d := range catalog {
		out = append(out, compiledTech{d, regexp.MustCompile("(?i)" + d.Pattern)})
	}
	return out
}()

// MatchTechniques: IDs das técnicas ATLAS cujo padrão casa título+resumo (ordem do catálogo, sem repetir).
// Exportada para o coletor de notícias taguear cada item inline com a mesma regex da camada de referência
// (fonte única da taxonomia). Determinística, sem LLM.
func MatchTechniques(title, summary string) []string { return matchTechniques(title, summary) }

// matchTechniques: IDs das técnicas cujo padrão casa título+resumo do item (sem repetir, ordem do catálogo).
func matchTechniques(title, summary string) []string {
	text := title + " " + summary
	var ids []string
	for _, c := range compiled {
		if c.re.MatchString(text) {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// Build classifica cada item nas técnicas ATLAS curadas (regex em título+resumo), agrupa os itens
// por técnica e devolve todas as técnicas na ordem do catálogo (mesmo as com 0 incidentes).
// Mais novo primeiro; dedup por link; teto maxPerTech itens listados por técnica.
func Build(items []Item, maxPerTech int) []Technique {
	grouped := map[string][]Item{}
	for _, it := range items {
		for _, id := range matchTechniques(it.Title, it.Summary) {
			grouped[id] = append(grouped[id], it)
		}
	}
	techs := make([]Technique, 0, len(catalog))
	for _, d := range catalog {
		list := append([]Item(nil), grouped[d.ID]...)
		sort.SliceStable(list, func(i, j int) bool { return list[i].Date > list[j].Date })
		seen := map[string]bool{}
		uniq := list[:0]
		for _, it := range list {
			if it.Link != "" {
				if seen[it.Link] {
					continue
				}
				seen[it.Link] = true
			}
			uniq = append(uniq, it)
		}
		tq := Technique{ID: d.ID, Name: d.Name, Tactic: d.Tactic, Count: len(uniq)}
		n := len(uniq)
		if maxPerTech > 0 && n > maxPerTech {
			n = maxPerTech
		}
		for _, it := range uniq[:n] {
			tq.Items = append(tq.Items, RefItem{Title: it.Title, Source: it.Source, Link: it.Link, Date: it.Date, Team: it.Team})
		}
		techs = append(techs, tq)
	}
	return techs
}
