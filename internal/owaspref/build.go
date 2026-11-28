package owaspref

import (
	"regexp"
	"slices"
	"sort"
)

// riscos canônicos OWASP LLM 2026, na ordem oficial.
var canonical = []struct{ Code, Name string }{
	{"LLM01", "Prompt Injection"},
	{"LLM02", "Sensitive Info Disclosure"},
	{"LLM03", "Excessive Agency"},
	{"LLM04", "Supply Chain"},
	{"LLM05", "Data/Model Poisoning"},
	{"LLM06", "Unbounded Consumption"},
	{"LLM07", "Misinformation"},
	{"LLM08", "Hidden Context Exposure"},
	{"LLM09", "Vector/Embedding"},
	{"LLM10", "Improper Output Handling"},
}

// nome do risco → código canônico. Inclui o nome antigo (2025) de LLM08.
var nameToCode = map[string]string{
	"Prompt Injection":          "LLM01",
	"Sensitive Info Disclosure": "LLM02",
	"Excessive Agency":          "LLM03",
	"Supply Chain":              "LLM04",
	"Data/Model Poisoning":      "LLM05",
	"Unbounded Consumption":     "LLM06",
	"Misinformation":            "LLM07",
	"Hidden Context Exposure":   "LLM08",
	"System Prompt Leakage":     "LLM08",
	"Vector/Embedding":          "LLM09",
	"Improper Output Handling":  "LLM10",
}

var codePrefix = regexp.MustCompile(`^LLM\d+\s+`)

// retagEA corrige, na LEITURA, o viés histórico de "Excessive Agency": o history é só-cresce (ids estáveis),
// então itens antigos ainda carregam a tag que a regra LLM03 antiga dava a QUALQUER CVE que mencionasse "MCP"
// (nome de ecossistema, não risco de agência) — SSRF/RCE/OAuth num SERVIDOR MCP não é agência excessiva.
// Espelha o retagExcessiveAgency do coletor: remove toda tag cujo nome seja "Excessive Agency" (em qualquer
// numeração, 2025 LLM06 ou 2026 LLM03) quando a regra atualizada não casa mais título+resumo. Só REMOVE, nunca
// adiciona nem toca outras tags → correção retroativa sem perder classificação legítima. Idempotente.
// Não reescreve o histórico (mesma filosofia do Build, que normaliza a numeração por nome na leitura).
func retagEA(items []Item, re *regexp.Regexp) {
	for i := range items {
		text := items[i].Title + " " + items[i].Summary
		if re.MatchString(text) {
			continue // ainda é agência genuína
		}
		items[i].Tags = slices.DeleteFunc(items[i].Tags, func(t string) bool {
			return codePrefix.ReplaceAllString(t, "") == "Excessive Agency"
		})
	}
}

// codesForItem: códigos canônicos (sem repetir) que as tags do item apontam.
// Tag "LLM06 Excessive Agency" ou "LLM03 Excessive Agency" → LLM03 (normaliza pelo nome).
// Tags sem nome mapeável (ex.: "Infra: RCE") são ignoradas.
func codesForItem(tags []string) map[string]bool {
	out := map[string]bool{}
	for _, t := range tags {
		name := codePrefix.ReplaceAllString(t, "")
		if code, ok := nameToCode[name]; ok {
			out[code] = true
		}
	}
	return out
}

// Build normaliza as tags OWASP LLM de cada item para o risco canônico 2026 (pelo nome),
// agrupa os itens por risco e devolve os 10 riscos na ordem LLM01..LLM10 (todos, mesmo com 0 itens).
func Build(items []Item, maxPerRisk int) []Risk {
	grouped := map[string][]Item{}
	for _, it := range items {
		for code := range codesForItem(it.Tags) {
			grouped[code] = append(grouped[code], it)
		}
	}
	risks := make([]Risk, 0, len(canonical))
	for _, c := range canonical {
		list := append([]Item(nil), grouped[c.Code]...)
		// mais novo primeiro (estável para empates de data)
		sort.SliceStable(list, func(i, j int) bool { return list[i].Date > list[j].Date })
		// dedup por link (mantém a 1ª ocorrência = mais nova); link vazio sempre entra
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
		r := Risk{Code: c.Code, Name: c.Name, Count: len(uniq)}
		n := len(uniq)
		if maxPerRisk > 0 && n > maxPerRisk {
			n = maxPerRisk
		}
		for _, it := range uniq[:n] {
			r.Items = append(r.Items, RefItem{Title: it.Title, Source: it.Source, Link: it.Link, Date: it.Date, Team: it.Team})
		}
		risks = append(risks, r)
	}
	return risks
}
