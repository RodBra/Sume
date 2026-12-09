package inforef

import (
	"sort"
	"strings"
)

// classes de infraestrutura/app-sec que a Sumé tagueia (prefixo "Infra:" no coletor,
// pilar1-intel/sources.json). Camada à parte da OWASP/ATLAS: o OWASP nomeia o risco de IA,
// o ATLAS mapeia a técnica adversária, e aqui fica a CLASSE de bug clássica de aplicação
// (RCE/SSRF/auth/SQLi) — que, como o ATLAS mostra (T0049 domina), é o grosso da superfície
// real de ataque a tooling de IA. Lista só o que o coletor realmente tagueia (expansível
// conforme as regras de Infra: crescerem); um 0 aqui seria "não tagueamos", não "nenhum caso".
// Code é o slug estável do deep-link (#referencia/infra-<code>).
var canonical = []struct{ Tag, Code, Name, CWE string }{
	{"RCE", "rce", "Remote Code Execution", "CWE-94 / CWE-78"},
	{"SSRF", "ssrf", "Server-Side Request Forgery", "CWE-918"},
	{"Auth bypass", "auth-bypass", "Authentication Bypass", "CWE-287 / CWE-306"},
	{"SQLi", "sqli", "SQL Injection", "CWE-89"},
}

// classesForItem: classes de infra (pelo valor da tag) que as tags do item apontam, sem repetir.
// Tag "Infra: RCE" → "RCE". Tags sem prefixo "Infra:" são ignoradas.
func classesForItem(tags []string) map[string]bool {
	out := map[string]bool{}
	for _, t := range tags {
		if v, ok := strings.CutPrefix(t, "Infra:"); ok {
			out[strings.TrimSpace(v)] = true
		}
	}
	return out
}

// Build agrupa os itens por classe de infra e devolve as classes na ordem canônica
// (todas, mesmo com 0 itens — são poucas e curadas). maxPerClass limita os itens listados.
func Build(items []Item, maxPerClass int) []Class {
	grouped := map[string][]Item{}
	for _, it := range items {
		for tag := range classesForItem(it.Tags) {
			grouped[tag] = append(grouped[tag], it)
		}
	}
	classes := make([]Class, 0, len(canonical))
	for _, c := range canonical {
		list := append([]Item(nil), grouped[c.Tag]...)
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
		cl := Class{Code: c.Code, Short: c.Tag, Name: c.Name, CWE: c.CWE, Count: len(uniq)}
		n := len(uniq)
		if maxPerClass > 0 && n > maxPerClass {
			n = maxPerClass
		}
		for _, it := range uniq[:n] {
			cl.Items = append(cl.Items, RefItem{Title: it.Title, Source: it.Source, Link: it.Link, Date: it.Date, Team: it.Team})
		}
		classes = append(classes, cl)
	}
	return classes
}
