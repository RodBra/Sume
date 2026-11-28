package owaspref

import (
	"regexp"
	"testing"
)

func TestRetagEA(t *testing.T) {
	// mesma regra LLM03 do sources.json (sem os marcadores de ecossistema MCP)
	re := regexp.MustCompile(`(?i)excessive agency|tool[- ]calling|function[- ]calling|agentic|autonomous agent|AI agents?`)
	items := []Item{
		// SSRF num servidor MCP marcado só por "MCP": EA sai, Infra fica
		{Title: "AWS Pricing MCP Server: path traversal", Summary: "Improper limitation of a pathname in the MCP server.",
			Link: "l1", Date: "2026-11-01", Tags: []string{"LLM03 Excessive Agency", "Infra: RCE"}},
		// numeração antiga (2025) também é corrigida
		{Title: "MCP TypeScript SDK: 5 avisos", Summary: "OAuth token validation issues.",
			Link: "l2", Date: "2026-11-02", Tags: []string{"LLM06 Excessive Agency"}},
		// genuinamente sobre agentes → EA permanece
		{Title: "When an AI agent goes wrong", Summary: "Autonomous agent takes unbounded actions.",
			Link: "l3", Date: "2026-11-03", Tags: []string{"LLM03 Excessive Agency"}},
		// nunca teve EA → intocado
		{Title: "Some XSS bug", Summary: "cross-site scripting.",
			Link: "l4", Date: "2026-11-04", Tags: []string{"LLM10 Improper Output Handling"}},
	}
	retagEA(items, re)

	risks := Build(items, 25)
	if c := byCode(risks, "LLM03").Count; c != 1 {
		t.Errorf("LLM03 após retag = %d, queria 1 (só o agente genuíno)", c)
	}
	if got := items[0].Tags; len(got) != 1 || got[0] != "Infra: RCE" {
		t.Errorf("item MCP: EA devia sair e Infra ficar, veio %v", got)
	}
	if len(items[1].Tags) != 0 {
		t.Errorf("item MCP (numeração 2025): EA devia sair, veio %v", items[1].Tags)
	}
	if c := byCode(risks, "LLM10").Count; c != 1 {
		t.Errorf("item sem EA foi mexido: LLM10 = %d, queria 1", c)
	}
	// idempotente
	retagEA(items, re)
	if byCode(Build(items, 25), "LLM03").Count != 1 {
		t.Error("retagEA não é idempotente")
	}
}

func byCode(risks []Risk, code string) Risk {
	for _, r := range risks {
		if r.Code == code {
			return r
		}
	}
	return Risk{}
}

func TestBuildOrderAndNames(t *testing.T) {
	risks := Build(nil, 25)
	want := []struct{ Code, Name string }{
		{"LLM01", "Prompt Injection"}, {"LLM02", "Sensitive Info Disclosure"}, {"LLM03", "Excessive Agency"},
		{"LLM04", "Supply Chain"}, {"LLM05", "Data/Model Poisoning"}, {"LLM06", "Unbounded Consumption"},
		{"LLM07", "Misinformation"}, {"LLM08", "Hidden Context Exposure"}, {"LLM09", "Vector/Embedding"},
		{"LLM10", "Improper Output Handling"},
	}
	if len(risks) != 10 {
		t.Fatalf("esperava 10 riscos, veio %d", len(risks))
	}
	for i, w := range want {
		if risks[i].Code != w.Code || risks[i].Name != w.Name {
			t.Errorf("risco %d: veio %s/%q, queria %s/%q", i, risks[i].Code, risks[i].Name, w.Code, w.Name)
		}
		if risks[i].Count != 0 || len(risks[i].Items) != 0 {
			t.Errorf("%s deveria estar vazio", w.Code)
		}
	}
}

func TestBuildNormalizaNumeracao(t *testing.T) {
	// numeração 2025 (LLM06) e 2026 (LLM03) do mesmo risco "Excessive Agency" caem ambas em LLM03
	items := []Item{
		{Title: "a", Link: "l1", Date: "2026-11-01", Tags: []string{"LLM06 Excessive Agency"}},
		{Title: "b", Link: "l2", Date: "2026-11-02", Tags: []string{"LLM03 Excessive Agency"}},
		{Title: "c", Link: "l3", Date: "2026-11-03", Tags: []string{"LLM07 System Prompt Leakage"}}, // nome antigo → LLM08
		{Title: "d", Link: "l4", Date: "2026-11-04", Tags: []string{"Infra: RCE"}},                  // ignorado
	}
	risks := Build(items, 25)
	if c := byCode(risks, "LLM03").Count; c != 2 {
		t.Errorf("LLM03 Count = %d, queria 2", c)
	}
	if c := byCode(risks, "LLM08").Count; c != 1 {
		t.Errorf("LLM08 Count = %d, queria 1", c)
	}
	// "Infra: RCE" não vira risco nenhum
	total := 0
	for _, r := range risks {
		total += r.Count
	}
	if total != 3 {
		t.Errorf("total = %d, queria 3 (Infra ignorado)", total)
	}
}

func TestBuildDedupESort(t *testing.T) {
	// duas tags no mesmo item apontando o mesmo risco → conta 1
	one := Build([]Item{{Link: "x", Date: "2026-01-01", Tags: []string{"LLM03 Excessive Agency", "LLM06 Excessive Agency"}}}, 25)
	if c := byCode(one, "LLM03").Count; c != 1 {
		t.Errorf("mesma notícia, 2 tags do mesmo risco: Count = %d, queria 1", c)
	}
	// dois itens com o MESMO link no mesmo risco → dedup (conta 1)
	dup := Build([]Item{
		{Title: "old", Link: "same", Date: "2026-01-01", Tags: []string{"LLM01 Prompt Injection"}},
		{Title: "new", Link: "same", Date: "2026-06-01", Tags: []string{"LLM01 Prompt Injection"}},
	}, 25)
	r := byCode(dup, "LLM01")
	if r.Count != 1 {
		t.Errorf("links iguais: Count = %d, queria 1", r.Count)
	}
	if len(r.Items) == 1 && r.Items[0].Title != "new" {
		t.Errorf("dedup deveria manter o mais novo, veio %q", r.Items[0].Title)
	}
	// ordem desc por data + teto (Count mantém o total)
	capped := Build([]Item{
		{Link: "a", Date: "2026-01-01", Tags: []string{"LLM01 Prompt Injection"}},
		{Link: "b", Date: "2026-03-01", Tags: []string{"LLM01 Prompt Injection"}},
		{Link: "c", Date: "2026-02-01", Tags: []string{"LLM01 Prompt Injection"}},
	}, 2)
	r = byCode(capped, "LLM01")
	if r.Count != 3 {
		t.Errorf("Count = %d, queria 3 (total, mesmo com teto)", r.Count)
	}
	if len(r.Items) != 2 || r.Items[0].Date != "2026-03-01" || r.Items[1].Date != "2026-02-01" {
		t.Errorf("itens deveriam ser os 2 mais novos em ordem desc, veio %+v", r.Items)
	}
}
