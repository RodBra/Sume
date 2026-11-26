package news

import (
	"slices"
	"testing"
	"time"

	"github.com/RodBra/Sume/internal/config"
)

func TestRetagExcessiveAgency(t *testing.T) {
	// mesma regra do sources.json (sem os marcadores de ecossistema MCP) + Infra: SSRF
	cfg := &config.Sources{Tags: config.OrderedMap{
		{Key: "LLM03 Excessive Agency", Value: "excessive agency|tool[- ]calling|function[- ]calling|agentic|autonomous agent|AI agents?"},
		{Key: "Infra: SSRF", Value: `\bSSRF\b|server[- ]side request forgery`},
	}}
	c, err := New(cfg, time.Now(), 7)
	if err != nil {
		t.Fatal(err)
	}
	const ea = "LLM03 Excessive Agency"
	archive := []Item{
		// SSRF num servidor MCP: só tinha EA por mencionar "MCP" → EA sai, Infra: SSRF fica
		{Title: "Obot: server-side request forgery", Summary: "SSRF in MCP server OAuth handling.",
			Tags: []string{ea, "Infra: SSRF"}},
		// genuinamente sobre agentes → EA permanece
		{Title: "When an AI agent goes wrong", Summary: "AI agents taking unbounded actions.", Tags: []string{ea}},
		// nunca teve EA → intocado
		{Title: "Some XSS bug", Summary: "cross-site scripting.", Tags: []string{"LLM10 Improper Output Handling"}},
	}
	retagExcessiveAgency(c, archive)

	if slices.Contains(archive[0].Tags, ea) {
		t.Errorf("EA falso (só MCP) devia sair: %v", archive[0].Tags)
	}
	if !slices.Contains(archive[0].Tags, "Infra: SSRF") {
		t.Errorf("Infra: SSRF não devia sair: %v", archive[0].Tags)
	}
	if !slices.Contains(archive[1].Tags, ea) {
		t.Errorf("EA legítimo (AI agents) devia ficar: %v", archive[1].Tags)
	}
	if len(archive[2].Tags) != 1 || archive[2].Tags[0] != "LLM10 Improper Output Handling" {
		t.Errorf("item sem EA foi mexido: %v", archive[2].Tags)
	}
}
