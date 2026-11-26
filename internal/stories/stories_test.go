package stories

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Golden de agrupamento: janela real de 4 dias congelada em testdata/window.json. O campo
// "Story" é a partição esperada (grupos validados na era do lib/Stories.ps1, tag ps-final, e
// conferidos contra o Go atual ao congelar); Map() tem de reproduzir quem fica junto de quem.
// Determinístico de propósito — NÃO lê o news-archive.json ao vivo, que muda a cada coleta (o
// corpus da janela desloca o TF-IDF, então a versão ao vivo quebrava sem haver regressão real).
// Se um dia o algoritmo mudar o agrupamento de propósito, regerar o fixture e revisar os grupos.
func TestGroupingGolden(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "window.json"))
	if err != nil {
		t.Fatal(err)
	}
	var arch []struct {
		Edition, Title, Summary, Source, Group, Published, Link, Story string
	}
	if err := json.Unmarshal(raw, &arch); err != nil {
		t.Fatal(err)
	}
	var items []Item
	ps := map[string]string{}
	for _, a := range arch {
		items = append(items, Item{a.Title, a.Summary, a.Source, a.Group, a.Published, a.Link})
		if a.Story != "" {
			ps[a.Link] = a.Story
		}
	}
	got := Map(items, Options{})
	if a, b := partition(ps), partition(got); a != b {
		t.Fatalf("partições diferentes\nesperado: %s\nGo:       %s", a, b)
	}
	t.Logf("%d notícias na janela · %d agrupadas em histórias (igual ao esperado)", len(items), len(got))
}

// Casos calibrados em 2026-11-16: mesma história em veículos diferentes junta; mesmo veículo e avisos não.
func TestRules(t *testing.T) {
	items := []Item{
		{Title: "Cursor Says Stolen Fireworks AI Key Led to Trojanized Claude Code Extension Incident", Source: "The Hacker News", Group: "aggregator", Published: "2026-11-16T10:00:00Z", Link: "a"},
		{Title: "Cursor confirms security breach led to malicious Claude Code extension", Summary: "Fireworks AI key stolen", Source: "BleepingComputer", Group: "aggregator", Published: "2026-11-16T12:00:00Z", Link: "b"},
		{Title: "Cursor confirms security breach led to malicious Claude Code extension follow-up", Source: "BleepingComputer", Group: "aggregator", Published: "2026-11-16T13:00:00Z", Link: "c"},
		{Title: "LiteLLM: Privilege Escalation to Proxy Admin", Source: "OSV", Group: "advisory", Published: "2026-11-16T13:00:00Z", Link: "d"},
		{Title: "LiteLLM: Privilege Escalation to Proxy Admin via salt", Source: "Outro", Group: "advisory", Published: "2026-11-16T13:00:00Z", Link: "e"},
	}
	for i := 0; i < 30; i++ { // corpo de notícias não relacionadas, para o IDF fazer sentido
		items = append(items, Item{Title: "Unrelated story number " + strings.Repeat("x", i+1), Source: "Filler", Group: "aggregator", Link: "f" + strings.Repeat("y", i+1)})
	}
	m := Map(items, Options{})
	if m["a"] == "" || m["a"] != m["b"] {
		t.Errorf("THN e Bleeping (mesma história) deveriam estar juntas: %v", m)
	}
	if m["d"] != "" || m["e"] != "" {
		t.Errorf("avisos nunca entram no agrupamento: %v", m)
	}
	if m["b"] != "" && m["b"] == m["c"] && m["a"] == "" {
		t.Errorf("mesmo veículo não deveria juntar sozinho")
	}
}

func partition(m map[string]string) string {
	groups := map[string][]string{}
	for link, id := range m {
		groups[id] = append(groups[id], link)
	}
	var parts []string
	for _, g := range groups {
		sort.Strings(g)
		parts = append(parts, "["+strings.Join(g, " | ")+"]")
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}
