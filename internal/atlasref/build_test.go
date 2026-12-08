package atlasref

import "testing"

func TestMatchTechniques(t *testing.T) {
	cases := []struct {
		title, summary string
		want           []string // IDs esperados (subconjunto que DEVE casar)
		notWant        []string // IDs que NÃO devem casar
	}{
		{"New indirect prompt injection in Copilot", "attacker hides a prompt injection in a document", []string{"AML.T0051"}, []string{"AML.T0054"}},
		{"Researchers jailbreak GPT with Crescendo attack", "", []string{"AML.T0054"}, []string{"AML.T0051"}},
		{"Tool poisoning in MCP servers lets attackers hijack agents", "poisoned MCP tool description", []string{"AML.T0110"}, nil},
		{"RAG poisoning via injected knowledge base entry", "", []string{"AML.T0070"}, nil},
		{"Critical RCE in llama.cpp GGUF parser", "remote code execution via crafted model file", []string{"AML.T0049"}, nil},
		{"SSRF in a popular MCP server (CVE-2026-1234)", "server-side request forgery", []string{"AML.T0049"}, nil},
		{"Backdoored model uploaded to Hugging Face", "malicious pickle in the package", []string{"AML.T0018", "AML.T0010"}, nil},
		{"System prompt leakage lets users extract the hidden instructions", "", []string{"AML.T0056"}, nil},
		{"Slopsquatting: attackers register hallucinated package names", "package hallucination", []string{"AML.T0060"}, nil},
		{"A boring newsletter about AI governance", "nothing adversarial here", nil, []string{"AML.T0051", "AML.T0049", "AML.T0054"}},
	}
	for _, c := range cases {
		got := map[string]bool{}
		for _, id := range matchTechniques(c.title, c.summary) {
			got[id] = true
		}
		for _, w := range c.want {
			if !got[w] {
				t.Errorf("%q: esperava casar %s, não casou (casou: %v)", c.title, w, keys(got))
			}
		}
		for _, nw := range c.notWant {
			if got[nw] {
				t.Errorf("%q: NÃO devia casar %s, mas casou", c.title, nw)
			}
		}
	}
}

func TestBuild(t *testing.T) {
	items := []Item{
		{Title: "Prompt injection one", Link: "a", Date: "2026-12-01"},
		{Title: "Prompt injection two", Link: "b", Date: "2026-12-03"},
		{Title: "Prompt injection two", Link: "b", Date: "2026-12-03"}, // dup por link
		{Title: "A jailbreak of Claude", Link: "c", Date: "2026-12-02"},
	}
	techs := Build(items, 25)
	if len(techs) != len(catalog) {
		t.Fatalf("esperava %d técnicas (todas), veio %d", len(catalog), len(techs))
	}
	by := map[string]Technique{}
	for _, tq := range techs {
		by[tq.ID] = tq
	}
	if by["AML.T0051"].Count != 2 {
		t.Errorf("prompt injection: esperava 2 (dedup por link), veio %d", by["AML.T0051"].Count)
	}
	// mais novo primeiro
	if len(by["AML.T0051"].Items) > 0 && by["AML.T0051"].Items[0].Date != "2026-12-03" {
		t.Errorf("esperava ordenação mais-novo-primeiro, veio %s", by["AML.T0051"].Items[0].Date)
	}
	if by["AML.T0054"].Count != 1 {
		t.Errorf("jailbreak: esperava 1, veio %d", by["AML.T0054"].Count)
	}
	if by["AML.T0070"].Count != 0 {
		t.Errorf("RAG poisoning: esperava 0, veio %d", by["AML.T0070"].Count)
	}
}

func TestMaxPerTech(t *testing.T) {
	var items []Item
	for i := 0; i < 30; i++ {
		items = append(items, Item{Title: "jailbreak case", Link: string(rune('a' + i)), Date: "2026-12-01"})
	}
	techs := Build(items, 5)
	for _, tq := range techs {
		if tq.ID == "AML.T0054" {
			if tq.Count != 30 {
				t.Errorf("count deve refletir o total (30), veio %d", tq.Count)
			}
			if len(tq.Items) != 5 {
				t.Errorf("itens listados devem respeitar o teto (5), veio %d", len(tq.Items))
			}
		}
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
