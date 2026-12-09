package inforef

import "testing"

func items() []Item {
	return []Item{
		{Title: "GitLab SSRF", Link: "l1", Date: "2026-11-20", Tags: []string{"Infra: SSRF", "LLM03 Excessive Agency"}},
		{Title: "LiteLLM RCE", Link: "l2", Date: "2026-11-21", Tags: []string{"Infra: RCE"}},
		{Title: "MCP auth bypass", Link: "l3", Date: "2026-11-22", Tags: []string{"Infra: Auth bypass"}},
		{Title: "SSRF again", Link: "l4", Date: "2026-11-19", Tags: []string{"Infra: SSRF"}},
		{Title: "só OWASP", Link: "l5", Date: "2026-11-18", Tags: []string{"LLM01 Prompt Injection"}},
		{Title: "dup SSRF (mesmo link)", Link: "l1", Date: "2026-11-23", Tags: []string{"Infra: SSRF"}},
	}
}

func classByCode(cs []Class, code string) Class {
	for _, c := range cs {
		if c.Code == code {
			return c
		}
	}
	return Class{}
}

func TestBuildGroupsByClass(t *testing.T) {
	cs := Build(items(), 25)
	if len(cs) != len(canonical) {
		t.Fatalf("esperava %d classes (ordem canônica), veio %d", len(canonical), len(cs))
	}
	// ordem canônica preservada
	if cs[0].Code != "rce" || cs[1].Code != "ssrf" || cs[2].Code != "auth-bypass" || cs[3].Code != "sqli" {
		t.Errorf("ordem inesperada: %v %v %v %v", cs[0].Code, cs[1].Code, cs[2].Code, cs[3].Code)
	}
	if ssrf := classByCode(cs, "ssrf"); ssrf.Count != 2 {
		// l1 e l4 (o "dup" compartilha link l1 → deduplicado)
		t.Errorf("SSRF count = %d, quer 2 (dedup por link)", ssrf.Count)
	}
	if rce := classByCode(cs, "rce"); rce.Count != 1 {
		t.Errorf("RCE count = %d, quer 1", rce.Count)
	}
	if sqli := classByCode(cs, "sqli"); sqli.Count != 0 {
		t.Errorf("SQLi count = %d, quer 0", sqli.Count)
	}
}

func TestBuildNewestFirst(t *testing.T) {
	ssrf := classByCode(Build(items(), 25), "ssrf")
	if len(ssrf.Items) < 2 || ssrf.Items[0].Date < ssrf.Items[1].Date {
		t.Errorf("itens deveriam vir do mais novo p/ o mais velho: %+v", ssrf.Items)
	}
}

func TestBuildMaxPerClass(t *testing.T) {
	ssrf := classByCode(Build(items(), 1), "ssrf")
	if ssrf.Count != 2 {
		t.Errorf("count deve refletir o total (2), não o limite de exibição; veio %d", ssrf.Count)
	}
	if len(ssrf.Items) != 1 {
		t.Errorf("maxPerClass=1 deveria listar 1 item, veio %d", len(ssrf.Items))
	}
}

func TestClassHasCWE(t *testing.T) {
	for _, c := range Build(nil, 25) {
		if c.CWE == "" {
			t.Errorf("classe %q sem CWE", c.Code)
		}
	}
}
