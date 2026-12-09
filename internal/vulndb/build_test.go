package vulndb

import (
	"strings"
	"testing"
)

func TestParseNVD(t *testing.T) {
	it := Item{
		Title:   "Flowise 3.1.3 through 3.1.4 contains an information disclosure vulnerability (CVE-2026-130796)",
		Source:  "NVD — CVEs novos de IA",
		Link:    "https://nvd.nist.gov/vuln/detail/CVE-2026-130796",
		Summary: "Severidade alta (CVSS 8.8) · CWE-212. Flowise contains an information disclosure vulnerability that leaks MCP tokens.",
		Group:   "advisory",
		Date:    "2026-11-17",
		Tags:    []string{"LLM06 Excessive Agency", "Infra: Auth bypass"},
	}
	v, ok := parseVuln(it)
	if !ok {
		t.Fatal("deveria reconhecer como vuln")
	}
	if v.CVE != "CVE-2026-130796" {
		t.Errorf("CVE = %q", v.CVE)
	}
	if v.Severity != "alta" {
		t.Errorf("severity = %q", v.Severity)
	}
	if v.CVSS != 8.8 {
		t.Errorf("cvss = %v", v.CVSS)
	}
	if v.Source != "NVD" {
		t.Errorf("source = %q", v.Source)
	}
	if v.Product != "Flowise" {
		t.Errorf("product = %q (esperado Flowise)", v.Product)
	}
	if v.OWASP != "LLM06 Excessive Agency" || v.Infra != "Auth bypass" {
		t.Errorf("tags: owasp=%q infra=%q", v.OWASP, v.Infra)
	}
	if v.KEV {
		t.Error("não é KEV")
	}
	if want := "Flowise contains an information disclosure vulnerability that leaks MCP tokens."; v.Desc != want {
		t.Errorf("desc = %q", v.Desc)
	}
}

func TestParseOSV(t *testing.T) {
	it := Item{
		Title:   "LiteLLM: Privilege Escalation to Proxy Admin via Cross-Domain Reuse of the Salt Key",
		Source:  "GitHub Advisory / OSV",
		Link:    "https://osv.dev/vulnerability/GHSA-7hp6-4w63-5g45",
		Summary: "Severidade alta · CVE-2026-114612 · PyPI/litellm. An authenticated user can escalate to proxy_admin.",
		Group:   "advisory",
		Date:    "2026-10-27",
		Tags:    []string{"LLM06 Excessive Agency", "Infra: RCE"},
	}
	v, ok := parseVuln(it)
	if !ok {
		t.Fatal("deveria reconhecer")
	}
	if v.CVE != "CVE-2026-114612" {
		t.Errorf("CVE = %q", v.CVE)
	}
	if v.Ecosystem != "PyPI" || v.Package != "litellm" {
		t.Errorf("eco/pkg = %q/%q", v.Ecosystem, v.Package)
	}
	if v.Product != "litellm" {
		t.Errorf("product = %q (deveria vir do pacote)", v.Product)
	}
	if v.Source != "GitHub/OSV" {
		t.Errorf("source = %q", v.Source)
	}
	if v.Desc != "An authenticated user can escalate to proxy_admin." {
		t.Errorf("desc = %q", v.Desc)
	}
}

func TestParseKEV(t *testing.T) {
	it := Item{
		Title:   "CVE-2026-40217 — BerriAI LiteLLM: Unprotected Alternate Channel Vulnerability",
		Source:  "CISA KEV",
		Link:    "https://nvd.nist.gov/vuln/detail/CVE-2026-40217",
		Summary: "BerriAI LiteLLM contains an unprotected alternate channel vulnerability allowing RCE. Prazo federal: 2026-12-02. Ransomware: Unknown.",
		Group:   "kev",
		Date:    "2026-11-18",
		Tags:    []string{},
	}
	v, ok := parseVuln(it)
	if !ok {
		t.Fatal("deveria reconhecer")
	}
	if !v.KEV {
		t.Error("deveria ter o selo KEV (explorado)")
	}
	if v.CVE != "CVE-2026-40217" {
		t.Errorf("CVE = %q", v.CVE)
	}
	if v.Product != "BerriAI LiteLLM" {
		t.Errorf("product = %q", v.Product)
	}
	// o rodapé "Prazo federal / Ransomware" deve sair da descrição
	if want := "BerriAI LiteLLM contains an unprotected alternate channel vulnerability allowing RCE."; v.Desc != want {
		t.Errorf("desc = %q", v.Desc)
	}
}

func TestMailThreadPrefixStripped(t *testing.T) {
	// thread de resposta do oss-security: o prefixo "Re:" deve sair do título,
	// o CVE deve ser mantido, e o produto deve ser derivado ("aiohttp" antes do ":").
	it := Item{
		Title:   "Re: aiohttp: header hardening for CVE-2025-69224 covers the request parser",
		Source:  "oss-security",
		Link:    "https://www.openwall.com/lists/oss-security/2026/11/05/1",
		Summary: "The fix for CVE-2025-69224 is incomplete.",
		Group:   "advisory",
		Date:    "2026-11-05",
	}
	v, ok := parseVuln(it)
	if !ok {
		t.Fatal("deveria reconhecer (tem CVE)")
	}
	if strings.HasPrefix(strings.ToLower(v.Title), "re:") {
		t.Errorf("prefixo de thread não foi removido: %q", v.Title)
	}
	if v.CVE != "CVE-2025-69224" {
		t.Errorf("CVE perdido: %q", v.CVE)
	}
	if v.Product != "aiohttp" {
		t.Errorf("product = %q (esperado aiohttp)", v.Product)
	}
}

func TestMailThreadDedupWithOriginal(t *testing.T) {
	// a resposta "Re:" deve deduplicar com o aviso original (mesmo CVE) → 1 registro.
	items := []Item{
		{Title: "aiohttp request smuggling (CVE-2025-69224)", Source: "oss-security", Link: "l1",
			Summary: "Severidade alta. Request smuggling.", Group: "advisory", Date: "2026-11-03"},
		{Title: "Re: Re: aiohttp request smuggling (CVE-2025-69224)", Source: "oss-security", Link: "l2",
			Summary: "Follow-up discussion.", Group: "advisory", Date: "2026-11-05"},
	}
	out := Build(items)
	if len(out) != 1 {
		t.Fatalf("esperava 1 vuln deduplicada, veio %d", len(out))
	}
}

func TestNonVulnIgnored(t *testing.T) {
	it := Item{Title: "AI Governance Is Cloud Governance", Source: "Security Boulevard", Link: "https://x/y", Group: "community"}
	if _, ok := parseVuln(it); ok {
		t.Error("artigo de opinião sem CVE não deveria entrar")
	}
}

func TestSeverityNormalize(t *testing.T) {
	cases := map[string]string{"crítica": "critica", "média": "media", "alta": "alta", "baixa": "baixa", "": ""}
	for in, want := range cases {
		if got := normSeverity(in); got != want {
			t.Errorf("normSeverity(%q) = %q, quer %q", in, got, want)
		}
	}
}

func TestBuildDedupMergesKEV(t *testing.T) {
	// mesmo CVE vindo do NVD (estruturado) e do KEV (explorado) → 1 registro, com selo KEV
	items := []Item{
		{Title: "BerriAI LiteLLM RCE (CVE-2026-40217)", Source: "NVD — CVEs novos de IA",
			Link: "https://nvd.nist.gov/vuln/detail/CVE-2026-40217", Summary: "Severidade crítica (CVSS 9.8) · CWE-306. RCE via bytecode.",
			Group: "advisory", Date: "2026-11-15", Tags: []string{"LLM06 Excessive Agency", "Infra: RCE"}},
		{Title: "CVE-2026-40217 — BerriAI LiteLLM", Source: "CISA KEV",
			Link: "https://nvd.nist.gov/vuln/detail/CVE-2026-40217", Summary: "Explorado. Prazo federal: 2026-12-02.",
			Group: "kev", Date: "2026-11-18", Tags: []string{}},
	}
	out := Build(items)
	if len(out) != 1 {
		t.Fatalf("esperava 1 vuln deduplicada, veio %d", len(out))
	}
	v := out[0]
	if !v.KEV {
		t.Error("merge deveria marcar KEV")
	}
	if v.Severity != "critica" || v.CVSS != 9.8 {
		t.Errorf("deveria manter severidade/cvss do NVD: %q %v", v.Severity, v.CVSS)
	}
	if v.Source != "NVD" {
		t.Errorf("fonte de exibição deveria ser NVD, veio %q", v.Source)
	}
	if v.Date != "2026-11-15" {
		t.Errorf("data deveria ser a mais antiga (2026-11-15), veio %q", v.Date)
	}
}

func TestBuildSortsByDateDesc(t *testing.T) {
	items := []Item{
		{Title: "Old (CVE-2026-0001)", Source: "NVD", Link: "l1", Summary: "Severidade baixa. x", Group: "advisory", Date: "2026-11-01"},
		{Title: "New (CVE-2026-0002)", Source: "NVD", Link: "l2", Summary: "Severidade alta. y", Group: "advisory", Date: "2026-11-20"},
	}
	out := Build(items)
	if len(out) != 2 || out[0].CVE != "CVE-2026-0002" {
		t.Fatalf("ordenação por data desc falhou: %+v", out)
	}
}
