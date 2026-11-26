package news

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RodBra/Sume/internal/config"
)

func TestNvdTitle(t *testing.T) {
	cases := []struct {
		desc string
		cwes []string
		want string
	}{
		// sem CWE: caminho por sentença (comportamento preservado)
		{"Flowise is an open source low-code tool. Prior to 3.1.5, the API leaks MCP bearer tokens. Fixed in 3.1.5.", nil,
			"Flowise: The API leaks MCP bearer tokens (CVE-1)"},
		{"Ollama before 0.9 allows path traversal via model names. Other text.", nil,
			"Ollama before 0.9 allows path traversal via model names (CVE-1)"},
		// com CWE: caminho "crisp" (produto + classe) — mata o despejo truncado da descrição
		{"GitLab has remediated an issue in GitLab EE affecting all versions from 18.10 before 19.4.11, 19.5 before 19.5.9, and 19.6 before 19.6.2 that under certain conditions could have allowed an authenticated user to perform server-side request forgery against internal network resources due to insufficient URL validation in MCP server OAuth handling.",
			[]string{"CWE-918"}, "GitLab EE: server-side request forgery (CVE-1)"},
		{"Ollama before 0.9 allows path traversal via model names.", []string{"CWE-22"},
			"Ollama: path traversal (CVE-1)"},
		{"In LangChain, a crafted document triggers deserialization of untrusted data in the loader.", []string{"CWE-502"},
			"LangChain: deserialization of untrusted data (CVE-1)"},
	}
	for _, c := range cases {
		if got := nvdTitle("CVE-1", c.desc, c.cwes); got != c.want {
			t.Errorf("%.60q…\n  → %q\n  quer %q", c.desc, got, c.want)
		}
	}
}

const nvdBody = `{"resultsPerPage":4,"startIndex":0,"totalResults":4,"vulnerabilities":[
 {"cve":{"id":"CVE-2026-1","published":"2026-11-17T10:00:00.000","vulnStatus":"Received",
  "descriptions":[{"lang":"en","value":"LiteLLM before 1.2 allows SSRF via the proxy."}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.6,"baseSeverity":"HIGH"}}]},
  "weaknesses":[{"description":[{"value":"CWE-918"}]}]}},
 {"cve":{"id":"CVE-2026-2","published":"2026-11-17T09:00:00.000","vulnStatus":"Received",
  "descriptions":[{"lang":"en","value":"A SQL cursor leak in FooDB allows denial of service."}]}},
 {"cve":{"id":"CVE-2026-3","published":"2026-11-17T08:00:00.000","vulnStatus":"Rejected",
  "descriptions":[{"lang":"en","value":"** REJECT ** LLM thing."}]}},
 {"cve":{"id":"CVE-2026-4","published":"2026-11-17T07:00:00.000","vulnStatus":"Received",
  "descriptions":[{"lang":"en","value":"The AI Writer plugin for WordPress is vulnerable to XSS."}]}}
]}`

func TestNvdSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pubStartDate") == "" || r.URL.Query().Get("resultsPerPage") != "2000" {
			http.Error(w, "faltou parâmetro", 400)
			return
		}
		w.Write([]byte(nvdBody))
	}))
	defer srv.Close()
	c, err := New(&config.Sources{ExcludeTitle: "webinar"}, time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC), 7)
	if err != nil {
		t.Fatal(err)
	}
	src := config.Source{Name: "NVD", Type: "nvd", Group: "advisory", URL: srv.URL,
		MustMatch: `(?i:\b(LLMs?|LiteLLM)\b)|\b(Cursor|AI)\b`, ExcludeMatch: "plugin for WordPress"}
	out, err := c.nvdSource(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	// casa: CVE-1. Não casam: "cursor" minúsculo (CVE-2), rejeitado (CVE-3), plugin de WordPress (CVE-4)
	if len(out) != 1 || out[0].Key != "cve:CVE-2026-1" {
		t.Fatalf("esperava só CVE-2026-1: %+v", out)
	}
	if !strings.HasPrefix(out[0].Summary, "Severidade alta (CVSS 8.6) · CWE-918.") || out[0].Link != "https://nvd.nist.gov/vuln/detail/CVE-2026-1" {
		t.Errorf("resumo/link: %q %q", out[0].Summary, out[0].Link)
	}
	// já visto por outra fonte (OSV/KEV) → não repete
	c.Seen = func(k string) bool { return k == "cve:cve-2026-1" }
	if out, _ = c.nvdSource(context.Background(), src); len(out) != 0 {
		t.Errorf("CVE já visto voltou: %+v", out)
	}
	if _, err := c.nvdSource(context.Background(), config.Source{Type: "nvd", URL: srv.URL}); err == nil {
		t.Error("sem mustMatch deveria falhar")
	}
}
