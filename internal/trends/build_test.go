package trends

import (
	"testing"
	"time"
)

func d(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func TestBuildRansomware(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) // janela atual: [2026-11-04, 2026-12-05)
	rw := []RWRec{
		// alpha: 3 na janela atual, 1 na anterior
		{Discovered: d("2026-11-10"), Group: "alpha", Sector: "Saúde", Country: "Brasil"},
		{Discovered: d("2026-11-20"), Group: "alpha", Sector: "Saúde", Country: "Brasil"},
		{Discovered: d("2026-12-01"), Group: "alpha", Sector: "Varejo", Country: "EUA"},
		{Discovered: d("2026-10-20"), Group: "alpha", Sector: "Saúde", Country: "Brasil"},
		// beta: 2 na atual, 2 na anterior
		{Discovered: d("2026-11-15"), Group: "beta", Sector: "Varejo", Country: "EUA"},
		{Discovered: d("2026-11-16"), Group: "beta", Sector: "", Country: ""},
		{Discovered: d("2026-10-10"), Group: "beta", Sector: "Varejo", Country: "EUA"},
		{Discovered: d("2026-10-11"), Group: "beta", Sector: "Varejo", Country: "EUA"},
		// registro sem data: ignorado
		{Group: "zumbi"},
	}
	r := Build(rw, nil, now).Ransomware

	if r.TotalPosts != 8 {
		t.Fatalf("TotalPosts = %d, quer 8 (o sem-data não conta)", r.TotalPosts)
	}
	if r.WindowDays != 30 {
		t.Errorf("WindowDays = %d, quer 30", r.WindowDays)
	}
	if r.Since != "2026-10-10" {
		t.Errorf("Since = %q, quer 2026-10-10", r.Since)
	}
	sum := 0
	for _, w := range r.Weekly {
		sum += w.Count
	}
	if sum != 8 {
		t.Errorf("soma do weekly = %d, quer 8 (todos nas últimas 16 semanas)", sum)
	}

	if len(r.Groups) != 2 {
		t.Fatalf("len(Groups) = %d, quer 2", len(r.Groups))
	}
	if g := r.Groups[0]; g.Name != "alpha" || g.Count != 3 || g.Prev != 1 {
		t.Errorf("Groups[0] = %+v, quer alpha count3 prev1", g)
	}
	if g := r.Groups[1]; g.Name != "beta" || g.Count != 2 || g.Prev != 2 {
		t.Errorf("Groups[1] = %+v, quer beta count2 prev2", g)
	}
	if len(r.Groups[0].Spark) != sparkWeeks {
		t.Errorf("Spark de alpha tem %d semanas, quer %d", len(r.Groups[0].Spark), sparkWeeks)
	}
	spark := 0
	for _, c := range r.Groups[0].Spark {
		spark += c
	}
	if spark != 4 {
		t.Errorf("soma do spark de alpha = %d, quer 4 (os 4 posts estão nas últimas 10 semanas)", spark)
	}

	// setor: Saúde=1 (só 2026-11-20 e 2026-11-10 na janela → 2? conferir), Varejo presente
	if len(r.Sectors) == 0 || r.Sectors[0].Name != "Saúde" {
		t.Errorf("Sectors[0] = %+v, quer Saúde no topo (2 na janela atual)", r.Sectors)
	}
	// country vazio não entra no ranking
	for _, c := range r.Countries {
		if c.Name == "" {
			t.Errorf("país vazio não deveria entrar no ranking: %+v", r.Countries)
		}
	}
}

func TestBuildNews(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	news := []NewsRec{
		{Date: d("2026-11-25"), Team: "red", Tags: []string{"LLM03 Excessive Agency", "Infra: SSRF"}},
		{Date: d("2026-11-26"), Team: "blue", Tags: []string{"LLM03:2026 Excessive Agency"}},
		{Date: d("2026-12-02"), Team: "", Tags: []string{"LLM01 Prompt Injection"}},
		{Team: "red"}, // sem data: ignorado
	}
	n := Build(nil, news, now).News

	total := 0
	red, blue := 0, 0
	for _, w := range n.Weekly {
		total += w.Total
		red += w.Red
		blue += w.Blue
	}
	if total != 3 {
		t.Errorf("total semanal = %d, quer 3 (o sem-data não conta)", total)
	}
	if red != 1 || blue != 1 {
		t.Errorf("red=%d blue=%d, quer 1 e 1", red, blue)
	}
	if n.Since != "2026-11-25" {
		t.Errorf("Since = %q, quer 2026-11-25", n.Since)
	}

	// OWASP: nome canônico sem código; 2025/2026 do mesmo risco somam; "Infra:" ignorado
	if len(n.Owasp) < 2 {
		t.Fatalf("Owasp tem %d itens, quer >=2: %+v", len(n.Owasp), n.Owasp)
	}
	if o := n.Owasp[0]; o.Name != "Excessive Agency" || o.Count != 2 {
		t.Errorf("Owasp[0] = %+v, quer Excessive Agency count2 (LLM03 + LLM03:2026)", o)
	}
	foundPI := false
	for _, o := range n.Owasp {
		if o.Name == "Prompt Injection" && o.Count == 1 {
			foundPI = true
		}
		if o.Name == "SSRF" {
			t.Errorf("classe de infra não deveria virar risco OWASP: %+v", n.Owasp)
		}
	}
	if !foundPI {
		t.Errorf("Prompt Injection (count1) não encontrado em %+v", n.Owasp)
	}
}

func TestOwaspNames(t *testing.T) {
	got := owaspNames([]string{"LLM03 Excessive Agency", "LLM01:2026 Prompt Injection", "Infra: SSRF", "   "})
	want := []string{"Excessive Agency", "Prompt Injection"}
	if len(got) != len(want) {
		t.Fatalf("owaspNames = %v, quer %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("owaspNames[%d] = %q, quer %q", i, got[i], want[i])
		}
	}
}
