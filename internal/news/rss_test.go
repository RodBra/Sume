package news

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
)

type parsedFeed struct {
	Channel struct {
		Title         string `xml:"title"`
		Link          string `xml:"link"`
		LastBuildDate string `xml:"lastBuildDate"`
		Items         []struct {
			Title       string   `xml:"title"`
			Link        string   `xml:"link"`
			GUID        string   `xml:"guid"`
			PubDate     string   `xml:"pubDate"`
			Categories  []string `xml:"category"`
			Description string   `xml:"description"`
		} `xml:"item"`
	} `xml:"channel"`
}

func sample() []Item {
	return []Item{
		{Edition: "2026-11-15", Group: "research", Source: "arXiv", Title: "Old paper", Link: "https://arxiv.org/abs/1", Published: "2026-11-15T08:00:00Z", Tags: []string{}},
		{Edition: "2026-11-17", Group: "aggregator", Source: "THN", Title: `Bug <script>alert(1)</script> & "x" ]]>` + "\x01", Link: "https://thn.example/a?x=1&y=2",
			Published: "2026-11-17T10:00:00Z", Summary: `Resumo: R&D "x" 5 > 3`, Tags: []string{"LLM01"}, Team: "red", Story: "s1"},
		{Edition: "2026-11-17", Group: "aggregator", Source: "Bleeping", Title: "Same story", Link: "https://bleeping.example/b",
			Published: "2026-11-17T12:00:00Z", Tags: []string{}, Story: "s1"},
		{Edition: "2026-11-16", Group: "kev", Source: "CISA KEV", Title: "Sem data", Link: "https://cisa.example/k", Tags: []string{}},
		{Edition: "2026-11-17", Group: "primary", Source: "X", Title: "Link inseguro", Link: "javascript:alert(1)", Tags: []string{}},
	}
}

func parse(t *testing.T, b []byte) parsedFeed {
	t.Helper()
	var f parsedFeed
	if err := xml.Unmarshal(b, &f); err != nil {
		t.Fatalf("XML inválido: %v\n%s", err, b)
	}
	return f
}

func TestRSS(t *testing.T) {
	b, err := BuildRSS(sample(), FeedOptions{SiteURL: "https://rodbra.github.io/Sume"})
	if err != nil {
		t.Fatal(err)
	}
	f := parse(t, b)
	// (o Unmarshal de teste confunde <link> com <atom:link>: confere no texto)
	if !bytes.Contains(b, []byte("<link>https://rodbra.github.io/Sume/#newsletter</link>")) {
		t.Error("link do canal")
	}
	if !bytes.Contains(b, []byte(`<atom:link href="https://rodbra.github.io/Sume/data/feed.xml" rel="self"`)) {
		t.Error("atom:link self ausente")
	}
	// história s1 entra uma vez (pela primeira cobertura, THN 10:00); link javascript: fica de fora
	var titles []string
	for _, it := range f.Channel.Items {
		titles = append(titles, it.Link)
	}
	want := "https://thn.example/a?x=1&y=2|https://cisa.example/k|https://arxiv.org/abs/1"
	if got := strings.Join(titles, "|"); got != want {
		t.Fatalf("itens:\n got %s\nwant %s", got, want)
	}
	top := f.Channel.Items[0]
	if top.Title != "Bug & \"x\" ]]>"+string(rune(0xFFFD)) {
		t.Errorf("título (tags removidas, & e ]]> literais, controle vira U+FFFD): %q", top.Title)
	}
	if bytes.Contains(b, []byte("<script>")) {
		t.Error("<script> cru no XML")
	}
	// descrição: HTML montado por nós, texto de terceiros escapado
	if !strings.Contains(top.Description, "<p>Resumo: R&amp;D &#34;x&#34; 5 &gt; 3</p>") || !strings.Contains(top.Description, "Também em: Bleeping") {
		t.Errorf("descrição: %q", top.Description)
	}
	if strings.Join(top.Categories, ",") != "Comunidade,Red team,LLM01" {
		t.Errorf("categorias: %v", top.Categories)
	}
	if top.PubDate != "Tue, 17 Nov 2026 10:00:00 +0000" || f.Channel.LastBuildDate != top.PubDate {
		t.Errorf("datas: %q / %q", top.PubDate, f.Channel.LastBuildDate)
	}
	if f.Channel.Items[1].PubDate != "Mon, 16 Nov 2026 00:00:00 +0000" {
		t.Errorf("sem published deveria usar a edição: %q", f.Channel.Items[1].PubDate)
	}

	// determinístico e independente da ordem de entrada
	in := sample()
	for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
		in[i], in[j] = in[j], in[i]
	}
	b2, _ := BuildRSS(in, FeedOptions{SiteURL: "https://rodbra.github.io/Sume/"})
	if !bytes.Equal(b, b2) {
		t.Error("saída mudou com a ordem de entrada")
	}

	// limite
	b3, _ := BuildRSS(sample(), FeedOptions{SiteURL: "https://rodbra.github.io/Sume/", Items: 1})
	if n := len(parse(t, b3).Channel.Items); n != 1 {
		t.Errorf("limite 1: %d itens", n)
	}
}

func TestRSSSiteURLInvalido(t *testing.T) {
	for _, u := range []string{"", "javascript:alert(1)", "rodbra.github.io/Sume", "https://x/?a=1"} {
		if _, err := BuildRSS(sample(), FeedOptions{SiteURL: u}); err == nil {
			t.Errorf("%q deveria falhar", u)
		}
	}
}

func TestHotRSS(t *testing.T) {
	o := FeedOptions{SiteURL: "https://rodbra.github.io/Sume/"}

	// sem notas: só o item KEV é quente
	b, err := BuildHotRSS(sample(), nil, o)
	if err != nil {
		t.Fatal(err)
	}
	f := parse(t, b)
	if len(f.Channel.Items) != 1 || f.Channel.Items[0].Link != "https://cisa.example/k" {
		t.Fatalf("sem notas, só KEV deveria entrar; veio: %+v", f.Channel.Items)
	}
	if f.Channel.Title != "Sumé Security HUB — alertas de notícia quente" {
		t.Errorf("título do canal: %q", f.Channel.Title)
	}
	if !bytes.Contains(b, []byte(`href="https://rodbra.github.io/Sume/data/feed-hot.xml"`)) {
		t.Error("atom:link self deveria apontar p/ feed-hot.xml")
	}

	// nota alta (≥8) no item do THN: entra junto com o KEV; a história s1 ainda colapsa em 1
	scores := map[string]int{"https://thn.example/a?x=1&y=2": HotRankMin, "https://arxiv.org/abs/1": HotRankMin - 1}
	f2 := parse(t, mustBuildHot(t, sample(), scores, o))
	var links []string
	for _, it := range f2.Channel.Items {
		links = append(links, it.Link)
	}
	// THN (nota alta, mais recente) + KEV; arXiv nota 7 fica fora; Bleeping é a mesma história s1 do THN
	if got := strings.Join(links, "|"); got != "https://thn.example/a?x=1&y=2|https://cisa.example/k" {
		t.Fatalf("quentes:\n got %s\nwant %s", got, "https://thn.example/a?x=1&y=2|https://cisa.example/k")
	}

	// o feed quente é subconjunto do completo (mesma ordem relativa)
	all := parse(t, mustBuild(t, sample(), o))
	allLinks := map[string]bool{}
	for _, it := range all.Channel.Items {
		allLinks[it.Link] = true
	}
	for _, it := range f2.Channel.Items {
		if !allLinks[it.Link] {
			t.Errorf("item quente %q não está no feed completo", it.Link)
		}
	}
}

func mustBuild(t *testing.T, a []Item, o FeedOptions) []byte {
	t.Helper()
	b, err := BuildRSS(a, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustBuildHot(t *testing.T, a []Item, scores map[string]int, o FeedOptions) []byte {
	t.Helper()
	b, err := BuildHotRSS(a, scores, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRSSVazio(t *testing.T) {
	b, err := BuildRSS(nil, FeedOptions{SiteURL: "https://x.example/"})
	if err != nil {
		t.Fatal(err)
	}
	if f := parse(t, b); len(f.Channel.Items) != 0 || f.Channel.LastBuildDate != "" {
		t.Errorf("feed vazio: %+v", f.Channel)
	}
}
