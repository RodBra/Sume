package feed

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/RodBra/Sume/internal/text"
)

// Gabarito gerado pelo PowerShell (ConvertFrom-FeedXml + Get-CleanText + ConvertTo-UtcDate + Get-SafeUrl)
// sobre snapshots de feeds reais em 2026-11-16 — ver testdata/.
type golden struct {
	Title, Link, Date, Summary420, Content2000, Image string
	Authors                                           []string
}

func loadGolden(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]json.RawMessage
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestParityFeeds(t *testing.T) {
	g := loadGolden(t)
	for _, name := range []string{"helpnet", "thn", "atlas", "simonw", "arxiv"} {
		var want []golden
		if err := json.Unmarshal(g[name], &want); err != nil {
			t.Fatal(name, err)
		}
		data, err := os.ReadFile(filepath.Join("testdata", name+".xml"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: %d itens, PowerShell %d", name, len(got), len(want))
		}
		for i, w := range want {
			x := got[i]
			check := func(field, gv, wv string) {
				if gv != wv {
					t.Errorf("%s[%d] %s\n  Go: %q\n  PS: %q", name, i, field, trunc(gv), trunc(wv))
				}
			}
			check("title", x.Title, w.Title)
			check("link", x.Link, w.Link)
			check("date", text.ISO(x.Date), w.Date)
			check("summary", text.Clean(x.Summary, 420), w.Summary420)
			check("content", text.Clean(x.Content, 2000), w.Content2000)
			check("image", x.Image, w.Image)
			if len(x.Authors) != len(w.Authors) {
				t.Errorf("%s[%d] authors Go=%v PS=%v", name, i, x.Authors, w.Authors)
			}
		}
		t.Logf("%-8s %d itens idênticos ao PowerShell", name, len(want))
	}
}

func TestParityTextHelpers(t *testing.T) {
	g := loadGolden(t)
	var dates []struct{ In, Out string }
	json.Unmarshal(g["_dates"], &dates)
	for _, d := range dates {
		tm, _ := text.ParseDate(d.In)
		if got := text.ISO(tm); got != d.Out {
			t.Errorf("data %q: Go=%q PS=%q", d.In, got, d.Out)
		}
	}
	var clean []struct{ In, Out300, Out20 string }
	json.Unmarshal(g["_clean"], &clean)
	for _, c := range clean {
		if got := text.Clean(c.In, 300); got != c.Out300 {
			t.Errorf("clean300 %q: Go=%q PS=%q", trunc(c.In), got, c.Out300)
		}
		if got := text.Clean(c.In, 20); got != c.Out20 {
			t.Errorf("clean20 %q: Go=%q PS=%q", trunc(c.In), got, c.Out20)
		}
	}
	var urls []struct{ In, Out string }
	json.Unmarshal(g["_safeurl"], &urls)
	for _, u := range urls {
		if got := text.SafeURL(u.In); got != u.Out {
			t.Errorf("safeurl %q: Go=%q PS=%q", u.In, got, u.Out)
		}
	}
	t.Logf("%d datas, %d textos, %d URLs comparados", len(dates), len(clean), len(urls))
}

func trunc(s string) string {
	if r := []rune(s); len(r) > 120 {
		return string(r[:120]) + "…"
	}
	return s
}

// Embrace The Red publica rascunhos com pubDate "ano 0001": é data real (antiga), não ausência — o filtro de
// janela precisa descartá-los. (O zero do time.Time do Go coincide com essa data; por isso existe HasDate.)
func TestYearOneDateIsNotMissing(t *testing.T) {
	items, err := Parse([]byte(`<rss><channel>
		<item><title></title><link>https://x.example/a</link><pubDate>Mon, 01 Jan 0001 00:00:00 +0000</pubDate></item>
		<item><title>sem data</title><link>https://x.example/b</link></item></channel></rss>`))
	if err != nil || len(items) != 2 {
		t.Fatal(err, len(items))
	}
	if !items[0].HasDate {
		t.Errorf("ano 0001 deveria contar como data presente")
	}
	if items[1].HasDate {
		t.Errorf("item sem pubDate deveria ficar sem data")
	}
}
