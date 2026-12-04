// Package trends gera as séries temporais da aba "Tendências" do site
// (site/data/trends.js → HUB_TRENDS) a partir do histórico só-cresce (history/).
// A base rica é ransomware/ (posts de leak site desde ~set/2026); notícias/ são
// uma série jovem (desde 16/11/2026), rotulada como tal no site.
// A lógica pura (bucketização semanal, janelas e tops) vive aqui; o I/O, em trends.go.
package trends

import (
	"sort"
	"strings"
	"time"
)

// RWRec é um post de ransomware do histórico, só com o que as tendências usam.
type RWRec struct {
	Discovered time.Time
	Group      string
	Sector     string
	Country    string
}

// NewsRec é uma notícia da newsletter do histórico.
type NewsRec struct {
	Date time.Time // first_seen (edição) ou published
	Team string    // red/blue/purple/""
	Tags []string  // tags OWASP ("LLM03 Excessive Agency") + classes de infra ("Infra: SSRF")
}

const (
	windowDays   = 30 // janela "atual" (bate com o retrato diário); a anterior é os 30 dias antes
	maxWeekly    = 16 // semanas mostradas no gráfico de volume
	sparkWeeks   = 10 // semanas no sparkline por grupo
	topGroups    = 8
	topSectors   = 8
	topCountries = 8
	topOwasp     = 8
)

// NamedTrend é um item de ranking com tendência (janela atual vs anterior) e,
// opcionalmente, um sparkline semanal.
type NamedTrend struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Prev  int    `json:"prev"`
	Spark []int  `json:"spark,omitempty"`
}

// WeekCount é a contagem de uma semana (segunda-feira como âncora).
type WeekCount struct {
	Week  string `json:"week"` // AAAA-MM-DD da segunda-feira
	Count int    `json:"count"`
}

// NewsWeek é a contagem semanal de notícias por time.
type NewsWeek struct {
	Week   string `json:"week"`
	Total  int    `json:"total"`
	Red    int    `json:"red"`
	Blue   int    `json:"blue"`
	Purple int    `json:"purple"`
}

// RWTrends reúne as séries de ransomware.
type RWTrends struct {
	Weekly     []WeekCount  `json:"weekly"`
	WindowDays int          `json:"windowDays"`
	TotalPosts int          `json:"totalPosts"`
	Since      string       `json:"since"`
	Groups     []NamedTrend `json:"groups"`
	Sectors    []NamedTrend `json:"sectors"`
	Countries  []NamedTrend `json:"countries"`
}

// NewsTrends reúne as séries de notícias (série jovem).
type NewsTrends struct {
	Weekly []NewsWeek   `json:"weekly"`
	Owasp  []NamedTrend `json:"owasp"`
	Since  string       `json:"since"`
}

// Result é o que vai para HUB_TRENDS (sob a chave "generated" adicionada no Run).
type Result struct {
	Ransomware RWTrends   `json:"ransomware"`
	News       NewsTrends `json:"news"`
}

// Build monta todas as séries de forma determinística. now ancora as janelas.
func Build(rw []RWRec, news []NewsRec, now time.Time) Result {
	return Result{
		Ransomware: buildRW(rw, now.UTC()),
		News:       buildNews(news, now.UTC()),
	}
}

// monday devolve a segunda-feira (UTC) da semana de t, em AAAA-MM-DD.
func monday(t time.Time) string {
	t = t.UTC()
	off := (int(t.Weekday()) + 6) % 7 // Dom=0 → 6, Seg=1 → 0, …
	return t.AddDate(0, 0, -off).Format("2006-01-02")
}

// weeklySeries devolve as contagens por semana (segundas), das últimas maxWeekly
// até a semana de now (preenchendo semanas vazias com 0).
func weeklySeries(dates []time.Time, now time.Time) []WeekCount {
	counts := map[string]int{}
	for _, d := range dates {
		if !d.IsZero() {
			counts[monday(d)]++
		}
	}
	// semanas de (now - (maxWeekly-1) semanas) até now
	var out []WeekCount
	start := now.AddDate(0, 0, -7*(maxWeekly-1))
	for w := monday(start); ; {
		out = append(out, WeekCount{Week: w, Count: counts[w]})
		next, _ := time.Parse("2006-01-02", w)
		next = next.AddDate(0, 0, 7)
		if next.After(now) {
			break
		}
		w = next.Format("2006-01-02")
	}
	return out
}

// windowTops agrega por chave (via keyOf) nas janelas atual e anterior e devolve
// o top n por contagem na janela atual, com prev da janela anterior.
func windowTops(recs []time.Time, keys []string, now time.Time, n int) []NamedTrend {
	curStart := now.AddDate(0, 0, -windowDays)
	prevStart := now.AddDate(0, 0, -2*windowDays)
	cur, prev := map[string]int{}, map[string]int{}
	for i, d := range recs {
		k := keys[i]
		if k == "" || d.IsZero() {
			continue
		}
		switch {
		case !d.Before(curStart) && d.Before(now.AddDate(0, 0, 1)):
			cur[k]++
		case !d.Before(prevStart) && d.Before(curStart):
			prev[k]++
		}
	}
	return topN(cur, prev, n)
}

// topN ordena as chaves de cur por contagem (desc), desempatando por nome, e
// devolve as n primeiras com prev correspondente.
func topN(cur, prev map[string]int, n int) []NamedTrend {
	var out []NamedTrend
	for k, c := range cur {
		out = append(out, NamedTrend{Name: k, Count: c, Prev: prev[k]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func buildRW(rw []RWRec, now time.Time) RWTrends {
	allDates := make([]time.Time, 0, len(rw))
	groupKey := make([]string, 0, len(rw))
	sectorKey := make([]string, 0, len(rw))
	countryKey := make([]string, 0, len(rw))
	min := time.Time{}
	for _, r := range rw {
		if r.Discovered.IsZero() {
			continue
		}
		allDates = append(allDates, r.Discovered)
		groupKey = append(groupKey, strings.TrimSpace(r.Group))
		sectorKey = append(sectorKey, strings.TrimSpace(r.Sector))
		countryKey = append(countryKey, strings.TrimSpace(r.Country))
		if min.IsZero() || r.Discovered.Before(min) {
			min = r.Discovered
		}
	}

	groups := windowTops(allDates, groupKey, now, topGroups)
	addSparks(groups, allDates, groupKey, now)

	t := RWTrends{
		Weekly:     weeklySeries(allDates, now),
		WindowDays: windowDays,
		TotalPosts: len(allDates),
		Groups:     groups,
		Sectors:    windowTops(allDates, sectorKey, now, topSectors),
		Countries:  windowTops(allDates, countryKey, now, topCountries),
	}
	if !min.IsZero() {
		t.Since = min.UTC().Format("2006-01-02")
	}
	return t
}

// addSparks preenche o sparkline semanal (últimas sparkWeeks) de cada item, só
// contando os registros cuja chave bate com o nome do item.
func addSparks(items []NamedTrend, dates []time.Time, keys []string, now time.Time) {
	for i := range items {
		var ds []time.Time
		for j, k := range keys {
			if k == items[i].Name {
				ds = append(ds, dates[j])
			}
		}
		full := weeklySeries(ds, now)
		from := 0
		if len(full) > sparkWeeks {
			from = len(full) - sparkWeeks
		}
		sp := make([]int, 0, sparkWeeks)
		for _, wc := range full[from:] {
			sp = append(sp, wc.Count)
		}
		items[i].Spark = sp
	}
}

func buildNews(news []NewsRec, now time.Time) NewsTrends {
	byWeek := map[string]*NewsWeek{}
	owaspCount := map[string]int{}
	min := time.Time{}
	for _, n := range news {
		if n.Date.IsZero() {
			continue
		}
		if min.IsZero() || n.Date.Before(min) {
			min = n.Date
		}
		w := monday(n.Date)
		nw := byWeek[w]
		if nw == nil {
			nw = &NewsWeek{Week: w}
			byWeek[w] = nw
		}
		nw.Total++
		switch n.Team {
		case "red":
			nw.Red++
		case "blue":
			nw.Blue++
		case "purple":
			nw.Purple++
		}
		for _, name := range owaspNames(n.Tags) {
			owaspCount[name]++
		}
	}
	// semanas CONTÍGUAS (preenchendo vazias com 0) de max(início, now-15sem) até now —
	// uma linha do tempo sem buracos, como no ransomware.
	var weekly []NewsWeek
	if !min.IsZero() {
		start := now.AddDate(0, 0, -7*(maxWeekly-1))
		if min.After(start) {
			start = min
		}
		for w := monday(start); ; {
			if nw := byWeek[w]; nw != nil {
				weekly = append(weekly, *nw)
			} else {
				weekly = append(weekly, NewsWeek{Week: w})
			}
			next, _ := time.Parse("2006-01-02", w)
			next = next.AddDate(0, 0, 7)
			if next.After(now) {
				break
			}
			w = next.Format("2006-01-02")
		}
	}

	owasp := topN(owaspCount, map[string]int{}, topOwasp)
	nt := NewsTrends{Weekly: weekly, Owasp: owasp}
	if !min.IsZero() {
		nt.Since = min.UTC().Format("2006-01-02")
	}
	return nt
}

// owaspNames extrai o nome canônico do risco OWASP de cada tag (sem o código
// LLMxx, que mudou de numeração entre 2025 e 2026), ignorando classes de infra.
func owaspNames(tags []string) []string {
	var out []string
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if !strings.HasPrefix(t, "LLM") {
			continue // "Infra: SSRF" etc. não é risco OWASP
		}
		// "LLM03 Excessive Agency" / "LLM03:2026 Excessive Agency" → "Excessive Agency"
		if i := strings.IndexByte(t, ' '); i >= 0 {
			out = append(out, strings.TrimSpace(t[i+1:]))
		}
	}
	return out
}
