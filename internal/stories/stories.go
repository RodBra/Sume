// Package stories agrupa a MESMA história publicada por veículos diferentes ("também em…").
// Port de pilar1-intel/lib/Stories.ps1, tag ps-final.
//
// Similaridade TF-IDF (cosseno) de título (peso 2) + início do resumo (peso 1). Um par é a mesma história quando:
//   - veículos diferentes (matérias distintas do mesmo veículo costumam ser desdobramentos, não repetição)
//   - cosseno >= MinCos E pelo menos MinRare termos raros em comum (raro = aparece em no máx. ~8% das notícias
//     da janela, mín. 3) — nomes próprios, versões, CVEs; evita juntar por palavras genéricas
//   - publicados a até WindowDays dias um do outro
//
// Avisos (GHSA/OSV) e papers ficam de fora: são itens distintos por natureza.
package stories

import (
	"crypto/sha1"
	"encoding/hex"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Item é o mínimo que o agrupamento precisa de uma notícia.
type Item struct {
	Title, Summary, Source, Group, Published, Link string
}

// Options controla os limiares (zero = padrão calibrado).
type Options struct {
	MinCos     float64
	MinRare    int
	RareDf     int // 0 = adaptativo (~8% da janela, mín. 3)
	WindowDays float64
	SkipGroups []string
}

var defaults = Options{MinCos: 0.2, MinRare: 2, WindowDays: 3, SkipGroups: []string{"research", "advisory"}}

var stop = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`the a an of to in for on and or with by from at as is are was be its it this that how new via after
		over into says said can will your you more than about up out not but has have their they we our what why when who de da do e o em
		para com os um uma no na ai security attack attacks hackers hacker cyber cybersecurity report data tool tools used using`) {
		stop[w] = true
	}
}

var (
	tokRe     = regexp.MustCompile(`[a-z0-9][a-z0-9\-\.]*[a-z0-9]|[a-z0-9]`)
	authorsRe = regexp.MustCompile(`^\[[^\]]*\]\s*`)
)

// Tokens normaliza como o PowerShell: minúsculas, sem "'s", plural simples (-s, exceto -ss), sem stopwords.
func Tokens(s string) []string {
	var out []string
	for _, t := range tokRe.FindAllString(strings.ToLower(s), -1) {
		t = strings.TrimRight(t, ".")
		t = strings.TrimSuffix(t, "'s")
		if len(t) > 4 && strings.HasSuffix(t, "s") && !strings.HasSuffix(t, "ss") {
			t = t[:len(t)-1]
		}
		if len(t) > 1 && !stop[t] {
			out = append(out, t)
		}
	}
	return out
}

type doc struct {
	it   Item
	tf   map[string]float64
	vec  map[string]float64
	norm float64
	date time.Time
	ok   bool // tem data
}

// Map devolve link → id da história, só para notícias que têm par.
func Map(items []Item, o Options) map[string]string {
	if o.MinCos == 0 {
		o.MinCos = defaults.MinCos
	}
	if o.MinRare == 0 {
		o.MinRare = defaults.MinRare
	}
	if o.WindowDays == 0 {
		o.WindowDays = defaults.WindowDays
	}
	if o.SkipGroups == nil {
		o.SkipGroups = defaults.SkipGroups
	}
	skip := map[string]bool{}
	for _, g := range o.SkipGroups {
		skip[g] = true
	}

	var docs []*doc
	for _, it := range items {
		if it.Link == "" || skip[it.Group] {
			continue
		}
		sum := authorsRe.ReplaceAllString(it.Summary, "")
		if utf8.RuneCountInString(sum) > 300 {
			sum = string([]rune(sum)[:300])
		}
		d := &doc{it: it, tf: map[string]float64{}}
		for _, t := range Tokens(it.Title) {
			d.tf[t] += 2
		}
		for _, t := range Tokens(sum) {
			d.tf[t]++
		}
		if it.Published != "" {
			if tm, err := time.Parse(time.RFC3339, it.Published); err == nil {
				d.date, d.ok = tm, true
			}
		}
		docs = append(docs, d)
	}
	out := map[string]string{}
	n := len(docs)
	if n < 2 {
		return out
	}
	df := map[string]int{}
	for _, d := range docs {
		for k := range d.tf {
			df[k]++
		}
	}
	rareDf := o.RareDf
	if rareDf == 0 {
		rareDf = int(math.Max(3, math.Ceil(float64(n)*0.08)))
	}
	for _, d := range docs {
		d.vec = map[string]float64{}
		var n2 float64
		for k, f := range d.tf {
			w := f * math.Log(float64(n+1)/(float64(df[k])+0.5))
			d.vec[k] = w
			n2 += w * w
		}
		d.norm = math.Sqrt(n2)
	}

	// union-find sobre os pares que passam
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for i := 0; i < n; i++ {
		for k := i + 1; k < n; k++ {
			a, b := docs[i], docs[k]
			if a.it.Source == b.it.Source || a.norm == 0 || b.norm == 0 {
				continue
			}
			if a.ok && b.ok && math.Abs(a.date.Sub(b.date).Hours()/24) > o.WindowDays {
				continue
			}
			var dot float64
			rare := 0
			for t, wa := range a.vec {
				if wb, ok := b.vec[t]; ok {
					dot += wa * wb
					if df[t] <= rareDf {
						rare++
					}
				}
			}
			if dot/(a.norm*b.norm) >= o.MinCos && rare >= o.MinRare {
				if ra, rb := find(i), find(k); ra != rb {
					parent[ra] = rb
				}
			}
		}
	}

	groups := map[int][]int{}
	for i := 0; i < n; i++ {
		r := find(i)
		groups[r] = append(groups[r], i)
	}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		// id estável: hash do link do membro mais antigo (a "matéria original"); empate → link menor
		sort.SliceStable(g, func(x, y int) bool {
			dx, dy := docs[g[x]], docs[g[y]]
			if dx.ok != dy.ok {
				return dx.ok
			}
			if !dx.date.Equal(dy.date) {
				return dx.date.Before(dy.date)
			}
			return dx.it.Link < dy.it.Link
		})
		sum := sha1.Sum([]byte(docs[g[0]].it.Link))
		id := hex.EncodeToString(sum[:])[:12]
		for _, i := range g {
			out[docs[i].it.Link] = id
		}
	}
	return out
}
