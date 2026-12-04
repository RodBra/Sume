package underground

import (
	"regexp"
	"sort"
	"strings"

	"github.com/RodBra/Sume/internal/stories"
)

// Níveis de confiança (quanto a alegação está corroborada).
const (
	ConfConfirmed = "confirmado"     // casa com cobertura mainstream que a Sumé já coletou (histórico)
	ConfCorrob    = "corroborado"    // aparece em >=2 fontes underground independentes, mas não no mainstream
	ConfUnconf    = "nao_confirmado" // fonte única, sem corroboração
)

// Ref é uma evidência que corrobora um sinal (notícia do histórico ou post de outra fonte).
type Ref struct {
	Title  string `json:"title"`
	Link   string `json:"link"`
	Source string `json:"source"`
	Date   string `json:"date"`
	Kind   string `json:"kind"` // "mainstream" | "underground"
}

// Signal é uma alegação underground (post de um canal agregador).
type Signal struct {
	Title         string `json:"title"`
	Text          string `json:"text"`
	Source        string `json:"source"` // handle do canal
	Link          string `json:"link"`
	Date          string `json:"date"`
	Confidence    string `json:"confidence"`
	Corroboration []Ref  `json:"corroboration,omitempty"`

	kind string   // aggregator/actor — não serializado
	toks []string // tokens raros — interno
}

// CorpusItem é um registro do histórico usado para cruzamento. Kind: "mainstream" (notícia) ou
// "tracker" (rastreador de ransomware da Sumé).
type CorpusItem struct {
	Title, Link, Source, Date, Kind string
	toks                            []string
}

// Params controla os limiares do cruzamento (zero = padrão).
type Params struct {
	RareDf    int // token é "raro" se aparece em <= RareDf documentos (0 → 8)
	StrongDf  int // token é "distintivo" se aparece em <= StrongDf documentos (0 → 3)
	MinShared int // mín. de tokens raros em comum p/ casar (0 → 2)
	MaxRefs   int // máx. de evidências por sinal (0 → 3)
}

func (p Params) withDefaults() Params {
	if p.RareDf <= 0 {
		p.RareDf = 8
	}
	if p.StrongDf <= 0 {
		p.StrongDf = 3
	}
	if p.MinShared <= 0 {
		p.MinShared = 2
	}
	if p.MaxRefs <= 0 {
		p.MaxRefs = 3
	}
	return p
}

// tokenSet devolve o conjunto (sem repetição) de tokens de um texto.
func tokenSet(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range stories.Tokens(s) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// Build cruza os sinais (de canais agregadores) com o corpus mainstream e entre si, atribuindo
// a cada um um nível de confiança e as evidências que o sustentam. Só sinais de canais "aggregator"
// entram; canais "actor" chegam em `actorTexts` e servem apenas de corroboração (nunca viram sinal).
func Build(signals []Signal, corpus []CorpusItem, actorTexts []string, p Params) []Signal {
	p = p.withDefaults()

	// 1. tokeniza tudo e conta a frequência de documento (df) de cada token.
	df := map[string]int{}
	bump := func(toks []string) {
		for _, t := range toks {
			df[t]++
		}
	}
	for i := range signals {
		signals[i].toks = tokenSet(signals[i].Title + " " + signals[i].Text)
		bump(signals[i].toks)
	}
	for i := range corpus {
		corpus[i].toks = tokenSet(corpus[i].Title)
		bump(corpus[i].toks)
	}
	actorToks := make([][]string, len(actorTexts))
	for i, s := range actorTexts {
		actorToks[i] = tokenSet(s)
		bump(actorToks[i])
	}

	rare := func(toks []string) []string {
		out := toks[:0:0]
		for _, t := range toks {
			if df[t] <= p.RareDf {
				out = append(out, t)
			}
		}
		return out
	}
	// "distintivos": tokens tão raros (entidades, nomes próprios) que um em comum já indica
	// que os dois documentos falam da mesma coisa — evita casar por 2 palavras genéricas.
	strong := map[string]bool{}
	for t, n := range df {
		if n <= p.StrongDf {
			strong[t] = true
		}
	}

	// 2. reduz cada documento aos tokens raros (os que carregam significado p/ casar).
	for i := range signals {
		signals[i].toks = rare(signals[i].toks)
	}
	for i := range corpus {
		corpus[i].toks = rare(corpus[i].toks)
	}
	rareActor := make([][]string, len(actorToks))
	for i := range actorToks {
		rareActor[i] = rare(actorToks[i])
	}

	// 3. para cada sinal: confirma contra o mainstream; se não, corrobora contra outras fontes underground.
	for i := range signals {
		sig := &signals[i]
		want := setOf(sig.toks)

		// 3a. corroboração mainstream/tracker (histórico) → "confirmado"
		var mains []scored
		for j := range corpus {
			if n, ok := match(want, corpus[j].toks, strong, p.MinShared); ok {
				mains = append(mains, scored{n: n, ref: Ref{
					Title: corpus[j].Title, Link: corpus[j].Link, Source: corpus[j].Source,
					Date: corpus[j].Date, Kind: corpus[j].Kind,
				}})
			}
		}
		if len(mains) > 0 {
			sig.Confidence = ConfConfirmed
			sig.Corroboration = topRefs(mains, p.MaxRefs)
			continue
		}

		// 3b. corroboração underground (outro canal, ou canal de ator) → "corroborado"
		var unders []scored
		for j := range signals {
			if i == j || signals[j].Source == sig.Source {
				continue // precisa ser fonte DIFERENTE
			}
			if n, ok := match(want, signals[j].toks, strong, p.MinShared); ok {
				unders = append(unders, scored{n: n, ref: Ref{
					Title: signals[j].Title, Link: signals[j].Link, Source: signals[j].Source,
					Date: signals[j].Date, Kind: "underground",
				}})
			}
		}
		for j := range rareActor {
			if _, ok := match(want, rareActor[j], strong, p.MinShared); ok {
				// canal de ator: corrobora, mas o conteúdo cru NÃO é publicado (sem Title/Link/Text).
				unders = append(unders, scored{n: 1, ref: Ref{Source: "canal de ator", Kind: "underground"}})
			}
		}
		if len(unders) > 0 {
			sig.Confidence = ConfCorrob
			sig.Corroboration = topRefs(unders, p.MaxRefs)
			continue
		}

		sig.Confidence = ConfUnconf
	}

	// 4. ordena: mais recentes primeiro; empate decidido pela confiança (confirmado > corroborado > ...).
	sort.SliceStable(signals, func(a, b int) bool {
		if signals[a].Date != signals[b].Date {
			return signals[a].Date > signals[b].Date
		}
		return confRank(signals[a].Confidence) < confRank(signals[b].Confidence)
	})
	return signals
}

type scored struct {
	n   int
	ref Ref
}

func setOf(toks []string) map[string]bool {
	m := make(map[string]bool, len(toks))
	for _, t := range toks {
		m[t] = true
	}
	return m
}

// match: os dois documentos casam se compartilham >= minShared tokens raros E pelo menos um deles
// é "distintivo" (strong) — assim 2 palavras genéricas em comum não bastam. Devolve a sobreposição.
func match(want map[string]bool, toks []string, strong map[string]bool, minShared int) (int, bool) {
	n, hasStrong := 0, false
	for _, t := range toks {
		if want[t] {
			n++
			if strong[t] {
				hasStrong = true
			}
		}
	}
	return n, n >= minShared && hasStrong
}

// topRefs devolve as melhores evidências (maior sobreposição primeiro), deduplicadas por link/fonte.
func topRefs(xs []scored, max int) []Ref {
	sort.SliceStable(xs, func(a, b int) bool { return xs[a].n > xs[b].n })
	var out []Ref
	seen := map[string]bool{}
	for _, x := range xs {
		key := x.ref.Link
		if key == "" {
			key = x.ref.Source + "|" + x.ref.Title
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x.ref)
		if len(out) >= max {
			break
		}
	}
	return out
}

func confRank(c string) int {
	switch c {
	case ConfConfirmed:
		return 0
	case ConfCorrob:
		return 1
	default:
		return 2
	}
}

// Counts conta os sinais por nível de confiança.
func Counts(sigs []Signal) map[string]int {
	m := map[string]int{ConfConfirmed: 0, ConfCorrob: 0, ConfUnconf: 0}
	for _, s := range sigs {
		m[s.Confidence]++
	}
	return m
}

var (
	cveMarker    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{3,}\b`)
	victimMarker = regexp.MustCompile(`(?i)\bv[ií]ctim`) // "victim", "victims", "vítima"
	groupTag     = regexp.MustCompile(`^\s*\[([^\]]{1,40})\]`)
)

// RedactVictims remove nomes de vítimas dos sinais publicados — usado quando showVictimNames=false.
// Allowlist por segurança: só passa INTACTO o que é comprovadamente um alerta de vulnerabilidade
// (traz um identificador CVE, NÃO traz marcador de "victim/vítima" e NÃO começa com prefixo de
// grupo "[GRUPO]", típico das reivindicações de leak site). Qualquer outro sinal — inclusive um
// nome de vítima em texto livre, sem marcador — tem o título trocado por um rótulo genérico e o
// texto cru removido; corroborações não-mainstream (de outros canais/trackers) também são ocultadas.
// Assim nenhum nome de vítima escapa, mesmo em formato não estruturado.
func RedactVictims(signals []Signal) []Signal {
	for i := range signals {
		s := &signals[i]
		blob := s.Title + " " + s.Text
		gm := groupTag.FindStringSubmatch(s.Title)
		if gm == nil && cveMarker.MatchString(blob) && !victimMarker.MatchString(blob) {
			continue // alerta de vulnerabilidade: sem vítima por natureza, mantém
		}
		if gm != nil {
			s.Title = "[" + strings.ToUpper(strings.TrimSpace(gm[1])) + "] reivindicação de ransomware (vítima omitida)"
		} else {
			s.Title = "sinal underground (detalhe omitido)"
		}
		s.Text = ""
		for j := range s.Corroboration {
			if s.Corroboration[j].Kind != "mainstream" { // mainstream = jornalismo público; o resto pode nomear a vítima
				s.Corroboration[j].Title = "corroboração underground (detalhe omitido)"
				s.Corroboration[j].Link = ""
			}
		}
	}
	return signals
}

// firstSentence devolve uma manchete curta a partir do corpo do post (até max runas).
func firstSentence(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, ".!?\n"); i > 0 && i < max {
		return strings.TrimSpace(s[:i])
	}
	r := []rune(s)
	if len(r) > max {
		return strings.TrimRightFunc(string(r[:max]), func(c rune) bool { return c != ' ' }) + "…"
	}
	return s
}
