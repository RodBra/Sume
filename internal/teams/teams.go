// Package teams classifica notícias por time (red / blue / purple). Port de pilar1-intel/lib/Teams.ps1, tag ps-final.
//
// Ordem de decisão (o título pesa mais que o resumo):
//  1. padrão do caderno (ex.: KEV → blue: a ação é aplicar patch)
//  2. título de resumo/anúncio (ex.: "Week in review") → sem time
//  3. título de avaliação/benchmark/medição → purple
//  4. título só com termos de defesa → blue; só de ataque → red
//  5. título com os dois: "attacks and defenses" → purple; enquadramento de defesa ("defending … against X",
//     "injection robustness/defense") → blue; termo de defesa antes de "against" → blue; senão o lado com mais
//     termos; empate → verbo ("Mitigating…" blue, "Exploiting…" red); senão purple
//  6. resumo: "propomos uma defesa/um ataque"; senão contagem com folga (2×) → red/blue; os dois fortes → purple;
//     sinal fraco → sem time (melhor sem selo do que selo errado)
//
// Medido em 90 papers rotulados à mão: 84% no total, ~72% em amostra inédita; Red↔Blue trocado 1/90.
package teams

import (
	"regexp"

	"github.com/RodBra/Sume/internal/rx"
)

// Config é o bloco "teams" de sources.json.
type Config struct {
	GroupDefaults map[string]string `json:"groupDefaults"`
	SkipTitle     string            `json:"skipTitle"`
	PurpleTitle   string            `json:"purpleTitle"`
	BlueTitle     string            `json:"blueTitle"`
	RedTitle      string            `json:"redTitle"`
	DefenseFrame  string            `json:"defenseFrame"`
	BothFrame     string            `json:"bothFrame"`
	BlueVerbs     string            `json:"blueVerbs"`
	RedVerbs      string            `json:"redVerbs"`
	BlueClaim     string            `json:"blueClaim"`
	RedClaim      string            `json:"redClaim"`
	BlueBody      string            `json:"blueBody"`
	RedBody       string            `json:"redBody"`
}

// Rules são as regras compiladas.
type Rules struct {
	defaults                               map[string]string
	skip, purpleT, blueT, redT             *rx.Regex
	defF, bothF, blueV, redV               *rx.Regex
	blueClaim, redClaim, blueBody, redBody *rx.Regex
}

var (
	authorsPrefix = regexp.MustCompile(`^\[[^\]]{1,240}\]\s*`) // "[Autor A, Autor B et al.] " do arXiv
	against       = rx.MustCompile(`\bagainst\b`, true)
)

// New compila as regras (todas sem distinção de maiúsculas, como no PowerShell).
func New(c Config) (*Rules, error) {
	r := &Rules{defaults: c.GroupDefaults}
	if r.defaults == nil {
		r.defaults = map[string]string{}
	}
	for _, x := range []struct {
		dst **rx.Regex
		pat string
	}{
		{&r.skip, c.SkipTitle}, {&r.purpleT, c.PurpleTitle}, {&r.blueT, c.BlueTitle}, {&r.redT, c.RedTitle},
		{&r.defF, c.DefenseFrame}, {&r.bothF, c.BothFrame}, {&r.blueV, c.BlueVerbs}, {&r.redV, c.RedVerbs},
		{&r.blueClaim, c.BlueClaim}, {&r.redClaim, c.RedClaim}, {&r.blueBody, c.BlueBody}, {&r.redBody, c.RedBody},
	} {
		re, err := rx.Compile(x.pat, true)
		if err != nil {
			return nil, err
		}
		*x.dst = re
	}
	return r, nil
}

// Get devolve "red", "blue", "purple" ou "" (sem time).
func (r *Rules) Get(title, summary, group string) string {
	if r == nil {
		return ""
	}
	if t, ok := r.defaults[group]; ok {
		return t
	}
	if r.skip.IsMatch(title) {
		return ""
	}
	if r.purpleT.IsMatch(title) {
		return "purple"
	}
	bT, rT := r.blueT.Count(title), r.redT.Count(title)
	switch {
	case bT > 0 && rT == 0:
		return "blue"
	case rT > 0 && bT == 0:
		return "red"
	case bT > 0 && rT > 0:
		if r.bothF.IsMatch(title) {
			return "purple"
		}
		if r.defF.IsMatch(title) {
			return "blue"
		}
		if m := against.First(title); m != nil && r.blueT.IsMatch(runePrefix(title, m.Index)) {
			return "blue"
		}
		if rT > bT {
			return "red"
		}
		if bT > rT {
			return "blue"
		}
		if r.blueV.IsMatch(title) {
			return "blue"
		}
		if r.redV.IsMatch(title) {
			return "red"
		}
		return "purple"
	}

	body := authorsPrefix.ReplaceAllString(summary, "")
	bc, rc := r.blueClaim.IsMatch(body), r.redClaim.IsMatch(body)
	switch {
	case bc && !rc:
		return "blue"
	case rc && !bc:
		return "red"
	case bc && rc:
		return "purple"
	}
	rb, bb := r.redBody.Count(body), r.blueBody.Count(body)
	switch {
	case rb >= 3 && rb >= 2*bb:
		return "red"
	case bb >= 3 && bb >= 2*rb:
		return "blue"
	case rb >= 3 && bb >= 3:
		return "purple"
	}
	return ""
}

// runePrefix devolve as primeiras n runas (o regexp2 indexa por runa, como o .NET indexa por char).
func runePrefix(s string, n int) string {
	if n <= 0 {
		return ""
	}
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}
