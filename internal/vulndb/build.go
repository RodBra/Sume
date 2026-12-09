package vulndb

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Vuln é um registro da base pesquisável de vulnerabilidades de tooling de IA.
type Vuln struct {
	CVE       string  `json:"cve,omitempty"`
	Title     string  `json:"title"`
	Product   string  `json:"product,omitempty"`
	Link      string  `json:"link"`
	Source    string  `json:"source"`
	Severity  string  `json:"severity,omitempty"` // critica | alta | media | baixa
	CVSS      float64 `json:"cvss,omitempty"`
	Ecosystem string  `json:"ecosystem,omitempty"`
	Package   string  `json:"package,omitempty"`
	OWASP     string  `json:"owasp,omitempty"` // "LLM06 Excessive Agency"
	Infra     string  `json:"infra,omitempty"` // "RCE", "Auth bypass", ...
	KEV       bool    `json:"kev,omitempty"`   // explorado ativamente (CISA KEV)
	Date      string  `json:"date"`
	Desc      string  `json:"desc,omitempty"`
}

var (
	reCVE     = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	reSev     = regexp.MustCompile(`(?i)severidade\s+(crítica|critica|alta|média|media|baixa)`)
	reCVSS    = regexp.MustCompile(`(?i)CVSS[:\s]+(\d+(?:\.\d+)?)`)
	reEcoPkg  = regexp.MustCompile(`·\s*([A-Za-z][A-Za-z.+-]*)/([^\s·.,]+)`)
	reKevTail = regexp.MustCompile(`(?i)\s*(prazo federal|ransomware)\s*:.*$`)
	// prefixo estruturado: "Severidade <sev> [(CVSS x.y)] [· CWE-n | · CVE-… | · Eco/pkg]. "
	// cuidado com o ponto interno de "(CVSS 8.8)": por isso o CVSS é casado explicitamente.
	reSevPrefix = regexp.MustCompile(`(?i)^severidade\s+\S+(?:\s*\(CVSS\s*[\d.]+\))?(?:\s*·[^.]*)*\.\s*`)
	// NVD sem nota: "Ainda sem nota CVSS · CWE-918. " ; e o prefixo "Description " do dump da NVD.
	reNoScore  = regexp.MustCompile(`(?i)^ainda sem nota[^.]*\.\s*`)
	reDescWord = regexp.MustCompile(`(?i)^description[:\s]+`)
	reVerToken = regexp.MustCompile(`\d`)
	// prefixo de thread de lista de discussão (oss-security/Full Disclosure): "Re:", "Fwd:",
	// "Re: Re:" etc. São respostas, não o aviso primário — tiramos o prefixo p/ o título ficar
	// limpo e o item deduplicar com o original (mantendo o CVE que a thread carrega).
	reMailPrefix = regexp.MustCompile(`(?i)^\s*(?:(?:re|fwd|fw)\s*:\s*)+`)
)

// sevRank ordena por gravidade (maior primeiro).
func sevRank(s string) int {
	switch s {
	case "critica":
		return 4
	case "alta":
		return 3
	case "media":
		return 2
	case "baixa":
		return 1
	}
	return 0
}

func normSeverity(s string) string {
	switch strings.ToLower(s) {
	case "crítica", "critica":
		return "critica"
	case "alta":
		return "alta"
	case "média", "media":
		return "media"
	case "baixa":
		return "baixa"
	}
	return ""
}

// shortSource reduz o rótulo da fonte a uma chave curta e estável.
func shortSource(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "nvd"):
		return "NVD"
	case strings.Contains(l, "kev"):
		return "CISA KEV"
	case strings.Contains(l, "osv"), strings.Contains(l, "github advisory"):
		return "GitHub/OSV"
	case strings.Contains(l, "zero day"), strings.Contains(l, "zdi"):
		return "ZDI"
	case strings.Contains(l, "oss-security"):
		return "oss-security"
	case strings.Contains(l, "full disclosure"):
		return "Full Disclosure"
	case strings.Contains(l, "tenable"):
		return "Tenable"
	case strings.Contains(l, "hacker news"):
		return "The Hacker News"
	}
	return strings.TrimSpace(s)
}

// tagOWASP / tagInfra extraem as classificações das tags.
func tagsSplit(tags []string) (owasp, infra string) {
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if strings.HasPrefix(t, "LLM") && owasp == "" {
			owasp = t
		} else if strings.HasPrefix(t, "Infra:") && infra == "" {
			infra = strings.TrimSpace(strings.TrimPrefix(t, "Infra:"))
		}
	}
	return
}

// primeiras palavras que denunciam uma frase-descrição de CWE (não um nome de produto).
var productReject = map[string]bool{
	"a": true, "an": true, "the": true, "this": true, "that": true, "due": true, "when": true,
	"if": true, "it": true, "there": true, "improper": true, "incorrect": true, "insufficient": true,
	"missing": true, "unrestricted": true, "uncontrolled": true, "use": true, "cross-site": true,
	"server-side": true, "os": true, "sql": true, "path": true, "command": true, "arbitrary": true,
	"remote": true, "multiple": true, "several": true, "incomplete": true, "description": true,
}
var productStop = map[string]bool{"contains": true, "allows": true, "is": true, "has": true,
	"could": true, "was": true, "in": true, "and": true, "versions": true, "version": true,
	"through": true, "before": true}
var reInProduct = regexp.MustCompile(`(?i)\bin ([A-Z][\w.+-]*(?:\s[A-Z][\w.+-]*){0,2})`)

func firstWordLower(s string) string {
	for _, f := range strings.Fields(s) {
		return strings.ToLower(f)
	}
	return ""
}

// productFrom deriva um nome de produto best-effort; prefere o pacote (OSV),
// depois o prefixo antes de ":", depois palavras capitalizadas iniciais do título
// (estilo NVD), e por fim "… in <Produto>". Retorna "" quando não dá pra confiar
// (ex.: título que é uma frase de descrição) — aí o site mostra o título inteiro.
func productFrom(title, pkg string) string {
	if pkg != "" {
		return pkg
	}
	t := strings.TrimSpace(reCVE.ReplaceAllString(title, ""))
	t = strings.TrimLeft(t, " —-:–()")
	// estilo OSV/KEV: produto antes de ":"
	if i := strings.Index(t, ":"); i > 0 && i <= 48 {
		p := strings.TrimSpace(t[:i])
		if p != "" && !productReject[firstWordLower(p)] && !strings.Contains(strings.ToLower(p), "vulnerab") {
			return p
		}
	}
	// estilo NVD: palavras capitalizadas iniciais, se a 1ª não for artigo/termo de CWE
	fields := strings.Fields(t)
	if len(fields) > 0 && fields[0][0] >= 'A' && fields[0][0] <= 'Z' && !productReject[strings.ToLower(fields[0])] {
		var words []string
		for _, w := range fields {
			if reVerToken.MatchString(w) || productStop[strings.ToLower(w)] {
				break
			}
			words = append(words, w)
			if len(words) >= 4 {
				break
			}
		}
		if len(words) > 0 {
			return strings.Join(words, " ")
		}
	}
	// fallback: "… in <Produto>" (só com inicial maiúscula)
	if m := reInProduct.FindStringSubmatch(t); m != nil {
		cand := strings.TrimSpace(m[1])
		if !productReject[firstWordLower(cand)] {
			return cand
		}
	}
	return ""
}

// cleanDesc remove os prefixos estruturados ("Severidade … .", "Ainda sem nota … .",
// "Description "), e o rodapé do KEV ("Prazo federal / Ransomware").
func cleanDesc(summary string) string {
	d := strings.TrimSpace(summary)
	d = reSevPrefix.ReplaceAllString(d, "")
	d = reNoScore.ReplaceAllString(d, "")
	d = reKevTail.ReplaceAllString(d, "")
	d = reDescWord.ReplaceAllString(d, "")
	return strings.TrimSpace(d)
}

// parseVuln converte um Item num Vuln (ou zero-value se não parecer vulnerabilidade).
func parseVuln(it Item) (Vuln, bool) {
	isVuln := it.Group == "advisory" || it.Group == "kev" ||
		reCVE.MatchString(it.Title) || reCVE.MatchString(it.Link)
	if !isVuln {
		return Vuln{}, false
	}
	title := reDescWord.ReplaceAllString(strings.TrimSpace(it.Title), "")
	title = strings.TrimSpace(reMailPrefix.ReplaceAllString(title, ""))
	v := Vuln{Title: title, Link: it.Link, Date: it.Date, Source: shortSource(it.Source)}
	if m := reCVE.FindString(it.Title); m != "" {
		v.CVE = m
	} else if m := reCVE.FindString(it.Link); m != "" {
		v.CVE = m
	} else if m := reCVE.FindString(it.Summary); m != "" {
		v.CVE = m
	}
	if m := reSev.FindStringSubmatch(it.Summary); m != nil {
		v.Severity = normSeverity(m[1])
	}
	if m := reCVSS.FindStringSubmatch(it.Summary); m != nil {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil {
			v.CVSS = f
		}
	}
	if m := reEcoPkg.FindStringSubmatch(it.Summary); m != nil {
		v.Ecosystem = m[1]
		v.Package = m[2]
	}
	v.OWASP, v.Infra = tagsSplit(it.Tags)
	v.KEV = it.Group == "kev" || v.Source == "CISA KEV"
	v.Product = productFrom(title, v.Package)
	v.Desc = cleanDesc(it.Summary)
	return v, true
}

// mergeInto combina um duplicado (mesmo CVE/link) no registro já existente.
func mergeInto(dst *Vuln, v Vuln) {
	if dst.Severity == "" {
		dst.Severity = v.Severity
	}
	if dst.CVSS == 0 {
		dst.CVSS = v.CVSS
	}
	if dst.Ecosystem == "" {
		dst.Ecosystem = v.Ecosystem
		dst.Package = v.Package
	}
	if dst.OWASP == "" {
		dst.OWASP = v.OWASP
	}
	if dst.Infra == "" {
		dst.Infra = v.Infra
	}
	if v.KEV {
		dst.KEV = true
	}
	// prefere a fonte estruturada (NVD/OSV) para exibição; KEV vira só o selo "explorado"
	if dst.Source == "CISA KEV" && v.Source != "CISA KEV" {
		dst.Source = v.Source
	}
	// descrição/produto mais informativos
	if len(v.Desc) > len(dst.Desc) {
		dst.Desc = v.Desc
	}
	if dst.Product == "" {
		dst.Product = v.Product
	}
	// data mais antiga (primeira aparição)
	if v.Date != "" && (dst.Date == "" || v.Date < dst.Date) {
		dst.Date = v.Date
	}
}

// Build agrega os itens do histórico numa lista deduplicada de vulnerabilidades,
// ordenada por data (desc) e depois severidade. Dedup por CVE (ou link, se sem CVE).
func Build(items []Item) []Vuln {
	order := []string{}
	byKey := map[string]*Vuln{}
	for _, it := range items {
		v, ok := parseVuln(it)
		if !ok {
			continue
		}
		key := v.CVE
		if key == "" {
			key = v.Link
		}
		if key == "" {
			key = v.Title
		}
		if cur, seen := byKey[key]; seen {
			mergeInto(cur, v)
			continue
		}
		cp := v
		byKey[key] = &cp
		order = append(order, key)
	}
	out := make([]Vuln, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date > out[j].Date // mais recente primeiro
		}
		return sevRank(out[i].Severity) > sevRank(out[j].Severity)
	})
	return out
}
