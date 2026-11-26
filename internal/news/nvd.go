package news

// nvd.go: CVEs recém-publicados na NVD (API 2.0) que citam tooling de IA. É a fonte mais "zero day" da
// newsletter: um CVE aparece na NVD minutos ou horas depois de o CNA (GitHub, VulnCheck, MITRE…) publicá-lo,
// muito antes de qualquer veículo escrever sobre ele. Uma chamada por execução (janela de lookbackDays dias,
// padrão 2), filtrada localmente por mustMatch — que aqui diferencia maiúsculas, para "Cursor", "Ray" e "AI"
// não casarem com "cursor" de SQL ou "x-ray"; use (?i:…) nos termos sem ambiguidade.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/fetch"
	"github.com/RodBra/Sume/internal/rx"
	"github.com/RodBra/Sume/internal/text"
)

const nvdAPI = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type nvdCVSS struct {
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // v2 traz a severidade fora do cvssData
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics map[string][]nvdCVSS `json:"metrics"`
	Weak    []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
}

type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

func (v nvdCVE) desc() string {
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(v.Descriptions) > 0 {
		return v.Descriptions[0].Value
	}
	return ""
}

// severity devolve a severidade e a nota da métrica mais nova disponível (CVSS 4.0 > 3.1 > 3.0 > 2).
func (v nvdCVE) severity() (string, float64) {
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		if m := v.Metrics[k]; len(m) > 0 {
			s := m[0].CvssData.BaseSeverity
			if s == "" {
				s = m[0].BaseSeverity
			}
			return strings.ToUpper(s), m[0].CvssData.BaseScore
		}
	}
	return "", 0
}

func (v nvdCVE) cwes() []string {
	seen := map[string]bool{}
	var out []string
	for _, w := range v.Weak {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
				seen[d.Value] = true
				out = append(out, d.Value)
			}
		}
	}
	return out
}

// --- Manchete editorial a partir da descrição crua do CVE --------------------------------------------
// A descrição da NVD costuma abrir com preâmbulo ("X has remediated an issue in Y affecting all versions
// from 18.10 before 19.4.11, …") e faixas de versão que, truncadas na capa, viram um despejo ilegível e
// cortado no meio da palavra — o pior "tell" de página feita por IA. nvdTitle extrai o produto e, quando
// o CWE é conhecido, compõe "Produto: <classe da falha> (CVE-…)"; senão cai na frase que descreve a falha,
// sem o preâmbulo de versão, cortada em limite de palavra. Determinística (sem LLM).

// cweShort: CWEs comuns em tooling de IA → nome curto da classe. Fonte da manchete "crisp" — é um dado
// estruturado do próprio CVE, então não depende de adivinhar a classe no texto corrido.
var cweShort = map[string]string{
	"CWE-20": "improper input validation", "CWE-22": "path traversal", "CWE-23": "path traversal",
	"CWE-74": "injection", "CWE-77": "command injection", "CWE-78": "OS command injection",
	"CWE-79": "cross-site scripting", "CWE-88": "argument injection", "CWE-89": "SQL injection",
	"CWE-90": "LDAP injection", "CWE-91": "XML injection", "CWE-94": "code injection", "CWE-95": "code injection",
	"CWE-116": "improper output encoding", "CWE-120": "buffer overflow", "CWE-125": "out-of-bounds read",
	"CWE-178": "case-sensitivity bypass", "CWE-190": "integer overflow", "CWE-191": "integer underflow",
	"CWE-200": "information exposure", "CWE-209": "error-message information exposure", "CWE-269": "improper privilege management",
	"CWE-276": "incorrect default permissions", "CWE-284": "improper access control", "CWE-285": "improper authorization",
	"CWE-287": "improper authentication", "CWE-290": "authentication bypass", "CWE-295": "improper certificate validation",
	"CWE-306": "missing authentication", "CWE-307": "improper restriction of authentication attempts",
	"CWE-312": "cleartext storage of sensitive data", "CWE-319": "cleartext transmission", "CWE-321": "hard-coded cryptographic key",
	"CWE-327": "broken cryptography", "CWE-331": "insufficient entropy", "CWE-345": "insufficient verification of authenticity",
	"CWE-346": "origin validation error", "CWE-352": "cross-site request forgery", "CWE-362": "race condition",
	"CWE-367": "time-of-check/time-of-use race", "CWE-384": "session fixation", "CWE-400": "uncontrolled resource consumption",
	"CWE-409": "data amplification", "CWE-416": "use-after-free", "CWE-425": "forced browsing", "CWE-426": "untrusted search path",
	"CWE-427": "uncontrolled search path", "CWE-434": "unrestricted file upload", "CWE-444": "HTTP request smuggling",
	"CWE-476": "null-pointer dereference", "CWE-502": "deserialization of untrusted data", "CWE-522": "insufficiently protected credentials",
	"CWE-532": "sensitive data in logs", "CWE-601": "open redirect", "CWE-611": "XML external entity (XXE)",
	"CWE-613": "insufficient session expiration", "CWE-639": "authorization bypass", "CWE-667": "improper locking",
	"CWE-732": "incorrect permission assignment", "CWE-770": "resource allocation without limits", "CWE-772": "missing resource release",
	"CWE-787": "out-of-bounds write", "CWE-798": "hard-coded credentials", "CWE-824": "uninitialized pointer access",
	"CWE-862": "missing authorization", "CWE-863": "incorrect authorization", "CWE-915": "mass assignment",
	"CWE-916": "weak password hashing", "CWE-918": "server-side request forgery", "CWE-1021": "clickjacking",
	"CWE-1236": "formula/CSV injection", "CWE-1321": "prototype pollution", "CWE-1333": "regex denial of service (ReDoS)",
}

// productIntro: frase que só apresenta o produto ("Flowise is an open source…"), comum nos CVEs do GitHub.
var productIntro = regexp.MustCompile(`^[^.]{2,80}\b(is|are) (an?|the)\b`)

var versionLead = regexp.MustCompile(`^(?i)(prior to|before|from|in|starting (in|with)|versions?)\b[^,]{0,80},\s*`)

// productRes: padrões que capturam o nome do produto no ÚLTIMO grupo. Alta precisão: cada tokenização
// do produto só avança em palavras capitalizadas (para em "affecting"/"before"/"that"/vírgula etc.).
var productRes = []*regexp.Regexp{
	// "<X> has/have/had remediated/fixed/… an issue in <Produto> affecting …" (só as palavras-chave são
	// insensíveis a caixa; o grupo do produto continua exigindo inicial maiúscula para não engolir "affecting all")
	regexp.MustCompile(`^.{2,60}?\b(?i:has|have|had)\b.{0,48}?\b(?i:in)\s+([A-Z][\w.&/+-]*(?:\s+[A-Z0-9][\w.&/+-]*){0,3})`),
	// "In <Produto>, …"
	regexp.MustCompile(`^In\s+([A-Z][\w.&/+-]*(?:\s+[A-Z0-9][\w.&/+-]*){0,3}),`),
	// "<Produto> is an/are a …"
	regexp.MustCompile(`^([A-Z][\w.&/+-]*(?:\s+[\w.&/+-]+){0,3}?)\s+(?:is|are)\s+(?:an?|the)\b`),
	// "<Produto> before/prior to/versions/vN / allows / contains / could / fails / mishandles …"
	regexp.MustCompile(`^([A-Z][\w.&/+-]*(?:\s+[A-Z0-9][\w.&/+-]*){0,3})\s+(?:before|prior to|version|versions|v?\d|allows?|could|can|contains?|exposes?|fails?|mishandles?|improperly|incorrectly|does not|doesn't|is missing|lacks)\b`),
	// "<Produto> through/from X.Y …" — produto colado a uma faixa de versão (o verbo vem depois dela)
	regexp.MustCompile(`^([A-Z][\w.&/+-]*(?:\s+[A-Z0-9][\w.&/+-]*){0,2})\s+(?:through|from|before|prior to|versions?|v\d)\b`),
	// produto de nome minúsculo (vLLM, agentic-radar, supergateway) seguido de versão/verbo — alto risco de
	// pegar palavra comum, então só com o verbo/versão logo após e a lista de parada (badProduct) por cima.
	regexp.MustCompile(`^([a-z][\w.]*(?:[-/][\w.]+)*)\s+(?:before|prior to|from|through|version|versions|v?\d|allows?|contains?|lacks|fails?|exposes?)\b`),
}

var productStop = map[string]bool{"the": true, "a": true, "an": true, "this": true, "that": true,
	"it": true, "they": true, "there": true, "we": true, "issue": true, "when": true, "if": true, "due": true,
	"all": true, "both": true, "some": true, "any": true, "multiple": true, "several": true, "versions": true}

func badProduct(p string) bool {
	if p == "" {
		return true
	}
	return productStop[strings.ToLower(strings.Fields(p)[0])]
}

// nvdProduct tenta extrair o nome do produto afetado; "" quando não há confiança.
func nvdProduct(s string) string {
	for _, re := range productRes {
		if m := re.FindStringSubmatch(s); m != nil {
			p := strings.TrimSpace(m[len(m)-1])
			p = strings.TrimSpace(strings.TrimSuffix(p, "affecting"))
			p = strings.TrimRight(p, ",")
			if n := len([]rune(p)); n >= 2 && n <= 40 && !badProduct(p) {
				return p
			}
		}
	}
	return ""
}

// vulnPhrase pega a classe quando a descrição diz "a/an/the <classe> vulnerability" (comum nos GHSA do
// GitHub) e não há CWE mapeado — ex.: "contains a server-side request forgery vulnerability that allows…".
var vulnPhrase = regexp.MustCompile(`(?i)\b(?:a|an|the)\s+([A-Za-z][A-Za-z0-9 /&+-]{3,44}?)\s+vulnerabilit(?:y|ies)\b`)

func firstCWEName(cwes []string) string {
	for _, c := range cwes {
		if n := cweShort[strings.ToUpper(strings.TrimSpace(c))]; n != "" {
			return n
		}
	}
	return ""
}

// clampWords corta em até n runas, recuando até o último espaço (nunca no meio da palavra) e sinaliza com "…".
func clampWords(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	cut := string(r[:n])
	if i := strings.LastIndex(cut, " "); i > n/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,.;:–-") + "…"
}

func upper1(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	return strings.ToUpper(string(r[0])) + string(r[1:])
}

// sentenceBody: a frase que descreve a falha — pula a apresentação do produto e o "Prior to X," inicial.
// Só recapitaliza a inicial quando REMOVEU um prefixo; senão preserva a caixa original (nomes como
// "llama.cpp", "k8s-mcp-server" e "vLLM" começam minúsculos de propósito).
func sentenceBody(clean string) string {
	sents := strings.Split(clean, ". ")
	s := sents[0]
	stripped := false
	if len(sents) > 1 && productIntro.MatchString(sents[0]) {
		s = sents[1]
		stripped = true
	}
	if v := versionLead.ReplaceAllString(s, ""); v != s {
		s, stripped = v, true
	}
	s = strings.TrimSpace(s)
	if stripped {
		s = upper1(s)
	}
	return s
}

// nvdTitle monta a manchete a partir do id, da descrição e dos CWEs do CVE.
func nvdTitle(id, desc string, cwes []string) string {
	clean := text.Clean(desc, 1500)
	product := nvdProduct(clean)
	if product != "" {
		if cls := firstCWEName(cwes); cls != "" { // caminho "crisp": produto + classe do CWE
			return clampWords(product+": "+cls, 110) + " (" + id + ")"
		}
		if m := vulnPhrase.FindStringSubmatch(clean); m != nil { // "...a <classe> vulnerability..."
			if cls := strings.TrimSpace(m[1]); len([]rune(cls)) >= 4 && !strings.EqualFold(cls, product) {
				return clampWords(product+": "+cls, 110) + " (" + id + ")"
			}
		}
	}
	body := sentenceBody(clean)
	if product != "" && body != "" && !strings.Contains(strings.ToLower(body), strings.ToLower(product)) {
		body = product + ": " + body
	}
	if body == "" {
		body = clean
	}
	return clampWords(body, 120) + " (" + id + ")"
}

func (c *Collector) nvdSource(ctx context.Context, src config.Source) ([]Candidate, error) {
	if src.MustMatch == "" {
		return nil, fmt.Errorf("fonte nvd precisa de mustMatch")
	}
	must, err := rx.Compile(src.MustMatch, false)
	if err != nil {
		return nil, err
	}
	var excl *rx.Regex
	if src.ExcludeMatch != "" {
		if excl, err = rx.Compile(src.ExcludeMatch, true); err != nil {
			return nil, err
		}
	}
	days := src.LookbackDays
	if days <= 0 {
		days = 2
	}
	base := src.URL
	if base == "" {
		base = nvdAPI
	}
	end := c.Now.UTC()
	start := end.AddDate(0, 0, -days)
	const layout = "2006-01-02T15:04:05.000Z"
	var cves []nvdCVE
	for idx, pages := 0, 0; pages < 5; pages++ { // teto: 5 × 2.000 CVEs
		q := url.Values{}
		q.Set("pubStartDate", start.Format(layout))
		q.Set("pubEndDate", end.Format(layout))
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", fmt.Sprint(idx))
		resp, err := fetch.Get(ctx, base+"?"+q.Encode(), 0)
		if err != nil {
			return nil, err
		}
		var p nvdPage
		if err := json.Unmarshal(resp.Body, &p); err != nil {
			return nil, err
		}
		for _, v := range p.Vulnerabilities {
			cves = append(cves, v.CVE)
		}
		idx += len(p.Vulnerabilities)
		if len(p.Vulnerabilities) == 0 || idx >= p.TotalResults {
			break
		}
		select { // a API sem chave aceita 5 chamadas a cada 30 s
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(6 * time.Second):
		}
	}
	var out []Candidate
	for _, v := range cves {
		d := v.desc()
		if v.VulnStatus == "Rejected" || strings.HasPrefix(d, "** REJECT") || !must.IsMatch(d) || (excl != nil && excl.IsMatch(d)) {
			continue
		}
		pub, ok := text.ParseDate(v.Published)
		if !ok {
			continue
		}
		if c.Seen("cve:" + strings.ToLower(v.ID)) {
			continue
		}
		var meta []string
		sev, score := v.severity()
		if s := sevPT[sev]; s != "" {
			meta = append(meta, fmt.Sprintf("Severidade %s (CVSS %.1f)", s, score))
		} else {
			meta = append(meta, "Ainda sem nota CVSS")
		}
		if w := v.cwes(); len(w) > 0 {
			meta = append(meta, strings.Join(w, ", "))
		}
		out = append(out, Candidate{Key: "cve:" + v.ID, Group: src.Group, Source: src.Name, Title: nvdTitle(v.ID, d, v.cwes()),
			Link: "https://nvd.nist.gov/vuln/detail/" + v.ID, Date: pub,
			Summary: strings.Join(meta, " · ") + ". " + d, Tags: c.Tags(d)})
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Date.After(out[b].Date) })
	if src.Max > 0 && len(out) > src.Max {
		out = out[:src.Max]
	}
	return out, nil
}
