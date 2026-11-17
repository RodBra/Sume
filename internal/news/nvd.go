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

// productIntro: frase que só apresenta o produto ("Flowise is an open source…"), comum nos CVEs do GitHub.
var productIntro = regexp.MustCompile(`^[^.]{2,80}\b(is|are) (an?|the)\b`)

// nvdTitle: "<produto>: <frase que descreve a falha>", curto o bastante para a capa. Pula a frase de
// apresentação do produto e o "Prior to 1.2.3," / "From 1.0 until 2.0," que costuma abrir a frase seguinte.
func nvdTitle(id, desc string) string {
	sents := strings.Split(text.Clean(desc, 1500), ". ")
	product := ""
	s := sents[0]
	if len(sents) > 1 && productIntro.MatchString(sents[0]) {
		if m := productIntro.FindStringIndex(sents[0]); m != nil {
			product = strings.TrimSpace(introTail.ReplaceAllString(sents[0][:m[1]], ""))
		}
		s = sents[1]
		s = versionLead.ReplaceAllString(s, "")
		if s != "" {
			s = strings.ToUpper(s[:1]) + s[1:]
		}
	}
	if product != "" && len(product) <= 40 && !strings.Contains(strings.ToLower(s), strings.ToLower(product)) {
		s = product + ": " + s
	}
	return text.Clean(s, 140) + " (" + id + ")"
}

var (
	introTail   = regexp.MustCompile(`\s+(is|are)\s+(an?|the)$`)
	versionLead = regexp.MustCompile(`^(?i)(prior to|before|from|in|starting (in|with)|versions?)\b[^,]{0,80},\s*`)
)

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
		out = append(out, Candidate{Key: "cve:" + v.ID, Group: src.Group, Source: src.Name, Title: nvdTitle(v.ID, d),
			Link: "https://nvd.nist.gov/vuln/detail/" + v.ID, Date: pub,
			Summary: strings.Join(meta, " · ") + ". " + d, Tags: c.Tags(d)})
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Date.After(out[b].Date) })
	if src.Max > 0 && len(out) > src.Max {
		out = out[:src.Max]
	}
	return out, nil
}
