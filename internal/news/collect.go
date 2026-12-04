// Package news é o coletor da newsletter. Port de pilar1-intel/Collect-Intel.ps1, tag ps-final.
//
// collect.go: busca as fontes (feeds RSS/Atom, arXiv, CISA KEV, avisos OSV, CVEs da NVD) EM PARALELO, filtra por
// palavras-chave de IA e marca as tags OWASP. O resultado sai na ordem das fontes no sources.json,
// igual ao PowerShell, para a deduplicação e o digest serem determinísticos.
package news

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/feed"
	"github.com/RodBra/Sume/internal/fetch"
	"github.com/RodBra/Sume/internal/rx"
	"github.com/RodBra/Sume/internal/text"
)

// Candidate é uma notícia coletada, antes da deduplicação.
type Candidate struct {
	Key       string // chave de dedup ("url:…", "kev:CVE-…", "osv:GHSA-…")
	ExtraKeys []string
	Group     string
	Source    string
	Title     string
	Link      string
	Date      time.Time
	Summary   string // cru; limpar com text.Clean ao gravar
	Tags      []string
	Image     string
}

// Result é a coleta de todas as fontes.
type Result struct {
	Items     []Candidate
	Stats     []Stat   // por fonte, na ordem do config
	Failures  []string // "fonte: erro"
	Attempted int      // fontes habilitadas que tentaram coletar (exclui as desativadas)
	Failed    int      // fontes que não responderam (erro de rede ou, p/ OSV, todos os pacotes sem resposta)
}

// NetworkAlert devolve um aviso em CAIXA ALTA quando uma fração alta das fontes falhou — o sinal típico de
// queda de DNS/rede — para o run não confundir "nenhum feed respondeu" com "dia quieto" (o run sai 0x0 nos
// dois casos). Devolve "" quando está tudo normal (nenhuma falha ou poucas, só fontes esporádicas).
func NetworkAlert(attempted, failed int) string {
	if attempted == 0 || failed == 0 {
		return ""
	}
	if failed*100 >= attempted*60 { // ≥60% das fontes caíram = provável rede, não cadência
		return fmt.Sprintf("⚠ ALERTA DE REDE: %d de %d fontes falharam — provável queda de DNS/rede (não é um dia quieto)", failed, attempted)
	}
	return ""
}

// Stat é a linha "fonte — resultado" mostrada na aba Fontes.
type Stat struct{ Name, Value string }

// Collector guarda as regras compiladas.
type Collector struct {
	cfg      *config.Sources
	keywords *rx.Regex
	kev      *rx.Regex
	exclude  *rx.Regex
	tags     []tagRule
	Now      time.Time
	Lookback int // dias
	// Seen informa se uma chave já foi vista (usado pela fonte OSV para não remontar lotes antigos).
	Seen func(key string) bool
}

type tagRule struct {
	name string
	re   *rx.Regex
}

// wordRegex equivale a New-WordRegex: \b(?:(?:a)|(?:b)…)\b, sem distinção de maiúsculas.
func wordRegex(words []string) (*rx.Regex, error) {
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = "(?:" + w + ")"
	}
	return rx.Compile(`\b(?:`+strings.Join(parts, "|")+`)\b`, true)
}

// New compila as regras do sources.json.
func New(cfg *config.Sources, now time.Time, lookbackDays int) (*Collector, error) {
	c := &Collector{cfg: cfg, Now: now.UTC(), Lookback: lookbackDays, Seen: func(string) bool { return false }}
	var err error
	if c.keywords, err = wordRegex(cfg.Keywords); err != nil {
		return nil, err
	}
	if c.kev, err = wordRegex(cfg.KevKeywords); err != nil {
		return nil, err
	}
	if c.exclude, err = rx.Compile(cfg.ExcludeTitle, true); err != nil {
		return nil, err
	}
	for _, kv := range cfg.Tags {
		re, err := rx.Compile(kv.Value, true)
		if err != nil {
			return nil, err
		}
		c.tags = append(c.tags, tagRule{kv.Key, re})
	}
	return c, nil
}

// Tags devolve as categorias (OWASP LLM / classes de bug) que casam, na ordem do config.
func (c *Collector) Tags(s string) []string {
	out := []string{}
	for _, t := range c.tags {
		if t.re.IsMatch(s) {
			out = append(out, t.name)
		}
	}
	return out
}

func (c *Collector) cutoff() time.Time { return c.Now.AddDate(0, 0, -c.Lookback) }

// Collect busca todas as fontes habilitadas em paralelo.
func (c *Collector) Collect(ctx context.Context) *Result {
	type out struct {
		items []Candidate
		stat  string
		fail  string
	}
	outs := make([]out, len(c.cfg.Sources))
	var wg sync.WaitGroup
	for i, src := range c.cfg.Sources {
		if src.Disabled() {
			outs[i].stat = "desativada"
			continue
		}
		wg.Add(1)
		go func(i int, src config.Source) {
			defer wg.Done()
			var items []Candidate
			var err error
			var warn string
			switch src.Type {
			case "kev":
				items, err = c.kevSource(ctx, src)
			case "arxiv":
				items, err = c.arxivSource(ctx, src)
			case "osv":
				items, warn = c.osvSource(ctx, src)
			case "nvd":
				items, err = c.nvdSource(ctx, src)
			default:
				items, err = c.feedSource(ctx, src)
			}
			if err != nil {
				outs[i] = out{stat: "falhou", fail: src.Name + ": " + err.Error()}
				return
			}
			outs[i] = out{items: items, stat: fmt.Sprint(len(items)), fail: warn}
		}(i, src)
	}
	wg.Wait()
	r := &Result{}
	for i, src := range c.cfg.Sources {
		r.Items = append(r.Items, outs[i].items...)
		r.Stats = append(r.Stats, Stat{src.Name, outs[i].stat})
		if outs[i].fail != "" {
			r.Failures = append(r.Failures, outs[i].fail)
		}
		if src.Disabled() {
			continue
		}
		r.Attempted++
		// "falhou" = erro duro (feed/arXiv/KEV/NVD). OSV não falha duro: devolve aviso + 0 itens quando
		// todos os pacotes caem — nesse caso (aviso presente e nada coletado) também conta como falha de rede.
		if outs[i].stat == "falhou" || (src.Type == "osv" && outs[i].fail != "" && len(outs[i].items) == 0) {
			r.Failed++
		}
	}
	return r
}

// ---------------------------------------------------------------- feeds RSS/Atom
func (c *Collector) feedSource(ctx context.Context, src config.Source) ([]Candidate, error) {
	resp, err := fetch.Get(ctx, src.URL, 0)
	if err != nil {
		return nil, err
	}
	items, err := feed.Parse(resp.Body)
	if err != nil {
		return nil, err
	}
	var must *rx.Regex
	if src.MustMatch != "" {
		if must, err = rx.Compile(src.MustMatch, true); err != nil {
			return nil, err
		}
	}
	var excl *rx.Regex
	if src.ExcludeMatch != "" {
		if excl, err = rx.Compile(src.ExcludeMatch, true); err != nil {
			return nil, err
		}
	}
	var out []Candidate
	for _, it := range items {
		if it.HasDate && it.Date.Before(c.cutoff()) {
			continue
		}
		txt := it.Title + " " + text.Clean(it.Summary, 2000)
		if c.exclude.IsMatch(it.Title) { // resumos semanais, webinars, patrocinados
			continue
		}
		if src.Filter && !c.keywords.IsMatch(txt) {
			continue
		}
		if must != nil && !must.IsMatch(txt) {
			continue
		}
		if excl != nil && excl.IsMatch(txt) {
			continue
		}
		out = append(out, Candidate{Key: "url:" + it.Link, Group: src.Group, Source: src.Name, Title: it.Title, Link: it.Link,
			Date: it.Date, Summary: it.Summary, Tags: c.Tags(txt), Image: it.Image})
	}
	return out, nil
}

// ---------------------------------------------------------------- arXiv
var (
	wsRe      = regexp.MustCompile(`\s+`)
	arxivVer  = regexp.MustCompile(`v\d+$`)
	headingRe = regexp.MustCompile(`(?m)^\s*#{1,6}[^\r\n]*`)
)

func (c *Collector) arxivSource(ctx context.Context, src config.Source) ([]Candidate, error) {
	u := fmt.Sprintf("https://export.arxiv.org/api/query?search_query=%s&sortBy=submittedDate&sortOrder=descending&max_results=%d",
		escapeData(src.Query), src.Max)
	resp, err := fetch.Get(ctx, u, 0)
	if err != nil {
		return nil, err
	}
	items, err := feed.Parse(resp.Body)
	if err != nil {
		return nil, err
	}
	var out []Candidate
	for _, it := range items {
		if it.HasDate && it.Date.Before(c.cutoff()) {
			continue
		}
		byline := strings.Join(it.Authors, ", ")
		if len(it.Authors) > 3 {
			byline = strings.Join(it.Authors[:3], ", ") + " et al."
		}
		sum := it.Summary
		if byline != "" {
			sum = "[" + byline + "] " + sum
		}
		out = append(out, Candidate{Key: "url:" + arxivVer.ReplaceAllString(it.Link, ""), Group: "research", Source: src.Name,
			Title: wsRe.ReplaceAllString(it.Title, " "), Link: it.Link, Date: it.Date, Summary: sum,
			Tags: c.Tags(it.Title + " " + it.Summary)})
	}
	return out, nil
}

// escapeData equivale a [Uri]::EscapeDataString (espaço vira %20, não "+").
func escapeData(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// ---------------------------------------------------------------- CISA KEV
func (c *Collector) kevSource(ctx context.Context, src config.Source) ([]Candidate, error) {
	resp, err := fetch.Get(ctx, src.URL, 0)
	if err != nil {
		return nil, err
	}
	var kev struct {
		Vulnerabilities []struct {
			CveID, VendorProject, Product, VulnerabilityName, ShortDescription, DateAdded, DueDate string
			KnownRansomwareCampaignUse                                                             string
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(resp.Body, &kev); err != nil {
		return nil, err
	}
	cut := c.cutoff().Truncate(24 * time.Hour)
	var out []Candidate
	for _, v := range kev.Vulnerabilities {
		added, err := time.Parse("2006-01-02", v.DateAdded)
		if err != nil || added.Before(cut) {
			continue
		}
		hay := v.VendorProject + " " + v.Product + " " + v.VulnerabilityName + " " + v.ShortDescription
		if !c.kev.IsMatch(hay) {
			continue
		}
		out = append(out, Candidate{Key: "kev:" + v.CveID, ExtraKeys: []string{"cve:" + v.CveID}, Group: "kev", Source: src.Name,
			Title:   fmt.Sprintf("%s — %s %s: %s", v.CveID, v.VendorProject, v.Product, v.VulnerabilityName),
			Link:    "https://nvd.nist.gov/vuln/detail/" + v.CveID,
			Date:    added,
			Summary: fmt.Sprintf("%s Prazo federal: %s. Ransomware: %s.", v.ShortDescription, v.DueDate, v.KnownRansomwareCampaignUse),
			Tags:    c.Tags(hay)})
	}
	return out, nil
}

// ---------------------------------------------------------------- avisos OSV (GHSA etc.)
var (
	sevPT   = map[string]string{"CRITICAL": "crítica", "HIGH": "alta", "MODERATE": "média", "MEDIUM": "média", "LOW": "baixa"}
	sevRank = map[string]int{"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
)

type osvVuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	DB        struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

type osvInfo struct {
	v    osvVuln
	sev  string
	rank int
	date time.Time
	cves []string
	text string
}

// cleanAdvisory tira os títulos Markdown do GHSA ("### Summary") antes de limpar.
func cleanAdvisory(s string) string { return text.Clean(headingRe.ReplaceAllString(s, " "), 1500) }

// osvSource consulta os pacotes de IA na OSV.dev. Pacote com mais de collapseOver avisos novos vira UMA
// notícia (lote), para não inundar a capa. Devolve também um aviso se algum pacote não respondeu.
func (c *Collector) osvSource(ctx context.Context, src config.Source) ([]Candidate, string) {
	cut := c.cutoff()
	if src.LookbackDays > 0 {
		cut = c.Now.AddDate(0, 0, -src.LookbackDays)
	}
	collapse := src.CollapseOver
	if collapse == 0 {
		collapse = 3
	}
	var out []Candidate
	failed := 0
	for _, pk := range src.Packages {
		body, _ := json.Marshal(map[string]any{"package": map[string]string{"name": pk.Name, "ecosystem": pk.Ecosystem}})
		resp, err := fetch.PostJSON(ctx, "https://api.osv.dev/v1/query", body, 0)
		if err != nil {
			failed++
			continue
		}
		var q struct {
			Vulns []osvVuln `json:"vulns"`
		}
		if json.Unmarshal(resp.Body, &q) != nil {
			failed++
			continue
		}
		var info []osvInfo
		for _, v := range q.Vulns {
			d, ok := text.ParseDate(v.Published)
			if !ok || v.Withdrawn != "" || d.Before(cut) || c.Seen(strings.ToLower("osv:"+v.ID)) || c.seenCVE(v.Aliases) {
				continue
			}
			sev := strings.ToUpper(v.DB.Severity)
			x := osvInfo{v: v, sev: sev, rank: sevRank[sev], date: d, text: v.Summary + " " + cleanAdvisory(v.Details)}
			for _, a := range v.Aliases {
				if strings.HasPrefix(a, "CVE-") {
					x.cves = append(x.cves, a)
				}
			}
			info = append(info, x)
		}
		if len(info) == 0 {
			continue
		}
		short := pk.Label
		if short == "" {
			short = pk.Name
		}
		bare := pk.Name[strings.LastIndex(pk.Name, "/")+1:]
		if len(info) > collapse {
			sort.SliceStable(info, func(a, b int) bool {
				if info[a].rank != info[b].rank {
					return info[a].rank > info[b].rank
				}
				return info[a].date.After(info[b].date)
			})
			count := map[string]int{}
			var order []string
			for _, x := range info {
				if count[x.sev] == 0 {
					order = append(order, x.sev)
				}
				count[x.sev]++
			}
			sort.SliceStable(order, func(a, b int) bool { return sevRank[order[a]] > sevRank[order[b]] })
			var bySev, examples, ids, extra, texts []string
			for _, s := range order {
				label := sevPT[s]
				if label == "" {
					label = "sem severidade"
				}
				bySev = append(bySev, fmt.Sprintf("%d %s", count[s], label))
			}
			latest := info[0].date
			for i, x := range info {
				if i < 3 {
					examples = append(examples, x.v.ID+": "+text.Clean(x.v.Summary, 90))
				}
				ids = append(ids, x.v.ID)
				extra = append(extra, "osv:"+x.v.ID)
				for _, cv := range x.cves {
					extra = append(extra, "cve:"+cv)
				}
				texts = append(texts, x.text)
				if x.date.After(latest) {
					latest = x.date
				}
			}
			sort.Strings(ids)
			out = append(out, Candidate{
				Key:       "osv-batch:" + pk.Ecosystem + ":" + pk.Name + ":" + strings.Join(ids, ","),
				ExtraKeys: extra, Group: src.Group, Source: "GitHub Advisory / OSV",
				Title:   fmt.Sprintf("%s: %d novos avisos de segurança", short, len(info)),
				Link:    "https://osv.dev/list?q=" + escapeData(pk.Name) + "&ecosystem=" + escapeData(pk.Ecosystem),
				Date:    latest,
				Summary: fmt.Sprintf("%s/%s — %s. Mais graves: %s", pk.Ecosystem, pk.Name, strings.Join(bySev, ", "), strings.Join(examples, " · ")),
				Tags:    c.Tags(strings.Join(texts, " ")),
			})
		} else {
			for _, x := range info {
				title := x.v.Summary
				if title == "" {
					title = x.v.ID
				}
				// prefixa o nome do pacote só se o título do aviso não trouxer o produto ("Produto: problema")
				low := strings.ToLower(title)
				hasProduct := productPrefix.MatchString(title) || strings.Contains(low, strings.ToLower(short)) || strings.Contains(low, strings.ToLower(bare))
				if !hasProduct {
					title = short + ": " + title
				}
				var meta []string
				if s := sevPT[x.sev]; s != "" {
					meta = append(meta, "Severidade "+s)
				}
				if len(x.cves) > 0 {
					meta = append(meta, strings.Join(x.cves, ", "))
				}
				meta = append(meta, pk.Ecosystem+"/"+pk.Name)
				var cveKeys []string
				for _, cv := range x.cves {
					cveKeys = append(cveKeys, "cve:"+cv)
				}
				out = append(out, Candidate{Key: "osv:" + x.v.ID, ExtraKeys: cveKeys, Group: src.Group, Source: "GitHub Advisory / OSV", Title: title,
					Link: "https://osv.dev/vulnerability/" + x.v.ID, Date: x.date,
					Summary: strings.Join(meta, " · ") + ". " + text.Clean(cleanAdvisory(x.v.Details), 320),
					Tags:    c.Tags(x.text)})
			}
		}
		select {
		case <-ctx.Done():
			return out, "interrompido"
		case <-time.After(150 * time.Millisecond): // cortesia com a API pública
		}
	}
	if failed > 0 {
		return out, fmt.Sprintf("%s: %d pacote(s) sem resposta", src.Name, failed)
	}
	return out, ""
}

var productPrefix = regexp.MustCompile(`^[^:]{2,60}:\s`)

// seenCVE: o mesmo CVE já saiu por outra fonte (NVD, KEV ou outro aviso OSV).
func (c *Collector) seenCVE(aliases []string) bool {
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") && c.Seen("cve:"+strings.ToLower(a)) {
			return true
		}
	}
	return false
}
