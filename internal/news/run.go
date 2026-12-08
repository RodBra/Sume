package news

// run.go: a parte de gravação do coletor — deduplicação (seen.json), arquivo de edições (news-archive.json),
// time, histórias repetidas, digest do dia (.md), dados do site (site/data/news.js) e feed RSS (site/data/feed.xml).
// Port da segunda metade de pilar1-intel/Collect-Intel.ps1, tag ps-final; formatos de arquivo idênticos.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/RodBra/Sume/internal/atlasref"
	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/jsonio"
	"github.com/RodBra/Sume/internal/stories"
	"github.com/RodBra/Sume/internal/teams"
	"github.com/RodBra/Sume/internal/text"
)

// Item é uma notícia no arquivo de edições e no site (mesmos campos que o PowerShell grava).
type Item struct {
	Edition     string   `json:"edition"`
	Group       string   `json:"group"`
	Source      string   `json:"source"`
	Title       string   `json:"title"`
	Link        string   `json:"link"`
	Published   string   `json:"published,omitempty"`
	Summary     string   `json:"summary"`
	Tags        []string `json:"tags"`
	ImageSrc    string   `json:"imageSrc,omitempty"`
	Image       string   `json:"image,omitempty"`
	ImageCredit string   `json:"imageCredit,omitempty"`
	ImageTried  string   `json:"imageTried,omitempty"`
	Team        string   `json:"team,omitempty"`
	Story       string   `json:"story,omitempty"`
	Atlas       []string `json:"atlas,omitempty"`
}

// Groups são os cadernos, na ordem em que aparecem no digest e no site.
var Groups = jsonio.Ordered{
	{Key: "kev", Value: "🔴 CISA KEV — exploração ativa em tooling de IA"},
	{Key: "advisory", Value: "🛡️ Avisos de segurança — pacotes de IA (GHSA/OSV)"},
	{Key: "research", Value: "📄 Pesquisa (arXiv)"},
	{Key: "primary", Value: "🧭 Fontes primárias"},
	{Key: "aggregator", Value: "📰 Agregadores / comunidade"},
}

// Options configura uma execução.
type Options struct {
	Config       *config.Sources
	DigestDir    string // pilar1-intel/digests
	StateDir     string // pilar1-intel/state
	SiteDir      string // site
	LookbackDays int    // 7
	SeenDays     int    // retenção do seen.json (120)
	ArchiveDays  int    // retenção do arquivo de edições (90)
	Now          time.Time
	// ImageStep, se definido, roda depois de time/histórias e antes de gravar (baixa imagens e devolve a linha de status).
	ImageStep func(ctx context.Context, archive []Item) (stat string)
}

// Summary é o resultado de uma execução, para o log.
type Summary struct {
	Fresh      int
	DigestFile string
	Stats      []Stat
	Failures   []string
	Attempted  int // fontes habilitadas que tentaram coletar
	Failed     int // fontes que não responderam (ver Result.Failed)
}

func normKey(k string) string { return strings.TrimRight(strings.ToLower(k), "/") }

// loadRankScores lê state/rank.json (link → nota do destaque por IA). Struct local de propósito: importar
// internal/rank daria ciclo (ele importa este pacote). Ausente/ilegível → nil (feed quente fica só com KEV).
func loadRankScores(stateDir string) map[string]int {
	var raw map[string]struct {
		Score int `json:"score"`
	}
	if jsonio.ReadJSON(filepath.Join(stateDir, "rank.json"), &raw) != nil {
		return nil
	}
	scores := make(map[string]int, len(raw))
	for k, v := range raw {
		scores[k] = v.Score
	}
	return scores
}

// editionDate devolve a edição a que um instante pertence. Cada edição é uma janela de 24h que
// começa às 08:00 LOCAIS: a edição "D" cobre [D 08:00, D+1 08:00). Basta subtrair 8h e tomar a data —
// ex.: 25/11 06:00 → "2026-11-24" (ainda na janela do dia 24); 25/11 08:00 → "2026-11-25".
func editionDate(t time.Time, loc *time.Location) string {
	return t.In(loc).Add(-8 * time.Hour).Format("2006-01-02")
}

const nvdLinkPrefix = "https://nvd.nist.gov/vuln/detail/"

var cweInMeta = regexp.MustCompile(`CWE-\d+`)

// refreshNVDTitles recompõe a manchete dos itens da NVD a partir do resumo guardado ("meta. descrição"),
// para a manchete limpa (nvdTitle) valer para itens já coletados. Idempotente e determinística; só mexe
// nos itens cujo link é da NVD (os de descrição crua) e cuja descrição é recuperável do resumo.
func refreshNVDTitles(archive []Item) {
	for i := range archive {
		if !strings.HasPrefix(archive[i].Link, nvdLinkPrefix) {
			continue
		}
		sum := archive[i].Summary
		// só itens da NVD (o resumo abre com a meta de severidade); exclui KEV que também linka a NVD
		if !strings.HasPrefix(sum, "Severidade ") && !strings.HasPrefix(sum, "Ainda sem nota CVSS") {
			continue
		}
		j := strings.Index(sum, ". ") // o resumo da NVD é "<meta sem '. '>. <descrição>"
		if j < 0 {
			continue
		}
		desc := strings.TrimSpace(sum[j+2:])
		if desc == "" {
			continue
		}
		id := strings.TrimPrefix(archive[i].Link, nvdLinkPrefix)
		if nt := nvdTitle(id, desc, cweInMeta.FindAllString(sum[:j], -1)); nt != "" {
			archive[i].Title = nt
		}
	}
}

// retagExcessiveAgency remove "LLM03 Excessive Agency" de itens já no arquivo quando a regra atualizada não
// casa mais o texto — o caso típico é um SSRF/RCE/infra num SERVIDOR MCP que só ganhou a tag por mencionar
// "MCP" (nome de ecossistema, não risco de agência). Só REMOVE essa tag: nunca mexe nas outras nem adiciona,
// para a correção valer retroativamente sem risco de perder classificações legítimas. Idempotente.
func retagExcessiveAgency(c *Collector, archive []Item) {
	const ea = "LLM03 Excessive Agency"
	for i := range archive {
		if slices.Contains(archive[i].Tags, ea) && !slices.Contains(c.Tags(archive[i].Title+" "+archive[i].Summary), ea) {
			archive[i].Tags = slices.DeleteFunc(archive[i].Tags, func(t string) bool { return t == ea })
		}
	}
}

// Run executa a coleta completa e grava estado, digest e dados do site.
func Run(ctx context.Context, o Options) (*Summary, error) {
	if o.LookbackDays == 0 {
		o.LookbackDays = 7
	}
	if o.SeenDays == 0 {
		o.SeenDays = 120
	}
	if o.ArchiveDays == 0 {
		o.ArchiveDays = 90
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	nowUTC, local := o.Now.UTC(), o.Now.Local()
	loc := local.Location()
	curEd := editionDate(local, loc) // edição atual (janela de 24h ancorada às 08:00 locais)
	seenPath := filepath.Join(o.StateDir, "seen.json")
	archivePath := filepath.Join(o.StateDir, "news-archive.json")

	rules, err := teams.New(o.Config.Teams)
	if err != nil {
		return nil, err
	}
	seen := map[string]string{}
	if err := jsonio.ReadJSON(seenPath, &seen); err != nil {
		return nil, fmt.Errorf("seen.json: %w", err)
	}
	var archive []Item
	if err := jsonio.ReadJSON(archivePath, &archive); err != nil {
		return nil, fmt.Errorf("news-archive.json: %w", err)
	}
	tagOrder := make([]string, len(o.Config.Tags))
	for i, kv := range o.Config.Tags {
		tagOrder[i] = kv.Key
	}
	for i := range archive { // tags OWASP 2025 → 2026 (owasp.go); idempotente
		if archive[i].Tags != nil {
			archive[i].Tags = migrateTags(archive[i].Tags, tagOrder)
		}
	}

	c, err := New(o.Config, o.Now, o.LookbackDays)
	if err != nil {
		return nil, err
	}
	c.Seen = func(k string) bool { _, ok := seen[k]; return ok }
	res := c.Collect(ctx)

	// ---------------------------------------------------------------- dedup
	var fresh []Candidate
	batch := map[string]bool{}
	for _, r := range res.Items {
		k := normKey(r.Key)
		if _, ok := seen[k]; ok || batch[k] {
			continue
		}
		batch[k] = true
		for _, ek := range r.ExtraKeys { // lote OSV e CVEs (cve:…): marca como visto p/ outras fontes
			if ek != "" {
				batch[strings.ToLower(ek)] = true
			}
		}
		fresh = append(fresh, r)
	}

	// ---------------------------------------------------------------- arquivo de edições
	// Edição pela DATA DE PUBLICAÇÃO (não a de coleta), em janela de 24h ancorada às 08:00 locais.
	for _, r := range fresh {
		tags := r.Tags
		if tags == nil {
			tags = []string{}
		}
		ed := curEd // sem data de publicação → entra na edição atual
		if !r.Date.IsZero() {
			ed = editionDate(r.Date, loc)
		}
		archive = append(archive, Item{Edition: ed, Group: r.Group, Source: r.Source, Title: text.Clean(r.Title, 220),
			Link: text.SafeURL(r.Link), Published: text.ISO(r.Date), Summary: text.Clean(r.Summary, 420), Tags: tags,
			ImageSrc: text.SafeURL(r.Image)})
	}
	// recalcula a edição de TODO o arquivo pela data de publicação (a regra 08:00 vale retroativamente,
	// como já acontece com time/histórias); itens sem data de publicação mantêm a edição que já tinham.
	for i := range archive {
		if archive[i].Tags == nil {
			archive[i].Tags = []string{}
		}
		if t, err := time.Parse(time.RFC3339, archive[i].Published); err == nil {
			archive[i].Edition = editionDate(t, loc)
		}
	}
	refreshNVDTitles(archive)        // manchetes limpas valem retroativamente (determinístico, idempotente)
	retagExcessiveAgency(c, archive) // tira "Excessive Agency" falso (só menção de MCP) de itens já no arquivo
	minEdition := local.AddDate(0, 0, -o.ArchiveDays).Format("2006-01-02")
	kept := archive[:0]
	for _, a := range archive {
		if a.Edition >= minEdition {
			kept = append(kept, a)
		}
	}
	archive = kept

	// ---------------------------------------------------------------- digest da edição atual (08:00→08:00)
	var digestItems []digestItem
	for _, a := range archive {
		if a.Edition != curEd {
			continue
		}
		d, _ := text.ParseDate(a.Published)
		digestItems = append(digestItems, digestItem{a.Group, a.Source, a.Title, a.Link, d, a.Summary, a.Tags})
	}
	md := renderDigest(digestItems, len(fresh), curEd, local, o.LookbackDays, rules, res.Stats, res.Failures, NetworkAlert(res.Attempted, res.Failed))
	if err := os.MkdirAll(o.DigestDir, 0o755); err != nil {
		return nil, err
	}
	digestFile := filepath.Join(o.DigestDir, curEd+".md")
	if _, statErr := os.Stat(digestFile); len(fresh) > 0 || os.IsNotExist(statErr) {
		if err := os.WriteFile(digestFile, []byte(md), 0o644); err != nil {
			return nil, err
		}
	} else {
		digestFile += " (sem novidades nesta execução)"
	}

	// ---------------------------------------------------------------- seen.json (retenção)
	stamp := nowUTC.Format("2006-01-02")
	for k := range batch {
		seen[k] = stamp
	}
	minKeep := nowUTC.AddDate(0, 0, -o.SeenDays).Format("2006-01-02")
	for k, v := range seen {
		if v < minKeep {
			delete(seen, k)
		}
	}
	if err := jsonio.WriteJSON(seenPath, seen); err != nil {
		return nil, err
	}

	// time: recalculado para o arquivo todo a cada execução — mudar as regras vale retroativamente
	for i := range archive {
		archive[i].Team = rules.Get(archive[i].Title, archive[i].Summary, archive[i].Group)
	}

	// técnica MITRE ATLAS: classificação determinística (mesma regex da camada de referência, internal/atlasref)
	// recalculada no arquivo todo a cada execução — expandir o catálogo vale retroativamente. Sem LLM.
	for i := range archive {
		archive[i].Atlas = atlasref.MatchTechniques(archive[i].Title, archive[i].Summary)
	}

	// mesma história em veículos diferentes: recalcula só as edições recentes (comparação é par a par)
	recentEd := local.AddDate(0, 0, -4).Format("2006-01-02")
	var recent []stories.Item
	for _, a := range archive {
		if a.Edition >= recentEd {
			recent = append(recent, stories.Item{Title: a.Title, Summary: a.Summary, Source: a.Source, Group: a.Group, Published: a.Published, Link: a.Link})
		}
	}
	storyMap := stories.Map(recent, stories.Options{})
	ids := map[string]bool{}
	for i := range archive {
		if archive[i].Edition >= recentEd {
			archive[i].Story = storyMap[archive[i].Link]
		}
	}
	for _, id := range storyMap {
		ids[id] = true
	}
	stats := append([]Stat{}, res.Stats...)
	stats = append(stats, Stat{"Histórias repetidas (agrupadas)", fmt.Sprintf("%d história(s), %d notícias", len(ids), len(storyMap))})

	// imagens (opcional)
	thirdParty := o.Config.Images != nil && (o.Config.Images.ThirdParty == nil || *o.Config.Images.ThirdParty)
	if thirdParty && o.ImageStep != nil {
		stats = append(stats, Stat{"Imagens (og:image/feed)", o.ImageStep(ctx, archive)})
	}

	if err := jsonio.WriteJSON(archivePath, archive); err != nil {
		return nil, err
	}

	// ---------------------------------------------------------------- dados do site
	sources := jsonio.Ordered{}
	for _, s := range stats {
		sources = append(sources, jsonio.KV{Key: s.Name, Value: s.Value})
	}
	failures := res.Failures
	if failures == nil {
		failures = []string{}
	}
	site := jsonio.Ordered{
		{Key: "generated", Value: text.ISO(nowUTC)},
		{Key: "thirdPartyImages", Value: thirdParty},
		{Key: "groups", Value: Groups},
		{Key: "sources", Value: sources},
		{Key: "failures", Value: failures},
		{Key: "items", Value: archive},
	}
	if err := jsonio.WriteJS(filepath.Join(o.SiteDir, "data", "news.js"), "HUB_NEWS", site); err != nil {
		return nil, err
	}
	if f := o.Config.Feed; f != nil {
		fo := FeedOptions{SiteURL: f.SiteURL, Items: f.Items}
		if err := WriteRSS(o.SiteDir, archive, fo); err != nil {
			return nil, fmt.Errorf("feed.xml: %w", err)
		}
		// feed de alertas "quentes" (KEV + nota alta do rank). As notas vêm de state/rank.json, gerado pela
		// etapa `rank` (que roda DEPOIS desta): KEV entra na hora; item por nota alta aparece na hora seguinte.
		if err := WriteHotRSS(o.SiteDir, archive, loadRankScores(o.StateDir), fo); err != nil {
			return nil, fmt.Errorf("feed-hot.xml: %w", err)
		}
	}
	return &Summary{Fresh: len(fresh), DigestFile: digestFile, Stats: stats, Failures: res.Failures,
		Attempted: res.Attempted, Failed: res.Failed}, nil
}

// ---------------------------------------------------------------- digest Markdown
type digestItem struct {
	Group, Source, Title, Link string
	Date                       time.Time
	Summary                    string
	Tags                       []string
}

func renderDigest(items []digestItem, fresh int, today string, local time.Time, lookback int, rules *teams.Rules, stats []Stat, failures []string, alert string) string {
	var b strings.Builder
	ln := func(s string) { b.WriteString(s); b.WriteString(newline) }
	ln("# Digest de segurança em IA — " + today)
	ln("")
	if alert != "" { // queda de rede: destaca no topo p/ não parecer um dia quieto
		ln("> **" + text.SafeMD(alert) + "**")
		ln("")
	}
	ln(fmt.Sprintf("> %d itens na edição de hoje (%d novos na última execução) · janela de %d dias · atualizado %s",
		len(items), fresh, lookback, local.Format("2006-01-02 15:04")))
	ln("")

	counts := map[string]int{}
	var order []string
	for _, r := range items {
		for _, t := range r.Tags {
			if counts[t] == 0 {
				order = append(order, t)
			}
			counts[t]++
		}
	}
	if len(order) > 0 {
		sort.SliceStable(order, func(i, j int) bool {
			if counts[order[i]] != counts[order[j]] {
				return counts[order[i]] > counts[order[j]]
			}
			return order[i] < order[j]
		})
		parts := make([]string, len(order))
		for i, t := range order {
			parts[i] = fmt.Sprintf("`%s` ×%d", t, counts[t])
		}
		ln("**Categorias:** " + strings.Join(parts, " · "))
		ln("")
	}

	for _, g := range Groups {
		var sel []digestItem
		for _, r := range items {
			if r.Group == g.Key {
				sel = append(sel, r)
			}
		}
		if len(sel) == 0 {
			continue
		}
		sort.SliceStable(sel, func(i, j int) bool { return sel[i].Date.After(sel[j].Date) })
		ln(fmt.Sprintf("## %s (%d)", g.Value, len(sel)))
		ln("")
		for _, r := range sel {
			title := text.SafeMD(text.Clean(r.Title, 200))
			head := title
			if u := text.SafeURL(r.Link); u != "" {
				head = "[" + title + "](" + u + ")"
			}
			meta := []string{r.Source}
			if !r.Date.IsZero() {
				meta = append(meta, r.Date.UTC().Format("2006-01-02"))
			}
			if tm := rules.Get(r.Title, text.Clean(r.Summary, 420), r.Group); tm != "" {
				meta = append(meta, strings.ToUpper(tm[:1])+tm[1:]+" team")
			}
			tags := ""
			if len(r.Tags) > 0 {
				q := make([]string, len(r.Tags))
				for i, t := range r.Tags {
					q[i] = "`" + t + "`"
				}
				tags = " · " + strings.Join(q, " ")
			}
			ln("- **" + head + "**  ")
			ln("  <sub>" + text.SafeMD(strings.Join(meta, " · ")) + tags + "</sub>")
			if sum := text.SafeMD(text.Clean(r.Summary, 300)); sum != "" {
				ln("  " + sum)
			}
		}
		ln("")
	}
	if len(items) == 0 {
		ln("_Nada novo hoje até agora._")
		ln("")
	}
	ln("---")
	ln("<details><summary>Fontes</summary>")
	ln("")
	for _, s := range stats {
		ln("- " + s.Name + " — " + s.Value)
	}
	if len(failures) > 0 {
		ln("")
		ln("**Falhas:**")
		for _, f := range failures {
			ln("- " + text.SafeMD(f))
		}
	}
	ln("")
	ln("</details>")
	return b.String()
}
