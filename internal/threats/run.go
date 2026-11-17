package threats

// run.go: ransomware (RansomLook), cache do MITRE ATT&CK, menções em notícias e site/data/threats.js.
// Port de pilar1-intel/Collect-Threats.ps1, tag ps-final — mesmos arquivos e formatos.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RodBra/Sume/internal/feed"
	"github.com/RodBra/Sume/internal/fetch"
	"github.com/RodBra/Sume/internal/jsonio"
	"github.com/RodBra/Sume/internal/rx"
	"github.com/RodBra/Sume/internal/text"
)

// Options configura uma execução.
type Options struct {
	Config        *Config
	StateDir      string
	SiteDir       string
	MentionDays   int    // retenção de actor-mentions.json (120)
	RefreshAttack bool   // força baixar o ATT&CK de novo
	PostsFile     string // testes de paridade: posts do RansomLook de um arquivo em vez da API
	Now           time.Time
	GroupPause    time.Duration // pausa entre consultas de perfil de grupo (cortesia com a API)
}

// Summary é o resultado para o log.
type Summary struct {
	Stats    jsonio.Ordered
	Failures []string
}

type post struct {
	Group, Victim, Sector, Country string
	Date                           time.Time
}

type count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type latestPost struct {
	Date    string  `json:"date"`
	Victim  *string `json:"victim"`
	Sector  *string `json:"sector"`
	Country *string `json:"country"`
}

type recentPost struct {
	Date    string  `json:"date"`
	Group   string  `json:"group"`
	Victim  *string `json:"victim"`
	Sector  *string `json:"sector"`
	Country *string `json:"country"`
}

type newsRef struct {
	Date   string `json:"date"`
	Title  string `json:"title"`
	Link   string `json:"link"`
	Source string `json:"source"`
}

type ransomGroup struct {
	Rank            int          `json:"rank"`
	Name            string       `json:"name"`
	Count           int          `json:"count"`
	PrevCount       int          `json:"prevCount"`
	Daily           []int        `json:"daily"`
	LastSeen        string       `json:"lastSeen"`
	Sectors         []count      `json:"sectors"`
	Countries       []count      `json:"countries"`
	SectorCoverage  int          `json:"sectorCoverage"`
	CountryCoverage int          `json:"countryCoverage"`
	Profile         *string      `json:"profile"`
	URL             string       `json:"url"`
	Latest          []latestPost `json:"latest"`
	News            []newsRef    `json:"news"`
}

type ransomOut struct {
	Total           int           `json:"total"`
	PrevTotal       int           `json:"prevTotal"`
	GroupsActive    int           `json:"groupsActive"`
	Daily           []int         `json:"daily"`
	Sectors         []count       `json:"sectors"`
	Countries       []count       `json:"countries"`
	SectorCoverage  int           `json:"sectorCoverage"`
	CountryCoverage int           `json:"countryCoverage"`
	Top             []ransomGroup `json:"top"`
	Recent          []recentPost  `json:"recent"`
}

type attackGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Aliases     []string `json:"aliases"`
	Description string   `json:"description"`
	URL         string   `json:"url"`
	Modified    string   `json:"modified"`
}

type mention struct {
	Link   string   `json:"link"`
	Title  string   `json:"title"`
	Source string   `json:"source"`
	Date   string   `json:"date"`
	Apt    []string `json:"apt"`
	Ransom []string `json:"ransom"`
}

type aptEntry struct {
	Rank        int       `json:"rank"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Aliases     []string  `json:"aliases"`
	Kind        string    `json:"kind"`
	Origin      *string   `json:"origin"`
	Sectors     []string  `json:"sectors"`
	Description string    `json:"description"`
	URL         string    `json:"url"`
	Count       int       `json:"count"`
	Daily       []int     `json:"daily"`
	LastSeen    string    `json:"lastSeen"`
	News        []newsRef `json:"news"`
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// foldKey aproxima a ordenação cultural do PowerShell (sem distinção de maiúsculas/acentos) para desempates.
var foldRepl = strings.NewReplacer("á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a", "é", "e", "ê", "e", "è", "e", "í", "i",
	"ó", "o", "ô", "o", "õ", "o", "ö", "o", "ú", "u", "ü", "u", "ç", "c", "ñ", "n")

func foldKey(s string) string { return foldRepl.Replace(strings.ToLower(s)) }

// topCounts: conta valores não vazios; ordena por contagem desc, nome asc; primeiros n.
func topCounts(values []string, n int) []count {
	m := map[string]int{}
	var order []string
	for _, v := range values {
		if v == "" {
			continue
		}
		if m[v] == 0 {
			order = append(order, v)
		}
		m[v]++
	}
	sort.SliceStable(order, func(i, j int) bool {
		if m[order[i]] != m[order[j]] {
			return m[order[i]] > m[order[j]]
		}
		return foldKey(order[i]) < foldKey(order[j])
	})
	out := []count{}
	for i, v := range order {
		if i >= n {
			break
		}
		out = append(out, count{v, m[v]})
	}
	return out
}

// Run executa a coleta e grava state/ransom-posts.json, state/attack-groups.json (cache),
// state/actor-mentions.json e site/data/threats.js.
func Run(ctx context.Context, o Options) (*Summary, error) {
	cfg := o.Config
	if o.MentionDays == 0 {
		o.MentionDays = 120
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	now := o.Now.UTC()
	window := cfg.WindowDays
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	winFrom := today.AddDate(0, 0, -(window - 1))
	prevFrom := winFrom.AddDate(0, 0, -window)
	k, err := NewClassifier(cfg)
	if err != nil {
		return nil, err
	}
	stats := jsonio.Ordered{}
	var failures []string
	daily := func(dates []time.Time) []int {
		arr := make([]int, window)
		for _, d := range dates {
			day := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
			if i := int(day.Sub(winFrom).Hours() / 24); i >= 0 && i < window {
				arr[i]++
			}
		}
		return arr
	}
	victim := func(v string) *string {
		if cfg.ShowVictimNames {
			return &v
		}
		return nil
	}

	// ============================================================ 1. Ransomware
	var ransom *ransomOut
	var topNames []string
	err = func() error {
		var raw []byte
		if o.PostsFile != "" {
			b, err := os.ReadFile(o.PostsFile)
			if err != nil {
				return err
			}
			raw = b
		} else {
			u := strings.ReplaceAll(cfg.RansomLook.PostsURL, "{days}", fmt.Sprint(window*2))
			ctx2, cancel := context.WithTimeout(ctx, 120*time.Second)
			defer cancel()
			r, err := fetch.Get(ctx2, u, 0)
			if err != nil {
				return err
			}
			raw = r.Body
		}
		var posts []struct {
			PostTitle   string `json:"post_title"`
			Discovered  string `json:"discovered"`
			Description string `json:"description"`
			GroupName   string `json:"group_name"`
		}
		if err := json.Unmarshal(raw, &posts); err != nil {
			return err
		}
		var parsed []post
		for _, p := range posts {
			d, ok := k.RansomLookTime(p.Discovered, now)
			if !ok || p.GroupName == "" {
				continue
			}
			title, desc := text.Clean(p.PostTitle, 140), text.Clean(p.Description, 1500)
			parsed = append(parsed, post{Group: strings.TrimSpace(p.GroupName), Date: d, Victim: title,
				Sector: k.Sector(title, desc), Country: k.Country(p.PostTitle, desc)})
		}
		// posts classificados → state/ransom-posts.json (transitório, fora do git) para o histórico acumular
		type savedPost struct {
			Discovered string  `json:"discovered"`
			Group      string  `json:"group"`
			Victim     string  `json:"victim"`
			Sector     *string `json:"sector"`
			Country    *string `json:"country"`
		}
		saved := make([]savedPost, 0, len(parsed))
		for _, p := range parsed {
			saved = append(saved, savedPost{text.ISO(p.Date), p.Group, p.Victim, strp(p.Sector), strp(p.Country)})
		}
		if err := jsonio.WriteJSON(filepath.Join(o.StateDir, "ransom-posts.json"), saved); err != nil {
			return err
		}

		var cur, prev []post
		for _, p := range parsed {
			if !p.Date.Before(winFrom) {
				cur = append(cur, p)
			} else if !p.Date.Before(prevFrom) {
				prev = append(prev, p)
			}
		}
		// agrupa por grupo sem distinção de maiúsculas (como o Group-Object), mantendo a grafia do primeiro
		groupOf := func(list []post) (map[string][]post, []string) {
			m := map[string][]post{}
			var order []string
			name := map[string]string{}
			for _, p := range list {
				key := strings.ToLower(p.Group)
				if _, ok := name[key]; !ok {
					name[key] = p.Group
					order = append(order, key)
				}
				m[key] = append(m[key], p)
			}
			out := map[string][]post{}
			var names []string
			for _, key := range order {
				out[name[key]] = m[key]
				names = append(names, name[key])
			}
			return out, names
		}
		prevBy, _ := groupOf(prev)
		prevCount := map[string]int{}
		for n, l := range prevBy {
			prevCount[strings.ToLower(n)] = len(l)
		}
		stats = append(stats, jsonio.KV{Key: "RansomLook", Value: fmt.Sprintf("%d posts em %d dias", len(cur), window)})

		byGroup, names := groupOf(cur)
		sort.SliceStable(names, func(i, j int) bool {
			if len(byGroup[names[i]]) != len(byGroup[names[j]]) {
				return len(byGroup[names[i]]) > len(byGroup[names[j]])
			}
			return foldKey(names[i]) < foldKey(names[j])
		})
		top := []ransomGroup{}
		for rank, n := range names {
			if rank >= 10 {
				break
			}
			items := append([]post{}, byGroup[n]...)
			sort.SliceStable(items, func(i, j int) bool { return items[i].Date.After(items[j].Date) })
			var profile *string
			if u := strings.ReplaceAll(cfg.RansomLook.GroupAPI, "{name}", escapeData(n)); u != "" {
				if r, err := fetch.Get(ctx, u, 0); err == nil {
					// a resposta é [perfil, [posts…], …]: só o 1º elemento interessa (os outros têm outro formato)
					var arr []json.RawMessage
					var first struct {
						Meta string `json:"meta"`
					}
					if json.Unmarshal(r.Body, &arr) == nil && len(arr) > 0 && json.Unmarshal(arr[0], &first) == nil {
						profile = strp(text.Clean(first.Meta, 600))
					}
				}
				if o.GroupPause > 0 {
					time.Sleep(o.GroupPause)
				}
			}
			var dates []time.Time
			var secs, ctrs []string
			sc, cc := 0, 0
			for _, p := range items {
				dates = append(dates, p.Date)
				secs, ctrs = append(secs, p.Sector), append(ctrs, p.Country)
				if p.Sector != "" {
					sc++
				}
				if p.Country != "" {
					cc++
				}
			}
			latest := []latestPost{}
			for i, p := range items {
				if i >= 6 {
					break
				}
				latest = append(latest, latestPost{text.ISO(p.Date), victim(p.Victim), strp(p.Sector), strp(p.Country)})
			}
			top = append(top, ransomGroup{Rank: rank + 1, Name: n, Count: len(items), PrevCount: prevCount[strings.ToLower(n)],
				Daily: daily(dates), LastSeen: text.ISO(items[0].Date), Sectors: topCounts(secs, 5), Countries: topCounts(ctrs, 5),
				SectorCoverage: sc, CountryCoverage: cc, Profile: profile,
				URL: strings.ReplaceAll(cfg.RansomLook.GroupPage, "{name}", escapeData(n)), Latest: latest, News: []newsRef{}})
			topNames = append(topNames, n)
		}

		var dates []time.Time
		var secs, ctrs []string
		sc, cc := 0, 0
		for _, p := range cur {
			dates = append(dates, p.Date)
			secs, ctrs = append(secs, p.Sector), append(ctrs, p.Country)
			if p.Sector != "" {
				sc++
			}
			if p.Country != "" {
				cc++
			}
		}
		recent := append([]post{}, cur...)
		sort.SliceStable(recent, func(i, j int) bool { return recent[i].Date.After(recent[j].Date) })
		rec := []recentPost{}
		for i, p := range recent {
			if i >= 40 {
				break
			}
			rec = append(rec, recentPost{text.ISO(p.Date), p.Group, victim(p.Victim), strp(p.Sector), strp(p.Country)})
		}
		ransom = &ransomOut{Total: len(cur), PrevTotal: len(prev), GroupsActive: len(names), Daily: daily(dates),
			Sectors: topCounts(secs, 8), Countries: topCounts(ctrs, 8), SectorCoverage: sc, CountryCoverage: cc, Top: top, Recent: rec}
		return nil
	}()
	if err != nil {
		failures = append(failures, "RansomLook: "+err.Error())
		stats = append(stats, jsonio.KV{Key: "RansomLook", Value: "falhou"})
	}

	// ============================================================ 2. MITRE ATT&CK (cache)
	attackCache := filepath.Join(o.StateDir, "attack-groups.json")
	need := o.RefreshAttack
	if fi, err := os.Stat(attackCache); err != nil || fi.ModTime().Before(now.AddDate(0, 0, -cfg.Attack.RefreshDays)) {
		need = true
	}
	if need {
		if n, err := refreshAttack(ctx, cfg.Attack.URL, attackCache); err != nil {
			failures = append(failures, "MITRE ATT&CK: "+err.Error())
			stats = append(stats, jsonio.KV{Key: "MITRE ATT&CK", Value: "falhou (usando cache se houver)"})
		} else {
			stats = append(stats, jsonio.KV{Key: "MITRE ATT&CK", Value: fmt.Sprintf("%d grupos (atualizado)", n)})
		}
	} else {
		stats = append(stats, jsonio.KV{Key: "MITRE ATT&CK", Value: "cache"})
	}
	var attack []attackGroup
	if err := jsonio.ReadJSON(attackCache, &attack); err != nil {
		return nil, fmt.Errorf("attack-groups.json: %w", err)
	}
	stop := map[string]bool{}
	for _, s := range cfg.AliasStoplist {
		stop[strings.ToLower(s)] = true
	}
	type matcher struct {
		id string
		re *rx.Regex
	}
	var matchers []matcher
	byID := map[string]attackGroup{}
	for _, g := range attack {
		byID[g.ID] = g
		if g.ID == "" {
			continue
		}
		cands := append(append([]string{g.Name}, g.Aliases...), cfg.ExtraAliases[g.ID]...)
		seen := map[string]bool{}
		var names []string
		for _, n := range cands {
			if n == "" || len([]rune(n)) < cfg.AliasMinLength || stop[strings.ToLower(n)] || seen[strings.ToLower(n)] {
				continue
			}
			seen[strings.ToLower(n)] = true
			names = append(names, n)
		}
		if len(names) == 0 {
			continue
		}
		parts := make([]string, len(names))
		for i, n := range names {
			parts[i] = "(?:" + rx.Escape(n) + ")"
		}
		re, err := rx.Compile(`\b(?:`+strings.Join(parts, "|")+`)\b`, false) // sensível a maiúsculas
		if err != nil {
			return nil, err
		}
		matchers = append(matchers, matcher{g.ID, re})
	}

	// ============================================================ 3. Menções em notícias
	type ransomRx struct {
		name string
		re   *rx.Regex
	}
	var ransomNews []ransomRx
	for _, n := range topNames {
		if len([]rune(n)) < 3 {
			continue
		}
		e := strings.ReplaceAll(rx.Escape(n), `\ `, `\s+`)
		re, err := rx.Compile(`\b`+e+`\b\s+(ransomware|gang|group|operation|operators|affiliates?)\b|\bransomware\s+(group|gang|operation)?\s*`+e+`\b`, true)
		if err != nil {
			return nil, err
		}
		ransomNews = append(ransomNews, ransomRx{n, re})
	}
	mentionsPath := filepath.Join(o.StateDir, "actor-mentions.json")
	var oldM []mention
	if err := jsonio.ReadJSON(mentionsPath, &oldM); err != nil {
		return nil, fmt.Errorf("actor-mentions.json: %w", err)
	}
	mentions := map[string]mention{}
	for _, m := range oldM {
		mentions[m.Link] = m
	}
	// busca os feeds em paralelo; processa na ordem do config (resultado determinístico)
	type fetched struct {
		items []feed.Item
		err   error
	}
	got := make([]fetched, len(cfg.News))
	var wg sync.WaitGroup
	for i, src := range cfg.News {
		wg.Add(1)
		go func(i int, u string) {
			defer wg.Done()
			r, err := fetch.Get(ctx, u, 0)
			if err != nil {
				got[i].err = err
				return
			}
			got[i].items, got[i].err = feed.Parse(r.Body)
		}(i, src.URL)
	}
	wg.Wait()
	for i, src := range cfg.News {
		if got[i].err != nil {
			failures = append(failures, src.Name+": "+got[i].err.Error())
			stats = append(stats, jsonio.KV{Key: src.Name, Value: "falhou"})
			continue
		}
		n := 0
		for _, it := range got[i].items {
			link := text.SafeURL(it.Link)
			if link == "" {
				continue
			}
			title := text.Clean(it.Title, 220)
			// texto completo (content:encoded) quando o feed oferece — APTs costumam ser citados no corpo
			body := title + " " + text.Clean(it.Summary, 3000) + " " + text.Clean(it.Content, 60000)
			apt := []string{}
			for _, m := range matchers {
				if m.re.IsMatch(body) {
					apt = append(apt, m.id)
				}
			}
			rans := []string{}
			for _, r := range ransomNews {
				if r.re.IsMatch(body) {
					rans = append(rans, r.name)
				}
			}
			if prev, ok := mentions[link]; ok {
				// APT: recalcula (regras podem ter mudado). Ransomware: mantém nomes de tops anteriores.
				rans = uniqueSorted(append(append([]string{}, prev.Ransom...), rans...))
			}
			if len(apt) == 0 && len(rans) == 0 {
				delete(mentions, link)
				continue
			}
			date := now
			if it.HasDate {
				date = it.Date
			}
			mentions[link] = mention{Link: link, Title: title, Source: src.Name, Date: text.ISO(date), Apt: apt, Ransom: rans}
			n++
		}
		stats = append(stats, jsonio.KV{Key: src.Name, Value: fmt.Sprintf("%d com menção", n)})
	}
	minDate := text.ISO(now.AddDate(0, 0, -o.MentionDays))
	list := []mention{}
	for _, m := range mentions {
		if m.Date >= minDate {
			if m.Apt == nil {
				m.Apt = []string{}
			}
			if m.Ransom == nil {
				m.Ransom = []string{}
			}
			list = append(list, m)
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Date != list[j].Date {
			return list[i].Date > list[j].Date
		}
		return list[i].Link < list[j].Link
	})
	if err := jsonio.WriteJSON(mentionsPath, list); err != nil {
		return nil, err
	}
	winISO := text.ISO(winFrom)
	var inWin []mention
	for _, m := range list {
		if m.Date >= winISO {
			inWin = append(inWin, m)
		}
	}
	ref := func(m mention) newsRef { return newsRef{m.Date, m.Title, m.Link, m.Source} }
	if ransom != nil {
		for i := range ransom.Top {
			news := []newsRef{}
			for _, m := range inWin {
				if contains(m.Ransom, ransom.Top[i].Name) && len(news) < 4 {
					news = append(news, ref(m))
				}
			}
			ransom.Top[i].News = news
		}
	}

	// ============================================================ 4. Top 10 APT por menções
	aptCount := map[string]int{}
	for _, m := range inWin {
		for _, id := range m.Apt {
			if id != "" {
				aptCount[id]++
			}
		}
	}
	ids := make([]string, 0, len(aptCount))
	for id := range aptCount {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if aptCount[ids[i]] != aptCount[ids[j]] {
			return aptCount[ids[i]] > aptCount[ids[j]]
		}
		return foldKey(ids[i]) < foldKey(ids[j])
	})
	if len(ids) > 10 {
		ids = ids[:10]
	}
	aptTop := []aptEntry{}
	for _, id := range ids {
		g, ok := byID[id]
		if !ok {
			continue
		}
		var mine []mention
		var dates []time.Time
		for _, m := range inWin {
			if contains(m.Apt, id) {
				mine = append(mine, m)
				if d, ok := text.ParseDate(m.Date); ok {
					dates = append(dates, d)
				}
			}
		}
		head := g.Description
		if r := []rune(head); len(r) > 600 {
			head = string(r[:600])
		}
		kind := "apt"
		if kindRansom.MatchString(head) {
			kind = "ransomware"
		} else if kindCrime.MatchString(head) {
			kind = "cybercrime"
		}
		aliases := g.Aliases
		if len(aliases) > 8 {
			aliases = aliases[:8]
		}
		if aliases == nil {
			aliases = []string{}
		}
		news := []newsRef{}
		for i, m := range mine {
			if i >= 5 {
				break
			}
			news = append(news, ref(m))
		}
		aptTop = append(aptTop, aptEntry{Rank: len(aptTop) + 1, ID: g.ID, Name: g.Name, Aliases: aliases, Kind: kind,
			Origin: strp(k.Origin(head)), Sectors: k.Sectors(g.Description), Description: text.Clean(g.Description, 520),
			URL: g.URL, Count: aptCount[id], Daily: daily(dates), LastSeen: mine[0].Date, News: news})
	}
	stats = append(stats, jsonio.KV{Key: "Menções acumuladas", Value: fmt.Sprintf("%d notícias (%d na janela)", len(list), len(inWin))})

	// ============================================================ 5. Saída
	var tracked *string
	if len(list) > 0 {
		tracked = &list[len(list)-1].Date
		for _, m := range list {
			if m.Date < *tracked {
				d := m.Date
				tracked = &d
			}
		}
	}
	newsSources := []string{}
	for _, s := range cfg.News {
		newsSources = append(newsSources, s.Name)
	}
	if failures == nil {
		failures = []string{}
	}
	var ransomVal any
	if ransom != nil {
		ransomVal = ransom
	}
	out := jsonio.Ordered{
		{Key: "generated", Value: text.ISO(now)},
		{Key: "windowDays", Value: window},
		{Key: "windowFrom", Value: text.ISO(winFrom)},
		{Key: "showVictimNames", Value: cfg.ShowVictimNames},
		{Key: "ransomware", Value: ransomVal},
		{Key: "apt", Value: jsonio.Ordered{
			{Key: "top", Value: aptTop},
			{Key: "mentionsInWindow", Value: len(inWin)},
			{Key: "trackedSince", Value: tracked},
			{Key: "newsSources", Value: newsSources},
		}},
		{Key: "sources", Value: stats},
		{Key: "failures", Value: failures},
	}
	if err := jsonio.WriteJS(filepath.Join(o.SiteDir, "data", "threats.js"), "HUB_THREATS", out); err != nil {
		return nil, err
	}
	return &Summary{Stats: stats, Failures: failures}, nil
}

var (
	kindRansom   = regexp.MustCompile(`(?i)ransomware|extortion`)
	kindCrime    = regexp.MustCompile(`(?i)financially motivated|cybercrim`)
	citationRe   = regexp.MustCompile(`(?i)\(Citation:[^)]*\)`)
	mdLinkRe     = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	whitespaceRe = regexp.MustCompile(`\s+`)
)

// refreshAttack baixa o bundle STIX do ATT&CK (~50 MB) e grava só os grupos (intrusion-set) ativos.
func refreshAttack(ctx context.Context, u, cachePath string) (int, error) {
	ctx2, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	r, err := fetch.Get(ctx2, u, 256<<20)
	if err != nil {
		return 0, err
	}
	var bundle struct {
		Objects []struct {
			Type       string   `json:"type"`
			Name       string   `json:"name"`
			Aliases    []string `json:"aliases"`
			Desc       string   `json:"description"`
			Modified   string   `json:"modified"`
			Revoked    bool     `json:"revoked"`
			Deprecated bool     `json:"x_mitre_deprecated"`
			Refs       []struct {
				SourceName string `json:"source_name"`
				ExternalID string `json:"external_id"`
				URL        string `json:"url"`
			} `json:"external_references"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(r.Body, &bundle); err != nil {
		return 0, err
	}
	slim := []attackGroup{}
	for _, o := range bundle.Objects {
		if o.Type != "intrusion-set" || o.Revoked || o.Deprecated {
			continue
		}
		var id, link string
		for _, ref := range o.Refs {
			if ref.SourceName == "mitre-attack" {
				id, link = ref.ExternalID, ref.URL
				break
			}
		}
		desc := mdLinkRe.ReplaceAllString(citationRe.ReplaceAllString(o.Desc, ""), "$1")
		desc = strings.TrimSpace(whitespaceRe.ReplaceAllString(desc, " "))
		aliases := []string{}
		for _, a := range o.Aliases {
			if a != o.Name {
				aliases = append(aliases, a)
			}
		}
		slim = append(slim, attackGroup{ID: id, Name: o.Name, Aliases: aliases, Description: desc, URL: link, Modified: o.Modified})
	}
	if err := jsonio.WriteJSON(cachePath, slim); err != nil {
		return 0, err
	}
	return len(slim), nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func uniqueSorted(list []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range list {
		if s != "" && !seen[strings.ToLower(s)] {
			seen[strings.ToLower(s)] = true
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return foldKey(out[i]) < foldKey(out[j]) })
	return out
}

// escapeData equivale a [Uri]::EscapeDataString.
func escapeData(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
