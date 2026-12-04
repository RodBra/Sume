package news

// rss.go: feed RSS 2.0 do próprio Sumé (site/data/feed.xml), gerado do arquivo de edições a cada execução.
// Saída determinística: mesmo arquivo de edições → mesmos bytes (lastBuildDate = notícia mais recente, não o
// relógio), para o commit automático não registrar mudança quando não há notícia nova.
// Conteúdo de terceiros só entra escapado: o HTML da descrição é montado com html.EscapeString e o XML com
// encoding/xml (caracteres inválidos em XML viram U+FFFD).

import (
	"encoding/xml"
	"fmt"
	"html"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
	"github.com/RodBra/Sume/internal/text"
)

// FeedOptions configura o feed.
type FeedOptions struct {
	SiteURL string // endereço público do site, ex.: https://rodbra.github.io/Sume/
	Items   int    // máximo de notícias (histórias repetidas contam 1); 0 → 50
}

// Nomes curtos dos cadernos, iguais aos do site (GROUP_SHORT em app.js).
var groupShort = map[string]string{
	"kev": "Exploração ativa", "advisory": "Avisos", "research": "Pesquisa",
	"primary": "Fontes primárias", "aggregator": "Comunidade",
}

type rssDoc struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Atom    string     `xml:"xmlns:atom,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title         string    `xml:"title"`
	Link          string    `xml:"link"`
	Description   string    `xml:"description"`
	Language      string    `xml:"language"`
	LastBuildDate string    `xml:"lastBuildDate,omitempty"`
	TTL           int       `xml:"ttl"`
	Self          rssSelf   `xml:"atom:link"`
	Items         []rssItem `xml:"item"`
}

type rssSelf struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

type rssItem struct {
	Title       string   `xml:"title"`
	Link        string   `xml:"link"`
	GUID        rssGUID  `xml:"guid"`
	PubDate     string   `xml:"pubDate"`
	Categories  []string `xml:"category"`
	Description string   `xml:"description"`
}

type rssGUID struct {
	IsPermaLink string `xml:"isPermaLink,attr"`
	Value       string `xml:",chardata"`
}

// siteBase valida o endereço do site: http(s), com host, termina em "/".
func siteBase(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("feed.siteUrl inválido: %q (use https://host/caminho/)", s)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String(), nil
}

// itemDate: data de publicação; sem ela, o dia da edição (00:00 UTC).
func itemDate(a Item) time.Time {
	if d, ok := text.ParseDate(a.Published); ok {
		return d
	}
	if d, err := time.Parse("2006-01-02", a.Edition); err == nil {
		return d
	}
	return time.Time{}
}

// HotRankMin é a nota mínima do destaque por IA (internal/rank, 0–10) para um item virar "quente".
// 8 = incidente/exploração real de alta relevância; medido em ~0,7 item/dia no acervo (alerta, não enxurrada).
const HotRankMin = 8

// IsHot: um item entra no feed de alertas se é exploração ativa (CISA KEV) ou tem nota alta do rank.
// scores vem de state/rank.json (link → nota); nil/ausente → só KEV é quente.
func IsHot(a Item, scores map[string]int) bool {
	return a.Group == "kev" || scores[a.Link] >= HotRankMin
}

type feedMeta struct {
	title, desc, selfPath string
}

// BuildRSS monta o feed completo (todas as notícias) a partir do arquivo de edições.
func BuildRSS(archive []Item, o FeedOptions) ([]byte, error) {
	return buildFeed(archive, o, feedMeta{
		title:    "Sumé Security HUB — segurança em IA",
		desc:     "Newsletter diária de segurança em IA: pesquisa, exploração ativa (CISA KEV), avisos de pacotes de IA e notícias, classificadas em OWASP Top 10 for LLM Apps.",
		selfPath: "data/feed.xml",
	}, nil)
}

// BuildHotRSS monta o feed de alertas (subconjunto "quente": KEV + nota alta do rank). Serve a automação
// RSS→e-mail de alertas imediatos, separada da automação do feed completo (resumo diário).
func BuildHotRSS(archive []Item, scores map[string]int, o FeedOptions) ([]byte, error) {
	return buildFeed(archive, o, feedMeta{
		title:    "Sumé Security HUB — alertas de notícia quente",
		desc:     "Alertas de alta prioridade em segurança de IA: exploração ativa (CISA KEV) e itens de alta relevância pelo destaque editorial. Subconjunto do feed principal.",
		selfPath: "data/feed-hot.xml",
	}, func(a Item) bool { return IsHot(a, scores) })
}

// buildFeed monta um feed RSS 2.0. meta define título/descrição/atom:link; keep (se != nil) filtra os itens
// que entram — o resto da montagem é idêntico entre o feed completo e o de alertas (saída determinística).
func buildFeed(archive []Item, o FeedOptions, meta feedMeta, keep func(Item) bool) ([]byte, error) {
	base, err := siteBase(o.SiteURL)
	if err != nil {
		return nil, err
	}
	limit := o.Items
	if limit <= 0 {
		limit = 50
	}

	type entry struct {
		Item
		date time.Time
	}
	var all []entry
	for _, a := range archive {
		a.Link = text.SafeURL(a.Link)
		if a.Link == "" || strings.TrimSpace(a.Title) == "" {
			continue
		}
		all = append(all, entry{a, itemDate(a)})
	}
	sort.SliceStable(all, func(i, j int) bool {
		if !all[i].date.Equal(all[j].date) {
			return all[i].date.After(all[j].date)
		}
		return all[i].Link < all[j].Link
	})

	// história repetida: entra uma vez, pela primeira cobertura (estável quando chegam outros veículos)
	rep := map[string]entry{}
	also := map[string][]string{}
	for _, e := range all {
		if e.Story == "" {
			continue
		}
		r, ok := rep[e.Story]
		if !ok || e.date.Before(r.date) || (e.date.Equal(r.date) && e.Link < r.Link) {
			rep[e.Story] = e
		}
	}
	for _, e := range all {
		if e.Story != "" && rep[e.Story].Link != e.Link {
			also[e.Story] = append(also[e.Story], e.Source)
		}
	}

	ch := rssChannel{
		Title:       meta.title,
		Link:        base + "#newsletter",
		Description: meta.desc,
		Language:    "pt-BR",
		TTL:         60,
		Self:        rssSelf{Href: base + meta.selfPath, Rel: "self", Type: "application/rss+xml"},
		Items:       []rssItem{},
	}
	for _, e := range all {
		if len(ch.Items) == limit {
			break
		}
		if e.Story != "" && rep[e.Story].Link != e.Link {
			continue
		}
		if keep != nil && !keep(e.Item) {
			continue
		}
		cats := []string{}
		if g := groupShort[e.Group]; g != "" {
			cats = append(cats, g)
		}
		if e.Team != "" {
			cats = append(cats, strings.ToUpper(e.Team[:1])+e.Team[1:]+" team")
		}
		cats = append(cats, e.Tags...)

		var d strings.Builder
		if s := text.Clean(e.Summary, 420); s != "" {
			d.WriteString("<p>" + html.EscapeString(s) + "</p>")
		}
		meta := []string{"<b>" + html.EscapeString(e.Source) + "</b>"}
		for _, c := range cats {
			meta = append(meta, html.EscapeString(c))
		}
		d.WriteString("<p>" + strings.Join(meta, " · ") + "</p>")
		if others := also[e.Story]; len(others) > 0 {
			d.WriteString("<p>Também em: " + html.EscapeString(strings.Join(others, ", ")) + "</p>")
		}

		it := rssItem{
			Title:       text.Clean(e.Title, 220),
			Link:        e.Link,
			GUID:        rssGUID{IsPermaLink: "true", Value: e.Link},
			Categories:  cats,
			Description: d.String(),
		}
		if !e.date.IsZero() {
			it.PubDate = e.date.UTC().Format(time.RFC1123Z)
			if ch.LastBuildDate == "" {
				ch.LastBuildDate = it.PubDate // lista já está do mais novo para o mais antigo
			}
		}
		ch.Items = append(ch.Items, it)
	}

	b, err := xml.MarshalIndent(rssDoc{Version: "2.0", Atom: "http://www.w3.org/2005/Atom", Channel: ch}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(b, '\n')...), nil
}

// WriteRSS grava site/data/feed.xml.
func WriteRSS(siteDir string, archive []Item, o FeedOptions) error {
	b, err := BuildRSS(archive, o)
	if err != nil {
		return err
	}
	return jsonio.WriteText(filepath.Join(siteDir, "data", "feed.xml"), string(b))
}

// WriteHotRSS grava site/data/feed-hot.xml (feed de alertas "quentes").
func WriteHotRSS(siteDir string, archive []Item, scores map[string]int, o FeedOptions) error {
	b, err := BuildHotRSS(archive, scores, o)
	if err != nil {
		return err
	}
	return jsonio.WriteText(filepath.Join(siteDir, "data", "feed-hot.xml"), string(b))
}
