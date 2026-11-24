// Package toolsdb gera a vitrine de avanços de IA para segurança
// (site/data/tools.js → HUB_TOOLS): um catálogo curado de ferramentas — com destaque
// para red team — mais uma linha do tempo de marcos, cruzados com as notícias que a Sumé
// já coletou no histórico (quantas vezes cada ferramenta apareceu e as mais recentes).
// O catálogo e os marcos vivem em catalog.go; a lógica de cruzamento/ordenação em build.go.
package toolsdb

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
)

// Item é uma notícia do histórico, só com o que a vitrine usa.
type Item struct {
	Title, Source, Link, Summary, Date string
}

// Options configura a geração.
type Options struct {
	HistoryDir string // "history"
	SiteDir    string // "site"
	Now        time.Time
}

// Run lê history/news/*.jsonl, cruza com o catálogo e grava site/data/tools.js (HUB_TOOLS).
// Devolve o número de ferramentas no catálogo.
func Run(o Options) (int, error) {
	items, err := readNewsHistory(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	tools := Build(items)
	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "total", Value: len(tools)},
		{Key: "featured", Value: FeaturedCount(tools)},
		{Key: "milestones", Value: milestones},
		{Key: "tools", Value: tools},
	}
	path := filepath.Join(o.SiteDir, "data", "tools.js")
	if err := jsonio.WriteJS(path, "HUB_TOOLS", out); err != nil {
		return 0, err
	}
	return len(tools), nil
}

// readNewsHistory lê todos os history/news/*.jsonl para []Item.
func readNewsHistory(dir string) ([]Item, error) {
	files, err := filepath.Glob(filepath.Join(dir, "news", "*.jsonl"))
	if err != nil {
		return nil, err
	}
	var items []Item
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var rec struct {
				Title     string `json:"title"`
				Source    string `json:"source"`
				Link      string `json:"link"`
				Summary   string `json:"summary"`
				Published string `json:"published"`
				FirstSeen string `json:"first_seen"`
			}
			if json.Unmarshal(line, &rec) != nil {
				continue
			}
			date := rec.FirstSeen
			if len(rec.Published) >= 10 {
				date = rec.Published[:10]
			}
			items = append(items, Item{
				Title: rec.Title, Source: rec.Source, Link: rec.Link,
				Summary: rec.Summary, Date: date,
			})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}
