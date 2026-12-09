// Package inforef gera a camada de referência por classe de infra/app-sec (site/data/infra.js):
// para cada classe que a Sumé tagueia (RCE/SSRF/Auth bypass/SQLi), os incidentes reais do histórico.
// Agrupa as tags "Infra:" que o coletor já atribui (fonte única = pilar1-intel/sources.json),
// como o owaspref faz com as tags OWASP. Build vive em build.go.
package inforef

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
)

// Item é uma notícia do histórico, só com o que a referência usa.
type Item struct {
	Title, Source, Link, Date, Team string
	Tags                            []string
}

// RefItem é um item renderizado na referência (ordem/forma do site).
type RefItem struct {
	Title  string `json:"title"`
	Source string `json:"source"`
	Link   string `json:"link"`
	Date   string `json:"date"`
	Team   string `json:"team,omitempty"`
}

// Class é uma classe de infra com seus incidentes reais.
type Class struct {
	Code  string    `json:"code"`  // slug estável p/ deep-link (#referencia/infra-<code>)
	Short string    `json:"short"` // rótulo curto p/ o chip ("RCE", "SSRF", "Auth bypass", "SQLi")
	Name  string    `json:"name"`
	CWE   string    `json:"cwe"`
	Count int       `json:"count"`
	Items []RefItem `json:"items"`
}

// Options configura a geração.
type Options struct {
	HistoryDir  string // "history"
	SiteDir     string // "site"
	MaxPerClass int    // itens listados por classe (0 → 25)
	Now         time.Time
}

// Run lê history/news/*.jsonl, agrega por classe de infra e grava site/data/infra.js (HUB_INFRA).
// Devolve o total de (item × classe) contabilizados.
func Run(o Options) (int, error) {
	max := o.MaxPerClass
	if max <= 0 {
		max = 25
	}
	items, err := readNewsHistory(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	classes := Build(items, max)
	total := 0
	for _, c := range classes {
		total += c.Count
	}
	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "classes", Value: classes},
	}
	path := filepath.Join(o.SiteDir, "data", "infra.js")
	if err := jsonio.WriteJS(path, "HUB_INFRA", out); err != nil {
		return 0, err
	}
	return total, nil
}

// readNewsHistory lê todos os history/news/*.jsonl para []Item. Data = dia de publicação (ou first_seen).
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
				Title     string   `json:"title"`
				Source    string   `json:"source"`
				Link      string   `json:"link"`
				Published string   `json:"published"`
				FirstSeen string   `json:"first_seen"`
				Team      string   `json:"team"`
				Tags      []string `json:"tags"`
			}
			if json.Unmarshal(line, &rec) != nil {
				continue
			}
			date := rec.FirstSeen
			if len(rec.Published) >= 10 {
				date = rec.Published[:10]
			}
			items = append(items, Item{Title: rec.Title, Source: rec.Source, Link: rec.Link, Date: date, Team: rec.Team, Tags: rec.Tags})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}
