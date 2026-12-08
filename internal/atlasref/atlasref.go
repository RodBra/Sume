// Package atlasref gera a camada de referência MITRE ATLAS (site/data/atlas.js):
// para cada técnica adversária curada (AML.T*), os incidentes reais que a Sumé já coletou no histórico.
//
// Diferença do owaspref: o histórico NÃO carrega tags ATLAS (o coletor só tagueia OWASP + Infra),
// então aqui a classificação é feita do zero por regex em título+resumo (determinístico, como o
// coletor faz com OWASP) — não há reaproveitamento de tag. Catálogo e regras vivem em build.go.
package atlasref

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
)

// Item é uma notícia do histórico, só com o que a referência ATLAS usa.
// Summary entra no match (não é publicado).
type Item struct {
	Title, Source, Link, Date, Team, Summary string
}

// RefItem é um incidente renderizado (forma do site).
type RefItem struct {
	Title  string `json:"title"`
	Source string `json:"source"`
	Link   string `json:"link"`
	Date   string `json:"date"`
	Team   string `json:"team,omitempty"`
}

// Technique é uma técnica ATLAS com seus incidentes reais.
type Technique struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Tactic string    `json:"tactic"`
	Count  int       `json:"count"`
	Items  []RefItem `json:"items"`
}

// Options configura a geração.
type Options struct {
	HistoryDir string // "history"
	SiteDir    string // "site"
	MaxPerTech int    // itens listados por técnica (0 → 25)
	Now        time.Time
}

// Run lê history/news/*.jsonl, classifica cada item nas técnicas ATLAS curadas e grava
// site/data/atlas.js (HUB_ATLAS). Devolve o total de (item × técnica) contabilizados.
func Run(o Options) (int, error) {
	max := o.MaxPerTech
	if max <= 0 {
		max = 25
	}
	items, err := readNewsHistory(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	techs := Build(items, max)
	total := 0
	for _, tq := range techs {
		total += tq.Count
	}
	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "techniques", Value: techs},
	}
	path := filepath.Join(o.SiteDir, "data", "atlas.js")
	if err := jsonio.WriteJS(path, "HUB_ATLAS", out); err != nil {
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
				Title     string `json:"title"`
				Source    string `json:"source"`
				Link      string `json:"link"`
				Published string `json:"published"`
				FirstSeen string `json:"first_seen"`
				Team      string `json:"team"`
				Summary   string `json:"summary"`
			}
			if json.Unmarshal(line, &rec) != nil {
				continue
			}
			date := rec.FirstSeen
			if len(rec.Published) >= 10 {
				date = rec.Published[:10]
			}
			items = append(items, Item{Title: rec.Title, Source: rec.Source, Link: rec.Link, Date: date, Team: rec.Team, Summary: rec.Summary})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}
