// Package owaspref gera a camada de referência por risco OWASP LLM (site/data/owasp.js):
// para cada risco canônico 2026 (LLM01–10), os incidentes reais que a Sumé já tagueou no histórico.
// O histórico mistura a numeração 2025 e 2026 (ex.: "Excessive Agency" aparece como LLM06 e LLM03),
// então Build normaliza pelo NOME do risco (não pelo código). Build vive em build.go.
package owaspref

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
)

// Item é uma notícia do histórico, só com o que a referência usa.
// Summary não é publicado; serve só ao retag de "Excessive Agency" na leitura.
type Item struct {
	Title, Source, Link, Date, Team, Summary string
	Tags                                     []string
}

// RefItem é um item renderizado na referência (ordem/forma do site).
type RefItem struct {
	Title  string `json:"title"`
	Source string `json:"source"`
	Link   string `json:"link"`
	Date   string `json:"date"`
	Team   string `json:"team,omitempty"`
}

// Risk é um risco OWASP LLM com seus incidentes reais.
type Risk struct {
	Code  string    `json:"code"`
	Name  string    `json:"name"`
	Count int       `json:"count"`
	Items []RefItem `json:"items"`
}

// Options configura a geração.
type Options struct {
	HistoryDir        string // "history"
	SiteDir           string // "site"
	MaxPerRisk        int    // itens listados por risco (0 → 25)
	ExcessiveAgencyRe string // regex LLM03 do sources.json; vazio → não retagueia (o histórico é só-cresce, então itens antigos podem ter "Excessive Agency" falso de CVE em servidor MCP)
	Now               time.Time
}

// Run lê history/news/*.jsonl, agrega por risco canônico e grava site/data/owasp.js (HUB_OWASP).
// Devolve o total de (item × risco) contabilizados.
func Run(o Options) (int, error) {
	max := o.MaxPerRisk
	if max <= 0 {
		max = 25
	}
	items, err := readNewsHistory(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	if o.ExcessiveAgencyRe != "" {
		re, err := regexp.Compile("(?i)" + o.ExcessiveAgencyRe)
		if err != nil {
			return 0, fmt.Errorf("regex de Excessive Agency inválida: %w", err)
		}
		retagEA(items, re)
	}
	risks := Build(items, max)
	total := 0
	for _, r := range risks {
		total += r.Count
	}
	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "risks", Value: risks},
	}
	path := filepath.Join(o.SiteDir, "data", "owasp.js")
	if err := jsonio.WriteJS(path, "HUB_OWASP", out); err != nil {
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
				Summary   string   `json:"summary"`
				Tags      []string `json:"tags"`
			}
			if json.Unmarshal(line, &rec) != nil {
				continue
			}
			date := rec.FirstSeen
			if len(rec.Published) >= 10 {
				date = rec.Published[:10]
			}
			items = append(items, Item{Title: rec.Title, Source: rec.Source, Link: rec.Link, Date: date, Team: rec.Team, Summary: rec.Summary, Tags: rec.Tags})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}
