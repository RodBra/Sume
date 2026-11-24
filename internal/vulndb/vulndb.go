// Package vulndb gera a base pesquisável de vulnerabilidades de tooling de IA
// (site/data/vulns.js → HUB_VULNS): lê os avisos/CVEs que a Sumé já coletou no
// histórico (NVD, OSV/GitHub Advisory, CISA KEV, ZDI, oss-security…), extrai os
// campos estruturados (CVE, severidade, CVSS, ecossistema/pacote, OWASP, classe
// de infra), deduplica por CVE e deixa pronto para busca e facetas no site.
// A lógica pura (parsing, dedup, ordenação) vive em build.go.
package vulndb

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
)

// Item é uma notícia do histórico, só com o que a base de vulns usa.
type Item struct {
	Title, Source, Link, Summary, Group, Date string
	Tags                                      []string
}

// Options configura a geração.
type Options struct {
	HistoryDir string // "history"
	SiteDir    string // "site"
	Now        time.Time
}

// Run lê history/news/*.jsonl, monta a base e grava site/data/vulns.js (HUB_VULNS).
// Devolve o número de vulnerabilidades (deduplicadas) catalogadas.
func Run(o Options) (int, error) {
	items, err := readNewsHistory(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	vulns := Build(items)
	kev := 0
	for _, v := range vulns {
		if v.KEV {
			kev++
		}
	}
	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "total", Value: len(vulns)},
		{Key: "kevCount", Value: kev},
		{Key: "vulns", Value: vulns},
	}
	path := filepath.Join(o.SiteDir, "data", "vulns.js")
	if err := jsonio.WriteJS(path, "HUB_VULNS", out); err != nil {
		return 0, err
	}
	return len(vulns), nil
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
				Title     string   `json:"title"`
				Source    string   `json:"source"`
				Link      string   `json:"link"`
				Summary   string   `json:"summary"`
				Group     string   `json:"group"`
				Published string   `json:"published"`
				FirstSeen string   `json:"first_seen"`
				Tags      []string `json:"tags"`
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
				Summary: rec.Summary, Group: rec.Group, Date: date, Tags: rec.Tags,
			})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}
