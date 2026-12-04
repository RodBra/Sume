// Run do pacote trends: lê history/ransomware/*.jsonl e history/news/*.jsonl,
// monta as séries (Build) e grava site/data/trends.js (HUB_TRENDS).
package trends

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/jsonio"
)

// Options configura a geração.
type Options struct {
	HistoryDir string // "history"
	SiteDir    string // "site"
	Now        time.Time
}

// Run lê o histórico, monta as tendências e grava site/data/trends.js.
// Devolve o total de posts de ransomware considerados.
func Run(o Options) (int, error) {
	rw, err := readRansomware(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	news, err := readNews(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	res := Build(rw, news, o.Now)
	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "ransomware", Value: res.Ransomware},
		{Key: "news", Value: res.News},
	}
	path := filepath.Join(o.SiteDir, "data", "trends.js")
	if err := jsonio.WriteJS(path, "HUB_TRENDS", out); err != nil {
		return 0, err
	}
	return res.Ransomware.TotalPosts, nil
}

// eachLine lê cada linha não vazia de um *.jsonl e chama fn com o JSON bruto.
func eachLine(dir, set string, fn func([]byte)) error {
	files, err := filepath.Glob(filepath.Join(dir, set, "*.jsonl"))
	if err != nil {
		return err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			fn(line)
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	return nil
}

func readRansomware(dir string) ([]RWRec, error) {
	var recs []RWRec
	err := eachLine(dir, "ransomware", func(line []byte) {
		var r struct {
			Discovered string `json:"discovered"`
			Group      string `json:"group"`
			Sector     string `json:"sector"`
			Country    string `json:"country"`
		}
		if json.Unmarshal(line, &r) != nil {
			return
		}
		recs = append(recs, RWRec{
			Discovered: parseTime(r.Discovered),
			Group:      r.Group, Sector: r.Sector, Country: r.Country,
		})
	})
	return recs, err
}

func readNews(dir string) ([]NewsRec, error) {
	var recs []NewsRec
	err := eachLine(dir, "news", func(line []byte) {
		var r struct {
			FirstSeen string   `json:"first_seen"`
			Published string   `json:"published"`
			Team      string   `json:"team"`
			Tags      []string `json:"tags"`
		}
		if json.Unmarshal(line, &r) != nil {
			return
		}
		// first_seen (edição) é quando entrou na newsletter; published como reforço
		d := parseTime(r.FirstSeen)
		if d.IsZero() {
			d = parseTime(r.Published)
		}
		recs = append(recs, NewsRec{Date: d, Team: r.Team, Tags: r.Tags})
	})
	return recs, err
}

// parseTime aceita ISO completo ("2026-12-04T14:16:45Z") ou só data ("2026-12-04").
func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	if len(s) >= 10 {
		if t, err := time.Parse("2006-01-02", s[:10]); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
