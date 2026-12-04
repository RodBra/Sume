package underground

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/RodBra/Sume/internal/fetch"
	"github.com/RodBra/Sume/internal/jsonio"
)

// handles do Telegram: letras, dígitos e "_" (barreira extra antes de montar a URL).
var handleRe = regexp.MustCompile(`^[A-Za-z0-9_]{3,64}$`)

// Options configura a geração.
type Options struct {
	HistoryDir  string               // "history"
	SiteDir     string               // "site"
	Now         time.Time            //
	HideVictims bool                 // showVictimNames=false → redige nomes de vítimas dos sinais publicados
	Logf        func(string, ...any) // opcional (nil = silencioso)
}

const (
	maxPageBytes   = 3 << 20 // páginas t.me/s/ ~130 KB; folga ampla
	msgsPerChannel = 12      // posts recentes considerados por canal
	maxSignals     = 48      // teto de sinais publicados
	maxAgeDays     = 45      // ignora posts mais antigos (fixados/promocionais velhos)
	minTextRunes   = 15      // ignora posts curtos demais ("available", nomes truncados)
)

// Run coleta os canais públicos, cruza com o histórico de notícias e grava
// site/data/underground.js (HUB_UNDERGROUND). Devolve o número de sinais publicados.
func Run(o Options) (int, error) {
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	corpus, err := readNewsCorpus(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	ransom, err := readRansomwareCorpus(o.HistoryDir)
	if err != nil {
		return 0, err
	}
	corpus = append(corpus, ransom...)

	var signals []Signal
	var actorTexts []string // conteúdo de canais de ator: SÓ corroboração, nunca publicado
	seen := map[string]bool{}
	cutoff := o.Now.AddDate(0, 0, -maxAgeDays).Format("2006-01-02")

	for _, ch := range channels {
		msgs, ok := fetchChannel(ch.Handle, logf)
		if !ok {
			continue
		}
		n := 0
		for _, m := range msgs {
			if n >= msgsPerChannel {
				break
			}
			// pula posts fixados/promocionais antigos e textos curtos demais (ruído)
			if m.Date == "" || m.Date < cutoff || len([]rune(strings.TrimSpace(m.Text))) < minTextRunes {
				continue
			}
			if ch.Kind == KindActor {
				actorTexts = append(actorTexts, m.Text)
				n++
				continue
			}
			if m.Text == "" || seen[m.Link] {
				continue
			}
			seen[m.Link] = true
			signals = append(signals, Signal{
				Title:  firstSentence(m.Text, 90),
				Text:   m.Text,
				Source: ch.Handle,
				Link:   m.Link,
				Date:   m.Date,
				kind:   ch.Kind,
			})
			n++
		}
		logf("underground: %s ok (%d posts)", ch.Handle, n)
	}

	signals = Build(signals, corpus, actorTexts, Params{})
	if len(signals) > maxSignals {
		signals = signals[:maxSignals]
	}
	if o.HideVictims { // showVictimNames=false: tira nomes de vítimas dos sinais antes de publicar
		signals = RedactVictims(signals)
	}

	out := jsonio.Ordered{
		{Key: "generated", Value: o.Now.UTC().Format("2006-01-02T15:04:05Z")},
		{Key: "total", Value: len(signals)},
		{Key: "counts", Value: Counts(signals)},
		{Key: "sources", Value: channels},
		{Key: "signals", Value: signals},
	}
	path := filepath.Join(o.SiteDir, "data", "underground.js")
	if err := jsonio.WriteJS(path, "HUB_UNDERGROUND", out); err != nil {
		return 0, err
	}
	return len(signals), nil
}

// fetchChannel busca o preview web público e devolve as mensagens (recentes primeiro).
// ok=false se o handle é inválido, o canal não é público (redireciona p/ fora de /s/), deu erro, ou não tem posts.
// Usa o cliente comum (não o Safe/SSRF-hardened) porque o host é fixo e confiável (t.me) e o Safe
// disca só o 1º IP resolvido — o que falha quando o t.me resolve IPv6 primeiro numa rede sem v6.
func fetchChannel(handle string, logf func(string, ...any)) ([]Message, bool) {
	if !handleRe.MatchString(handle) {
		logf("underground: handle inválido %q (pulado)", handle)
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	resp, err := fetch.Get(ctx, "https://t.me/s/"+handle, maxPageBytes)
	if err != nil {
		logf("underground: %s falhou: %v", handle, err)
		return nil, false
	}
	if !strings.Contains(resp.URL, "/s/") {
		logf("underground: %s sem preview público (pulado)", handle)
		return nil, false
	}
	msgs := ParseChannel(resp.Body)
	// o preview lista do mais antigo (topo) ao mais recente (fim): inverte p/ recentes primeiro.
	for i, j := 0, len(msgs)-1; i < j; i, j = i+1, j-1 {
		msgs[i], msgs[j] = msgs[j], msgs[i]
	}
	return msgs, len(msgs) > 0
}

// readNewsCorpus lê todos os history/news/*.jsonl para []CorpusItem (cruzamento mainstream).
func readNewsCorpus(dir string) ([]CorpusItem, error) {
	files, err := filepath.Glob(filepath.Join(dir, "news", "*.jsonl"))
	if err != nil {
		return nil, err
	}
	var items []CorpusItem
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
			}
			if json.Unmarshal(line, &rec) != nil {
				continue
			}
			date := rec.FirstSeen
			if len(rec.Published) >= 10 {
				date = rec.Published[:10]
			}
			items = append(items, CorpusItem{
				Title: rec.Title, Source: rec.Source, Link: rec.Link, Date: date, Kind: "mainstream",
			})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// readRansomwareCorpus lê history/ransomware/*.jsonl (vítimas publicadas em leak sites) para
// cruzar reivindicações underground com o rastreador de ransomware da Sumé.
func readRansomwareCorpus(dir string) ([]CorpusItem, error) {
	files, err := filepath.Glob(filepath.Join(dir, "ransomware", "*.jsonl"))
	if err != nil {
		return nil, err
	}
	var items []CorpusItem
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
				Victim     string `json:"victim"`
				Group      string `json:"group"`
				Discovered string `json:"discovered"`
				FirstSeen  string `json:"first_seen"`
			}
			if json.Unmarshal(line, &rec) != nil || rec.Victim == "" {
				continue
			}
			date := rec.FirstSeen
			if len(rec.Discovered) >= 10 {
				date = rec.Discovered[:10]
			} else if len(date) >= 10 {
				date = date[:10]
			}
			items = append(items, CorpusItem{
				Title: rec.Victim + " " + rec.Group, Source: "Rastreador de ransomware (RansomLook)",
				Date: date, Kind: "tracker",
			})
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}
