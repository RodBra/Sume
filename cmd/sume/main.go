// sume é o executável dos coletores do Sumé Security HUB (migração do PowerShell para Go em andamento).
//
//	sume news -dry-run -out candidatos.json   coleta as fontes e grava os candidatos, sem tocar em estado/site
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/jsonio"
	"github.com/RodBra/Sume/internal/news"
	"github.com/RodBra/Sume/internal/teams"
	"github.com/RodBra/Sume/internal/text"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "news":
		if err := cmdNews(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso: sume news -dry-run -out <arquivo.json> [-config pilar1-intel/sources.json] [-lookback 7]")
	os.Exit(2)
}

// archiveItem tem os mesmos campos (e a mesma limpeza) que o PowerShell grava em state/news-archive.json.
type archiveItem struct {
	Group     string   `json:"group"`
	Source    string   `json:"source"`
	Title     string   `json:"title"`
	Link      string   `json:"link"`
	Published string   `json:"published"`
	Summary   string   `json:"summary"`
	Tags      []string `json:"tags"`
	ImageSrc  string   `json:"imageSrc,omitempty"`
	Team      string   `json:"team,omitempty"`
	Key       string   `json:"key"`
}

func cmdNews(args []string) error {
	fs := flag.NewFlagSet("news", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join("pilar1-intel", "sources.json"), "caminho do sources.json")
	lookback := fs.Int("lookback", 7, "janela em dias")
	dry := fs.Bool("dry-run", false, "só coleta e grava os candidatos (não toca em estado nem no site)")
	out := fs.String("out", "", "arquivo de saída do -dry-run")
	fs.Parse(args)
	if !*dry || *out == "" {
		return fmt.Errorf("por enquanto só o modo -dry-run -out <arquivo> existe (gravação de estado/site ainda é do PowerShell)")
	}

	cfg, err := config.LoadSources(*cfgPath)
	if err != nil {
		return err
	}
	rules, err := teams.New(cfg.Teams)
	if err != nil {
		return err
	}
	c, err := news.New(cfg, time.Now(), *lookback)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	start := time.Now()
	res := c.Collect(ctx)
	elapsed := time.Since(start)

	items := make([]archiveItem, 0, len(res.Items))
	for _, r := range res.Items {
		sum := text.Clean(r.Summary, 420)
		items = append(items, archiveItem{Group: r.Group, Source: r.Source, Title: text.Clean(r.Title, 220), Link: text.SafeURL(r.Link),
			Published: text.ISO(r.Date), Summary: sum, Tags: r.Tags, ImageSrc: text.SafeURL(r.Image),
			Team: rules.Get(text.Clean(r.Title, 220), sum, r.Group), Key: r.Key})
	}
	stats := map[string]string{}
	for _, s := range res.Stats {
		stats[s.Name] = s.Value
	}
	if err := jsonio.WriteJSON(*out, map[string]any{"elapsedMs": elapsed.Milliseconds(), "stats": stats, "failures": res.Failures, "items": items}); err != nil {
		return err
	}
	fmt.Printf("coleta em %.1fs · %d candidatos · %d falha(s)\n", elapsed.Seconds(), len(items), len(res.Failures))
	for _, s := range res.Stats {
		fmt.Printf("  %-45s %s\n", s.Name, s.Value)
	}
	for _, f := range res.Failures {
		fmt.Println("  falha:", f)
	}
	return nil
}
