// sume é o executável dos coletores do Sumé Security HUB (migração do PowerShell para Go em andamento).
//
//	sume news                                 coleta, deduplica e grava estado, digest e site/data/news.js
//	sume news -dry-run -out candidatos.json   só coleta e grava os candidatos, sem tocar em estado/site
//	sume rank                                 nota de destaque (0–10) por modelo local no Ollama → site/data/rank.js
//	sume why                                  frase "por que importa" PT-BR por modelo local → site/data/why.js
//	sume threats                              ransomware + grupos ATT&CK → site/data/threats.js
//	sume history                              acumula history/ (JSON Lines por mês, só cresce)
//	sume run [-commit] [-log arquivo]         as etapas em processos separados + commit/push só dos dados
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/RodBra/Sume/internal/atlasref"
	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/fetch"
	"github.com/RodBra/Sume/internal/history"
	"github.com/RodBra/Sume/internal/inforef"
	"github.com/RodBra/Sume/internal/jsonio"
	"github.com/RodBra/Sume/internal/news"
	"github.com/RodBra/Sume/internal/owaspref"
	"github.com/RodBra/Sume/internal/rank"
	"github.com/RodBra/Sume/internal/teams"
	"github.com/RodBra/Sume/internal/text"
	"github.com/RodBra/Sume/internal/threats"
	"github.com/RodBra/Sume/internal/toolsdb"
	"github.com/RodBra/Sume/internal/translate"
	"github.com/RodBra/Sume/internal/trends"
	"github.com/RodBra/Sume/internal/underground"
	"github.com/RodBra/Sume/internal/vulndb"
	"github.com/RodBra/Sume/internal/why"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "threats":
		if err := cmdThreats(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "history":
		if err := cmdHistory(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "rank":
		if err := cmdRank(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "why":
		if err := cmdWhy(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "translate":
		if err := cmdTranslate(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "owasp":
		if err := cmdOwasp(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "atlas":
		if err := cmdAtlas(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "infra":
		if err := cmdInfra(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "vulns":
		if err := cmdVulns(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "tools":
		if err := cmdTools(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "underground":
		if err := cmdUnderground(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "trends":
		if err := cmdTrends(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
	case "run":
		if err := cmdRun(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "erro:", err)
			os.Exit(1)
		}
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
	fmt.Fprintln(os.Stderr, "uso: sume news [-config pilar1-intel/sources.json] [-digests dir] [-state dir] [-site dir] [-lookback 7] [-dry-run -out arquivo.json]")
	fmt.Fprintln(os.Stderr, "     sume rank [-config pilar1-intel/sources.json] [-state dir] [-site dir] [-model nome] [-max 40]")
	fmt.Fprintln(os.Stderr, "     sume why [-config pilar1-intel/sources.json] [-state dir] [-site dir] [-model nome] [-max 40]")
	fmt.Fprintln(os.Stderr, "     sume translate [-config pilar1-intel/sources.json] [-state dir] [-site dir] [-model nome] [-max 10]")
	fmt.Fprintln(os.Stderr, "     sume threats [-config pilar1-intel/threats.json] [-state dir] [-site dir] [-refresh-attack] [-posts-file arquivo.json]")
	fmt.Fprintln(os.Stderr, "     sume history [-state dir] [-site dir] [-history dir] [-threats-config pilar1-intel/threats.json]")
	fmt.Fprintln(os.Stderr, "     sume owasp [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume atlas [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume infra [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume vulns [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume tools [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume underground [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume trends [-site dir] [-history dir]")
	fmt.Fprintln(os.Stderr, "     sume run [-root dir] [-commit] [-branch main] [-skip-news] [-skip-threats] [-skip-history] [-log arquivo]")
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
	digests := fs.String("digests", filepath.Join("pilar1-intel", "digests"), "pasta dos digests .md")
	state := fs.String("state", filepath.Join("pilar1-intel", "state"), "pasta de estado (seen.json, news-archive.json)")
	site := fs.String("site", "site", "pasta do site (grava data/news.js)")
	fs.Parse(args)
	cfg, err := config.LoadSources(*cfgPath)
	if err != nil {
		return err
	}
	if !*dry {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		start := time.Now()
		opts := news.Options{Config: cfg, DigestDir: *digests, StateDir: *state, SiteDir: *site, LookbackDays: *lookback, Now: start}
		if cfg.Images != nil {
			opts.ImageStep = news.NewImageStep(cfg.Images, *site, fetch.NewSafe(fetch.SafeOptions{}), start, 400*time.Millisecond)
		}
		sum, err := news.Run(ctx, opts)
		if err != nil {
			return err
		}
		fmt.Printf("Digest: %s (%d itens novos) · %.1fs\n", sum.DigestFile, sum.Fresh, time.Since(start).Seconds())
		for _, s := range sum.Stats {
			fmt.Printf("  %-45s %s\n", s.Name, s.Value)
		}
		for _, f := range sum.Failures {
			fmt.Println("  falha:", f)
		}
		if sum.Failed > 0 {
			fmt.Printf("Fontes: %d/%d falharam\n", sum.Failed, sum.Attempted)
		}
		if a := news.NetworkAlert(sum.Attempted, sum.Failed); a != "" {
			fmt.Println(a)
		}
		return nil
	}
	if *out == "" {
		return fmt.Errorf("-dry-run precisa de -out <arquivo>")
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
	if res.Failed > 0 {
		fmt.Printf("Fontes: %d/%d falharam\n", res.Failed, res.Attempted)
	}
	if a := news.NetworkAlert(res.Attempted, res.Failed); a != "" {
		fmt.Println(a)
	}
	return nil
}

func cmdThreats(args []string) error {
	fs := flag.NewFlagSet("threats", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join("pilar1-intel", "threats.json"), "caminho do threats.json")
	state := fs.String("state", filepath.Join("pilar1-intel", "state"), "pasta de estado")
	site := fs.String("site", "site", "pasta do site (grava data/threats.js)")
	refresh := fs.Bool("refresh-attack", false, "baixa o MITRE ATT&CK de novo mesmo com cache recente")
	posts := fs.String("posts-file", "", "lê os posts do RansomLook deste arquivo em vez da API (testes)")
	fs.Parse(args)
	cfg, err := threats.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	start := time.Now()
	sum, err := threats.Run(ctx, threats.Options{Config: cfg, StateDir: *state, SiteDir: *site, RefreshAttack: *refresh,
		PostsFile: *posts, Now: start, GroupPause: 700 * time.Millisecond})
	if err != nil {
		return err
	}
	fmt.Printf("Threats: %s · %.1fs\n", filepath.Join(*site, "data", "threats.js"), time.Since(start).Seconds())
	for _, s := range sum.Stats {
		fmt.Printf("  %-30s %v\n", s.Key, s.Value)
	}
	for _, f := range sum.Failures {
		fmt.Println("  falha:", f)
	}
	return nil
}

func cmdHistory(args []string) error {
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	state := fs.String("state", filepath.Join("pilar1-intel", "state"), "pasta de estado dos coletores")
	site := fs.String("site", "site", "pasta do site (lê data/news.js e data/threats.js)")
	hist := fs.String("history", "history", "pasta do histórico")
	tcfg := fs.String("threats-config", filepath.Join("pilar1-intel", "threats.json"), "threats.json (showVictimNames)")
	fs.Parse(args)
	sum, err := history.Run(history.Options{StateDir: *state, SiteDir: *site, HistoryDir: *hist, ThreatsConfig: *tcfg, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Println("Histórico:", *hist)
	fmt.Printf("  %-12s +%d registros\n  %-12s +%d registros\n  %-12s +%d registros\n  %-12s retrato de %s\n",
		"news", sum.News, "ransomware", sum.Ransomware, "mentions", sum.Mentions, "daily", sum.Daily)
	return nil
}

func cmdOwasp(args []string) error {
	fs := flag.NewFlagSet("owasp", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/owasp.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê news/*.jsonl)")
	cfgPath := fs.String("config", filepath.Join("pilar1-intel", "sources.json"), "sources.json (regra LLM03 p/ corrigir Excessive Agency falso na leitura)")
	max := fs.Int("max", 25, "itens listados por risco")
	fs.Parse(args)
	// Regra LLM03 atual: o histórico é só-cresce, então itens antigos podem ter "Excessive Agency" falso
	// (CVE em servidor MCP marcado só por mencionar "MCP"). Passamos a regex p/ retaguear na leitura.
	var eaRe string
	if cfg, err := config.LoadSources(*cfgPath); err == nil {
		for _, kv := range cfg.Tags {
			if kv.Key == "LLM03 Excessive Agency" {
				eaRe = kv.Value
				break
			}
		}
	}
	total, err := owaspref.Run(owaspref.Options{HistoryDir: *hist, SiteDir: *site, MaxPerRisk: *max, ExcessiveAgencyRe: eaRe, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Printf("Referência OWASP: site/data/owasp.js (%d incidentes por risco contabilizados)\n", total)
	return nil
}

func cmdAtlas(args []string) error {
	fs := flag.NewFlagSet("atlas", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/atlas.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê news/*.jsonl)")
	max := fs.Int("max", 25, "incidentes listados por técnica")
	fs.Parse(args)
	total, err := atlasref.Run(atlasref.Options{HistoryDir: *hist, SiteDir: *site, MaxPerTech: *max, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Printf("Referência ATLAS: site/data/atlas.js (%d incidentes por técnica contabilizados)\n", total)
	return nil
}

func cmdInfra(args []string) error {
	fs := flag.NewFlagSet("infra", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/infra.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê news/*.jsonl)")
	max := fs.Int("max", 25, "incidentes listados por classe")
	fs.Parse(args)
	total, err := inforef.Run(inforef.Options{HistoryDir: *hist, SiteDir: *site, MaxPerClass: *max, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Printf("Referência Infra: site/data/infra.js (%d incidentes por classe contabilizados)\n", total)
	return nil
}

func cmdVulns(args []string) error {
	fs := flag.NewFlagSet("vulns", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/vulns.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê news/*.jsonl)")
	fs.Parse(args)
	n, err := vulndb.Run(vulndb.Options{HistoryDir: *hist, SiteDir: *site, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Printf("Base de vulnerabilidades: site/data/vulns.js (%d vulns de tooling de IA catalogadas)\n", n)
	return nil
}

func cmdTrends(args []string) error {
	fs := flag.NewFlagSet("trends", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/trends.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê ransomware/*.jsonl e news/*.jsonl)")
	fs.Parse(args)
	n, err := trends.Run(trends.Options{HistoryDir: *hist, SiteDir: *site, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Printf("Tendências: site/data/trends.js (%d posts de ransomware agregados)\n", n)
	return nil
}

func cmdTools(args []string) error {
	fs := flag.NewFlagSet("tools", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/tools.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê news/*.jsonl)")
	fs.Parse(args)
	n, err := toolsdb.Run(toolsdb.Options{HistoryDir: *hist, SiteDir: *site, Now: time.Now()})
	if err != nil {
		return err
	}
	fmt.Printf("Avanços de IA para segurança: site/data/tools.js (%d ferramentas no catálogo)\n", n)
	return nil
}

func cmdUnderground(args []string) error {
	fs := flag.NewFlagSet("underground", flag.ExitOnError)
	site := fs.String("site", "site", "pasta do site (grava data/underground.js)")
	hist := fs.String("history", "history", "pasta do histórico (lê news/*.jsonl p/ cruzamento)")
	tcfg := fs.String("threats-config", filepath.Join("pilar1-intel", "threats.json"), "threats.json (showVictimNames)")
	fs.Parse(args)
	show := true // ausente/ilegível → mantém o comportamento atual (mostra)
	var tc struct {
		ShowVictimNames *bool `json:"showVictimNames"`
	}
	if jsonio.ReadJSON(*tcfg, &tc) == nil && tc.ShowVictimNames != nil {
		show = *tc.ShowVictimNames
	}
	n, err := underground.Run(underground.Options{
		HistoryDir: *hist, SiteDir: *site, Now: time.Now(), HideVictims: !show,
		Logf: func(f string, a ...any) { fmt.Printf(f+"\n", a...) },
	})
	if err != nil {
		return err
	}
	fmt.Printf("Sinais underground: site/data/underground.js (%d sinais)\n", n)
	return nil
}

// resolveAI decide o provedor de rank/why. "cloudflare" só vale com credenciais (env CF_ACCOUNT_ID/CF_AI_TOKEN)
// E o modelo presentes; senão cai em "ollama" (local) — preservando o comportamento de hoje (no Actions sem
// Ollama nem token, a etapa se pula e o cache carrega adiante). O token é um secret, nunca de arquivo.
func resolveAI(cfg *config.Sources) (provider, cfModel, cfAccount, cfToken string) {
	cfAccount = os.Getenv("CF_ACCOUNT_ID")
	cfToken = os.Getenv("CF_AI_TOKEN")
	if cfg.AI != nil {
		provider = cfg.AI.Provider
		if cfg.AI.Cloudflare != nil {
			cfModel = cfg.AI.Cloudflare.Model
		}
	}
	if provider == "cloudflare" && (cfAccount == "" || cfToken == "" || cfModel == "") {
		provider = "ollama"
	}
	return
}

func cmdRank(args []string) error {
	fs := flag.NewFlagSet("rank", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join("pilar1-intel", "sources.json"), "sources.json (bloco rank)")
	state := fs.String("state", filepath.Join("pilar1-intel", "state"), "pasta de estado (news-archive.json, rank.json)")
	site := fs.String("site", "site", "pasta do site (grava data/rank.js)")
	model := fs.String("model", "", "modelo do Ollama (padrão: rank.model)")
	max := fs.Int("max", 0, "teto de notícias avaliadas nesta execução (padrão: rank.maxPerRun)")
	fs.Parse(args)
	cfg, err := config.LoadSources(*cfgPath)
	if err != nil {
		return err
	}
	rc := cfg.Rank
	if rc == nil || (rc.Enabled != nil && !*rc.Enabled) {
		fmt.Println("Destaque por IA: desligado (sources.json → rank)")
		return nil
	}
	o := rank.Options{StateDir: *state, SiteDir: *site, Endpoint: rc.Endpoint, Model: rc.Model, Days: rc.Days, MaxPerRun: rc.MaxPerRun, Now: time.Now()}
	if o.Endpoint == "" {
		o.Endpoint = "http://127.0.0.1:11434"
	}
	if provider, cfModel, cfAccount, cfToken := resolveAI(cfg); provider == "cloudflare" {
		o.Provider, o.Model, o.CFAccount, o.CFToken = "cloudflare", cfModel, cfAccount, cfToken
	}
	if *model != "" {
		o.Model = *model
	}
	if *max > 0 {
		o.MaxPerRun = *max
	}
	sum, err := rank.Run(context.Background(), o)
	if err != nil {
		return err
	}
	if sum.Skipped != "" {
		fmt.Printf("Destaque por IA (%s): pulado — %s · %d pendente(s)\n", o.Model, sum.Skipped, sum.Pending)
	}
	fmt.Printf("Destaque por IA (%s): %d avaliada(s), %d falha(s), %d pendente(s), %d nota(s) no site · %.1fs\n",
		o.Model, sum.Scored, sum.Failed, sum.Pending, sum.Total, sum.Elapsed.Seconds())
	if sum.FirstErr != "" {
		fmt.Printf("  1ª falha: %s\n", sum.FirstErr)
	}
	for _, e := range sum.Examples {
		fmt.Println("  " + e)
	}
	return nil
}

func cmdWhy(args []string) error {
	fs := flag.NewFlagSet("why", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join("pilar1-intel", "sources.json"), "sources.json (bloco why, cai no rank)")
	state := fs.String("state", filepath.Join("pilar1-intel", "state"), "pasta de estado (news-archive.json, why.json)")
	site := fs.String("site", "site", "pasta do site (grava data/why.js)")
	model := fs.String("model", "", "modelo do Ollama (padrão: why.model ou rank.model)")
	max := fs.Int("max", 0, "teto de notícias por execução (padrão: why.maxPerRun)")
	fs.Parse(args)
	cfg, err := config.LoadSources(*cfgPath)
	if err != nil {
		return err
	}
	wc := cfg.Why
	if wc == nil || (wc.Enabled != nil && !*wc.Enabled) {
		fmt.Println("Por que importa (PT-BR): desligado (sources.json → why)")
		return nil
	}
	o := why.Options{StateDir: *state, SiteDir: *site, Endpoint: wc.Endpoint, Model: wc.Model, Days: wc.Days, MaxPerRun: wc.MaxPerRun, Now: time.Now()}
	if cfg.Rank != nil { // herda do rank o que o bloco why deixar vazio (mesmo modelo/endpoint, uma GPU só)
		if o.Model == "" {
			o.Model = cfg.Rank.Model
		}
		if o.Endpoint == "" {
			o.Endpoint = cfg.Rank.Endpoint
		}
	}
	if o.Endpoint == "" {
		o.Endpoint = "http://127.0.0.1:11434"
	}
	if provider, cfModel, cfAccount, cfToken := resolveAI(cfg); provider == "cloudflare" {
		o.Provider, o.Model, o.CFAccount, o.CFToken = "cloudflare", cfModel, cfAccount, cfToken
	}
	if *model != "" {
		o.Model = *model
	}
	if *max > 0 {
		o.MaxPerRun = *max
	}
	sum, err := why.Run(context.Background(), o)
	if err != nil {
		return err
	}
	if sum.Skipped != "" {
		fmt.Printf("Por que importa (%s): pulado — %s · %d pendente(s)\n", o.Model, sum.Skipped, sum.Pending)
	}
	fmt.Printf("Por que importa (%s): %d gerada(s), %d falha(s), %d pendente(s), %d no site · %.1fs\n",
		o.Model, sum.Written, sum.Failed, sum.Pending, sum.Total, sum.Elapsed.Seconds())
	for _, e := range sum.Examples {
		fmt.Println("  " + e)
	}
	return nil
}

func cmdTranslate(args []string) error {
	fs := flag.NewFlagSet("translate", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join("pilar1-intel", "sources.json"), "sources.json (bloco translate, cai no rank)")
	state := fs.String("state", filepath.Join("pilar1-intel", "state"), "pasta de estado (news-archive.json, translate.json)")
	site := fs.String("site", "site", "pasta do site (grava data/translate.js)")
	model := fs.String("model", "", "modelo do Ollama (padrão: translate.model ou rank.model)")
	max := fs.Int("max", 0, "teto de CHAMADAS por execução (padrão: translate.maxPerRun)")
	fs.Parse(args)
	cfg, err := config.LoadSources(*cfgPath)
	if err != nil {
		return err
	}
	tc := cfg.Translate
	if tc == nil || (tc.Enabled != nil && !*tc.Enabled) {
		fmt.Println("Tradução do resumo (PT/ES): desligada (sources.json → translate)")
		return nil
	}
	o := translate.Options{StateDir: *state, SiteDir: *site, Endpoint: tc.Endpoint, Model: tc.Model, Langs: tc.Langs, Days: tc.Days, MaxPerRun: tc.MaxPerRun, Now: time.Now()}
	if cfg.Rank != nil { // herda do rank o que o bloco translate deixar vazio (mesmo modelo/endpoint, uma GPU só)
		if o.Model == "" {
			o.Model = cfg.Rank.Model
		}
		if o.Endpoint == "" {
			o.Endpoint = cfg.Rank.Endpoint
		}
	}
	if o.Endpoint == "" {
		o.Endpoint = "http://127.0.0.1:11434"
	}
	if provider, cfModel, cfAccount, cfToken := resolveAI(cfg); provider == "cloudflare" {
		o.Provider, o.Model, o.CFAccount, o.CFToken = "cloudflare", cfModel, cfAccount, cfToken
	}
	if *model != "" {
		o.Model = *model
	}
	if *max > 0 {
		o.MaxPerRun = *max
	}
	sum, err := translate.Run(context.Background(), o)
	if err != nil {
		return err
	}
	if sum.Skipped != "" {
		fmt.Printf("Tradução do resumo (%s): pulada — %s · %d pendente(s)\n", o.Model, sum.Skipped, sum.Pending)
	}
	fmt.Printf("Tradução do resumo (%s): %d gerada(s), %d purgada(s), %d rejeitada(s) (→ original), %d falha(s), %d par(es) pendente(s), %d item(ns) no site · %.1fs\n",
		o.Model, sum.Written, sum.Scrubbed, sum.Rejected, sum.Failed, sum.Pending, sum.Total, sum.Elapsed.Seconds())
	if sum.FirstErr != "" {
		fmt.Printf("  1ª falha: %s\n", sum.FirstErr)
	}
	for _, e := range sum.Examples {
		fmt.Println("  " + e)
	}
	return nil
}
