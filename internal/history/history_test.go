package history

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRunFormatoDoPowerShell(t *testing.T) {
	dir := t.TempDir()
	st, site, hist := filepath.Join(dir, "state"), filepath.Join(dir, "site"), filepath.Join(dir, "history")
	write(t, filepath.Join(dir, "threats.json"), `{"showVictimNames":true}`)
	write(t, filepath.Join(st, "news-archive.json"), `[{"edition":"2026-11-17","group":"research","source":"arXiv","title":"Agent's <tools> & more","link":"https://x.test/a","published":"2026-11-16T00:00:00Z","summary":"s","tags":[],"team":null},
	  {"edition":"2026-11-17","group":"aggregator","source":"S","title":"sem link","link":"","summary":"","tags":["T1"]}, null]`)
	write(t, filepath.Join(st, "ransom-posts.json"), `[{"discovered":"2026-10-26T13:37:13Z","group":"the gentlemen","victim":"Fictícia İnşaat","sector":"Construção","country":"Turquia"},{"group":"sem data"}]`)
	write(t, filepath.Join(st, "actor-mentions.json"), `[{"date":"2026-11-05T20:05:39Z","source":"DR","title":"APT29's","link":"https://x.test/m","apt":["G0016"]}]`)
	write(t, filepath.Join(site, "data", "news.js"), `window.HUB_NEWS = {"items":[{"edition":"2026-11-17","group":"research","team":"red","tags":["T1","T2"]},{"edition":"2026-11-17","group":"research","team":null,"tags":["T1"]},{"edition":"2026-11-16","group":"kev"}]};`)
	write(t, filepath.Join(site, "data", "threats.js"), `window.HUB_THREATS = {"windowDays":30,"ransomware":{"total":5,"prevTotal":4,"groupsActive":2,"daily":[1,3],"sectors":[{"name":"Saúde","count":2}],"countries":[],"sectorCoverage":2,"countryCoverage":0,"top":[{"rank":1,"name":"qilin","count":3,"daily":[1]}]},"apt":{"mentionsInWindow":1,"top":[{"rank":1,"id":"G0016","name":"APT29","count":1,"aliases":[]}]}};`)
	write(t, filepath.Join(hist, "daily", "2026.jsonl"), `{"date":"2026-11-17","updated_utc":"velho"}`+"\n"+`{"date":"2026-11-16","x":1}`+"\n")

	o := Options{StateDir: st, SiteDir: site, HistoryDir: hist, ThreatsConfig: filepath.Join(dir, "threats.json"), Now: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)}
	sum, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if sum.News != 2 || sum.Ransomware != 1 || sum.Mentions != 1 {
		t.Fatalf("contagens: %+v", sum)
	}
	news := read(t, filepath.Join(hist, "news", "2026-11.jsonl"))
	// aspas simples e < > & escapados (barra-u) como no ConvertTo-Json do 5.1; acentos não
	title := `"title":"Agent` + uesc('\'') + `s ` + uesc('<') + `tools` + uesc('>') + ` ` + uesc('&') + ` more"`
	if !strings.Contains(news, title) || strings.Contains(news, "'") || !strings.Contains(news, `"tags":[],"team":null}`) {
		t.Errorf("news fora do formato:\n%s", news)
	}
	// id do .NET Framework: İ não muda no ToLowerInvariant (strings.ToLower daria outro hash)
	if rw := read(t, filepath.Join(hist, "ransomware", "2026-10.jsonl")); !strings.HasPrefix(rw, `{"id":"a4cbb38a8cce2b43",`) || !strings.Contains(rw, `"sector":"Construção"`) {
		t.Errorf("ransomware: %s", rw)
	}
	if m := read(t, filepath.Join(hist, "mentions", "2026-11.jsonl")); !strings.Contains(m, `"apt":["G0016"],"ransom":[null]` /* ransom ausente: @($null) */) {
		t.Errorf("mentions: %s", m)
	}
	daily := read(t, filepath.Join(hist, "daily", "2026.jsonl"))
	want := `{"date":"2026-11-16","x":1}` + "\n" +
		`{"date":"2026-11-17","updated_utc":"2026-11-17T12:00:00Z","news":{"items_today":2,"by_group":{"research":2},"by_team":{"red":1},"by_tag":{"T1":2,"T2":1}},` +
		`"ransomware":{"posts_window":5,"posts_prev_window":4,"window_days":30,"groups_active":2,"posts_last_day":3,"top":[{"name":"qilin","count":3}],"sectors":[{"name":"Saúde","count":2}],"countries":[],"sector_coverage":2,"country_coverage":0},` +
		`"apt":{"mentions_window":1,"top":[{"id":"G0016","name":"APT29","count":1}]}}` + "\n"
	if daily != want {
		t.Errorf("daily:\n%s\nesperado:\n%s", daily, want)
	}

	// idempotente: segunda execução não acrescenta nada
	if sum, err = Run(o); err != nil || sum.News+sum.Ransomware+sum.Mentions != 0 {
		t.Fatalf("segunda execução: %+v %v", sum, err)
	}
}
