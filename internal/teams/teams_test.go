package teams

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func loadRules(t *testing.T) *Rules {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "pilar1-intel", "sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Teams Config `json:"teams"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Teams)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Regressão de precisão: 90 papers rotulados à mão em 2026-11-16 (65 usados para ajustar as regras + 25 inéditos).
// Valores medidos na versão PowerShell: 84% no total, 72% nos inéditos, Red↔Blue trocado 1 vez.
func TestAccuracyLabeled(t *testing.T) {
	r := loadRules(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "labeled.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Title, Summary, Want, Set string }
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	var ok, okNew, nNew, swapped int
	for _, x := range rows {
		got := r.Get(x.Title, x.Summary, "research")
		if got == x.Want {
			ok++
		} else {
			t.Logf("want=%-6s got=%-6s %s", x.Want, got, x.Title)
		}
		if x.Set == "inedito" {
			nNew++
			if got == x.Want {
				okNew++
			}
		}
		if (got == "red" && x.Want == "blue") || (got == "blue" && x.Want == "red") {
			swapped++
		}
	}
	acc, accNew := float64(ok)/float64(len(rows)), float64(okNew)/float64(nNew)
	t.Logf("acerto total %d/%d = %.0f%% · inéditos %d/%d = %.0f%% · Red↔Blue trocado: %d", ok, len(rows), acc*100, okNew, nNew, accNew*100, swapped)
	if acc < 0.84 || accNew < 0.72 || swapped > 1 {
		t.Fatalf("precisão abaixo da medida na versão PowerShell (84%% / 72%% / ≤1 troca)")
	}
}

// Paridade com o PowerShell: cada notícia do arquivo já tem "team" calculado pelo lib/Teams.ps1 (tag ps-final).
func TestParityWithPowerShell(t *testing.T) {
	r := loadRules(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "pilar1-intel", "state", "news-archive.json"))
	if err != nil {
		t.Skip("sem news-archive.json:", err)
	}
	var items []struct{ Title, Summary, Group, Team string }
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatal(err)
	}
	diff := 0
	for _, it := range items {
		if got := r.Get(it.Title, it.Summary, it.Group); got != it.Team {
			diff++
			t.Errorf("PS=%-6s Go=%-6s [%s] %s", it.Team, got, it.Group, it.Title)
		}
	}
	t.Logf("%d notícias comparadas, %d diferenças", len(items), diff)
}
