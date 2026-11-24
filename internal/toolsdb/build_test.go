package toolsdb

import "testing"

func find(tools []Tool, id string) *Tool {
	for i := range tools {
		if tools[i].ID == id {
			return &tools[i]
		}
	}
	return nil
}

func TestBuildCrossRef(t *testing.T) {
	items := []Item{
		{Title: "garak ganha novas sondas de jailbreak", Source: "The Register", Link: "https://a", Date: "2026-11-20", Summary: "scanner de LLM"},
		{Title: "NVIDIA atualiza o scanner", Source: "THN", Link: "https://b", Date: "2026-11-22", Summary: "o garak agora cobre mais modelos"},
		{Title: "Notícia sem relação", Source: "X", Link: "https://c", Date: "2026-11-21", Summary: "ransomware genérico"},
	}
	tools := Build(items)
	g := find(tools, "garak")
	if g == nil {
		t.Fatal("garak sumiu do catálogo")
	}
	if g.Mentions != 2 {
		t.Fatalf("garak menções = %d, queria 2", g.Mentions)
	}
	if g.LastSeen != "2026-11-22" {
		t.Fatalf("garak lastSeen = %q, queria a notícia mais recente", g.LastSeen)
	}
	if len(g.News) == 0 || g.News[0].Date != "2026-11-22" {
		t.Fatalf("news deveria vir ordenada do mais recente; veio %+v", g.News)
	}
}

func TestBuildNoFalseMatch(t *testing.T) {
	// "CAI" sozinho não pode casar (só termos distintivos).
	items := []Item{{Title: "A tool CAI foi citada", Summary: "cai no chão", Link: "https://a", Date: "2026-11-20"}}
	tools := Build(items)
	if c := find(tools, "cai"); c == nil || c.Mentions != 0 {
		t.Fatalf("CAI casou por engano: %+v", c)
	}
}

func TestBuildMatchIsCaseInsensitive(t *testing.T) {
	items := []Item{{Title: "PyRIT e PYRIT e pyrit", Summary: "", Link: "https://a", Date: "2026-11-20"}}
	tools := Build(items)
	if p := find(tools, "pyrit"); p == nil || p.Mentions != 1 {
		t.Fatalf("PyRIT deveria casar sem caso: %+v", p)
	}
}

func TestBuildDedupRefs(t *testing.T) {
	items := []Item{
		{Title: "xbow nº1", Link: "https://same", Date: "2026-11-20"},
		{Title: "xbow nº1 (repost)", Link: "https://same", Date: "2026-11-21"},
	}
	tools := Build(items)
	x := find(tools, "xbow")
	if x == nil || x.Mentions != 1 {
		t.Fatalf("notícia repetida pelo mesmo link deveria contar 1: %+v", x)
	}
}

func TestBuildTopNewsCappedAt3(t *testing.T) {
	var items []Item
	for i, d := range []string{"2026-11-01", "2026-11-02", "2026-11-03", "2026-11-04", "2026-11-05"} {
		items = append(items, Item{Title: "garak update", Link: "https://u" + string(rune('a'+i)), Date: d})
	}
	tools := Build(items)
	g := find(tools, "garak")
	if g.Mentions != 5 {
		t.Fatalf("menções = %d, queria 5", g.Mentions)
	}
	if len(g.News) != 3 {
		t.Fatalf("news exibidas = %d, queria no máx 3", len(g.News))
	}
	if g.News[0].Date != "2026-11-05" {
		t.Fatalf("a 1ª news deveria ser a mais recente, veio %s", g.News[0].Date)
	}
}

func TestBuildFeaturedFirst(t *testing.T) {
	tools := Build(nil)
	if !tools[0].Featured {
		t.Fatalf("o 1º do catálogo deveria ser destaque (red team), veio %s", tools[0].ID)
	}
	// uma vez que os não-destaque começam, nenhum destaque pode reaparecer.
	seenNonFeatured := false
	for _, t2 := range tools {
		if !t2.Featured {
			seenNonFeatured = true
		} else if seenNonFeatured {
			t.Fatalf("destaque %s apareceu depois de não-destaque", t2.ID)
		}
	}
	if FeaturedCount(tools) == 0 {
		t.Fatal("nenhuma ferramenta marcada como destaque")
	}
}

func TestCatalogIntegrity(t *testing.T) {
	ids := map[string]bool{}
	for _, tl := range catalog {
		if tl.ID == "" || tl.Name == "" || tl.Desc == "" || tl.Link == "" {
			t.Fatalf("ferramenta com campo obrigatório vazio: %+v", tl)
		}
		if ids[tl.ID] {
			t.Fatalf("id duplicado: %s", tl.ID)
		}
		ids[tl.ID] = true
		if _, ok := categoryRank[tl.Category]; !ok {
			t.Fatalf("%s: categoria desconhecida %q", tl.ID, tl.Category)
		}
		switch tl.Team {
		case "red", "blue", "purple":
		default:
			t.Fatalf("%s: team inválido %q", tl.ID, tl.Team)
		}
	}
	for _, m := range milestones {
		if m.Date == "" || m.Title == "" || m.Body == "" {
			t.Fatalf("marco incompleto: %+v", m)
		}
		if m.Kind != "advance" && m.Kind != "alert" {
			t.Fatalf("marco com kind inválido: %q", m.Kind)
		}
	}
}
