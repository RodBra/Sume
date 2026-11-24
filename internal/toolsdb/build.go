package toolsdb

import (
	"sort"
	"strings"
)

// ordem de exibição das categorias.
var categoryRank = map[string]int{"redteam": 0, "aitest": 1, "discovery": 2, "defense": 3}

// matchesTool diz se a notícia cita a ferramenta (título+resumo, sem caso).
func matchesTool(t *Tool, it Item) bool {
	if len(t.Match) == 0 {
		return false
	}
	hay := strings.ToLower(it.Title + " " + it.Summary)
	for _, term := range t.Match {
		if term != "" && strings.Contains(hay, term) {
			return true
		}
	}
	return false
}

// dedupSortRefs remove notícias repetidas (por link, senão título) e ordena da mais recente
// para a mais antiga.
func dedupSortRefs(refs []NewsRef) []NewsRef {
	seen := map[string]bool{}
	out := refs[:0]
	for _, r := range refs {
		key := r.Link
		if key == "" {
			key = r.Title
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date > out[j].Date })
	return out
}

// Build monta o catálogo final: cruza cada ferramenta com o histórico de notícias
// (menções, última aparição, até 3 notícias relacionadas) e ordena por destaque,
// categoria, menções e nome. Função pura (não toca disco) — testável.
func Build(items []Item) []Tool {
	out := make([]Tool, len(catalog))
	copy(out, catalog)
	for i := range out {
		t := &out[i]
		var refs []NewsRef
		for _, it := range items {
			if matchesTool(t, it) {
				refs = append(refs, NewsRef{Title: it.Title, Link: it.Link, Source: it.Source, Date: it.Date})
			}
		}
		refs = dedupSortRefs(refs)
		t.Mentions = len(refs)
		t.Match = nil // não vai pro JSON (já é `json:"-"`), zera por higiene
		if len(refs) > 0 {
			t.LastSeen = refs[0].Date
			if len(refs) > 3 {
				refs = refs[:3]
			}
			t.News = refs
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Featured != b.Featured {
			return a.Featured // destaque red team primeiro
		}
		if categoryRank[a.Category] != categoryRank[b.Category] {
			return categoryRank[a.Category] < categoryRank[b.Category]
		}
		if a.Mentions != b.Mentions {
			return a.Mentions > b.Mentions // mais cobertas primeiro
		}
		return a.Name < b.Name
	})
	return out
}

// FeaturedCount conta as ferramentas marcadas como destaque (red team).
func FeaturedCount(tools []Tool) int {
	n := 0
	for _, t := range tools {
		if t.Featured {
			n++
		}
	}
	return n
}
