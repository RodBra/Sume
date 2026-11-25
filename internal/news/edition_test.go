package news

import (
	"testing"
	"time"
)

func TestEditionDate0800Window(t *testing.T) {
	cases := []struct {
		rfc3339 string
		want    string
	}{
		{"2026-11-24T08:00:00Z", "2026-11-24"}, // abre a edição do dia 24 às 08:00
		{"2026-11-24T07:59:00Z", "2026-11-23"}, // 1 min antes ainda é a edição do dia 23
		{"2026-11-24T23:30:00Z", "2026-11-24"}, // à noite do dia 24 → edição 24
		{"2026-11-25T06:00:00Z", "2026-11-24"}, // madrugada do dia 25 (antes das 08:00) → ainda edição 24
		{"2026-11-25T08:00:00Z", "2026-11-25"}, // 08:00 do dia 25 → edição 25
	}
	for _, c := range cases {
		tm, err := time.Parse(time.RFC3339, c.rfc3339)
		if err != nil {
			t.Fatalf("parse %q: %v", c.rfc3339, err)
		}
		if got := editionDate(tm, time.UTC); got != c.want {
			t.Errorf("editionDate(%s) = %q, queria %q", c.rfc3339, got, c.want)
		}
	}
}
