package news

import (
	"strings"
	"testing"
)

func TestNetworkAlert(t *testing.T) {
	tests := []struct {
		name            string
		attempted, fail int
		wantAlert       bool
	}{
		{"nada tentado", 0, 0, false},
		{"sem falhas", 40, 0, false},
		{"falha esporádica (1/40)", 40, 1, false},
		{"flaky abaixo do limiar (23/40)", 40, 23, false},
		{"exatamente 60% (24/40)", 40, 24, true},
		{"quase tudo (38/39, OSV não falha duro)", 39, 38, true},
		{"queda total (40/40)", 40, 40, true},
	}
	for _, tt := range tests {
		got := NetworkAlert(tt.attempted, tt.fail)
		if (got != "") != tt.wantAlert {
			t.Errorf("%s: NetworkAlert(%d,%d) = %q; queria alerta=%v", tt.name, tt.attempted, tt.fail, got, tt.wantAlert)
		}
		if tt.wantAlert && !strings.Contains(got, "ALERTA DE REDE") {
			t.Errorf("%s: alerta sem o rótulo esperado: %q", tt.name, got)
		}
	}
}

func TestEscapeData(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"a b", "a%20b"},
		{"LLM security", "LLM%20security"},
		{"c++", "c%2B%2B"},
		{"a b+c", "a%20b%2Bc"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := escapeData(tt.in); got != tt.want {
			t.Errorf("escapeData(%q) = %q; want %q", tt.in, got, tt.want)
		}
	}
}

func TestNormKey(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"HTTPS://A.COM/", "https://a.com"},
		{"Foo//", "foo"},
		{"abc", "abc"},
		{"/", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := normKey(tt.in); got != tt.want {
			t.Errorf("normKey(%q) = %q; want %q", tt.in, got, tt.want)
		}
	}
}

func TestSiteBase(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://rodbra.github.io/Sume/", "https://rodbra.github.io/Sume/"},
		{"https://rodbra.github.io/Sume", "https://rodbra.github.io/Sume/"},
		{"http://x.com", "http://x.com/"},
		{"  https://x.com/a/  ", "https://x.com/a/"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := siteBase(tt.in)
			if err != nil {
				t.Errorf("siteBase(%q) returned error: %v", tt.in, err)
			} else if got != tt.want {
				t.Errorf("siteBase(%q) = %q; want %q", tt.in, got, tt.want)
			}
		})
	}
	invalidTests := []string{
		"ftp://x.com/",
		"https://x.com/?q=1",
		"https://x.com/#frag",
		"notaurl",
		"https://",
	}
	for _, tt := range invalidTests {
		t.Run(tt, func(t *testing.T) {
			_, err := siteBase(tt)
			if err == nil {
				t.Errorf("siteBase(%q) should have returned an error", tt)
			}
		})
	}
}

func TestItemDate(t *testing.T) {
	tests := []struct {
		item Item
		want string
	}{
		{Item{Published: "Mon, 16 Nov 2026 21:00:00 GMT"}, "2026-11-16T21:00:00Z"},
		{Item{Published: "", Edition: "2026-11-18"}, "2026-11-18T00:00:00Z"},
		{Item{Published: "garbage", Edition: "2026-11-18"}, "2026-11-18T00:00:00Z"},
	}
	for _, tt := range tests {
		got := itemDate(tt.item).UTC().Format("2006-01-02T15:04:05Z")
		if got != tt.want {
			t.Errorf("itemDate(%v) = %q; want %q", tt.item, got, tt.want)
		}
	}
	// Published e Edition inválidos → tempo zero.
	if d := itemDate(Item{Published: "garbage", Edition: "garbage"}); !d.IsZero() {
		t.Errorf("itemDate com data inválida deveria ser zero, veio %v", d)
	}
}
