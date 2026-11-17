package news

import (
	"slices"
	"testing"
)

var order2026 = []string{"LLM01 Prompt Injection", "LLM02 Sensitive Info Disclosure", "LLM03 Excessive Agency",
	"LLM04 Supply Chain", "LLM05 Data/Model Poisoning", "LLM06 Unbounded Consumption", "LLM07 Misinformation",
	"LLM08 Hidden Context Exposure", "LLM09 Vector/Embedding", "LLM10 Improper Output Handling",
	"Infra: RCE", "Infra: SSRF", "Infra: SQLi", "Infra: Auth bypass"}

func TestMigrateTags(t *testing.T) {
	for old, neu := range owasp2025to2026 {
		if got := migrateTags([]string{old}, order2026); !slices.Equal(got, []string{neu}) {
			t.Errorf("%s → %v, quer %s", old, got, neu)
		}
		if !slices.Contains(order2026, neu) {
			t.Errorf("%s não está na ordem 2026", neu)
		}
	}
	cases := []struct{ in, want []string }{
		{[]string{"Infra: RCE", "LLM06 Excessive Agency", "LLM01 Prompt Injection"}, []string{"LLM01 Prompt Injection", "LLM03 Excessive Agency", "Infra: RCE"}},
		{[]string{"LLM06 Excessive Agency", "LLM03 Excessive Agency"}, []string{"LLM03 Excessive Agency"}}, // antiga + nova = uma só
		{[]string{"X", "LLM10 Unbounded Consumption"}, []string{"LLM06 Unbounded Consumption", "X"}},       // fora do config vai pro fim
		{[]string{}, []string{}},
	}
	for _, c := range cases {
		got := migrateTags(c.in, order2026)
		if !slices.Equal(got, c.want) {
			t.Errorf("%v → %v, quer %v", c.in, got, c.want)
		}
		if again := migrateTags(got, order2026); !slices.Equal(again, got) {
			t.Errorf("não idempotente: %v → %v", got, again)
		}
	}
}
