package news

// owasp.go: migração das tags OWASP Top 10 for LLM Applications da edição 2025 para a 2026 (publicada em
// 03/08/2026). A numeração mudou quase toda; sem migrar, o mesmo número teria significados diferentes no arquivo.

// owasp2025to2026: tag antiga → nova (só as que mudaram). Nenhum nome novo é chave, então aplicar 2× = 1×.
var owasp2025to2026 = map[string]string{
	"LLM03 Supply Chain":             "LLM04 Supply Chain",
	"LLM04 Data/Model Poisoning":     "LLM05 Data/Model Poisoning",
	"LLM05 Improper Output Handling": "LLM10 Improper Output Handling",
	"LLM06 Excessive Agency":         "LLM03 Excessive Agency",
	"LLM07 System Prompt Leakage":    "LLM08 Hidden Context Exposure",
	"LLM08 Vector/Embedding":         "LLM09 Vector/Embedding",
	"LLM09 Misinformation":           "LLM07 Misinformation",
	"LLM10 Unbounded Consumption":    "LLM06 Unbounded Consumption",
}

// migrateTags troca as tags 2025 pelas 2026, tira duplicatas e ordena como o bloco "tags" do config (order);
// tags fora do config vão para o fim, na ordem original.
func migrateTags(tags, order []string) []string {
	have := map[string]bool{}
	var rest []string
	for _, t := range tags {
		if n, ok := owasp2025to2026[t]; ok {
			t = n
		}
		if !have[t] {
			have[t] = true
			rest = append(rest, t)
		}
	}
	out := make([]string, 0, len(rest))
	inOrder := map[string]bool{}
	for _, t := range order {
		inOrder[t] = true
		if have[t] {
			out = append(out, t)
		}
	}
	for _, t := range rest {
		if !inOrder[t] {
			out = append(out, t)
		}
	}
	return out
}
