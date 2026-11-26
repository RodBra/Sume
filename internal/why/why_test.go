package why

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		// frase normal passa intacta
		{"Permite que um atacante autenticado leia tokens MCP de outros usuários.",
			"Permite que um atacante autenticado leia tokens MCP de outros usuários."},
		// tira markdown e remove <script> com conteúdo (text.Clean), colapsa espaço
		{"Expõe **segredos** via <script>alert(1)</script> no endpoint de debug.",
			"Expõe segredos via no endpoint de debug."},
		// remove URL colada (e colapsa o espaço que sobra)
		{"Afeta o vLLM; detalhes em https://evil.example/x?a=1 agora mesmo aqui.",
			"Afeta o vLLM; detalhes em agora mesmo aqui."},
		// curta demais → recusada
		{"ok", ""},
		// vazia → recusada
		{"   ", ""},
	}
	for _, c := range cases {
		if got := sanitize(c.in); got != c.want {
			t.Errorf("sanitize(%q)\n  = %q\n  quer %q", c.in, got, c.want)
		}
	}
}

func TestSanitizeClampsAndStripsNewlines(t *testing.T) {
	long := "Uma falha de SSRF no servidor MCP deixa um usuário autenticado alcançar recursos internos da rede " +
		"e isso continua por muitas e muitas palavras extras só para ultrapassar o limite de cento e oitenta runas com folga total."
	got := sanitize(long)
	if r := []rune(got); len(r) > 181 || !strings.HasSuffix(got, "…") {
		t.Errorf("não cortou em limite de palavra: %d runas, %q", len(r), got)
	}
	if strings.ContainsAny(got, "\n\r") {
		t.Errorf("sobrou quebra de linha: %q", got)
	}
	// quebras de linha viram espaço único
	if sanitize("linha um\n\nlinha dois com texto suficiente aqui") != "linha um linha dois com texto suficiente aqui" {
		t.Errorf("quebras não colapsaram: %q", sanitize("linha um\n\nlinha dois com texto suficiente aqui"))
	}
}

func TestLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:11434", "http://localhost:11434"} {
		if err := loopback(ok); err != nil {
			t.Errorf("%s devia ser aceito: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://10.0.0.5:11434", "https://127.0.0.1", "ftp://x", "nonsense"} {
		if err := loopback(bad); err == nil {
			t.Errorf("%s devia ser recusado", bad)
		}
	}
}
