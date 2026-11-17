package jsonio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type sample struct {
	Title string   `json:"title"`
	Tags  []string `json:"tags"`
	Note  string   `json:"note,omitempty"`
}

func TestWriteJSAndReadBack(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "data", "news.js")
	in := map[string]any{"generated": "2026-11-16T21:00:00Z", "items": []sample{{Title: "A <b> & \"c\" — ação", Tags: []string{"LLM01"}}}}
	if err := WriteJS(p, "HUB_NEWS", in); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	s := string(raw)
	if !strings.HasPrefix(s, "window.HUB_NEWS = {") || !strings.HasSuffix(s, "};\n") {
		t.Fatalf("formato inesperado: %q", s)
	}
	if escaped := "\\" + "u003c"; strings.Contains(s, escaped) || !strings.Contains(s, "<b>") { // "<" tem que sair cru, não como <
		t.Errorf("não deveria escapar < (o PowerShell não escapava e o site usa textContent)")
	}
	var back struct {
		Generated string   `json:"generated"`
		Items     []sample `json:"items"`
	}
	if err := ReadJS(p, &back); err != nil {
		t.Fatal(err)
	}
	if back.Items[0].Title != "A <b> & \"c\" — ação" {
		t.Errorf("ida e volta alterou o texto: %q", back.Items[0].Title)
	}
	if err := WriteJS(p, "x; alert(1)//", in); err == nil {
		t.Errorf("nome de variável perigoso deveria ser recusado")
	}
}

// O site atual lê os .js gerados pelo PowerShell: os gerados pelo Go precisam ter o mesmo conteúdo JSON.
func TestReadsPowerShellOutput(t *testing.T) {
	for _, f := range []string{"news.js", "threats.js"} {
		p := filepath.Join("..", "..", "site", "data", f)
		var v map[string]any
		if err := ReadJS(p, &v); err != nil {
			t.Skip(f, err)
		}
		dir := t.TempDir()
		out := filepath.Join(dir, f)
		if err := WriteJS(out, "X", v); err != nil {
			t.Fatal(err)
		}
		var again map[string]any
		if err := ReadJS(out, &again); err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(again)
		if string(a) != string(b) {
			t.Errorf("%s: conteúdo mudou ao regravar pelo Go", f)
		}
	}
}

func TestReadJSONMissingAndBOM(t *testing.T) {
	var v []int
	if err := ReadJSON(filepath.Join(t.TempDir(), "nao-existe.json"), &v); err != nil || v != nil {
		t.Errorf("arquivo ausente deveria ser ignorado: %v", err)
	}
	p := filepath.Join(t.TempDir(), "bom.json")
	os.WriteFile(p, []byte("\xef\xbb\xbf[1,2]"), 0o644)
	if err := ReadJSON(p, &v); err != nil || len(v) != 2 {
		t.Errorf("BOM do PowerShell 5.1 deveria ser aceito: %v %v", err, v)
	}
}

func TestWriteLegivelPorTodos(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissões Unix")
	}
	p := filepath.Join(t.TempDir(), "x.json")
	if err := WriteJSON(p, map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("permissão: %v %v", st.Mode().Perm(), err)
	}
}
