package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewOllamaLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434"} {
		if _, err := NewOllama(ok, "m", http.DefaultClient); err != nil {
			t.Errorf("%s devia ser aceito: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://10.0.0.5:11434", "https://127.0.0.1", "http://ollama.example.com:11434", "ftp://x", "nonsense"} {
		if _, err := NewOllama(bad, "m", http.DefaultClient); err == nil {
			t.Errorf("%s devia ser recusado", bad)
		}
	}
	if _, err := NewOllama("http://127.0.0.1:11434", "", http.DefaultClient); err == nil {
		t.Error("modelo vazio devia ser recusado")
	}
}

func TestNewCloudflareRequiresCreds(t *testing.T) {
	cases := [][3]string{{"", "tok", "mdl"}, {"acct", "", "mdl"}, {"acct", "tok", ""}}
	for _, c := range cases {
		if _, err := NewCloudflare(c[0], c[1], c[2], http.DefaultClient); err == nil {
			t.Errorf("creds incompletas %v deviam ser recusadas", c)
		}
	}
	if _, err := NewCloudflare("acct", "tok", "@cf/x", http.DefaultClient); err != nil {
		t.Errorf("creds completas: %v", err)
	}
}

func TestNewDispatch(t *testing.T) {
	c, err := New(ClientConfig{Provider: "ollama", Endpoint: "http://127.0.0.1:11434", Model: "qwen3:4b", HTTP: http.DefaultClient})
	if err != nil || c.Name() != "ollama:qwen3:4b" {
		t.Errorf("ollama dispatch: %v %q", err, c.Name())
	}
	c, err = New(ClientConfig{Provider: "cloudflare", CFAccount: "a", CFToken: "t", CFModel: "@cf/m", HTTP: http.DefaultClient})
	if err != nil || c.Name() != "cloudflare:@cf/m" {
		t.Errorf("cloudflare dispatch: %v %q", err, c.Name())
	}
	if _, err := New(ClientConfig{Provider: "bogus"}); err == nil {
		t.Error("provedor desconhecido devia falhar")
	}
}

func TestOllamaChatAndReady(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "qwen3:4b"}}})
		case "/api/ps":
			json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{}})
		case "/api/chat":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["format"]; !ok {
				t.Error("chat sem format/schema")
			}
			json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": `{"pt":"oi"}`}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c, err := NewOllama(srv.URL, "qwen3:4b", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Ready(context.Background()); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	out, err := c.Chat(context.Background(), Opts{System: "s", User: "u", Schema: json.RawMessage(`{"type":"object"}`), MaxTokens: 10, NumCtx: 2048})
	if err != nil || out != `{"pt":"oi"}` {
		t.Errorf("Chat = %q, %v", out, err)
	}
}

func TestOllamaReadyBusy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "qwen3:4b"}}})
		case "/api/ps": // outro modelo carregado → ocupado
			json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "outro:30b"}}})
		}
	}))
	defer srv.Close()
	c, _ := NewOllama(srv.URL, "qwen3:4b", srv.Client())
	if err := c.Ready(context.Background()); err == nil || !strings.Contains(err.Error(), "ocupado") {
		t.Errorf("GPU ocupada devia bloquear: %v", err)
	}
}

func TestCloudflareChat(t *testing.T) {
	// response como string JSON
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("sem Bearer: %q", r.Header.Get("Authorization"))
		}
		if !strings.Contains(r.URL.Path, "/accounts/acct/ai/run/@cf/m") {
			t.Errorf("url errada: %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"response": `{"pt":"olá"}`}})
	}))
	defer srv.Close()
	c, _ := NewCloudflare("acct", "tok", "@cf/m", srv.Client())
	out, err := chatAgainst(c, srv.URL)
	if err != nil || out != `{"pt":"olá"}` {
		t.Errorf("Chat string = %q, %v", out, err)
	}
}

func TestCloudflareChatObjectAndError(t *testing.T) {
	// response como objeto (não string)
	srvObj := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"result":{"response":{"security":true}}}`))
	}))
	defer srvObj.Close()
	c, _ := NewCloudflare("acct", "tok", "@cf/m", srvObj.Client())
	out, err := chatAgainst(c, srvObj.URL)
	if err != nil || out != `{"security":true}` {
		t.Errorf("Chat objeto = %q, %v", out, err)
	}
	// success=false → erro
	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":false,"errors":[{"message":"token inválido"}]}`))
	}))
	defer srvErr.Close()
	c2, _ := NewCloudflare("acct", "tok", "@cf/m", srvErr.Client())
	if _, err := chatAgainst(c2, srvErr.URL); err == nil || !strings.Contains(err.Error(), "token inválido") {
		t.Errorf("success=false devia propagar o erro: %v", err)
	}
}

// chatAgainst força o cliente CF a falar com um servidor de teste (sobrescreve o host da base).
func chatAgainst(c Client, base string) (string, error) {
	cf := c.(*cloudflare)
	rt := roundTripTo(base)
	cf.hc = &http.Client{Transport: rt}
	return cf.Chat(context.Background(), Opts{System: "s", User: "u", MaxTokens: 10, Schema: json.RawMessage(`{"type":"object"}`)})
}

type roundTripTo string

func (b roundTripTo) RoundTrip(req *http.Request) (*http.Response, error) {
	base := string(b)
	u := req.URL
	// redireciona para o host do servidor de teste, preservando o path
	nu := base + u.Path
	nr, _ := http.NewRequestWithContext(req.Context(), req.Method, nu, req.Body)
	nr.Header = req.Header
	return http.DefaultClient.Do(nr)
}
