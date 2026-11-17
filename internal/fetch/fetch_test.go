package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// Mesmos casos do teste da versão PowerShell + os que o Go passou a cobrir.
func TestIsPublic(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "10.0.0.5": false, "172.16.3.4": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false,
		"198.18.0.1": false, "::1": false, "::": false, "fe80::1": false, "fc00::1": false, "fd12::1": false,
		"::ffff:127.0.0.1": false, "::ffff:8.8.8.8": true, "64:ff9b::7f00:1": false, "2002:7f00:1::1": false,
	}
	for s, want := range cases {
		if got := IsPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublic(%s) = %v, quero %v", s, got, want)
		}
	}
}

func TestSafeRefusesPolicy(t *testing.T) {
	s := NewSafe(SafeOptions{})
	ctx := context.Background()
	for _, u := range []string{"http://example.com/x.jpg", "file:///C:/Windows/win.ini", "ftp://x/y", "https://127.0.0.1/x", "https://localhost/", "https://169.254.169.254/latest/meta-data/"} {
		if _, err := s.Get(ctx, u, 1000, ""); err == nil {
			t.Errorf("%s deveria ser recusado", u)
		} else if !errors.Is(err, ErrBlocked) && !strings.Contains(err.Error(), "inválida") {
			t.Logf("%s recusado por outro motivo: %v", u, err)
		}
	}
}

// Servidor local real: com a política padrão a conexão é recusada NO DIAL (o IP 127.0.0.1 é checado
// na hora de conectar); liberando loopback só para o teste, verifica teto de bytes e redirects.
func TestSafeAgainstLocalServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/img", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("x", 100))) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("x", 5000))) })
	mux.HandleFunc("/to-http", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/", http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	ctx := context.Background()

	strict := NewSafe(SafeOptions{TLS: srv.Client().Transport.(*http.Transport).TLSClientConfig})
	if _, err := strict.Get(ctx, srv.URL+"/img", 1000, ""); !errors.Is(err, ErrBlocked) {
		t.Fatalf("servidor em 127.0.0.1 deveria ser bloqueado no dial, veio: %v", err)
	}

	lab := NewSafe(SafeOptions{TLS: srv.Client().Transport.(*http.Transport).TLSClientConfig,
		AllowAddr: func(a netip.Addr) bool { return a.IsLoopback() }})
	if r, err := lab.Get(ctx, srv.URL+"/img", 1000, ""); err != nil || len(r.Body) != 100 {
		t.Fatalf("busca normal falhou: %v", err)
	}
	if _, err := lab.Get(ctx, srv.URL+"/big", 1000, ""); err == nil || !strings.Contains(err.Error(), "maior que") {
		t.Errorf("teto de bytes não aplicado: %v", err)
	}
	if _, err := lab.Get(ctx, srv.URL+"/to-http", 1000, ""); !errors.Is(err, ErrBlocked) {
		t.Errorf("redirect para http deveria ser bloqueado: %v", err)
	}
	if _, err := lab.Get(ctx, srv.URL+"/loop", 1000, ""); !errors.Is(err, ErrBlocked) {
		t.Errorf("loop de redirect deveria parar: %v", err)
	}
}

// 202 vazio (CDN preparando) e 429 são temporários: Get tenta de novo e entrega a resposta boa.
func TestGetRetriesTemporary(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if calls == 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte("<rss/>"))
	}))
	defer srv.Close()
	r, err := Get(context.Background(), srv.URL, 0)
	if err != nil || string(r.Body) != "<rss/>" || calls != 3 {
		t.Fatalf("esperava sucesso na 3ª tentativa: calls=%d err=%v", calls, err)
	}
}
