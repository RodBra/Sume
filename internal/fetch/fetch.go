// Package fetch faz as requisições HTTP do hub.
//
//   - Get: fontes configuradas (feeds, APIs) — confiáveis por configuração; timeout, User-Agent e teto de tamanho.
//   - Safe: URLs vindas de conteúdo de terceiros (imagens, og:image de páginas). Port endurecido de
//     Invoke-SafeGet (pilar1-intel/lib/Images.ps1):
//     · só https, inclusive em cada redirect (máx. 3);
//     · o host é resolvido e TODOS os IPs precisam ser públicos; a conexão é feita no IP que foi
//     verificado — fecha o DNS rebinding que na versão PowerShell era risco aceito;
//     · sem proxy do ambiente (não dá para desviar a checagem por um proxy);
//     · teto de bytes lido do corpo (não confia em Content-Length).
package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// UserAgent identifica o coletor (sem dados pessoais).
const UserAgent = "Sume-Security-HUB-Collector/0.3 (+personal research digest)"

// Response é o resultado de uma busca.
type Response struct {
	Body        []byte
	ContentType string
	URL         string // URL final, depois de redirects
}

var plain = &http.Client{Timeout: 120 * time.Second}

// Get busca uma URL de fonte configurada (feed/API). maxBytes <= 0 → 64 MB.
func Get(ctx context.Context, rawURL string, maxBytes int64) (*Response, error) {
	return do(ctx, plain, rawURL, maxBytes, "")
}

// Safe é o cliente para URLs de terceiros.
type Safe struct {
	client *http.Client
	allow  func(netip.Addr) bool
}

// SafeOptions existe para testes (servidor local com certificado próprio).
type SafeOptions struct {
	Timeout   time.Duration
	AllowAddr func(netip.Addr) bool // padrão: IsPublic
	TLS       *tls.Config
}

// ErrBlocked indica destino recusado pela política (não é erro de rede).
var ErrBlocked = errors.New("destino bloqueado")

// NewSafe cria o cliente seguro.
func NewSafe(o SafeOptions) *Safe {
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	if o.AllowAddr == nil {
		o.AllowAddr = IsPublic
	}
	s := &Safe{allow: o.AllowAddr}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     o.TLS,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		// resolve, verifica e conecta no MESMO IP (sem janela entre checagem e conexão)
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: %s sem endereço", ErrBlocked, host)
			}
			for _, ip := range ips {
				if !s.allow(ip.Unmap()) {
					return nil, fmt.Errorf("%w: %s → %s não é público", ErrBlocked, host, ip)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
		},
	}
	s.client = &http.Client{
		Timeout:   o.Timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return fmt.Errorf("%w: redirects demais", ErrBlocked)
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect para %s", ErrBlocked, req.URL.Scheme)
			}
			return nil
		},
	}
	return s
}

// Get busca uma URL de terceiros com as regras do cliente seguro.
func (s *Safe) Get(ctx context.Context, rawURL string, maxBytes int64, accept string) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !u.IsAbs() {
		return nil, fmt.Errorf("URL inválida: %q", rawURL)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%w: só https (%s)", ErrBlocked, u.Scheme)
	}
	return do(ctx, s.client, rawURL, maxBytes, accept)
}

func do(ctx context.Context, c *http.Client, rawURL string, maxBytes int64, accept string) (*Response, error) {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("maior que %d bytes", maxBytes)
	}
	return &Response{Body: body, ContentType: resp.Header.Get("Content-Type"), URL: resp.Request.URL.String()}, nil
}

var blockedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/3"), // multicast + reservado + broadcast
}
var blockedV6 = []netip.Prefix{
	netip.MustParsePrefix("fc00::/7"),     // ULA
	netip.MustParsePrefix("fe80::/10"),    // link-local
	netip.MustParsePrefix("fec0::/10"),    // site-local (obsoleto)
	netip.MustParsePrefix("ff00::/8"),     // multicast
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64: aponta para IPv4 arbitrário
	netip.MustParsePrefix("2002::/16"),    // 6to4: idem
}

// IsPublic diz se o endereço pode ser destino de uma busca vinda de conteúdo de terceiros.
// Bloqueia loopback, privados, link-local (metadata de nuvem 169.254.169.254), CGNAT, multicast,
// reservados e prefixos IPv6 que embutem IPv4.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() {
		return false
	}
	list := blockedV6
	if a.Is4() {
		list = blockedV4
	}
	for _, p := range list {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
