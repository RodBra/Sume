// Package llm abstrai o transporte até o modelo usado por internal/rank e internal/why.
// Dois provedores:
//   - Ollama (local): endpoint SÓ loopback; checa modelo baixado e GPU livre (não desaloja outro modelo).
//     É o padrão em dev. No Actions não há Ollama → Ready falha e a etapa se pula (cache carrega adiante).
//   - Cloudflare Workers AI (nuvem): endpoint externo AUTORIZADO (api.cloudflare.com), token via secret.
//     Destrava rank/why no pipeline da nuvem, onde não há GPU. Só ativa quando conta+token estão presentes.
//
// O parsing da resposta e a contenção de prompt injection (LLM01: schema, saneamento, texto como não confiável)
// ficam em rank/why — aqui só trafega a conversa e devolve o conteúdo (string) que o modelo produziu.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Opts é um pedido de chat.
type Opts struct {
	System      string
	User        string
	Temperature float64
	MaxTokens   int             // Ollama num_predict / Cloudflare max_tokens
	NumCtx      int             // só Ollama
	Schema      json.RawMessage // saída estruturada (JSON Schema); vazio → texto livre
}

// ClientConfig escolhe e configura um provedor.
type ClientConfig struct {
	Provider  string // "ollama" (padrão) | "cloudflare"
	Endpoint  string // Ollama: http://127.0.0.1:11434
	Model     string // Ollama: qwen3:4b
	CFAccount string // Cloudflare (env CF_ACCOUNT_ID)
	CFToken   string // Cloudflare (env CF_AI_TOKEN — secret)
	CFModel   string // Cloudflare: @cf/meta/llama-3.1-8b-instruct
	HTTP      *http.Client
}

// New constrói o cliente do provedor escolhido. "cloudflare" só quando pedido explicitamente
// (conta+token presentes); caso contrário, Ollama local.
func New(c ClientConfig) (Client, error) {
	switch c.Provider {
	case "cloudflare":
		return NewCloudflare(c.CFAccount, c.CFToken, c.CFModel, c.HTTP)
	case "", "ollama":
		return NewOllama(c.Endpoint, c.Model, c.HTTP)
	default:
		return nil, fmt.Errorf("provedor de IA desconhecido: %q", c.Provider)
	}
}

// Client fala com um provedor de modelo.
type Client interface {
	// Ready diz se dá para usar agora (modelo pronto, recursos livres/credenciais presentes).
	Ready(ctx context.Context) error
	// Chat envia system+user e devolve o conteúdo (esperado: um JSON conforme o Schema).
	Chat(ctx context.Context, o Opts) (string, error)
	// Name identifica o provedor/modelo para logs (ex.: "ollama:qwen3:4b").
	Name() string
}

// ---------------------------------------------------------------- Ollama (local, loopback)

type ollama struct {
	endpoint, model string
	hc              *http.Client
}

// NewOllama cria o cliente local. Recusa endpoint que não seja loopback (o texto de terceiros nunca sai da máquina).
func NewOllama(endpoint, model string, hc *http.Client) (Client, error) {
	endpoint = strings.TrimRight(endpoint, "/")
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		return nil, fmt.Errorf("endpoint do Ollama inválido: %q", endpoint)
	}
	h := u.Hostname()
	if h != "localhost" {
		if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("endpoint do Ollama precisa ser local (127.0.0.1/localhost): %q", endpoint)
		}
	}
	if model == "" {
		return nil, fmt.Errorf("modelo do Ollama não configurado")
	}
	return &ollama{endpoint: endpoint, model: model, hc: hc}, nil
}

func (c *ollama) Name() string { return "ollama:" + c.model }

func (c *ollama) names(ctx context.Context, path string) ([]string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", c.endpoint+path, nil)
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Ollama não respondeu em %s", c.endpoint)
	}
	defer res.Body.Close()
	var r struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("resposta inesperada do Ollama: %v", err)
	}
	out := make([]string, len(r.Models))
	for i, m := range r.Models {
		out[i] = m.Name
	}
	return out, nil
}

// Ready: modelo baixado (/api/tags) E nenhum OUTRO modelo carregado (/api/ps). Numa GPU pequena, carregar o nosso
// desalojaria o modelo em uso e os dois ficariam se alternando — ocupado → tenta na próxima execução.
func (c *ollama) Ready(ctx context.Context) error {
	tags, err := c.names(ctx, "/api/tags")
	if err != nil {
		return err
	}
	want := c.model
	if !strings.Contains(want, ":") {
		want += ":latest"
	}
	found := false
	for _, n := range tags {
		if n == want {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("modelo %s não está no Ollama (ollama pull %s)", c.model, c.model)
	}
	ps, err := c.names(ctx, "/api/ps")
	if err != nil {
		return err
	}
	for _, n := range ps {
		if n != c.model && n != c.model+":latest" {
			return fmt.Errorf("Ollama ocupado com %s — não desaloja; tenta na próxima execução", n)
		}
	}
	return nil
}

func (c *ollama) Chat(ctx context.Context, o Opts) (string, error) {
	opts := map[string]any{"temperature": o.Temperature, "num_predict": o.MaxTokens}
	if o.NumCtx > 0 {
		opts["num_ctx"] = o.NumCtx
	}
	body := map[string]any{
		"model": c.model,
		"messages": []map[string]string{
			{"role": "system", "content": o.System},
			{"role": "user", "content": o.User},
		},
		"stream":     false,
		"think":      false,
		"keep_alive": "2m", // libera a VRAM logo depois
		"options":    opts,
	}
	if len(o.Schema) > 0 {
		body["format"] = o.Schema
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", c.endpoint+"/api/chat", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("ollama /api/chat: %w", err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != 200 {
		return "", fmt.Errorf("ollama /api/chat: HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(data)))
	}
	var r struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return "", err
	}
	return r.Message.Content, nil
}

// ---------------------------------------------------------------- Cloudflare Workers AI (nuvem, autorizado)

type cloudflare struct {
	account, token, model string
	hc                    *http.Client
}

// NewCloudflare cria o cliente da Workers AI. account/token vêm de env (o token é um secret, nunca de arquivo).
func NewCloudflare(account, token, model string, hc *http.Client) (Client, error) {
	if account == "" || token == "" {
		return nil, fmt.Errorf("Cloudflare Workers AI: conta e token são obrigatórios (CF_ACCOUNT_ID / CF_AI_TOKEN)")
	}
	if model == "" {
		return nil, fmt.Errorf("Cloudflare Workers AI: modelo não configurado (sources.json → ai.cloudflare.model)")
	}
	return &cloudflare{account: account, token: token, model: model, hc: hc}, nil
}

func (c *cloudflare) Name() string { return "cloudflare:" + c.model }

// Ready: credenciais presentes (validadas no New). Não faz chamada de rede para não gastar neurons à toa —
// um token/conta inválidos aparecem no primeiro Chat e a etapa degrada como "falha", sem quebrar o run.
func (c *cloudflare) Ready(ctx context.Context) error { return nil }

func (c *cloudflare) Chat(ctx context.Context, o Opts) (string, error) {
	body := map[string]any{
		"messages": []map[string]string{
			{"role": "system", "content": o.System},
			{"role": "user", "content": o.User},
		},
		"temperature": o.Temperature,
		"max_tokens":  o.MaxTokens,
	}
	// JSON mode com o schema REAL: o json_object (sem schema) fazia o Llama 70B-fp8 corromper a saída
	// (chaves sem aspas, lixo) em ~65% das classificações do rank; passar o JSON Schema restringe a gramática
	// do decodificador à estrutura exata. Shape conforme a doc da Workers AI: json_schema = o schema direto
	// (sem wrapper {name,schema,strict}). O parse+saneamento em rank/why validam o resultado.
	if len(o.Schema) > 0 {
		body["response_format"] = map[string]any{"type": "json_schema", "json_schema": o.Schema}
	}
	b, _ := json.Marshal(body)
	urlStr := "https://api.cloudflare.com/client/v4/accounts/" + c.account + "/ai/run/" + c.model
	req, err := http.NewRequestWithContext(ctx, "POST", urlStr, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("cloudflare ai/run: %w", err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != 200 {
		return "", fmt.Errorf("cloudflare ai/run: HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(data)))
	}
	var r struct {
		Result struct {
			Response json.RawMessage `json:"response"`
		} `json:"result"`
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return "", err
	}
	if !r.Success {
		msg := "sem detalhe"
		if len(r.Errors) > 0 {
			msg = r.Errors[0].Message
		}
		return "", fmt.Errorf("cloudflare ai/run: success=false: %s", msg)
	}
	// result.response pode vir como string JSON (ex.: "{\"pt\":…}") ou já como objeto, conforme o modelo.
	resp := bytes.TrimSpace(r.Result.Response)
	if len(resp) > 0 && resp[0] == '"' {
		var s string
		if err := json.Unmarshal(resp, &s); err == nil {
			return s, nil
		}
	}
	return string(resp), nil
}
