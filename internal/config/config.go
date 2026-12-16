// Package config lê pilar1-intel/sources.json (o mesmo arquivo que os scripts PowerShell usam).
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/RodBra/Sume/internal/teams"
)

// KV é um par nome → padrão; OrderedMap preserva a ordem do arquivo (a ordem das tags define a ordem
// em que aparecem em cada notícia, como no PowerShell).
type KV struct{ Key, Value string }
type OrderedMap []KV

func (o *OrderedMap) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return fmt.Errorf("esperava objeto")
	}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return err
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return err
		}
		key, _ := k.(string)
		if strings.HasPrefix(key, "_") { // "_comment"
			continue
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			continue // valor não-string: ignora
		}
		*o = append(*o, KV{key, s})
	}
	return nil
}

// Package é um pacote monitorado na OSV.dev.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Label     string `json:"label"`
}

// Source é uma fonte da newsletter.
type Source struct {
	Name         string    `json:"name"`
	Type         string    `json:"type"` // feed | arxiv | kev | osv | nvd
	Group        string    `json:"group"`
	URL          string    `json:"url"`
	Filter       bool      `json:"filter"`
	MustMatch    string    `json:"mustMatch"`
	ExcludeMatch string    `json:"excludeMatch"` // descarta o item se casar (título + resumo)
	Enabled      *bool     `json:"enabled"`
	Query        string    `json:"query"`
	Max          int       `json:"max"`
	Packages     []Package `json:"packages"`
	CollapseOver int       `json:"collapseOver"`
	LookbackDays int       `json:"lookbackDays"`
}

// Disabled: só quando "enabled": false explícito.
func (s Source) Disabled() bool { return s.Enabled != nil && !*s.Enabled }

// Images é o bloco "images".
type Images struct {
	ThirdParty   *bool    `json:"thirdParty"`
	Groups       []string `json:"groups"`
	Days         int      `json:"days"`
	MaxPerRun    int      `json:"maxPerRun"`
	MaxBytes     int64    `json:"maxBytes"`
	MinWidth     int      `json:"minWidth"`
	MaxWidth     int      `json:"maxWidth"`
	SkipPatterns []string `json:"skipPatterns"`
}

// Feed é o bloco "feed" (RSS do próprio site).
type Feed struct {
	SiteURL string `json:"siteUrl"`
	Items   int    `json:"items"`
}

// Rank é o bloco "rank" (nota de destaque por modelo local no Ollama).
type Rank struct {
	Enabled   *bool  `json:"enabled"`
	Endpoint  string `json:"endpoint"`
	Model     string `json:"model"`
	Days      int    `json:"days"`
	MaxPerRun int    `json:"maxPerRun"`
}

// Translate é o bloco "translate" (tradução do resumo p/ PT/ES pela IA, internal/translate).
type Translate struct {
	Enabled   *bool    `json:"enabled"`
	Endpoint  string   `json:"endpoint"`
	Model     string   `json:"model"`
	Langs     []string `json:"langs"`
	Days      int      `json:"days"`
	MaxPerRun int      `json:"maxPerRun"`
}

// AI escolhe o provedor de modelo de rank/why. Provider "cloudflare" só ativa de fato quando
// as credenciais (env CF_ACCOUNT_ID/CF_AI_TOKEN) e o modelo estão presentes; senão cai no Ollama local.
type AI struct {
	Provider   string `json:"provider"` // "ollama" (padrão) | "cloudflare"
	Cloudflare *struct {
		Model string `json:"model"` // ex.: @cf/meta/llama-3.1-8b-instruct
	} `json:"cloudflare"`
}

// Sources é o sources.json inteiro.
type Sources struct {
	Keywords     []string     `json:"keywords"`
	ExcludeTitle string       `json:"excludeTitle"`
	KevKeywords  []string     `json:"kevKeywords"`
	Tags         OrderedMap   `json:"tags"`
	Sources      []Source     `json:"sources"`
	Teams        teams.Config `json:"teams"`
	Images       *Images      `json:"images"`
	Feed         *Feed        `json:"feed"`
	Rank         *Rank        `json:"rank"`
	Why          *Rank        `json:"why"` // "por que importa" PT-BR por modelo local (internal/why); mesmo shape do rank
	Translate    *Translate   `json:"translate"` // tradução do resumo p/ PT/ES (internal/translate)
	AI           *AI          `json:"ai"`        // provedor de rank/why/translate (ollama local ou Cloudflare Workers AI na nuvem)
}

// LoadSources lê e valida o arquivo.
func LoadSources(path string) (*Sources, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Sources
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(s.Sources) == 0 {
		return nil, fmt.Errorf("%s: nenhuma fonte", path)
	}
	return &s, nil
}
