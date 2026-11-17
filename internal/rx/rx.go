// Package rx embrulha o regexp2 (motor compatível com regex do .NET) para as regras vindas dos
// arquivos de configuração (sources.json, threats.json). Essas regras foram escritas para o
// PowerShell/.NET e usam lookbehind/lookahead — que o regexp padrão do Go (RE2) não suporta.
package rx

import (
	"fmt"
	"time"

	"github.com/dlclark/regexp2"
)

// Regex é uma expressão compilada; nil significa "regra ausente" (nunca casa).
type Regex struct{ re *regexp2.Regexp }

// Compile compila com as mesmas opções que o PowerShell usava ('IgnoreCase' ou 'None').
// Padrão vazio devolve nil (regra ausente), como no PowerShell.
func Compile(pattern string, ignoreCase bool) (*Regex, error) {
	if pattern == "" {
		return nil, nil
	}
	opt := regexp2.None
	if ignoreCase {
		opt = regexp2.IgnoreCase
	}
	re, err := regexp2.Compile(pattern, opt)
	if err != nil {
		return nil, fmt.Errorf("regex %q: %w", pattern, err)
	}
	re.MatchTimeout = 2 * time.Second // proteção contra backtracking catastrófico em texto de terceiros
	return &Regex{re: re}, nil
}

// MustCompile é Compile que entra em pânico — só para padrões fixos no código.
func MustCompile(pattern string, ignoreCase bool) *Regex {
	r, err := Compile(pattern, ignoreCase)
	if err != nil {
		panic(err)
	}
	return r
}

// IsMatch informa se há ao menos uma ocorrência.
func (r *Regex) IsMatch(s string) bool {
	if r == nil {
		return false
	}
	ok, err := r.re.MatchString(s)
	return err == nil && ok
}

// Count devolve o número de ocorrências (equivale a .Matches(s).Count).
func (r *Regex) Count(s string) int {
	if r == nil {
		return 0
	}
	n := 0
	m, err := r.re.FindStringMatch(s)
	for err == nil && m != nil {
		n++
		m, err = r.re.FindNextMatch(m)
	}
	return n
}

// Match é a primeira ocorrência: índice (em runas), tamanho (em runas), grupos e se achou.
type Match struct {
	Index, Length int
	Value         string
	Groups        []string
}

// First devolve a primeira ocorrência, ou nil.
func (r *Regex) First(s string) *Match {
	if r == nil {
		return nil
	}
	m, err := r.re.FindStringMatch(s)
	if err != nil || m == nil {
		return nil
	}
	out := &Match{Index: m.Index, Length: m.Length, Value: m.String()}
	for _, g := range m.Groups() {
		out.Groups = append(out.Groups, g.String())
	}
	return out
}

// All devolve todas as ocorrências, na ordem (equivale a .Matches(s)).
func (r *Regex) All(s string) []*Match {
	if r == nil {
		return nil
	}
	var out []*Match
	m, err := r.re.FindStringMatch(s)
	for err == nil && m != nil {
		x := &Match{Index: m.Index, Length: m.Length, Value: m.String()}
		for _, g := range m.Groups() {
			x.Groups = append(x.Groups, g.String())
		}
		out = append(out, x)
		m, err = r.re.FindNextMatch(m)
	}
	return out
}

// Escape escapa um texto literal com as regras do .NET ([regex]::Escape: espaço vira "\ ").
func Escape(s string) string { return regexp2.Escape(s) }
