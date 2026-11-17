// Package jsonio grava os arquivos de dados do hub. Port de Write-JsonFile / Write-JsData (pilar1-intel/lib/Common.ps1, tag ps-final).
//
// Formato: JSON compacto, UTF-8 sem BOM, sem escapar <>& (o site renderiza tudo via textContent; o arquivo é .js
// carregado por <script src>, nunca interpretado como HTML). Escrita atômica: grava num temporário e renomeia,
// para o site nunca ler um arquivo pela metade enquanto a coleta roda.
package jsonio

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	// CreateTemp cria com 0600; arquivo publicado (Pages, servidor) precisa ser legível por todos
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// WriteJSON grava v como JSON compacto (sem quebra de linha no fim, como o PowerShell).
func WriteJSON(path string, v any) error {
	b, err := marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// WriteText grava texto já pronto (UTF-8 sem BOM), com a mesma escrita atômica.
func WriteText(path, s string) error { return writeAtomic(path, []byte(s)) }

var jsIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

// WriteJS grava "window.<name> = <json>;\n" — funciona em file:// e no GitHub Pages sem servidor.
func WriteJS(path, name string, v any) error {
	if !jsIdent.MatchString(name) {
		return fmt.Errorf("nome de variável JS inválido: %q", name)
	}
	b, err := marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(path, append(append([]byte("window."+name+" = "), b...), []byte(";\n")...))
}

// ReadJSON lê um arquivo JSON para v; arquivo ausente não é erro (v fica como está) — igual ao Read-JsonFile.
func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	return json.Unmarshal(b, v)
}

// ReadJS lê um arquivo "window.X = {...};" (ex.: site/data/threats.js) para v.
func ReadJS(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	i, j := bytes.IndexByte(b, '{'), bytes.LastIndexByte(b, '}')
	if i < 0 || j < i {
		return fmt.Errorf("%s: sem objeto JSON", path)
	}
	return json.Unmarshal(b[i:j+1], v)
}

// KV é um par chave/valor; Ordered é um objeto JSON cuja ordem das chaves é preservada na gravação.
// O site depende dessa ordem (cadernos em HUB_NEWS.groups, linhas da aba Fontes em HUB_NEWS.sources).
type KV struct {
	Key   string
	Value any
}
type Ordered []KV

func (o Ordered) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, kv := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := marshal(kv.Key)
		if err != nil {
			return nil, err
		}
		v, err := marshal(kv.Value)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
