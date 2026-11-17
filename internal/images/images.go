// Package images baixa, valida e reduz as imagens das notícias. Port de pilar1-intel/lib/Images.ps1, tag ps-final
// (Get-PageImageUrl, Get-ImageInfo, Resize-ImageBytes, Save-NewsImage) com melhorias:
//   - redução em Go puro (JPEG, PNG e WebP) — funciona também no Linux do Actions, onde o PowerShell não reduzia;
//   - limite de pixels antes de decodificar (bomba de descompressão);
//   - rede pelo cliente seguro (IP verificado no momento da conexão).
//
// Toda URL aqui vem de feed/página de terceiros (não-confiável). O tipo é decidido pelo conteúdo do arquivo:
// só JPEG/PNG/WebP — SVG, GIF e HTML disfarçado são recusados porque não há decodificador registrado para eles.
package images

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png" // decodificador PNG
	"net/url"
	"os"
	"path/filepath"
	"regexp"

	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp" // decodificador WebP

	"github.com/RodBra/Sume/internal/fetch"
)

// Limits são os limites de aceitação (bloco "images" do sources.json).
type Limits struct {
	MaxBytes int64 // tamanho máximo do download
	MinWidth int   // descarta pixel de rastreamento, ícone e logo
	MaxWidth int   // largura final (reduz acima disso)
}

// maxPixels: teto de pixels aceitos para decodificar (~40 MP ≈ 160 MB em RGBA).
const maxPixels = 40_000_000

// Getter é o cliente HTTP seguro (interface para os testes).
type Getter interface {
	Get(ctx context.Context, rawURL string, maxBytes int64, accept string) (*fetch.Response, error)
}

var metaProps = []string{"og:image:secure_url", "og:image", "twitter:image"}

// PageImageURL devolve o og:image / twitter:image da página do artigo (URL absoluta), ou "".
// Só o <head> interessa: lê no máximo 1,5 MB e examina os primeiros 400 mil bytes.
func PageImageURL(ctx context.Context, g Getter, pageURL string) (string, error) {
	r, err := g.Get(ctx, pageURL, 1572864, "text/html,application/xhtml+xml")
	if err != nil {
		return "", err
	}
	body := r.Body
	if len(body) > 400000 {
		body = body[:400000]
	}
	base, err := url.Parse(r.URL)
	if err != nil {
		return "", err
	}
	for _, prop := range metaProps {
		p := regexp.QuoteMeta(prop)
		re1 := regexp.MustCompile(`(?is)<meta\b[^>]*\b(?:property|name)\s*=\s*["']` + p + `["'][^>]*\bcontent\s*=\s*["']([^"']+)`)
		re2 := regexp.MustCompile(`(?is)<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\b(?:property|name)\s*=\s*["']` + p + `["']`)
		m := re1.FindSubmatch(body)
		if m == nil {
			m = re2.FindSubmatch(body)
		}
		if m == nil {
			continue
		}
		ref, err := url.Parse(html.UnescapeString(string(bytes.TrimSpace(m[1]))))
		if err != nil {
			continue
		}
		return base.ResolveReference(ref).String(), nil
	}
	return "", nil
}

// ErrRejected: a imagem foi baixada mas recusada pelas regras (não é erro de rede).
var ErrRejected = errors.New("imagem recusada")

// Name é o nome do arquivo para uma URL de origem: hash da URL + extensão (igual ao PowerShell).
func Name(srcURL, ext string) string {
	sum := sha1.Sum([]byte(srcURL))
	return hex.EncodeToString(sum[:])[:16] + "." + ext
}

// Process valida os bytes e devolve o conteúdo final e a extensão ("jpg", "png" ou "webp").
// Imagens mais largas que MaxWidth são reduzidas e regravadas como JPEG (qualidade 82, fundo branco).
func Process(data []byte, l Limits) ([]byte, string, error) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("%w: não é JPEG/PNG/WebP", ErrRejected)
	}
	ext := map[string]string{"jpeg": "jpg", "png": "png", "webp": "webp"}[format]
	if ext == "" {
		return nil, "", fmt.Errorf("%w: formato %s", ErrRejected, format)
	}
	w, h := cfg.Width, cfg.Height
	if w <= 0 || h <= 0 || int64(w)*int64(h) > maxPixels {
		return nil, "", fmt.Errorf("%w: dimensões %dx%d", ErrRejected, w, h)
	}
	if w < l.MinWidth || h < l.MinWidth/3 {
		return nil, "", fmt.Errorf("%w: pequena demais (%dx%d)", ErrRejected, w, h)
	}
	if ratio := float64(w) / float64(h); ratio > 4 || ratio < 0.5 {
		return nil, "", fmt.Errorf("%w: proporção de banner/ícone (%dx%d)", ErrRejected, w, h)
	}
	if l.MaxWidth <= 0 || w <= l.MaxWidth {
		return data, ext, nil
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("%w: arquivo corrompido", ErrRejected)
	}
	nw := l.MaxWidth
	nh := int(float64(h)*float64(nw)/float64(w) + 0.5)
	dst := image.NewRGBA(image.Rect(0, 0, nw, nh))
	xdraw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, xdraw.Src) // PNG/WebP com transparência
	xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), xdraw.Over, nil)
	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: 82}); err != nil {
		return nil, "", err
	}
	if out.Len() >= len(data) {
		return data, ext, nil // reduzir não compensou (ex.: WebP bem comprimido): fica o original, o site redimensiona na tela
	}
	return out.Bytes(), "jpg", nil
}

// Save baixa srcURL, valida/reduz e grava em dir. Devolve o nome do arquivo.
func Save(ctx context.Context, g Getter, srcURL, dir string, l Limits) (string, error) {
	r, err := g.Get(ctx, srcURL, l.MaxBytes, "image/avif;q=0,image/webp,image/jpeg,image/png;q=0.9")
	if err != nil {
		return "", err
	}
	data, ext, err := Process(r.Body, l)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := Name(srcURL, ext)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { // CreateTemp cria com 0600; o site publica estes arquivos
		os.Remove(tmp.Name())
		return "", err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return name, nil
}
