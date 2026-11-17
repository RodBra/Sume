package images

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RodBra/Sume/internal/fetch"
)

func makeImage(w, h int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), 120, 255})
		}
	}
	return img
}

func jpegBytes(w, h int) []byte {
	var b bytes.Buffer
	jpeg.Encode(&b, makeImage(w, h), &jpeg.Options{Quality: 80})
	return b.Bytes()
}

func pngBytes(w, h int) []byte {
	var b bytes.Buffer
	png.Encode(&b, makeImage(w, h))
	return b.Bytes()
}

var lim = Limits{MaxBytes: 2_000_000, MinWidth: 320, MaxWidth: 960}

func TestProcessAcceptsAndResizes(t *testing.T) {
	// dentro do limite: bytes intactos, extensão pelo conteúdo
	in := jpegBytes(800, 450)
	out, ext, err := Process(in, lim)
	if err != nil || ext != "jpg" || !bytes.Equal(in, out) {
		t.Fatalf("800x450 jpg deveria passar intacto: ext=%s err=%v", ext, err)
	}
	if _, ext, err := Process(pngBytes(640, 360), lim); err != nil || ext != "png" {
		t.Fatalf("png 640x360: ext=%s err=%v", ext, err)
	}
	// acima do limite: reduz para 960 de largura e vira JPEG
	out, ext, err = Process(pngBytes(1920, 1080), lim)
	if err != nil || ext != "jpg" {
		t.Fatalf("png largo deveria virar jpg: ext=%s err=%v", ext, err)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(out))
	if err != nil || format != "jpeg" || cfg.Width != 960 || cfg.Height != 540 {
		t.Fatalf("redução errada: %s %dx%d %v", format, cfg.Width, cfg.Height, err)
	}
}

func TestProcessRejects(t *testing.T) {
	cases := map[string][]byte{
		"svg com script":         []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>` + strings.Repeat(" ", 64)),
		"html":                   []byte("<!doctype html><html><body>não é imagem</body></html>"),
		"gif":                    append([]byte("GIF89a"), make([]byte, 64)...),
		"pixel de rastreamento":  pngBytes(1, 1),
		"ícone pequeno":          pngBytes(200, 200),
		"banner (proporção 8:1)": jpegBytes(1600, 200),
		"retrato estreito (1:3)": jpegBytes(400, 1200),
		"vazio":                  {},
	}
	for name, data := range cases {
		if _, _, err := Process(data, lim); !errors.Is(err, ErrRejected) {
			t.Errorf("%s deveria ser recusado, veio: %v", name, err)
		}
	}
}

// Bomba de descompressão: PNG minúsculo em bytes que declara 30000x30000. Tem de ser recusado só pelo
// cabeçalho, sem decodificar.
func TestProcessRejectsHugeDimensions(t *testing.T) {
	var b bytes.Buffer
	png.Encode(&b, image.NewGray(image.Rect(0, 0, 8, 8)))
	data := b.Bytes()
	// IHDR começa no byte 16: largura (4 bytes) e altura (4 bytes), big-endian
	copy(data[16:24], []byte{0, 0, 0x75, 0x30, 0, 0, 0x75, 0x30})
	binary.BigEndian.PutUint32(data[29:33], crc32.ChecksumIEEE(data[12:29])) // CRC do IHDR, senão cairia em "arquivo inválido"
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(data)); err != nil || cfg.Width != 30000 {
		t.Fatalf("o PNG de teste deveria declarar 30000x30000: %v %v", cfg.Width, err)
	}
	_, _, err := Process(data, lim)
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "dimensões") {
		t.Errorf("30000x30000 deveria ser recusado pelo limite de pixels, antes de decodificar: %v", err)
	}
}

func TestNameMatchesPowerShell(t *testing.T) {
	// mesmo cálculo do Save-NewsImage: 16 primeiros hex do SHA1 da URL — os arquivos já baixados continuam valendo
	if got := Name("https://example.com/a.jpg", "jpg"); len(got) != 20 || !strings.HasSuffix(got, ".jpg") {
		t.Errorf("nome inesperado: %s", got)
	}
}

// Servidor local: página com og:image relativo → resolve, baixa, valida e grava.
func TestPageImageAndSave(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/artigo", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><head><meta content="/img/capa.jpg?x=1&amp;y=2" property="og:image"></head><body>…</body></html>`))
	})
	mux.HandleFunc("/sem-meta", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html><head></head></html>")) })
	mux.HandleFunc("/img/capa.jpg", func(w http.ResponseWriter, r *http.Request) { w.Write(jpegBytes(1200, 630)) })
	mux.HandleFunc("/img/pixel.png", func(w http.ResponseWriter, r *http.Request) { w.Write(pngBytes(1, 1)) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	g := fetch.NewSafe(fetch.SafeOptions{TLS: srv.Client().Transport.(*http.Transport).TLSClientConfig,
		AllowAddr: func(a netip.Addr) bool { return a.IsLoopback() }})
	ctx := context.Background()

	u, err := PageImageURL(ctx, g, srv.URL+"/artigo")
	if err != nil || u != srv.URL+"/img/capa.jpg?x=1&y=2" {
		t.Fatalf("og:image relativo: %q %v", u, err)
	}
	if u, err := PageImageURL(ctx, g, srv.URL+"/sem-meta"); err != nil || u != "" {
		t.Errorf("página sem og:image deveria devolver vazio: %q %v", u, err)
	}
	dir := t.TempDir()
	name, err := Save(ctx, g, u, dir, lim)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, name))
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(b)); err != nil || cfg.Width != 960 {
		t.Errorf("arquivo gravado deveria estar reduzido a 960px: %v %v", cfg.Width, err)
	}
	if _, err := Save(ctx, g, srv.URL+"/img/pixel.png", dir, lim); !errors.Is(err, ErrRejected) {
		t.Errorf("pixel de rastreamento deveria ser recusado: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("só o arquivo aceito deveria ficar na pasta (sem temporários): %d", len(entries))
	}
	// com a política padrão, o mesmo servidor local é recusado
	strict := fetch.NewSafe(fetch.SafeOptions{TLS: srv.Client().Transport.(*http.Transport).TLSClientConfig})
	if _, err := Save(ctx, strict, srv.URL+"/img/capa.jpg", dir, lim); !errors.Is(err, fetch.ErrBlocked) {
		t.Errorf("destino local deveria ser bloqueado: %v", err)
	}
}
