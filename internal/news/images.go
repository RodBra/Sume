package news

// images.go: passo de imagens da newsletter. Port do bloco "imagens" de pilar1-intel/Collect-Intel.ps1, tag ps-final.
// As imagens são baixadas pelo coletor e servidas do próprio site (sem hotlink; CSP img-src 'self' intacta).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/images"
)

// NewImageStep devolve o passo de imagens para Options.ImageStep.
//   - só cadernos de cfg.Groups e edições dos últimos cfg.Days dias;
//   - no máximo cfg.MaxPerRun tentativas por execução;
//   - notícia já tentada sem sucesso não é tentada de novo; notícia com imagem cujo arquivo sumiu
//     (ex.: execução no Actions, onde site/data/img não é versionado) é baixada de novo;
//   - arquivos que nenhuma notícia referencia mais são apagados.
func NewImageStep(cfg *config.Images, siteDir string, g images.Getter, now time.Time, pause time.Duration) func(context.Context, []Item) string {
	return func(ctx context.Context, archive []Item) string {
		imgDir := filepath.Join(siteDir, "data", "img")
		minEd := now.Local().AddDate(0, 0, -cfg.Days).Format("2006-01-02")
		groups := map[string]bool{}
		for _, g := range cfg.Groups {
			groups[g] = true
		}
		var skip *regexp.Regexp
		var pats []string
		for _, p := range cfg.SkipPatterns {
			if p != "" {
				pats = append(pats, regexp.QuoteMeta(p))
			}
		}
		if len(pats) > 0 {
			skip = regexp.MustCompile("(?i)" + strings.Join(pats, "|"))
		}
		isGeneric := func(u string) bool { return skip != nil && skip.MatchString(u) }
		limits := images.Limits{MaxBytes: cfg.MaxBytes, MinWidth: cfg.MinWidth, MaxWidth: cfg.MaxWidth}
		today := now.UTC().Format("2006-01-02")

		budget, ok, no := cfg.MaxPerRun, 0, 0
		for i := range archive {
			it := &archive[i]
			if budget <= 0 || ctx.Err() != nil {
				break
			}
			if it.Edition < minEd || !groups[it.Group] {
				continue
			}
			if it.Image != "" {
				if _, err := os.Stat(filepath.Join(siteDir, filepath.FromSlash(it.Image))); err == nil {
					continue // já temos
				}
			} else if it.ImageTried != "" {
				continue // já tentado, sem imagem útil
			}
			budget--
			src := it.ImageSrc
			err := func() error {
				if src == "" || isGeneric(src) {
					u, err := images.PageImageURL(ctx, g, it.Link)
					if err != nil {
						return err
					}
					src = u
				}
				if src == "" {
					return fmt.Errorf("sem og:image")
				}
				if isGeneric(src) {
					return fmt.Errorf("imagem genérica (%s)", src)
				}
				name, err := images.Save(ctx, g, src, imgDir, limits)
				if err != nil {
					return err
				}
				it.Image, it.ImageSrc, it.ImageCredit = "data/img/"+name, src, it.Source
				return nil
			}()
			if err != nil {
				it.Image = ""
				no++
			} else {
				ok++
			}
			it.ImageTried = today
			if pause > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(pause):
				}
			}
		}

		// remove arquivos que nenhuma notícia referencia mais (edições que saíram do arquivo)
		used := map[string]bool{}
		for _, it := range archive {
			if it.Image != "" {
				used[filepath.Base(filepath.FromSlash(it.Image))] = true
			}
		}
		if entries, err := os.ReadDir(imgDir); err == nil {
			for _, e := range entries {
				if !e.IsDir() && !used[e.Name()] {
					os.Remove(filepath.Join(imgDir, e.Name()))
				}
			}
		}
		return fmt.Sprintf("%d novas, %d sem imagem útil", ok, no)
	}
}
