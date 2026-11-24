// Package underground coleta "sinais" de fontes underground de baixo atrito
// (canais públicos do Telegram via preview web t.me/s/<canal> — sem conta, sem API, sem Tor)
// e os cruza com o corpus que a Sumé já coleta (histórico de notícias) e entre si, para atribuir
// um nível de confiança a cada alegação. Gera site/data/underground.js (HUB_UNDERGROUND).
//
// Disciplina de escopo/ética:
//   - Só canais PÚBLICOS (preview web ligado). Nada de login, grupos privados, marketplaces ou Tor.
//   - Canais de "agregador/news" (que resumem) podem virar sinal publicado.
//   - Canais de "ator" (threat actor) entram só como CORROBORAÇÃO — o conteúdo cru nunca é publicado.
//   - Nunca republicar vazamento cru, PII de vítima ou credenciais: o site mostra a alegação + a fonte
//     + o nível de confiança, não o material vazado.
package underground

import (
	"regexp"

	"github.com/RodBra/Sume/internal/text"
)

// Message é um post extraído do preview web de um canal (t.me/s/<canal>).
type Message struct {
	ID   string // "canal/123"
	Link string // https://t.me/canal/123
	Text string // texto puro (tags removidas, entidades decodificadas)
	Date string // AAAA-MM-DD (UTC) ou "" se ausente
}

var (
	postRe = regexp.MustCompile(`data-post="([^"]+)"`)
	textRe = regexp.MustCompile(`(?s)tgme_widget_message_text[^>]*>(.*?)</div>`)
	timeRe = regexp.MustCompile(`datetime="([^"]+)"`)
)

// ParseChannel extrai mensagens do HTML de t.me/s/<canal>.
// Cada bloco de mensagem carrega um data-post="canal/id"; dentro dele vêm o texto e o <time>.
// Mensagens só de mídia / de serviço (sem bloco de texto) são ignoradas.
func ParseChannel(htmlBytes []byte) []Message {
	s := string(htmlBytes)
	idx := postRe.FindAllStringIndex(s, -1)
	out := make([]Message, 0, len(idx))
	for i := range idx {
		start := idx[i][0]
		end := len(s)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		seg := s[start:end]

		pm := postRe.FindStringSubmatch(seg)
		if pm == nil {
			continue
		}
		id := pm[1]

		tm := textRe.FindStringSubmatch(seg)
		if tm == nil {
			continue // sem texto: mídia pura ou mensagem de serviço
		}
		body := text.Clean(tm[1], 500)
		if body == "" {
			continue
		}

		var date string
		if dm := timeRe.FindStringSubmatch(seg); dm != nil && len(dm[1]) >= 10 {
			date = dm[1][:10]
		}

		out = append(out, Message{
			ID:   id,
			Link: "https://t.me/" + id,
			Text: body,
			Date: date,
		})
	}
	return out
}
