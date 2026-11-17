// Package text: limpeza de texto de terceiros, URLs seguras e datas. Port de partes de pilar1-intel/lib/Common.ps1, tag ps-final
// (Get-CleanText, Get-SafeUrl, ConvertTo-UtcDate, Format-IsoDate, Get-SafeMd), com paridade testada contra o PowerShell.
package text

import (
	"html"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var (
	scriptRe = regexp.MustCompile(`(?is)<script\b.*?</script>`)
	styleRe  = regexp.MustCompile(`(?is)<style\b.*?</style>`)
	tagRe    = regexp.MustCompile(`<[^>]+>`)
	safeURL  = regexp.MustCompile(`^https?://[^\s<>"]+$`)
	mdRe     = regexp.MustCompile("([\\[\\]\\*_`<>|])")
)

// Clean remove HTML (incluindo <script>/<style> com conteúdo), decodifica entidades, colapsa espaços e
// corta em max caracteres com "…". Conteúdo de feed é não-confiável: o resultado é texto puro.
func Clean(s string, max int) string {
	if s == "" {
		return ""
	}
	s = scriptRe.ReplaceAllString(s, " ")
	s = styleRe.ReplaceAllString(s, " ")
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
	if r := []rune(s); len(r) > max {
		s = strings.TrimRightFunc(string(r[:max]), unicode.IsSpace) + "…"
	}
	return s
}

// SafeURL devolve a URL só se for http(s) sem espaços/aspas/sinais de tag; senão "".
func SafeURL(u string) string {
	u = strings.TrimSpace(u)
	if u != "" && safeURL.MatchString(u) {
		return u
	}
	return ""
}

// SafeMD neutraliza Markdown/HTML ativo em texto de terceiros (para o digest .md).
func SafeMD(s string) string { return mdRe.ReplaceAllString(s, `\$1`) }

// fusos por sigla que aparecem em feeds (RFC 822 antigo)
var tzAbbr = map[string]string{"EST": "-0500", "EDT": "-0400", "CST": "-0600", "CDT": "-0500",
	"PST": "-0800", "PDT": "-0700", "UT": "+0000", "UTC": "+0000", "GMT": "+0000"}

var layouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02",
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04 -0700",
	"2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05",
	"2 Jan 2006 15:04:05",
	"Monday, 2 January 2006 15:04:05 -0700",
	"Mon, 2 January 2006 15:04:05 -0700",
}

// ParseDate interpreta as datas dos feeds e devolve UTC. Sem fuso explícito, assume UTC (como o PowerShell).
// Data inválida → zero (ok=false).
func ParseDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if i := strings.LastIndexByte(s, ' '); i > 0 {
		if off, ok := tzAbbr[s[i+1:]]; ok {
			s = s[:i] + " " + off
		}
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ISO formata como o site e o histórico esperam: 2006-01-02T15:04:05Z (UTC, sem frações). Zero → "".
func ISO(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}
