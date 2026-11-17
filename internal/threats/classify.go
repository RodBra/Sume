// Package threats é o coletor de atividade de grupos de ameaça. Port de pilar1-intel/Collect-Threats.ps1, tag ps-final.
//
// classify.go: setor e país das vítimas (heurísticas — o site rotula como estimativa), origem atribuída
// dos grupos ATT&CK e conversão do horário do RansomLook. Regras em threats.json, com regex do .NET (regexp2).
package threats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // fuso Europe/Luxembourg disponível também no Windows e em contêineres mínimos
	"unicode"

	"github.com/RodBra/Sume/internal/config"
	"github.com/RodBra/Sume/internal/rx"
	"github.com/RodBra/Sume/internal/text"
)

// Config é o threats.json.
type Config struct {
	WindowDays      int  `json:"windowDays"`
	ShowVictimNames bool `json:"showVictimNames"`
	RansomLook      struct {
		PostsURL  string   `json:"postsUrl"`
		GroupAPI  string   `json:"groupApi"`
		GroupPage string   `json:"groupPage"`
		Timezone  []string `json:"timezone"`
	} `json:"ransomlook"`
	Attack struct {
		URL         string `json:"url"`
		RefreshDays int    `json:"refreshDays"`
	} `json:"attack"`
	News           []struct{ Name, URL string } `json:"news"`
	CountryNames   config.OrderedMap            `json:"countryNames"`
	AliasMinLength int                          `json:"aliasMinLength"`
	AliasStoplist  []string                     `json:"aliasStoplist"`
	ExtraAliases   map[string][]string          `json:"extraAliases"`
	Origins        config.OrderedMap            `json:"origins"`
	Sectors        config.OrderedMap            `json:"sectors"`
	CcTLD          config.OrderedMap            `json:"ccTLD"`
}

// LoadConfig lê o threats.json.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.WindowDays <= 0 {
		return nil, fmt.Errorf("%s: windowDays inválido", path)
	}
	return &c, nil
}

type keyed struct {
	key string
	re  *rx.Regex
}

// Classifier guarda as regras compiladas.
type Classifier struct {
	sectors, countries, origins []keyed
	cc                          map[string]string
	zone                        *time.Location
}

var (
	labelSector  = rx.MustCompile(`\b(?:industry|category|sector|field of activity)\s*[:：]\s*([^|\r\n·;]{2,80})`, true)
	labelCountry = rx.MustCompile(`\bcountry\s*[:：]\s*([^|\r\n·;]{2,60})`, true)
	// domínio com ccTLD. No título aceita máscara (t***ho**al.**.kr) mas só se o domínio for o título inteiro
	// ou vier com www. ("San.ve Tic. A.Ş." não é .ve); na descrição exige minúsculas e fim de token,
	// pra não ler "operations.In 2020" como Índia.
	domTitle    = rx.MustCompile(`(?:(?:^\s*|\bwww\.)[A-Za-z0-9*-]+(?:\.[A-Za-z0-9*-]+)*|(?<=\s)[a-z0-9*-]+(?:\.[a-z0-9*-]+)*)\.(?:(?i:com|co|org|net|gov|gob|edu|ac)\.)?([A-Za-z]{2})(?=\s*$|[/\s])`, false)
	domDesc     = rx.MustCompile(`\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:(?:com|co|org|net|gov|gob|gouv|edu|ac)\.)?([a-z]{2})(?=[/\s),;]|$)`, false)
	coSecondLvl = regexp.MustCompile(`(?i)\.(com|gov|edu|org|net)\.co$`)
	ccSuffix    = regexp.MustCompile(`\(([A-Z]{2})\)\s*$`)
	twoLetters  = regexp.MustCompile(`^[A-Za-z]{2}$`)
	explicitTZ  = regexp.MustCompile(`(Z|[+-]\d\d:?\d\d)$`)
)

// NewClassifier compila as regras.
func NewClassifier(c *Config) (*Classifier, error) {
	k := &Classifier{cc: map[string]string{}}
	for _, kv := range c.Sectors {
		re, err := rx.Compile(kv.Value, true)
		if err != nil {
			return nil, err
		}
		k.sectors = append(k.sectors, keyed{kv.Key, re})
	}
	for _, kv := range c.CountryNames {
		re, err := rx.Compile(kv.Value, false) // nomes de país: sensível a maiúsculas ("US", "Thai")
		if err != nil {
			return nil, err
		}
		k.countries = append(k.countries, keyed{kv.Key, re})
	}
	// atribuição: exige frase de atribuição perto do país ("attributed to Russia", "China-nexus", "Iran's"),
	// senão "targets China" viraria origem China
	for _, kv := range c.Origins {
		x := kv.Value
		pat := `(attributed to|linked to|associated with|sponsored by|backed by|based in|operat\w* (out of|from|on behalf of)|on behalf of|working for|part of|affiliated with|tied to)[^.]{0,70}?` + x +
			`|` + x + `(\s*\(\w+\))?\W{0,3}(based|nexus|sponsored|state-sponsored|linked|aligned|affiliated|backed|origin)` +
			`|` + x + `\s*'s\b|\b(suspected|likely|possibly)\s+` + x
		re, err := rx.Compile(pat, true)
		if err != nil {
			return nil, err
		}
		k.origins = append(k.origins, keyed{kv.Key, re})
	}
	for _, kv := range c.CcTLD {
		k.cc[kv.Key] = kv.Value
	}
	for _, z := range c.RansomLook.Timezone {
		if loc, err := loadZone(z); err == nil {
			k.zone = loc
			break
		}
	}
	return k, nil
}

// loadZone aceita o id IANA e o id do Windows usado no threats.json.
func loadZone(id string) (*time.Location, error) {
	if id == "W. Europe Standard Time" {
		id = "Europe/Berlin" // mesmo fuso de Luxemburgo (CET/CEST)
	}
	return time.LoadLocation(id)
}

// earliest: entre vários padrões, vence o que casa MAIS CEDO no texto (empate: o trecho mais longo).
func earliest(list []keyed, s string) string {
	if s == "" {
		return ""
	}
	best, bi, bl := "", int(^uint(0)>>1), 0
	for _, k := range list {
		if m := k.re.First(s); m != nil && (m.Index < bi || (m.Index == bi && m.Length > bl)) {
			best, bi, bl = k.key, m.Index, m.Length
		}
	}
	return best
}

// Sector: rótulo "Industry:/Category:" → descrição → título (nomes de marca enganam mais que a descrição).
func (k *Classifier) Sector(title, desc string) string {
	if m := labelSector.First(desc); m != nil {
		if s := earliest(k.sectors, m.Groups[1]); s != "" {
			return s
		}
	}
	if s := earliest(k.sectors, desc); s != "" {
		return s
	}
	return earliest(k.sectors, title)
}

// Sectors devolve todos os setores citados, na ordem do config (perfis de grupos ATT&CK).
func (k *Classifier) Sectors(s string) []string {
	out := []string{}
	for _, x := range k.sectors {
		if x.re.IsMatch(s) {
			out = append(out, x.key)
		}
	}
	return out
}

func (k *Classifier) ccCountry(re *rx.Regex, s string) string {
	for _, m := range re.All(s) {
		cc := strings.ToLower(m.Groups[1])
		if cc == "gb" {
			cc = "uk"
		}
		// .co solto é muito usado como TLD genérico; só conta como Colômbia em com.co/gov.co etc.
		if cc == "co" && !coSecondLvl.MatchString(m.Value) {
			continue
		}
		if v := k.cc[cc]; v != "" {
			return v
		}
	}
	return ""
}

// Country: 1) rótulo "Country: X"  2) sufixo "(US)"  3) ccTLD no título  4) ccTLD na descrição
// 5) nome de país/estado/cidade/forma societária — o que aparecer primeiro no texto.
// rawTitle é o título sem limpeza (como o PowerShell usa).
func (k *Classifier) Country(rawTitle, desc string) string {
	if m := labelCountry.First(desc); m != nil {
		v := strings.TrimSpace(m.Groups[1])
		if twoLetters.MatchString(v) {
			if c := k.cc[strings.ToLower(v)]; c != "" {
				return c
			}
		}
		if c := earliest(k.countries, titleCase(strings.ToLower(v))+" "+v); c != "" {
			return c
		}
	}
	if m := ccSuffix.FindStringSubmatch(rawTitle); m != nil {
		if c := k.cc[strings.ToLower(m[1])]; c != "" {
			return c
		}
	}
	if c := k.ccCountry(domTitle, rawTitle); c != "" {
		return c
	}
	if c := k.ccCountry(domDesc, desc); c != "" {
		return c
	}
	return earliest(k.countries, rawTitle+" "+desc)
}

// Origin: país de atribuição do grupo ATT&CK pela descrição (primeiro do config que casar), ou "".
func (k *Classifier) Origin(head string) string {
	for _, o := range k.origins {
		if o.re.IsMatch(head) {
			return o.key
		}
	}
	return ""
}

// titleCase equivale a TextInfo.ToTitleCase (invariante) sobre texto já em minúsculas.
func titleCase(s string) string {
	r := []rune(s)
	for i := range r {
		if unicode.IsLetter(r[i]) && (i == 0 || !(unicode.IsLetter(r[i-1]) || r[i-1] == '\'')) {
			r[i] = unicode.ToUpper(r[i])
		}
	}
	return string(r)
}

// RansomLookTime converte o "discovered" do RansomLook (hora local da Europa Central sem fuso; o RSS chega a
// rotular como GMT) para UTC, com horário de verão. Fuso explícito é respeitado; nunca devolve data no futuro.
func (k *Classifier) RansomLookTime(s string, now time.Time) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if k.zone == nil || explicitTZ.MatchString(s) {
		return text.ParseDate(s)
	}
	var t time.Time
	var err error
	for _, l := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999", "2006-01-02"} {
		if t, err = time.ParseInLocation(l, s, k.zone); err == nil {
			break
		}
	}
	if err != nil {
		return time.Time{}, false
	}
	// hora ambígua (fim do horário de verão): o .NET usa o horário padrão (+1), o Go usa o de verão (+2)
	if later := t.Add(time.Hour); later.Format("2006-01-02 15:04:05") == t.Format("2006-01-02 15:04:05") {
		t = later
	}
	u := t.UTC()
	if u.After(now) {
		u = now
	}
	return u, true
}
