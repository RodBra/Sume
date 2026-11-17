// Package history acumula o histórico do hub em history/ (JSON Lines por mês, só cresce). Port de
// pilar1-intel/Update-History.ps1, tag ps-final, com saída idêntica byte a byte à do Windows PowerShell 5.1:
//
//	history/news/AAAA-MM.jsonl        1 linha por notícia (na primeira vez que aparece)
//	history/ransomware/AAAA-MM.jsonl  1 linha por post em leak site (mês da descoberta)
//	history/mentions/AAAA-MM.jsonl    1 linha por notícia que cita grupo APT/ransomware
//	history/daily/AAAA.jsonl          1 linha por dia: retrato dos indicadores (reescrita no mesmo dia)
//
// Idempotente: cada registro tem um id estável (SHA-1 truncado); rodar de novo não duplica.
package history

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/RodBra/Sume/internal/jsonio"
)

type Options struct {
	StateDir, SiteDir, HistoryDir, ThreatsConfig string
	Now                                          time.Time
}

type Summary struct {
	News, Ransomware, Mentions int
	Daily                      string
}

type rec = map[string]json.RawMessage

// ---------------------------------------------------------------- JSON no formato do PowerShell 5.1

// line serializa como o ConvertTo-Json -Compress do 5.1 (JavaScriptSerializer): compacto, sem escapar acentos,
// mas com < > & e aspas simples como sequências \uXXXX.
func line(v any) (string, error) {
	b, err := json.Marshal(v) // escapa < > & (HTML), igual ao 5.1
	if err != nil {
		return "", err
	}
	// aspas simples só aparecem dentro de strings em JSON válido; o 5.1 também as escapa.
	// U+2028/U+2029: o Go escapa e o 5.1 não.
	return psEscapes.Replace(string(b)), nil
}

func uesc(r rune) string { return fmt.Sprintf("%cu%04x", '\\', r) }

var psEscapes = strings.NewReplacer("'", uesc(0x27), uesc(0x2028), string(rune(0x2028)), uesc(0x2029), string(rune(0x2029)))

// ordered decodifica JSON preservando a ordem das chaves dos objetos (o PowerShell copia objetos como vieram).
func ordered(raw json.RawMessage) (any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return decodeValue(dec)
}

func decodeValue(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch d := t.(type) {
	case json.Delim:
		switch d {
		case '{':
			o := jsonio.Ordered{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				o = append(o, jsonio.KV{Key: k.(string), Value: v})
			}
			_, err := dec.Token()
			return o, err
		case '[':
			a := []any{}
			for dec.More() {
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			_, err := dec.Token()
			return a, err
		}
		return nil, fmt.Errorf("delimitador inesperado %v", d)
	default:
		return t, nil
	}
}

// val: o campo como o PowerShell o devolveria ($_.campo); ausente vira null.
func val(r rec, k string) any {
	v, err := ordered(r[k])
	if err != nil {
		return nil
	}
	return v
}

// arr imita @($_.campo): lista fica como está, escalar vira [x] e ausente/null vira [null].
func arr(r rec, k string) any {
	v := val(r, k)
	if a, ok := v.([]any); ok {
		return a
	}
	return []any{v}
}

// str imita "$($_.campo)": null vira "".
func str(r rec, k string) string {
	switch v := val(r, k).(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "True"
		}
		return "False"
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func id(s string) string {
	h := sha1.Sum([]byte(strings.Map(lowerInvariant, s)))
	return hex.EncodeToString(h[:])[:16]
}

// ---------------------------------------------------------------- gravação

type writer struct {
	dir   string
	today string
	ids   map[string]map[string]bool
}

var idRx = regexp.MustCompile(`"id":"([0-9a-f]+)"`)

func (w *writer) known(file string) (map[string]bool, error) {
	if s, ok := w.ids[file]; ok {
		return s, nil
	}
	s := map[string]bool{}
	f, err := os.Open(file)
	if err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			if m := idRx.FindSubmatch(sc.Bytes()); m != nil {
				s[string(m[1])] = true
			}
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	w.ids[file] = s
	return s, nil
}

func (w *writer) month(iso string) string {
	if len(iso) >= 7 {
		return iso[:7]
	}
	return w.today[:7]
}

type entry struct {
	month string
	id    string
	rec   jsonio.Ordered
}

func (w *writer) add(kind string, entries []entry) (int, error) {
	dir := filepath.Join(w.dir, kind)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	var order []string
	buf := map[string]*strings.Builder{}
	added := 0
	for _, e := range entries {
		file := filepath.Join(dir, e.month+".jsonl")
		ids, err := w.known(file)
		if err != nil {
			return added, err
		}
		if ids[e.id] {
			continue
		}
		ids[e.id] = true
		l, err := line(e.rec)
		if err != nil {
			return added, err
		}
		if buf[file] == nil {
			buf[file] = &strings.Builder{}
			order = append(order, file)
		}
		buf[file].WriteString(l)
		buf[file].WriteByte('\n')
		added++
	}
	for _, file := range order {
		f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return added, err
		}
		_, err = io.WriteString(f, buf[file].String())
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return added, err
		}
	}
	return added, nil
}

func readList(path string) ([]rec, error) {
	var list []rec
	if err := jsonio.ReadJSON(path, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}

// ---------------------------------------------------------------- execução

func Run(o Options) (Summary, error) {
	var sum Summary
	now := o.Now.UTC()
	w := &writer{dir: o.HistoryDir, today: now.Format("2006-01-02"), ids: map[string]map[string]bool{}}

	var cfg struct {
		ShowVictimNames *bool `json:"showVictimNames"`
	}
	if err := jsonio.ReadJSON(o.ThreatsConfig, &cfg); err != nil {
		return sum, fmt.Errorf("%s: %w", o.ThreatsConfig, err)
	}
	keepVictims := cfg.ShowVictimNames == nil || *cfg.ShowVictimNames

	// notícias
	news, err := readList(filepath.Join(o.StateDir, "news-archive.json"))
	if err != nil {
		return sum, err
	}
	var es []entry
	for _, r := range news {
		if r == nil {
			continue
		}
		key := str(r, "link")
		if key == "" {
			key = str(r, "source") + "|" + str(r, "title")
		}
		i := id("news|" + key)
		es = append(es, entry{w.month(str(r, "edition")), i, jsonio.Ordered{
			{Key: "id", Value: i}, {Key: "first_seen", Value: val(r, "edition")}, {Key: "group", Value: val(r, "group")},
			{Key: "source", Value: val(r, "source")}, {Key: "title", Value: val(r, "title")}, {Key: "link", Value: val(r, "link")},
			{Key: "published", Value: val(r, "published")}, {Key: "summary", Value: val(r, "summary")},
			{Key: "tags", Value: arr(r, "tags")}, {Key: "team", Value: val(r, "team")}}})
	}
	if sum.News, err = w.add("news", es); err != nil {
		return sum, err
	}

	// ransomware (posts em leak sites)
	posts, err := readList(filepath.Join(o.StateDir, "ransom-posts.json"))
	if err != nil {
		return sum, err
	}
	es = es[:0]
	for _, r := range posts {
		if r == nil || str(r, "discovered") == "" {
			continue
		}
		i := id("ransom|" + str(r, "group") + "|" + str(r, "victim") + "|" + str(r, "discovered"))
		var victim any
		if keepVictims {
			victim = val(r, "victim")
		}
		es = append(es, entry{w.month(str(r, "discovered")), i, jsonio.Ordered{
			{Key: "id", Value: i}, {Key: "discovered", Value: val(r, "discovered")}, {Key: "group", Value: val(r, "group")},
			{Key: "victim", Value: victim}, {Key: "sector", Value: val(r, "sector")}, {Key: "country", Value: val(r, "country")},
			{Key: "first_seen", Value: w.today}}})
	}
	if sum.Ransomware, err = w.add("ransomware", es); err != nil {
		return sum, err
	}

	// menções a grupos em notícias
	ment, err := readList(filepath.Join(o.StateDir, "actor-mentions.json"))
	if err != nil {
		return sum, err
	}
	es = es[:0]
	for _, r := range ment {
		if r == nil || str(r, "link") == "" {
			continue
		}
		i := id("mention|" + str(r, "link"))
		es = append(es, entry{w.month(str(r, "date")), i, jsonio.Ordered{
			{Key: "id", Value: i}, {Key: "date", Value: val(r, "date")}, {Key: "source", Value: val(r, "source")},
			{Key: "title", Value: val(r, "title")}, {Key: "link", Value: val(r, "link")},
			{Key: "apt", Value: arr(r, "apt")}, {Key: "ransom", Value: arr(r, "ransom")}, {Key: "first_seen", Value: w.today}}})
	}
	if sum.Mentions, err = w.add("mentions", es); err != nil {
		return sum, err
	}

	// retrato diário
	if err := writeDaily(o, w.today, now); err != nil {
		return sum, err
	}
	sum.Daily = w.today
	return sum, nil
}

func readJS(path string) (rec, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil
	}
	var r rec
	if err := jsonio.ReadJS(path, &r); err != nil {
		return nil, err
	}
	return r, nil
}

func sub(r rec, k string) rec {
	if r == nil {
		return nil
	}
	var s rec
	if json.Unmarshal(r[k], &s) != nil {
		return nil
	}
	return s
}

func list(r rec, k string) []rec {
	var l []rec
	if r != nil {
		json.Unmarshal(r[k], &l)
	}
	return l
}

// countBy imita o Count-By do PowerShell: ordem de inserção, chaves vazias ignoradas.
func countBy(items []rec, keys func(rec) []string) jsonio.Ordered {
	out := jsonio.Ordered{}
	pos := map[string]int{}
	for _, it := range items {
		for _, k := range keys(it) {
			if k == "" {
				continue
			}
			if p, ok := pos[k]; ok {
				out[p].Value = out[p].Value.(int) + 1
			} else {
				pos[k] = len(out)
				out = append(out, jsonio.KV{Key: k, Value: 1})
			}
		}
	}
	return out
}

func strs(r rec, k string) []string {
	var out []string
	switch v := val(r, k).(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, v)
	}
	return out
}

func writeDaily(o Options, today string, now time.Time) error {
	N, err := readJS(filepath.Join(o.SiteDir, "data", "news.js"))
	if err != nil {
		return err
	}
	T, err := readJS(filepath.Join(o.SiteDir, "data", "threats.js"))
	if err != nil {
		return err
	}
	var ed []rec
	for _, it := range list(N, "items") {
		if it != nil && str(it, "edition") == today {
			ed = append(ed, it)
		}
	}
	one := func(k string) func(rec) []string { return func(r rec) []string { return []string{str(r, k)} } }
	snap := jsonio.Ordered{
		{Key: "date", Value: today}, {Key: "updated_utc", Value: now.Format("2006-01-02T15:04:05Z")},
		{Key: "news", Value: jsonio.Ordered{
			{Key: "items_today", Value: len(ed)},
			{Key: "by_group", Value: countBy(ed, one("group"))},
			{Key: "by_team", Value: countBy(ed, one("team"))},
			{Key: "by_tag", Value: countBy(ed, func(r rec) []string { return strs(r, "tags") })}}},
	}

	var ransom any
	if R := sub(T, "ransomware"); R != nil {
		var lastDay any
		if d, ok := val(R, "daily").([]any); ok && len(d) > 0 {
			lastDay = d[len(d)-1]
		}
		top := []any{}
		for _, t := range list(R, "top") {
			top = append(top, jsonio.Ordered{{Key: "name", Value: val(t, "name")}, {Key: "count", Value: val(t, "count")}})
		}
		ransom = jsonio.Ordered{
			{Key: "posts_window", Value: val(R, "total")}, {Key: "posts_prev_window", Value: val(R, "prevTotal")},
			{Key: "window_days", Value: val(T, "windowDays")}, {Key: "groups_active", Value: val(R, "groupsActive")},
			{Key: "posts_last_day", Value: lastDay}, {Key: "top", Value: top},
			{Key: "sectors", Value: arr(R, "sectors")}, {Key: "countries", Value: arr(R, "countries")},
			{Key: "sector_coverage", Value: val(R, "sectorCoverage")}, {Key: "country_coverage", Value: val(R, "countryCoverage")}}
	}
	snap = append(snap, jsonio.KV{Key: "ransomware", Value: ransom})

	var apt any
	if A := sub(T, "apt"); A != nil {
		top := []any{}
		for _, t := range list(A, "top") {
			top = append(top, jsonio.Ordered{{Key: "id", Value: val(t, "id")}, {Key: "name", Value: val(t, "name")}, {Key: "count", Value: val(t, "count")}})
		}
		apt = jsonio.Ordered{{Key: "mentions_window", Value: val(A, "mentionsInWindow")}, {Key: "top", Value: top}}
	}
	snap = append(snap, jsonio.KV{Key: "apt", Value: apt})

	l, err := line(snap)
	if err != nil {
		return err
	}
	dir := filepath.Join(o.HistoryDir, "daily")
	file := filepath.Join(dir, today[:4]+".jsonl")
	var lines []string
	if b, err := os.ReadFile(file); err == nil {
		mark := `"date":"` + today + `"`
		for _, s := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			if s != "" && !strings.Contains(s, mark) {
				lines = append(lines, s)
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	lines = append(lines, l)
	sort.Strings(lines)
	return jsonio.WriteText(file, strings.Join(lines, "\n")+"\n")
}

// lowerInvariant imita o String.ToLowerInvariant do .NET Framework (PowerShell 5.1), que gerou os ids já gravados:
// mapeamento simples por caractere, mas U+0130 (İ) e U+1E9E (ẞ) ficam como estão.
func lowerInvariant(r rune) rune {
	if r == 0x130 || r == 0x1E9E {
		return r
	}
	return unicode.ToLower(r)
}
