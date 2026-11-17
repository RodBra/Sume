// Package feed lê RSS e Atom. Port de ConvertFrom-FeedXml / Get-FeedNodeImage (pilar1-intel/lib/Common.ps1, tag ps-final),
// com paridade testada contra o PowerShell em snapshots de feeds reais (testdata/).
//
// Segurança: o encoding/xml do Go não resolve entidades externas nem DTD (sem XXE); entidades HTML comuns
// (&nbsp; etc.) são aceitas como texto. O conteúdo é tratado como texto não-confiável por quem consome.
package feed

import (
	"bytes"
	"encoding/xml"
	"html"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/RodBra/Sume/internal/text"
)

// Item é um item de RSS ou entrada de Atom.
type Item struct {
	Title   string
	Link    string
	Date    time.Time // válido só se HasDate
	HasDate bool      // falso se ausente/inválida (um feed pode trazer "ano 0001", que é data real e antiga, não ausência)
	Summary string    // HTML cru (limpar com text.Clean)
	Content string    // content:encoded (RSS) / content (Atom), HTML cru
	Authors []string
	Image   string // URL absoluta http(s) declarada no próprio item; validação real fica com o fetch seguro
}

type node struct {
	local    string
	attrs    map[string]string // por nome local
	children []*node
	text     strings.Builder // texto direto (inclui CDATA)
}

// innerText concatena o texto de todos os descendentes (equivale a XmlNode.InnerText).
func (n *node) innerText() string {
	var b strings.Builder
	var walk func(*node)
	walk = func(x *node) {
		b.WriteString(x.text.String())
		for _, c := range x.children {
			walk(c)
		}
	}
	// a ordem exata texto/filhos não importa nos campos usados (título, links, descrições)
	walk(n)
	return b.String()
}

func parse(data []byte) (*node, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false                 // feeds reais trazem entidades HTML (&nbsp;) e pequenos defeitos
	d.Entity = xml.HTMLEntity        // ...que viram texto, não erro
	d.CharsetReader = identityReader // o texto já chega decodificado como UTF-8 (igual ao PowerShell)
	root := &node{local: "#root"}
	stack := []*node{root}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &node{local: t.Name.Local, attrs: map[string]string{}}
			for _, a := range t.Attr {
				n.attrs[a.Name.Local] = a.Value
			}
			top := stack[len(stack)-1]
			top.children = append(top.children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			stack[len(stack)-1].text.Write(t)
		}
	}
	return root, nil
}

func identityReader(_ string, r io.Reader) (io.Reader, error) { return r, nil }

// descendants em ordem de documento
func (n *node) find(pred func(*node) bool) []*node {
	var out []*node
	var walk func(*node)
	walk = func(x *node) {
		for _, c := range x.children {
			if pred(c) {
				out = append(out, c)
			}
			walk(c)
		}
	}
	walk(n)
	return out
}

// childText: para cada nome, o 1º filho com esse nome local; devolve o primeiro texto não vazio (trim).
func (n *node) childText(names ...string) string {
	for _, name := range names {
		for _, c := range n.children {
			if c.local == name {
				if s := strings.TrimSpace(c.innerText()); s != "" {
					return s
				}
				break // como SelectSingleNode: só o primeiro elemento com esse nome
			}
		}
	}
	return ""
}

var imgRe = regexp.MustCompile(`(?i)<img\b[^>]*?\bsrc\s*=\s*["']([^"']+)`)
var imgExt = regexp.MustCompile(`(?i)\.(jpe?g|png|webp)(\?|$)`)

// image: media:content/thumbnail (qualquer profundidade), enclosure image/*, link rel=enclosure image/*,
// ou a 1ª <img> do HTML. Só URL absoluta http(s).
func (n *node) image(htmlText string) string {
	var cands []string
	for _, m := range n.find(func(x *node) bool { return (x.local == "content" || x.local == "thumbnail") && x.attrs["url"] != "" }) {
		u, t, md := m.attrs["url"], m.attrs["type"], m.attrs["medium"]
		if m.local == "thumbnail" || md == "image" || strings.HasPrefix(t, "image/") || imgExt.MatchString(u) {
			cands = append(cands, u)
		}
	}
	for _, c := range n.children {
		if c.local == "enclosure" && strings.HasPrefix(c.attrs["type"], "image/") {
			cands = append(cands, c.attrs["url"])
		}
	}
	for _, c := range n.children {
		if c.local == "link" && c.attrs["rel"] == "enclosure" && strings.HasPrefix(c.attrs["type"], "image/") {
			cands = append(cands, c.attrs["href"])
		}
	}
	if htmlText != "" {
		if m := imgRe.FindStringSubmatch(htmlText); m != nil {
			cands = append(cands, html.UnescapeString(m[1]))
		}
	}
	for _, c := range cands {
		if u := text.SafeURL(c); u != "" {
			return u
		}
	}
	return ""
}

// Parse lê RSS (itens) ou, se não houver itens, Atom (entradas).
func Parse(data []byte) ([]Item, error) {
	root, err := parse(data)
	if err != nil {
		return nil, err
	}
	var out []Item
	if items := root.find(func(x *node) bool { return x.local == "item" }); len(items) > 0 {
		for _, i := range items {
			d, ok := text.ParseDate(i.childText("pubDate", "date", "published", "updated"))
			out = append(out, Item{
				Title:   i.childText("title"),
				Link:    i.childText("link", "guid"),
				Date:    d,
				HasDate: ok,
				Summary: i.childText("description", "encoded", "summary"),
				Content: i.childText("encoded"),
				Image:   i.image(i.childText("encoded") + " " + i.childText("description")),
			})
		}
		return out, nil
	}
	for _, e := range root.find(func(x *node) bool { return x.local == "entry" }) {
		var links []*node
		for _, c := range e.children {
			if c.local == "link" {
				links = append(links, c)
			}
		}
		href := ""
		for _, l := range links {
			if rel := l.attrs["rel"]; rel == "" || rel == "alternate" {
				href = l.attrs["href"]
				break
			}
		}
		if href == "" && len(links) > 0 {
			href = links[0].attrs["href"]
		}
		var authors []string
		for _, c := range e.children {
			if c.local == "author" {
				for _, nm := range c.children {
					if nm.local == "name" {
						authors = append(authors, strings.TrimSpace(nm.innerText()))
					}
				}
			}
		}
		d, ok := text.ParseDate(e.childText("published", "updated"))
		out = append(out, Item{
			Title:   e.childText("title"),
			Link:    href,
			Date:    d,
			HasDate: ok,
			Summary: e.childText("summary", "content"),
			Content: e.childText("content"),
			Authors: authors,
			Image:   e.image(e.childText("content", "summary")),
		})
	}
	return out, nil
}
