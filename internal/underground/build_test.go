package underground

import (
	"strings"
	"testing"
)

func sig(source, link, text string) Signal {
	return Signal{Title: text, Text: text, Source: source, Link: link, Date: "2026-11-20", kind: KindAggregator}
}

func TestBuildConfirmedByMainstream(t *testing.T) {
	signals := []Signal{sig("falconfeedsio", "https://t.me/falconfeedsio/1", "LockBit ransomware hits ACME Corp healthcare provider")}
	corpus := []CorpusItem{{Title: "LockBit ransomware hits ACME Corp, a healthcare provider", Link: "https://news/1", Source: "BleepingComputer", Date: "2026-11-20", Kind: "mainstream"}}
	out := Build(signals, corpus, nil, Params{})
	if out[0].Confidence != ConfConfirmed {
		t.Fatalf("confidence = %q, queria %q", out[0].Confidence, ConfConfirmed)
	}
	if len(out[0].Corroboration) == 0 || out[0].Corroboration[0].Kind != "mainstream" {
		t.Fatalf("esperava evidência mainstream, veio %+v", out[0].Corroboration)
	}
	if out[0].Corroboration[0].Link != "https://news/1" {
		t.Errorf("ref link = %q", out[0].Corroboration[0].Link)
	}
}

func TestBuildCorroboratedByOtherChannel(t *testing.T) {
	signals := []Signal{
		sig("falconfeedsio", "https://t.me/falconfeedsio/2", "RansomHub leaks Globex Industries manufacturing data"),
		sig("vxunderground", "https://t.me/vxunderground/9", "RansomHub posts Globex Industries manufacturing leak"),
	}
	out := Build(signals, nil, nil, Params{})
	for _, s := range out {
		if s.Confidence != ConfCorrob {
			t.Fatalf("%s confidence = %q, queria %q", s.Source, s.Confidence, ConfCorrob)
		}
		if len(s.Corroboration) == 0 || s.Corroboration[0].Kind != "underground" {
			t.Fatalf("%s esperava corroboração underground, veio %+v", s.Source, s.Corroboration)
		}
		if s.Corroboration[0].Source == s.Source {
			t.Errorf("%s corroborado por si mesmo", s.Source)
		}
	}
}

func TestBuildUnconfirmedSingleSource(t *testing.T) {
	signals := []Signal{sig("falconfeedsio", "https://t.me/falconfeedsio/3", "Obscure crew teases Zyxel appliance zero-day sale")}
	out := Build(signals, nil, nil, Params{})
	if out[0].Confidence != ConfUnconf {
		t.Fatalf("confidence = %q, queria %q", out[0].Confidence, ConfUnconf)
	}
	if len(out[0].Corroboration) != 0 {
		t.Errorf("não devia ter corroboração, veio %+v", out[0].Corroboration)
	}
}

func TestBuildActorCorroborationNotPublished(t *testing.T) {
	signals := []Signal{sig("falconfeedsio", "https://t.me/falconfeedsio/4", "KillSec announces Contoso Bank database dump")}
	actorTexts := []string{"KillSec Contoso Bank database dump incoming"}
	out := Build(signals, nil, actorTexts, Params{})
	if out[0].Confidence != ConfCorrob {
		t.Fatalf("confidence = %q, queria %q", out[0].Confidence, ConfCorrob)
	}
	ref := out[0].Corroboration[0]
	if ref.Link != "" || ref.Title != "" {
		t.Errorf("conteúdo de ator não deve ser publicado: ref=%+v", ref)
	}
	if ref.Source != "canal de ator" {
		t.Errorf("ref source = %q, queria \"canal de ator\"", ref.Source)
	}
}

func TestBuildRejectsGenericMatch(t *testing.T) {
	// Tokens genéricos ("company/suffers/breach") ficam com df alto e não contam como distintivos:
	// dois documentos que só compartilham palavras comuns NÃO devem casar.
	var corpus []CorpusItem
	for _, w := range []string{"alpha", "bravo", "charlie", "delta", "echo"} {
		corpus = append(corpus, CorpusItem{Title: "company suffers breach " + w, Link: "l", Kind: "mainstream"})
	}
	signals := []Signal{sig("falconfeedsio", "https://t.me/falconfeedsio/9", "Company suffers breach today")}
	out := Build(signals, corpus, nil, Params{})
	if out[0].Confidence != ConfUnconf {
		t.Fatalf("match genérico não devia confirmar: confidence = %q", out[0].Confidence)
	}
}

func TestRedactVictims(t *testing.T) {
	signals := []Signal{
		// 1. reivindicação estruturada com prefixo de grupo → redige, preserva o grupo
		{Title: "[SPACEBEARS] - Ransomware Victim: Fictícia Distribuidora LTDA - https://leak",
			Text:       "[SPACEBEARS] - Ransomware Victim: Fictícia Distribuidora LTDA - https://leak/full",
			Source:     "falconfeedsio", Link: "https://t.me/falconfeedsio/1", Date: "2026-12-01", Confidence: ConfCorrob,
			Corroboration: []Ref{
				{Title: "Fictícia Distribuidora LTDA space bears", Link: "https://t.me/x/2", Source: "redpacketsecurity", Kind: "underground"},
				{Title: "SpaceBears claims a Brazilian distributor", Link: "https://news/1", Source: "BleepingComputer", Kind: "mainstream"},
			}},
		// 2. nome de vítima em texto livre, sem marcador → rótulo genérico
		{Title: "Acme Health Clinic space bears", Text: "Acme Health Clinic space bears",
			Source: "cyberknow20", Link: "https://t.me/cyberknow20/3", Date: "2026-12-01", Confidence: ConfUnconf},
		// 3. alerta de CVE (sem vítima) → mantém intacto
		{Title: "CVE Alert: CVE-2026-139989 - jncraton - languagemodels",
			Text:   "CVE Alert: CVE-2026-139989 - jncraton - languagemodels - https://nvd",
			Source: "falconfeedsio", Link: "https://t.me/falconfeedsio/4", Date: "2026-12-01", Confidence: ConfUnconf},
		// 4. reivindicação que TAMBÉM cita um CVE → ainda redige (bracket/marcador vence)
		{Title: "[LOCKBIT] - Ransomware Victim: SecretCorp exploited via CVE-2026-1234",
			Text:   "[LOCKBIT] - Ransomware Victim: SecretCorp exploited via CVE-2026-1234",
			Source: "falconfeedsio", Link: "https://t.me/falconfeedsio/5", Date: "2026-12-01", Confidence: ConfUnconf},
	}
	out := RedactVictims(signals)

	// nenhum nome de vítima pode sobrar em título, texto ou refs não-mainstream
	for _, name := range []string{"Fictícia", "Acme Health Clinic", "SecretCorp"} {
		for _, s := range out {
			blob := s.Title + " " + s.Text
			for _, r := range s.Corroboration {
				if r.Kind != "mainstream" {
					blob += " " + r.Title + " " + r.Link
				}
			}
			if strings.Contains(blob, name) {
				t.Errorf("vazou nome de vítima %q em %q", name, s.Title)
			}
		}
	}
	if !strings.HasPrefix(out[0].Title, "[SPACEBEARS]") || out[0].Text != "" {
		t.Errorf("1: deveria preservar o grupo e limpar o texto: title=%q text=%q", out[0].Title, out[0].Text)
	}
	var sawMain, sawUnderRedacted bool
	for _, r := range out[0].Corroboration {
		if r.Kind == "mainstream" && r.Link == "https://news/1" {
			sawMain = true // jornalismo público mantido
		}
		if r.Kind == "underground" && r.Link == "" {
			sawUnderRedacted = true // corroboração underground ocultada
		}
	}
	if !sawMain || !sawUnderRedacted {
		t.Errorf("refs: mainstream deve ficar e underground deve ser redigida (main=%v under=%v)", sawMain, sawUnderRedacted)
	}
	if out[2].Title != "CVE Alert: CVE-2026-139989 - jncraton - languagemodels" {
		t.Errorf("3: alerta de CVE não deveria mudar: %q", out[2].Title)
	}
}

func TestBuildSortAndCounts(t *testing.T) {
	signals := []Signal{
		{Title: "a", Text: "alpha beta gamma delta", Source: "c1", Link: "l1", Date: "2026-11-18", kind: KindAggregator},
		{Title: "b", Text: "epsilon zeta eta theta", Source: "c2", Link: "l2", Date: "2026-11-22", kind: KindAggregator},
	}
	out := Build(signals, nil, nil, Params{})
	if out[0].Date < out[1].Date {
		t.Errorf("deveria ordenar por data desc, veio %q antes de %q", out[0].Date, out[1].Date)
	}
	c := Counts(out)
	if c[ConfUnconf] != 2 {
		t.Errorf("esperava 2 não confirmados, veio %+v", c)
	}
}
