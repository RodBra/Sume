# Contribuindo com o Sumé Security HUB

Obrigado pelo interesse! Este guia cobre as regras **não óbvias** do projeto — ler antes de abrir um PR
poupa retrabalho dos dois lados.

## Como é o projeto

- **Coletores em Go** (`cmd/sume`, `internal/`) geram os dados; o **site é estático** (`site/`, HTML + JS puro,
  sem framework, sem build). Não há backend.
- O site é publicado no GitHub Pages a partir da branch `main`, de hora em hora, pelo GitHub Actions.

## ⚠️ O que NÃO editar

- **`site/data/*` e `history/`** são **gerados automaticamente** pelo coletor a cada hora. Editar ou "corrigir"
  esses arquivos num PR não adianta — a próxima execução sobrescreve. Se o problema está nos dados, o conserto
  é no **código** que os gera (`internal/…`), não na saída.
- Arquivos de planejamento privados (o documento-mestre, `CLAUDE.md`, `.claude/`) são ignorados de propósito.

## Fluxo de trabalho

1. Crie uma branch a partir de `main` (não trabalhe direto na `main` — o site está no ar).
2. Faça a mudança.
3. **Rode os testes** (ver abaixo) — precisam passar.
4. Abra o PR descrevendo o quê e o porquê. Telas antes/depois ajudam em mudança visual.

### Mudou algo em `site/`?
Rode o QA do frontend (sobe um servidor próprio, dirige um navegador headless):

```bash
node tests/qa-frontend.mjs    # precisa sair com código 0
```

> Avisos de CSP citando `kaspersky-labs.com`/`child-src` vêm de antivírus local reescrevendo a página, não do site.

Se mexeu no visual, **versione o asset** (ex.: `app.js?v=43` → `?v=44` no `index.html`) para furar o cache.

### Mudou algo em Go?
```bash
go vet ./...
go test ./...
```

## Princípios de escopo e ética

Este é um projeto de segurança **ofensiva e defensiva responsável**. Contribuições devem respeitar:

- **Só alvos próprios ou explicitamente autorizados.** Nada de probe/exploração contra terceiros sem programa documentado.
- **Nada de dado sensível de vítima.** Nomes de organizações vítimas ficam ocultos (`showVictimNames=false`); não
  reintroduza nomes, PII, credenciais ou vazamento cru. Fontes "underground" entram só como corroboração, nunca cópia crua.
- **Taxonomia séria:** achados são classificados por OWASP Top 10 for LLM Apps + MITRE ATLAS + CVE/CWE.
- Encontrou uma **vulnerabilidade no próprio Sumé**? Não abra issue pública — veja o [`SECURITY.md`](SECURITY.md).

## Idioma

Documentação e issues: **português** (o site em si é trilíngue PT/EN/ES). Relatos de bug em qualquer idioma são bem-vindos.
