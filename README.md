# Sumé Security HUB

> **Sumé** é a divindade tupi-guarani da sabedoria — o nome dá a cara brasileira e tecnológica ao projeto.

Newsletter diária de **segurança em IA** e painel de **atividade de grupos de ameaça**, gerados
por coletores em Go (um executável, `sume`) e servidos como um site estático (sem backend, sem build).

- **Newsletter** — edições diárias com pesquisa (arXiv cs.CR), CISA KEV filtrado para tooling de IA,
  blogs primários (OWASP GenAI, MITRE ATLAS, NVIDIA, CSA, Project Zero, GitHub Security Lab, Unit 42, Talos…)
  e agregadores. Para chegar o mais perto possível do dia zero, o caderno **Avisos** junta **CVEs publicados
  nas últimas 48 h na NVD** que citam tooling de IA, avisos GHSA/OSV de 45 pacotes de IA (LangChain, vLLM,
  SDKs de MCP, Claude Code, Gemini CLI…), o Zero Day Initiative, as listas oss-security e Full Disclosure e
  o MSRC (Copilot/Azure AI). Um mesmo CVE sai uma vez só, venha de onde vier. Cada item é classificado
  em **OWASP Top 10 for LLM Apps** (edição 2026) e em classes de bug de infra (RCE, SSRF, SQLi, auth bypass).
- **Grupos de ameaça**
  - **Top 10 ransomware** por vítimas publicadas em leak sites (30 dias), com tendência diária,
    setores e países mais atingidos, últimas atividades e menções na mídia.
  - **Top 10 grupos MITRE ATT&CK** mais citados em notícias e relatórios de threat intel, com
    atribuição, aliases, alvos históricos e as últimas manchetes.
  - Feed de **atividade recente**.
- **Feed RSS** da newsletter em `site/data/feed.xml` (RSS 2.0, últimas 50 notícias, cada história repetida
  entra uma vez só). O endereço público do site fica em `sources.json` → `feed.siteUrl`.

## Rodando localmente

Requer [Go](https://go.dev/dl/) (versão em `go.mod`). Funciona em Windows, Linux e macOS.

```sh
go build -o bin/sume ./cmd/sume   # no Windows: -o bin\sume.exe
bin/sume run                      # coleta tudo e gera site/data/*.js (~1 min)
```

Etapas avulsas: `sume news`, `sume rank`, `sume threats` e `sume history` (`sume` sem argumentos lista as opções).
`sume rank` é opcional: precisa do [Ollama](https://ollama.com) com o modelo de `sources.json` → `rank.model`
(`ollama pull qwen3:4b`); sem ele, a etapa é pulada e a capa usa só as regras.
`sume run -commit` também commita e faz push **só** dos dados (`site/data`, `pilar1-intel/state`,
`pilar1-intel/digests`, `history`), apenas no `main`.

No Windows há dois atalhos em PowerShell:

```powershell
.\pilar1-intel\Serve-Site.ps1         # http://localhost:8787/
.\pilar1-intel\Register-IntelTask.ps1 # agenda de hora em hora (-Daily -At 08:00 p/ 1x ao dia); compila o
                                      # bin\sume-task.exe (sem console) se faltar, ou com -Build
```

Os coletores originais em PowerShell foram aposentados; a última versão deles permanece no histórico do repositório.

## Rodando no GitHub (Actions + Pages)

O workflow [`.github/workflows/hub.yml`](.github/workflows/hub.yml) compila e testa o `sume`, roda a coleta,
commita os dados novos (`site/data`, `pilar1-intel/digests`, `pilar1-intel/state`, `history`) e publica `site/` no
GitHub Pages. Ele já roda **de hora em hora** (`schedule` ativo) e também pelo botão **Run workflow**; um `push`
que mude só a interface (`site/index.html`, `site/assets/**`) republica o site sem recoletar, passando antes pelo
QA do frontend. Para desligar a coleta automática, comente o bloco `schedule`.

1. Faça um fork (ou crie o repositório e dê push).
2. **Settings → Pages → Source: GitHub Actions.**
3. **Actions → "Atualizar hub" → Run workflow** para a primeira execução.

Se você também roda localmente, use só um dos dois agendadores (ou dê `git pull` antes de rodar),
para não divergir o estado de deduplicação.

### No seu próprio site / domínio

Depois do fork no ar pelo Pages, o site fica em `https://<usuário>.github.io/<repo>/`. Para servir no seu
domínio:

1. **Settings → Pages → Custom domain** com o seu endereço (ex.: `seguranca.seudominio.com`) — o GitHub cria o
   arquivo `CNAME` e cuida do HTTPS; aponte um registro CNAME do seu DNS para `<usuário>.github.io`.
2. Ajuste `pilar1-intel/sources.json` → `feed.siteUrl` para o mesmo endereço (é o que entra nos links do
   RSS em `site/data/feed.xml`).

Como o site é estático, também dá para hospedar fora do GitHub (Cloudflare Pages, Netlify, Vercel ou qualquer
servidor): a coleta roda num GitHub Actions (ou localmente, agendada) e você publica a pasta `site/` já com os
`site/data/*.js` gerados. O que mantém os dados vivos é o coletor rodando — sem ele, o site congela na última
coleta.

### Consumir os dados direto (sem fork)

Se você só quer **mostrar as notícias no seu site** sem rodar o coletor, pode consumir os dados do HUB público
direto — eles são servidos com `Access-Control-Allow-Origin: *`, então funcionam cross-origin:

- **RSS** (jeito mais simples): assine `https://rodbra.github.io/Sume/data/feed.xml` no seu leitor ou renderize
  no seu site. Há também `feed-hot.xml` só com os alertas quentes (KEV ou nota alta).
- **JSON/JS** (para montar sua própria interface): um `<script>` de
  `https://rodbra.github.io/Sume/data/news.js` carrega `window.HUB_NEWS`; idem `threats.js` →
  `window.HUB_THREATS`. Ou um `fetch()` do mesmo endereço.

Trade-off: assim você depende do HUB estar no ar e da licença atual (que pode mudar), e fica preso ao
schema/cadência dele. Um **fork** (acima) te dá dados próprios, domínio próprio e independência. Em qualquer
dos dois casos, mantenha os **créditos das fontes** (abaixo).

### Reaproveitando o projeto (fork)

O código é **MIT** — use, modifique e publique à vontade, inclusive em projeto fechado; só **mantenha o
arquivo [`LICENSE`](LICENSE)**. Dar crédito ao autor não é obrigatório pela licença, mas é **bem-vindo**: um
link do tipo "Powered by [Sumé Security HUB](https://github.com/RodBra/Sume)" ajuda o projeto. Ao republicar os
dados, você herda as obrigações das fontes: preserve os créditos da tabela
**[Fontes de dados e licenças](#fontes-de-dados-e-licenças)** (RansomLook em CC BY 4.0, MITRE, o aviso da NVD,
GHSA) e mantenha `"showVictimNames": false` em `threats.json` para não expor nomes de vítimas.

## Testes

```sh
go vet ./... && go test ./...  # coletores (também no Actions: .github/workflows/go.yml)
node tests/qa-frontend.mjs     # site — ~45 s; sai com código 1 se algo falhar
```

Abre o site num Edge/Chrome headless (servidor estático próprio, não precisa do `Serve-Site`) e verifica
~40 pontos: rotas e links diretos, filtros da newsletter (time, caderno, OWASP, busca), "Ler resumo"/"Copiar",
ranking de ransomware abrindo e fechando, filtros da página de ameaças, imagens e fontes, ausência de rolagem
lateral em 390/820/1440 px, tema claro/escuro, e se a CSP de fato bloqueia rede e scripts injetados. Qualquer
exceção JS, erro de console ou recurso quebrado também reprova. Requer Node 22+ (sem dependências);
outro navegador: `BROWSER=<caminho> node tests/qa-frontend.mjs`.

## Estrutura

```
cmd/sume/                executável: news, rank, threats, history e run (orquestrador + commit dos dados)
internal/
  news/                  newsletter de IA → digests/*.md, state/news-archive.json, site/data/news.js e feed.xml
  rank/                  destaque da capa por modelo local (Ollama) → state/rank.json, site/data/rank.js
  threats/               ransomware + ATT&CK + menções → site/data/threats.js
  history/               base acumulada em history/ (JSON Lines por mês)
  teams/, stories/       lente Red/Blue/Purple e agrupamento de histórias repetidas
  feed/, fetch/, images/ RSS/Atom, HTTP seguro (anti-SSRF), imagens
  text/, jsonio/, config/, rx/  utilitários
pilar1-intel/
  sources.json           fontes, keywords e regras OWASP da newsletter
  threats.json           fontes de threat intel, setores, países, aliases e stoplist
  state/, digests/       estado dos coletores e digests diários em Markdown
  Serve-Site.ps1         servidor estático local (só localhost)
  Register-IntelTask.ps1 agendamento no Windows
history/                 histórico acumulado (ver history/README.md)
site/
  index.html, assets/    interface (HTML/CSS/JS puro, CSP restrita)
  data/                  dados gerados (window.HUB_NEWS / window.HUB_THREATS) e feed.xml
```

## Fontes de dados e licenças

| Fonte | Uso | Licença / termos |
|---|---|---|
| [RansomLook](https://www.ransomlook.io) | posts de vítimas e perfis de grupos de ransomware | CC BY 4.0 (atribuição) |
| [MITRE ATT&CK](https://attack.mitre.org) | grupos, aliases, descrições | uso livre com atribuição à MITRE |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | vulnerabilidades exploradas | domínio público (governo dos EUA) |
| [arXiv API](https://info.arxiv.org/help/api/) | pesquisa | metadados abertos; respeita 3 s entre chamadas |
| [NVD API](https://nvd.nist.gov/developers) | CVEs recém-publicados | domínio público; 1 chamada por hora (limite sem chave: 5 a cada 30 s). *This product uses the NVD API but is not endorsed or certified by the NVD.* |
| [OSV.dev](https://osv.dev) / [GitHub Advisory Database](https://github.com/advisories) | avisos de pacotes de IA | GHSA: CC BY 4.0 |
| Feeds RSS de veículos e blogs | manchetes e links | só título, resumo curto e link para o original |

## Metodologia e limitações

- **Categorias OWASP** seguem o [OWASP Top 10 for LLM Applications **2026**](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
  (publicado em 03/08/2026). A numeração mudou em relação a 2025 — por exemplo, *Excessive Agency* passou de
  LLM06 para LLM03, *Improper Output Handling* de LLM05 para LLM10, e *System Prompt Leakage* virou
  **LLM08 Hidden Context Exposure**. As notícias já arquivadas são migradas automaticamente pelo mapeamento
  em `internal/news/owasp.go`. O histórico em `history/` só cresce, então registros anteriores a 2026-11-17
  guardam as tags da edição 2025 (ver `history/README.md`).
- Posts em leak sites são **alegações de criminosos**, não confirmações de incidente. Alguns
  "grupos" republicam vazamentos antigos.
- **Setor e país** das vítimas são estimados a partir do post: primeiro rótulos explícitos do leak
  site (`Industry:`, `Country:`), depois ccTLD do domínio e, por fim, palavras-chave (vence o termo
  que aparece mais cedo na descrição). Posts sem descrição não são classificados; a cobertura (%)
  aparece ao lado de cada gráfico.
- **Menções a grupos ATT&CK** usam nome + aliases com stoplist para nomes ambíguos (ex.: "Play").
  O ranking melhora conforme o histórico diário acumula.
- Atribuição de origem vem da descrição do ATT&CK e exige frase de atribuição ("attributed to…",
  "China-nexus") — não é inferida do país-alvo.
- Para não exibir nomes de vítimas, defina `"showVictimNames": false` em `threats.json`.
- **Time (Red/Blue/Purple)** de cada notícia é estimado por regras em `sources.json` → `teams`
  (o título pesa mais que o resumo; "defesa contra X" é Blue, "ataque" é Red, avaliação/benchmark ou
  ataque + defesa é Purple; sem sinal claro fica sem time). Medido em 90 papers rotulados: 84% de acerto,
  ~70% em amostra inédita; trocar Red por Blue (o erro grave) aconteceu 1 vez em 90 — os demais erros
  ficam na fronteira com Purple.
- **Destaque na capa por IA local** (`internal/rank`): um modelo pequeno no Ollama (padrão `qwen3:4b`, ~2,5 GB,
  roda inteiro numa GPU de 8 GB) responde 6 perguntas de sim/não sobre cada notícia dos últimos 7 dias (é de
  segurança? incidente real? vulnerabilidade/técnica nova? defesa concreta? afeta produto muito usado? é
  marketing/opinião?). A nota de 0 a 10 é calculada no código a partir das respostas, e o site soma (nota − 5) × 3 ao
  peso da capa. Pedir a nota direto ao modelo deu escala quase binária (0 ou 9); com perguntas de sim/não a
  distribuição fica útil. Cada notícia é avaliada uma vez (cache em `state/rank.json`). Defesa contra prompt
  injection no texto das notícias: resposta presa a um esquema JSON de booleanos, nenhum texto do modelo é publicado,
  peso limitado e endpoint só local. Se outro modelo estiver carregado no Ollama, a etapa não o desaloja e tenta na
  hora seguinte.
- **Imagens da newsletter:** a imagem de capa (`og:image` ou mídia do feed) das notícias de fontes primárias
  e agregadores é baixada pelo coletor para `site/data/img/` (fora do git) e servida pelo próprio site, com
  crédito ao veículo. Pesquisa (arXiv) e KEV recebem uma capa gerada (constelação própria de cada notícia).
  As imagens pertencem aos veículos: para publicar só com capas geradas, defina `"thirdParty": false`
  em `sources.json` → `images`.

## Segurança

Todo conteúdo de terceiros é tratado como não-confiável: XML com DTD desabilitado, texto
renderizado só via `textContent`, links restritos a `http(s)` e CSP sem `unsafe-inline`.
