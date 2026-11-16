# Sumé Security HUB

> **Sumé** é a divindade tupi-guarani da sabedoria — o nome dá a cara brasileira e tecnológica ao projeto.

Newsletter diária de **segurança em IA** e painel de **atividade de grupos de ameaça**, gerados
por coletores em PowerShell e servidos como um site estático (sem backend, sem build).

- **Newsletter** — edições diárias com pesquisa (arXiv cs.CR), CISA KEV filtrado para tooling de IA,
  blogs primários (OWASP GenAI, MITRE ATLAS, NVIDIA, CSA…) e agregadores. Cada item é classificado
  em **OWASP Top 10 for LLM Apps** e em classes de bug de infra (RCE, SSRF, SQLi, auth bypass).
- **Grupos de ameaça**
  - **Top 10 ransomware** por vítimas publicadas em leak sites (30 dias), com tendência diária,
    setores e países mais atingidos, últimas atividades e menções na mídia.
  - **Top 10 grupos MITRE ATT&CK** mais citados em notícias e relatórios de threat intel, com
    atribuição, aliases, alvos históricos e as últimas manchetes.
  - Feed de **atividade recente**.

## Rodando localmente (Windows)

```powershell
cd pilar1-intel
.\Run-Hub.ps1            # coleta tudo e gera site\data\*.js (~1 min)
.\Serve-Site.ps1         # http://localhost:8787/
.\Register-IntelTask.ps1 # opcional: agenda de hora em hora (-Daily -At 08:00 p/ 1x ao dia)
```

Requer apenas Windows PowerShell 5.1 (nativo) ou PowerShell 7+ (Linux/macOS). Sem Python, Node ou dependências externas.

## Rodando no GitHub (Actions + Pages)

O workflow [`.github/workflows/hub.yml`](.github/workflows/hub.yml) roda os coletores, commita os
dados novos (`site/data`, `pilar1-intel/digests`, `pilar1-intel/state`) e publica `site/` no
GitHub Pages. **No momento ele só roda manualmente**; para execução de hora em hora,
descomente o bloco `schedule` no arquivo.

1. Faça um fork (ou crie o repositório e dê push).
2. **Settings → Pages → Source: GitHub Actions.**
3. **Actions → "Atualizar hub" → Run workflow** para a primeira execução.

Se você também roda localmente, use só um dos dois agendadores (ou dê `git pull` antes de rodar),
para não divergir o estado de deduplicação.

## Testes do site

```powershell
node tests/qa-frontend.mjs   # ~45 s; sai com código 1 se algo falhar
```

Abre o site num Edge/Chrome headless (servidor estático próprio, não precisa do `Serve-Site`) e verifica
~40 pontos: rotas e links diretos, filtros da newsletter (time, caderno, OWASP, busca), "Ler resumo"/"Copiar",
ranking de ransomware abrindo e fechando, filtros da página de ameaças, imagens e fontes, ausência de rolagem
lateral em 390/820/1440 px, tema claro/escuro, e se a CSP de fato bloqueia rede e scripts injetados. Qualquer
exceção JS, erro de console ou recurso quebrado também reprova. Requer Node 22+ (sem dependências);
outro navegador: `BROWSER=<caminho> node tests/qa-frontend.mjs`.

## Estrutura

```
pilar1-intel/
  Run-Hub.ps1            orquestra os coletores (chamado pela tarefa agendada)
  Collect-Intel.ps1      newsletter de IA → digests/*.md, state/news-archive.json, site/data/news.js
  Collect-Threats.ps1    ransomware + ATT&CK + menções → site/data/threats.js
  sources.json           fontes, keywords e regras OWASP da newsletter
  threats.json           fontes de threat intel, setores, países, aliases e stoplist
  lib/Common.ps1         parsing RSS/Atom seguro, datas, saída JSON
  Serve-Site.ps1         servidor estático local (só localhost)
  Register-IntelTask.ps1 agendamento no Windows
site/
  index.html, assets/    interface (HTML/CSS/JS puro, CSP restrita)
  data/                  dados gerados (window.HUB_NEWS / window.HUB_THREATS)
```

## Fontes de dados e licenças

| Fonte | Uso | Licença / termos |
|---|---|---|
| [RansomLook](https://www.ransomlook.io) | posts de vítimas e perfis de grupos de ransomware | CC BY 4.0 (atribuição) |
| [MITRE ATT&CK](https://attack.mitre.org) | grupos, aliases, descrições | uso livre com atribuição à MITRE |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | vulnerabilidades exploradas | domínio público (governo dos EUA) |
| [arXiv API](https://info.arxiv.org/help/api/) | pesquisa | metadados abertos; respeita 3 s entre chamadas |
| Feeds RSS de veículos e blogs | manchetes e links | só título, resumo curto e link para o original |

## Metodologia e limitações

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
- **Imagens da newsletter:** a imagem de capa (`og:image` ou mídia do feed) das notícias de fontes primárias
  e agregadores é baixada pelo coletor para `site/data/img/` (fora do git) e servida pelo próprio site, com
  crédito ao veículo. Pesquisa (arXiv) e KEV recebem uma capa gerada (constelação própria de cada notícia).
  As imagens pertencem aos veículos: para publicar só com capas geradas, defina `"thirdParty": false`
  em `sources.json` → `images`.

## Segurança

Todo conteúdo de terceiros é tratado como não-confiável: XML com DTD desabilitado, texto
renderizado só via `textContent`, links restritos a `http(s)` e CSP sem `unsafe-inline`.
