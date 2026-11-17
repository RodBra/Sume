# Histórico do Sumé Security HUB

Base acumulada pelo `sume history` (Go) a cada execução da coleta (de hora em hora).
Diferente do estado dos coletores (`pilar1-intel/state/`, com retenção de 90–120 dias), **aqui nada é apagado**.

Formato: **JSON Lines** (um objeto JSON por linha), um arquivo por mês. Sem banco, sem instalação,
diffs pequenos no git e leitura direta por DuckDB, pandas, Power Query (Excel/Power BI) ou PowerShell.
Cada registro tem um `id` estável (hash): rodar a coleta de novo não duplica nada.

## Conjuntos

| Pasta | Um registro por… | Arquivo do mês de… |
|---|---|---|
| `news/` | notícia da newsletter (na primeira vez que entrou) | `first_seen` |
| `ransomware/` | post de vítima em leak site (via RansomLook) | `discovered` |
| `mentions/` | notícia de threat intel que cita grupo APT/ransomware | `date` |
| `daily/` | dia: retrato dos indicadores (reescrito ao longo do dia; vale o último) | ano |

### `news/AAAA-MM.jsonl`
`id`, `first_seen` (edição, AAAA-MM-DD), `group` (`kev`/`research`/`primary`/`aggregator`), `source`, `title`,
`link`, `published` (ISO UTC), `summary` (≤420 caracteres), `tags` (OWASP LLM), `team` (`red`/`blue`/`purple`/null —
classificação **no momento da captura**; o site recalcula com as regras atuais).

> **Edição OWASP:** a partir de 2026-11-17 as tags seguem o OWASP Top 10 for LLM Apps **2026**. Como este
> histórico só cresce, registros anteriores guardam a numeração **2025**. A numeração mudou assim:
> `LLM03 Supply Chain`→`LLM04`, `LLM04 Data/Model Poisoning`→`LLM05`, `LLM05 Improper Output Handling`→`LLM10`,
> `LLM06 Excessive Agency`→`LLM03`, `LLM07 System Prompt Leakage`→`LLM08 Hidden Context Exposure`,
> `LLM08 Vector/Embedding`→`LLM09`, `LLM09 Misinformation`→`LLM07`, `LLM10 Unbounded Consumption`→`LLM06`
> (LLM01 e LLM02 não mudaram).

### `ransomware/AAAA-MM.jsonl`
`id`, `discovered` (ISO), `group`, `victim` (null se `showVictimNames: false` em `threats.json`),
`sector`, `country` (estimativas automáticas — ver README principal), `first_seen` (quando entrou no histórico).
**Posts em leak sites são alegações de criminosos, não incidentes confirmados.**

### `mentions/AAAA-MM.jsonl`
`id`, `date`, `source`, `title`, `link`, `apt` (ids MITRE ATT&CK, ex.: `G0007`), `ransom` (nomes de grupos), `first_seen`.

### `daily/AAAA.jsonl`
`date`, `updated_utc`, `news` (`items_today`, `by_group`, `by_team`, `by_tag`),
`ransomware` (`posts_window`, `posts_prev_window`, `window_days`, `groups_active`, `posts_last_day`, `top`, `sectors`,
`countries`, `sector_coverage`, `country_coverage`), `apt` (`mentions_window`, `top`).

O histórico de ransomware começa com o que o RansomLook devolvia na primeira execução (~60 dias antes de 16/11/2026);
notícias e retratos diários começam em 16/11/2026.

## Consultas

**DuckDB** (`duckdb` na linha de comando ou em Python):
```sql
-- vítimas por grupo e mês
SELECT strftime(CAST(discovered AS TIMESTAMP), '%Y-%m') AS mes, "group", count(*) AS vitimas
FROM read_json_auto('history/ransomware/*.jsonl')
GROUP BY ALL ORDER BY mes, vitimas DESC;

-- notícias por time ao longo do tempo
SELECT first_seen, team, count(*) FROM read_json_auto('history/news/*.jsonl') GROUP BY ALL ORDER BY 1;
```

**pandas**
```python
import pandas as pd, glob
rw = pd.concat(pd.read_json(f, lines=True) for f in glob.glob("history/ransomware/*.jsonl"))
rw.groupby([rw.discovered.dt.to_period("W"), "sector"]).size().unstack(fill_value=0)
```

**PowerShell**
```powershell
Get-Content history\ransomware\*.jsonl | ConvertFrom-Json | Group-Object country | Sort-Object Count -Descending | Select-Object -First 10 Name, Count
```

**Excel / Power BI:** Obter Dados → Pasta → `history\ransomware` → combinar arquivos → transformar cada linha com "Analisar → JSON".
