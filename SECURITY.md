# Política de segurança

O Sumé Security HUB é um projeto *sobre* segurança, então levamos a sério a segurança do próprio projeto.
Obrigado por dedicar tempo a relatar algo com responsabilidade.

## Como relatar uma vulnerabilidade

**Não abra uma issue pública para vulnerabilidades.** Use o canal privado do GitHub:

1. Vá à aba **[Security](https://github.com/RodBra/Sume/security)** do repositório.
2. Clique em **"Report a vulnerability"** (Relatar uma vulnerabilidade).
3. Descreva o problema, o impacto e, se possível, um passo a passo para reproduzir.

O relato fica **privado** entre você e os mantenedores até ser corrigido e divulgado em conjunto.

> *English:* please report security issues privately via the repository's **Security → "Report a vulnerability"**
> tab (GitHub private advisories), not through public issues.

### O que esperar
- **Confirmação** do recebimento assim que possível.
- Uma avaliação se procede e qual a severidade.
- Correção e, se você quiser, crédito na nota de divulgação.

Este é um projeto independente mantido por voluntários, sem SLA — faremos o possível, mas sem garantia de prazo.

## Escopo

**Dentro do escopo** (o que é nosso):
- O site estático em `site/` (ex.: XSS via conteúdo de terceiros, falha de sanitização, bypass da CSP).
- O coletor em Go (`cmd/`, `internal/`) — ex.: SSRF no cliente de rede, path traversal, injeção ao gerar arquivos.
- Os workflows do GitHub Actions (`.github/workflows/`).

**Fora do escopo:**
- As **fontes de terceiros** que agregamos (feeds, APIs, RansomLook, NVD, MITRE etc.) — relate ao respectivo projeto.
- Conteúdo de notícias/avisos em si (nomes de CVE, descrições): é dado coletado, não um defeito nosso.
- O conteúdo tratado como **dado não confiável** de propósito (texto de modelo local, feeds): se você achar uma
  forma de ele **escapar** da sanitização e executar/injetar, aí sim é vulnerabilidade — relate.
- Ataques que exijam acesso físico à máquina do mantenedor ou engenharia social.

## Nota de privacidade

O site não tem backend, não roda formulário próprio e a inscrição na newsletter é um **link** para a página
hospedada do provedor de e-mail — nenhum dado de visitante passa pelo Sumé. Imagens de veículos podem ser
carregadas da URL original (https) com `referrerpolicy=no-referrer`.
