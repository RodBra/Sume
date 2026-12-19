/* Sumé Security HUB — interface estática.
   Todos os dados vêm de feeds de terceiros (não-confiáveis): renderizados só via textContent,
   links restritos a http(s). Nada de innerHTML com dados. */
(function () {
  'use strict';

  var NEWS = window.HUB_NEWS || null;
  // nota de destaque 0–10 dada por modelo local (internal/rank → data/rank.js); ausente = só as regras
  var RANK = (window.HUB_RANK && window.HUB_RANK.scores) || {};
  // "por que importa" PT-BR por modelo local (internal/why → data/why.js); ausente = card só com o resumo da fonte
  var WHY = (window.HUB_WHY && window.HUB_WHY.notes) || {};
  // tradução do resumo p/ PT/ES (internal/translate → data/translate.js); TR[link] = {pt, es}; en fica no original
  var TR = (window.HUB_TRANSLATE && window.HUB_TRANSLATE.notes) || {};
  // resumo no idioma ativo: PT/ES traduzido pela IA quando existe; en (e tradução ausente) fica no original
  function trSummary(link, original) {
    var m = link && TR[link];
    if (m) {
      if (currentLanguage === 'pt-BR' && m.pt) return m.pt;
      if (currentLanguage === 'es' && m.es) return m.es;
    }
    return original;
  }
  var THR  = window.HUB_THREATS || null;
  var REF  = window.HUB_OWASP || null;   // referência OWASP LLM (internal/owaspref → data/owasp.js)
  var ATLAS = window.HUB_ATLAS || null;  // referência MITRE ATLAS (internal/atlasref → data/atlas.js)
  var ATLAS_NAME = {};                   // id AML.T* → nome oficial, p/ chips/tooltips nas notícias
  if (ATLAS && ATLAS.techniques) ATLAS.techniques.forEach(function (tq) { ATLAS_NAME[tq.id] = tq.name; });
  function atlasTitle(id) { return ATLAS_NAME[id] ? id + ' · ' + ATLAS_NAME[id] : id; }
  var INFRA = window.HUB_INFRA || null;  // referência por classe de infra/app-sec (internal/inforef → data/infra.js)
  var VULNS = window.HUB_VULNS || null;  // base de vulns de tooling de IA (internal/vulndb → data/vulns.js)
  var TOOLS = window.HUB_TOOLS || null;  // avanços de IA p/ segurança + catálogo (internal/toolsdb → data/tools.js)
  var UND = window.HUB_UNDERGROUND || null; // sinais underground c/ confiança (internal/underground → data/underground.js)
  var TRENDS = window.HUB_TRENDS || null; // séries temporais da aba Tendências (internal/trends → data/trends.js)

  // Inscrição por e-mail (RSS→e-mail via Buttondown). ÚNICO ponto de configuração: cole aqui o endereço da
  // página de inscrição hospedada do Buttondown (ex.: 'https://buttondown.com/sume') quando a conta existir.
  // Vazio → a seção aparece com "em breve" (nada quebra). Link externo (abre em nova aba): não envia dado pelo
  // nosso site e não exige afrouxar a CSP (form-action 'none' continua valendo). Dois feeds alimentam as duas
  // automações no Buttondown: data/feed.xml (resumo diário) e data/feed-hot.xml (alertas de notícia quente).
  var SUBSCRIBE_URL = '';

  // definições autoritativas por risco OWASP LLM 2026. Conteúdo: PT agora; EN/ES caem no PT até serem traduzidas.
  var OWASP_DEFS = {
    'pt-BR': {
      LLM01: 'Entradas manipuladas — diretas, ou indiretas vindas de conteúdo que o modelo lê — que subvertem as instruções do LLM.',
      LLM02: 'O LLM expõe dados sensíveis na saída: PII, segredos, dados de treino ou de outros usuários.',
      LLM03: 'O agente de IA tem permissões, ferramentas ou autonomia além do necessário, e uma ação indevida vira dano real.',
      LLM04: 'Comprometimento por componentes da cadeia de suprimentos: modelos, pacotes, datasets ou plugins maliciosos ou vulneráveis.',
      LLM05: 'Manipulação de dados de treino, fine-tuning ou embeddings para inserir backdoor, viés ou comportamento malicioso.',
      LLM06: 'Uso sem limites que leva a exaustão de recursos, negação de serviço, "negação de carteira" (custo) ou extração do modelo.',
      LLM07: 'Saídas incorretas ou alucinadas tratadas como confiáveis, levando a decisões erradas.',
      LLM08: 'Vazamento do prompt de sistema, instruções ou contexto oculto que deveriam permanecer protegidos (antes "System Prompt Leakage").',
      LLM09: 'Falhas em RAG e embeddings: envenenamento da base vetorial, vazamento entre tenants, inversão de embedding.',
      LLM10: 'A saída do LLM é repassada a jusante sem validação, abrindo XSS, injeção, SSRF ou RCE.'
    },
    'en': {
      LLM01: 'Manipulated inputs — direct, or indirect from content the model reads — that subvert the LLM\'s instructions.',
      LLM02: 'The LLM exposes sensitive data in its output: PII, secrets, training data or other users\' data.',
      LLM03: 'The AI agent has more permissions, tools or autonomy than needed, and an improper action turns into real harm.',
      LLM04: 'Compromise via supply-chain components: malicious or vulnerable models, packages, datasets or plugins.',
      LLM05: 'Manipulation of training data, fine-tuning or embeddings to plant a backdoor, bias or malicious behavior.',
      LLM06: 'Unbounded usage leading to resource exhaustion, denial of service, "denial of wallet" (cost) or model extraction.',
      LLM07: 'Incorrect or hallucinated outputs treated as trustworthy, leading to wrong decisions.',
      LLM08: 'Leakage of the system prompt, instructions or hidden context that should stay protected (formerly "System Prompt Leakage").',
      LLM09: 'Flaws in RAG and embeddings: vector-store poisoning, cross-tenant leakage, embedding inversion.',
      LLM10: 'The LLM output is passed downstream without validation, opening XSS, injection, SSRF or RCE.'
    },
    'es': {
      LLM01: 'Entradas manipuladas —directas, o indirectas desde contenido que el modelo lee— que subvierten las instrucciones del LLM.',
      LLM02: 'El LLM expone datos sensibles en su salida: PII, secretos, datos de entrenamiento o de otros usuarios.',
      LLM03: 'El agente de IA tiene más permisos, herramientas o autonomía de lo necesario, y una acción indebida se convierte en daño real.',
      LLM04: 'Compromiso por componentes de la cadena de suministro: modelos, paquetes, datasets o plugins maliciosos o vulnerables.',
      LLM05: 'Manipulación de datos de entrenamiento, fine-tuning o embeddings para insertar backdoor, sesgo o comportamiento malicioso.',
      LLM06: 'Uso sin límites que lleva a agotamiento de recursos, denegación de servicio, "denegación de billetera" (costo) o extracción del modelo.',
      LLM07: 'Salidas incorrectas o alucinadas tratadas como confiables, llevando a decisiones erróneas.',
      LLM08: 'Filtración del prompt de sistema, instrucciones o contexto oculto que deberían permanecer protegidos (antes "System Prompt Leakage").',
      LLM09: 'Fallas en RAG y embeddings: envenenamiento del almacén vectorial, filtración entre tenants, inversión de embedding.',
      LLM10: 'La salida del LLM se pasa aguas abajo sin validación, abriendo XSS, inyección, SSRF o RCE.'
    }
  };
  function owaspDef(code) { var m = OWASP_DEFS[currentLanguage] || OWASP_DEFS['pt-BR']; return m[code] || OWASP_DEFS['pt-BR'][code] || ''; }

  // definições das técnicas MITRE ATLAS curadas (nomes oficiais em build.go). PT agora; EN/ES com fallback no PT.
  var ATLAS_DEFS = {
    'pt-BR': {
      'AML.T0051': 'Entradas maliciosas que fazem o LLM ignorar suas instruções originais e seguir as do atacante — diretas, ou indiretas (vindas de conteúdo que o modelo lê).',
      'AML.T0054': 'Induzir o LLM a ignorar, burlar ou sobrepor suas defesas de segurança/alinhamento para obter saídas que ele deveria recusar.',
      'AML.T0056': 'Extrair o prompt de sistema do LLM — via injeção de prompt ou de um arquivo de configuração — expondo instruções que deveriam ficar ocultas.',
      'AML.T0057': 'Prompts que induzem o LLM a vazar informação sensível: dados privados de usuários ou dados proprietários.',
      'AML.T0053': 'Abusar do acesso a um agente de IA para invocar as ferramentas conectadas a ele (serviços, APIs, sistemas).',
      'AML.T0080': 'Manipular o contexto que o LLM de um agente usa, mudando de forma persistente as respostas e ações do agente.',
      'AML.T0110': 'Envenenar ferramentas usadas por agentes (inclusive via MCP) para obter persistência, comprometendo ferramentas já integradas ao ambiente.',
      'AML.T0070': 'Injetar conteúdo malicioso nos dados indexados por um sistema RAG, contaminando respostas futuras baseadas na busca.',
      'AML.T0020': 'Alterar os dados (ou rótulos) usados para treinar um modelo, embutindo vulnerabilidades difíceis de detectar.',
      'AML.T0018': 'Manipular diretamente o modelo — alterando pesos ou inserindo código/backdoor — para uma mudança persistente de comportamento.',
      'AML.T0010': 'Acesso inicial comprometendo a cadeia de suprimentos de IA: modelos, dados, pacotes ou software maliciosos ou vulneráveis.',
      'AML.T0015': 'Dados adversariais que fazem o modelo classificar errado, ou deepfakes que enganam um modelo que espera dado autêntico.',
      'AML.T0029': 'Sobrecarregar um sistema de IA com um fluxo de requisições para degradar ou derrubar o serviço (compute é gargalo caro).',
      'AML.T0034': 'Levar os serviços de IA da vítima além da capacidade normal, com o intuito de inflar o custo de operação.',
      'AML.T0061': 'Injeção de prompt feita para o LLM replicar o próprio prompt na saída, propagando-se a outros LLMs (worm de IA).',
      'AML.T0060': 'Registrar uma entidade controlada pelo atacante (pacote, domínio) com o nome que um LLM alucina, capturando quem confia na saída (slopsquatting).',
      'AML.T0049': 'Explorar uma falha (bug ou design) em aplicação/serviço de IA exposto à internet para comportamento não-intencional — RCE, SSRF, path traversal.'
    },
    'en': {
      'AML.T0051': 'Malicious inputs that make the LLM ignore its original instructions and follow the attacker\'s instead — direct, or indirect (from content the model reads).',
      'AML.T0054': 'Inducing the LLM to ignore, circumvent or override its safety/alignment guardrails to elicit outputs it is meant to withhold.',
      'AML.T0056': 'Extracting the LLM\'s system prompt — via prompt injection or a config file — exposing instructions that should stay hidden.',
      'AML.T0057': 'Prompts that induce the LLM to leak sensitive information: private user data or proprietary data.',
      'AML.T0053': 'Abusing access to an AI agent to invoke the tools connected to it (services, APIs, systems).',
      'AML.T0080': 'Manipulating the context an agent\'s LLM uses, persistently changing the responses it generates or the actions it takes.',
      'AML.T0110': 'Poisoning tools used by AI agents (including via MCP) for persistence, compromising tools already integrated into the environment.',
      'AML.T0070': 'Injecting malicious content into data indexed by a RAG system, contaminating future results that rely on retrieval.',
      'AML.T0020': 'Altering the data (or labels) used to train a model, embedding vulnerabilities that are hard to detect.',
      'AML.T0018': 'Directly manipulating the model — altering weights or inserting code/backdoor — for a persistent change in behavior.',
      'AML.T0010': 'Initial access by compromising the AI supply chain: malicious or vulnerable models, data, packages or software.',
      'AML.T0015': 'Adversarial data that makes the model misclassify, or deepfakes that fool a model expecting authentic input.',
      'AML.T0029': 'Flooding an AI system with requests to degrade or take down the service (compute is an expensive bottleneck).',
      'AML.T0034': 'Driving the victim\'s AI services beyond normal capacity with the intent of inflating operating cost.',
      'AML.T0061': 'A prompt injection crafted so the LLM replicates the prompt in its output, propagating to other LLMs (AI worm).',
      'AML.T0060': 'Registering an attacker-controlled entity (package, domain) under a name an LLM hallucinates, catching whoever trusts the output (slopsquatting).',
      'AML.T0049': 'Exploiting a weakness (bug or design) in an internet-facing AI application/service for unintended behavior — RCE, SSRF, path traversal.'
    },
    'es': {
      'AML.T0051': 'Entradas maliciosas que hacen que el LLM ignore sus instrucciones originales y siga las del atacante — directas, o indirectas (desde contenido que el modelo lee).',
      'AML.T0054': 'Inducir al LLM a ignorar, eludir o anular sus defensas de seguridad/alineación para obtener salidas que debería rechazar.',
      'AML.T0056': 'Extraer el prompt de sistema del LLM — vía inyección de prompt o un archivo de configuración — exponiendo instrucciones que deberían permanecer ocultas.',
      'AML.T0057': 'Prompts que inducen al LLM a filtrar información sensible: datos privados de usuarios o datos propietarios.',
      'AML.T0053': 'Abusar del acceso a un agente de IA para invocar las herramientas conectadas a él (servicios, APIs, sistemas).',
      'AML.T0080': 'Manipular el contexto que usa el LLM de un agente, cambiando de forma persistente sus respuestas y acciones.',
      'AML.T0110': 'Envenenar herramientas usadas por agentes (incluso vía MCP) para lograr persistencia, comprometiendo herramientas ya integradas al entorno.',
      'AML.T0070': 'Inyectar contenido malicioso en los datos indexados por un sistema RAG, contaminando respuestas futuras basadas en la búsqueda.',
      'AML.T0020': 'Alterar los datos (o etiquetas) usados para entrenar un modelo, incrustando vulnerabilidades difíciles de detectar.',
      'AML.T0018': 'Manipular directamente el modelo — alterando pesos o insertando código/backdoor — para un cambio persistente de comportamiento.',
      'AML.T0010': 'Acceso inicial comprometiendo la cadena de suministro de IA: modelos, datos, paquetes o software maliciosos o vulnerables.',
      'AML.T0015': 'Datos adversariales que hacen que el modelo clasifique mal, o deepfakes que engañan a un modelo que espera datos auténticos.',
      'AML.T0029': 'Saturar un sistema de IA con un flujo de solicitudes para degradar o derribar el servicio (el cómputo es un cuello de botella caro).',
      'AML.T0034': 'Llevar los servicios de IA de la víctima más allá de su capacidad normal, con la intención de inflar el costo de operación.',
      'AML.T0061': 'Una inyección de prompt diseñada para que el LLM replique el prompt en su salida, propagándose a otros LLMs (gusano de IA).',
      'AML.T0060': 'Registrar una entidad controlada por el atacante (paquete, dominio) con el nombre que un LLM alucina, atrapando a quien confía en la salida (slopsquatting).',
      'AML.T0049': 'Explotar una falla (bug o diseño) en una aplicación/servicio de IA expuesto a internet para un comportamiento no intencionado — RCE, SSRF, path traversal.'
    }
  };
  function atlasDef(id) { var m = ATLAS_DEFS[currentLanguage] || ATLAS_DEFS['pt-BR']; return m[id] || ATLAS_DEFS['pt-BR'][id] || ''; }

  // strings da seção MITRE ATLAS (cabeçalho/intro/insight). PT/EN/ES, mesma convenção do OWASP_DEFS.
  var ATLAS_I18N = {
    'pt-BR': {
      heading: 'MITRE ATLAS — técnicas adversárias',
      intro: 'Complementar ao OWASP: enquanto o Top 10 nomeia os riscos, o ATLAS mapeia as técnicas que atacantes usam contra sistemas de IA. Classificamos cada incidente do nosso histórico num subconjunto curado de técnicas AML.T*.',
      insight: 'A técnica mais observada no nosso acervo é {name} ({id}): {count} incidentes, {pct}% do total mapeado.',
      tactic: 'Tática',
      note: 'Subconjunto curado das técnicas ATLAS relevantes a LLM, agentes e tooling de IA — não o matrix inteiro.'
    },
    'en': {
      heading: 'MITRE ATLAS — adversary techniques',
      intro: 'Complementary to OWASP: where the Top 10 names the risks, ATLAS maps the techniques attackers use against AI systems. We classify each incident in our history into a curated subset of AML.T* techniques.',
      insight: 'The most observed technique in our corpus is {name} ({id}): {count} incidents, {pct}% of the total mapped.',
      tactic: 'Tactic',
      note: 'A curated subset of ATLAS techniques relevant to LLMs, agents and AI tooling — not the full matrix.'
    },
    'es': {
      heading: 'MITRE ATLAS — técnicas adversarias',
      intro: 'Complementario a OWASP: mientras el Top 10 nombra los riesgos, ATLAS mapea las técnicas que los atacantes usan contra sistemas de IA. Clasificamos cada incidente de nuestro historial en un subconjunto curado de técnicas AML.T*.',
      insight: 'La técnica más observada en nuestro acervo es {name} ({id}): {count} incidentes, {pct}% del total mapeado.',
      tactic: 'Táctica',
      note: 'Un subconjunto curado de técnicas ATLAS relevantes a LLM, agentes y tooling de IA — no el matrix completo.'
    }
  };
  function atlasI18n() { return ATLAS_I18N[currentLanguage] || ATLAS_I18N['pt-BR']; }

  // definições das classes de infra/app-sec (CWE-aligned), por idioma (EN/ES com fallback no PT).
  var INFRA_DEFS = {
    'pt-BR': {
      'rce': 'Execução remota de código: o atacante faz a aplicação rodar comandos ou código à sua escolha no servidor — por injeção de comando do SO, injeção de código, deserialização insegura ou abuso de sandbox. É o impacto mais grave; em tooling de IA aparece muito em servidores MCP, runners de ferramentas e parsers de modelo (ex.: GGUF).',
      'ssrf': 'Server-Side Request Forgery: o atacante induz o servidor a fazer requisições de rede que ele escolhe, alcançando serviços internos, metadados de nuvem (169.254.169.254) ou endpoints que deveriam ser inacessíveis. Comum em recursos de IA que buscam URLs (fetchers, RAG, webhooks, proxies de modelo).',
      'auth-bypass': 'Bypass de autenticação: acesso a funções ou dados sem a credencial exigida — endpoint sem checagem, autenticação ausente por padrão, token/sessão previsível ou falha de controle de acesso. Recorrente em painéis e APIs de tooling de IA expostos sem autenticação.',
      'sqli': 'SQL Injection: entrada não sanitizada muda a estrutura de uma consulta SQL, deixando ler, alterar ou apagar dados — ou escalar para execução. Menos frequente em tooling de IA (que costuma usar APIs/vetores no lugar de SQL direto), mas aparece em back-ends e camadas de persistência.'
    },
    'en': {
      'rce': 'Remote code execution: the attacker makes the application run commands or code of their choosing on the server — via OS command injection, code injection, insecure deserialization or sandbox abuse. The most severe impact; in AI tooling it shows up heavily in MCP servers, tool runners and model parsers (e.g. GGUF).',
      'ssrf': 'Server-Side Request Forgery: the attacker coerces the server into making network requests they control, reaching internal services, cloud metadata (169.254.169.254) or endpoints meant to be unreachable. Common in AI features that fetch URLs (fetchers, RAG, webhooks, model proxies).',
      'auth-bypass': 'Authentication bypass: access to functions or data without the required credential — an unchecked endpoint, auth missing by default, a predictable token/session, or broken access control. Recurrent in AI tooling dashboards and APIs exposed without authentication.',
      'sqli': 'SQL injection: unsanitized input alters the structure of a SQL query, allowing reads, writes or deletes — or escalation to execution. Less frequent in AI tooling (which tends to use APIs/vector stores instead of direct SQL), but present in back-ends and persistence layers.'
    },
    'es': {
      'rce': 'Ejecución remota de código: el atacante hace que la aplicación ejecute comandos o código de su elección en el servidor — por inyección de comandos del SO, inyección de código, deserialización insegura o abuso de sandbox. El impacto más grave; en tooling de IA aparece mucho en servidores MCP, runners de herramientas y parsers de modelo (ej.: GGUF).',
      'ssrf': 'Server-Side Request Forgery: el atacante induce al servidor a hacer peticiones de red que él controla, alcanzando servicios internos, metadatos de nube (169.254.169.254) o endpoints que deberían ser inaccesibles. Común en funciones de IA que recuperan URLs (fetchers, RAG, webhooks, proxies de modelo).',
      'auth-bypass': 'Bypass de autenticación: acceso a funciones o datos sin la credencial requerida — endpoint sin verificación, autenticación ausente por defecto, token/sesión predecible o control de acceso roto. Recurrente en paneles y APIs de tooling de IA expuestos sin autenticación.',
      'sqli': 'Inyección SQL: entrada no saneada cambia la estructura de una consulta SQL, permitiendo leer, alterar o borrar datos — o escalar a ejecución. Menos frecuente en tooling de IA (que suele usar APIs/vectores en vez de SQL directo), pero presente en back-ends y capas de persistencia.'
    }
  };
  function infraDef(code) { var m = INFRA_DEFS[currentLanguage] || INFRA_DEFS['pt-BR']; return m[code] || INFRA_DEFS['pt-BR'][code] || ''; }

  var INFRA_I18N = {
    'pt-BR': {
      heading: 'Classes de infraestrutura — bugs clássicos de aplicação',
      intro: 'Terceira lente, complementar: o OWASP nomeia o risco de IA, o ATLAS a técnica adversária, e aqui ficam as classes de vulnerabilidade clássicas de aplicação (RCE, SSRF, bypass de autenticação, SQLi) que atingem o tooling de IA — em especial servidores MCP e APIs expostas. Agrupa as tags Infra: que a Sumé já atribui.',
      insight: 'A classe mais frequente no nosso acervo é {name} ({short}): {count} incidentes, {pct}% do total classificado — a exploração clássica de aplicação é o grosso da superfície de ataque do tooling de IA.',
      cwe: 'CWE',
      note: 'Classes que a Sumé tagueia hoje (RCE, SSRF, bypass de autenticação, SQLi) — expansível conforme as regras de classificação de infra crescerem.'
    },
    'en': {
      heading: 'Infrastructure classes — classic application bugs',
      intro: 'A third, complementary lens: OWASP names the AI risk, ATLAS the adversary technique, and here sit the classic application vulnerability classes (RCE, SSRF, authentication bypass, SQLi) that hit AI tooling — especially MCP servers and exposed APIs. Groups the Infra: tags Sumé already assigns.',
      insight: 'The most frequent class in our corpus is {name} ({short}): {count} incidents, {pct}% of the total classified — classic application exploitation is the bulk of AI tooling\'s attack surface.',
      cwe: 'CWE',
      note: 'The classes Sumé tags today (RCE, SSRF, authentication bypass, SQLi) — expandable as the infra classification rules grow.'
    },
    'es': {
      heading: 'Clases de infraestructura — bugs clásicos de aplicación',
      intro: 'Una tercera lente, complementaria: OWASP nombra el riesgo de IA, ATLAS la técnica adversaria, y aquí están las clases de vulnerabilidad clásicas de aplicación (RCE, SSRF, bypass de autenticación, SQLi) que afectan al tooling de IA — en especial servidores MCP y APIs expuestas. Agrupa las etiquetas Infra: que Sumé ya asigna.',
      insight: 'La clase más frecuente en nuestro acervo es {name} ({short}): {count} incidentes, {pct}% del total clasificado — la explotación clásica de aplicación es el grueso de la superficie de ataque del tooling de IA.',
      cwe: 'CWE',
      note: 'Las clases que Sumé etiqueta hoy (RCE, SSRF, bypass de autenticación, SQLi) — ampliable a medida que crezcan las reglas de clasificación de infra.'
    }
  };
  function infraI18n() { return INFRA_I18N[currentLanguage] || INFRA_I18N['pt-BR']; }
  // copy editorial do catálogo de Ferramentas e dos marcos (EN/ES; PT vem do Go em tools.js, é o fallback).
  // tools por id; marcos por rótulo de data PT (chave estável). Ver internal/toolsdb/catalog.go.
  var TOOLS_COPY = {
    'en': {
      tools: {
        xbow: 'Autonomous pentester: chains reconnaissance, discovery and exploitation against web targets and validates each finding. It was the first AI to top HackerOne\'s US leaderboard (Jun 2025), above human researchers.',
        pentestgpt: 'Assistant that uses an LLM to guide the tester through the pentest phases — suggests next steps, interprets tool output and keeps the attack\'s reasoning. One of the early milestones of offensive AI.',
        cai: 'Open agent framework for offensive security: builds attack workflows with real tools, designed to be auditable and reproducible rather than a black box.',
        nebula: 'AI pentest assistant that turns intent into commands, runs recon/exploitation tools and summarizes results — designed to run even with local models.',
        caldera: 'Adversary-emulation platform that autonomously runs attack chains mapped to ATT&CK. A mature base on which AI plugins are automating operation planning.',
        garak: 'LLM vulnerability scanner: fires hundreds of probes for prompt injection, jailbreak, data leakage and hallucination against a model and reports where it fails. It\'s the "nmap" of AI red teaming.',
        pyrit: 'Python Risk Identification Toolkit: automates generative-AI red teaming with orchestrated, multi-turn attacks, used by Microsoft\'s own AI red team.',
        promptfoo: 'Evaluation and red teaming of LLM apps: generates adversarial attacks and measures the app against the OWASP LLM Top 10 risks, right in the CI pipeline.',
        giskard: 'Quality and security scanning for ML/LLM models: automatically detects prompt injection, leaks, bias and harmful responses.',
        art: 'Reference library for adversarial ML: implements attacks (evasion, poisoning, extraction) and their matching defenses — both the offensive and defensive sides of model security.',
        counterfit: 'A pioneer in automating security assessments of ML systems. Now archived, but a historical milestone that paved the way for today\'s AI red teaming.',
        bigsleep: 'Agent that hunts memory vulnerabilities in real code. It found the first real AI-discovered vuln (SQLite), blocked a 0-day before exploitation and is already credited with flaws in FFmpeg, ImageMagick and Safari\'s WebKit.',
        vulnhuntr: 'Uses an LLM to trace data flow from input to the vulnerable sink in Python projects and find exploitable, end-to-end 0-days — without relying on signatures.',
        ossfuzz: 'Google\'s continuous-fuzzing infrastructure began using LLMs to automatically generate test harnesses, widening coverage and uncovering flaws that were previously out of reach.',
        seccopilot: 'SOC copilot: summarizes incidents, correlates signals and guides response in natural language. It evolved into autonomous agents that triage alerts and phishing.',
        charlotte: 'Generative security analyst built into the EDR: answers questions about the telemetry, prioritizes threats and speeds up investigation — from the junior analyst to the threat hunter.',
        secgemini: 'Gemini applied to threat intelligence (and the experimental Sec-Gemini model) summarizes campaigns, enriches indicators and speeds up malware analysis on top of the Mandiant/VirusTotal base.',
        morpheus: 'GPU-accelerated framework that applies AI to large volumes of telemetry to detect phishing, data leakage and anomalous behavior in near real time.'
      },
      milestones: {
        '2023': { date: '2023', title: 'PentestGPT: an LLM guiding the pentest', body: 'Academic research shows a language model driving the stages of a penetration test — the first sign that AI would move from occasional assistance to orchestrating attacks end to end.' },
        'out/2024': { date: 'Oct 2024', title: 'From Naptime to Big Sleep: the first real vulnerability found by an AI', body: 'Google\'s agent (Project Zero + DeepMind) finds an exploitable buffer overflow in SQLite — the first real memory vulnerability discovered by an AI agent in widely used software.' },
        'jun/2025': { date: 'Jun 2025', title: 'XBOW reaches #1 on HackerOne (US)', body: 'The autonomous pentester XBOW tops HackerOne\'s US leaderboard — the first AI to surpass all human researchers, with over a thousand reports in a few months (human review before submission, per platform policy).' },
        'jul/2025': { date: 'Jul 2025', title: 'Big Sleep stops an exploitation before the attackers', body: 'Google\'s agent finds CVE-2025-6965 in SQLite, a flaw the company says was known only to threat actors. Google calls it the first time an AI directly thwarts a real-world exploitation attempt.' },
        'ago/2025': { date: 'Aug 2025', title: '20 open-source flaws, found without human intervention', body: 'Big Sleep reports 20 vulnerabilities in widely used projects (FFmpeg, ImageMagick), each discovered and reproduced by the agent — with a human expert only checking before the report.' },
        'set/2025': { date: 'Sep 2025', title: 'The other side: offensive AI tooling within anyone\'s reach', body: 'Offensive AI frameworks become a dual-use concern: Villager (Cyberspike) passes 11k downloads on PyPI, and HexStrike AI — an MCP server exposing 150+ tools to any agent — is cited in discussions exploiting the Citrix NetScaler flaws within hours of disclosure. The risk stops being hypothetical.' },
        'nov/2025': { date: 'Nov 2025', title: 'Big Sleep credited with up to 5 WebKit (Safari) flaws', body: 'Apple credits Google\'s agent with discovering up to five vulnerabilities in WebKit, Safari\'s engine — a sign that AI bug hunting already pays off against large targets, not just libraries.' }
      }
    },
    'es': {
      tools: {
        xbow: 'Pentester autónomo: encadena reconocimiento, descubrimiento y explotación en objetivos web y valida cada hallazgo. Fue la primera IA en liderar el ranking de EE. UU. de HackerOne (jun 2025), por encima de los investigadores humanos.',
        pentestgpt: 'Asistente que usa un LLM para guiar al tester por las fases del pentest — sugiere próximos pasos, interpreta salidas de herramientas y mantiene el razonamiento del ataque. Uno de los primeros hitos de la IA ofensiva.',
        cai: 'Framework abierto de agentes para seguridad ofensiva: arma flujos de ataque con herramientas reales, pensado para ser auditable y reproducible en vez de una caja negra.',
        nebula: 'Asistente de pentest con IA que traduce la intención en comandos, ejecuta herramientas de recon/explotación y resume resultados — pensado para funcionar incluso con modelos locales.',
        caldera: 'Plataforma de emulación de adversario que ejecuta de forma autónoma cadenas de ataque mapeadas en ATT&CK. Base madura sobre la cual plugins de IA automatizan la planificación de las operaciones.',
        garak: 'Escáner de vulnerabilidades de LLM: lanza cientos de sondas de prompt injection, jailbreak, filtración de datos y alucinación contra un modelo y reporta dónde falla. Es el "nmap" del red team de IA.',
        pyrit: 'Python Risk Identification Toolkit: automatiza el red teaming de IA generativa con ataques orquestados y multironda, usado por el propio equipo de red team de IA de Microsoft.',
        promptfoo: 'Evaluación y red teaming de aplicaciones LLM: genera ataques adversariales y mide la app contra los riesgos del OWASP LLM Top 10, directo en el pipeline de CI.',
        giskard: 'Escaneo de calidad y seguridad de modelos de ML/LLM: detecta inyección de prompt, filtraciones, sesgo y respuestas dañinas de forma automatizada.',
        art: 'Biblioteca de referencia en ML adversarial: implementa ataques (evasión, envenenamiento, extracción) y las defensas correspondientes — el lado ofensivo y el defensivo de la seguridad de modelos.',
        counterfit: 'Pionero en la automatización de evaluaciones de seguridad de sistemas de ML. Hoy archivado, pero un hito histórico que abrió el camino al red teaming de IA actual.',
        bigsleep: 'Agente que caza vulnerabilidades de memoria en código real. Encontró la 1ª vuln real descubierta por IA (SQLite), frenó un 0-day antes de su explotación y ya tiene crédito por fallas en FFmpeg, ImageMagick y el WebKit de Safari.',
        vulnhuntr: 'Usa un LLM para rastrear el flujo de datos desde la entrada hasta el punto vulnerable en proyectos Python y encontrar 0-days explotables de extremo a extremo — sin depender de firmas.',
        ossfuzz: 'La infraestructura de fuzzing continuo de Google empezó a usar LLMs para generar automáticamente los harnesses de prueba, ampliando la cobertura y descubriendo fallas antes inalcanzables.',
        seccopilot: 'Copiloto de SOC: resume incidentes, correlaciona señales y orienta la respuesta en lenguaje natural. Evolucionó hacia agentes autónomos que clasifican alertas y phishing.',
        charlotte: 'Analista de seguridad generativo integrado al EDR: responde preguntas sobre la telemetría, prioriza amenazas y acelera la investigación — del analista júnior al cazador de amenazas.',
        secgemini: 'Gemini aplicado a la inteligencia de amenazas (y el modelo experimental Sec-Gemini) resume campañas, enriquece indicadores y acelera el análisis de malware sobre la base de Mandiant/VirusTotal.',
        morpheus: 'Framework acelerado por GPU que aplica IA a grandes volúmenes de telemetría para detectar phishing, filtración de datos y comportamiento anómalo en tiempo casi real.'
      },
      milestones: {
        '2023': { date: '2023', title: 'PentestGPT: un LLM guiando el pentest', body: 'Una investigación académica muestra un modelo de lenguaje conduciendo las etapas de una prueba de intrusión — la primera señal de que la IA pasaría del apoyo puntual a orquestar ataques de extremo a extremo.' },
        'out/2024': { date: 'oct 2024', title: 'De Naptime a Big Sleep: la 1ª vulnerabilidad real encontrada por una IA', body: 'El agente de Google (Project Zero + DeepMind) encuentra un buffer overflow explotable en SQLite — la primera vulnerabilidad real de memoria descubierta por un agente de IA en software ampliamente usado.' },
        'jun/2025': { date: 'jun 2025', title: 'XBOW llega al nº 1 de HackerOne (EE. UU.)', body: 'El pentester autónomo XBOW lidera el ranking estadounidense de HackerOne — la primera IA en superar a todos los investigadores humanos, con más de mil reportes en pocos meses (revisión humana antes del envío, por política de la plataforma).' },
        'jul/2025': { date: 'jul 2025', title: 'Big Sleep frena una explotación antes que los atacantes', body: 'El agente de Google encuentra el CVE-2025-6965 en SQLite, una falla que, según la empresa, solo era conocida por actores de amenaza. Google dice que es la primera vez que una IA frustra directamente un intento de explotación en el mundo real.' },
        'ago/2025': { date: 'ago 2025', title: '20 fallas en open source, encontradas sin intervención humana', body: 'Big Sleep reporta 20 vulnerabilidades en proyectos ampliamente usados (FFmpeg, ImageMagick), cada una descubierta y reproducida por el agente — con un experto humano solo verificando antes del reporte.' },
        'set/2025': { date: 'sep 2025', title: 'El otro lado: tooling ofensivo de IA al alcance de cualquiera', body: 'Los frameworks ofensivos de IA se vuelven una preocupación dual-use: Villager (Cyberspike) supera los 11 mil descargas en PyPI, y HexStrike AI — servidor MCP que expone 150+ herramientas a cualquier agente — es citado en discusiones de explotación de las fallas de Citrix NetScaler pocas horas tras el aviso. El riesgo deja de ser hipótesis.' },
        'nov/2025': { date: 'nov 2025', title: 'Big Sleep acreditado por hasta 5 fallas en WebKit (Safari)', body: 'Apple acredita al agente de Google por el descubrimiento de hasta cinco vulnerabilidades en WebKit, el motor de Safari — señal de que la caza de bugs por IA ya rinde en objetivos de gran porte, no solo en bibliotecas.' }
      }
    }
  };
  function toolDesc(tool) { var m = TOOLS_COPY[currentLanguage]; return (m && m.tools[tool.id]) || tool.desc; }
  function milestoneCopy(m) { var c = TOOLS_COPY[currentLanguage]; return (c && c.milestones[m.date]) || m; }

  // ------------------------------------------------------------ utils
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style') el.style.cssText = v;   // via CSSOM: permitido pela CSP sem 'unsafe-inline'
      else if (k === 'text') el.textContent = v;
      else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
  function safeUrl(u) { return (typeof u === 'string' && /^https?:\/\//i.test(u)) ? u : null; }
  function link(url, text, cls) {
    var u = safeUrl(url);
    return u ? h('a', { href: u, target: '_blank', rel: 'noopener noreferrer', class: cls, text: text }) : h('span', { class: cls, text: text });
  }
  var SVGNS = 'http://www.w3.org/2000/svg';
  function s(tag, attrs) { var el = document.createElementNS(SVGNS, tag); if (attrs) for (var k in attrs) el.setAttribute(k, attrs[k]); for (var i = 2; i < arguments.length; i++) add(el, arguments[i]); return el; }

  function copyText(str, onDone) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(str).then(onDone).catch(function () { fallbackCopy(str, onDone); });
    } else {
      fallbackCopy(str, onDone);
    }
  }
  function fallbackCopy(str, onDone) {
    var ta = document.createElement('textarea');
    ta.value = str;
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    ta.setAttribute('readonly', '');
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      if (onDone) onDone();
    } catch (e) {}
    document.body.removeChild(ta);
  }

  function parseDate(iso) { var d = iso ? new Date(iso) : null; return d && !isNaN(d) ? d : null; }
  function fmtDate(iso, opts) {
    var d = parseDate(iso); if (!d) return '';
    opts = opts || { day: '2-digit', month: 'short', year: 'numeric' };
    return opts.timeStyle ? d.toLocaleString('pt-BR', opts) : d.toLocaleDateString('pt-BR', opts);
  }
  function fmtEdition(ed) { // 'AAAA-MM-DD' sem fuso
    var p = ed.split('-'); var d = new Date(+p[0], +p[1] - 1, +p[2]);
    return d.toLocaleDateString('pt-BR', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
  }
  function fmtShort(ed) { var p = ed.split('-'); return p[2] + '/' + p[1]; }
  function ago(iso) {
    var d = parseDate(iso); if (!d) return '';
    var m = Math.round((Date.now() - d) / 60000);
    if (m < 60) return 'há ' + Math.max(m, 1) + ' min';
    var hh = Math.round(m / 60); if (hh < 48) return 'há ' + hh + ' h';
    return 'há ' + Math.round(hh / 24) + ' dias';
  }
  function nf(n) { return (n || 0).toLocaleString('pt-BR'); }
  function pct(a, b) { return b ? Math.round((a / b) * 100) : 0; }
  function cap(sv) { return sv ? sv.replace(/\b\w/g, function (c) { return c.toUpperCase(); }) : sv; }

  // ------------------------------------------------------------ tooltip
  var tip = document.getElementById('tooltip');
  function showTip(text, x, y) {
    tip.textContent = text; tip.hidden = false;
    var r = tip.getBoundingClientRect();
    var left = Math.min(window.innerWidth - r.width - 8, Math.max(8, x + 12));
    var top = y - r.height - 12; if (top < 8) top = y + 16;
    tip.style.left = left + 'px'; tip.style.top = top + 'px';
  }
  function hideTip() { tip.hidden = true; }
  document.addEventListener('touchstart', function (e) {
    if (!e.target.closest('.hit') && !e.target.closest('.minibars li') && !e.target.closest('.rank-btn')) {
      hideTip();
    }
  }, { passive: true });

  // ------------------------------------------------------------ tema
  var root = document.documentElement;
  try { var saved = localStorage.getItem('hub-theme'); if (saved) root.setAttribute('data-theme', saved); } catch (e) {}
  document.getElementById('themeBtn').addEventListener('click', function () {
    var cur = root.getAttribute('data-theme') ||
      (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    var next = cur === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('hub-theme', next); } catch (e) {}
  });

  // ------------------------------------------------------------ charts
  function daysLabels(fromIso, n) {
    var d0 = parseDate(fromIso) || new Date(Date.now() - (n - 1) * 864e5);
    return Array.from({ length: n }, function (_, i) {
      var d = new Date(d0.getTime() + i * 864e5);
      return d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit', timeZone: 'UTC' });
    });
  }

  function sparkline(series, stretch) {
    var w = 104, ht = 26, n = series.length, max = Math.max.apply(null, series.concat([1]));
    var pts = series.map(function (v, i) { return [(i / Math.max(n - 1, 1)) * (w - 2) + 1, ht - 2 - (v / max) * (ht - 4)]; });
    var d = pts.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join(' ');
    // stretch: a svg preenche a largura da coluna (preserveAspectRatio none); traço fica fino via vector-effect
    var attrs = { class: 'spark', viewBox: '0 0 ' + w + ' ' + ht, 'aria-hidden': 'true' };
    if (stretch) attrs.preserveAspectRatio = 'none';
    var svg = s('svg', attrs);
    svg.appendChild(s('path', { class: 'area', d: d + ' L' + (w - 1) + ' ' + ht + ' L1 ' + ht + ' Z' }));
    svg.appendChild(s('path', { class: 'line', d: d, 'vector-effect': 'non-scaling-stroke' }));
    return svg;
  }

  function bigSpark(series, labels, unit) {
    var w = 600, ht = 70, n = series.length, max = Math.max.apply(null, series.concat([1]));
    var x = function (i) { return (i / Math.max(n - 1, 1)) * (w - 8) + 4; };
    var y = function (v) { return ht - 4 - (v / max) * (ht - 12); };
    var d = series.map(function (v, i) { return (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(v).toFixed(1); }).join(' ');
    var svg = s('svg', { class: 'big-spark', viewBox: '0 0 ' + w + ' ' + ht, preserveAspectRatio: 'none', role: 'img',
      'aria-label': t('daily_total') + series.reduce(function (a, b) { return a + b; }, 0) + ' ' + unit });
    svg.appendChild(s('line', { class: 'axis', x1: 0, x2: w, y1: ht - 4, y2: ht - 4 }));
    svg.appendChild(s('path', { class: 'area', d: d + ' L' + x(n - 1) + ' ' + (ht - 4) + ' L' + x(0) + ' ' + (ht - 4) + ' Z' }));
    svg.appendChild(s('path', { class: 'line', d: d, 'vector-effect': 'non-scaling-stroke' }));
    var dot = s('circle', { class: 'dot', r: 4, cx: -10, cy: -10, 'vector-effect': 'non-scaling-stroke' });
    svg.appendChild(dot);
    var step = w / n;
    series.forEach(function (v, i) {
      var r = s('rect', { class: 'hit', x: i * step, y: 0, width: step, height: ht });
      function triggerTip(clientX, clientY) {
        dot.setAttribute('cx', x(i)); dot.setAttribute('cy', y(v));
        showTip(labels[i] + ' — ' + v + ' ' + unit, clientX, clientY);
      }
      r.addEventListener('mousemove', function (e) { triggerTip(e.clientX, e.clientY); });
      r.addEventListener('mouseleave', function () { hideTip(); dot.setAttribute('cx', -10); });
      r.addEventListener('touchstart', function (e) {
        if (e.touches && e.touches[0]) triggerTip(e.touches[0].clientX, e.touches[0].clientY);
      }, { passive: true });
      svg.appendChild(r);
    });
    var wrap = h('div');
    wrap.appendChild(svg);
    wrap.appendChild(h('div', { class: 'axis-labels' }, h('span', { text: labels[0] }), h('span', { text: labels[n - 1] })));
    return wrap;
  }

  function miniBars(rows, total, unit, onSelect, isSelected) {
    if (!rows || !rows.length) return h('p', { class: 'muted small', text: t('no_data') });
    var max = Math.max.apply(null, rows.map(function (r) { return r.count; }));
    return h('ul', { class: 'minibars' }, rows.map(function (r) {
      var sel = isSelected && isSelected(r.name);
      var cls = onSelect ? ('interactive' + (sel ? ' selected' : '')) : '';
      var tipTxt = r.name + ': ' + nf(r.count) + ' ' + unit + (total ? ' (' + pct(r.count, total) + '%)' : '') + (onSelect ? ' · clique para filtrar' : '');
      // a11y: o <li> continua listitem; a interação fica num <button> overlay (role/teclado/aria nativos)
      var li = h('li', { class: cls, 'data-name': r.name },
        h('span', { class: 'mname', text: r.name }),
        h('span', { class: 'mtrack' }, h('span', { class: 'mbar', style: 'width:' + (r.count / max * 100) + '%' })),
        h('span', { class: 'mval', text: nf(r.count) }),
        onSelect ? h('button', {
          type: 'button', class: 'mbtn',
          'aria-pressed': String(!!sel),
          'aria-label': 'Filtrar incidentes recentes por ' + r.name,
          onclick: function () { onSelect(r.name); }
        }) : null);
      li.addEventListener('mousemove', function (e) { showTip(tipTxt, e.clientX, e.clientY); });
      li.addEventListener('mouseleave', hideTip);
      li.addEventListener('touchstart', function (e) {
        if (e.touches && e.touches[0]) showTip(tipTxt, e.touches[0].clientX, e.touches[0].clientY);
      }, { passive: true });
      return li;
    }));
  }

  // ------------------------------------------------------------ LANGUAGE SWITCHER
  try {
    var savedLang = localStorage.getItem('hub-language');
    if (savedLang && LANGUAGES[savedLang]) {
      currentLanguage = savedLang;
    }
  } catch (e) {}

  var LANG_LABELS = { 'pt-BR': 'PT', 'en': 'EN', 'es': 'ES' };

  // Troca o idioma: guarda a escolha, marca o botão ativo e re-renderiza a view atual (invalida o memo).
  // Traduz os rótulos fixos do index.html (fora do render JS): qualquer elemento com data-i18n="chave".
  // data-i18n-attr="attr:chave[,attr:chave]" traduz atributos (ex.: placeholder, aria-label, title).
  function updateStaticI18n() {
    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      var v = t(el.getAttribute('data-i18n'));
      if (v && v !== el.getAttribute('data-i18n')) el.textContent = v;
    });
    document.querySelectorAll('[data-i18n-attr]').forEach(function (el) {
      el.getAttribute('data-i18n-attr').split(',').forEach(function (pair) {
        var p = pair.split(':'), attr = p[0] && p[0].trim(), key = p[1] && p[1].trim();
        if (!attr || !key) return;
        var v = t(key);
        if (v && v !== key) el.setAttribute(attr, v);
      });
    });
  }

  function applyLanguage(lang) {
    if (!LANGUAGES[lang]) return;
    currentLanguage = lang;
    try { localStorage.setItem('hub-language', lang); } catch (e) {}
    document.documentElement.lang = lang;
    document.querySelectorAll('.lang-btn').forEach(function (b) {
      b.setAttribute('aria-pressed', String(b.getAttribute('data-lang') === lang));
    });
    rendered = {};          // força re-render de todas as views
    lastRoutedHash = null;  // destrava o route() (ele ignora hash repetido)
    updateStaticI18n();
    route();
  }

  function setupLanguageSwitcher() {
    var langSelector = h('div', { class: 'lang-selector', role: 'group', 'aria-label': 'Idioma / Language' },
      Object.keys(LANG_LABELS).map(function (lang) {
        return h('button', {
          type: 'button', class: 'lang-btn', 'data-lang': lang,
          'aria-pressed': String(lang === currentLanguage),
          onclick: function () { applyLanguage(lang); },
          text: LANG_LABELS[lang]
        });
      }));
    var topbar = document.querySelector('.topbar-inner');
    if (topbar) topbar.appendChild(langSelector);
    document.documentElement.lang = currentLanguage;
    updateStaticI18n();
  }

  // ------------------------------------------------------------ NEWSLETTER (primeira página de jornal)
  setupLanguageSwitcher();
  var newsState = { edition: null, tag: null, group: null, team: null, q: '', unreadOnly: false, savedOnly: false };

  // ---- Estado de leitura por aparelho (localStorage; sem login/servidor/CSP) ----
  // Chave = link da matéria (URL estável). Tudo em try/catch: em aba privada / storage bloqueado
  // a leitura pode falhar — degrada para "nada lido" e os toggles simplesmente não persistem.
  var READ_KEY = 'sume.read.v1';
  var readSet = (function () {
    try {
      var raw = JSON.parse(localStorage.getItem(READ_KEY) || '[]');
      return new Set(Array.isArray(raw) ? raw : []);
    } catch (e) { return new Set(); }
  })();
  // carimbo de quando cada matéria foi marcada (p/ as estatísticas "hoje / 7 dias" do painel "Minha leitura").
  // Paralelo ao readSet (que continua sendo a verdade de "está lida"): itens do v1 sem carimbo contam no total,
  // mas não em hoje/semana — honesto, não inventamos data. Mapa { link: epochMs }.
  var READLOG_KEY = 'sume.readlog.v1';
  var readLog = (function () {
    try {
      var raw = JSON.parse(localStorage.getItem(READLOG_KEY) || '{}');
      return (raw && typeof raw === 'object' && !Array.isArray(raw)) ? raw : {};
    } catch (e) { return {}; }
  })();
  function saveReadLog() { try { localStorage.setItem(READLOG_KEY, JSON.stringify(readLog)); } catch (e) {} }
  function isRead(link) { return !!link && readSet.has(link); }
  function saveRead() {
    try { localStorage.setItem(READ_KEY, JSON.stringify(Array.from(readSet))); } catch (e) {}
  }
  function setRead(link, val) {
    if (!link) return;
    if (val) {
      readSet.add(link);
      if (!readLog[link]) { readLog[link] = Date.now(); saveReadLog(); }
    } else {
      readSet.delete(link);
      if (readLog[link]) { delete readLog[link]; saveReadLog(); }
    }
    saveRead();
  }
  // ---- "Ler depois" / favoritos (localStorage; mesma base, independente do estado de leitura) ----
  var SAVE_KEY = 'sume.save.v1';
  var saveSet = (function () {
    try { var raw = JSON.parse(localStorage.getItem(SAVE_KEY) || '[]'); return new Set(Array.isArray(raw) ? raw : []); }
    catch (e) { return new Set(); }
  })();
  function isSaved(link) { return !!link && saveSet.has(link); }
  function setSaved(link, val) {
    if (!link) return;
    if (val) saveSet.add(link); else saveSet.delete(link);
    try { localStorage.setItem(SAVE_KEY, JSON.stringify(Array.from(saveSet))); } catch (e) {}
  }
  // gancho chamado quando uma matéria muda de lida/não-lida: a Newsletter registra aqui o
  // recálculo ao vivo da barra "progresso da edição" (sem re-render). No-op nas outras views.
  var readChangeHook = null;
  var vulnDeepCve = null;  // CVE do deep-link #vulnerabilidades/CVE-… (filtra + rola até o card)
  // visão rolante "Recentes": janela de 48h por data de publicação, à frente das edições datadas (08:00→08:00).
  // Resolve o "checo no meio do dia e a edição ainda está magra" sem desfazer as edições por data.
  var RECENT_ED = 'recentes';
  var RECENT_HOURS = 48;
  function edLabel(ed) { return ed === RECENT_ED ? t('recent_short') : fmtShort(ed); }
  // lente por time: classificação feita no coletor (internal/teams, regras em sources.json → teams)
  // "Red/Blue/Purple team" são termos padrão de segurança — não traduzidos. A dica (tooltip) é traduzida em tempo de render.
  var TEAMS = { red: 'Red team', blue: 'Blue team', purple: 'Purple team' };
  var TEAM_HINT_KEY = { red: 'attack', blue: 'defense', purple: 'bridge' };
  function teamHint(k) { return t(TEAM_HINT_KEY[k]); }
  function teamBadge(it) { return TEAMS[it.team] ? h('span', { class: 'team-badge t-' + it.team, title: teamHint(it.team), text: TEAMS[it.team] }) : null; }

  // peso editorial: exploração ativa > fonte primária > comunidade > pesquisa; tags OWASP e recência desempatam
  var GROUP_WEIGHT = { kev: 40, advisory: 34, primary: 30, aggregator: 20, research: 10 };
  // nº de veículos por história na edição atual (campo "story" vem do coletor: internal/stories)
  var storySize = {};
  function newsScore(it) {
    var d = parseDate(it.published), age = d ? (Date.now() - d) / 864e5 : 30;
    return (GROUP_WEIGHT[it.group] || 0) + Math.min((it.tags || []).length, 2) * 4 +   /* teto: lote de avisos acumula tags de dezenas de CVEs */ (it.summary ? 2 : 0) + (newsImage(it) ? 3 : 0) + (typeof RANK[it.link] === 'number' ? (Math.max(0, Math.min(10, RANK[it.link])) - 5) * 3 : 0) + Math.min((storySize[it.story] || 1) - 1, 3) * 3 - Math.min(age, 30) * 1.2;   // história coberta por vários veículos sobe   // idade pesa: aviso de 3 semanas não é manchete
  }
  // tamanhos dos blocos (grade de 6 colunas): manchete + 2 de apoio, depois padrões alternados
  var FRONT = ['lead', 'side', 'side'];
  var ROWS = [['half', 'half'], ['third', 'third', 'third'], ['wide', 'narrow'], ['third', 'third', 'third'], ['narrow', 'wide']];
  var MAX_BLOCKS = 14;   // além disso, "Mais nesta edição" em lista compacta
  var MAX_PER_GROUP = 4;  // capa de jornal mistura cadernos: nenhum ocupa mais que 4 blocos (o resto vai para "Mais")
  var MAX_PER_SOURCE = 2; // nem uma fonte sozinha enche seu caderno (ex.: NVD lotava os 4 de "Avisos"); garante vaga p/ outras
  function blockSizes(n) {
    var out = FRONT.slice(0, n), r = 0;
    while (out.length < n) { ROWS[r % ROWS.length].forEach(function (s) { if (out.length < n) out.push(s); }); r++; }
    // última linha incompleta: o que sobrou estica até fechar a linha
    var spans = { lead: 4, side: 2, half: 3, third: 2, wide: 4, narrow: 2 }, used = 0, lastRowStart = 3;
    for (var i = 3; i < out.length; i++) { if (used % 6 === 0) lastRowStart = i; used += spans[out[i]]; }
    var rest = used % 6;
    if (out.length > 3 && rest) { var tail = out.length - lastRowStart; out.splice(lastRowStart, tail); out.push.apply(out, tail === 1 ? ['full'] : tail === 2 ? ['half', 'half'] : ['third', 'third', 'third']); }
    if (n === 1) out = ['full'];
    return out;
  }

  function generateMarkdownDigest(edition, items, groups, filters) {
    var lines = [];
    lines.push('# Sumé Security HUB — Segurança em IA');
    lines.push(edition === RECENT_ED
      ? '**Edição:** ' + t('recent_short') + ' (' + t('recent_window') + ')'
      : '**Edição:** ' + fmtEdition(edition) + ' (' + edition + ')');
    lines.push('**Total de Notícias:** ' + items.length);
    if (filters && filters.length) lines.push('**Filtros aplicados:** ' + filters.join(' · '));
    lines.push('');
    lines.push('---');
    lines.push('');
    items.forEach(function (it, idx) {
      var grpTitle = groupShort(it.group, groups && groups[it.group]) || (it.group || 'Geral');
      lines.push('### ' + (idx + 1) + '. ' + (it.title || 'Sem título'));
      lines.push('- **Fonte:** ' + (it.source || 'N/A') + (it.published ? ' · ' + it.published.slice(0, 10) : ''));
      if (it.link) lines.push('- **Link:** ' + it.link);
      lines.push('- **Caderno:** ' + grpTitle);
      if (it.tags && it.tags.length) lines.push('- **Categorias:** ' + it.tags.join(', '));
      if (it.team && TEAMS[it.team]) lines.push('- **Time:** ' + TEAMS[it.team]);
      if (it.authors && it.authors.length) lines.push('- **Autores:** ' + it.authors.join(', '));
      if (it.summary) {
        lines.push('');
        lines.push('> ' + it.summary.trim().replace(/\n+/g, ' '));
      }
      lines.push('');
    });
    lines.push('---');
    lines.push('*Gerado por Sumé Security HUB · Divindade tupi-guarani da sabedoria*');
    return lines.join('\n');
  }

  function downloadFile(filename, content) {
    try {
      var blob = new Blob([content], { type: 'text/markdown;charset=utf-8;' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () {
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }, 500);
    } catch (e) {
      var aFallback = document.createElement('a');
      aFallback.href = 'data:text/markdown;charset=utf-8,' + encodeURIComponent(content);
      aFallback.download = filename;
      aFallback.style.display = 'none';
      document.body.appendChild(aFallback);
      aFallback.click();
      setTimeout(function () {
        document.body.removeChild(aFallback);
      }, 500);
    }
  }

  // Seção de inscrição por e-mail no topo da newsletter. Link externo p/ a página do provedor (Buttondown):
  // zero mudança de CSP, nenhum dado passa pelo site. Os dois tipos de e-mail refletem a decisão do projeto
  // (resumo diário + alertas de quente). URL vazia → estado "em breve".
  function renderSignup() {
    var url = safeUrl(SUBSCRIBE_URL);
    // sem URL real de inscrição: não renderiza nada (e-mail ainda não lançado — sem anúncio "em breve").
    // Quando SUBSCRIBE_URL for preenchido, a seção aparece sozinha com o CTA real.
    if (!url) return null;
    var action = h('a', { class: 'subscribe-cta', href: url, target: '_blank', rel: 'noopener noreferrer', text: t('subscribe_cta') });
    return h('section', { class: 'subscribe', 'aria-label': t('subscribe_title') },
      h('div', { class: 'subscribe-body' },
        h('h2', { class: 'subscribe-title', text: t('subscribe_title') }),
        h('p', { class: 'subscribe-lead', text: t('subscribe_lead') }),
        h('ul', { class: 'subscribe-list' },
          h('li', null, h('b', { text: t('subscribe_digest_t') }), ' — ' + t('subscribe_digest_d')),
          h('li', null, h('b', { text: t('subscribe_hot_t') }), ' — ' + t('subscribe_hot_d')))),
      h('div', { class: 'subscribe-action' },
        action,
        h('p', { class: 'subscribe-note small muted', text: t('subscribe_note') })));
  }

  // Painel "Minha leitura" (camada de leitura v2): estatísticas de consumo por aparelho (localStorage)
  // + texto pronto p/ compartilhar no LinkedIn. Recolhido por padrão; só aparece depois que o leitor
  // marcou alguma matéria. Totais vêm do histórico local (readSet/readLog); os recortes por caderno/
  // time/risco e os destaques usam só as lidas que ainda estão no feed atual (NEWS.items) — algumas
  // lidas antigas podem já ter saído do arquivo. Nada é enviado: tudo é derivado do que está no aparelho.
  // Tempo de leitura do conteúdo mostrado no Sumé (título + resumo, ~200 palavras/min).
  // Não é o tempo do artigo externo completo — o site só tem o resumo; é o tempo de consumir o digest.
  var READ_WPM = 200;
  function wordCount(s) { return (String(s || '').trim().match(/\S+/g) || []).length; }
  function itemReadSec(it) { return (wordCount(it.title) + wordCount(it.summary)) / READ_WPM * 60; }
  function readMinutes(items) { var s = 0; for (var i = 0; i < items.length; i++) s += itemReadSec(items[i]); return Math.max(1, Math.round(s / 60)); }

  function renderReadingPanel(allItems, groups) {
    if (!readSet.size) return null;
    var total = readSet.size;
    var now = Date.now();
    var startToday = new Date(); startToday.setHours(0, 0, 0, 0);
    var todayMs = startToday.getTime(), weekMs = now - 7 * 864e5;
    var today = 0, week = 0;
    for (var lk in readLog) {
      var ts = readLog[lk];
      if (typeof ts !== 'number') continue;
      if (ts >= todayMs) today++;
      if (ts >= weekMs) week++;
    }

    // lookup link → item do feed atual
    var byLink = {};
    (allItems || []).forEach(function (it) { if (it.link) byLink[it.link] = it; });
    var readItems = [];
    readSet.forEach(function (link) { if (byLink[link]) readItems.push(byLink[link]); });

    var byGroup = {}, byTeam = {}, byRisk = {};
    readItems.forEach(function (it) {
      if (it.group) byGroup[it.group] = (byGroup[it.group] || 0) + 1;
      if (TEAMS[it.team]) byTeam[it.team] = (byTeam[it.team] || 0) + 1;
      (it.tags || []).forEach(function (tg) { if (owaspCode(tg)) { var nm = shortTag(tg); byRisk[nm] = (byRisk[nm] || 0) + 1; } });
    });
    function topKey(obj) { var best = null, n = -1; for (var k in obj) { if (obj[k] > n) { n = obj[k]; best = k; } } return best; }
    var topGroup = topKey(byGroup), topRisk = topKey(byRisk);
    function sortedPairs(obj, lbl) {
      return Object.keys(obj).sort(function (a, b) { return obj[b] - obj[a]; }).map(function (k) { return lbl(k) + ' ' + obj[k]; });
    }

    // texto p/ LinkedIn, montado de fragmentos i18n (sem prosa de LLM; números reais do histórico local)
    function shareText() {
      var lines = [];
      lines.push(week > 0
        ? t('rp_li_week').replace('{n}', String(week))
        : t('rp_li_total').replace('{n}', String(total)));
      if (topGroup) {
        var focus = t('rp_li_focus').replace('{c}', groupShort(topGroup, groups && groups[topGroup]));
        if (topRisk) focus += ' ' + t('rp_li_risk').replace('{r}', topRisk);
        lines.push(focus);
      }
      // destaques: as 3 lidas mais recentes que ainda estão no feed (desempate por pontuação editorial)
      var highlights = readItems.slice().sort(function (a, b) {
        var ta = readLog[a.link] || 0, tb = readLog[b.link] || 0;
        return tb - ta || newsScore(b) - newsScore(a);
      }).slice(0, 3);
      if (highlights.length) {
        lines.push('');
        lines.push(t('rp_li_highlights'));
        highlights.forEach(function (it) { lines.push('• ' + it.title); });
      }
      lines.push('');
      lines.push(t('rp_li_tags'));
      return lines.join('\n');
    }

    var summary = h('summary', null,
      h('span', { text: t('rp_title') }),
      h('span', { class: 'rp-count', text: ' · ' + total + ' ' + (total === 1 ? t('rp_item_one') : t('rp_item_many')) }));

    var tileList = [
      h('div', { class: 'rp-tile' }, h('div', { class: 'rp-num', text: String(total) }), h('div', { class: 'rp-lbl', text: t('rp_total') })),
      h('div', { class: 'rp-tile' }, h('div', { class: 'rp-num', text: String(week) }), h('div', { class: 'rp-lbl', text: t('rp_week') })),
      h('div', { class: 'rp-tile' }, h('div', { class: 'rp-num', text: String(today) }), h('div', { class: 'rp-lbl', text: t('rp_today') }))
    ];
    // tempo lido: só das lidas ainda no feed (temos o resumo delas) — mesma base do recorte acima
    if (readItems.length) tileList.push(h('div', { class: 'rp-tile' }, h('div', { class: 'rp-num', text: '~' + readMinutes(readItems) }), h('div', { class: 'rp-lbl', text: t('rp_time') })));
    var tiles = h('div', { class: 'rp-stats' }, tileList);

    var breaks = [];
    if (Object.keys(byGroup).length) breaks.push(h('p', { class: 'rp-break' }, h('b', { text: t('rp_by_caderno') }), sortedPairs(byGroup, function (g) { return groupShort(g, groups && groups[g]); }).join(' · ')));
    if (Object.keys(byTeam).length) breaks.push(h('p', { class: 'rp-break' }, h('b', { text: t('rp_by_team') }), sortedPairs(byTeam, function (k) { return TEAMS[k].replace(' team', ''); }).join(' · ')));
    if (topRisk) breaks.push(h('p', { class: 'rp-break' }, h('b', { text: t('rp_top_risk') }), topRisk + ' (' + byRisk[topRisk] + ')'));

    // "Ler depois": contagem total de matérias salvas (a fila se vê pelo filtro "Salvas" na toolbar)
    var savedLine = saveSet.size ? h('p', { class: 'rp-break' }, h('b', { text: t('rp_saved') }), String(saveSet.size)) : null;

    // Histórico detalhado: lidas (ainda no feed, com carimbo) agrupadas por dia, mais recentes primeiro.
    var histItems = readItems.filter(function (it) { return readLog[it.link]; })
      .sort(function (a, b) { return readLog[b.link] - readLog[a.link]; });
    var histEl = null;
    if (histItems.length) {
      var gToday = [], gWeek = [], gBefore = [];
      histItems.forEach(function (it) {
        var ts = readLog[it.link];
        if (ts >= todayMs) gToday.push(it); else if (ts >= weekMs) gWeek.push(it); else gBefore.push(it);
      });
      var HMAX = 40;
      function histWhen(ts, bucket) {
        try {
          return bucket === 'today'
            ? new Date(ts).toLocaleTimeString(currentLanguage, { hour: '2-digit', minute: '2-digit' })
            : new Date(ts).toLocaleDateString(currentLanguage, { day: '2-digit', month: 'short' });
        } catch (e) { return ''; }
      }
      function histGroup(label, arr, bucket) {
        return arr.length ? h('div', { class: 'rp-hist-group' },
          h('div', { class: 'rp-hist-day', text: label + ' (' + arr.length + ')' }),
          h('ul', null, arr.slice(0, HMAX).map(function (it) {
            return h('li', null,
              h('span', { class: 'rp-hist-when', text: histWhen(readLog[it.link], bucket) }),
              link(it.link, it.title, 'rp-hist-title'),
              h('span', { class: 'rp-hist-src', text: ' — ' + it.source }));
          }))) : null;
      }
      var hgroups = [histGroup(t('rp_hist_today'), gToday, 'today'), histGroup(t('rp_hist_week'), gWeek, 'week'), histGroup(t('rp_hist_before'), gBefore, 'before')].filter(Boolean);
      histEl = h('details', { class: 'rp-history' },
        h('summary', null, h('span', { text: t('rp_history') }), h('span', { class: 'rp-count', text: ' · ' + histItems.length })),
        h('div', { class: 'rp-hist-body' }, hgroups));
    }

    var textArea = h('textarea', { class: 'rp-share-text', readonly: 'readonly', rows: '7', 'aria-label': t('rp_share_title') });
    textArea.value = shareText();
    var copyBtn = h('button', { type: 'button', class: 'copy-btn', title: t('rp_copy'), 'aria-label': t('rp_copy') },
      h('span', { class: 'copy-txt', text: t('rp_copy') }));
    copyBtn.addEventListener('click', function () {
      copyText(textArea.value, function () {
        copyBtn.classList.add('copied');
        var txt = copyBtn.querySelector('.copy-txt');
        if (txt) txt.textContent = t('rp_copied');
        setTimeout(function () { copyBtn.classList.remove('copied'); if (txt) txt.textContent = t('rp_copy'); }, 2000);
      });
    });

    var share = h('div', { class: 'rp-share' },
      h('h3', { text: t('rp_share_title') }),
      h('p', { class: 'rp-hint', text: t('rp_share_hint') }),
      textArea,
      h('div', { class: 'rp-share-actions' }, copyBtn));

    var body = h('div', { class: 'rp-body' }, tiles);
    breaks.forEach(function (b) { body.appendChild(b); });
    if (savedLine) body.appendChild(savedLine);
    if (histEl) body.appendChild(histEl);
    body.appendChild(share);
    body.appendChild(h('p', { class: 'rp-note', text: t('rp_note') }));

    return h('details', { class: 'reading-panel' }, summary, body);
  }

  function renderNewsletter() {
    var view = document.getElementById('view-newsletter');
    view.textContent = '';
    if (!NEWS || !NEWS.items) { view.appendChild(h('div', { class: 'card empty', text: t('no_news') })); return; }

    var byEd = {};
    NEWS.items.forEach(function (it) { (byEd[it.edition] = byEd[it.edition] || []).push(it); });
    var editions = Object.keys(byEd).sort().reverse();

    // "Recentes": itens publicados nas últimas RECENT_HOURS a partir da coleta mais recente (NEWS.generated).
    var anchor = NEWS.generated ? Date.parse(NEWS.generated) : NaN;
    if (isNaN(anchor)) anchor = Date.now();
    var recentItems = NEWS.items.filter(function (it) {
      if (!it.published) return false;
      var p = Date.parse(it.published);
      if (isNaN(p)) return false;
      var dh = (anchor - p) / 3600000;
      return dh <= RECENT_HOURS && dh >= -1; // janela [-1h, 48h] p/ tolerar carimbo adiantado
    });
    // ordem de exibição: Recentes primeiro, depois as edições datadas
    var order = recentItems.length ? [RECENT_ED].concat(editions) : editions.slice();
    // padrão: abre em Recentes; respeita deep-link para uma edição datada válida
    if (!newsState.edition) newsState.edition = order[0];
    if (newsState.edition !== RECENT_ED && !byEd[newsState.edition]) newsState.edition = order[0];
    if (newsState.edition === RECENT_ED && !recentItems.length) newsState.edition = editions[0];

    var isRecent = newsState.edition === RECENT_ED;
    var items = isRecent ? recentItems : (byEd[newsState.edition] || []);
    var groups = NEWS.groups || {};
    var tags = {};
    items.forEach(function (it) { (it.tags || []).forEach(function (t) { tags[t] = (tags[t] || 0) + 1; }); });
    var atlasCounts = {};
    items.forEach(function (it) { (it.atlas || []).forEach(function (a) { atlasCounts[a] = (atlasCounts[a] || 0) + 1; }); });
    storySize = {};
    items.forEach(function (it) { if (it.story) storySize[it.story] = (storySize[it.story] || 0) + 1; });

    // Recorte segundo os filtros ativos (caderno/time/categoria/busca) — usado na lista e no download .md
    function applyFilters(arr) {
      var qq = (newsState.q || '').toLowerCase();
      return arr.filter(function (it) {
        if (newsState.group && it.group !== newsState.group) return false;
        if (newsState.team && it.team !== newsState.team) return false;
        if (newsState.tag && (it.tags || []).indexOf(newsState.tag) < 0) return false;
        if (newsState.atlas && (it.atlas || []).indexOf(newsState.atlas) < 0) return false;
        if (newsState.unreadOnly && isRead(it.link)) return false;
        if (newsState.savedOnly && !isSaved(it.link)) return false;
        if (qq && (it.title + ' ' + it.summary + ' ' + it.source).toLowerCase().indexOf(qq) < 0) return false;
        return true;
      });
    }

    var main = h('div', { class: 'paper' });

    var edIdx = order.indexOf(newsState.edition);
    var prevEd = (edIdx < order.length - 1) ? order[edIdx + 1] : null; // mais antiga
    var nextEd = (edIdx > 0) ? order[edIdx - 1] : null; // mais nova

    var go = function (ed) {
      newsState.edition = ed;
      newsState.tag = null;
      newsState.atlas = null;
      newsState.group = null;
      newsState.team = null;
      try { location.hash = '#newsletter/' + ed; } catch (e) {}
      renderNewsletter();
      window.scrollTo(0, 0);
    };

    // Barra de navegação temporal entre edições e download de digest
    var btnPrev = h('button', {
      type: 'button',
      class: 'btn-ed-nav' + (!prevEd ? ' is-disabled' : ''),
      disabled: !prevEd,
      title: prevEd ? 'Ir para a edição anterior (' + edLabel(prevEd) + ')' : 'Esta é a primeira edição disponível',
      onclick: function () { if (prevEd) go(prevEd); }
    }, '◄ Anterior' + (prevEd ? ' (' + edLabel(prevEd) + ')' : ''));

    var btnNext = h('button', {
      type: 'button',
      class: 'btn-ed-nav' + (!nextEd ? ' is-disabled' : ''),
      disabled: !nextEd,
      title: nextEd ? 'Ir para a edição mais recente (' + edLabel(nextEd) + ')' : 'Esta é a edição mais recente',
      onclick: function () { if (nextEd) go(nextEd); }
    }, (nextEd ? '(' + edLabel(nextEd) + ') ' : '') + 'Mais recente ►');

    var edSelect = h('select', {
      class: 'ed-select-input',
      'aria-label': t('select_edition'),
      onchange: function () { go(edSelect.value); }
    }, order.map(function (ed) {
      if (ed === RECENT_ED) {
        return h('option', { value: ed, selected: ed === newsState.edition,
          text: t('recent_option') + ' (' + recentItems.length + ')' });
      }
      var di = editions.indexOf(ed);
      return h('option', { value: ed, selected: ed === newsState.edition,
        text: t('edition_label') + (editions.length - di) + ' · ' + fmtShort(ed) + ' (' + byEd[ed].length + ' notícias)' });
    }));

    var edPickerWrap = h('label', { class: 'ed-picker-label' },
      edSelect
    );

    var btnDownloadMd = h('button', {
      type: 'button',
      class: 'btn-download-md',
      title: t('download_md_title'),
      onclick: function () {
        // respeita os filtros ativos: o .md traz o mesmo recorte que está na tela
        var shown = applyFilters(items);
        var fparts = [];
        if (newsState.group) fparts.push('Caderno: ' + (groupShort(newsState.group, groups[newsState.group]) || newsState.group));
        if (newsState.team && TEAMS[newsState.team]) fparts.push('Time: ' + TEAMS[newsState.team]);
        if (newsState.tag) fparts.push('Categoria: ' + newsState.tag);
        if (newsState.atlas) fparts.push('ATLAS: ' + newsState.atlas);
        if (newsState.q) fparts.push('Busca: "' + newsState.q + '"');
        var mdContent = generateMarkdownDigest(newsState.edition, shown, groups, fparts);
        var filename = 'sume-digest-' + newsState.edition + (fparts.length ? '-filtrado' : '') + '.md';
        downloadFile(filename, mdContent);
        btnDownloadMd.classList.add('downloaded');
        var lbl = btnDownloadMd.querySelector('.dl-label');
        if (lbl) lbl.textContent = 'Baixado!';
        setTimeout(function () {
          btnDownloadMd.classList.remove('downloaded');
          if (lbl) lbl.textContent = 'Baixar .md';
        }, 2200);
      }
    },
      s('svg', { class: 'dl-icon', viewBox: '0 0 16 16', width: '13', height: '13', 'aria-hidden': 'true', focusable: 'false' },
        s('path', { fill: 'currentColor', d: 'M.5 9.9a.5.5 0 0 1 .5.5v2.5a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-2.5a.5.5 0 0 1 1 0v2.5a2 2 0 0 1-2 2H2a2 2 0 0 1-2-2v-2.5a.5.5 0 0 1 .5-.5z' }),
        s('path', { fill: 'currentColor', d: 'M7.646 11.854a.5.5 0 0 0 .708 0l3-3a.5.5 0 0 0-.708-.708L8.5 10.293V1.5a.5.5 0 0 0-1 0v8.793L5.354 8.146a.5.5 0 1 0-.708.708l3 3z' })
      ),
      h('span', { class: 'dl-label', text: t('download') })
    );

    var edNavBar = h('div', { class: 'ed-nav-bar', role: 'region', 'aria-label': t('edition_nav') },
      h('div', { class: 'ed-nav-arrows' }, btnPrev, edPickerWrap, btnNext),
      h('div', { class: 'ed-nav-actions' }, btnDownloadMd)
    );

    var sections = Object.keys(groups).map(function (g) {
      var n = items.filter(function (it) { return it.group === g; }).length;
      return n ? h('button', { type: 'button', class: 'section-link g-' + g, 'aria-pressed': String(newsState.group === g), title: cadernoInfo(g),
        onclick: function () { newsState.group = newsState.group === g ? null : g; renderNewsletter(); } },
        groupShort(g, groups[g]), h('span', { class: 'n', text: String(n) })) : null;
    }).filter(Boolean);

    main.appendChild(edNavBar);

    // tempo de leitura da visão atual (recalculado pelo renderList a cada filtro)
    var readTimeEl = h('span', { class: 'ed-read' });

    // progresso da edição: "Lidas N/M · X%" — aparece após a 1ª matéria marcada (como o painel/filtro),
    // recalculado pelo renderList (filtros) e ao vivo via readChangeHook (marcar lido no card).
    var currentList = [];
    var progressEl = readSet.size ? h('div', { class: 'ed-progress' }) : null;
    function updateEditionProgress() {
      if (!progressEl) return;
      var tot = currentList.length, rd = 0;
      for (var i = 0; i < tot; i++) if (isRead(currentList[i].link)) rd++;
      progressEl.textContent = '';
      if (!tot) return;
      var pct = Math.round(rd / tot * 100);
      progressEl.appendChild(h('span', { class: 'ep-label', text: t('ed_progress') }));
      progressEl.appendChild(h('span', { class: 'ep-track', 'aria-hidden': 'true' }, h('span', { class: 'ep-bar', style: 'width:' + pct + '%' })));
      progressEl.appendChild(h('span', { class: 'ep-count', text: rd + '/' + tot + ' · ' + pct + '%' }));
    }
    readChangeHook = updateEditionProgress;

    main.appendChild(h('header', { class: 'masthead' },
      h('div', { class: 'edline' },
        isRecent
          ? h('span', { class: 'ed-no', text: t('recent_short') })
          : h('span', { class: 'ed-no', text: t('no_edition') + (editions.length - editions.indexOf(newsState.edition)) }),
        h('span', { text: isRecent ? t('recent_window') : fmtEdition(newsState.edition) }),
        h('span', { text: items.length + (items.length === 1 ? ' notícia' : ' notícias') }),
        readTimeEl,
        // frescor da coleta: na visão Recentes e na edição datada mais recente
        ((isRecent || newsState.edition === editions[0]) && NEWS && NEWS.generated) ? h('span', { class: 'ed-fresh', title: fmtDate(NEWS.generated, { dateStyle: 'long', timeStyle: 'short' }), text: t('updated_label') + ' ' + ago(NEWS.generated) }) : null),
      progressEl,
      h('h1', { text: 'Sumé Security HUB — ' + t('security_in_ai') }),
      sections.length ? h('nav', { class: 'sections', 'aria-label': t('sections') }, h('span', { class: 'muted', text: t('sections') }), sections) : null));

    var readingPanel = renderReadingPanel(NEWS.items, groups);
    if (readingPanel) main.appendChild(readingPanel);

    var signup = renderSignup();
    if (signup) main.appendChild(signup);

    // informativo: o que é cada caderno (reaproveita details.more + .muted .small, sem CSS novo)
    var presentGroups = Object.keys(groups).filter(function (g) { return items.some(function (it) { return it.group === g; }); });
    if (presentGroups.length) main.appendChild(h('details', { class: 'more cadernos-help' },
      h('summary', { class: 'muted small', text: t('what_are_cadernos') }),
      h('ul', { class: 'muted small cadernos-legend' }, presentGroups.map(function (g) {
        return h('li', null, h('b', { text: groupShort(g, groups[g]) }), ' — ' + cadernoInfo(g));
      }))));

    var search = h('input', { class: 'search', type: 'search', placeholder: t('search'), value: newsState.q, 'aria-label': t('search') });
    search.addEventListener('input', function () { newsState.q = search.value; renderList(); });
    var tagNames = Object.keys(tags).sort(function (a, b) { return tags[b] - tags[a]; });
    var teamCount = {}; items.forEach(function (it) { if (TEAMS[it.team]) teamCount[it.team] = (teamCount[it.team] || 0) + 1; });
    var teamFilter = Object.keys(teamCount).length ? h('div', { class: 'team-filter', role: 'group', 'aria-label': t('filter_by_team') },
      h('span', { class: 'muted', text: t('team') }),
      ['red', 'blue', 'purple'].map(function (k) {
        return teamCount[k] ? h('button', { type: 'button', class: 'team-btn t-' + k, title: teamHint(k), 'aria-pressed': String(newsState.team === k),
          onclick: function () { newsState.team = newsState.team === k ? null : k; renderNewsletter(); } },
          TEAMS[k].replace(' team', ''), h('span', { class: 'n', text: String(teamCount[k]) })) : null;
      })) : null;
    var atlasNames = Object.keys(atlasCounts).sort(function (a, b) { return atlasCounts[b] - atlasCounts[a]; });
    // filtro "só não lidas": aparece só quando o leitor já marcou alguma matéria (barra limpa p/ quem chega).
    // alterna newsState.unreadOnly e re-renderiza só a lista (não rebuild a toolbar).
    var readFilter = null;
    if (readSet.size) {
      var unreadBtn = h('button', { type: 'button', class: 'unread-toggle', 'aria-pressed': String(newsState.unreadOnly), title: t('filter_unread_aria') },
        h('span', { text: t('filter_unread') }));
      unreadBtn.addEventListener('click', function () {
        newsState.unreadOnly = !newsState.unreadOnly;
        unreadBtn.setAttribute('aria-pressed', String(newsState.unreadOnly));
        renderList();
      });
      readFilter = h('div', { class: 'read-filter', role: 'group', 'aria-label': t('filter_unread_aria') }, unreadBtn);
    }
    // filtro "só salvas" (ler depois): aparece só quando há matérias salvas; mostra a contagem total.
    var savedFilter = null;
    if (saveSet.size) {
      var savedBtn = h('button', { type: 'button', class: 'unread-toggle saved-toggle', 'aria-pressed': String(newsState.savedOnly), title: t('filter_saved_aria') },
        s('svg', { class: 'save-icon', viewBox: '0 0 16 16', width: '11', height: '11', 'aria-hidden': 'true', focusable: 'false' },
          s('path', { fill: 'currentColor', d: 'M4 1a1 1 0 0 0-1 1v12.5a.5.5 0 0 0 .77.42L8 12.4l4.23 2.52a.5.5 0 0 0 .77-.42V2a1 1 0 0 0-1-1H4z' })),
        h('span', { text: t('filter_saved') }), h('span', { class: 'n', text: String(saveSet.size) }));
      savedBtn.addEventListener('click', function () {
        newsState.savedOnly = !newsState.savedOnly;
        savedBtn.setAttribute('aria-pressed', String(newsState.savedOnly));
        renderList();
      });
      savedFilter = h('div', { class: 'read-filter saved-filter', role: 'group', 'aria-label': t('filter_saved_aria') }, savedBtn);
    }
    main.appendChild(h('div', { class: 'toolbar' }, readFilter, savedFilter, search, teamFilter,
      tagNames.length ? h('div', { class: 'chips', role: 'group', 'aria-label': t('filter_by_owasp') }, tagNames.map(function (t) {
        return h('button', { type: 'button', class: 'chip', title: t, 'aria-pressed': String(newsState.tag === t),
          onclick: function () { newsState.tag = newsState.tag === t ? null : t; renderNewsletter(); } },
          tagLabel(t), h('span', { class: 'n', text: String(tags[t]) }));
      })) : null,
      atlasNames.length ? h('div', { class: 'chips atlas-chips', role: 'group', 'aria-label': t('filter_by_atlas') }, atlasNames.map(function (a) {
        return h('button', { type: 'button', class: 'chip chip-atlas', title: atlasTitle(a), 'aria-pressed': String(newsState.atlas === a),
          onclick: function () { newsState.atlas = newsState.atlas === a ? null : a; renderNewsletter(); } },
          a, h('span', { class: 'n', text: String(atlasCounts[a]) }));
      })) : null));

    var listHost = h('div');
    main.appendChild(listHost);

    // o botão "Ler resumo" só faz sentido quando o resumo está cortado pelo clamp; o truncamento
    // só é mensurável após o layout (com as fontes prontas), então poda-se pós-render: onde o resumo
    // cabe inteiro, esconde o botão e tira a affordance — senão "clico e nada aparece" (issue #1).
    function tidyExpanders() {
      var run = function () {
        if (!listHost.isConnected) return;
        [].forEach.call(listHost.querySelectorAll('.block'), function (block) {
          var p = block.querySelector('p.summary'), btn = block.querySelector('.expand-btn');
          if (!p || !btn) return;
          var truncated = p.scrollHeight > p.clientHeight + 2;   // blocos recém-criados nascem fechados
          btn.hidden = !truncated;
          p.classList.toggle('full', !truncated);
          if (!truncated) p.removeAttribute('title');
        });
      };
      if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { requestAnimationFrame(run); });
      else requestAnimationFrame(run);
    }

    function renderList() {
      var list = applyFilters(items).sort(function (a, b) { return newsScore(b) - newsScore(a); });
      // mesma história em vários veículos → um bloco só (o de maior pontuação) com "Também em: …"
      // passe único: o 1º da história (maior pontuação, a lista já está ordenada) vira o bloco; os outros, "Também em"
      var byStory = {}, grouped = [];
      list.forEach(function (it) {
        if (it.story && byStory[it.story]) { byStory[it.story]._also.push(it); return; }
        var o = {}; for (var k in it) o[k] = it[k];
        o._also = [];
        if (it.story) byStory[it.story] = o;
        grouped.push(o);
      });
      list = grouped;
      // tempo de leitura da visão filtrada (blocos; "também em" não conta); some em visão vazia
      readTimeEl.textContent = list.length ? t('read_time').replace('{n}', String(readMinutes(list))) : '';
      currentList = list; updateEditionProgress();   // progresso da edição reflete a visão filtrada
      listHost.textContent = '';
      if (!list.length) { listHost.appendChild(h('div', { class: 'card empty', text: items.length ? 'Nenhuma notícia com esse filtro.' : 'Nada novo nesta edição.' })); return; }

      var front = [], more = [], perGroup = {}, perSource = {};
      // filtrando um caderno específico, os limites de capa não se aplicam (quer ver tudo daquele caderno)
      var cap = newsState.group ? MAX_BLOCKS : MAX_PER_GROUP;
      var srcCap = newsState.group ? MAX_BLOCKS : MAX_PER_SOURCE;
      list.forEach(function (it) {
        var n = perGroup[it.group] || 0, ns = perSource[it.source] || 0;
        if (front.length < MAX_BLOCKS && n < cap && ns < srcCap) { front.push(it); perGroup[it.group] = n + 1; perSource[it.source] = ns + 1; } else more.push(it);
      });
      var sizes = blockSizes(front.length);
      listHost.appendChild(h('div', { class: 'front' }, front.map(function (it, i) { return newsBlock(it, sizes[i], groups); })));
      if (more.length) listHost.appendChild(h('section', { class: 'more-news' },
        h('h2', { text: t('more_in_this_issue') }),
        h('ul', null, more.map(function (it) {
          return h('li', { class: isRead(it.link) ? 'is-read' : null }, h('span', { class: 'kick g-' + it.group }, groupShort(it.group, groups[it.group]), teamBadge(it)), link(it.link, it.title, 'more-title'),
            h('span', { class: 'muted small', text: ' — ' + it.source + (it._also.length ? ' +' + it._also.length + (it._also.length === 1 ? ' veículo' : ' veículos') : '') }));
        }))));
      tidyExpanders();
    }
    renderList();

    view.appendChild(main);
  }

  // rótulo de grupo vem do sources.json com emoji na frente ("📄 Pesquisa (arXiv)") — a marca não usa emoji
  function groupName(label) { return String(label || '').replace(/^[^\p{L}\p{N}]+/u, ''); }
  // nome curto do caderno, para o chapéu de cada bloco
  var GROUP_SHORT = { kev: 'Exploração ativa', advisory: 'Avisos', research: 'Pesquisa', primary: 'Fontes primárias', aggregator: 'Comunidade' };
  function groupShort(g, label) { return GROUP_SHORT[g] || groupName(label); }
  // explicação de cada caderno (filtro da newsletter) — chave i18n por grupo
  var CADERNO_KEY = { kev: 'cad_kev', advisory: 'cad_advisory', research: 'cad_research', primary: 'cad_primary', aggregator: 'cad_aggregator' };
  function cadernoInfo(g) { return CADERNO_KEY[g] ? t(CADERNO_KEY[g]) : ''; }
  // "LLM01 Prompt Injection" → "Prompt Injection" (o código fica no title)
  function shortTag(t) { return String(t).replace(/^LLM\d+\s+/, ''); }
  // Código OWASP com a edição vigente (ex.: "LLM08 Hidden Context Exposure" → "LLM08:2026"); vazio p/ tags não-OWASP (Infra: …)
  var OWASP_EDITION = '2026';
  function owaspCode(t) { var m = /^(LLM\d+)\b/.exec(String(t)); return m ? m[1] + ':' + OWASP_EDITION : ''; }
  // Rótulo com o código da edição ao lado do nome: "LLM08:2026 Hidden Context Exposure"
  function tagLabel(t) { var c = owaspCode(t); return c ? c + ' ' + shortTag(t) : shortTag(t); }

  function newsBlock(it, size, groups) {
    // estado de leitura (localStorage): art/readBtn preenchidos abaixo; applyReadState atualiza em
    // tempo real (sem re-render) a classe do card e o botão. Não auto-desmarca ao recolher.
    var art, readBtn, saveBtn;
    function applyReadState(val) {
      setRead(it.link, val);
      if (art) art.classList.toggle('is-read', val);
      if (readBtn) {
        readBtn.setAttribute('aria-pressed', String(val));
        var rt = readBtn.querySelector('.read-txt');
        if (rt) rt.textContent = val ? t('read_done') : t('mark_read');
      }
      if (readChangeHook) readChangeHook();   // barra "progresso da edição" ao vivo
    }
    // "Ler depois": marca/desmarca em tempo real (sem re-render); não toca no estado de leitura
    function applySaveState(val) {
      setSaved(it.link, val);
      if (art) art.classList.toggle('is-saved', val);
      if (saveBtn) {
        saveBtn.setAttribute('aria-pressed', String(val));
        var st = saveBtn.querySelector('.save-txt');
        if (st) st.textContent = val ? t('saved') : t('save_later');
      }
    }
    // arXiv: "[Autor A, Autor B et al.] resumo…" → autores na meta, resumo limpo
    var summary = it.summary || '', authors = null;
    var m = /^\[([^\]]{1,240})\]\s*/.exec(summary);
    if (m) {
      summary = summary.slice(m[0].length);
      var first = m[1].split(',')[0].replace(/\s+et al\.?$/, '').trim();
      authors = first + (/,|et al/.test(m[1]) ? ' et al.' : '');
    }
    summary = trSummary(it.link, summary);   // PT/ES: usa a tradução da IA quando existe (en fica no original)
    var p = summary ? h('p', { class: 'summary', title: t('click_expand') }, summary) : null;
    // voz PT-BR do card: "por que importa" gerado por IA local; só aparece quando existe frase para o link
    var whyTxt = (it.link && WHY[it.link]) || '';
    var whyLine = whyTxt ? h('p', { class: 'why' }, h('span', { class: 'why-k', text: t('why_matters') }), whyTxt) : null;
    var expBtn = null;
    if (p) {
      var expTxt = h('span', { class: 'exp-txt', text: t('read_summary') });
      var expIcon = h('span', { class: 'exp-icon', 'aria-hidden': 'true', text: '▾' });
      expBtn = h('button', {
        type: 'button',
        class: 'expand-btn',
        'aria-expanded': 'false',
        'aria-label': t('expand_summary'),
        onclick: function (e) {
          e.stopPropagation();
          toggleSummary();
        }
      }, expTxt, expIcon);

      function toggleSummary() {
        if (p.classList.contains('full')) return;   // resumo cabe inteiro no clamp: nada a expandir (issue #1)
        var open = p.classList.toggle('open');
        expBtn.setAttribute('aria-expanded', String(open));
        expTxt.textContent = open ? 'Recolher resumo' : 'Ler resumo';
        expIcon.textContent = open ? '▴' : '▾';
        if (open) applyReadState(true);   // ler o resumo marca como lida (ajuste manual no botão "Lido")
      }
      p.addEventListener('click', toggleSummary);
    }

    var copyBtn = h('button', {
      type: 'button',
      class: 'copy-btn',
      title: t('copy_citation_md'),
      'aria-label': t('copy_citation'),
      onclick: function (e) {
        e.stopPropagation();
        var tagStr = (it.tags && it.tags.length) ? ' [' + it.tags.map(shortTag).join(', ') + ']' : '';
        var pub = it.published ? ' (' + fmtDate(it.published, { day: '2-digit', month: 'short', year: 'numeric' }) + ')' : '';
        var citation = '[' + it.title + '](' + it.link + ') — ' + it.source + pub + tagStr;
        copyText(citation, function () {
          copyBtn.classList.add('copied');
          var txt = copyBtn.querySelector('.copy-txt');
          if (txt) txt.textContent = 'Copiado!';
          setTimeout(function () {
            copyBtn.classList.remove('copied');
            if (txt) txt.textContent = 'Copiar';
          }, 2000);
        });
      }
    },
      s('svg', { class: 'copy-icon', viewBox: '0 0 16 16', width: '12', height: '12', 'aria-hidden': 'true', focusable: 'false' },
        s('path', { fill: 'currentColor', d: 'M4 2a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V2Zm2-1a1 1 0 0 0-1 1v8a1 1 0 0 0 1 1h6a1 1 0 0 0 1-1V2a1 1 0 0 0-1-1H6ZM2 4a1 1 0 0 0-1 1v9a2 2 0 0 0 2 2h8a1 1 0 0 0 1-1v-1H3a1 1 0 0 1-1-1V4H2Z' })
      ),
      h('span', { class: 'copy-txt', text: t('copy') })
    );

    // botão "Lido" (ajuste manual do estado de leitura); só quando há link (chave estável)
    readBtn = it.link ? h('button', {
      type: 'button',
      class: 'read-btn',
      'aria-pressed': String(isRead(it.link)),
      'aria-label': t('read_aria'),
      onclick: function (e) { e.stopPropagation(); applyReadState(!isRead(it.link)); }
    },
      s('svg', { class: 'read-icon', viewBox: '0 0 16 16', width: '12', height: '12', 'aria-hidden': 'true', focusable: 'false' },
        s('path', { fill: 'currentColor', d: 'M13.485 1.929a.75.75 0 0 1 .086 1.057l-6.5 7.75a.75.75 0 0 1-1.112.05l-3.25-3.25a.75.75 0 1 1 1.06-1.06l2.67 2.67 5.99-7.14a.75.75 0 0 1 1.056-.087z' })
      ),
      h('span', { class: 'read-txt', text: isRead(it.link) ? t('read_done') : t('mark_read') })
    ) : null;

    // botão "Ler depois" (favoritar); só quando há link (chave estável)
    saveBtn = it.link ? h('button', {
      type: 'button',
      class: 'save-btn',
      'aria-pressed': String(isSaved(it.link)),
      'aria-label': t('save_aria'),
      onclick: function (e) { e.stopPropagation(); applySaveState(!isSaved(it.link)); }
    },
      s('svg', { class: 'save-icon', viewBox: '0 0 16 16', width: '12', height: '12', 'aria-hidden': 'true', focusable: 'false' },
        s('path', { fill: 'currentColor', d: 'M4 1a1 1 0 0 0-1 1v12.5a.5.5 0 0 0 .77.42L8 12.4l4.23 2.52a.5.5 0 0 0 .77-.42V2a1 1 0 0 0-1-1H4z' })
      ),
      h('span', { class: 'save-txt', text: isSaved(it.link) ? t('saved') : t('save_later') })
    ) : null;

    var Tag = size === 'lead' ? 'h2' : 'h3';
    var media = MEDIA_SIZES[size] ? (newsImage(it) ? photo(it) : cover(it, groups)) : null;
    art = h('article', { class: 'block b-' + size + ' g-' + it.group + (media ? ' has-media' : '') + (isRead(it.link) ? ' is-read' : '') + (isSaved(it.link) ? ' is-saved' : '') },
      media,
      h('div', { class: 'block-body' },
        h('div', { class: 'kick' },
          size === 'lead' ? h('span', { class: 'lead-flag', text: t('lead') }) : null,
          h('span', { text: groupShort(it.group, groups[it.group]) }),
          (it.tags || []).slice(0, size === 'lead' ? 3 : 1).map(function (t) { return h('span', { class: 'tag', title: t, text: tagLabel(t) }); }),
          (it.atlas || []).slice(0, size === 'lead' ? 2 : 1).map(function (a) { return h('span', { class: 'tag tag-atlas', title: atlasTitle(a), text: a }); }),
          teamBadge(it)),
        h(Tag, { class: 'block-title' }, link(it.link, it.title)),
        whyLine,
        p,
        expBtn,
        size === 'lead' && safeUrl(it.link) ? h('a', { class: 'read-more', href: it.link, target: '_blank', rel: 'noopener noreferrer', text: t('read_more') }) : null,
        it._also && it._also.length ? h('div', { class: 'also' }, h('span', { class: 'also-label', text: t('also_in') }),
          it._also.map(function (a) { return link(a.link, a.source, 'also-link'); })) : null,
        h('div', { class: 'item-meta' },
          h('span', { class: 'src', text: it.source }),
          it._also && it._also.length ? h('span', { class: 'story-count', title: t('same_story'), text: (it._also.length + 1) + ' veículos' }) : null,
          authors ? h('span', { text: authors }) : null,
          it.published ? h('span', { text: fmtDate(it.published, { day: 'numeric', month: 'short' }) }) : null,
          copyBtn, saveBtn, readBtn)));
    return art;
  }

  // ------------------------------------------------------------ imagens e capas
  // Só blocos grandes ganham imagem/capa; os pequenos ficam só com texto (capa de jornal, não mural).
  // 'side' (os dois de apoio ao lado da manchete) também ganha, senão sobra vazio ao lado da foto da manchete.
  var MEDIA_SIZES = { lead: true, side: true, half: true, wide: true, full: true };

  // Imagem real da notícia: a cópia self-hosted (data/img/<hash>.<ext>) OU a URL original do veículo (https).
  // Só conta se a chave thirdParty estiver ligada. Usada como gate (foto vs. capa gerada) e por photo().
  function imgLocal(it) {
    return (typeof it.image === 'string' && /^data\/img\/[a-f0-9]{8,40}\.(jpg|png|webp)$/.test(it.image)) ? it.image : null;
  }
  function imgRemote(it) {
    // controle compensatório: só https público (a CSP libera img-src https:, nada mais afrouxa)
    return (typeof it.imageSrc === 'string' && /^https:\/\/[^\s"'<>]+$/.test(it.imageSrc)) ? it.imageSrc : null;
  }
  function newsImage(it) {
    if (!NEWS || NEWS.thirdPartyImages === false) return null;
    return imgLocal(it) || imgRemote(it) || null;
  }
  function photo(it) {
    var local = imgLocal(it), remote = imgRemote(it);
    var img = h('img', { alt: '', loading: 'lazy', decoding: 'async' });
    img.setAttribute('referrerpolicy', 'no-referrer'); // compensatório: não vaza ao host da imagem qual página o visitante vê
    if (local && remote) {
      // Prefere a cópia self-hosted; só busca o veículo (https) se o arquivo local faltar
      // (ex.: GitHub Pages, onde site/data/img não é versionado). Fetch a terceiro vira fallback, não padrão.
      var fell = false;
      img.addEventListener('error', function () { if (!fell) { fell = true; img.src = remote; } });
      img.src = local;
    } else {
      img.src = local || remote || '';
    }
    return h('figure', { class: 'media' },
      img,
      h('figcaption', { text: t('image_label') + (it.imageCredit || it.source) }));
  }

  // Capa gerada: céu noturno com uma constelação própria de cada notícia (semente = título),
  // na cor do caderno — eco do Cruzeiro do Sul da marca. Determinística: mesma notícia, mesma capa.
  var coverSeq = 0;
  function hashStr(s) { var x = 2166136261; for (var i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619); } return x >>> 0; }
  function rng(seed) { return function () { seed = (seed + 0x6D2B79F5) >>> 0; var t = seed; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
  function cover(it, groups) {
    var r = rng(hashStr(it.title || it.link || '')), id = 'cv' + (++coverSeq), W = 640, H = 320;
    var svg = s('svg', { viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'xMidYMid slice', 'aria-hidden': 'true', focusable: 'false' });
    var defs = s('defs', {});
    var lg = s('linearGradient', { id: id, x1: '0', y1: '1', x2: '1', y2: '0' });
    lg.appendChild(s('stop', { offset: '0', class: 'cv-a' }));
    lg.appendChild(s('stop', { offset: '.65', class: 'cv-b' }));
    defs.appendChild(lg); svg.appendChild(defs);
    svg.appendChild(s('rect', { width: W, height: H, fill: 'url(#' + id + ')' }));
    // poeira de estrelas
    for (var i = 0; i < 70; i++) svg.appendChild(s('circle', { class: 'cv-dust', cx: (r() * W).toFixed(1), cy: (r() * H).toFixed(1), r: (0.5 + r() * 1.1).toFixed(2) }));
    // constelação: 5–7 estrelas na metade direita, ligadas em sequência
    var n = 5 + Math.floor(r() * 3), pts = [];
    for (var k = 0; k < n; k++) pts.push([W * (0.42 + r() * 0.52), H * (0.12 + r() * 0.62), 2.2 + r() * 3.4]);
    pts.sort(function (a, b) { return a[0] - b[0]; });
    svg.appendChild(s('path', { class: 'cv-line', d: pts.map(function (p, j) { return (j ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join(' ') }));
    pts.forEach(function (p) {
      svg.appendChild(s('circle', { class: 'cv-glow', cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: (p[2] * 3.2).toFixed(1) }));
      svg.appendChild(s('circle', { class: 'cv-star', cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: p[2].toFixed(1) }));
    });
    var label = (it.tags && it.tags.length) ? shortTag(it.tags[0]) : groupShort(it.group, groups[it.group]);
    return h('div', { class: 'media cover' }, svg,
      h('span', { class: 'cover-label' }, h('small', { text: groupShort(it.group, groups[it.group]) }), label));
  }

  // ------------------------------------------------------------ AMEAÇAS
  var threatState = { focusBR: false, group: '', sector: null, country: null, timeRange: 'all', q: '', visibleCount: 10, aptFilter: 'all' };
  var LATAM_COUNTRIES = ['Brasil', 'Argentina', 'Colômbia', 'Chile', 'México', 'Peru', 'Uruguai', 'Paraguai', 'Equador', 'Bolívia', 'Costa Rica', 'Panamá', 'Venezuela', 'Guatemala', 'República Dominicana'];
  function countryCell(country) {
    if (!country) return h('span', { class: 'muted', text: '—' });
    if (country === 'Brasil') return h('span', { class: 'badge-br', text: t('brazil') });
    if (LATAM_COUNTRIES.indexOf(country) >= 0) return h('span', { class: 'badge-latam', text: country });
    return h('span', { text: country });
  }

  function renderThreats() {
    var view = document.getElementById('view-ameacas');
    view.textContent = '';
    if (!THR) { view.appendChild(h('div', { class: 'card empty', text: t('no_news') })); return; }
    var R = THR.ransomware, A = THR.apt, W = THR.windowDays;
    var labels = daysLabels(THR.windowFrom, W);

    view.appendChild(h('div', { class: 'view-head' },
      h('div', null,
        h('p', { class: 'muted small', text: t('last_n') + W + ' dias · atualizado ' + ago(THR.generated) }),
        h('h1', { text: t('threats_title') }),
        h('p', { class: 'muted', text: t('threats_sub') }))));

    // KPIs
    if (R) {
      var delta = R.prevTotal ? Math.round((R.total - R.prevTotal) / R.prevTotal * 100) : null;
      view.appendChild(h('div', { class: 'kpis' },
        kpi('Vítimas publicadas', nf(R.total), delta == null ? 'sem base anterior' :
          h('span', { class: delta > 0 ? 'delta-up' : 'delta-down', text: (delta > 0 ? '▲ ' : '▼ ') + Math.abs(delta) + '% vs. ' + W + ' dias anteriores' })),
        kpi('Grupos de ransomware ativos', nf(R.groupsActive), 'publicaram ao menos 1 vítima'),
        kpi('Grupo mais ativo', R.top[0] ? cap(R.top[0].name) : '—', R.top[0] ? nf(R.top[0].count) + ' vítimas (' + pct(R.top[0].count, R.total) + '%)' : ''),
        kpi('Menções a grupos ATT&CK', nf(A ? A.mentionsInWindow : 0), A && A.trackedSince ? 'rastreando desde ' + fmtDate(A.trackedSince) : '')));
    }

    // Ranking ransomware
    if (R && R.top && R.top.length) {
      var max = R.top[0].count;
      var sec = h('section', { class: 'section' },
        h('div', { class: 'section-title' }, h('h2', { text: t('top_10_ransomware') }), h('span', { class: 'muted', text: t('victims_click') })));
      var ol = h('ol', { class: 'rank card', 'aria-label': t('ransomware_ranking') });
      R.top.forEach(function (g, idx) {
        var row = h('li', { class: 'rank-row' });
        var detailId = 'rd-' + idx;
        var btn = h('button', { class: 'rank-btn', type: 'button', 'aria-expanded': 'false', 'aria-controls': detailId },
          h('span', { class: 'rank-pos', text: String(g.rank) }),
          h('span', { class: 'rank-name', text: g.name }),
          h('span', { class: 'bar-track' }, h('span', { class: 'bar-area' },
            h('span', { class: 'bar', style: 'width:' + (g.count / max * 100) + '%' }),
            h('span', { class: 'bar-val', style: 'left:' + (g.count / max * 100) + '%', text: nf(g.count) }))),
          h('span', { class: 'chev', 'aria-hidden': 'true', text: '›' }));
        btn.addEventListener('mousemove', function (e) {
          var d = g.prevCount ? Math.round((g.count - g.prevCount) / g.prevCount * 100) : null;
          showTip(cap(g.name) + ': ' + nf(g.count) + ' vítimas' + (d == null ? ' (novo na janela)' : ' (' + (d > 0 ? '+' : '') + d + '% vs. período anterior)'), e.clientX, e.clientY);
        });
        btn.addEventListener('mouseleave', hideTip);
        var detail = h('div', { class: 'detail', id: detailId, hidden: true });
        btn.addEventListener('click', function () {
          var open = btn.getAttribute('aria-expanded') === 'true';
          btn.setAttribute('aria-expanded', String(!open));
          detail.hidden = open;
          if (!open && !detail.firstChild) fillRansomDetail(detail, g, labels);
          // link direto: abrir grava #ameacas/<grupo>; fechar volta para #ameacas (senão recarregar reabre o grupo)
          try {
            lastRoutedHash = open ? 'ameacas' : 'ameacas/' + groupSlug(g.name);
            history.replaceState(null, '', '#' + lastRoutedHash);
          } catch (e) {}
        });
        row.appendChild(btn); row.appendChild(detail);
        ol.appendChild(row);
      });
      sec.appendChild(ol);
      view.appendChild(sec);

      // callbacks de sincronização de filtros
      var updateRecent = null;
      var updateMiniBarSelections = function () {
        view.querySelectorAll('.minibars-sec li').forEach(function (li) {
          var name = li.getAttribute('data-name');
          var sel = name && threatState.sector === name;
          li.classList.toggle('selected', !!sel);
          var b = li.querySelector('.mbtn'); if (b) b.setAttribute('aria-pressed', String(!!sel));
        });
        view.querySelectorAll('.minibars-ctry li').forEach(function (li) {
          var name = li.getAttribute('data-name');
          var sel = name && threatState.country === name;
          li.classList.toggle('selected', !!sel);
          var b = li.querySelector('.mbtn'); if (b) b.setAttribute('aria-pressed', String(!!sel));
        });
      };

      // alvos globais
      var mbSectors = miniBars(R.sectors, R.total, 'vítimas', function (name) {
        threatState.sector = threatState.sector === name ? null : name;
        if (updateRecent) updateRecent();
        updateMiniBarSelections();
      }, function (name) { return threatState.sector === name; });
      mbSectors.classList.add('minibars-sec');

      var mbCountries = miniBars(R.countries, R.total, 'vítimas', function (name) {
        threatState.country = threatState.country === name ? null : name;
        if (updateRecent) updateRecent();
        updateMiniBarSelections();
      }, function (name) { return threatState.country === name; });
      mbCountries.classList.add('minibars-ctry');

      view.appendChild(h('section', { class: 'section' },
        h('div', { class: 'section-title' },
          h('h2', { text: t('main_targets') }),
          h('span', { class: 'muted', text: t('all_victims_window') })),
        h('div', { class: 'split' },
          h('div', { class: 'card pad' }, h('h3', { text: t('sectors') }), h('div', { style: 'height:10px' }),
            mbSectors,
            h('p', { class: 'coverage', text: t('sector_identified') + pct(R.sectorCoverage, R.total) + '% das vítimas.' })),
          h('div', { class: 'card pad' }, h('h3', { text: t('countries') }), h('div', { style: 'height:10px' }),
            mbCountries,
            h('p', { class: 'coverage', text: t('country_identified') + pct(R.countryCoverage, R.total) + '% das vítimas (domínio, sufixo ou texto).' })))));
    }

    // Grupos ATT&CK
    if (A) {
      var aptSec = h('section', { class: 'section', id: 'sec-apt' });
      var aptSub = h('span', { class: 'muted', text: t('attack_vs') + (A.newsSources || []).length + ' fontes de notícias/threat intel' });
      var aptHead = h('div', { class: 'section-title' }, h('h2', { text: t('top_10_groups') }), aptSub);
      aptSec.appendChild(aptHead);

      if (!A.top.length) aptSec.appendChild(h('div', { class: 'card empty', text: t('no_mentions') }));
      else {
        if (A.mentionsInWindow < 40) aptSec.appendChild(h('p', { class: 'note', text: t('short_history') + A.mentionsInWindow + ' menções). O ranking fica mais representativo conforme a coleta diária acumula notícias.' }));

        var aptCount = A.top.filter(function (g) { return g.kind === 'apt'; }).length;
        var ransomCount = A.top.filter(function (g) { return g.kind === 'ransomware' || g.kind === 'cybercrime'; }).length;

        var aptGrid = h('div', { class: 'apt-grid' });

        var updateAptCards = function () {
          var filteredApt = A.top.filter(function (g) {
            if (threatState.aptFilter === 'apt') return g.kind === 'apt';
            if (threatState.aptFilter === 'ransomware') return g.kind === 'ransomware' || g.kind === 'cybercrime';
            return true;
          });

          aptSec.querySelectorAll('.apt-filter-btn').forEach(function (btn) {
            var f = btn.getAttribute('data-filter');
            var isSel = f === threatState.aptFilter;
            btn.classList.toggle('selected', isSel);
            btn.setAttribute('aria-pressed', String(isSel));
          });

          aptGrid.textContent = '';
          if (!filteredApt.length) {
            aptGrid.appendChild(h('div', { class: 'card empty', style: 'grid-column: 1 / -1', text: t('no_groups_match') }));
          } else {
            filteredApt.forEach(function (g) {
              aptGrid.appendChild(aptCard(g));
            });
          }
        };

        var btnAll = h('button', {
          type: 'button',
          class: 'apt-filter-btn' + (threatState.aptFilter === 'all' ? ' selected' : ''),
          'data-filter': 'all',
          'aria-pressed': String(threatState.aptFilter === 'all'),
          onclick: function () { threatState.aptFilter = 'all'; updateAptCards(); }
        }, 'Todos', h('span', { class: 'n', text: String(A.top.length) }));

        var btnApt = h('button', {
          type: 'button',
          class: 'apt-filter-btn' + (threatState.aptFilter === 'apt' ? ' selected' : ''),
          'data-filter': 'apt',
          'aria-pressed': String(threatState.aptFilter === 'apt'),
          onclick: function () { threatState.aptFilter = 'apt'; updateAptCards(); }
        }, 'Espionagem estatal', h('span', { class: 'n', text: String(aptCount) }));

        var btnRansom = h('button', {
          type: 'button',
          class: 'apt-filter-btn' + (threatState.aptFilter === 'ransomware' ? ' selected' : ''),
          'data-filter': 'ransomware',
          'aria-pressed': String(threatState.aptFilter === 'ransomware'),
          onclick: function () { threatState.aptFilter = 'ransomware'; updateAptCards(); }
        }, 'Ransomware / Crime', h('span', { class: 'n', text: String(ransomCount) }));

        var filterBar = h('div', { class: 'apt-filter-bar', role: 'group', 'aria-label': t('filter_attack_profile') },
          btnAll, btnApt, btnRansom
        );

        aptSec.appendChild(filterBar);
        aptSec.appendChild(aptGrid);
        updateAptCards();
      }
      view.appendChild(aptSec);
    }

    // Atividade recente
    if (R && R.recent && R.recent.length) {
      var recentSec = h('section', { class: 'section', id: 'sec-recent' });
      var recentSub = h('span', { class: 'muted', text: t('last_leak_posts') });
      var recentHead = h('div', { class: 'section-title' }, h('h2', { text: t('recent_activity_title') }), recentSub);
      recentSec.appendChild(recentHead);

      // Agrupamentos únicos para selects
      var groupCounts = {};
      var sectorCounts = {};
      R.recent.forEach(function (p) {
        if (p.group) groupCounts[p.group] = (groupCounts[p.group] || 0) + 1;
        if (p.sector) sectorCounts[p.sector] = (sectorCounts[p.sector] || 0) + 1;
      });
      var sortedGroups = Object.keys(groupCounts).sort();
      var sortedSectors = Object.keys(sectorCounts).sort();

      // Controles de filtragem
      var filterControls = h('div', { class: 'threat-filter-controls' });

      var searchInput = h('input', {
        class: 'search threat-search',
        type: 'search',
        placeholder: t('search_recent'),
        value: threatState.q,
        'aria-label': t('search_recent_aria')
      });
      searchInput.addEventListener('input', function () {
        threatState.q = searchInput.value;
        threatState.visibleCount = 10;
        updateRecent();
      });

      var groupSel = h('select', {
        class: 'filter-sel',
        'aria-label': t('filter_by_group'),
        onchange: function () {
          threatState.group = groupSel.value;
          threatState.visibleCount = 10;
          updateRecent();
        }
      },
        h('option', { value: '', text: t('all_groups') + sortedGroups.length + ')' }),
        sortedGroups.map(function (g) {
          return h('option', { value: g, selected: threatState.group === g, text: cap(g) + ' (' + groupCounts[g] + ')' });
        })
      );

      var sectorSel = h('select', {
        class: 'filter-sel',
        'aria-label': t('filter_by_sector'),
        onchange: function () {
          threatState.sector = sectorSel.value || null;
          threatState.visibleCount = 10;
          updateRecent();
          updateMiniBarSelections();
        }
      },
        h('option', { value: '', text: t('all_sectors') + sortedSectors.length + ')' }),
        sortedSectors.map(function (sec) {
          return h('option', { value: sec, selected: threatState.sector === sec, text: sec + ' (' + sectorCounts[sec] + ')' });
        })
      );

      var timeSel = h('select', {
        class: 'filter-sel',
        'aria-label': t('filter_by_period'),
        onchange: function () {
          threatState.timeRange = timeSel.value;
          threatState.visibleCount = 10;
          updateRecent();
        }
      },
        h('option', { value: 'all', selected: threatState.timeRange === 'all', text: t('all_period') }),
        h('option', { value: '24h', selected: threatState.timeRange === '24h', text: t('last_24h') }),
        h('option', { value: '7d', selected: threatState.timeRange === '7d', text: t('last_7d') })
      );

      var brCount = R.recent.filter(function (p) { return p.country === 'Brasil' || LATAM_COUNTRIES.indexOf(p.country) >= 0; }).length;
      var geoBtn = h('button', {
        type: 'button',
        class: 'geo-btn',
        'aria-pressed': String(threatState.focusBR),
        title: t('filter_brazil_latam'),
        onclick: function () {
          threatState.focusBR = !threatState.focusBR;
          threatState.visibleCount = 10;
          geoBtn.setAttribute('aria-pressed', String(threatState.focusBR));
          updateRecent();
        }
      }, h('span', { text: t('focus_brazil') + (brCount ? ' (' + brCount + ')' : '') }));

      var rowFilters = h('div', { class: 'filter-row' }, groupSel, sectorSel, timeSel, geoBtn);
      var toolbar = h('div', { class: 'threat-toolbar' }, searchInput, rowFilters);
      filterControls.appendChild(toolbar);

      var filterHost = h('div', { class: 'active-filters' });
      filterControls.appendChild(filterHost);
      recentSec.appendChild(filterControls);

      var tableWrap = h('div', { class: 'card table-wrap' });
      var tbody = h('tbody');
      var cols = ['Quando', 'Grupo', THR.showVictimNames ? 'Vítima (alegada)' : null, 'Setor', 'País'].filter(Boolean);
      tableWrap.appendChild(h('table', { class: 'table-compact' },
        h('thead', null, h('tr', null, cols.map(function (t) { return h('th', { scope: 'col', text: t }); }))),
        tbody));

      var tableFooter = h('div', { class: 'table-footer' });
      tableWrap.appendChild(tableFooter);
      recentSec.appendChild(tableWrap);
      view.appendChild(recentSec);

      function createChip(label, onRemove) {
        return h('span', { class: 'filter-chip' },
          h('span', { text: label }),
          h('button', { type: 'button', class: 'chip-btn', title: t('remove_filter'), text: '✕', onclick: onRemove }));
      }

      updateRecent = function () {
        // Sincroniza selects com estado
        groupSel.value = threatState.group || '';
        sectorSel.value = threatState.sector || '';
        timeSel.value = threatState.timeRange || 'all';
        geoBtn.setAttribute('aria-pressed', String(threatState.focusBR));

        filterHost.textContent = '';
        var active = [];
        if (threatState.focusBR) {
          active.push(createChip('🇧🇷 Brasil / LATAM', function () {
            threatState.focusBR = false;
            threatState.visibleCount = 10;
            updateRecent();
          }));
        }
        if (threatState.group) {
          active.push(createChip('Grupo: ' + cap(threatState.group), function () {
            threatState.group = '';
            threatState.visibleCount = 10;
            updateRecent();
          }));
        }
        if (threatState.sector) {
          active.push(createChip('Setor: ' + threatState.sector, function () {
            threatState.sector = null;
            threatState.visibleCount = 10;
            updateRecent();
            updateMiniBarSelections();
          }));
        }
        if (threatState.country) {
          active.push(createChip('País: ' + threatState.country, function () {
            threatState.country = null;
            threatState.visibleCount = 10;
            updateRecent();
            updateMiniBarSelections();
          }));
        }
        if (threatState.timeRange !== 'all') {
          active.push(createChip(threatState.timeRange === '24h' ? 'Últimas 24h' : 'Últimos 7 dias', function () {
            threatState.timeRange = 'all';
            threatState.visibleCount = 10;
            updateRecent();
          }));
        }
        if (threatState.q) {
          active.push(createChip('Busca: "' + threatState.q + '"', function () {
            threatState.q = '';
            searchInput.value = '';
            threatState.visibleCount = 10;
            updateRecent();
          }));
        }
        if (active.length) {
          filterHost.appendChild(h('span', { class: 'muted', text: t('filter_active') }));
          active.forEach(function (c) { filterHost.appendChild(c); });
          filterHost.appendChild(h('button', {
            type: 'button',
            class: 'btn-clear-filters',
            text: t('clear_filters'),
            onclick: function () {
              threatState.focusBR = false;
              threatState.group = '';
              threatState.sector = null;
              threatState.country = null;
              threatState.timeRange = 'all';
              threatState.q = '';
              threatState.visibleCount = 10;
              searchInput.value = '';
              updateRecent();
              updateMiniBarSelections();
            }
          }));
        }

        var qq = threatState.q.toLowerCase().trim();
        var maxTime = R.recent.length ? new Date(R.recent[0].date).getTime() : Date.now();

        var filtered = R.recent.filter(function (p) {
          if (threatState.focusBR) {
            var isBrOrLatam = p.country === 'Brasil' || LATAM_COUNTRIES.indexOf(p.country) >= 0;
            if (!isBrOrLatam) return false;
          }
          if (threatState.group && p.group.toLowerCase() !== threatState.group.toLowerCase()) return false;
          if (threatState.sector && p.sector !== threatState.sector) return false;
          if (threatState.country && p.country !== threatState.country) return false;
          if (threatState.timeRange === '24h') {
            var diff = maxTime - new Date(p.date).getTime();
            if (diff > 24 * 3600 * 1000) return false;
          } else if (threatState.timeRange === '7d') {
            var diff = maxTime - new Date(p.date).getTime();
            if (diff > 7 * 86400 * 1000) return false;
          }
          if (qq) {
            var text = (p.group + ' ' + (p.victim || '') + ' ' + (p.sector || '') + ' ' + (p.country || '')).toLowerCase();
            if (text.indexOf(qq) < 0) return false;
          }
          return true;
        });

        recentSub.textContent = filtered.length !== R.recent.length ?
          ('mostrando ' + Math.min(threatState.visibleCount, filtered.length) + ' de ' + filtered.length + ' posts filtrados') :
          'últimos posts em leak sites';

        tbody.textContent = '';
        tableFooter.textContent = '';

        if (!filtered.length) {
          var emptyTd = h('td', { colspan: cols.length, class: 'table-empty' },
            h('p', { text: t('no_incidents_found') }),
            h('button', {
              type: 'button',
              class: 'geo-btn',
              text: t('clear_filters_short'),
              onclick: function () {
                threatState.focusBR = false;
                threatState.group = '';
                threatState.sector = null;
                threatState.country = null;
                threatState.timeRange = 'all';
                threatState.q = '';
                threatState.visibleCount = 10;
                searchInput.value = '';
                updateRecent();
                updateMiniBarSelections();
              }
            }));
          tbody.appendChild(h('tr', null, emptyTd));
          tableFooter.hidden = true;
          return;
        }

        tableFooter.hidden = false;
        var visible = filtered.slice(0, threatState.visibleCount);
        visible.forEach(function (p) {
          tbody.appendChild(h('tr', null,
            h('td', { class: 'num', title: fmtDate(p.date, { dateStyle: 'medium', timeStyle: 'short' }), text: ago(p.date) }),
            h('td', { class: 'grp', text: p.group }),
            THR.showVictimNames ? h('td', { class: 'victim', text: p.victim || '' }) : null,
            h('td', { text: p.sector || '—' }),
            h('td', null, countryCell(p.country))));
        });

        // Controles de paginação / mostrar mais
        var countText = h('span', { text: t('showing') + visible.length + ' de ' + filtered.length + ' incidentes' });
        var actions = h('div', { class: 'table-footer-actions' });

        if (visible.length < filtered.length) {
          var remaining = filtered.length - visible.length;
          var nextCount = Math.min(10, remaining);
          var btnMore = h('button', {
            type: 'button',
            class: 'btn-paginate',
            text: t('load_more') + nextCount + ' (+' + remaining + ' restantes) ▾',
            onclick: function () {
              threatState.visibleCount += 10;
              updateRecent();
            }
          });
          actions.appendChild(btnMore);

          var btnAll = h('button', {
            type: 'button',
            class: 'btn-paginate',
            text: t('view_all') + filtered.length + ')',
            onclick: function () {
              threatState.visibleCount = filtered.length;
              updateRecent();
            }
          });
          actions.appendChild(btnAll);
        }

        if (threatState.visibleCount > 10) {
          var btnLess = h('button', {
            type: 'button',
            class: 'btn-paginate',
            text: t('collapse'),
            onclick: function () {
              threatState.visibleCount = 10;
              updateRecent();
              recentSec.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
          });
          actions.appendChild(btnLess);
        }

        tableFooter.appendChild(countText);
        tableFooter.appendChild(actions);
      };

      updateRecent();
    }

    renderUnderground(view);
  }

  // ----- Sinais underground (Telegram público, cruzados com o histórico/rastreador) -----
  function undConfLabel(c) {
    return c === 'confirmado' ? t('ug_conf_confirmado')
      : c === 'corroborado' ? t('ug_conf_corroborado')
      : t('ug_conf_nao_confirmado');
  }
  function undRefText(r) {
    if (r.kind === 'tracker') return t('ug_ref_tracker');
    if (r.source === 'canal de ator') return t('ug_ref_actor');
    return (r.source || t('ug_ref_mainstream'));
  }
  function undItem(sig) {
    var head = h('div', { class: 'ug-head' },
      h('span', { class: 'ug-badge conf-' + sig.confidence, text: undConfLabel(sig.confidence) }),
      sig.date ? h('span', { class: 'ug-date', text: fmtDate(sig.date, { day: '2-digit', month: '2-digit', year: '2-digit' }) }) : null,
      h('span', { class: 'ug-src' }, '@', link('https://t.me/' + sig.source, sig.source, 'ug-src-link'))
    );
    var claim = h('p', { class: 'ug-claim' }, sig.link ? link(sig.link, sig.title, 'ug-claim-link') : sig.title);
    var refs = null;
    if (sig.corroboration && sig.corroboration.length) {
      refs = h('div', { class: 'ug-refs' },
        h('span', { class: 'ug-refs-label', text: t('ug_corroboration') }),
        sig.corroboration.map(function (r, i) {
          var txt = undRefText(r);
          var node = (r.link && r.title) ? link(r.link, txt, 'ug-ref-link') : h('span', { class: 'ug-ref', text: txt });
          return h('span', { class: 'ug-ref-wrap' }, i > 0 ? h('span', { class: 'ug-ref-sep', text: ' · ' }) : null, node);
        })
      );
    }
    return h('article', { class: 'ug-item conf-' + sig.confidence }, head, claim, refs);
  }
  function renderUnderground(view) {
    if (!UND || !UND.signals || !UND.signals.length) return;
    var sigs = UND.signals;
    var strong = sigs.filter(function (s) { return s.confidence !== 'nao_confirmado'; });
    var weak = sigs.filter(function (s) { return s.confidence === 'nao_confirmado'; });

    var sec = h('section', { class: 'section ug', id: 'sec-underground' });
    sec.appendChild(h('div', { class: 'section-title' },
      h('h2', { text: t('ug_h') }),
      h('span', { class: 'muted', text: UND.generated ? (t('updated_label') + ' ' + ago(UND.generated)) : t('ug_sub_short') })
    ));
    sec.appendChild(h('p', { class: 'ug-note', text: t('ug_note') }));

    // legenda de confiança
    sec.appendChild(h('div', { class: 'ug-legend' },
      h('span', { class: 'ug-badge conf-confirmado', text: t('ug_conf_confirmado') }), h('span', { class: 'ug-legend-x', text: t('ug_legend_confirmed') }),
      h('span', { class: 'ug-badge conf-corroborado', text: t('ug_conf_corroborado') }), h('span', { class: 'ug-legend-x', text: t('ug_legend_corrob') }),
      h('span', { class: 'ug-badge conf-nao_confirmado', text: t('ug_conf_nao_confirmado') }), h('span', { class: 'ug-legend-x', text: t('ug_legend_unconf') })
    ));

    var list = h('div', { class: 'ug-list' });
    if (strong.length) {
      strong.forEach(function (s) { list.appendChild(undItem(s)); });
    } else {
      list.appendChild(h('p', { class: 'note', text: t('ug_none_corrob') }));
    }
    sec.appendChild(list);

    if (weak.length) {
      var weakList = h('div', { class: 'ug-list' });
      weak.forEach(function (s) { weakList.appendChild(undItem(s)); });
      var det = h('details', { class: 'more ug-weak' },
        h('summary', { text: t('ug_show_unconf').replace('{n}', weak.length) }),
        weakList
      );
      sec.appendChild(det);
    }

    view.appendChild(sec);
  }

  function kpi(label, value, sub) {
    return h('div', { class: 'card kpi' }, h('div', { class: 'label', text: label }), h('div', { class: 'value', text: value }), h('div', { class: 'sub' }, sub));
  }

  function fillRansomDetail(el, g, labels) {
    var left = h('div', null,
      h('div', { class: 'block' }, h('h4', { text: t('victims_per_day') }), bigSpark(g.daily, labels, 'vítimas')),
      g.profile ? h('div', { class: 'block' }, h('h4', { text: t('profile') }), h('p', { text: g.profile })) : null,
      h('div', { class: 'block' }, h('h4', { text: t('recent_activity') }),
        h('ul', { class: 'list-plain' }, (g.latest || []).map(function (p) {
          var bits = [p.sector, p.country].filter(Boolean).join(' · ');
          return h('li', null, h('span', { class: 'when', text: fmtDate(p.date, { day: '2-digit', month: '2-digit' }) }),
            p.victim || 'vítima', bits ? h('span', { class: 'muted', text: ' — ' + bits }) : null);
        }))),
      (g.news && g.news.length) ? h('div', { class: 'block' }, h('h4', { text: t('in_media') }),
        h('ul', { class: 'list-plain' }, g.news.map(function (n) {
          return h('li', null, h('span', { class: 'when', text: fmtDate(n.date, { day: '2-digit', month: '2-digit' }) }), link(n.link, n.title), h('span', { class: 'muted', text: ' — ' + n.source }));
        }))) : null);
    var right = h('div', null,
      h('div', { class: 'block' }, h('h4', { text: t('sectors_affected') }), miniBars(g.sectors, g.count, 'vítimas'),
        h('p', { class: 'coverage', text: t('coverage') + pct(g.sectorCoverage, g.count) + '% das vítimas' })),
      h('div', { class: 'block' }, h('h4', { text: t('countries') }), miniBars(g.countries, g.count, 'vítimas'),
        h('p', { class: 'coverage', text: t('coverage') + pct(g.countryCoverage, g.count) + '% das vítimas' })),
      h('p', { class: 'small' }, link(g.url, 'Ver no RansomLook →')));
    el.appendChild(left); el.appendChild(right);
  }

  var KIND = { apt: ['APT / espionagem', 'apt-k'], ransomware: ['Ransomware', 'ransom-k'], cybercrime: ['Cibercrime', ''] };

  var ORIGIN_FLAGS = {
    'rússia': '🇷🇺', 'russia': '🇷🇺',
    'china': '🇨🇳',
    'coreia do norte': '🇰🇵', 'north korea': '🇰🇵',
    'irã': '🇮🇷', 'iran': '🇮🇷',
    'américa do sul': '🌎', 'south america': '🌎',
    'sul da ásia': '🌏', 'south asia': '🌏',
    'vietnã': '🇻🇳', 'vietnam': '🇻🇳',
    'bielorrússia': '🇧🇾', 'belarus': '🇧🇾',
    'turquia': '🇹🇷', 'turkey': '🇹🇷'
  };
  function getOriginFlag() { return ''; } // bandeiras removidas (UX): sem emoji; o nome da origem basta

  function aptCard(g) {
    var k = KIND[g.kind] || KIND.apt;

    var originChip = null;
    if (g.origin) {
      var flag = getOriginFlag(g.origin);
      originChip = h('span', { class: 'badge badge-origin', title: t('geo_attribution') + g.origin },
        (flag ? flag + ' ' : '') + g.origin
      );
    }

    var aliasesEl = null;
    if (g.aliases && g.aliases.length) {
      if (g.aliases.length <= 3) {
        aliasesEl = h('p', { class: 'apt-aliases small muted', text: t('also_known_as') + g.aliases.join(', ') });
      } else {
        var vis = g.aliases.slice(0, 3);
        var hid = g.aliases.slice(3);
        var isAliasesExpanded = false;

        var aliasesP = h('p', { class: 'apt-aliases small muted' });
        aliasesP.appendChild(document.createTextNode('Também: ' + vis.join(', ')));

        var hidSpan = h('span', { hidden: true }, ', ' + hid.join(', '));
        aliasesP.appendChild(hidSpan);

        var toggleAliasesBtn = h('button', {
          type: 'button',
          class: 'btn-more-aliases',
          'aria-expanded': 'false',
          title: t('see_others') + hid.length + ' nomes atribuídos a este grupo'
        }, ' +' + hid.length + ' nomes');

        toggleAliasesBtn.addEventListener('click', function () {
          isAliasesExpanded = !isAliasesExpanded;
          hidSpan.hidden = !isAliasesExpanded;
          toggleAliasesBtn.setAttribute('aria-expanded', String(isAliasesExpanded));
          toggleAliasesBtn.textContent = isAliasesExpanded ? ' (recolher)' : ' +' + hid.length + ' nomes';
        });

        aliasesP.appendChild(document.createTextNode(' '));
        aliasesP.appendChild(toggleAliasesBtn);
        aliasesEl = aliasesP;
      }
    }

    var newsBlock = null;
    if (g.news && g.news.length) {
      var newsWrap = h('div', { class: 'apt-news-block' });
      var newsHead = h('div', { class: 'apt-news-head' },
        h('span', { class: 'apt-news-label', text: t('recent_mentions') }),
        h('span', { class: 'apt-news-count muted', text: g.news.length + (g.news.length === 1 ? ' notícia' : ' notícias') })
      );
      newsWrap.appendChild(newsHead);

      var newsUl = h('ul', { class: 'list-plain' });
      var topNews = g.news.slice(0, 2);
      var extraNews = g.news.slice(2);

      topNews.forEach(function (n) {
        newsUl.appendChild(h('li', null,
          h('span', { class: 'when', text: fmtDate(n.date, { day: '2-digit', month: '2-digit' }) }),
          link(n.link, n.title),
          h('span', { class: 'muted', text: ' — ' + n.source })
        ));
      });

      if (extraNews.length) {
        var extraLis = extraNews.map(function (n) {
          var li = h('li', { class: 'apt-news-extra', hidden: true },
            h('span', { class: 'when', text: fmtDate(n.date, { day: '2-digit', month: '2-digit' }) }),
            link(n.link, n.title),
            h('span', { class: 'muted', text: ' — ' + n.source })
          );
          newsUl.appendChild(li);
          return li;
        });

        var isNewsExpanded = false;
        var toggleNewsBtn = h('button', {
          type: 'button',
          class: 'btn-more-news',
          'aria-expanded': 'false'
        }, 'Ver todas as ' + g.news.length + ' menções ▾');

        toggleNewsBtn.addEventListener('click', function () {
          isNewsExpanded = !isNewsExpanded;
          extraLis.forEach(function (li) { li.hidden = !isNewsExpanded; });
          toggleNewsBtn.setAttribute('aria-expanded', String(isNewsExpanded));
          toggleNewsBtn.textContent = isNewsExpanded ? 'Recolher menções ▴' : 'Ver todas as ' + g.news.length + ' menções ▾';
        });

        newsWrap.appendChild(newsUl);
        newsWrap.appendChild(toggleNewsBtn);
      } else {
        newsWrap.appendChild(newsUl);
      }
      newsBlock = newsWrap;
    }

    return h('article', { class: 'card apt' },
      h('div', { class: 'apt-head' },
        h('span', { class: 'pos', text: g.rank + '.' }),
        h('h3', null, link(g.url, g.name)),
        h('span', { class: 'count', text: g.count + (g.count === 1 ? ' menção' : ' menções') })),
      h('div', { class: 'chips' },
        h('span', { class: 'badge ' + k[1], text: k[0] }),
        h('span', { class: 'badge mono', text: g.id }),
        originChip),
      aliasesEl,
      (g.sectors && g.sectors.length) ? h('div', { class: 'chips' }, h('span', { class: 'small muted', text: t('historical_targets') }),
        g.sectors.slice(0, 6).map(function (x) { return h('span', { class: 'chip', text: x }); })) : null,
      newsBlock,
      g.description ? h('details', { class: 'more' }, h('summary', { text: t('profile_attack') }), h('p', { text: g.description })) : null);
  }

  // ------------------------------------------------------------ FONTES
  var SRC_META = /^(Histórias repetidas|Imagens|Menções acumuladas)/;
  function countNum(v) { var m = String(v).match(/^\s*(\d[\d.,]*)/); return m ? parseInt(m[1].replace(/[.,]/g, ''), 10) : 0; }
  function srcStatus(v) { // a=ativa (trouxe algo), q=quieta (0), o=desativada, f=falhou
    if (/desativad/i.test(v)) return 'o';
    if (/falh/i.test(v)) return 'f';
    return countNum(v) > 0 ? 'a' : 'q';
  }
  function srcRank(s) { return s === 'f' ? 0 : s === 'a' ? 1 : s === 'q' ? 2 : 3; }

  function sourceBlock(title, obj, fails, gen) {
    var keys = obj ? Object.keys(obj) : [];
    var srcs = [], meta = [];
    keys.forEach(function (k) { var v = String(obj[k]); (SRC_META.test(k) ? meta : srcs).push([k, v, srcStatus(v)]); });
    srcs.sort(function (a, b) {
      var r = srcRank(a[2]) - srcRank(b[2]);
      if (r) return r;
      if (a[2] === 'a') return countNum(b[1]) - countNum(a[1]);
      return a[0].localeCompare(b[0]);
    });
    var tally = { a: 0, q: 0, o: 0, f: 0 };
    srcs.forEach(function (s) { tally[s[2]]++; });
    var stat = function (cls, n, label) { return n ? h('span', { class: 'src-stat' }, h('span', { class: 'dot ' + cls }), h('b', { text: String(n) }), label) : null; };

    var grid = h('div', { class: 'src-grid' }, srcs.map(function (s) {
      var st = s[2], right;
      if (st === 'o') right = h('span', { class: 'pill o', text: t('src_disabled') });
      else if (st === 'f') right = h('span', { class: 'pill f', text: t('src_failed') });
      else right = h('span', { class: 'val', text: st === 'q' ? '–' : s[1] });
      return h('div', { class: 'src-item ' + st, title: s[0] + ' — ' + s[1] },
        h('span', { class: 'dot ' + st }), h('span', { class: 'nm', text: s[0] }), right);
    }));

    var metaLine = meta.length ? h('div', { class: 'src-meta' }, meta.map(function (m) {
      return h('span', null, m[0].replace(/\s*\(.*\)/, '') + ': ', h('b', { text: m[1] }));
    })) : null;

    var failDetail = (fails && fails.length) ? h('details', { class: 'src-fails' },
      h('summary', { text: t('failures') + fails.length }), fails.map(function (f) { return h('p', { text: f }); })) : null;

    return h('section', { class: 'src-block' },
      h('h2', { text: title }),
      h('div', { class: 'src-summary' },
        stat('a', tally.a, t('src_brought')), stat('q', tally.q, t('src_quiet')),
        stat('o', tally.o, t('src_disabled_n')), stat('f', tally.f, t('src_failed_n')),
        gen ? h('span', { class: 'src-when', text: t('execution') + fmtDate(gen, { dateStyle: 'medium', timeStyle: 'short' }) }) : null),
      grid, metaLine, failDetail);
  }

  function renderSources() {
    var view = document.getElementById('view-fontes');
    view.textContent = '';
    view.appendChild(h('div', { class: 'view-head' }, h('div', null, h('h1', { text: t('source_health') }),
      h('p', { class: 'muted', text: t('status_last_execution') }))));
    view.appendChild(sourceBlock('Newsletter (IA)', NEWS && NEWS.sources, NEWS && NEWS.failures, NEWS && NEWS.generated));
    view.appendChild(sourceBlock('Grupos de ameaça', THR && THR.sources, THR && THR.failures, THR && THR.generated));
    view.appendChild(h('section', { class: 'section' }, h('div', { class: 'card pad' },
      h('h2', { text: t('methodology') }),
      h('ul', null,
        h('li', { text: t('ransomware') }),
        h('li', { text: t('sectors_countries') }),
        h('li', { text: t('attack_groups') }),
        h('li', { text: t('newsletter') }),
        h('li', { text: t('featured_on_cover') + (window.HUB_RANK && window.HUB_RANK.model ? ' (' + window.HUB_RANK.model + ')' : '') + ' responde perguntas de sim/não sobre cada notícia (incidente real? vulnerabilidade nova? marketing?) e a nota resultante, de 0 a 10, ajusta a posição. O texto do modelo nunca é publicado.' })))));
  }

  // ------------------------------------------------------------ roteamento
  // ------------------------------------------------------------ REFERÊNCIA OWASP
  var IDX_MONTHS = {
    'pt-BR': ['janeiro', 'fevereiro', 'março', 'abril', 'maio', 'junho', 'julho', 'agosto', 'setembro', 'outubro', 'novembro', 'dezembro'],
    'en': ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'],
    'es': ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre']
  };
  function indexMonth(iso) {
    var d = iso ? new Date(iso) : new Date();
    if (isNaN(d.getTime())) d = new Date();
    var arr = IDX_MONTHS[currentLanguage] || IDX_MONTHS['pt-BR'];
    var m = arr[d.getMonth()], y = d.getFullYear();
    return currentLanguage === 'en' ? (m + ' ' + y) : (m + ' de ' + y);
  }

  function renderReference() {
    var view = document.getElementById('view-referencia');
    view.textContent = '';
    if (!REF || !REF.risks) { view.appendChild(h('div', { class: 'card empty', text: t('no_data') })); return; }

    var total = 0;
    var activeCount = 0;
    var topRisk = null;
    REF.risks.forEach(function (r) {
      total += r.count;
      if (r.count > 0) activeCount++;
      if (!topRisk || r.count > topRisk.count) topRisk = r;
    });

    var topPct = total > 0 && topRisk ? Math.round((topRisk.count / total) * 100) : 0;

    // Líderes das 3 taxonomias (manchete citável do Índice)
    var atlasLead = null, atlasTotal = 0;
    if (ATLAS && ATLAS.techniques) {
      ATLAS.techniques.forEach(function (tq) { atlasTotal += tq.count; if (!atlasLead || tq.count > atlasLead.count) atlasLead = tq; });
    }
    var atlasLeadPct = atlasTotal > 0 && atlasLead ? Math.round((atlasLead.count / atlasTotal) * 100) : 0;
    var infraLead = null, infraTotal = 0;
    if (INFRA && INFRA.classes) {
      INFRA.classes.forEach(function (cl) { infraTotal += cl.count; if (!infraLead || cl.count > infraLead.count) infraLead = cl; });
    }
    var infraLeadPct = infraTotal > 0 && infraLead ? Math.round((infraLead.count / infraTotal) * 100) : 0;
    var idxMonth = indexMonth(REF.generated);

    // 1. Enquadramento autoral e Metodologia
    var hero = h('header', { class: 'ref-hero' },
      h('span', { class: 'ref-badge-top', text: t('index_badge') }),
      h('h1', { text: t('index_title') }),
      h('p', { class: 'ref-edition', text: t('index_edition').replace('{m}', idxMonth) + ' · ' + t('index_incidents').replace('{n}', nf(total)) + (REF.generated ? ' · ' + t('updated_label') + ' ' + ago(REF.generated) : '') }),
      h('p', { class: 'ref-lead', text: t('index_lead') }),
      h('section', { class: 'ref-method-card', 'aria-label': t('ref_methodology_label') },
        h('div', { class: 'ref-method-head' },
          h('h2', { class: 'ref-method-title', text: t('ref_methodology_label') }),
          h('div', { class: 'ref-method-meta' },
            h('span', { class: 'ref-meta-item', text: t('ref_taxonomy_badge') }),
            REF.generated ? h('span', { class: 'ref-meta-item', text: t('updated_label') + ' ' + ago(REF.generated) }) : null
          )
        ),
        h('p', { class: 'ref-method-desc', text: t('ref_methodology_text') })
      )
    );

    // 1.5. Manchete citável do Índice: líderes das 3 taxonomias + botão "citar"
    function idxTri(labelKey, val, meta) {
      return h('div', { class: 'ih-stat' },
        h('span', { class: 'ih-stat-label', text: t(labelKey) }),
        h('span', { class: 'ih-stat-val', text: val, title: val }),
        h('span', { class: 'ih-stat-meta', text: meta }));
    }
    var idxCiteTxt = h('span', { class: 'ih-cite-txt', text: t('index_cite') });
    var idxCiteBtn = h('button', {
      type: 'button', class: 'ih-cite', 'aria-label': t('index_cite_aria'),
      onclick: function () {
        var url = location.origin + location.pathname + '#referencia';
        var today = new Date().toISOString().slice(0, 10);
        var owC = topRisk ? (topRisk.name + ' (' + topRisk.code + ', ' + topPct + '%)') : '—';
        var atC = atlasLead ? (atlasLead.name + ' (' + atlasLead.id + ', ' + atlasLeadPct + '%)') : '—';
        var inC = infraLead ? (infraLead.short + ' (' + infraLeadPct + '%)') : '—';
        var cit = t('index_citation').replace('{m}', idxMonth).replace('{ow}', owC).replace('{at}', atC).replace('{in}', inC).replace('{n}', nf(total)).replace('{url}', url).replace('{d}', today);
        copyText(cit, function () {
          idxCiteBtn.classList.add('copied');
          idxCiteTxt.textContent = t('index_cite_copied');
          setTimeout(function () { idxCiteBtn.classList.remove('copied'); idxCiteTxt.textContent = t('index_cite'); }, 2200);
        });
      }
    }, idxCiteTxt);
    var indexHeadline = h('section', { class: 'index-headline', 'aria-label': t('index_title') },
      h('div', { class: 'ih-trio' },
        idxTri('index_tri_owasp', topRisk ? topRisk.name : '—', topRisk ? (topRisk.code + ' · ' + topPct + '% ' + t('index_tri_share')) : ''),
        atlasLead ? idxTri('index_tri_atlas', atlasLead.name, atlasLead.id + ' · ' + atlasLeadPct + '% ' + t('index_tri_share')) : null,
        infraLead ? idxTri('index_tri_infra', infraLead.short, infraLead.name + ' · ' + infraLeadPct + '% ' + t('index_tri_share')) : null
      ),
      idxCiteBtn
    );

    // 2. Tira editorial de análise (KPIs)
    var kpis = h('div', { class: 'ref-kpis', role: 'region', 'aria-label': 'KPIs da base de conhecimento' },
      h('div', { class: 'ref-kpi' },
        h('div', { class: 'ref-kpi-label', text: t('ref_kpi_total') }),
        h('div', { class: 'ref-kpi-val', text: nf(total) }),
        h('div', { class: 'ref-kpi-sub', text: t('ref_kpi_total_sub') })
      ),
      h('div', { class: 'ref-kpi' },
        h('div', { class: 'ref-kpi-label', text: t('ref_kpi_leader') }),
        h('div', { class: 'ref-kpi-val', text: topRisk ? topRisk.code + ' (' + topPct + '%)' : '—' }),
        h('div', { class: 'ref-kpi-sub', text: topRisk ? topRisk.name : t('ref_kpi_leader_sub') })
      ),
      h('div', { class: 'ref-kpi' },
        h('div', { class: 'ref-kpi-label', text: t('ref_kpi_coverage') }),
        h('div', { class: 'ref-kpi-val', text: activeCount + ' / ' + REF.risks.length }),
        h('div', { class: 'ref-kpi-sub', text: t('ref_kpi_coverage_sub') })
      ),
      h('div', { class: 'ref-kpi' },
        h('div', { class: 'ref-kpi-label', text: t('ref_kpi_framework') }),
        h('div', { class: 'ref-kpi-val', text: 'OWASP ' + OWASP_EDITION }),
        h('div', { class: 'ref-kpi-sub', text: t('ref_kpi_framework_sub') })
      )
    );

    // 3. Análise de Prevalência no Mundo Real (Gráfico comparativo)
    var prevRows = REF.risks.map(function (r) {
      var pct = total > 0 ? (r.count / total) * 100 : 0;
      var pctFormatted = pct >= 10 ? pct.toFixed(0) : pct.toFixed(1);
      var isLeader = topRisk && r.code === topRisk.code && r.count > 0;
      var barWidth = r.count > 0 ? Math.max(pct, 2) : 0;

      return h('a', {
        href: '#ref-' + r.code.toLowerCase(),
        class: 'ref-prev-row' + (isLeader ? ' is-leader' : ''),
        'aria-label': r.code + ' ' + r.name + ': ' + nf(r.count) + ' ' + t('ref_tracked') + ' (' + pctFormatted + '%)',
        onclick: function (e) {
          e.preventDefault();
          var targetId = 'ref-' + r.code.toLowerCase();
          var el = document.getElementById(targetId);
          if (el) {
            var d = el.querySelector('details');
            if (d) d.open = true;
            history.replaceState(null, '', '#referencia/' + r.code.toLowerCase());
            el.scrollIntoView({ behavior: 'smooth', block: 'start' });
            el.classList.add('is-target');
            setTimeout(function () { el.classList.remove('is-target'); }, 2000);
          }
        }
      },
        h('span', { class: 'ref-prev-code', text: r.code }),
        h('span', { class: 'ref-prev-name', text: r.name }),
        h('span', { class: 'ref-prev-track', 'aria-hidden': 'true' },
          h('span', { class: 'ref-prev-bar', style: 'width: ' + barWidth + '%;' })
        ),
        h('span', { class: 'ref-prev-stats' },
          h('span', { class: 'ref-prev-count', text: nf(r.count) }),
          h('span', { class: 'ref-prev-pct', text: '(' + pctFormatted + '%)' })
        )
      );
    });

    var analysis = h('section', { class: 'ref-analysis', id: 'ref-layer-owasp', 'aria-label': t('ref_prevalence_heading') },
      h('div', { class: 'ref-sec-head' },
        h('h2', { text: t('ref_prevalence_heading') }),
        h('p', { text: t('ref_prevalence_desc') })
      ),
      h('div', { class: 'ref-insight', role: 'note' },
        h('strong', { class: 'ref-insight-label', text: t('ref_insight_title') }),
        h('span', { class: 'ref-insight-text', text: t('ref_insight_body') })
      ),
      h('div', { class: 'ref-prev-chart' }, prevRows)
    );

    // 3.5. Evolução: marcos da IA em segurança ofensiva (dados vêm de HUB_TOOLS)
    var timeline = null;
    if (TOOLS && TOOLS.milestones && TOOLS.milestones.length) {
      var tl = h('ol', { class: 'tl-list' });
      TOOLS.milestones.forEach(function (m) {
        var mc = milestoneCopy(m); // date/title/body no idioma atual (fallback PT do Go)
        tl.appendChild(h('li', { class: 'tl-item tl-' + m.kind },
          h('span', { class: 'tl-date', text: mc.date }),
          h('div', { class: 'tl-body' },
            h('h3', { class: 'tl-title' }, m.link ? link(m.link, mc.title, 'tl-link') : mc.title),
            h('p', { class: 'tl-text', text: mc.body })
          )
        ));
      });
      timeline = h('section', { class: 'ref-timeline', 'aria-labelledby': 'ref-tl-h' },
        h('div', { class: 'ref-sec-head' },
          h('h2', { id: 'ref-tl-h', text: t('tool_timeline_h') }),
          h('p', { text: t('tool_timeline_sub') })
        ),
        tl
      );
    }

    // 4. Catálogo de Riscos & Evidências
    var catalogHead = h('div', { class: 'ref-catalog-head' },
      h('h2', { text: t('ref_catalog_heading') }),
      h('p', { text: t('ref_catalog_desc') })
    );

    var cardsContainer = h('div', { class: 'ref-cards' });

    REF.risks.forEach(function (r) {
      var items = r.items || [];
      var pct = total > 0 ? (r.count / total) * 100 : 0;
      var pctFormatted = pct >= 10 ? pct.toFixed(0) : pct.toFixed(1);

      // Botão citar / permalink
      var citeBtnText = h('span', { class: 'ref-cite-txt', text: '#' + r.code });
      var citeBtn = h('button', {
        type: 'button',
        class: 'ref-cite-btn',
        title: t('ref_share_link'),
        'aria-label': t('ref_share_link') + ' ' + r.code,
        onclick: function (e) {
          e.stopPropagation();
          var permalink = location.origin + location.pathname + '#referencia/' + r.code.toLowerCase();
          copyText(permalink, function () {
            citeBtn.classList.add('copied');
            citeBtnText.textContent = t('ref_share_copied');
            setTimeout(function () {
              citeBtn.classList.remove('copied');
              citeBtnText.textContent = '#' + r.code;
            }, 2000);
          });
          history.replaceState(null, '', '#referencia/' + r.code.toLowerCase());
        }
      }, citeBtnText);

      // Tags de meta do card
      var statTag = r.count > 0
        ? h('span', { class: 'ref-stat-tag has-cases', text: nf(r.count) + ' ' + t('ref_tracked') + ' · ' + pctFormatted + '% ' + t('ref_pct_share') })
        : h('span', { class: 'ref-stat-tag no-cases', text: t('ref_no_cases_badge') });

      var cardMeta = h('div', { class: 'ref-card-meta' },
        h('div', { class: 'ref-card-tags' },
          h('span', { class: 'ref-code-tag', text: 'OWASP ' + r.code + ':' + OWASP_EDITION }),
          statTag
        ),
        citeBtn
      );

      var cardHead = h('div', { class: 'ref-card-head' },
        cardMeta,
        h('h3', { text: r.name })
      );

      // Bloco de Definição técnica
      var defBox = h('div', { class: 'ref-def-box' },
        h('div', { class: 'ref-def-label', text: t('ref_def_heading') }),
        h('p', { class: 'ref-def-text', text: owaspDef(r.code) })
      );

      // Seção de Evidências documentadas
      var evidenceSection;
      if (r.count > 0) {
        var list = h('ul', { class: 'ref-list' }, items.map(function (it) {
          return h('li', null,
            h('span', { class: 'ref-date', text: it.date }),
            h('span', { class: 'ref-main' },
              link(it.link, it.title, 'ref-title'),
              h('span', { class: 'ref-src', text: it.source }),
              (it.team && TEAMS[it.team]) ? teamBadge(it) : null
            )
          );
        }));

        var more = r.count > items.length
          ? h('p', { class: 'ref-more', text: t('ref_showing').replace('{n}', items.length) + ' (' + t('of') + ' ' + nf(r.count) + ')' })
          : null;

        var details = h('details', { class: 'ref-incidents' },
          h('summary', null,
            h('span', { class: 'ref-summary-title', text: t('ref_evidence_summary').replace('{n}', nf(r.count)) }),
            h('span', { class: 'ref-summary-hint', text: t('click_expand') })
          ),
          h('div', { class: 'ref-incidents-body' }, list, more)
        );
        evidenceSection = details;
      } else {
        evidenceSection = h('div', { class: 'ref-empty-box' },
          h('span', { class: 'ref-empty-icon', 'aria-hidden': 'true', text: 'ⓘ' }),
          h('p', { class: 'ref-empty-text', text: t('ref_evidence_empty') })
        );
      }

      var card = h('article', { class: 'ref-card', id: 'ref-' + r.code.toLowerCase() },
        cardHead,
        defBox,
        evidenceSection
      );

      cardsContainer.appendChild(card);
    });

    var catalog = h('section', { class: 'ref-catalog', 'aria-label': t('ref_catalog_heading') },
      catalogHead,
      cardsContainer
    );

    // 5. MITRE ATLAS — técnicas adversárias (complementa o OWASP; dados de HUB_ATLAS)
    var atlasSection = null;
    if (ATLAS && ATLAS.techniques && ATLAS.techniques.length) {
      var aI = atlasI18n();
      var aTotal = 0, aTop = null;
      ATLAS.techniques.forEach(function (tq) {
        aTotal += tq.count;
        if (!aTop || tq.count > aTop.count) aTop = tq;
      });
      var aTopPct = aTotal > 0 && aTop ? Math.round((aTop.count / aTotal) * 100) : 0;

      var aPrevRows = ATLAS.techniques.map(function (tq) {
        var apct = aTotal > 0 ? (tq.count / aTotal) * 100 : 0;
        var apctF = apct >= 10 ? apct.toFixed(0) : apct.toFixed(1);
        var aLeader = aTop && tq.id === aTop.id && tq.count > 0;
        var abarW = tq.count > 0 ? Math.max(apct, 2) : 0;
        var aAnchor = tq.id.toLowerCase();
        return h('a', {
          href: '#ref-' + aAnchor,
          class: 'ref-prev-row' + (aLeader ? ' is-leader' : ''),
          'aria-label': tq.id + ' ' + tq.name + ': ' + nf(tq.count) + ' ' + t('ref_tracked') + ' (' + apctF + '%)',
          onclick: function (e) {
            e.preventDefault();
            var el = document.getElementById('ref-' + aAnchor);
            if (el) {
              var d = el.querySelector('details'); if (d) d.open = true;
              history.replaceState(null, '', '#referencia/' + aAnchor);
              el.scrollIntoView({ behavior: 'smooth', block: 'start' });
              el.classList.add('is-target');
              setTimeout(function () { el.classList.remove('is-target'); }, 2000);
            }
          }
        },
          h('span', { class: 'ref-prev-code', text: tq.id }),
          h('span', { class: 'ref-prev-name', text: tq.name }),
          h('span', { class: 'ref-prev-track', 'aria-hidden': 'true' }, h('span', { class: 'ref-prev-bar', style: 'width: ' + abarW + '%;' })),
          h('span', { class: 'ref-prev-stats' },
            h('span', { class: 'ref-prev-count', text: nf(tq.count) }),
            h('span', { class: 'ref-prev-pct', text: '(' + apctF + '%)' })
          )
        );
      });

      var aCards = h('div', { class: 'ref-cards' });
      ATLAS.techniques.forEach(function (tq) {
        var aitems = tq.items || [];
        var apct = aTotal > 0 ? (tq.count / aTotal) * 100 : 0;
        var apctF = apct >= 10 ? apct.toFixed(0) : apct.toFixed(1);
        var aAnchor = tq.id.toLowerCase();

        var aCiteTxt = h('span', { class: 'ref-cite-txt', text: '#' + tq.id });
        var aCiteBtn = h('button', {
          type: 'button', class: 'ref-cite-btn',
          title: t('ref_share_link'), 'aria-label': t('ref_share_link') + ' ' + tq.id,
          onclick: function (e) {
            e.stopPropagation();
            var permalink = location.origin + location.pathname + '#referencia/' + aAnchor;
            copyText(permalink, function () {
              aCiteBtn.classList.add('copied'); aCiteTxt.textContent = t('ref_share_copied');
              setTimeout(function () { aCiteBtn.classList.remove('copied'); aCiteTxt.textContent = '#' + tq.id; }, 2000);
            });
            history.replaceState(null, '', '#referencia/' + aAnchor);
          }
        }, aCiteTxt);

        var aStatTag = tq.count > 0
          ? h('span', { class: 'ref-stat-tag has-cases', text: nf(tq.count) + ' ' + t('ref_tracked') + ' · ' + apctF + '% ' + t('ref_pct_share') })
          : h('span', { class: 'ref-stat-tag no-cases', text: t('ref_no_cases_badge') });

        var aCardMeta = h('div', { class: 'ref-card-meta' },
          h('div', { class: 'ref-card-tags' },
            h('span', { class: 'ref-code-tag', text: 'ATLAS ' + tq.id }),
            tq.tactic ? h('span', { class: 'ref-stat-tag', text: aI.tactic + ': ' + tq.tactic }) : null,
            aStatTag
          ),
          aCiteBtn
        );
        var aCardHead = h('div', { class: 'ref-card-head' }, aCardMeta, h('h3', { text: tq.name }));
        var aDefBox = h('div', { class: 'ref-def-box' },
          h('div', { class: 'ref-def-label', text: t('ref_def_heading') }),
          h('p', { class: 'ref-def-text', text: atlasDef(tq.id) })
        );
        var aEvidence;
        if (tq.count > 0) {
          var aList = h('ul', { class: 'ref-list' }, aitems.map(function (it) {
            return h('li', null,
              h('span', { class: 'ref-date', text: it.date }),
              h('span', { class: 'ref-main' },
                link(it.link, it.title, 'ref-title'),
                h('span', { class: 'ref-src', text: it.source }),
                (it.team && TEAMS[it.team]) ? teamBadge(it) : null
              )
            );
          }));
          var aMore = tq.count > aitems.length
            ? h('p', { class: 'ref-more', text: t('ref_showing').replace('{n}', aitems.length) + ' (' + t('of') + ' ' + nf(tq.count) + ')' })
            : null;
          aEvidence = h('details', { class: 'ref-incidents' },
            h('summary', null,
              h('span', { class: 'ref-summary-title', text: t('ref_evidence_summary').replace('{n}', nf(tq.count)) }),
              h('span', { class: 'ref-summary-hint', text: t('click_expand') })
            ),
            h('div', { class: 'ref-incidents-body' }, aList, aMore)
          );
        } else {
          aEvidence = h('div', { class: 'ref-empty-box' },
            h('span', { class: 'ref-empty-icon', 'aria-hidden': 'true', text: 'ⓘ' }),
            h('p', { class: 'ref-empty-text', text: t('ref_evidence_empty') })
          );
        }
        aCards.appendChild(h('article', { class: 'ref-card', id: 'ref-' + aAnchor }, aCardHead, aDefBox, aEvidence));
      });

      var aInsight = aTop ? aI.insight.replace('{name}', aTop.name).replace('{id}', aTop.id).replace('{count}', nf(aTop.count)).replace('{pct}', aTopPct) : '';
      atlasSection = h('section', { class: 'ref-atlas', id: 'ref-layer-atlas', 'aria-label': aI.heading },
        h('div', { class: 'ref-sec-head' },
          h('h2', { text: aI.heading }),
          h('p', { text: aI.intro })
        ),
        (aTop && aTop.count > 0) ? h('div', { class: 'ref-insight', role: 'note' },
          h('strong', { class: 'ref-insight-label', text: t('ref_insight_title') }),
          h('span', { class: 'ref-insight-text', text: aInsight })
        ) : null,
        h('div', { class: 'ref-prev-chart' }, aPrevRows),
        aCards,
        h('p', { class: 'ref-atlas-note muted small', text: aI.note })
      );
    }

    // 6. Classes de infra — bugs clássicos de aplicação (3ª lente; dados de HUB_INFRA)
    var infraSection = null;
    if (INFRA && INFRA.classes && INFRA.classes.length) {
      var iI = infraI18n();
      var iTotal = 0, iTop = null;
      INFRA.classes.forEach(function (cl) {
        iTotal += cl.count;
        if (!iTop || cl.count > iTop.count) iTop = cl;
      });
      var iTopPct = iTotal > 0 && iTop ? Math.round((iTop.count / iTotal) * 100) : 0;

      var iPrevRows = INFRA.classes.map(function (cl) {
        var ipct = iTotal > 0 ? (cl.count / iTotal) * 100 : 0;
        var ipctF = ipct >= 10 ? ipct.toFixed(0) : ipct.toFixed(1);
        var iLeader = iTop && cl.code === iTop.code && cl.count > 0;
        var ibarW = cl.count > 0 ? Math.max(ipct, 2) : 0;
        var iAnchor = 'infra-' + cl.code;
        return h('a', {
          href: '#ref-' + iAnchor,
          class: 'ref-prev-row' + (iLeader ? ' is-leader' : ''),
          'aria-label': cl.short + ' ' + cl.name + ': ' + nf(cl.count) + ' ' + t('ref_tracked') + ' (' + ipctF + '%)',
          onclick: function (e) {
            e.preventDefault();
            var el = document.getElementById('ref-' + iAnchor);
            if (el) {
              var d = el.querySelector('details'); if (d) d.open = true;
              history.replaceState(null, '', '#referencia/' + iAnchor);
              el.scrollIntoView({ behavior: 'smooth', block: 'start' });
              el.classList.add('is-target');
              setTimeout(function () { el.classList.remove('is-target'); }, 2000);
            }
          }
        },
          h('span', { class: 'ref-prev-code', text: cl.short }),
          h('span', { class: 'ref-prev-name', text: cl.name }),
          h('span', { class: 'ref-prev-track', 'aria-hidden': 'true' }, h('span', { class: 'ref-prev-bar', style: 'width: ' + ibarW + '%;' })),
          h('span', { class: 'ref-prev-stats' },
            h('span', { class: 'ref-prev-count', text: nf(cl.count) }),
            h('span', { class: 'ref-prev-pct', text: '(' + ipctF + '%)' })
          )
        );
      });

      var iCards = h('div', { class: 'ref-cards' });
      INFRA.classes.forEach(function (cl) {
        var iitems = cl.items || [];
        var ipct = iTotal > 0 ? (cl.count / iTotal) * 100 : 0;
        var ipctF = ipct >= 10 ? ipct.toFixed(0) : ipct.toFixed(1);
        var iAnchor = 'infra-' + cl.code;

        var iCiteTxt = h('span', { class: 'ref-cite-txt', text: '#' + cl.short });
        var iCiteBtn = h('button', {
          type: 'button', class: 'ref-cite-btn',
          title: t('ref_share_link'), 'aria-label': t('ref_share_link') + ' ' + cl.short,
          onclick: function (e) {
            e.stopPropagation();
            var permalink = location.origin + location.pathname + '#referencia/' + iAnchor;
            copyText(permalink, function () {
              iCiteBtn.classList.add('copied'); iCiteTxt.textContent = t('ref_share_copied');
              setTimeout(function () { iCiteBtn.classList.remove('copied'); iCiteTxt.textContent = '#' + cl.short; }, 2000);
            });
            history.replaceState(null, '', '#referencia/' + iAnchor);
          }
        }, iCiteTxt);

        var iStatTag = cl.count > 0
          ? h('span', { class: 'ref-stat-tag has-cases', text: nf(cl.count) + ' ' + t('ref_tracked') + ' · ' + ipctF + '% ' + t('ref_pct_share') })
          : h('span', { class: 'ref-stat-tag no-cases', text: t('ref_no_cases_badge') });

        var iCardMeta = h('div', { class: 'ref-card-meta' },
          h('div', { class: 'ref-card-tags' },
            h('span', { class: 'ref-code-tag', text: 'Infra · ' + cl.short }),
            cl.cwe ? h('span', { class: 'ref-stat-tag', text: iI.cwe + ': ' + cl.cwe }) : null,
            iStatTag
          ),
          iCiteBtn
        );
        var iCardHead = h('div', { class: 'ref-card-head' }, iCardMeta, h('h3', { text: cl.name }));
        var iDefBox = h('div', { class: 'ref-def-box' },
          h('div', { class: 'ref-def-label', text: t('ref_def_heading') }),
          h('p', { class: 'ref-def-text', text: infraDef(cl.code) })
        );
        var iEvidence;
        if (cl.count > 0) {
          var iList = h('ul', { class: 'ref-list' }, iitems.map(function (it) {
            return h('li', null,
              h('span', { class: 'ref-date', text: it.date }),
              h('span', { class: 'ref-main' },
                link(it.link, it.title, 'ref-title'),
                h('span', { class: 'ref-src', text: it.source }),
                (it.team && TEAMS[it.team]) ? teamBadge(it) : null
              )
            );
          }));
          var iMore = cl.count > iitems.length
            ? h('p', { class: 'ref-more', text: t('ref_showing').replace('{n}', iitems.length) + ' (' + t('of') + ' ' + nf(cl.count) + ')' })
            : null;
          iEvidence = h('details', { class: 'ref-incidents' },
            h('summary', null,
              h('span', { class: 'ref-summary-title', text: t('ref_evidence_summary').replace('{n}', nf(cl.count)) }),
              h('span', { class: 'ref-summary-hint', text: t('click_expand') })
            ),
            h('div', { class: 'ref-incidents-body' }, iList, iMore)
          );
        } else {
          iEvidence = h('div', { class: 'ref-empty-box' },
            h('span', { class: 'ref-empty-icon', 'aria-hidden': 'true', text: 'ⓘ' }),
            h('p', { class: 'ref-empty-text', text: t('ref_evidence_empty') })
          );
        }
        iCards.appendChild(h('article', { class: 'ref-card', id: 'ref-' + iAnchor }, iCardHead, iDefBox, iEvidence));
      });

      var iInsight = iTop ? iI.insight.replace('{name}', iTop.name).replace('{short}', iTop.short).replace('{count}', nf(iTop.count)).replace('{pct}', iTopPct) : '';
      infraSection = h('section', { class: 'ref-atlas ref-infra', id: 'ref-layer-infra', 'aria-label': iI.heading },
        h('div', { class: 'ref-sec-head' },
          h('h2', { text: iI.heading }),
          h('p', { text: iI.intro })
        ),
        (iTop && iTop.count > 0) ? h('div', { class: 'ref-insight', role: 'note' },
          h('strong', { class: 'ref-insight-label', text: t('ref_insight_title') }),
          h('span', { class: 'ref-insight-text', text: iInsight })
        ) : null,
        h('div', { class: 'ref-prev-chart' }, iPrevRows),
        iCards,
        h('p', { class: 'ref-atlas-note muted small', text: iI.note })
      );
    }

    // Nav de salto entre as 3 camadas de taxonomia (só quando ATLAS e Infra existem)
    var layerNav = null;
    if (atlasSection && infraSection) {
      var mkJump = function (targetId, label) {
        return h('button', {
          type: 'button', class: 'ref-layer-jump', text: label,
          onclick: function () { var el = document.getElementById(targetId); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
        });
      };
      layerNav = h('nav', { class: 'ref-layernav', 'aria-label': t('ref_layers_label') },
        h('span', { class: 'ref-layernav-label', text: t('ref_layers_label') }),
        mkJump('ref-layer-owasp', 'OWASP'),
        mkJump('ref-layer-atlas', 'MITRE ATLAS'),
        mkJump('ref-layer-infra', t('ref_layer_infra'))
      );
    }

    view.appendChild(hero);
    view.appendChild(indexHeadline);
    view.appendChild(kpis);
    if (layerNav) view.appendChild(layerNav);
    view.appendChild(analysis);
    if (timeline) view.appendChild(timeline);
    view.appendChild(catalog);
    if (atlasSection) view.appendChild(atlasSection);
    if (infraSection) view.appendChild(infraSection);
  }

  // Conteúdo "Sobre nós" por idioma (identidade). EN/ES com fallback no PT, igual OWASP_DEFS.
  var ABOUT = {
    'pt-BR': {
      kicker: 'Quem somos',
      title: 'Inteligência de segurança para a era da IA — em português.',
      lead: ['A Sumé Security HUB é uma plataforma independente e de código aberto que coleta, classifica e analisa, todos os dias, o que acontece em segurança de inteligência artificial. Nossa meta é ser a ', { b: 'primeira fonte que um profissional de cibersegurança consulta quando tem uma dúvida sobre IA' }, ' — com a profundidade técnica do ecossistema global e a lente que falta nele: a do Brasil e da América Latina, em português claro.'],
      position: ['Não competimos com OWASP, NIST ou MITRE. ', { b: 'Operamos a taxonomia deles sobre dados reais' }, ', com rigor, transparência e memória — para transformar o fluxo de notícias e CVEs em referência consultável.'],
      statsAria: 'Números da plataforma',
      stat: {
        s1: ['incidentes catalogados', 'classificados por risco OWASP LLM'],
        s2: ['riscos OWASP cobertos', 'com evidências reais tagueadas'],
        s3: ['fontes monitoradas', 'ativas no último ciclo'],
        s4val: 'de hora em hora', s4label: 'cadência da coleta', s4sub: 'último ciclo ', s4fallback: 'coletor próprio em Go'
      },
      method: {
        eyebrow: 'Metodologia & transparência', title: 'Como a Sumé funciona',
        intro: 'Processo aberto, automatizado e auditável — e honesto sobre os próprios limites.',
        items: [
          { t: 'Coleta aberta e automatizada', parts: ['Cerca de 40 fontes — veículos, labs de pesquisa ofensiva, feeds de CVE/aviso (NVD, OSV, KEV) e o arXiv — varridas de hora em hora por um coletor próprio em Go. Deduplicação, agrupamento de histórias repetidas e ', { link: '#fontes', label: 'feed RSS próprio' }, '.'] },
          { t: 'Classificação pela taxonomia da indústria', parts: ['Cada notícia e incidente recebe o risco correspondente do ', { b: 'OWASP Top 10 for LLM Apps (edição 2026)' }, ' — a mesma linguagem que a indústria usa. Veja a ', { link: '#referencia', label: 'base de referência' }, ' com os 10 riscos e as evidências reais que taguamos.'] },
          { t: 'Destaque por IA local, nunca na nuvem', body: 'Um modelo de linguagem roda 100% na máquina (apenas loopback) para ajudar a ordenar a capa pela relevância de segurança. Nenhum dado sai daqui, o endpoint nunca é exposto e o texto gerado pelo modelo jamais é publicado.' },
          { t: 'Memória que só cresce', body: 'Mantemos um histórico mensal versionado, com ids estáveis, desde setembro de 2026. É isso que permite medir tendência — quais riscos avançam, quais grupos de ameaça aceleram — em vez de só reagir à manchete do dia.' },
          { t: 'Honestidade dos números', body: 'Publicamos a precisão medida dos nossos classificadores e marcamos claramente o que é estimativa automática (por exemplo, setor e país de vítimas de ransomware). Erramos às vezes; quando erramos, dizemos — porque autoridade se constrói com transparência, não com certeza fingida.' }
        ]
      },
      principles: {
        eyebrow: 'Princípios & ética', title: 'No que nos apoiamos',
        cards: [
          ['Escopo autorizado', 'Só se ataca o que é próprio ou explicitamente autorizado — com escopo documentado antes de qualquer teste. Segurança ofensiva com ética, não oportunismo.'],
          ['Taxonomia séria', 'Todo achado é classificado por OWASP Top 10 for LLM Apps, MITRE ATLAS e CVE/CWE. Padrões reconhecidos, não rótulos caseiros.'],
          ['Código aberto', 'Coletor, site e metodologia são auditáveis (licença MIT). Qualquer um pode conferir como a informação é produzida.'],
          ['Lente PT-BR / LATAM', 'Priorizamos o que afeta o Brasil e a região, em português direto — o recorte que os agregadores globais não dão.']
        ]
      },
      who: {
        title: 'Um projeto independente',
        para: ['A Sumé Security HUB é mantida de forma independente, sem vínculo com os fornecedores que cobrimos. O nome vem de ', { b: 'Sumé' }, ', a divindade tupi-guarani da sabedoria e do ensino; o ', { b: 'Cruzeiro do Sul' }, ' no símbolo é a constelação que orienta quem navega no Sul — exatamente o que queremos ser para quem navega a segurança de IA por aqui.'],
        ctas: ['Ler a edição de hoje', 'Explorar a base de referência', 'Assinar o RSS']
      }
    },
    'en': {
      kicker: 'Who we are',
      title: 'Security intelligence for the AI era — with a Latin American lens.',
      lead: ['Sumé Security HUB is an independent, open-source platform that collects, classifies and analyzes what happens in AI security — every day. Our goal is to be the ', { b: 'first source a cybersecurity professional turns to when they have a question about AI' }, ' — with the technical depth of the global ecosystem and the lens it lacks: that of Brazil and Latin America, in plain language.'],
      position: ["We don't compete with OWASP, NIST or MITRE. ", { b: 'We operate their taxonomy over real-world data' }, ', with rigor, transparency and memory — turning the stream of news and CVEs into a reference you can consult.'],
      statsAria: 'Platform numbers',
      stat: {
        s1: ['catalogued incidents', 'classified by OWASP LLM risk'],
        s2: ['OWASP risks covered', 'with real tagged evidence'],
        s3: ['sources monitored', 'active in the latest cycle'],
        s4val: 'every hour', s4label: 'collection cadence', s4sub: 'latest cycle ', s4fallback: 'our own collector in Go'
      },
      method: {
        eyebrow: 'Methodology & transparency', title: 'How Sumé works',
        intro: 'An open, automated and auditable process — and honest about its own limits.',
        items: [
          { t: 'Open, automated collection', parts: ['Around 40 sources — outlets, offensive-research labs, CVE/advisory feeds (NVD, OSV, KEV) and arXiv — swept every hour by our own collector written in Go. Deduplication, grouping of repeated stories and our ', { link: '#fontes', label: 'own RSS feed' }, '.'] },
          { t: 'Classified by the industry taxonomy', parts: ['Every news item and incident is tagged with the matching risk from the ', { b: 'OWASP Top 10 for LLM Apps (2026 edition)' }, ' — the same language the industry uses. See the ', { link: '#referencia', label: 'reference base' }, ' with the 10 risks and the real evidence we tag.'] },
          { t: 'Ranking by local AI, never the cloud', body: "A language model runs entirely on the machine (loopback only) to help rank the front page by security relevance. No data leaves here, the endpoint is never exposed and the model's generated text is never published." },
          { t: 'Memory that only grows', body: "We keep a versioned monthly history, with stable ids, since September 2026. That's what lets us measure trends — which risks are rising, which threat groups are accelerating — instead of just reacting to the day's headline." },
          { t: 'Honesty about the numbers', body: 'We publish the measured accuracy of our classifiers and clearly mark what is an automatic estimate (for example, the sector and country of ransomware victims). We get it wrong sometimes; when we do, we say so — because authority is built on transparency, not on feigned certainty.' }
        ]
      },
      principles: {
        eyebrow: 'Principles & ethics', title: 'What we stand on',
        cards: [
          ['Authorized scope', 'We only test what is ours or explicitly authorized — with scope documented before any probe. Offensive security with ethics, not opportunism.'],
          ['Serious taxonomy', 'Every finding is classified by OWASP Top 10 for LLM Apps, MITRE ATLAS and CVE/CWE. Recognized standards, not homemade labels.'],
          ['Open source', 'Collector, site and methodology are auditable (MIT license). Anyone can check how the information is produced.'],
          ['Brazil / LATAM lens', "We prioritize what affects Brazil and the region, in direct language — the angle global aggregators don't offer."]
        ]
      },
      who: {
        title: 'An independent project',
        para: ['Sumé Security HUB is maintained independently, with no ties to the vendors we cover. The name comes from ', { b: 'Sumé' }, ', the Tupi-Guarani deity of wisdom and teaching; the ', { b: 'Southern Cross' }, ' in the mark is the constellation that guides those who navigate the South — exactly what we want to be for those navigating AI security here.'],
        ctas: ["Read today's edition", 'Explore the reference base', 'Subscribe to the RSS']
      }
    },
    'es': {
      kicker: 'Quiénes somos',
      title: 'Inteligencia de seguridad para la era de la IA — con mirada latinoamericana.',
      lead: ['Sumé Security HUB es una plataforma independiente y de código abierto que recopila, clasifica y analiza, todos los días, lo que ocurre en seguridad de inteligencia artificial. Nuestra meta es ser la ', { b: 'primera fuente que un profesional de ciberseguridad consulta cuando tiene una duda sobre IA' }, ' — con la profundidad técnica del ecosistema global y la mirada que le falta: la de Brasil y América Latina, en lenguaje claro.'],
      position: ['No competimos con OWASP, NIST ni MITRE. ', { b: 'Operamos su taxonomía sobre datos reales' }, ', con rigor, transparencia y memoria — para convertir el flujo de noticias y CVE en una referencia consultable.'],
      statsAria: 'Números de la plataforma',
      stat: {
        s1: ['incidentes catalogados', 'clasificados por riesgo OWASP LLM'],
        s2: ['riesgos OWASP cubiertos', 'con evidencias reales etiquetadas'],
        s3: ['fuentes monitoreadas', 'activas en el último ciclo'],
        s4val: 'cada hora', s4label: 'cadencia de la recolección', s4sub: 'último ciclo ', s4fallback: 'colector propio en Go'
      },
      method: {
        eyebrow: 'Metodología y transparencia', title: 'Cómo funciona Sumé',
        intro: 'Un proceso abierto, automatizado y auditable — y honesto sobre sus propios límites.',
        items: [
          { t: 'Recolección abierta y automatizada', parts: ['Cerca de 40 fuentes — medios, labs de investigación ofensiva, feeds de CVE/aviso (NVD, OSV, KEV) y arXiv — recorridas cada hora por un colector propio en Go. Deduplicación, agrupación de historias repetidas y ', { link: '#fontes', label: 'feed RSS propio' }, '.'] },
          { t: 'Clasificación con la taxonomía de la industria', parts: ['Cada noticia e incidente recibe el riesgo correspondiente del ', { b: 'OWASP Top 10 for LLM Apps (edición 2026)' }, ' — el mismo lenguaje que usa la industria. Mira la ', { link: '#referencia', label: 'base de referencia' }, ' con los 10 riesgos y las evidencias reales que etiquetamos.'] },
          { t: 'Destacado por IA local, nunca en la nube', body: 'Un modelo de lenguaje corre 100% en la máquina (solo loopback) para ayudar a ordenar la portada por relevancia de seguridad. Ningún dato sale de aquí, el endpoint nunca se expone y el texto generado por el modelo jamás se publica.' },
          { t: 'Memoria que solo crece', body: 'Mantenemos un histórico mensual versionado, con ids estables, desde septiembre de 2026. Eso es lo que permite medir tendencias — qué riesgos avanzan, qué grupos de amenaza se aceleran — en vez de solo reaccionar al titular del día.' },
          { t: 'Honestidad con los números', body: 'Publicamos la precisión medida de nuestros clasificadores y marcamos claramente lo que es una estimación automática (por ejemplo, el sector y el país de las víctimas de ransomware). A veces nos equivocamos; cuando lo hacemos, lo decimos — porque la autoridad se construye con transparencia, no con certeza fingida.' }
        ]
      },
      principles: {
        eyebrow: 'Principios y ética', title: 'En qué nos apoyamos',
        cards: [
          ['Alcance autorizado', 'Solo se ataca lo que es propio o está explícitamente autorizado — con alcance documentado antes de cualquier prueba. Seguridad ofensiva con ética, no oportunismo.'],
          ['Taxonomía seria', 'Todo hallazgo se clasifica por OWASP Top 10 for LLM Apps, MITRE ATLAS y CVE/CWE. Estándares reconocidos, no etiquetas caseras.'],
          ['Código abierto', 'Colector, sitio y metodología son auditables (licencia MIT). Cualquiera puede verificar cómo se produce la información.'],
          ['Mirada Brasil / LATAM', 'Priorizamos lo que afecta a Brasil y la región, en lenguaje directo — el enfoque que los agregadores globales no dan.']
        ]
      },
      who: {
        title: 'Un proyecto independiente',
        para: ['Sumé Security HUB se mantiene de forma independiente, sin vínculo con los proveedores que cubrimos. El nombre viene de ', { b: 'Sumé' }, ', la divinidad tupí-guaraní de la sabiduría y la enseñanza; la ', { b: 'Cruz del Sur' }, ' en el símbolo es la constelación que orienta a quien navega el Sur — exactamente lo que queremos ser para quien navega la seguridad de IA por aquí.'],
        ctas: ['Leer la edición de hoy', 'Explorar la base de referencia', 'Suscribirse al RSS']
      }
    }
  };
  function aboutContent() { return ABOUT[currentLanguage] || ABOUT['pt-BR']; }

  function renderSobre() {
    var view = document.getElementById('view-sobre');
    view.textContent = '';
    var C = aboutContent();

    // números vivos (derivados dos dados carregados — nada hardcodado)
    var incidents = 0, risksTotal = 0, risksActive = 0;
    if (REF && REF.risks) {
      risksTotal = REF.risks.length;
      REF.risks.forEach(function (r) { incidents += r.count || 0; if (r.count > 0) risksActive++; });
    }
    function countSources(obj) {
      var total = 0, active = 0;
      if (obj) Object.keys(obj).forEach(function (k) {
        if (SRC_META.test(k)) return;
        total++;
        if (srcStatus(String(obj[k])) === 'a') active++;
      });
      return { total: total, active: active };
    }
    var cn = countSources(NEWS && NEWS.sources), ct = countSources(THR && THR.sources);
    var srcTotal = cn.total + ct.total, srcActive = cn.active + ct.active;
    var gen = (NEWS && NEWS.generated) || (REF && REF.generated) || null;

    function intLink(href, label) {
      return h('a', { href: href, class: 'ab-inlink', text: label });
    }
    // segmentos de texto: string | {b:'...'} (negrito) | {link,label} (link interno)
    function seg(parts) {
      return parts.map(function (p) {
        if (typeof p === 'string') return p;
        if (p.b != null) return h('b', { text: p.b });
        if (p.link != null) return intLink(p.link, p.label);
        return null;
      });
    }

    // 1 — Missão & visão (hero)
    var hero = h('header', { class: 'ab-hero' },
      h('span', { class: 'ab-kicker', text: C.kicker }),
      h('h1', { class: 'ab-title', text: C.title }),
      h('p', { class: 'ab-lead' }, seg(C.lead)),
      h('p', { class: 'ab-position' }, seg(C.position))
    );

    // 2 — Números vivos (credibilidade honesta)
    function stat(val, label, sub) {
      return h('div', { class: 'ab-stat' },
        h('div', { class: 'ab-stat-val', text: val }),
        h('div', { class: 'ab-stat-label', text: label }),
        sub ? h('div', { class: 'ab-stat-sub', text: sub }) : null);
    }
    var stats = h('div', { class: 'ab-stats', role: 'region', 'aria-label': C.statsAria },
      stat(incidents ? nf(incidents) : '—', C.stat.s1[0], C.stat.s1[1]),
      stat(risksTotal ? risksActive + ' / ' + risksTotal : '10', C.stat.s2[0], C.stat.s2[1]),
      stat(srcTotal ? nf(srcActive) + ' / ' + srcTotal : '~40', C.stat.s3[0], C.stat.s3[1]),
      stat(C.stat.s4val, C.stat.s4label, gen ? C.stat.s4sub + ago(gen) : C.stat.s4fallback)
    );

    // 3 — Metodologia & transparência
    function item(title, body) {
      return h('li', { class: 'ab-item' },
        h('h3', { class: 'ab-item-title', text: title }),
        h('p', { class: 'ab-item-body' }, body));
    }
    var method = h('section', { class: 'ab-section ab-method' },
      h('div', { class: 'ab-section-head' },
        h('span', { class: 'ab-eyebrow', text: C.method.eyebrow }),
        h('h2', { class: 'ab-section-title', text: C.method.title }),
        h('p', { class: 'ab-section-intro', text: C.method.intro })
      ),
      h('ul', { class: 'ab-items' }, C.method.items.map(function (it) {
        return item(it.t, it.parts ? seg(it.parts) : it.body);
      }))
    );

    // 4 — Princípios & ética
    function principle(title, body) {
      return h('div', { class: 'ab-principle' },
        h('h3', { class: 'ab-principle-title', text: title }),
        h('p', { class: 'ab-principle-body', text: body }));
    }
    var principles = h('section', { class: 'ab-section ab-principles-sec' },
      h('div', { class: 'ab-section-head' },
        h('span', { class: 'ab-eyebrow', text: C.principles.eyebrow }),
        h('h2', { class: 'ab-section-title', text: C.principles.title })
      ),
      h('div', { class: 'ab-principles' }, C.principles.cards.map(function (c) {
        return principle(c[0], c[1]);
      }))
    );

    // 5 — Quem somos
    var who = h('section', { class: 'ab-section ab-who' },
      h('div', { class: 'ab-who-mark', 'aria-hidden': 'true' },
        h('img', { src: 'assets/logo.svg', alt: '', width: '48', height: '48' })),
      h('div', { class: 'ab-who-body' },
        h('span', { class: 'ab-eyebrow', text: C.kicker }),
        h('h2', { class: 'ab-section-title', text: C.who.title }),
        h('p', null, seg(C.who.para)),
        h('p', { class: 'ab-cta' },
          intLink('#newsletter', C.who.ctas[0]),
          h('span', { class: 'ab-cta-sep', 'aria-hidden': 'true', text: '·' }),
          intLink('#referencia', C.who.ctas[1]),
          h('span', { class: 'ab-cta-sep', 'aria-hidden': 'true', text: '·' }),
          h('a', { class: 'ab-inlink', href: 'data/feed.xml', type: 'application/rss+xml', rel: 'alternate', text: C.who.ctas[2] })
        )
      )
    );

    view.appendChild(hero);
    view.appendChild(stats);
    view.appendChild(method);
    view.appendChild(principles);
    view.appendChild(who);
  }

  // Base pesquisável de vulnerabilidades de tooling de IA (internal/vulndb → data/vulns.js)
  function renderVulns() {
    var view = document.getElementById('view-vulnerabilidades');
    view.textContent = '';
    if (!VULNS || !VULNS.vulns || !VULNS.vulns.length) {
      view.appendChild(h('div', { class: 'card empty', text: t('no_data') }));
      return;
    }
    var all = VULNS.vulns;
    var total = VULNS.total || all.length;
    var kevN = VULNS.kevCount || 0;
    var PAGE = 40;

    function distinct(arr) { var seen = {}, out = []; arr.forEach(function (x) { if (x && !seen[x]) { seen[x] = 1; out.push(x); } }); return out; }
    function sevLabel(s) { return s ? t('sev_' + s) : t('vuln_nosev'); }

    // 1 — cabeçalho autoral
    var hero = h('header', { class: 'vuln-hero' },
      h('span', { class: 'vuln-eyebrow', text: t('vuln_eyebrow') }),
      h('h1', { class: 'vuln-h1', text: t('vuln_title') }),
      h('p', { class: 'vuln-lead' },
        h('b', { text: nf(total) + ' ' }), t('vuln_lead'),
        kevN ? h('span', { class: 'vuln-lead-kev', text: ' · ' + kevN + ' ' + t('vuln_kev_exploited') }) : null,
        VULNS.generated ? h('span', { class: 'vuln-fresh', text: ' · ' + t('updated_label') + ' ' + ago(VULNS.generated) }) : null
      )
    );

    // 2 — estado + controles
    var state = { q: vulnDeepCve ? vulnDeepCve.toLowerCase() : '', sev: '', source: '', eco: '', infra: '', owasp: '', kev: false, limit: PAGE };
    var severities = ['critica', 'alta', 'media', 'baixa'];
    var sources = distinct(all.map(function (v) { return v.source; })).sort();
    var ecos = distinct(all.map(function (v) { return v.ecosystem; })).sort();
    var infras = distinct(all.map(function (v) { return v.infra; })).sort();
    var owasps = distinct(all.map(function (v) { return v.owasp; })).sort();

    function facet(labelKey, opts, key) {
      var sel = h('select', { class: 'vuln-sel', 'aria-label': t(labelKey) });
      sel.appendChild(h('option', { value: '', text: t(labelKey) + ': ' + t('vuln_all') }));
      opts.forEach(function (o) { sel.appendChild(h('option', { value: o.value, text: o.label })); });
      sel.addEventListener('change', function () { state[key] = sel.value; state.limit = PAGE; apply(); });
      return sel;
    }
    var search = h('input', { type: 'search', class: 'vuln-search', placeholder: t('vuln_search_ph'), 'aria-label': t('vuln_search_ph') });
    if (state.q) search.value = vulnDeepCve;
    search.addEventListener('input', function () { state.q = search.value.toLowerCase().trim(); state.limit = PAGE; vulnDeepCve = null; apply(); });

    var selSev = facet('vuln_sev', severities.map(function (s) { return { value: s, label: sevLabel(s) }; }), 'sev');
    var selSrc = facet('vuln_source', sources.map(function (s) { return { value: s, label: s }; }), 'source');
    var selOwasp = facet('vuln_owasp', owasps.map(function (s) { return { value: s, label: s }; }), 'owasp');
    var selInfra = facet('vuln_infra', infras.map(function (s) { return { value: s, label: s }; }), 'infra');
    var selEco = ecos.length ? facet('vuln_eco', ecos.map(function (s) { return { value: s, label: s }; }), 'eco') : null;

    var kevChk = h('input', { type: 'checkbox', id: 'vulnKev' });
    kevChk.addEventListener('change', function () { state.kev = kevChk.checked; state.limit = PAGE; apply(); });
    var kevToggle = h('label', { class: 'vuln-kevtoggle', for: 'vulnKev' }, kevChk, h('span', { text: t('vuln_kev_only') }));

    var clearBtn = h('button', { type: 'button', class: 'vuln-clear', text: t('vuln_clear') });
    clearBtn.addEventListener('click', function () {
      state = { q: '', sev: '', source: '', eco: '', infra: '', owasp: '', kev: false, limit: PAGE };
      search.value = ''; kevChk.checked = false;
      [selSev, selSrc, selOwasp, selInfra, selEco].forEach(function (s) { if (s) s.value = ''; });
      vulnDeepCve = null;
      // tira o CVE da URL sem re-rotear (deep-link não deve "grudar" depois de limpar)
      if (location.hash.indexOf('/') >= 0) { try { lastRoutedHash = 'vulnerabilidades'; history.replaceState(null, '', '#vulnerabilidades'); } catch (e) {} }
      apply();
    });

    var filterBar = h('div', { class: 'vuln-filters', role: 'search' },
      search,
      h('div', { class: 'vuln-facets' }, selSev, selSrc, selOwasp, selInfra, selEco, kevToggle, clearBtn)
    );
    var countEl = h('p', { class: 'vuln-count', role: 'status', 'aria-live': 'polite' });
    var results = h('div', { class: 'vuln-results' });

    // 3 — card de vulnerabilidade
    function vulnCard(v) {
      var head = h('div', { class: 'vuln-head' },
        h('span', { class: 'vuln-sev sev-' + (v.severity || 'none') },
          sevLabel(v.severity) + (v.cvss ? ' · ' + v.cvss : '')),
        v.cve ? h('a', { class: 'vuln-cve', href: '#vulnerabilidades/' + v.cve, title: t('vuln_cve_link') }, v.cve) : null,
        v.kev ? h('span', { class: 'vuln-kevbadge', title: t('vuln_kev_title'), text: t('vuln_kev_badge') }) : null,
        h('span', { class: 'vuln-date', text: v.date })
      );
      var heading = link(v.link, v.product || v.title, 'vuln-name');
      var desc = v.desc ? h('p', { class: 'vuln-desc', text: v.desc }) : null;
      var meta = h('div', { class: 'vuln-meta' },
        (v.ecosystem ? h('span', { class: 'vuln-tag eco', text: v.ecosystem + '/' + v.package }) : null),
        v.owasp ? h('span', { class: 'vuln-tag owasp', text: v.owasp }) : null,
        v.infra ? h('span', { class: 'vuln-tag infra', text: v.infra }) : null,
        h('span', { class: 'vuln-src', text: v.source })
      );
      return h('article', { class: 'vuln-card', id: v.cve ? 'vuln-' + v.cve.toLowerCase() : null }, head, heading, desc, meta);
    }

    function matches(v) {
      if (state.sev && v.severity !== state.sev) return false;
      if (state.source && v.source !== state.source) return false;
      if (state.eco && v.ecosystem !== state.eco) return false;
      if (state.infra && v.infra !== state.infra) return false;
      if (state.owasp && v.owasp !== state.owasp) return false;
      if (state.kev && !v.kev) return false;
      if (state.q) {
        var hay = (v.cve + ' ' + (v.product || '') + ' ' + (v.package || '') + ' ' + v.title + ' ' + (v.desc || '') + ' ' + (v.ecosystem || '')).toLowerCase();
        if (hay.indexOf(state.q) < 0) return false;
      }
      return true;
    }
    function apply() {
      var filtered = all.filter(matches);
      countEl.textContent = nf(filtered.length) + ' / ' + nf(all.length) + ' ' + t('vuln_results_suffix');
      results.textContent = '';
      if (!filtered.length) { results.appendChild(h('div', { class: 'card empty', text: t('vuln_empty') })); return; }
      filtered.slice(0, state.limit).forEach(function (v) { results.appendChild(vulnCard(v)); });
      if (filtered.length > state.limit) {
        var more = h('button', { type: 'button', class: 'vuln-more', text: t('vuln_more') + ' (' + (filtered.length - state.limit) + ')' });
        more.addEventListener('click', function () { state.limit += PAGE; apply(); });
        results.appendChild(more);
      }
    }

    view.appendChild(hero);
    view.appendChild(filterBar);
    view.appendChild(countEl);
    view.appendChild(results);
    apply();
  }

  // ------------------------------------------------------------ Ferramentas (avanços de IA p/ segurança + catálogo)
  function renderTools() {
    var view = document.getElementById('view-ferramentas');
    view.textContent = '';
    if (!TOOLS || !TOOLS.tools || !TOOLS.tools.length) {
      view.appendChild(h('div', { class: 'card empty', text: t('no_data') }));
      return;
    }
    var all = TOOLS.tools;
    var featuredN = TOOLS.featured || 0;
    var catOrder = ['redteam', 'aitest', 'discovery', 'defense'];
    var teamOrder = ['red', 'blue', 'purple'];
    var licOrder = ['oss', 'commercial', 'research'];

    function catLabel(c) { return t('tool_cat_' + c); }
    function teamLabel(m) { return t('tool_team_' + m); }
    function licLabel(l) { return t('tool_lic_' + l); }
    function distinct(arr) { var seen = {}, out = []; arr.forEach(function (x) { if (x && !seen[x]) { seen[x] = 1; out.push(x); } }); return out; }
    function inOrder(present, order) { return order.filter(function (x) { return present.indexOf(x) >= 0; }); }

    // 1 — cabeçalho
    var hero = h('header', { class: 'tools-hero' },
      h('span', { class: 'tools-eyebrow', text: t('tool_eyebrow') }),
      h('h1', { class: 'tools-h1', text: t('tool_title') }),
      h('p', { class: 'tools-lead' },
        t('tool_lead_a'), h('b', { text: ' ' + all.length + ' ' }), t('tool_lead_b'),
        h('b', { class: 'tools-lead-red', text: ' ' + featuredN + ' ' }), t('tool_lead_c'),
        TOOLS.generated ? h('span', { class: 'tools-fresh', text: ' · ' + t('updated_label') + ' ' + ago(TOOLS.generated) }) : null
      )
    );

    // (a linha do tempo dos avanços foi movida para a aba "Referência")

    // 2 — catálogo: controles
    var state = { q: '', cat: '', team: '', lic: '' };
    var cats = inOrder(distinct(all.map(function (x) { return x.category; })), catOrder);
    var teams = inOrder(distinct(all.map(function (x) { return x.team; })), teamOrder);
    var lics = inOrder(distinct(all.map(function (x) { return x.license; })), licOrder);

    function facet(labelKey, opts, key, labelFn) {
      var sel = h('select', { class: 'tool-sel', 'aria-label': t(labelKey) });
      sel.appendChild(h('option', { value: '', text: t(labelKey) + ': ' + t('tool_all') }));
      opts.forEach(function (o) { sel.appendChild(h('option', { value: o, text: labelFn(o) })); });
      sel.addEventListener('change', function () { state[key] = sel.value; apply(); });
      return sel;
    }
    var search = h('input', { type: 'search', class: 'tool-search', placeholder: t('tool_search_ph'), 'aria-label': t('tool_search_ph') });
    search.addEventListener('input', function () { state.q = search.value.toLowerCase().trim(); apply(); });
    var selCat = facet('tool_cat', cats, 'cat', catLabel);
    var selTeam = facet('tool_team', teams, 'team', teamLabel);
    var selLic = facet('tool_lic', lics, 'lic', licLabel);
    var clearBtn = h('button', { type: 'button', class: 'tool-clear', text: t('tool_clear') });
    clearBtn.addEventListener('click', function () {
      state = { q: '', cat: '', team: '', lic: '' };
      search.value = ''; [selCat, selTeam, selLic].forEach(function (s) { s.value = ''; });
      apply();
    });
    var filterBar = h('div', { class: 'tool-filters', role: 'search' },
      search,
      h('div', { class: 'tool-facets' }, selCat, selTeam, selLic, clearBtn)
    );
    var countEl = h('p', { class: 'tool-count', role: 'status', 'aria-live': 'polite' });
    var results = h('div', { class: 'tool-results' });

    // 3 — card de ferramenta
    function toolCard(tl2) {
      var head = h('div', { class: 'tool-head' },
        h('span', { class: 'tool-cat cat-' + tl2.category, text: catLabel(tl2.category) }),
        tl2.featured ? h('span', { class: 'tool-redbadge', text: t('tool_redteam_badge') }) : null,
        tl2.year ? h('span', { class: 'tool-year', text: String(tl2.year) }) : null
      );
      var name = link(tl2.link, tl2.name, 'tool-name');
      var maker = h('p', { class: 'tool-maker' },
        tl2.maker,
        h('span', { class: 'tool-lic lic-' + tl2.license, text: licLabel(tl2.license) })
      );
      var desc = h('p', { class: 'tool-desc', text: toolDesc(tl2) });
      var tags = h('div', { class: 'tool-tags' },
        h('span', { class: 'tool-teamtag team-' + tl2.team, text: teamLabel(tl2.team) }),
        (tl2.tags || []).map(function (x) { return h('span', { class: 'tool-tag', text: x }); })
      );
      var news = null;
      if (tl2.news && tl2.news.length) {
        var ul = h('ul', { class: 'tool-news' });
        tl2.news.forEach(function (n) {
          ul.appendChild(h('li', {},
            link(n.link, n.title, 'tool-news-link'),
            h('span', { class: 'tool-news-src', text: ' — ' + n.source })
          ));
        });
        news = h('details', { class: 'tool-newsbox' },
          h('summary', { class: 'tool-news-sum', text: t('tool_coverage') + ' (' + tl2.mentions + ')' }),
          ul
        );
      }
      return h('article', { class: 'tool-card' + (tl2.featured ? ' is-red' : '') }, head, name, maker, desc, tags, news);
    }

    function matches(x) {
      if (state.cat && x.category !== state.cat) return false;
      if (state.team && x.team !== state.team) return false;
      if (state.lic && x.license !== state.lic) return false;
      if (state.q) {
        var hay = (x.name + ' ' + x.maker + ' ' + x.desc + ' ' + (x.tags || []).join(' ')).toLowerCase();
        if (hay.indexOf(state.q) < 0) return false;
      }
      return true;
    }
    function apply() {
      var filtered = all.filter(matches);
      countEl.textContent = nf(filtered.length) + ' / ' + nf(all.length) + ' ' + t('tool_count_suffix');
      results.textContent = '';
      if (!filtered.length) { results.appendChild(h('div', { class: 'card empty', text: t('tool_empty') })); return; }
      filtered.forEach(function (x) { results.appendChild(toolCard(x)); });
    }

    var catalogSec = h('section', { class: 'tools-catalog', 'aria-labelledby': 'cat-h' },
      h('h2', { class: 'tools-sec-h', id: 'cat-h', text: t('tool_catalog_h') }),
      h('p', { class: 'tools-sec-sub', text: t('tool_catalog_sub') }),
      filterBar, countEl, results
    );

    view.appendChild(hero);
    view.appendChild(catalogSec);
    apply();
  }

  // ------------------------------------------------------------ TENDÊNCIAS (séries do history/)
  function fmtWk(iso) { return (iso || '').slice(8, 10) + '/' + (iso || '').slice(5, 7); } // segunda-feira → dd/mm
  function sumLast(arr, n) { return arr.slice(Math.max(0, arr.length - n)).reduce(function (a, b) { return a + b; }, 0); }

  // seta + % de variação de uma janela vs a anterior
  function trendDelta(count, prev) {
    if (prev === 0) return count > 0 ? { cls: 'up', text: t('trends_new') } : { cls: 'flat', text: '–' };
    var pct = Math.round((count - prev) / prev * 100);
    if (pct > 0) return { cls: 'up', text: '▲ +' + pct + '%' };
    if (pct < 0) return { cls: 'down', text: '▼ ' + pct + '%' };
    return { cls: 'flat', text: '→ 0%' };
  }

  function trendRows(rows) {
    if (!rows || !rows.length) return h('p', { class: 'muted small', text: t('no_data') });
    return h('ul', { class: 'trend-rows' }, rows.map(function (r, i) {
      var d = trendDelta(r.count, r.prev);
      return h('li', null,
        h('span', { class: 'tr-rank', text: String(i + 1) }),
        h('span', { class: 'tr-name', text: r.name }),
        h('span', { class: 'tr-spark' }, r.spark && r.spark.length ? sparkline(r.spark, true) : document.createTextNode('')),
        h('span', { class: 'tr-count', text: nf(r.count) }),
        h('span', { class: 'tr-delta ' + d.cls, text: d.text }));
    }));
  }

  // cartão de seção da aba Tendências: cabeçalho (título + sub + "valor atual" opcional) + corpo
  function trendsCard(title, sub, nowNode, body, id) {
    var head = h('div', { class: 'trends-card-head' },
      h('div', { class: 'tcard-heading' },
        h('h2', { class: 'trends-h2', text: title }),
        sub ? h('p', { class: 'trends-sub muted small', text: sub }) : null),
      nowNode || null);
    var kids = [head];
    (Array.isArray(body) ? body : [body]).forEach(function (n) { if (n) kids.push(n); });
    var attrs = { class: 'trends-card' };
    if (id) attrs.id = id;
    return h('section', attrs, kids);
  }

  // "valor atual" (última semana) em destaque no canto do cabeçalho do cartão
  function trendsNow(val, label) {
    return h('div', { class: 'tcard-now' },
      h('span', { class: 'tcard-now-val', text: String(val) }),
      h('span', { class: 'tcard-now-label', text: label }));
  }

  // maior movimento da janela: quem mais acelerou (%), ou força nova, ou líder por volume
  function topMover(groups) {
    if (!groups || !groups.length) return null;
    var up = null, nw = null;
    groups.forEach(function (g) {
      if (g.prev > 0) { var p = (g.count - g.prev) / g.prev; if (p > 0 && (!up || p > up.p)) up = { name: g.name, p: p }; }
      else if (g.count > 0) { if (!nw || g.count > nw.count) nw = g; }
    });
    if (up) return { name: up.name, kind: 'up', pct: Math.round(up.p * 100) };
    if (nw) return { name: nw.name, kind: 'new' };
    return { name: groups[0].name, kind: 'top' };
  }

  // tile de KPI. Com targetId, vira botão que rola até a seção correspondente
  // (scrollIntoView, sem mexer no hash — o roteador trataria o fragmento como view).
  // Conteúdo só em <span> p/ o <button> conter apenas conteúdo de frase (HTML válido).
  function kpiTile(val, label, subNode, targetId) {
    var inner = [
      h('span', { class: 'tkpi-val', text: String(val), title: String(val) }),
      h('span', { class: 'tkpi-label', text: label }),
      subNode || null];
    if (targetId) return h('button', { type: 'button', class: 'tkpi tkpi-link',
      onclick: function () { var el = document.getElementById(targetId); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); } }, inner);
    return h('div', { class: 'tkpi' }, inner);
  }

  // tira de KPIs âncora no topo da aba (números grandes). Cada tile é condicionado aos dados.
  function trendsKpis(R, N) {
    var tiles = [];
    // 1) volume de ransomware + ritmo das 4 vs 4 semanas
    var wk = (R.weekly || []).map(function (w) { return w.count; });
    if (R.totalPosts) {
      var sub = null;
      if (wk.length > 4) {
        var a = sumLast(wk, 4), b = sumLast(wk.slice(0, wk.length - 4), 4), d = trendDelta(a, b);
        sub = h('span', { class: 'tkpi-sub ' + d.cls, text: d.text + ' · ' + t('trends_kpi_window') });
      }
      tiles.push(kpiTile(nf(R.totalPosts), t('trends_kpi_rw_label'), sub, 'trends-sec-rw'));
    }
    // 2) grupo em movimento
    var mv = topMover(R.groups);
    if (mv) {
      var lbl = mv.kind === 'up' ? t('trends_kpi_group_up') : (mv.kind === 'new' ? t('trends_kpi_group_new') : t('trends_kpi_group_top'));
      var gsub = mv.kind === 'up' ? h('span', { class: 'tkpi-sub up', text: '▲ +' + mv.pct + '%' }) : null;
      tiles.push(kpiTile(mv.name, lbl, gsub, 'trends-sec-groups'));
    }
    // 3) risco OWASP nº 1 na cobertura
    var ow = (N.owasp || [])[0];
    if (ow) tiles.push(kpiTile(ow.name, t('trends_kpi_owasp_label'),
      h('span', { class: 'tkpi-sub', text: t('trends_kpi_owasp_sub').replace('{n}', nf(ow.count)) }), 'trends-sec-owasp'));
    // 4) viés da cobertura de IA (Blue/Red/Purple)
    var red = 0, blue = 0, purple = 0;
    (N.weekly || []).forEach(function (w) { red += w.red; blue += w.blue; purple += w.purple; });
    var tot = red + blue + purple;
    if (tot) {
      var share, team, teamKey;
      if (blue >= red && blue >= purple) { share = Math.round(blue / tot * 100); team = 'Blue'; teamKey = 'trends_kpi_cov_blue'; }
      else if (red >= purple) { share = Math.round(red / tot * 100); team = 'Red'; teamKey = 'trends_kpi_cov_red'; }
      else { share = Math.round(purple / tot * 100); team = 'Purple'; teamKey = 'trends_kpi_cov_purple'; }
      tiles.push(kpiTile(share + '% ' + team, t('trends_kpi_cov_label'),
        h('span', { class: 'tkpi-sub', text: t(teamKey) }), 'trends-sec-news'));
    }
    if (!tiles.length) return null;
    return h('div', { class: 'trends-kpis' }, tiles);
  }

  function renderTrends() {
    var view = document.getElementById('view-tendencias');
    view.textContent = '';
    if (!TRENDS) { view.appendChild(h('div', { class: 'card empty', text: t('no_data') })); return; }
    var R = TRENDS.ransomware || {}, N = TRENDS.news || {};
    var main = h('div', { class: 'trends' });

    main.appendChild(h('header', { class: 'trends-head' },
      h('h1', { class: 'trends-title', text: t('nav_trends') }),
      h('p', { class: 'trends-lead', text: t('trends_lead') })));

    // ---- Tira de KPIs âncora (números grandes no topo)
    var kpis = trendsKpis(R, N);
    if (kpis) main.appendChild(kpis);

    // ---- "Leitura do Sumé": síntese editorial que cruza as séries (voz própria)
    var pano = trendsPanorama(R, N);
    if (pano) main.appendChild(pano);

    // ---- Ransomware (série longa) — cartão com valor atual + variação na capa
    var wk = R.weekly || [], vol = wk.map(function (w) { return w.count; }), lab = wk.map(function (w) { return fmtWk(w.week); });
    if (vol.length) main.appendChild(trendsCard(
      t('trends_rw_title'),
      t('trends_rw_sub').replace('{n}', nf(R.totalPosts || 0)).replace('{since}', R.since || '—'),
      trendsNow(nf(vol[vol.length - 1]), t('trends_now')),
      bigSpark(vol, lab, t('trends_posts_unit')), 'trends-sec-rw'));

    // ---- Grupos em movimento — cartão ranque (ranque · nome · spark · contagem · Δ)
    var groups = R.groups || [];
    if (groups.length) main.appendChild(trendsCard(
      t('trends_groups_title'),
      t('trends_window_note').replace(/\{d\}/g, R.windowDays || 30),
      null, trendRows(groups), 'trends-sec-groups'));

    // ---- Setores + países — cartões lado a lado
    main.appendChild(h('div', { class: 'trends-cols' },
      trendsCard(t('trends_sectors_title'), null, null, miniBars(R.sectors, null, t('trends_posts_unit'))),
      trendsCard(t('trends_countries_title'), null, null, miniBars(R.countries, null, t('trends_posts_unit')))));

    // ---- Notícias (série jovem) — cartão com valor atual; mantém a divisão Blue/Red/Purple como legenda
    var nwk = N.weekly || [], nvol = nwk.map(function (w) { return w.total; }), nlab = nwk.map(function (w) { return fmtWk(w.week); });
    var red = 0, blue = 0, purple = 0;
    nwk.forEach(function (w) { red += w.red; blue += w.blue; purple += w.purple; });
    if (nvol.length) main.appendChild(trendsCard(
      t('trends_news_title'),
      t('trends_news_sub').replace('{since}', N.since || '—'),
      trendsNow(nf(nvol[nvol.length - 1]), t('trends_now')),
      [ bigSpark(nvol, nlab, t('trends_items_unit')),
        (red + blue + purple) ? h('p', { class: 'trends-insight', text: t('trends_news_insight').replace('{blue}', nf(blue)).replace('{red}', nf(red)).replace('{purple}', nf(purple)) }) : null ],
      'trends-sec-news'));

    // ---- Riscos OWASP — cartão
    main.appendChild(trendsCard(t('trends_owasp_title'), null, null, miniBars(N.owasp, null, t('trends_items_unit')), 'trends-sec-owasp'));

    view.appendChild(main);
  }

  // "Leitura do Sumé": síntese editorial determinística montada dos mesmos números
  // das seções abaixo (nada de prosa de LLM — ver memória why-local-llm-quality).
  // Cruza ransomware (ritmo + grupo + alvos) com a cobertura de IA (risco OWASP + viés).
  function trendsPanorama(R, N) {
    R = R || {}; N = N || {};
    var wk = (R.weekly || []).map(function (w) { return w.count; });
    if (wk.length <= 8) return null; // precisa de 8 semanas p/ comparar 4 vs 4
    var a = sumLast(wk, 4), b = sumLast(wk.slice(0, wk.length - 4), 4);
    var pct = b ? Math.round((a - b) / b * 100) : 0, sign = pct > 0 ? '+' : '';
    var say = [];

    // ritmo do ransomware (acelerou / desacelerou / estável)
    var rwKey = pct > 5 ? 'trends_pano_rw_up' : (pct < -5 ? 'trends_pano_rw_down' : 'trends_pano_rw_flat');
    say.push(t(rwKey).replace('{a}', nf(a)).replace('{sign}', sign).replace('{pct}', pct).replace('{b}', nf(b)));

    // grupo em movimento + alvos (uma frase)
    var groups = R.groups || [];
    if (groups.length) {
      var bestUp = null, bestNew = null;
      groups.forEach(function (g) {
        if (g.prev > 0) { var p = (g.count - g.prev) / g.prev; if (!bestUp || p > bestUp.p) bestUp = { name: g.name, p: p }; }
        else if (g.count > 0) { if (!bestNew || g.count > bestNew.count) bestNew = g; }
      });
      var gc;
      if (bestUp && bestUp.p > 0) gc = t('trends_pano_grp_up').replace('{name}', bestUp.name).replace('{sign}', '+').replace('{pct}', Math.round(bestUp.p * 100));
      else if (bestNew) gc = t('trends_pano_grp_new').replace('{name}', bestNew.name);
      else gc = t('trends_pano_grp_top').replace('{name}', groups[0].name);
      var sec = (R.sectors || [])[0], cty = (R.countries || [])[0];
      gc += (sec && cty) ? t('trends_pano_targets').replace('{sector}', sec.name).replace('{country}', cty.name) : '.';
      say.push(gc);
    }

    // frente de IA: risco OWASP dominante + viés da cobertura
    var owasp = (N.owasp || [])[0], red = 0, blue = 0, purple = 0;
    (N.weekly || []).forEach(function (w) { red += w.red; blue += w.blue; purple += w.purple; });
    if (owasp && (red + blue + purple)) {
      var leanKey = (blue >= red && blue >= purple) ? 'trends_lean_blue' : (red >= purple ? 'trends_lean_red' : 'trends_lean_purple');
      say.push(t('trends_pano_cov').replace('{owasp}', owasp.name).replace('{lean}', t(leanKey)));
    }

    if (say.length < 2) return null; // só o ritmo do ransomware não é "síntese"
    return h('section', { class: 'trends-pano' },
      h('span', { class: 'trends-pano-kicker', text: t('trends_pano_kicker') }),
      h('h2', { class: 'trends-pano-title', text: t('trends_pano_title') }),
      h('p', { class: 'trends-pano-body', text: say.join(' ') }),
      h('p', { class: 'trends-pano-sub muted small', text: t('trends_pano_sub') }));
  }

  var views = { newsletter: renderNewsletter, ameacas: renderThreats, fontes: renderSources, referencia: renderReference, vulnerabilidades: renderVulns, ferramentas: renderTools, tendencias: renderTrends, sobre: renderSobre };
  var rendered = {};
  var lastRoutedHash = null;

  // slug estável para links de grupo: "The Gentlemen" → "the-gentlemen"; idempotente (slug de slug = slug)
  function groupSlug(name) { return String(name || '').trim().toLowerCase().replace(/\s+/g, '-'); }

  function route() {
    var raw = (location.hash || '#newsletter').replace(/^#/, '');
    if (raw === lastRoutedHash) return;
    lastRoutedHash = raw;

    var parts = raw.split('/');
    var v = parts[0] || 'newsletter';
    var sub = parts[1] ? decodeURIComponent(parts[1]) : null;
    if (!views[v]) v = 'newsletter';

    if (v === 'newsletter') {
      if (sub && NEWS && NEWS.items) {
        var exists = sub === RECENT_ED || NEWS.items.some(function (it) { return it.edition === sub; });
        if (exists && newsState.edition !== sub) {
          newsState.edition = sub;
          rendered.newsletter = false;
        }
      }
    }

    if (v === 'vulnerabilidades') {
      var cve = sub ? sub.toUpperCase() : null;         // #vulnerabilidades/CVE-2026-0001
      if (cve !== vulnDeepCve) { vulnDeepCve = cve; rendered.vulnerabilidades = false; }
    }

    Object.keys(views).forEach(function (k) { document.getElementById('view-' + k).hidden = k !== v; });
    document.querySelectorAll('.tabs a').forEach(function (a) {
      if (a.getAttribute('data-view') === v) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
    if (!rendered[v]) { views[v](); rendered[v] = true; }

    if (v === 'ameacas' && sub) {
      setTimeout(function () {
        // compara slug com slug (a volta "-" → " " quebrava grupos com hífen no nome)
        var target = groupSlug(sub);
        var rows = document.querySelectorAll('.rank-row');
        for (var i = 0; i < rows.length; i++) {
          var nameEl = rows[i].querySelector('.rank-name');
          if (nameEl && groupSlug(nameEl.textContent) === target) {
            var btn = rows[i].querySelector('.rank-btn');
            if (btn && btn.getAttribute('aria-expanded') !== 'true') btn.click();
            rows[i].scrollIntoView({ behavior: 'smooth', block: 'center' });
            break;
          }
        }
      }, 100);
    }
    if (v === 'referencia' && sub) {
      setTimeout(function () {
        var el = document.getElementById('ref-' + sub.toLowerCase());
        if (el) {
          var d = el.querySelector('details'); if (d) d.open = true;
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }, 100);
    }
    if (v === 'vulnerabilidades' && sub) {
      setTimeout(function () {
        var el = document.getElementById('vuln-' + sub.toLowerCase());
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 100);
    }
    setDocTitle(v);           // título da aba por rota (histórico/favoritos; crawler usa o <title> estático)
    navMenuClose();           // fecha o menu hambúrguer ao navegar
    mFilterOpen = false;      // novo view começa com o painel de filtros recolhido
    if (typeof setupFilterCollapse === 'function') setupFilterCollapse();
    hideTip();
  }

  // Título por rota: home mantém o título descritivo (SEO); demais abas = "Seção · Sumé Security HUB"
  var TITLE_KEY = { ameacas: 'nav_threats', tendencias: 'nav_trends', referencia: 'nav_reference', vulnerabilidades: 'nav_vulns', ferramentas: 'nav_tools', fontes: 'nav_sources', sobre: 'nav_about' };
  function setDocTitle(v) {
    var home = 'Sumé Security HUB — ' + t('home_title_tag');
    document.title = (v === 'newsletter' || !TITLE_KEY[v]) ? home : (t(TITLE_KEY[v]) + ' · Sumé Security HUB');
  }
  window.addEventListener('hashchange', route);

  // ===== Celular: menu hambúrguer (abas) + painel "Filtros" colapsável =====
  var navMenuClose = function () {};
  function setupNavMenu() {
    var toggle = document.getElementById('navToggle');
    var nav = document.getElementById('primaryNav');
    var bar = document.querySelector('.topbar');
    if (!toggle || !nav || !bar) return;
    function close() { bar.classList.remove('nav-open'); toggle.setAttribute('aria-expanded', 'false'); }
    navMenuClose = close;
    toggle.addEventListener('click', function (e) {
      e.stopPropagation();
      var open = !bar.classList.contains('nav-open');
      bar.classList.toggle('nav-open', open);
      toggle.setAttribute('aria-expanded', String(open));
    });
    nav.addEventListener('click', function (e) { if (e.target.closest('a')) close(); });
    document.addEventListener('click', function (e) {
      if (bar.classList.contains('nav-open') && !e.target.closest('.topbar')) close();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && bar.classList.contains('nav-open')) { close(); toggle.focus(); }
    });
  }

  // As barras de filtro de cada aba; no celular colapsam atrás de um botão "Filtros".
  var FILTER_BARS = '.toolbar, .threat-toolbar, .vuln-filters, .tool-filters';
  var mFilterOpen = false, fcEnhancing = false;
  function fcActiveCount(bar) {
    var n = bar.querySelectorAll('[aria-pressed="true"]').length;
    [].forEach.call(bar.querySelectorAll('select'), function (s) { if (s.selectedIndex > 0) n++; });
    [].forEach.call(bar.querySelectorAll('input[type="checkbox"]'), function (c) { if (c.checked) n++; });
    [].forEach.call(bar.querySelectorAll('input[type="search"],input[type="text"],input.search'), function (i) { if ((i.value || '').trim()) n++; });
    return n;
  }
  function fcUpdateCount(bar) {
    var el = bar._fcCount; if (!el) return;
    var n = fcActiveCount(bar), txt = n ? String(n) : '';
    if (el.textContent !== txt) el.textContent = txt;
    var show = n > 0 ? 'inline-flex' : 'none';
    if (el.style.display !== show) el.style.display = show;
    if (bar._fcToggle) bar._fcToggle.classList.toggle('has-active', n > 0);
  }
  function fcApply(bar) {
    bar.classList.toggle('open', mFilterOpen);
    if (bar._fcToggle) { bar._fcToggle.classList.toggle('open', mFilterOpen); bar._fcToggle.setAttribute('aria-expanded', String(mFilterOpen)); }
    fcUpdateCount(bar);
  }
  function setupFilterCollapse() {
    fcEnhancing = true;
    [].forEach.call(document.querySelectorAll(FILTER_BARS), function (bar) {
      if (bar._fcReady) { fcApply(bar); return; }
      bar._fcReady = true;
      bar.classList.add('m-collapsible');
      if (!bar.id) bar.id = 'fbar-' + Math.random().toString(36).slice(2, 7);
      var count = h('span', { class: 'fc-count', 'aria-hidden': 'true' });
      var toggle = h('button', {
        type: 'button', class: 'fc-toggle', 'aria-expanded': String(mFilterOpen), 'aria-controls': bar.id,
        onclick: function () { mFilterOpen = !mFilterOpen; fcApply(bar); }
      }, h('span', { class: 'fc-label', text: t('filters_label') }), count, h('span', { class: 'fc-caret', 'aria-hidden': 'true', text: '▾' }));
      bar._fcToggle = toggle; bar._fcCount = count;
      bar.parentNode.insertBefore(toggle, bar);
      var upd = function () { fcUpdateCount(bar); };
      bar.addEventListener('input', upd); bar.addEventListener('change', upd); bar.addEventListener('click', upd);
      fcApply(bar);
    });
    requestAnimationFrame(function () { fcEnhancing = false; });
  }
  (function () {
    var host = document.getElementById('app');
    if (host && window.MutationObserver) {
      new MutationObserver(function () {
        if (fcEnhancing) return;
        requestAnimationFrame(setupFilterCollapse);
      }).observe(host, { childList: true, subtree: true });
    }
    setupNavMenu();
  })();

  var gens = [NEWS && NEWS.generated, THR && THR.generated].filter(Boolean).sort();
  document.getElementById('footGen').textContent = gens.length ? 'Dados atualizados em ' + fmtDate(gens[gens.length - 1], { dateStyle: 'long', timeStyle: 'short' }) + '.' : '';
  route();
})();

// PWA: registra o service worker (offline + instalável). Escopo do próprio caminho (/Sume/).
// Falha de registro (ex.: contexto não-seguro) é silenciosa — o site funciona igual sem SW.
if ('serviceWorker' in navigator) {
  window.addEventListener('load', function () {
    navigator.serviceWorker.register('sw.js').catch(function () {});
  });
}
