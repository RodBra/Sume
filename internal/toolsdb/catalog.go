package toolsdb

// Catálogo curado de ferramentas/capacidades de IA aplicadas à segurança, com destaque
// para red team. Conteúdo editorial em PT-BR (EN/ES caem no PT, como as definições OWASP).
// Fatos conferidos em 2026-11-24 (XBOW nº 1 no HackerOne US em jun/2025; Big Sleep e os
// CVEs reais; Villager/HexStrike como alerta dual-use). Ferramentas dual-use de abuso
// documentado (Villager, HexStrike) ficam só nos marcos — não as catalogamos como "use",
// por disciplina de escopo.

// Tool é uma ferramenta de IA para segurança no catálogo.
type Tool struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"` // redteam | aitest | discovery | defense
	Team     string `json:"team"`     // red | blue | purple
	Maker    string `json:"maker"`
	License  string `json:"license"` // oss | commercial | research
	Link     string `json:"link"`
	Year     int    `json:"year,omitempty"`
	Featured bool   `json:"featured,omitempty"` // destaque red team
	Desc     string `json:"desc"`
	Tags     []string `json:"tags,omitempty"`
	Match    []string `json:"-"` // termos distintivos p/ cruzar com o histórico (minúsculos)
	// preenchidos no cruzamento com o histórico:
	Mentions int       `json:"mentions,omitempty"`
	LastSeen string    `json:"lastSeen,omitempty"`
	News     []NewsRef `json:"news,omitempty"`
}

// NewsRef é uma notícia do histórico que cita a ferramenta.
type NewsRef struct {
	Title  string `json:"title"`
	Link   string `json:"link"`
	Source string `json:"source"`
	Date   string `json:"date"`
}

// Milestone é um marco editorial dos avanços de IA para segurança (ordenados do mais antigo
// ao mais recente no literal abaixo).
type Milestone struct {
	Date  string `json:"date"` // rótulo exibido
	Title string `json:"title"`
	Body  string `json:"body"`
	Link  string `json:"link,omitempty"`
	Kind  string `json:"kind"` // advance | alert
}

var milestones = []Milestone{
	{
		Date: "2023", Kind: "advance",
		Title: "PentestGPT: um LLM guiando o pentest",
		Body:  "Pesquisa acadêmica mostra um modelo de linguagem conduzindo as etapas de um teste de intrusão — o primeiro sinal de que a IA sairia do apoio pontual para orquestrar ataques de ponta a ponta.",
		Link:  "https://github.com/GreyDGL/PentestGPT",
	},
	{
		Date: "out/2024", Kind: "advance",
		Title: "De Naptime a Big Sleep: a 1ª vulnerabilidade real achada por uma IA",
		Body:  "O agente do Google (Project Zero + DeepMind) encontra um buffer overflow explorável no SQLite — a primeira vulnerabilidade real de memória descoberta por um agente de IA em software amplamente usado.",
		Link:  "https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html",
	},
	{
		Date: "jun/2025", Kind: "advance",
		Title: "XBOW chega ao nº 1 do HackerOne (EUA)",
		Body:  "O pentester autônomo XBOW lidera o ranking norte-americano do HackerOne — a primeira IA a superar todos os pesquisadores humanos, com mais de mil relatórios em poucos meses (revisão humana antes do envio, por política da plataforma).",
		Link:  "https://www.techrepublic.com/article/news-ai-xbow-tops-hackerone-us-leaderboad/",
	},
	{
		Date: "jul/2025", Kind: "advance",
		Title: "Big Sleep barra uma exploração antes dos atacantes",
		Body:  "O agente do Google encontra o CVE-2025-6965 no SQLite, falha que, segundo a empresa, só era conhecida por agentes de ameaça. Google diz ser a primeira vez que uma IA frustra diretamente uma tentativa de exploração no mundo real.",
		Link:  "https://thehackernews.com/2025/07/google-ai-big-sleep-stops-exploitation.html",
	},
	{
		Date: "ago/2025", Kind: "advance",
		Title: "20 falhas em open source, achadas sem intervenção humana",
		Body:  "O Big Sleep reporta 20 vulnerabilidades em projetos amplamente usados (FFmpeg, ImageMagick), cada uma descoberta e reproduzida pelo agente — com um especialista humano apenas conferindo antes do report.",
		Link:  "https://blog.google/innovation-and-ai/technology/safety-security/cybersecurity-updates-summer-2025/",
	},
	{
		Date: "set/2025", Kind: "alert",
		Title: "O outro lado: tooling ofensivo de IA ao alcance de qualquer um",
		Body:  "Frameworks ofensivos de IA viram preocupação dual-use: o Villager (Cyberspike) passa de 11 mil downloads no PyPI, e o HexStrike AI — servidor MCP que expõe 150+ ferramentas a qualquer agente — é citado em discussões de exploração das falhas do Citrix NetScaler poucas horas após o aviso. O risco deixa de ser hipótese.",
		Link:  "https://thehackernews.com/2025/09/ai-powered-villager-pen-testing-tool.html",
	},
	{
		Date: "nov/2025", Kind: "advance",
		Title: "Big Sleep creditado por até 5 falhas no WebKit (Safari)",
		Body:  "A Apple credita o agente do Google pela descoberta de até cinco vulnerabilidades no WebKit, o motor do Safari — sinal de que a caça a bugs por IA já rende em alvos de grande porte, não só em bibliotecas.",
		Link:  "https://thehackernews.com/2025/11/googles-ai-big-sleep-finds-5-new.html",
	},
}

var catalog = []Tool{
	// ---- Red team / ofensivo autônomo (destaque) ----
	{
		ID: "xbow", Name: "XBOW", Category: "redteam", Team: "red", Maker: "XBOW", License: "commercial",
		Link: "https://xbow.com", Year: 2025, Featured: true,
		Desc:  "Pentester autônomo: encadeia reconhecimento, descoberta e exploração em alvos web e valida cada achado. Foi a primeira IA a liderar o ranking dos EUA do HackerOne (jun/2025), acima dos pesquisadores humanos.",
		Tags:  []string{"pentest autônomo", "web", "bug bounty"},
		Match: []string{"xbow"},
	},
	{
		ID: "pentestgpt", Name: "PentestGPT", Category: "redteam", Team: "red", Maker: "GreyDGL (open source)", License: "oss",
		Link: "https://github.com/GreyDGL/PentestGPT", Year: 2023, Featured: true,
		Desc:  "Assistente que usa um LLM para guiar o testador pelas fases do pentest — sugere próximos passos, interpreta saídas de ferramentas e mantém o raciocínio do ataque. Um dos marcos iniciais da IA ofensiva.",
		Tags:  []string{"assistente de pentest", "LLM"},
		Match: []string{"pentestgpt"},
	},
	{
		ID: "cai", Name: "CAI — Cybersecurity AI", Category: "redteam", Team: "red", Maker: "Alias Robotics", License: "oss",
		Link: "https://github.com/aliasrobotics/cai", Year: 2025, Featured: true,
		Desc:  "Framework aberto de agentes para segurança ofensiva: monta fluxos de ataque com ferramentas reais, pensado para ser auditável e reproduzível em vez de uma caixa-preta.",
		Tags:  []string{"agentes", "framework", "ofensivo"},
		Match: []string{"cybersecurity ai framework", "alias robotics"},
	},
	{
		ID: "nebula", Name: "Nebula", Category: "redteam", Team: "red", Maker: "berylliumsec (open source)", License: "oss",
		Link: "https://github.com/berylliumsec/nebula", Year: 2024, Featured: true,
		Desc:  "Assistente de pentest com IA que traduz intenção em comandos, roda ferramentas de recon/exploração e resume resultados — pensado para rodar inclusive com modelos locais.",
		Tags:  []string{"assistente de pentest", "recon", "modelo local"},
		Match: []string{"berylliumsec", "nebula pentest"},
	},
	{
		ID: "caldera", Name: "MITRE Caldera", Category: "redteam", Team: "purple", Maker: "MITRE", License: "oss",
		Link: "https://github.com/mitre/caldera", Year: 2019, Featured: true,
		Desc:  "Plataforma de emulação de adversário que executa cadeias de ataque mapeadas no ATT&CK de forma autônoma. Base madura sobre a qual plugins de IA vêm automatizando o planejamento das operações.",
		Tags:  []string{"emulação de adversário", "ATT&CK", "automação"},
		Match: []string{"caldera"},
	},

	// ---- Red teaming de IA (testar LLMs e agentes) ----
	{
		ID: "garak", Name: "garak", Category: "aitest", Team: "red", Maker: "NVIDIA", License: "oss",
		Link: "https://github.com/NVIDIA/garak", Year: 2023,
		Desc:  "Scanner de vulnerabilidades de LLM: dispara centenas de sondas de prompt injection, jailbreak, vazamento de dados e alucinação contra um modelo e reporta onde ele falha. É o \"nmap\" do red team de IA.",
		Tags:  []string{"scanner de LLM", "prompt injection", "jailbreak"},
		Match: []string{"garak"},
	},
	{
		ID: "pyrit", Name: "PyRIT", Category: "aitest", Team: "red", Maker: "Microsoft", License: "oss",
		Link: "https://github.com/Azure/PyRIT", Year: 2024,
		Desc:  "Python Risk Identification Toolkit: automatiza o red teaming de IA generativa com ataques orquestrados e multi-turno, usado pelo próprio time de red team de IA da Microsoft.",
		Tags:  []string{"red teaming de IA", "orquestração", "GenAI"},
		Match: []string{"pyrit"},
	},
	{
		ID: "promptfoo", Name: "Promptfoo", Category: "aitest", Team: "red", Maker: "Promptfoo (open source)", License: "oss",
		Link: "https://github.com/promptfoo/promptfoo", Year: 2023,
		Desc:  "Avaliação e red teaming de aplicações LLM: gera ataques adversariais e mede o app contra os riscos do OWASP LLM Top 10, direto no pipeline de CI.",
		Tags:  []string{"red teaming de IA", "OWASP LLM", "CI"},
		Match: []string{"promptfoo"},
	},
	{
		ID: "giskard", Name: "Giskard", Category: "aitest", Team: "purple", Maker: "Giskard (open source)", License: "oss",
		Link: "https://github.com/Giskard-AI/giskard", Year: 2022,
		Desc:  "Varredura de qualidade e segurança de modelos de ML/LLM: detecta injeção de prompt, vazamentos, viés e respostas prejudiciais de forma automatizada.",
		Tags:  []string{"scanner de LLM", "qualidade", "viés"},
		Match: []string{"giskard"},
	},
	{
		ID: "art", Name: "Adversarial Robustness Toolbox", Category: "aitest", Team: "purple", Maker: "IBM · LF AI & Data", License: "oss",
		Link: "https://github.com/Trusted-AI/adversarial-robustness-toolbox", Year: 2018,
		Desc:  "Biblioteca de referência em ML adversarial: implementa ataques (evasão, envenenamento, extração) e as defesas correspondentes — o lado ofensivo e o defensivo da segurança de modelos.",
		Tags:  []string{"ML adversarial", "evasão", "envenenamento"},
		Match: []string{"adversarial robustness toolbox"},
	},
	{
		ID: "counterfit", Name: "Counterfit", Category: "aitest", Team: "red", Maker: "Microsoft", License: "oss",
		Link: "https://github.com/Azure/counterfit", Year: 2021,
		Desc:  "Pioneiro na automação de avaliações de segurança de sistemas de ML. Hoje arquivado, mas marco histórico que abriu caminho para o red teaming de IA atual.",
		Tags:  []string{"ML adversarial", "pioneiro", "arquivado"},
		Match: []string{"counterfit"},
	},

	// ---- Descoberta de vulnerabilidades por IA ----
	{
		ID: "bigsleep", Name: "Google Big Sleep", Category: "discovery", Team: "red", Maker: "Google (Project Zero + DeepMind)", License: "research",
		Link: "https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html", Year: 2024,
		Desc:  "Agente que caça vulnerabilidades de memória em código real. Achou a 1ª vuln real por IA (SQLite), barrou um 0-day antes da exploração e já é creditado por falhas em FFmpeg, ImageMagick e no WebKit do Safari.",
		Tags:  []string{"descoberta de 0-day", "análise de código", "agente"},
		Match: []string{"big sleep"},
	},
	{
		ID: "vulnhuntr", Name: "Vulnhuntr", Category: "discovery", Team: "red", Maker: "Protect AI (open source)", License: "oss",
		Link: "https://github.com/protectai/vulnhuntr", Year: 2024,
		Desc:  "Usa um LLM para rastrear o fluxo de dados da entrada ao ponto vulnerável em projetos Python e encontrar 0-days exploráveis de ponta a ponta — sem depender de assinaturas.",
		Tags:  []string{"descoberta de 0-day", "Python", "fluxo de dados"},
		Match: []string{"vulnhuntr"},
	},
	{
		ID: "ossfuzz", Name: "OSS-Fuzz + IA", Category: "discovery", Team: "purple", Maker: "Google", License: "oss",
		Link: "https://github.com/google/oss-fuzz", Year: 2023,
		Desc:  "A infraestrutura de fuzzing contínuo do Google passou a usar LLMs para gerar automaticamente os harnesses de teste, ampliando a cobertura e descobrindo falhas antes inalcançáveis.",
		Tags:  []string{"fuzzing", "cobertura", "open source"},
		Match: []string{"oss-fuzz"},
	},

	// ---- Defesa / Blue team ----
	{
		ID: "seccopilot", Name: "Microsoft Security Copilot", Category: "defense", Team: "blue", Maker: "Microsoft", License: "commercial",
		Link: "https://www.microsoft.com/en-us/security/business/ai-machine-learning/microsoft-security-copilot", Year: 2023,
		Desc:  "Copiloto de SOC: resume incidentes, correlaciona sinais e orienta a resposta em linguagem natural. Evoluiu para agentes autônomos que triam alertas e phishing.",
		Tags:  []string{"SOC", "resposta a incidentes", "copiloto"},
		Match: []string{"security copilot"},
	},
	{
		ID: "charlotte", Name: "CrowdStrike Charlotte AI", Category: "defense", Team: "blue", Maker: "CrowdStrike", License: "commercial",
		Link: "https://www.crowdstrike.com/platform/charlotte-ai/", Year: 2023,
		Desc:  "Analista de segurança generativo integrado ao EDR: responde perguntas sobre a telemetria, prioriza ameaças e acelera a investigação — do analista júnior ao caçador de ameaças.",
		Tags:  []string{"EDR", "SOC", "caça a ameaças"},
		Match: []string{"charlotte ai"},
	},
	{
		ID: "secgemini", Name: "Google — IA em Threat Intelligence", Category: "defense", Team: "blue", Maker: "Google", License: "commercial",
		Link: "https://cloud.google.com/security", Year: 2024,
		Desc:  "O Gemini aplicado à inteligência de ameaças (e o modelo experimental Sec-Gemini) resume campanhas, enriquece indicadores e acelera a análise de malware sobre a base da Mandiant/VirusTotal.",
		Tags:  []string{"threat intelligence", "análise de malware"},
		Match: []string{"sec-gemini", "gemini in threat intelligence", "gemini threat intelligence"},
	},
	{
		ID: "morpheus", Name: "NVIDIA Morpheus", Category: "defense", Team: "blue", Maker: "NVIDIA", License: "oss",
		Link: "https://github.com/nv-morpheus/Morpheus", Year: 2022,
		Desc:  "Framework acelerado em GPU que aplica IA a grandes volumes de telemetria para detectar phishing, vazamento de dados e comportamento anômalo em tempo quase real.",
		Tags:  []string{"detecção", "telemetria", "GPU"},
		Match: []string{"nvidia morpheus"},
	},
}
