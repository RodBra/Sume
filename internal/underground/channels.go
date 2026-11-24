package underground

// Kind de canal:
//   - "aggregator": canais públicos que RESUMEM atividade underground (notícias/CTI). Viram sinal publicado.
//   - "actor": canais de threat actor. Entram SÓ como corroboração; o conteúdo cru nunca é publicado.
const (
	KindAggregator = "aggregator"
	KindActor      = "actor"
)

// Channel é uma fonte monitorada.
type Channel struct {
	Handle string `json:"handle"` // @ do Telegram (sem @)
	Kind   string `json:"kind"`
	Note   string `json:"note"` // 1 linha de contexto/transparência
}

// channels: curadoria inicial. Todos verificados com preview web PÚBLICO (t.me/s/<handle> → 200 com posts)
// em 2026-11-24. Canais cujo preview seja desligado pelo dono passam a redirecionar para fora de /s/ e são
// pulados em runtime (ver fetchChannel). Para adicionar um canal de ATOR, confirme antes que o /s/ é público.
var channels = []Channel{
	// --- agregadores / news (resumem; publicáveis) ---
	// Escolhidos por postarem SINAL de ataque (reivindicações, vítimas, vazamentos), não meme/chatter.
	{"falconfeedsio", KindAggregator, "Rastreia dark web e ransomware em 3000+ atores (FalconFeeds)"},
	{"redpacketsecurity", KindAggregator, "Avisos e reivindicações de vítimas de ransomware (feed FALCON)"},
	{"cyberknow20", KindAggregator, "Rastreio de hacktivismo e conflitos cibernéticos (CyberKnow)"},

	// --- atores (corroboração-only; nunca publicados crus) ---
	// A maioria dos canais de ator desliga o preview web (exige entrar no canal), então o alcance aqui é
	// limitado de propósito. Adicione handles só depois de confirmar que o /s/ é público.
}
