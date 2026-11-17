package news

import "runtime"

// newline do digest .md: CRLF no Windows, LF nos demais — igual ao StringBuilder.AppendLine do PowerShell,
// para o arquivo não mudar inteiro (só de quebra de linha) ao trocar de implementação.
var newline = func() string {
	if runtime.GOOS == "windows" {
		return "\r\n"
	}
	return "\n"
}()
