package main

// sume run — port de pilar1-intel/Run-Hub.ps1 (tag ps-final): roda newsletter, ameaças e histórico, cada etapa num processo
// separado (o próprio executável com o subcomando) — se uma morrer, as outras rodam do mesmo jeito. Saída de
// cada etapa em pilar1-intel/state/<etapa>.log. Com -commit, versiona SÓ os dados no git (regras abaixo).

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// dataPaths são as únicas pastas que o commit automático toca.
var dataPaths = []string{"site/data", "pilar1-intel/state", "pilar1-intel/digests", "history"}

// teeOut escreve no arquivo de log e no console; erro no console é ignorado (no build -H=windowsgui não há console).
type teeOut struct{ file io.Writer }

func (t teeOut) Write(p []byte) (int, error) {
	os.Stdout.Write(p)
	if t.file != nil {
		return t.file.Write(p)
	}
	return len(p), nil
}

type runner struct {
	out         io.Writer
	root, here  string
	exe         string
	stepTimeout time.Duration
}

func (r *runner) printf(format string, a ...any) { fmt.Fprintf(r.out, format, a...) }

// defaultRoot: o executável fica em <raiz>/bin; fora disso, a pasta atual.
func defaultRoot() string {
	if exe, err := os.Executable(); err == nil {
		if dir := filepath.Dir(exe); strings.EqualFold(filepath.Base(dir), "bin") {
			return filepath.Dir(dir)
		}
	}
	wd, _ := os.Getwd()
	return wd
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "raiz do repositório")
	commit := fs.Bool("commit", false, "commita e faz push só dos dados (site/data, state, digests, history)")
	branch := fs.String("branch", "main", "único branch em que o commit automático roda")
	skipNews := fs.Bool("skip-news", false, "pula a newsletter")
	skipRank := fs.Bool("skip-rank", false, "pula a nota de destaque pelo modelo local")
	skipWhy := fs.Bool("skip-why", false, "pula a frase 'por que importa' PT-BR pelo modelo local")
	skipTranslate := fs.Bool("skip-translate", false, "pula a tradução do resumo p/ PT/ES")
	skipThreats := fs.Bool("skip-threats", false, "pula os grupos de ameaça")
	skipHistory := fs.Bool("skip-history", false, "pula o histórico")
	logPath := fs.String("log", "", "também grava a saída neste arquivo (sobrescreve) — usado pela tarefa agendada")
	fs.Parse(args)

	out := teeOut{}
	if *logPath != "" {
		f, err := os.Create(*logPath)
		if err != nil {
			return err
		}
		defer f.Close()
		out.file = f
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	r := &runner{out: out, root: *root, here: filepath.Join(*root, "pilar1-intel"), exe: exe, stepTimeout: 15 * time.Minute}
	ok := true
	r.printf("=== Sumé Security HUB — %s ===\n", time.Now().Format("2006-01-02 15:04"))

	h, s := r.here, filepath.Join(r.root, "site")
	if !*skipNews && !r.step("news", "news", "-config", filepath.Join(h, "sources.json"), "-digests", filepath.Join(h, "digests"),
		"-state", filepath.Join(h, "state"), "-site", s) {
		ok = false
	}
	// destaque por IA local: sem Ollama a etapa se pula sozinha (sai com 0)
	if !*skipRank && !r.step("rank", "rank", "-config", filepath.Join(h, "sources.json"), "-state", filepath.Join(h, "state"), "-site", s) {
		ok = false
	}
	// "por que importa" PT-BR por IA local (mesmo modelo/GPU do rank; sem Ollama se pula sozinha)
	if !*skipWhy && !r.step("why", "why", "-config", filepath.Join(h, "sources.json"), "-state", filepath.Join(h, "state"), "-site", s) {
		ok = false
	}
	// tradução do resumo p/ PT/ES (mesmo provedor do rank/why; sem provedor se pula sozinha)
	if !*skipTranslate && !r.step("translate", "translate", "-config", filepath.Join(h, "sources.json"), "-state", filepath.Join(h, "state"), "-site", s) {
		ok = false
	}
	if !*skipThreats && !r.step("threats", "threats", "-config", filepath.Join(h, "threats.json"), "-state", filepath.Join(h, "state"), "-site", s) {
		ok = false
	}
	if !*skipHistory && !r.step("history", "history", "-state", filepath.Join(h, "state"), "-site", s,
		"-history", filepath.Join(r.root, "history"), "-threats-config", filepath.Join(h, "threats.json")) {
		ok = false
	}
	// referência OWASP e base de vulnerabilidades (leem o histórico, por isso depois dele); não falham o run
	if !*skipHistory {
		r.step("owasp", "owasp", "-site", s, "-history", filepath.Join(r.root, "history"))
		r.step("atlas", "atlas", "-site", s, "-history", filepath.Join(r.root, "history"))
		r.step("infra", "infra", "-site", s, "-history", filepath.Join(r.root, "history"))
		r.step("vulns", "vulns", "-site", s, "-history", filepath.Join(r.root, "history"))
		r.step("tools", "tools", "-site", s, "-history", filepath.Join(r.root, "history"))
		r.step("underground", "underground", "-site", s, "-history", filepath.Join(r.root, "history"), "-threats-config", filepath.Join(h, "threats.json"))
		r.step("trends", "trends", "-site", s, "-history", filepath.Join(r.root, "history"))
	}
	if *commit && !r.dataCommit(*branch) {
		ok = false
	}

	status := "ok"
	if !ok {
		status = "COM FALHAS"
	}
	r.printf("=== fim %s · %s ===\n", time.Now().Format("15:04:05"), status)
	if !ok {
		os.Exit(1)
	}
	return nil
}

// step roda "sume <args>" num processo filho, com a saída em state/<name>.log, e repete o log no console.
func (r *runner) step(name string, args ...string) bool {
	logFile := filepath.Join(r.here, "state", name+".log")
	start := time.Now()
	code := -1
	if f, err := os.Create(logFile); err != nil {
		r.printf("--- %s: não abriu o log: %v\n", name, err)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), r.stepTimeout)
		cmd := exec.CommandContext(ctx, r.exe, args...)
		cmd.Dir = r.root
		cmd.Stdout, cmd.Stderr = f, f
		hideWindow(cmd)
		err := cmd.Run()
		cancel()
		f.Close()
		switch {
		case err == nil:
			code = 0
		case cmd.ProcessState != nil:
			code = cmd.ProcessState.ExitCode()
		default:
			r.printf("--- %s: não iniciou: %v\n", name, err)
		}
		if ctx.Err() == context.DeadlineExceeded {
			r.printf("--- %s: passou de %s e foi encerrado\n", name, r.stepTimeout)
		}
	}
	r.printf("--- %s (Go): exit %d (0x%X) em %ds\n", name, code, uint32(code), int(time.Since(start).Seconds()))
	if b, err := os.ReadFile(logFile); err == nil {
		for _, l := range strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n") {
			r.printf("    %s\n", l)
		}
	}
	return code == 0
}

// ---------------------------------------------------------------- commit automático dos dados

// git roda um comando git na raiz, sem prompt de credencial nem janela; devolve stdout (sem o \n final).
func (r *runner) git(args ...string) (string, int) {
	cmd := exec.Command("git", args...)
	cmd.Dir = r.root
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	hideWindow(cmd)
	err := cmd.Run()
	code := 0
	if err != nil {
		code = -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
	}
	return strings.TrimRight(stdout.String(), "\r\n"), code
}

var generatedRx = regexp.MustCompile(`"generated":"[^"]*",?`)

func normalize(s string) string {
	return generatedRx.ReplaceAllString(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), " \t\r\n"), "")
}

// dataCommit: commita e faz push SÓ dos dados — nunca código, nem o que estiver no stage. Regras:
//   - só no branch esperado e sem merge/rebase/cherry-pick em andamento;
//   - site/data/*.js cujo único diff é o carimbo "generated" não entra;
//   - push sem prompt; se falhar, o commit fica local e o push é retentado na próxima execução.
func (r *runner) dataCommit(branch string) bool {
	if _, err := exec.LookPath("git"); err != nil {
		r.printf("--- commit: git não encontrado — pulado\n")
		return true
	}
	gitDir, code := r.git("rev-parse", "--git-dir")
	if code != 0 || gitDir == "" {
		r.printf("--- commit: não é um repositório git — pulado\n")
		return true
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(r.root, gitDir)
	}
	if br, _ := r.git("rev-parse", "--abbrev-ref", "HEAD"); br != branch {
		r.printf("--- commit: branch atual '%s' (esperado '%s') — pulado\n", br, branch)
		return true
	}
	for _, m := range []string{"MERGE_HEAD", "rebase-merge", "rebase-apply", "CHERRY_PICK_HEAD"} {
		if _, err := os.Stat(filepath.Join(gitDir, m)); err == nil {
			r.printf("--- commit: %s em andamento — pulado\n", m)
			return true
		}
	}

	var paths []string
	for _, p := range dataPaths {
		if _, err := os.Stat(filepath.Join(r.root, p)); err == nil {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		r.printf("--- commit: sem pastas de dados — pulado\n")
		return true
	}
	status, code := r.git(append([]string{"status", "--porcelain", "-z", "--untracked-files=all", "--"}, paths...)...)
	if code != 0 {
		r.printf("--- commit: git status falhou (exit %d)\n", code)
		return false
	}
	var files []string
	entries := strings.Split(status, "\x00")
	for i := 0; i < len(entries); i++ {
		e := entries[i]
		if len(e) < 4 {
			continue
		}
		if e[0] == 'R' || e[0] == 'C' {
			i++ // -z: renomeação traz o caminho de origem na entrada seguinte
		}
		f := e[3:]
		if strings.HasPrefix(f, "site/data/") && strings.HasSuffix(f, ".js") {
			head, hc := r.git("show", "HEAD:"+f)
			if hc == 0 && head != "" {
				now, err := os.ReadFile(filepath.Join(r.root, filepath.FromSlash(f)))
				if err == nil && normalize(head) == normalize(string(now)) {
					continue // só o carimbo mudou
				}
			}
		}
		files = append(files, f)
	}

	if len(files) == 0 {
		r.printf("--- commit: sem mudança relevante nos dados\n")
	} else {
		if _, c := r.git(append([]string{"add", "--"}, files...)...); c != 0 {
			r.printf("--- commit: git add falhou (exit %d)\n", c)
			return false
		}
		msg := "data: atualização " + time.Now().Format("2006-01-02 15:04") + " (auto)"
		if _, c := r.git(append([]string{"commit", "-q", "-m", msg, "--only", "--"}, files...)...); c != 0 {
			r.printf("--- commit: falhou (exit %d)\n", c)
			return false
		}
		short, _ := r.git("rev-parse", "--short", "HEAD")
		r.printf("--- commit: %s · %d arquivo(s)\n", short, len(files))
	}

	// push (inclui commits locais que ficaram de execuções anteriores)
	aheadS, _ := r.git("rev-list", "--count", "origin/"+branch+"..HEAD")
	if ahead, _ := strconv.Atoi(strings.TrimSpace(aheadS)); ahead > 0 {
		cmd := exec.Command("git", "push", "-q", "origin", branch)
		cmd.Dir = r.root
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never")
		hideWindow(cmd)
		outB, err := cmd.CombinedOutput()
		for _, l := range strings.Split(strings.TrimSpace(string(outB)), "\n") {
			if l != "" {
				r.printf("    %s\n", strings.TrimRight(l, "\r"))
			}
		}
		if err == nil {
			r.printf("--- push: ok (%d commit(s))\n", ahead)
		} else {
			r.printf("--- push: falhou — %d commit(s) ficam locais e o push é retentado na próxima execução\n", ahead)
		}
	}
	return true
}
