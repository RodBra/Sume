//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideWindow: no build -H=windowsgui (tarefa agendada) o sume não tem console; sem CREATE_NO_WINDOW, cada filho de
// console (o próprio sume, git) abriria uma janela na tela a cada execução.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
