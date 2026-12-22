// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

//go:build unix

package main

import (
	"os"
	"syscall"
)

// eseguiGUI: la finestra prende il posto di questo processo, così il
// lanciatore del desktop vede un solo programma (niente processo in attesa).
func eseguiGUI(p string, args []string) error {
	return syscall.Exec(p, append([]string{p}, args...), os.Environ())
}
