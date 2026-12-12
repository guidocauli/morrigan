// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lucchetto del giro degli scan programmati sui sistemi Unix (flock).

//go:build !windows

package audit

import (
	"os"
	"os/exec"
	"syscall"
)

// blocca prende il lucchetto esclusivo senza attendere.
func blocca(f *os.File) bool {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}

func sblocca(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

// nascondiFinestra: solo Windows.
func nascondiFinestra(*exec.Cmd) {}

// Amministratore: se Morrigan gira come root.
func Amministratore() bool { return os.Geteuid() == 0 }
