// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lucchetto di un incarico sui sistemi Unix (flock): GUI, riga di comando e
// scan programmati scrivono registro e rilievi uno alla volta.

//go:build !windows

package engage

import (
	"os"
	"path/filepath"
	"syscall"
)

func conLucchetto(id string, f func() error) error {
	l, err := os.OpenFile(filepath.Join(dir(id), ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(l.Fd()), syscall.LOCK_UN) }()
	return f()
}
