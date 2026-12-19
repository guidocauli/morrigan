// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lucchetto di un incarico su Windows (LockFileEx): GUI, riga di comando e
// scan programmati scrivono registro e rilievi uno alla volta.

package engage

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func conLucchetto(id string, f func() error) error {
	l, err := os.OpenFile(filepath.Join(dir(id), ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close()
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(l.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		return err
	}
	defer func() { _ = windows.UnlockFileEx(windows.Handle(l.Fd()), 0, 1, 0, &ol) }()
	return f()
}
