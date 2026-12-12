// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lucchetto del giro degli scan programmati su Windows (LockFileEx) e
// programmi esterni senza finestra della console.

//go:build windows

package audit

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// blocca prende il lucchetto esclusivo senza attendere.
func blocca(f *os.File) bool {
	var ol windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol) == nil
}

func sblocca(f *os.File) {
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}

// nascondiFinestra: nmap, netstat e PowerShell lanciati dalla GUI non
// aprono una console.
func nascondiFinestra(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// Amministratore: se Morrigan gira con i diritti di amministratore.
func Amministratore() bool { return windows.GetCurrentProcessToken().IsElevated() }
