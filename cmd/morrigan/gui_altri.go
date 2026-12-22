// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

//go:build !unix

package main

import (
	"os"
	"os/exec"
)

// eseguiGUI: su Windows la finestra parte come processo a sé e la riga di
// comando torna subito al prompt.
func eseguiGUI(p string, args []string) error {
	c := exec.Command(p, args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Start()
}
