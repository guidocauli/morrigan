// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Windows e macOS: niente portale, i dialoghi nativi (via zenity).

//go:build windows || darwin

package main

import "os/exec"

var execLookPath = exec.LookPath

func dialogoPortale(richiesta) ([]string, error) { return nil, errNonDisponibile }
