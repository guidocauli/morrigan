// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il selettore di file del portale XDG (D-Bus): OpenFile e SaveFile di
// org.freedesktop.portal.FileChooser, con la risposta che arriva come
// segnale Response sull'oggetto della richiesta.

//go:build !windows && !darwin

package main

import (
	"crypto/rand"
	"encoding/hex"
	"os/exec"
	"strings"

	"github.com/godbus/dbus/v5"
)

var execLookPath = exec.LookPath

// filtro del portale: a(sa(us)), 0 = glob
type regolaPortale struct {
	Tipo    uint32
	Modello string
}

type filtroPortale struct {
	Nome   string
	Regole []regolaPortale
}

func dialogoPortale(r richiesta) ([]string, error) {
	conn, err := dbus.SessionBusPrivate()
	if err != nil {
		return nil, errNonDisponibile
	}
	defer conn.Close()
	if err := conn.Auth(nil); err != nil {
		return nil, errNonDisponibile
	}
	if err := conn.Hello(); err != nil {
		return nil, errNonDisponibile
	}
	portale := conn.Object("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop")
	// il portale c'è e ha il selettore di file?
	if _, err := portale.GetProperty("org.freedesktop.portal.FileChooser.version"); err != nil {
		return nil, errNonDisponibile
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	token := "morrigan_" + hex.EncodeToString(b)
	mittente := strings.ReplaceAll(strings.TrimPrefix(conn.Names()[0], ":"), ".", "_")
	richiestaPath := dbus.ObjectPath("/org/freedesktop/portal/desktop/request/" + mittente + "/" + token)
	if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(richiestaPath),
		dbus.WithMatchInterface("org.freedesktop.portal.Request"), dbus.WithMatchMember("Response")); err != nil {
		return nil, errNonDisponibile
	}
	segnali := make(chan *dbus.Signal, 4)
	conn.Signal(segnali)

	opz := map[string]dbus.Variant{
		"handle_token": dbus.MakeVariant(token),
		"modal":        dbus.MakeVariant(true),
	}
	if r.cartella != "" {
		// cartella di partenza: stringa di byte terminata da zero
		opz["current_folder"] = dbus.MakeVariant(append([]byte(r.cartella), 0))
	}
	var filtri []filtroPortale
	for _, f := range r.filtri {
		x := filtroPortale{Nome: f.nome}
		for _, e := range f.estensioni {
			x.Regole = append(x.Regole, regolaPortale{0, "*" + e})
		}
		filtri = append(filtri, x)
	}
	if len(filtri) > 0 {
		opz["filters"] = dbus.MakeVariant(filtri)
	}
	metodo := "org.freedesktop.portal.FileChooser.OpenFile"
	switch r.modo {
	case modoCartella:
		opz["directory"] = dbus.MakeVariant(true)
	case modoSalva:
		metodo = "org.freedesktop.portal.FileChooser.SaveFile"
		if r.nome != "" {
			opz["current_name"] = dbus.MakeVariant(r.nome)
		}
	default:
		if r.multipli {
			opz["multiple"] = dbus.MakeVariant(true)
		}
	}
	var handle dbus.ObjectPath
	if err := portale.Call(metodo, 0, "", r.titolo, opz).Store(&handle); err != nil {
		return nil, errNonDisponibile
	}
	// portali vecchi: la richiesta può avere un altro percorso
	if handle != richiestaPath {
		_ = conn.AddMatchSignal(dbus.WithMatchObjectPath(handle),
			dbus.WithMatchInterface("org.freedesktop.portal.Request"), dbus.WithMatchMember("Response"))
	}
	for s := range segnali {
		if s.Name != "org.freedesktop.portal.Request.Response" || (s.Path != handle && s.Path != richiestaPath) || len(s.Body) < 2 {
			continue
		}
		codice, _ := s.Body[0].(uint32)
		if codice != 0 {
			// 1 annullato, 2 altro: niente scelta
			return nil, nil
		}
		ris, _ := s.Body[1].(map[string]dbus.Variant)
		var uris []string
		if v, ok := ris["uris"]; ok {
			_ = v.Store(&uris)
		}
		var out []string
		for _, u := range uris {
			if p := percorsoDaURI(u); p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	}
	return nil, errNonDisponibile
}
