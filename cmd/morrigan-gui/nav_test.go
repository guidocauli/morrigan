// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package main

import (
	"runtime"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func sezioniProva() []*sezione {
	pag := func(t string) func() fyne.CanvasObject {
		return func() fyne.CanvasObject { return widget.NewLabel(t) }
	}
	return []*sezione{
		{id: "a", chiave: "a", gruppo: "g1", crea: func() fyne.CanvasObject {
			return schede(container.NewTabItem("uno", widget.NewLabel("1")), container.NewTabItem("due", widget.NewLabel("2")))
		}},
		{id: "b", chiave: "b", gruppo: "g1", crea: pag("b")},
		{id: "c", chiave: "c", gruppo: "g2", crea: pag("c")},
	}
}

func luogoAttuale() string {
	s := nav.attiva
	r := s.id
	if s.schede != nil {
		r += "/" + s.schede.Selected().Text
	}
	for _, d := range s.pila {
		r += ">" + d.titolo
	}
	return r
}

func TestNavigazione(t *testing.T) {
	test.NewTempApp(t)
	nav = nuovoNavigatore(sezioniProva())
	n := nav
	n.Vai("a")
	if luogoAttuale() != "a/uno" || n.perID["a"].schede == nil {
		t.Fatalf("%s", luogoAttuale())
	}
	n.perID["a"].schede.SelectIndex(1)
	n.Apri("x", widget.NewLabel("x"))
	n.Apri("y", widget.NewLabel("y"))
	if luogoAttuale() != "a/due>x>y" || n.contenuto.Objects[0].(*widget.Label).Text != "y" {
		t.Fatalf("%s", luogoAttuale())
	}
	n.Vai("c")
	// indietro: a con i suoi dettagli, poi via via
	atteso := []string{"a/due>x>y", "a/due>x", "a/due", "a/uno"}
	for _, a := range atteso {
		n.torna()
		if luogoAttuale() != a {
			t.Fatalf("indietro: %s invece di %s", luogoAttuale(), a)
		}
	}
	n.prosegui()
	n.prosegui()
	if luogoAttuale() != "a/due>x" {
		t.Fatalf("avanti: %s", luogoAttuale())
	}
	// una strada nuova taglia la cronologia in avanti
	n.Chiudi()
	if n.pos != len(n.storia)-1 || luogoAttuale() != "a/due" {
		t.Fatalf("taglio: %d/%d %s", n.pos, len(n.storia), luogoAttuale())
	}
	// la sezione ricorda i dettagli; la radice li chiude
	n.Apri("z", widget.NewLabel("z"))
	n.Vai("b")
	n.Vai("a")
	if luogoAttuale() != "a/due>z" {
		t.Fatalf("ricordo: %s", luogoAttuale())
	}
	n.VaiRadice("a")
	if luogoAttuale() != "a/due" {
		t.Fatalf("radice: %s", luogoAttuale())
	}
	// cambiare scheda chiude i dettagli
	n.Apri("w", widget.NewLabel("w"))
	n.perID["a"].schede.SelectIndex(0)
	if luogoAttuale() != "a/uno" {
		t.Fatalf("scheda: %s", luogoAttuale())
	}
	n.ApriIn("c", "q", widget.NewLabel("q"))
	if luogoAttuale() != "c>q" {
		t.Fatalf("apri in: %s", luogoAttuale())
	}
	n.Sostituisci("q2", widget.NewLabel("q2"))
	if luogoAttuale() != "c>q2" {
		t.Fatalf("sostituisci: %s", luogoAttuale())
	}
	// la cronologia non cresce senza limite
	for i := 0; i < 3*maxStoria; i++ {
		n.Apri("d", widget.NewLabel("d"))
		n.Chiudi()
	}
	if len(n.storia) > maxStoria {
		t.Errorf("cronologia: %d", len(n.storia))
	}
	// percorso: gruppo, sezione, dettaglio
	n.aggiornaPercorso()
	if len(n.percorso.Objects) != 5 {
		t.Errorf("pezzi del percorso: %d", len(n.percorso.Objects))
	}
}

func TestFiltroVaiA(t *testing.T) {
	l := []meta{{cerca: "rilievi f-0003 sshd password"}, {cerca: "sezione rete locale › porte"}, {cerca: "scan port scan 10.0.0.5"}}
	if len(filtra(l, "")) != 3 || len(filtra(l, "porte rete")) != 1 || len(filtra(l, "PASSWORD sshd")) != 1 || len(filtra(l, "nulla")) != 0 {
		t.Error("filtro")
	}
	if accorcia("abcdef", 4) != "abc…" || accorcia("abc", 4) != "abc" {
		t.Error("accorcia")
	}
	if hostDiRisorsa("10.0.0.5:443/tcp") != "10.0.0.5" || hostDiRisorsa("www.es.it") != "www.es.it" || hostDiRisorsa("vm") != "" ||
		hostDiRisorsa("[2001:db8::1]:22") != "2001:db8::1" || hostDiRisorsa("10.0.0.5") != "10.0.0.5" {
		t.Error("host di una risorsa")
	}
}

func TestPercorsoDaURI(t *testing.T) {
	atteso := "/tmp/a b/c.txt"
	if runtime.GOOS == "windows" {
		atteso = `tmp\a b\c.txt`
	}
	if p := percorsoDaURI("file:///tmp/a%20b/c.txt"); p != atteso {
		t.Errorf("%q", p)
	}
	if percorsoDaURI("https://x/y") != "" {
		t.Error("uri non file")
	}
}
