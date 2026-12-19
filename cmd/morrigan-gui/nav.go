// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Navigazione: la barra in testa al contenuto con indietro e avanti e il
// percorso Gruppo › Sezione › Scheda › Dettaglio, ogni pezzo cliccabile;
// i dettagli (un rilievo, una riga di log, un indirizzo) si aprono dentro
// la pagina e si chiudono tornando indietro; la cronologia ricorda sezioni,
// schede e dettagli. Tasti: Alt+← e Alt+→ (anche Alt+Backspace), Esc chiude
// il dettaglio, Ctrl+K apre «Vai a…».

package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"
)

// dettaglio: una vista aperta dentro una sezione.
type dettaglio struct {
	titolo string
	corpo  fyne.CanvasObject
}

// luogo: un punto della cronologia.
type luogo struct {
	sezione  string
	scheda   int
	dettagli []*dettaglio
}

type navigatore struct {
	sezioni   []*sezione
	perID     map[string]*sezione
	attiva    *sezione
	contenuto *fyne.Container
	percorso  *fyne.Container
	indietro  *widget.Button
	avanti    *widget.Button
	storia    []luogo
	pos       int
	fermo     bool // in ripristino: niente voci nuove nella cronologia
	// costruendo: la sezione la cui pagina si sta creando (schede() la usa)
	costruendo *sezione
	// dopoCambio: chi vuole sapere che la sezione è cambiata (il menu)
	dopoCambio func(*sezione)
}

// massimo di voci nella cronologia
const maxStoria = 200

var nav *navigatore

func nuovoNavigatore(sezioni []*sezione) *navigatore {
	n := &navigatore{sezioni: sezioni, perID: map[string]*sezione{}, contenuto: container.NewStack(), pos: -1}
	for _, s := range sezioni {
		n.perID[s.id] = s
	}
	n.indietro = pulsanteLieve("‹", n.torna)
	n.avanti = pulsanteLieve("›", n.prosegui)
	n.indietro.Disable()
	n.avanti.Disable()
	n.percorso = container.NewHBox()
	return n
}

// barra: indietro, avanti, il percorso e «Vai a…»
func (n *navigatore) barra() fyne.CanvasObject {
	vaiA := pulsanteLieve(T("nav_vai_a")+"  Ctrl+K", apriVaiA)
	return container.NewVBox(container.NewBorder(nil, nil, container.NewHBox(n.indietro, n.avanti), vaiA,
		container.NewHScroll(n.percorso)), widget.NewSeparator())
}

// pagina della sezione, creata la prima volta (le sue schede si registrano)
func (n *navigatore) pagina(s *sezione) fyne.CanvasObject {
	if s.pagina == nil {
		n.costruendo = s
		s.pagina = s.crea()
		n.costruendo = nil
	}
	return s.pagina
}

// registraSchede: schede() chiama qui; la prima della pagina è quella del
// percorso.
func (n *navigatore) registraSchede(t *container.AppTabs) {
	s := n.costruendo
	if s == nil || s.schede != nil {
		return
	}
	s.schede = t
	prima := t.OnSelected
	t.OnSelected = func(i *container.TabItem) {
		if prima != nil {
			prima(i)
		}
		if n.attiva == s && !n.fermo {
			// cambiare scheda chiude i dettagli
			s.pila = nil
			n.mostra()
			n.registra()
		} else {
			n.aggiornaPercorso()
		}
	}
}

// Vai: la sezione com'era (con la sua scheda e i suoi dettagli).
func (n *navigatore) Vai(id string) {
	s := n.perID[id]
	if s == nil {
		return
	}
	if s == n.attiva {
		return
	}
	n.attiva = s
	n.pagina(s)
	n.mostra()
	n.registra()
}

// VaiRadice: la sezione senza dettagli.
func (n *navigatore) VaiRadice(id string) {
	n.Vai(id)
	if n.attiva != nil && n.attiva.id == id && len(n.attiva.pila) > 0 {
		n.attiva.pila = nil
		n.mostra()
		n.registra()
	}
}

// Scheda: la sezione su una scheda.
func (n *navigatore) Scheda(id string, i int) {
	n.VaiRadice(id)
	if s := n.perID[id]; s != nil && s.schede != nil && i >= 0 && i < len(s.schede.Items) && s.schede.SelectedIndex() != i {
		s.schede.SelectIndex(i)
	}
}

// Apri un dettaglio nella sezione attiva.
func (n *navigatore) Apri(titolo string, corpo fyne.CanvasObject) {
	if n.attiva == nil {
		return
	}
	n.attiva.pila = append(n.attiva.pila, &dettaglio{titolo, corpo})
	n.mostra()
	n.registra()
}

// ApriIn: un dettaglio in un'altra sezione (sopra la sua radice).
func (n *navigatore) ApriIn(id, titolo string, corpo fyne.CanvasObject) {
	n.VaiRadice(id)
	n.Apri(titolo, corpo)
}

// Chiudi l'ultimo dettaglio (Esc, o il pulsante di una vista).
func (n *navigatore) Chiudi() {
	if n.attiva == nil || len(n.attiva.pila) == 0 {
		return
	}
	n.attiva.pila = n.attiva.pila[:len(n.attiva.pila)-1]
	n.mostra()
	n.registra()
}

// Sostituisci il dettaglio in cima (dopo un salvataggio che ne cambia il titolo).
func (n *navigatore) Sostituisci(titolo string, corpo fyne.CanvasObject) {
	if n.attiva == nil || len(n.attiva.pila) == 0 {
		n.Apri(titolo, corpo)
		return
	}
	// lo stesso dettaglio (la cronologia lo ritrova aggiornato)
	d := n.attiva.pila[len(n.attiva.pila)-1]
	d.titolo, d.corpo = titolo, corpo
	n.mostra()
}

func (n *navigatore) mostra() {
	s := n.attiva
	if s == nil {
		return
	}
	var o fyne.CanvasObject = s.pagina
	if k := len(s.pila); k > 0 {
		o = s.pila[k-1].corpo
	}
	if len(n.contenuto.Objects) != 1 || n.contenuto.Objects[0] != o {
		n.contenuto.Objects = []fyne.CanvasObject{o}
		n.contenuto.Refresh()
	}
	if n.dopoCambio != nil {
		n.dopoCambio(s)
	}
	n.aggiornaPercorso()
}

// --- cronologia ------------------------------------------------------------------

func (n *navigatore) qui() luogo {
	s := n.attiva
	l := luogo{sezione: s.id, scheda: -1, dettagli: append([]*dettaglio(nil), s.pila...)}
	if s.schede != nil {
		l.scheda = s.schede.SelectedIndex()
	}
	return l
}

func uguali(a, b luogo) bool {
	if a.sezione != b.sezione || a.scheda != b.scheda || len(a.dettagli) != len(b.dettagli) {
		return false
	}
	for i := range a.dettagli {
		if a.dettagli[i] != b.dettagli[i] {
			return false
		}
	}
	return true
}

func (n *navigatore) registra() {
	if n.fermo || n.attiva == nil {
		return
	}
	l := n.qui()
	if n.pos >= 0 && uguali(n.storia[n.pos], l) {
		return
	}
	n.storia = append(n.storia[:n.pos+1], l)
	if len(n.storia) > maxStoria {
		n.storia = n.storia[len(n.storia)-maxStoria:]
	}
	n.pos = len(n.storia) - 1
	n.aggiornaFrecce()
}

func (n *navigatore) torna() {
	if n.pos > 0 {
		n.pos--
		n.ripristina(n.storia[n.pos])
	}
}

func (n *navigatore) prosegui() {
	if n.pos < len(n.storia)-1 {
		n.pos++
		n.ripristina(n.storia[n.pos])
	}
}

func (n *navigatore) ripristina(l luogo) {
	s := n.perID[l.sezione]
	if s == nil {
		return
	}
	n.fermo = true
	n.attiva = s
	n.pagina(s)
	s.pila = append([]*dettaglio(nil), l.dettagli...)
	if s.schede != nil && l.scheda >= 0 && l.scheda < len(s.schede.Items) && s.schede.SelectedIndex() != l.scheda {
		s.schede.SelectIndex(l.scheda)
	}
	n.mostra()
	n.fermo = false
	n.aggiornaFrecce()
}

func (n *navigatore) aggiornaFrecce() {
	abilita(n.indietro, n.pos > 0)
	abilita(n.avanti, n.pos >= 0 && n.pos < len(n.storia)-1)
}

// --- percorso -----------------------------------------------------------------------

func (n *navigatore) aggiornaPercorso() {
	s := n.attiva
	if s == nil {
		return
	}
	var pezzi []fyne.CanvasObject
	sep := func() { pezzi = append(pezzi, testo("›", cTestoDim, 12)) }
	pezzo := func(t string, f func()) {
		b := pulsanteLieve(accorcia(t, 40), f)
		pezzi = append(pezzi, b)
	}
	ultimo := func(t string) {
		x := testo(accorcia(t, 64), cAccento, 12)
		x.TextStyle.Bold = true
		pezzi = append(pezzi, container.NewPadded(x))
	}
	// gruppo: la prima sezione del gruppo
	g := s.gruppo
	pezzo(T(g), func() {
		for _, x := range n.sezioni {
			if x.gruppo == g {
				n.VaiRadice(x.id)
				return
			}
		}
	})
	sep()
	scheda := ""
	if s.schede != nil && s.schede.Selected() != nil {
		scheda = s.schede.Selected().Text
	}
	if scheda == "" && len(s.pila) == 0 {
		ultimo(T(s.chiave))
	} else {
		pezzo(T(s.chiave), func() { n.VaiRadice(s.id) })
		if scheda != "" {
			sep()
			if len(s.pila) == 0 {
				ultimo(scheda)
			} else {
				pezzo(scheda, func() { n.VaiRadice(s.id) })
			}
		}
		for i, d := range s.pila {
			sep()
			if i == len(s.pila)-1 {
				ultimo(d.titolo)
			} else {
				k := i + 1
				pezzo(d.titolo, func() {
					s.pila = s.pila[:k]
					n.mostra()
					n.registra()
				})
			}
		}
	}
	n.percorso.Objects = pezzi
	n.percorso.Refresh()
}

// --- tasti --------------------------------------------------------------------------------

func (n *navigatore) tasti(c fyne.Canvas) {
	c.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyLeft, Modifier: fyne.KeyModifierAlt}, func(fyne.Shortcut) { n.torna() })
	c.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyRight, Modifier: fyne.KeyModifierAlt}, func(fyne.Shortcut) { n.prosegui() })
	c.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyBackspace, Modifier: fyne.KeyModifierAlt}, func(fyne.Shortcut) { n.torna() })
	c.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyK, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) { apriVaiA() })
	prima := c.OnTypedKey()
	c.SetOnTypedKey(func(k *fyne.KeyEvent) {
		// Esc chiude il dettaglio (se nessun campo ha il fuoco)
		if k.Name == fyne.KeyEscape && n.attiva != nil && len(n.attiva.pila) > 0 {
			n.Chiudi()
			return
		}
		if prima != nil {
			prima(k)
		}
	})
}

// vistaDettaglio: il corpo di un dettaglio con «Indietro» e le azioni in alto.
func vistaDettaglio(azioni []fyne.CanvasObject, corpo fyne.CanvasObject) fyne.CanvasObject {
	indietro := pulsanteLieve("‹ "+T("nav_indietro"), func() { nav.Chiudi() })
	riga := container.NewHBox(append([]fyne.CanvasObject{indietro, layout.NewSpacer()}, azioni...)...)
	return container.NewBorder(riga, nil, nil, nil, corpo)
}

// accorcia un testo lungo per il percorso
func accorcia(t string, n int) string {
	r := []rune(t)
	if len(r) <= n {
		return t
	}
	return string(r[:n-1]) + "…"
}
