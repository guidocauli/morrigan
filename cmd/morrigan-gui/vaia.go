// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// «Vai a…» (Ctrl+K): una casella che cerca fra sezioni, schede, incarichi,
// rilievi dell'incarico mostrato, scan recenti e linee di base, e ci porta.
// Frecce per scegliere, Invio per andare, Esc per chiudere.

package main

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/engage"
)

// meta: una destinazione di «Vai a…»
type meta struct {
	tipo   string // la categoria, mostrata a sinistra
	testo  string
	cerca  string // in minuscolo, per la ricerca
	azione func()
}

// le destinazioni, calcolate all'apertura
func mete() []meta {
	var l []meta
	add := func(tipo, testo string, f func()) {
		l = append(l, meta{tipo, testo, strings.ToLower(tipo + " " + testo), f})
	}
	for _, s := range nav.sezioni {
		s := s
		add(T("nav_sezione"), T(s.gruppo)+" › "+T(s.chiave), func() { nav.VaiRadice(s.id) })
		if s.schede != nil {
			for i, it := range s.schede.Items {
				i := i
				add(T("nav_scheda"), T(s.chiave)+" › "+it.Text, func() { nav.Scheda(s.id, i) })
			}
		}
	}
	for _, e := range st.Incarichi {
		e := e
		add(T("eng_incarico"), e.Name+" ("+e.ID+")", func() { mostraIncarico(e.ID) })
	}
	// i rilievi dell'incarico scelto (o attivo)
	id := st.IncaricoScelto
	if id == "" {
		id = st.IncaricoAttivo
	}
	if id != "" {
		if fs, err := engage.Findings(id); err == nil {
			for i, f := range fs {
				if i >= 500 {
					break
				}
				f := f
				add(T("eng_tab_rilievi"), f.ID+" · "+f.Title+" · "+f.Asset, func() { apriRilievo(id, f.ID) })
			}
		}
	}
	for i, s := range st.Storico {
		if i >= 150 {
			break
		}
		s := s
		add(T("nav_scan"), audit.KindName(s.Kind)+" · "+s.Target+" · "+quando(s.Started), func() { st.apri(s.ID) })
	}
	for _, b := range blue.Baselines() {
		b := b
		add(T("blue_tab_basi"), audit.KindName(b.Kind)+" · "+b.Target, func() { nav.ApriIn("defense", T("blue_deviazioni")+" · "+b.Target, corpoDeviazioni(b)) })
	}
	return l
}

// filtra: tutte le parole cercate, in qualunque ordine
func filtra(l []meta, q string) []meta {
	parole := strings.Fields(strings.ToLower(q))
	if len(parole) == 0 {
		return l
	}
	var out []meta
	for _, m := range l {
		ok := true
		for _, p := range parole {
			if !strings.Contains(m.cerca, p) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, m)
		}
	}
	return out
}

// casellaVaiA: le frecce muovono la scelta nell'elenco
type casellaVaiA struct {
	widget.Entry
	su, giu, esc func()
}

func (c *casellaVaiA) TypedKey(k *fyne.KeyEvent) {
	switch k.Name {
	case fyne.KeyUp:
		c.su()
	case fyne.KeyDown:
		c.giu()
	case fyne.KeyEscape:
		c.esc()
	default:
		c.Entry.TypedKey(k)
	}
}

var vaiAAperto bool

func apriVaiA() {
	if vaiAAperto || st == nil || st.win == nil {
		return
	}
	vaiAAperto = true
	tutte := mete()
	vista := tutte
	scelta := 0
	var pop *widget.PopUp
	chiudi := func() {
		vaiAAperto = false
		pop.Hide()
	}
	elenco := widget.NewList(func() int { return len(vista) },
		func() fyne.CanvasObject {
			return container.NewBorder(nil, nil, container.New(&larghezzaFissa{130}, testo("", cTestoDim, 11)), nil, testo("", cTesto, 12))
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i >= len(vista) {
				return
			}
			c := o.(*fyne.Container)
			tipo := c.Objects[1].(*fyne.Container).Objects[0].(*canvas.Text)
			t := c.Objects[0].(*canvas.Text)
			tipo.Text, t.Text = vista[i].tipo, vista[i].testo
			// la riga scelta con le frecce
			t.Color, t.TextStyle.Bold = cTesto, false
			if i == scelta {
				t.Color, t.TextStyle.Bold = cAccento, true
			}
			tipo.Refresh()
			t.Refresh()
		})
	vai := func(i int) {
		if i < 0 || i >= len(vista) {
			return
		}
		f := vista[i].azione
		chiudi()
		f()
	}
	elenco.OnSelected = func(i widget.ListItemID) { vai(i) }
	casella := &casellaVaiA{}
	casella.ExtendBaseWidget(casella)
	casella.SetPlaceHolder(T("nav_vai_a_ph"))
	seleziona := func(i int) {
		if len(vista) == 0 {
			return
		}
		scelta = (i + len(vista)) % len(vista)
		elenco.ScrollTo(scelta)
		elenco.Refresh()
	}
	casella.su = func() { seleziona(scelta - 1) }
	casella.giu = func() { seleziona(scelta + 1) }
	casella.esc = chiudi
	casella.OnChanged = func(q string) {
		vista = filtra(tutte, q)
		scelta = 0
		elenco.UnselectAll()
		elenco.ScrollToTop()
		elenco.Refresh()
	}
	casella.OnSubmitted = func(string) { vai(scelta) }
	elenco.HideSeparators = true
	corpo := container.NewBorder(casella, testo(T("nav_vai_a_aiuto"), cTestoDim, 10), nil, nil, elenco)
	pop = widget.NewModalPopUp(container.NewPadded(corpo), st.win.Canvas())
	dim := st.win.Canvas().Size()
	pop.Resize(fyne.NewSize(min(760, dim.Width-80), min(520, dim.Height-120)))
	pop.Show()
	st.win.Canvas().Focus(casella)
}
