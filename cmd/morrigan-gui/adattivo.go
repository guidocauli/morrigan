// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Layout che si adattano alla larghezza della finestra (Core:WM e gli altri
// window manager tiling la stringono quanto vogliono): nessuna riga di
// pulsanti, campi o tessere chiede più della larghezza del suo elemento più
// largo; quando non c'è posto gli elementi vanno a capo. La larghezza vera si
// conosce solo dopo il primo Layout: l'altezza minima si ricalcola allora e
// Fyne riallinea i contenitori al giro successivo (come per il testo a capo).

package main

import (
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
)

func visibili(o []fyne.CanvasObject) []fyne.CanvasObject {
	v := make([]fyne.CanvasObject, 0, len(o))
	for _, x := range o {
		if x.Visible() {
			v = append(v, x)
		}
	}
	return v
}

// --- a capo: in fila con la loro larghezza minima, a capo quando serve ------

type aCapoLayout struct{ larg float32 }

// fino a questa larghezza una fila non va mai a capo
const aCapoMax = 380

// righe: gli elementi divisi in righe per la larghezza w
func (l *aCapoLayout) righe(o []fyne.CanvasObject, w float32) [][]fyne.CanvasObject {
	pad := theme.Padding()
	var r [][]fyne.CanvasObject
	var cur []fyne.CanvasObject
	x := float32(0)
	for _, ob := range visibili(o) {
		mw := ob.MinSize().Width
		if len(cur) > 0 && x+pad+mw > w {
			r = append(r, cur)
			cur, x = nil, 0
		}
		if len(cur) > 0 {
			x += pad
		}
		cur = append(cur, ob)
		x += mw
	}
	if len(cur) > 0 {
		r = append(r, cur)
	}
	return r
}

func (l *aCapoLayout) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	l.larg = dim.Width
	pad := theme.Padding()
	y := float32(0)
	for _, riga := range l.righe(o, dim.Width) {
		h := float32(0)
		for _, ob := range riga {
			if m := ob.MinSize().Height; m > h {
				h = m
			}
		}
		x := float32(0)
		for _, ob := range riga {
			m := ob.MinSize()
			w := m.Width
			if w > dim.Width {
				w = dim.Width
			}
			ob.Move(fyne.NewPos(x, y+(h-m.Height)/2))
			ob.Resize(fyne.NewSize(w, m.Height))
			x += w + pad
		}
		y += h + pad
	}
}

func (l *aCapoLayout) MinSize(o []fyne.CanvasObject) fyne.Size {
	pad := theme.Padding()
	w, somma := float32(0), float32(0)
	for _, ob := range visibili(o) {
		mw := ob.MinSize().Width
		if mw > w {
			w = mw
		}
		somma += mw + pad
	}
	// una fila corta resta in fila (anche ai lati di un Border, che danno
	// esattamente la larghezza minima); una lunga chiede al più aCapoMax e
	// va a capo
	if somma-pad <= aCapoMax {
		w = somma - pad
	} else if w < aCapoMax {
		w = aCapoMax
	}
	// prima del primo Layout: tutto su una riga (l'altezza si corregge dopo)
	larg := l.larg
	if larg < w {
		larg = w
	}
	h := float32(0)
	for i, riga := range l.righe(o, larg) {
		rh := float32(0)
		for _, ob := range riga {
			if m := ob.MinSize().Height; m > rh {
				rh = m
			}
		}
		if i > 0 {
			h += pad
		}
		h += rh
	}
	return fyne.NewSize(w, h)
}

// aCapo: una fila di elementi che va a capo (pulsanti, campi, opzioni).
func aCapo(o ...fyne.CanvasObject) *fyne.Container {
	return container.New(&aCapoLayout{}, o...)
}

// --- griglia: colonne uguali, quante ne stanno (al più max) -------------------

type grigliaLayout struct {
	max    int
	colMin float32
	larg   float32
}

func (g *grigliaLayout) colonne(n int, w float32) int {
	pad := theme.Padding()
	c := int((w + pad) / (g.colMin + pad))
	if c > g.max {
		c = g.max
	}
	if c > n {
		c = n
	}
	if c < 1 {
		c = 1
	}
	return c
}

func (g *grigliaLayout) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	g.larg = dim.Width
	v := visibili(o)
	if len(v) == 0 {
		return
	}
	pad := theme.Padding()
	c := g.colonne(len(v), dim.Width)
	cw := (dim.Width - pad*float32(c-1)) / float32(c)
	y := float32(0)
	for i := 0; i < len(v); i += c {
		h := float32(0)
		for j := i; j < i+c && j < len(v); j++ {
			if m := v[j].MinSize().Height; m > h {
				h = m
			}
		}
		for j := i; j < i+c && j < len(v); j++ {
			v[j].Move(fyne.NewPos(float32(j-i)*(cw+pad), y))
			v[j].Resize(fyne.NewSize(cw, h))
		}
		y += h + pad
	}
}

func (g *grigliaLayout) MinSize(o []fyne.CanvasObject) fyne.Size {
	v := visibili(o)
	pad := theme.Padding()
	w := float32(0)
	for _, ob := range v {
		if m := ob.MinSize().Width; m > w {
			w = m
		}
	}
	larg := g.larg
	if larg <= 0 {
		larg = float32(len(v)) * (g.colMin + pad)
	}
	c := g.colonne(len(v), larg)
	h := float32(0)
	for i := 0; i < len(v); i += c {
		rh := float32(0)
		for j := i; j < i+c && j < len(v); j++ {
			if m := v[j].MinSize().Height; m > rh {
				rh = m
			}
		}
		if i > 0 {
			h += pad
		}
		h += rh
	}
	return fyne.NewSize(w, h)
}

// griglia: al più max colonne uguali, larghe almeno colMin; meno colonne (e
// più righe) quando la finestra è stretta. Prende il posto di
// container.NewGridWithColumns.
func griglia(max int, colMin float32, o ...fyne.CanvasObject) *fyne.Container {
	return container.New(&grigliaLayout{max: max, colMin: colMin}, o...)
}

// grigliaColonne: come container.NewGridWithColumns, ma adattiva (colonne
// larghe almeno 160).
func grigliaColonne(n int, o ...fyne.CanvasObject) *fyne.Container {
	return griglia(n, 160, o...)
}

// --- riallineamento dopo un cambio di misura della finestra ---------------------
//
// All'avvio (e quando il window manager tiling cambia la tessera) Fyne
// riceve la misura vera della finestra dopo aver disposto il contenuto a
// un'altra: i testi a capo e le righe adattive tengono le altezze calcolate
// per la larghezza vecchia e le parti si sovrappongono finché un altro
// ridimensionamento non le rifà. Qui, poco dopo ogni cambio di misura (uno
// solo per raffica), si rinfresca tutto il contenuto: un secondo giro di
// disposizione con la larghezza giusta. Niente lavoro a misura ferma.

type riallineaLayout struct {
	ultima fyne.Size
	timer  *time.Timer
}

func (l *riallineaLayout) MinSize(o []fyne.CanvasObject) fyne.Size {
	var m fyne.Size
	for _, x := range o {
		m = m.Max(x.MinSize())
	}
	return m
}

func (l *riallineaLayout) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	for _, x := range o {
		x.Move(fyne.NewPos(0, 0))
		// una tessera più piccola del minimo taglia il bordo, invece di
		// sovrapporre le parti
		x.Resize(dim.Max(x.MinSize()))
	}
	if dim == l.ultima || dim.Width <= 0 {
		return
	}
	l.ultima = dim
	if l.timer != nil {
		l.timer.Stop()
	}
	l.tra(o)
}

func (l *riallineaLayout) tra(o []fyne.CanvasObject) {
	l.timer = time.AfterFunc(150*time.Millisecond, func() {
		fyne.Do(func() {
			// un'altra scala cambia i corpi del testo: le misure nuove vogliono
			// un giro in più
			if len(o) > 0 && seguiScala(o[0]) {
				l.tra(o)
			}
			for _, x := range o {
				x.Refresh()
			}
		})
	})
}

// riallinea: il contenuto della finestra, rinfrescato dopo i cambi di misura
func riallinea(c fyne.CanvasObject) *fyne.Container {
	return container.New(&riallineaLayout{}, c)
}
