// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Componenti comuni delle pagine: tessere di sintesi (numero grande e
// nome), classifiche con barre, schede dei risultati, grafici a colonne.

package main

import (
	"image/color"
	"sort"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// tessera: un numero con il suo nome, aggiornabile.
type tessera struct {
	valore *canvas.Text
	nome   *canvas.Text
	box    fyne.CanvasObject
}

func nuovaTessera(nome string) *tessera {
	t := &tessera{valore: testo("—", cAccento, 22), nome: testo(nome, cTestoDim, 11)}
	t.valore.TextStyle.Bold = true
	bordo := canvas.NewRectangle(cSuperf)
	bordo.StrokeColor = cLinea
	bordo.StrokeWidth = 1
	bordo.CornerRadius = 4
	t.box = container.NewStack(bordo, container.NewPadded(container.NewVBox(t.valore, t.nome)))
	return t
}

// Imposta: il valore e il suo colore (accento, attenzione, critico, ok, spento).
func (t *tessera) Imposta(v string, c color.Color) {
	if t.valore.Text != v || t.valore.Color != c {
		t.valore.Text, t.valore.Color = v, c
		t.valore.Refresh()
	}
}

func (t *tessera) Numero(n int, c color.Color) {
	if n == 0 && c != cTestoDim {
		c = cTestoDim
	}
	t.Imposta(strconv.Itoa(n), c)
}

// filaTessere: le tessere affiancate, della stessa larghezza.
func filaTessere(t ...*tessera) fyne.CanvasObject {
	g := container.NewGridWithColumns(len(t))
	for _, x := range t {
		g.Add(x.box)
	}
	return g
}

// voce di una classifica
type voceConto struct {
	Nome string
	N    int
	Imp  widget.Importance
}

// ordinaConti: dal più grande; a parità per nome.
func ordinaConti(m map[string]int) []voceConto {
	l := make([]voceConto, 0, len(m))
	for k, v := range m {
		l = append(l, voceConto{Nome: k, N: v})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].N != l[j].N {
			return l[i].N > l[j].N
		}
		return l[i].Nome < l[j].Nome
	})
	return l
}

// classifica: le prime n voci con la barra proporzionale.
func classifica(titolo string, l []voceConto, n int) fyne.CanvasObject {
	c := container.NewVBox(titoletto(titolo))
	if len(l) == 0 {
		c.Add(paragrafo(T("mr_nessun_dato"), "placeholder"))
		return c
	}
	massimo := l[0].N
	for _, x := range l {
		massimo = max(massimo, x.N)
	}
	altri := 0
	for i, x := range l {
		if i >= n {
			altri += x.N
			continue
		}
		imp := x.Imp
		if imp == 0 {
			imp = widget.MediumImportance
		}
		c.Add(riga([]float32{0, 70, 160}, cella(x.Nome, imp), cella(strconv.Itoa(x.N), widget.LowImportance),
			barraQuota(float64(x.N)/float64(max(massimo, 1)))))
	}
	if altri > 0 {
		c.Add(riga([]float32{0, 70, 160}, cellaPiccola(T("mr_altri", len(l)-n), widget.LowImportance), cellaPiccola(strconv.Itoa(altri), widget.LowImportance), widget.NewLabel("")))
	}
	return c
}

// colonneDue: due blocchi affiancati (classifiche).
func colonneDue(a, b fyne.CanvasObject) fyne.CanvasObject {
	return container.NewGridWithColumns(2, a, b)
}

// scorri: contenuto scorrevole in una scheda.
func scorri(o fyne.CanvasObject) fyne.CanvasObject {
	return container.NewVScroll(container.NewPadded(o))
}

// schede: le schede dei risultati in alto.
func schede(voci ...*container.TabItem) *container.AppTabs {
	t := container.NewAppTabs(voci...)
	t.SetTabLocation(container.TabLocationTop)
	if nav != nil {
		nav.registraSchede(t)
	}
	return t
}
