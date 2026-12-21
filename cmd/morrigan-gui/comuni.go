// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Componenti comuni delle pagine: titoletti, testi colorati che vanno a
// capo, colori per gravità, pulsanti, righe a colonne fisse.

package main

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// titoletto: le etichette dei campi e delle colonne, piccole e spente.
func titoletto(t string) *canvas.Text {
	c := canvas.NewText(t, cTestoDim)
	c.TextSize = 11
	return c
}

// testo: una riga colorata (non va a capo).
func testo(t string, c color.Color, dim float32) *canvas.Text {
	x := canvas.NewText(t, c)
	if dim > 0 {
		x.TextSize = dim
	}
	return x
}

// paragrafo: testo che va a capo, con un colore del tema.
func paragrafo(t string, colore fyne.ThemeColorName) *widget.RichText {
	r := widget.NewRichText(&widget.TextSegment{Text: t, Style: widget.RichTextStyle{ColorName: colore, Inline: false}})
	r.Wrapping = fyne.TextWrapWord
	if t == "" {
		r.Hide()
	}
	return r
}

// testoMono: testo a spaziatura fissa (uscite di comandi, percorsi) che va a
// capo dove serve, senza allargare la pagina.
func testoMono(t string) *widget.RichText {
	r := widget.NewRichText(&widget.TextSegment{Text: t,
		Style: widget.RichTextStyle{TextStyle: fyne.TextStyle{Monospace: true}, ColorName: theme.ColorNamePlaceHolder}})
	r.Wrapping = fyne.TextWrapBreak
	return r
}

// imposta il testo di un paragrafo (senza ricrearlo)
func impostaParagrafo(r *widget.RichText, t string, colore fyne.ThemeColorName) {
	// vuoto: non occupa spazio
	if t == "" {
		r.Hide()
	} else {
		r.Show()
	}
	if len(r.Segments) == 1 {
		if s, ok := r.Segments[0].(*widget.TextSegment); ok && s.Text == t && s.Style.ColorName == colore {
			return
		}
	}
	r.Segments = []widget.RichTextSegment{&widget.TextSegment{Text: t, Style: widget.RichTextStyle{ColorName: colore}}}
	r.Refresh()
}

// colori per gravità dei risultati (critical, warning, info, ok)
func coloreGravita(g string) color.NRGBA {
	switch g {
	case "critical":
		return cCritico
	case "warning":
		return cAttenzion
	case "ok":
		return cOK
	}
	return cTestoDim
}

func nomeColoreGravita(g string) fyne.ThemeColorName {
	switch g {
	case "critical":
		return theme.ColorNameError
	case "warning":
		return theme.ColorNameWarning
	case "ok":
		return theme.ColorNameSuccess
	}
	return theme.ColorNamePlaceHolder
}

// colori per gravità dei CVE (critical, high, medium, low)
func coloreCVE(g string) color.NRGBA {
	switch g {
	case "critical":
		return cCritico
	case "high":
		return cAttenzion
	case "medium":
		return cAccento
	}
	return cTestoDim
}

func nomeColoreCVE(g string) fyne.ThemeColorName {
	switch g {
	case "critical":
		return theme.ColorNameError
	case "high":
		return theme.ColorNameWarning
	case "medium":
		return theme.ColorNamePrimary
	}
	return theme.ColorNamePlaceHolder
}

// pulsante principale (accento) e secondario
func pulsante(t string, f func()) *widget.Button {
	b := widget.NewButton(t, f)
	b.Importance = widget.HighImportance
	return b
}

func pulsanteLieve(t string, f func()) *widget.Button {
	b := widget.NewButton(t, f)
	b.Importance = widget.LowImportance
	return b
}

// abilita: attiva o spegne un pulsante solo se cambia (niente ridisegni inutili)
func abilita(b *widget.Button, si bool) {
	if si && b.Disabled() {
		b.Enable()
	} else if !si && !b.Disabled() {
		b.Disable()
	}
}

// campo: etichetta piccola sopra un controllo.
func campo(etichetta string, o fyne.CanvasObject) fyne.CanvasObject {
	return container.NewVBox(titoletto(etichetta), o)
}

// colonne: un layout a righe con colonne di larghezza fissa; quella a
// larghezza 0 prende lo spazio che resta.
type colonne struct{ larghezze []float32 }

func (c *colonne) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	fisso := float32(0)
	elastiche := 0
	for _, l := range c.larghezze {
		fisso += l
		if l == 0 {
			elastiche++
		}
	}
	pad := theme.Padding()
	spazi := pad * float32(len(c.larghezze)-1)
	// finestra stretta: le colonne fisse si restringono insieme (il testo
	// delle celle si tronca con i puntini), le elastiche tengono 40
	scala := float32(1)
	if minimo := fisso + spazi + 40*float32(elastiche); dim.Width < minimo && fisso > 0 {
		scala = (dim.Width - spazi - 40*float32(elastiche)) / fisso
		if scala < 0.3 {
			scala = 0.3
		}
	}
	resto := dim.Width - fisso*scala - spazi
	if elastiche > 1 {
		resto /= float32(elastiche)
	}
	if resto < 40 {
		resto = 40
	}
	x := float32(0)
	for i, ob := range o {
		if i >= len(c.larghezze) {
			ob.Hide()
			continue
		}
		l := c.larghezze[i] * scala
		if c.larghezze[i] == 0 {
			l = resto
		}
		h := ob.MinSize().Height
		ob.Move(fyne.NewPos(x, (dim.Height-h)/2))
		ob.Resize(fyne.NewSize(l, h))
		x += l + pad
	}
}

// la larghezza minima resta piccola: la riga si stringe con la finestra
func (c *colonne) MinSize(o []fyne.CanvasObject) fyne.Size {
	h := float32(0)
	w := float32(0)
	for i, ob := range o {
		if m := ob.MinSize(); m.Height > h {
			h = m.Height
		}
		if i < len(c.larghezze) {
			w += c.larghezze[i] + theme.Padding()
		}
	}
	if w+40 > colonneMin {
		return fyne.NewSize(colonneMin, h)
	}
	return fyne.NewSize(w+40, h)
}

// sotto questa larghezza una riga a colonne si stringe invece di allargare
const colonneMin = 300

func riga(larghezze []float32, o ...fyne.CanvasObject) *fyne.Container {
	return container.New(&colonne{larghezze}, o...)
}

// intestazione: la riga dei titoli di una tabella.
func intestazione(larghezze []float32, titoli ...string) fyne.CanvasObject {
	// titoli che si troncano con i puntini: con la riga stretta non si
	// sovrappongono
	o := make([]fyne.CanvasObject, len(titoli))
	for i, t := range titoli {
		o[i] = cellaPiccola(t, widget.LowImportance)
	}
	return container.NewVBox(riga(larghezze, o...), widget.NewSeparator())
}

// vuoto: un messaggio centrato quando non c'è niente da mostrare.
func vuoto(t string) fyne.CanvasObject {
	l := widget.NewLabel(t)
	l.Wrapping = fyne.TextWrapWord
	l.Importance = widget.LowImportance
	return container.NewVBox(layout.NewSpacer(), l, layout.NewSpacer())
}

// sfondo: un rettangolo colorato dietro a un oggetto.
func sfondo(c color.Color, o fyne.CanvasObject) fyne.CanvasObject {
	r := canvas.NewRectangle(c)
	return container.NewStack(r, container.NewPadded(o))
}

// cella: una cella di tabella che si tronca con i puntini; il colore
// dall'importanza (Low spento, High ciano, Danger magenta, Warning ambra,
// Success verde).
func cella(t string, imp widget.Importance) *widget.Label {
	l := widget.NewLabel(t)
	l.Truncation = fyne.TextTruncateEllipsis
	l.Importance = imp
	return l
}

// cellaPiccola: come cella, nel corpo delle didascalie.
func cellaPiccola(t string, imp widget.Importance) *widget.Label {
	l := cella(t, imp)
	l.SizeName = theme.SizeNameCaptionText
	return l
}

// impostaCella cambia testo e colore solo se servono.
func impostaCella(l *widget.Label, t string, imp widget.Importance) {
	if l.Text == t && l.Importance == imp {
		return
	}
	l.Importance = imp
	if l.Text != t {
		l.SetText(t)
	} else {
		l.Refresh()
	}
}

func impGravita(g string) widget.Importance {
	switch g {
	case "critical":
		return widget.DangerImportance
	case "warning":
		return widget.WarningImportance
	case "ok":
		return widget.SuccessImportance
	}
	return widget.LowImportance
}

func impCVE(g string) widget.Importance {
	switch g {
	case "critical":
		return widget.DangerImportance
	case "high":
		return widget.WarningImportance
	case "medium":
		return widget.HighImportance
	}
	return widget.LowImportance
}
