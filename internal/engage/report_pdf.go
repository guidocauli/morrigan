// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Report in PDF (A4), scritto direttamente: niente browser né programmi
// esterni, quindi anche dagli scan programmati e senza interfaccia grafica.
// Caratteri Go (Unicode, incorporati nel file), tabelle che vanno a capo e
// ripetono l'intestazione a ogni pagina, numeri di pagina.

package engage

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-pdf/fpdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goitalic"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
)

const (
	pdfMargine = 18.0 // mm
	pdfRiga    = 4.6  // altezza di una riga di testo a 9 pt
	// righe al massimo in una cella: oltre, il testo si tronca (una cella
	// non può essere più alta di una pagina)
	pdfMaxRighe = 70
)

func rgb(h string) (int, int, int) {
	if len(h) != 6 {
		return 17, 17, 17
	}
	v, _ := strconv.ParseUint(h, 16, 32)
	return int(v >> 16), int(v >> 8 & 0xff), int(v & 0xff)
}

type pdfDoc struct {
	*fpdf.Fpdf
	larg float64 // larghezza utile
}

func (p *pdfDoc) colore(classe string) {
	if c, ok := coloreStampa[classe]; ok {
		p.SetTextColor(rgb(c))
	} else {
		p.SetTextColor(17, 17, 17)
	}
}

// spazio: se non c'è posto per h mm, pagina nuova
func (p *pdfDoc) spazio(h float64) bool {
	_, alto := p.GetPageSize()
	if p.GetY()+h > alto-pdfMargine-6 {
		p.AddPage()
		return true
	}
	return false
}

// righe di una cella a quella larghezza
func (p *pdfDoc) righe(testo string, w float64) []string {
	var out []string
	for _, par := range strings.Split(strings.ReplaceAll(testo, "\r", ""), "\n") {
		if par == "" {
			out = append(out, "")
			continue
		}
		for _, r := range p.SplitText(par, w) {
			out = append(out, r)
		}
	}
	if len(out) > pdfMaxRighe {
		out = append(out[:pdfMaxRighe-1], "…")
	}
	return out
}

func (p *pdfDoc) tabella(pesi []float64, intest []string, righe [][]Cella, mono, chiavi bool) {
	tot := 0.0
	for _, x := range pesi {
		tot += x
	}
	larg := make([]float64, len(pesi))
	for i, x := range pesi {
		larg[i] = x / tot * p.larg
	}
	pad := 1.6
	carattere := func(testa bool, c Cella) {
		switch {
		case testa:
			p.SetFont("go", "B", 8.5)
		case mono:
			p.SetFont("mono", "", 7.5)
		case c.Classe == SevCritical:
			p.SetFont("go", "B", 9)
		default:
			p.SetFont("go", "", 9)
		}
	}
	disegna := func(celle []Cella, testa bool) {
		// l'altezza della riga: la cella con più righe
		testi := make([][]string, len(celle))
		n := 1
		for i, c := range celle {
			if i >= len(larg) {
				break
			}
			carattere(testa, c)
			testi[i] = p.righe(c.Testo, larg[i]-2*pad)
			n = max(n, len(testi[i]))
		}
		rh := pdfRiga
		if mono {
			rh = 3.9
		}
		h := float64(n)*rh + 2*pad
		if p.spazio(h) && !testa && strings.Join(intest, "") != "" {
			// l'intestazione in cima alla pagina nuova
			p.rigaIntest(intest, larg, pad)
		}
		x0, y0 := p.GetX(), p.GetY()
		if testa {
			p.SetFillColor(230, 236, 240)
			p.Rect(x0, y0, p.larg, h, "F")
		}
		x := x0
		for i, c := range celle {
			if i >= len(larg) {
				break
			}
			carattere(testa, c)
			if testa || (chiavi && i == 0) {
				p.colore("dim")
			} else {
				p.colore(c.Classe)
			}
			for j, r := range testi[i] {
				p.Text(x+pad, y0+pad+float64(j)*rh+rh*0.75, r)
			}
			x += larg[i]
		}
		p.SetDrawColor(200, 210, 218)
		p.Line(x0, y0+h, x0+p.larg, y0+h)
		p.SetXY(x0, y0+h)
	}
	if strings.Join(intest, "") != "" {
		celle := make([]Cella, len(intest))
		for i, h := range intest {
			celle[i] = Cella{Testo: h}
		}
		disegna(celle, true)
	}
	for _, r := range righe {
		disegna(r, false)
	}
	p.Ln(3)
}

func (p *pdfDoc) rigaIntest(intest []string, larg []float64, pad float64) {
	p.SetFont("go", "B", 8.5)
	h := pdfRiga + 2*pad
	x0, y0 := p.GetX(), p.GetY()
	p.SetFillColor(230, 236, 240)
	p.Rect(x0, y0, p.larg, h, "F")
	p.colore("dim")
	x := x0
	for i, t := range intest {
		p.Text(x+pad, y0+pad+pdfRiga*0.75, t)
		x += larg[i]
	}
	p.SetXY(x0, y0+h)
}

func (p *pdfDoc) testo(t string, stile string, dim float64, classe string) {
	p.SetFont("go", stile, dim)
	p.colore(classe)
	p.MultiCell(p.larg, dim*0.5, t, "", "L", false)
	p.Ln(1.5)
}

// PDF: il report in PDF.
func (r *Report) PDF() ([]byte, error) {
	f := fpdf.New("P", "mm", "A4", "")
	f.SetMargins(pdfMargine, pdfMargine, pdfMargine)
	f.SetAutoPageBreak(true, pdfMargine+6)
	f.AddUTF8FontFromBytes("go", "", goregular.TTF)
	f.AddUTF8FontFromBytes("go", "B", gobold.TTF)
	f.AddUTF8FontFromBytes("go", "I", goitalic.TTF)
	f.AddUTF8FontFromBytes("mono", "", gomono.TTF)
	f.SetTitle("Morrigan · "+r.Engagement.Name, true)
	f.SetAuthor(r.Operator, true)
	f.SetCreator("Morrigan "+r.Version, true)
	f.AliasNbPages("{nb}")
	nome := r.Engagement.Name
	f.SetFooterFunc(func() {
		f.SetY(-pdfMargine + 4)
		f.SetFont("go", "", 7.5)
		f.SetTextColor(110, 110, 110)
		f.CellFormat(0, 4, "Morrigan · "+nome, "", 0, "L", false, 0, "")
		f.CellFormat(0, 4, fmt.Sprintf("%d / {nb}", f.PageNo()), "", 0, "R", false, 0, "")
	})
	w, _ := f.GetPageSize()
	p := &pdfDoc{Fpdf: f, larg: w - 2*pdfMargine}
	f.AddPage()
	for _, x := range r.Documento() {
		switch x.Tipo {
		case "titolo":
			p.testo(strings.ToUpper("Morrigan · "+x.Classe), "", 9, "dim")
			p.SetTextColor(0, 51, 102)
			p.SetFont("go", "B", 20)
			p.MultiCell(p.larg, 9, x.Testo, "", "L", false)
			p.Ln(4)
		case "sezione":
			p.spazio(22)
			p.Ln(4)
			p.SetFont("go", "B", 12.5)
			p.SetTextColor(0, 51, 102)
			p.MultiCell(p.larg, 6, strings.ToUpper(x.Testo), "", "L", false)
			p.SetDrawColor(170, 187, 200)
			p.Line(pdfMargine, p.GetY()+0.5, pdfMargine+p.larg, p.GetY()+0.5)
			p.Ln(3)
		case "sottosezione":
			p.spazio(16)
			p.Ln(2)
			p.testo(x.Testo, "B", 10.5, x.Classe)
		case "testo":
			st := ""
			if x.Classe == SevCritical {
				st = "B"
			}
			p.testo(x.Testo, st, 9.5, x.Classe)
		case "nota":
			p.testo(x.Testo, "I", 8.5, "dim")
		case "chiavi":
			righe := make([][]Cella, len(x.Chiavi))
			for i, kv := range x.Chiavi {
				righe[i] = []Cella{{kv[0], "dim"}, {kv[1], ""}}
			}
			p.tabella([]float64{1, 3}, nil, righe, false, true)
		case "chip":
			p.SetFont("go", "B", 9.5)
			for _, c := range x.Chip {
				p.colore(c.Classe)
				lw := p.GetStringWidth(c.Testo) + 5
				p.SetDrawColor(rgb(coloreStampa[c.Classe]))
				p.CellFormat(lw, 6, c.Testo, "1", 0, "C", false, 0, "")
				p.SetX(p.GetX() + 2)
			}
			p.Ln(9)
		case "tabella":
			p.tabella(x.Pesi, x.Intest, x.Righe, x.Monospazio, false)
		case "grafico":
			if len(x.Barre) == 0 {
				continue
			}
			p.testo(x.Testo, "I", 8.5, "dim")
			mx := 1
			for _, v := range x.Barre {
				mx = max(mx, v.Valore)
			}
			p.spazio(float64(len(x.Barre))*6 + 4)
			y := p.GetY()
			for i, v := range x.Barre {
				yy := y + float64(i)*6
				p.SetFont("go", "", 9)
				p.colore("")
				p.Text(pdfMargine, yy+3.8, v.Etichetta)
				bw := float64(v.Valore) / float64(mx) * (p.larg - 50)
				p.SetFillColor(rgb(coloreStampa[v.Classe]))
				if bw > 0 {
					p.Rect(pdfMargine+34, yy, bw, 4.6, "F")
				}
				p.Text(pdfMargine+36+bw, yy+3.8, fmt.Sprint(v.Valore))
			}
			p.SetY(y + float64(len(x.Barre))*6 + 3)
		case "salto":
			// il registro su una pagina nuova, se non c'è già molto posto
			p.spazio(90)
		}
	}
	p.Ln(4)
	p.testo("Morrigan "+r.Version+" — Guido Cauli · "+r.Generated.Format("2006-01-02 15:04"), "I", 7.5, "dim")
	var b bytes.Buffer
	if err := f.Output(&b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
