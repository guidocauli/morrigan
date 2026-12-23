// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// CoreHack Mono sulla griglia dei pixel. Sopra il 120% una lettera del font
// normale non è larga un numero intero di pixel e il testo sembra poco
// definito: qui c'è una versione disegnata per ogni larghezza della cella, da
// 8 a 20 pixel reali. La usa Fyne quando è compilato con tools/nitido, che
// mette anche ogni lettera su un pixel intero; il tema sceglie corpi con una
// cella intera, così le lettere sono tutte alla stessa distanza.

package main

import (
	"embed"
	"math"
	"path"
	"strconv"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
)

// i file CHM-<corpo>.ttf vengono da genfont_griglia.py (come in Core:WM)
//
//go:embed risorse/griglia/*.ttf
var fontGriglia embed.FS

const (
	// larghezza della cella di CoreHack Mono, in em
	cellaEm = 0.55
	// sotto questa scala il testo resta quello di sempre
	scalaGriglia = 1.2
)

// carattere: il font del tema e, per cella, le versioni sulla griglia.
type carattere struct {
	fyne.Resource
	leggi sync.Once
	celle map[int]fyne.Resource
}

// PixelFont: il font con la cella larga tanti pixel, nil se non c'è (metodo
// cercato dal Fyne di tools/nitido).
func (c *carattere) PixelFont(cella int) fyne.Resource {
	if scalaTesto() < scalaGriglia {
		return nil
	}
	c.leggi.Do(func() {
		c.celle = map[int]fyne.Resource{}
		voci, _ := fontGriglia.ReadDir("risorse/griglia")
		for _, v := range voci {
			corpo, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(v.Name(), "CHM-"), ".ttf"), 64)
			if err != nil {
				continue
			}
			if b, err := fontGriglia.ReadFile(path.Join("risorse/griglia", v.Name())); err == nil {
				c.celle[int(math.Round(cellaEm*corpo))] = fyne.NewStaticResource(v.Name(), b)
			}
		}
	})
	if r, ok := c.celle[cella]; ok {
		return r
	}
	return nil
}

// scalaTesto: pixel reali per unità logica nel tema attivo.
func scalaTesto() float32 {
	if a := fyne.CurrentApp(); a != nil {
		if t, ok := a.Settings().Theme().(temaNext); ok && t.scala > 0 {
			return t.scala
		}
	}
	return 1
}

// corpoIntero: il corpo più vicino a n con una cella di pixel interi.
func corpoIntero(n, scala float32) float32 {
	if scala < scalaGriglia {
		return n
	}
	cella := math.Round(cellaEm * float64(n*scala))
	// Fyne tiene 1/64 e tronca: un'inezia in più, non in meno
	return float32(math.Ceil(cella/cellaEm/float64(scala)*64)) / 64
}

// seguiScala: rimette il tema se la scala della finestra è cambiata.
func seguiScala(c fyne.CanvasObject) bool {
	a := fyne.CurrentApp()
	if a == nil {
		return false
	}
	t, ok := a.Settings().Theme().(temaNext)
	cv := a.Driver().CanvasForObject(c)
	if !ok || cv == nil {
		return false
	}
	x, _ := cv.PixelCoordinateForPosition(fyne.NewPos(10000, 0))
	s := float32(x) / 10000
	if s <= 0 || s == t.scala {
		return false
	}
	t.scala = s
	a.Settings().SetTheme(t)
	return true
}
