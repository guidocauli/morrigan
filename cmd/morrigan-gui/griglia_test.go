// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package main

import (
	"image"
	"image/color"
	"math"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/test"
)

func TestGriglia(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	a.Settings().SetTheme(temaNext{scala: 1})
	if risorsaFont.PixelFont(11) != nil {
		t.Error("a scala 1 il testo resta quello normale")
	}
	a.Settings().SetTheme(temaNext{scala: 1.5})
	for c := 8; c <= 20; c++ {
		if risorsaFont.PixelFont(c) == nil {
			t.Errorf("manca la cella da %d pixel", c)
		}
	}
	if risorsaFont.PixelFont(40) != nil {
		t.Error("cella 40: non c'è")
	}
	for _, s := range []float32{1.25, 1.5, 1.75, 2, 2.1} {
		for _, n := range []float32{11, 13, 15, 20} {
			c := corpoIntero(n, s)
			cella := cellaEm * float64(c*s)
			if d := math.Abs(cella - math.Round(cella)); d > 0.03 {
				t.Errorf("corpo %v a %v: cella %v", n, s, cella)
			}
			if math.Abs(float64(c/n-1)) > 0.08 {
				t.Errorf("corpo %v a %v: %v, troppo diverso", n, s, c)
			}
		}
	}
	if corpoIntero(13, 1) != 13 {
		t.Error("a scala 1 i corpi non cambiano")
	}
}

// Il testo si disegna comunque, anche con caratteri che la griglia non ha.
func TestTestoDisegnato(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	a.Settings().SetTheme(temaNext{scala: 1.5})
	for _, s := range []string{"minimum www", "è\tà", "漢字 e testo", "a\r\nb", "→ ✓", ""} {
		x := canvas.NewText(s, color.White)
		w := test.NewWindow(x)
		w.Resize(fyne.NewSize(200, 60))
		img := w.Canvas().Capture()
		if s != "" && uniforme(img) {
			t.Errorf("%q: niente sullo schermo", s)
		}
		w.Close()
	}
}

func uniforme(i image.Image) bool {
	b := i.Bounds()
	p := i.At(b.Min.X, b.Min.Y)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if i.At(x, y) != p {
				return false
			}
		}
	}
	return true
}
