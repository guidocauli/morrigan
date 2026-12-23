// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Testo nitido alle scale frazionarie (125%, 150%…): prepara una copia
// modificata di due file di Fyne, usata solo durante la compilazione
// (go build -overlay), senza toccare la cache dei moduli.
//
//	O=$(go run ./tools/nitido) && go build -overlay "$O" ./cmd/morrigan-gui
//
// Stampa il percorso del file da dare a -overlay. Senza, Morrigan si compila
// lo stesso, con il testo disegnato da Fyne com'è.
//
//   - font.go: se il carattere del tema ha una versione per la misura fisica
//     della cella (metodo PixelFont), la stringa si disegna con quella, ogni
//     lettera su un pixel intero;
//   - draw.go: il testo si copia sullo schermo alla sua misura esatta; sopra
//     il 149% Fyne lo allungava di un pixel in altezza, sfumandolo.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type modifica struct{ prima, dopo string }

var modifiche = map[string][]modifica{
	"internal/painter/gl/draw.go": {{
		"	size.Height += roundToPixel(paint.TextVectorPad, p.pixScale)  // space below for descenders / underline\n",
		"	size.Height += paint.TextVectorPad / p.pixScale // one pixel, as in the texture\n" +
			"	pos.X, pos.Y = roundToPixel(pos.X, p.pixScale), roundToPixel(pos.Y, p.pixScale)\n",
	}},
	"internal/painter/font.go": {
		{"	advance := float32(0)\n	walkString(f, s, float32ToFixed266(fontSize), style, &advance, scale, func(run shaping.Output, x, y float32) {\n",
			"	if drawOnPixels(&r, dst, s, f, fontSize, scale, style, offset) {\n		return\n	}\n\n" +
				"	advance := float32(0)\n	walkString(f, s, float32ToFixed266(fontSize), style, &advance, scale, func(run shaping.Output, x, y float32) {\n"},
		{"	faces.fixed = len(faces.faces)\n\n	return faces\n}\n",
			"	faces.fixed = len(faces.faces)\n	faces.pixel, _ = theme.(pixelFonts)\n\n	return faces\n}\n" + aggiunte},
		{"	fixed  int // how many of faces were set up with the map, before lookups added any\n",
			"	fixed  int // how many of faces were set up with the map, before lookups added any\n	pixel  pixelFonts\n"},
	},
}

const aggiunte = `
// pixelFonts is a font resource that also has versions drawn on the pixel grid.
type pixelFonts interface {
	// PixelFont returns the font whose cell is that many pixels wide, or nil.
	PixelFont(cell int) fyne.Resource
}

var pixelFaces async.Map[fyne.Resource, *font.Face]

// drawOnPixels draws s with every glyph on a whole pixel, if the theme font has
// a version for this physical size and every rune of s. The layout is the one
// measured with the normal font.
func drawOnPixels(r *render.Renderer, dst draw.Image, s string, f shaping.Fontmap, fontSize, scale float32, style fyne.TextStyle, offset int) bool {
	faces, ok := f.(*dynamicFontMap)
	if !ok || faces.pixel == nil || style.Italic || s == "" {
		return false
	}
	normal := faces.faces[0]
	zero, ok := normal.NominalGlyph('0')
	if !ok {
		return false
	}
	cell := normal.HorizontalAdvance(zero) / float32(normal.Upem()) * fontSize * scale
	res := faces.pixel.PixelFont(int(math.Round(float64(cell))))
	if res == nil {
		return false
	}
	face, ok := pixelFaces.Load(res)
	if !ok {
		face = loadMeasureFont(res)
		pixelFaces.Store(res, face)
	}
	if face == nil {
		return false
	}
	runes := []rune(strings.ReplaceAll(s, "\r", ""))
	glyphs := make([]font.GID, len(runes))
	for i, c := range runes {
		if glyphs[i], ok = face.NominalGlyph(c); !ok || normalMissing(normal, c) {
			return false // another font is needed: draw all of s as usual
		}
	}

	draws := 0
	advance := float32(0)
	pixel := *r
	pixel.PixScale = 1
	pixel.FontSize = float32(face.Upem()) / 64 // 64 units for each pixel
	var out shaping.Output
	base := 0
	walkString(f, s, float32ToFixed266(fontSize), style, &advance, scale, func(run shaping.Output, x, y float32) {
		draws++
		out, base = run, int(math.Ceil(float64(y)))
	})
	if draws != 1 || len(out.Glyphs) != len(runes) {
		return false // tabs or joined glyphs
	}
	line := make([]shaping.Glyph, len(runes))
	x, pen := float32(0), 0
	for i, g := range out.Glyphs {
		x += fixed266ToFloat32(g.Advance) * scale
		next := int(math.Round(float64(x)))
		line[i] = shaping.Glyph{GlyphID: glyphs[i], Advance: fixed.I(next - pen)}
		pen = next
	}
	pixel.DrawShapedRunAt(shaping.Output{Face: face, Glyphs: line}, dst, -offset, base)
	return true
}

func normalMissing(f *font.Face, c rune) bool {
	_, ok := f.NominalGlyph(c)
	return !ok
}
`

func main() {
	if err := prepara(); err != nil {
		fmt.Fprintln(os.Stderr, "nitido:", err)
		os.Exit(1)
	}
}

func prepara() error {
	c := exec.Command("go", "list", "-m", "-f", "{{.Version}}\n{{.Dir}}", "fyne.io/fyne/v2")
	c.Stderr = os.Stderr
	b, err := c.Output()
	if err != nil {
		return err
	}
	versione, dir, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	dir = strings.TrimSpace(dir)
	if dir == "" {
		// modulo non ancora scaricato
		c = exec.Command("go", "mod", "download", "-json", "fyne.io/fyne/v2")
		c.Stderr = os.Stderr
		if b, err = c.Output(); err != nil {
			return err
		}
		var m struct{ Dir string }
		if err = json.Unmarshal(b, &m); err != nil || m.Dir == "" {
			return fmt.Errorf("fyne non trovato: %v", err)
		}
		dir = m.Dir
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dest := filepath.Join(cache, "morrigan", "fyne-"+strings.TrimSpace(versione))
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	sostituiti := map[string]string{}
	for f, mm := range modifiche {
		orig := filepath.Join(dir, filepath.FromSlash(f))
		b, err := os.ReadFile(orig)
		if err != nil {
			return err
		}
		t, err := applica(string(b), mm)
		if err != nil {
			return fmt.Errorf("fyne %s, %s: %w", versione, f, err)
		}
		n := filepath.Join(dest, filepath.Base(f))
		if err := scrivi(n, []byte(t)); err != nil {
			return err
		}
		sostituiti[orig] = n
	}
	j, err := json.MarshalIndent(map[string]any{"Replace": sostituiti}, "", "  ")
	if err != nil {
		return err
	}
	out := filepath.Join(dest, "overlay.json")
	if err := scrivi(out, j); err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

// applica le modifiche: ognuna deve trovarsi una volta sola, così una versione
// di Fyne diversa si nota subito.
func applica(t string, mm []modifica) (string, error) {
	t = strings.ReplaceAll(t, "\r\n", "\n")
	for _, m := range mm {
		if n := strings.Count(t, m.prima); n != 1 {
			return "", fmt.Errorf("punto da modificare trovato %d volte: %.60q", n, m.prima)
		}
		t = strings.Replace(t, m.prima, m.dopo, 1)
	}
	return t, nil
}

// scrivi solo se cambia: la cache di compilazione resta valida.
func scrivi(p string, b []byte) error {
	if v, err := os.ReadFile(p); err == nil && bytes.Equal(v, b) {
		return nil
	}
	return os.WriteFile(p, b, 0o644)
}
