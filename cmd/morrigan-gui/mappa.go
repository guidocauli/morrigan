// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Mappa del mondo: paesi colorati per valore (più intenso dove ce n'è di
// più), punti per gli indirizzi con una posizione, zoom con la rotella e i
// pulsanti, trascinamento, nome e valore del paese sotto il puntatore, tocco
// su un punto o un paese per il dettaglio. Proiezione equirettangolare.
// L'immagine si ridisegna solo quando cambiano dimensioni, zoom, centro o
// dati: ferma, la mappa non usa il processore.

package main

import (
	"image"
	"image/color"
	"image/draw"
	"math"
	"sort"
	"strconv"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"
	"golang.org/x/image/vector"

	"github.com/guidocauli/morrigan/internal/geo"
	"github.com/guidocauli/morrigan/internal/i18n"
)

// PuntoMappa: un punto sulla mappa.
type PuntoMappa struct {
	Lat, Lon  float64
	Peso      int         // dimensione (logaritmica)
	Colore    color.NRGBA // colore del punto
	Etichetta string      // per il dettaglio e il passaggio del puntatore
	Dati      any
}

type mappa struct {
	widget.BaseWidget
	mu       sync.Mutex
	valori   map[string]float64 // per paese ISO2
	colScala color.NRGBA        // colore dei paesi con il valore massimo
	punti    []PuntoMappa
	// vista: centro in gradi e zoom (1: il mondo intero in larghezza)
	cLon, cLat, zoom float64
	// ultima immagine e la sua chiave (niente ridisegni inutili)
	img      *image.RGBA
	chiave   string
	versione int
	scala    float32 // pixel per unità di Fyne
	// tessera: paesi e punti già disegnati in un'area che contiene la vista
	// (nello spazio dei pixel del mondo); la vista è un suo ritaglio
	tessera *image.RGBA
	chiaveT string

	raster   *canvas.Raster
	fumetto  *canvas.Text
	fondoFum *canvas.Rectangle
	trascina bool
	acceso   bool          // fumetto mostrato
	posFum   fyne.Position // puntatore all'ultima collocazione del fumetto

	attesa    bool      // fotogramma del trascinamento in programma
	ultimoFot time.Time // ultimo fotogramma del trascinamento

	alTocco     func(paese string, punti []PuntoMappa)
	testoValore func(iso string, v float64) string
}

func nuovaMappa() *mappa {
	m := &mappa{zoom: 1, colScala: cAccento}
	m.raster = canvas.NewRaster(m.disegna)
	m.raster.ScaleMode = canvas.ImageScalePixels
	m.fumetto = canvas.NewText("", cTesto)
	m.fumetto.TextSize = 12
	m.fondoFum = canvas.NewRectangle(alfa(cFondo, 0.85))
	m.fondoFum.StrokeColor = cLinea
	m.fondoFum.StrokeWidth = 1
	// il fumetto resta sempre «visibile» (un oggetto nascosto all'inizio non
	// si ridisegna quando riappare): si spegne togliendo testo e colori
	m.spegniFumetto()
	m.ExtendBaseWidget(m)
	return m
}

// ImpostaDati: valori per paese e punti (sostituiscono i precedenti).
func (m *mappa) ImpostaDati(valori map[string]float64, punti []PuntoMappa) {
	m.mu.Lock()
	m.valori, m.punti = valori, punti
	m.versione++
	m.mu.Unlock()
	m.raster.Refresh()
}

// Vista: centro e zoom.
func (m *mappa) Vista(lon, lat, zoom float64) {
	m.mu.Lock()
	m.cLon, m.cLat, m.zoom = lon, lat, math.Max(1, math.Min(zoom, 40))
	m.limita()
	m.mu.Unlock()
	m.raster.Refresh()
}

// Adatta: la vista che contiene tutti i punti e i paesi con un valore.
func (m *mappa) Adatta() {
	m.mu.Lock()
	minLon, minLat, maxLon, maxLat := 180.0, 90.0, -180.0, -90.0
	estendi := func(lon, lat float64) {
		minLon, maxLon = math.Min(minLon, lon), math.Max(maxLon, lon)
		minLat, maxLat = math.Min(minLat, lat), math.Max(maxLat, lat)
	}
	for _, p := range m.punti {
		estendi(p.Lon, p.Lat)
	}
	for iso := range m.valori {
		if p := geo.Cerca(iso); p != nil && len(m.punti) == 0 {
			estendi(float64(p.Min.Lon), float64(p.Min.Lat))
			estendi(float64(p.Max.Lon), float64(p.Max.Lat))
		}
	}
	m.mu.Unlock()
	if minLon > maxLon {
		m.Vista(0, 15, 1)
		return
	}
	// mai più vicino di un paese medio: un punto solo resta leggibile
	dLon, dLat := math.Max(maxLon-minLon, 30), math.Max(maxLat-minLat, 15)
	z := math.Min(360/(dLon*1.3), 180/(dLat*1.3)*0.5*2)
	m.Vista((minLon+maxLon)/2, (minLat+maxLat)/2, z)
}

// limita: il centro dentro il mondo per lo zoom attuale.
func (m *mappa) limita() {
	mezzo := 180 / m.zoom
	m.cLon = math.Max(-180+mezzo, math.Min(180-mezzo, m.cLon))
	mezzoLat := 90 / m.zoom
	m.cLat = math.Max(-90+mezzoLat, math.Min(90-mezzoLat, m.cLat))
}

// proiezione: gradi → pixel per una larghezza e un'altezza.
func (m *mappa) proietta(w, h int) func(lon, lat float64) (float32, float32) {
	k := float64(w) / 360 * m.zoom
	cx, cy := float64(w)/2, float64(h)/2
	cLon, cLat := m.cLon, m.cLat
	return func(lon, lat float64) (float32, float32) {
		return float32((lon-cLon)*k + cx), float32((cLat-lat)*k + cy)
	}
}

func (m *mappa) inversa(w, h int, x, y float64) (float64, float64) {
	k := float64(w) / 360 * m.zoom
	return (x-float64(w)/2)/k + m.cLon, m.cLat - (y-float64(h)/2)/k
}

var (
	cMare   = esa(0x070b12)
	cTerra  = esa(0x132634)
	cConfin = esa(0x24405a)
)

// colore di un paese con valore v (0..1 dopo il logaritmo)
func mescola(a, b color.NRGBA, t float64) color.NRGBA {
	t = math.Max(0, math.Min(1, t))
	f := func(x, y uint8) uint8 { return uint8(float64(x) + (float64(y)-float64(x))*t) }
	return color.NRGBA{f(a.R, b.R), f(a.G, b.G), f(a.B, b.B), 255}
}

func (m *mappa) disegna(w, h int) image.Image {
	if w <= 0 || h <= 0 {
		return image.NewRGBA(image.Rect(0, 0, 1, 1))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if sz := m.Size(); sz.Width > 0 {
		m.scala = float32(w) / sz.Width
	}
	// l'altezza mostra al massimo il mondo: lo zoom minimo riempie la larghezza
	m.limita()
	ch := strconv.Itoa(w) + "|" + strconv.Itoa(h) + "|" + strconv.FormatFloat(m.cLon, 'f', 4, 64) + "|" +
		strconv.FormatFloat(m.cLat, 'f', 4, 64) + "|" + strconv.FormatFloat(m.zoom, 'f', 4, 64) + "|" + strconv.Itoa(m.versione)
	if ch == m.chiave && m.img != nil {
		return m.img
	}
	// la vista nello spazio dei pixel del mondo (origine: 180°O, 90°N)
	k := float64(w) / 360 * m.zoom
	vx := int(math.Round((m.cLon+180)*k - float64(w)/2))
	vy := int(math.Round((90-m.cLat)*k - float64(h)/2))
	chT := strconv.Itoa(w) + "|" + strconv.Itoa(h) + "|" + strconv.FormatFloat(m.zoom, 'f', 6, 64) + "|" +
		strconv.Itoa(m.versione) + "|" + strconv.FormatFloat(float64(m.scala), 'f', 3, 64)
	vista := image.Rect(vx, vy, vx+w, vy+h)
	if chT != m.chiaveT || m.tessera == nil || !vista.In(m.tessera.Bounds()) {
		// durante il trascinamento la tessera ha mezzo schermo di margine per
		// lato: i passi successivi ritagliano senza ridisegnare i paesi
		mx, my := 0, 0
		if m.trascina {
			mx, my = w/2, h/2
		}
		mW, mH := int(math.Round(360*k)), int(math.Round(180*k))
		r := image.Rect(max(vx-mx, min(0, vx)), max(vy-my, min(0, vy)),
			min(vx+w+mx, max(mW, vx+w)), min(vy+h+my, max(mH, vy+h)))
		m.tessera, m.chiaveT = m.rendi(r, k), chT
	}
	if m.img == nil || m.img.Bounds().Dx() != w || m.img.Bounds().Dy() != h {
		m.img = image.NewRGBA(image.Rect(0, 0, w, h))
	}
	draw.Draw(m.img, m.img.Bounds(), m.tessera, vista.Min, draw.Src)
	m.chiave = ch
	return m.img
}

// rendi: paesi e punti nel rettangolo r dello spazio dei pixel del mondo
// (k pixel per grado); l'immagine ha i limiti di r.
func (m *mappa) rendi(rt image.Rectangle, k float64) *image.RGBA {
	img := image.NewRGBA(rt)
	draw.Draw(img, rt, image.NewUniform(cMare), rt.Min, draw.Src)
	ox, oy := float64(rt.Min.X), float64(rt.Min.Y)
	// coordinate locali all'immagine (0,0 in alto a sinistra)
	p := func(lon, lat float64) (float32, float32) {
		return float32((lon+180)*k - ox), float32((90-lat)*k - oy)
	}
	w, h := rt.Dx(), rt.Dy()
	loc := image.NewRGBA(image.Rect(0, 0, w, h))
	loc.Pix, loc.Stride = img.Pix, img.Stride // stessa memoria, origine in 0,0
	massimo := 0.0
	for _, v := range m.valori {
		massimo = math.Max(massimo, v)
	}
	var r vector.Rasterizer
	for _, pa := range geo.Paesi() {
		x0, y1 := p(float64(pa.Min.Lon), float64(pa.Min.Lat))
		x1, y0 := p(float64(pa.Max.Lon), float64(pa.Max.Lat))
		if x1 < 0 || y1 < 0 || x0 > float32(w) || y0 > float32(h) {
			continue
		}
		bx0, by0 := int(math.Floor(float64(max(x0, 0)))), int(math.Floor(float64(max(y0, 0))))
		bx1, by1 := int(math.Ceil(float64(min(x1, float32(w))))), int(math.Ceil(float64(min(y1, float32(h)))))
		if bx1-bx0 < 1 || by1-by0 < 1 {
			continue
		}
		col := cTerra
		if v, ok := m.valori[pa.ISO]; ok && v > 0 && massimo > 0 {
			col = mescola(esa(0x1a4152), mescola(esa(0x1a4152), m.colScala, 0.55), 0.15+0.85*math.Log1p(v)/math.Log1p(massimo))
		}
		r.Reset(bx1-bx0, by1-by0)
		for _, an := range pa.Anelli {
			for i, q := range an {
				x, y := p(float64(q.Lon), float64(q.Lat))
				if i == 0 {
					r.MoveTo(x-float32(bx0), y-float32(by0))
				} else {
					r.LineTo(x-float32(bx0), y-float32(by0))
				}
			}
			r.ClosePath()
		}
		r.Draw(loc, image.Rect(bx0, by0, bx1, by1), image.NewUniform(col), image.Point{})
		// confini: una linea sottile
		for _, an := range pa.Anelli {
			for i := 1; i < len(an); i++ {
				xa, ya := p(float64(an[i-1].Lon), float64(an[i-1].Lat))
				xb, yb := p(float64(an[i].Lon), float64(an[i].Lat))
				linea(loc, xa, ya, xb, yb, cConfin)
			}
		}
	}
	// punti: prima i più piccoli, i grandi sopra
	ord := make([]int, len(m.punti))
	for i := range ord {
		ord[i] = i
	}
	sort.SliceStable(ord, func(a, b int) bool { return m.punti[ord[a]].Peso < m.punti[ord[b]].Peso })
	for _, i := range ord {
		pt := m.punti[i]
		x, y := p(pt.Lon, pt.Lat)
		rad := m.raggio(pt) * m.scala
		if x < -rad || y < -rad || x > float32(w)+rad || y > float32(h)+rad {
			continue
		}
		cerchio(loc, &r, x, y, rad+1.5*m.scala, color.NRGBA{0, 0, 0, 140})
		cerchio(loc, &r, x, y, rad, color.NRGBA{pt.Colore.R, pt.Colore.G, pt.Colore.B, 210})
	}
	return img
}

func (m *mappa) raggio(p PuntoMappa) float32 {
	return float32(min(3+1.5*math.Log2(float64(max(p.Peso, 1))+1), 12))
}

func cerchio(img *image.RGBA, r *vector.Rasterizer, x, y, rad float32, c color.NRGBA) {
	x0, y0 := int(x-rad-1), int(y-rad-1)
	n := int(2*rad + 3)
	if n <= 0 {
		return
	}
	r.Reset(n, n)
	cx, cy := x-float32(x0), y-float32(y0)
	const passi = 24
	for i := 0; i <= passi; i++ {
		a := float64(i) / passi * 2 * math.Pi
		px, py := cx+rad*float32(math.Cos(a)), cy+rad*float32(math.Sin(a))
		if i == 0 {
			r.MoveTo(px, py)
		} else {
			r.LineTo(px, py)
		}
	}
	r.ClosePath()
	dst := image.Rect(x0, y0, x0+n, y0+n)
	if dst.In(img.Bounds()) {
		r.Draw(img, dst, image.NewUniform(c), image.Point{})
		return
	}
	// sul bordo: si disegna in un'immagine piccola e si copia la parte visibile
	// (il rasterizzatore vuole un rettangolo tutto dentro l'immagine)
	tmp := image.NewRGBA(image.Rect(0, 0, n, n))
	draw.Draw(tmp, tmp.Bounds(), img, dst.Min, draw.Src)
	r.Draw(tmp, tmp.Bounds(), image.NewUniform(c), image.Point{})
	draw.Draw(img, dst, tmp, image.Point{}, draw.Src)
}

// linea: segmento di un pixel (DDA), solo dentro l'immagine.
func linea(img *image.RGBA, x0, y0, x1, y1 float32, c color.NRGBA) {
	dx, dy := x1-x0, y1-y0
	n := int(math.Max(math.Abs(float64(dx)), math.Abs(float64(dy))))
	if n > 4000 {
		return // segmenti che attraversano il bordo della proiezione
	}
	b := img.Bounds()
	for i := 0; i <= n; i++ {
		t := float32(0)
		if n > 0 {
			t = float32(i) / float32(n)
		}
		x, y := int(x0+dx*t), int(y0+dy*t)
		if x >= b.Min.X && y >= b.Min.Y && x < b.Max.X && y < b.Max.Y {
			img.SetRGBA(x, y, color.RGBA{c.R, c.G, c.B, 255})
		}
	}
}

// --- interazione -------------------------------------------------------------------------

func (m *mappa) pixel(pos fyne.Position) (float64, float64, int, int) {
	s := m.scala
	if s <= 0 {
		s = 1
	}
	sz := m.Size()
	return float64(pos.X * s), float64(pos.Y * s), int(sz.Width * s), int(sz.Height * s)
}

// cosaC'è: i punti vicini al puntatore e il paese sotto.
func (m *mappa) sotto(pos fyne.Position) (string, []PuntoMappa) {
	x, y, w, h := m.pixel(pos)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.proietta(w, h)
	var vicini []PuntoMappa
	for _, pt := range m.punti {
		px, py := p(pt.Lon, pt.Lat)
		rad := float64(m.raggio(pt)*m.scala) + 3
		if math.Hypot(float64(px)-x, float64(py)-y) <= rad {
			vicini = append(vicini, pt)
		}
	}
	lon, lat := m.inversa(w, h, x, y)
	return paeseIn(lon, lat), vicini
}

// paeseIn: il paese che contiene il punto (regola pari-dispari).
func paeseIn(lon, lat float64) string {
	for _, pa := range geo.Paesi() {
		if lon < float64(pa.Min.Lon) || lon > float64(pa.Max.Lon) || lat < float64(pa.Min.Lat) || lat > float64(pa.Max.Lat) {
			continue
		}
		dentro := false
		for _, an := range pa.Anelli {
			j := len(an) - 1
			for i := range an {
				xi, yi, xj, yj := float64(an[i].Lon), float64(an[i].Lat), float64(an[j].Lon), float64(an[j].Lat)
				if (yi > lat) != (yj > lat) && lon < (xj-xi)*(lat-yi)/(yj-yi)+xi {
					dentro = !dentro
				}
				j = i
			}
		}
		if dentro && pa.ISO != "--" {
			return pa.ISO
		}
	}
	return ""
}

func (m *mappa) Tapped(e *fyne.PointEvent) {
	if m.alTocco == nil {
		return
	}
	paese, punti := m.sotto(e.Position)
	if paese != "" || len(punti) > 0 {
		m.alTocco(paese, punti)
	}
}

func (m *mappa) Scrolled(e *fyne.ScrollEvent) {
	x, y, w, h := m.pixel(e.Position)
	m.mu.Lock()
	prima := [3]float64{m.cLon, m.cLat, m.zoom}
	lon, lat := m.inversa(w, h, x, y)
	f := 1.25
	if e.Scrolled.DY < 0 {
		f = 1 / f
	}
	m.zoom = math.Max(1, math.Min(40, m.zoom*f))
	// il punto sotto il puntatore resta fermo
	k := float64(w) / 360 * m.zoom
	m.cLon = lon - (x-float64(w)/2)/k
	m.cLat = lat + (y-float64(h)/2)/k
	m.limita()
	cambiata := prima != [3]float64{m.cLon, m.cLat, m.zoom}
	m.mu.Unlock()
	if cambiata { // al limite dello zoom niente ridisegno
		m.spegniFumetto()
		m.raster.Refresh()
	}
}

// fotogrammi del trascinamento: al massimo uno ogni 33 ms (30 al secondo);
// gli spostamenti intermedi si sommano
const passoTrascina = 33 * time.Millisecond

func (m *mappa) Dragged(e *fyne.DragEvent) {
	sz := m.Size()
	m.mu.Lock()
	prima := [2]float64{m.cLon, m.cLat}
	k := float64(sz.Width) / 360 * m.zoom
	m.cLon -= float64(e.Dragged.DX) / k
	m.cLat += float64(e.Dragged.DY) / k
	m.limita()
	cambiata := prima != [2]float64{m.cLon, m.cLat}
	m.mu.Unlock()
	if !m.trascina {
		m.trascina = true
		m.spegniFumetto()
	}
	if !cambiata || m.attesa { // vista ferma (bordo del mondo) o fotogramma già in arrivo
		return
	}
	if d := time.Since(m.ultimoFot); d < passoTrascina {
		m.attesa = true
		time.AfterFunc(passoTrascina-d, func() {
			fyne.Do(func() {
				m.attesa = false
				m.ultimoFot = time.Now()
				m.raster.Refresh()
			})
		})
		return
	}
	m.ultimoFot = time.Now()
	m.raster.Refresh()
}

func (m *mappa) DragEnd() { m.trascina = false }

func (m *mappa) MouseIn(*desktop.MouseEvent) {}

func (m *mappa) MouseMoved(e *desktop.MouseEvent) {
	if m.trascina {
		return
	}
	paese, punti := m.sotto(e.Position)
	t := ""
	switch {
	case len(punti) > 0:
		t = punti[0].Etichetta
		if len(punti) > 1 {
			t += " (+" + strconv.Itoa(len(punti)-1) + ")"
		}
	case paese != "":
		t = geo.Nome(paese, i18n.Activate())
		m.mu.Lock()
		v, ok := m.valori[paese]
		m.mu.Unlock()
		if ok && m.testoValore != nil {
			t += " · " + m.testoValore(paese, v)
		}
	}
	if t == "" {
		m.MouseOut()
		return
	}
	// stesso testo e puntatore vicino all'ultima posizione: il fumetto resta
	// dov'è (ogni spostamento ricompone tutta la finestra)
	if m.acceso && m.fumetto.Text == t {
		d := e.Position.Subtract(m.posFum)
		if d.X*d.X+d.Y*d.Y < 40*40 {
			return
		}
	}
	m.posFum = e.Position
	m.fumetto.Text = t
	ms := m.fumetto.MinSize()
	pos := e.Position.Add(fyne.NewPos(14, 14))
	sz := m.Size()
	if pos.X+ms.Width+12 > sz.Width {
		pos.X = e.Position.X - ms.Width - 18
	}
	if pos.Y+ms.Height+8 > sz.Height {
		pos.Y = e.Position.Y - ms.Height - 14
	}
	pos.X, pos.Y = max(pos.X, 8), max(pos.Y, 6)
	m.fondoFum.Move(pos.Subtract(fyne.NewPos(6, 3)))
	m.fondoFum.Resize(ms.Add(fyne.NewSize(12, 6)))
	m.fumetto.Move(pos)
	m.fumetto.Resize(ms)
	m.fondoFum.FillColor, m.fondoFum.StrokeColor = alfa(cFondo, 0.88), cLinea
	m.fumetto.Color = cTesto
	m.acceso = true
	m.fondoFum.Refresh()
	m.fumetto.Refresh()
}

func (m *mappa) MouseOut() {
	if m.acceso {
		m.spegniFumetto()
	}
}

func (m *mappa) spegniFumetto() {
	m.acceso = false
	m.fumetto.Text = ""
	m.fondoFum.FillColor, m.fondoFum.StrokeColor = color.Transparent, color.Transparent
	m.fondoFum.Refresh()
	m.fumetto.Refresh()
}

func (m *mappa) MinSize() fyne.Size { return fyne.NewSize(400, 220) }

func (m *mappa) CreateRenderer() fyne.WidgetRenderer {
	return &rendMappa{m: m, o: []fyne.CanvasObject{m.raster}}
}

type rendMappa struct {
	m *mappa
	o []fyne.CanvasObject
}

func (r *rendMappa) Layout(s fyne.Size) {
	r.m.raster.Resize(s)
	r.m.raster.Move(fyne.NewPos(0, 0))
}
func (r *rendMappa) MinSize() fyne.Size           { return r.m.MinSize() }
func (r *rendMappa) Refresh()                     { r.m.raster.Refresh() }
func (r *rendMappa) Objects() []fyne.CanvasObject { return r.o }
func (r *rendMappa) Destroy()                     {}

// vistaMappa: la mappa con i pulsanti della vista e la legenda.
func vistaMappa(m *mappa, legenda fyne.CanvasObject) fyne.CanvasObject {
	b := func(t string, f func()) *widget.Button { return pulsanteLieve(t, f) }
	barra := container.NewHBox(
		b(T("mr_mappa_mondo"), func() { m.Vista(0, 15, 1) }),
		b(T("mr_mappa_europa"), func() { m.Vista(12, 52, 6) }),
		b(T("mr_mappa_italia"), func() { m.Vista(12.5, 42, 14) }),
		b(T("mr_mappa_adatta"), m.Adatta),
		b("+", func() { m.mu.Lock(); z, x, y := m.zoom*1.5, m.cLon, m.cLat; m.mu.Unlock(); m.Vista(x, y, z) }),
		b("−", func() { m.mu.Lock(); z, x, y := m.zoom/1.5, m.cLon, m.cLat; m.mu.Unlock(); m.Vista(x, y, z) }),
		layout.NewSpacer())
	if legenda != nil {
		barra.Add(legenda)
	}
	// il fumetto sta sopra la mappa, in un contenitore suo (si ridisegna da sé)
	sopra := container.NewWithoutLayout(m.fondoFum, m.fumetto)
	return container.NewBorder(barra, paragrafo(T("mr_mappa_aiuto"), "placeholder"), nil, nil, container.NewStack(m, sopra))
}

// legendaPunti: un quadratino colorato per voce.
func legendaPunti(voci ...any) fyne.CanvasObject {
	c := container.NewHBox()
	for i := 0; i+1 < len(voci); i += 2 {
		col := voci[i].(color.NRGBA)
		r := canvas.NewCircle(col)
		c.Add(container.NewCenter(container.NewGridWrap(fyne.NewSize(10, 10), r)))
		c.Add(testo(voci[i+1].(string), cTestoDim, 11))
	}
	return c
}
