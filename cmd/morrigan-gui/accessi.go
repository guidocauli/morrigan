// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Accessi: accessi e tentativi dai log (fonti nelle impostazioni), i
// rilievi con cosa fare, l'andamento per giorno e per ora, la mappa degli
// indirizzi, gli eventi filtrabili con il dettaglio di un indirizzo.
// I grafici si disegnano una volta per scan: niente animazioni.

package main

import (
	"context"
	"image/color"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/osint"
)

var periodiAccessi = []int{1, 7, 30}

func paginaAccessi() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_accessi_aiuto"), "placeholder")
	fonti := pulsanteLieve(T("mr_acc_fonti"), procAccessi)
	nomiPeriodi := make([]string, len(periodiAccessi))
	for i, g := range periodiAccessi {
		nomiPeriodi[i] = T("mr_acc_ultimi", g)
	}
	periodo := widget.NewSelect(nomiPeriodi, nil)
	periodo.SetSelectedIndex(1)
	var avvia *widget.Button
	avvia = pulsante(T("mr_avvia"), func() {
		g := periodiAccessi[max(0, periodo.SelectedIndex())]
		st.avvia(audit.Options{Kind: audit.KindAccess, Since: time.Now().AddDate(0, 0, -g)})
	})
	descrFonti := paragrafo("", "placeholder")
	comandi := container.NewBorder(nil, nil, nil, container.NewHBox(fonti, container.New(&larghezzaFissa{170}, periodo), avvia), descrFonti)

	sintesi := paragrafo("", "placeholder")
	erroreScan := paragrafo("", "error")
	rilievi := container.NewVBox()
	andamento := container.NewVBox()
	mappa := container.NewVBox()
	fontiBox := container.NewVBox()

	// eventi: lista con filtro
	var tutti, eventi []audit.AccessEvent
	soloOK := widget.NewCheck(T("mr_acc_solo_riusciti"), nil)
	filtro := widget.NewEntry()
	filtro.SetPlaceHolder(T("mr_acc_filtro"))
	filtra := func() {
		f := strings.ToLower(strings.TrimSpace(filtro.Text))
		eventi = eventi[:0]
		for i := len(tutti) - 1; i >= 0; i-- { // i più recenti prima
			ev := tutti[i]
			if soloOK.Checked && !ev.OK {
				continue
			}
			if f != "" && !strings.Contains(strings.ToLower(ev.User+" "+ev.IP+" "+ev.Host+" "+ev.Country+" "+ev.City+" "+ev.Service), f) {
				continue
			}
			eventi = append(eventi, ev)
		}
	}
	larg := []float32{130, 70, 0, 120, 140, 0}
	lista := widget.NewList(func() int { return len(eventi) }, func() fyne.CanvasObject {
		return riga(larg, cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance), cella("", widget.MediumImportance),
			cellaPiccola("", widget.LowImportance), cella("", widget.MediumImportance), cellaPiccola("", widget.LowImportance))
	}, func(i widget.ListItemID, o fyne.CanvasObject) {
		if i >= len(eventi) {
			return
		}
		ev := eventi[i]
		c := o.(*fyne.Container).Objects
		impostaCella(c[0].(*widget.Label), ev.Time.Local().Format("01-02 15:04:05"), widget.LowImportance)
		esito, imp := T("mr_acc_ok"), widget.SuccessImportance
		if !ev.OK {
			esito, imp = T("mr_acc_ko"), widget.DangerImportance
		}
		impostaCella(c[1].(*widget.Label), esito, imp)
		impU := widget.MediumImportance
		if ev.KnownUser != nil && !*ev.KnownUser {
			impU = widget.WarningImportance
		}
		impostaCella(c[2].(*widget.Label), ev.User+"@"+ev.Host, impU)
		impostaCella(c[3].(*widget.Label), ev.Service+" "+ev.Method, widget.LowImportance)
		impostaCella(c[4].(*widget.Label), ev.IP, widget.MediumImportance)
		impostaCella(c[5].(*widget.Label), luogoEvento(ev), widget.LowImportance)
	})
	lista.OnSelected = func(i widget.ListItemID) {
		if i < len(eventi) {
			dettaglioIP(eventi[i])
		}
		lista.UnselectAll()
	}
	soloOK.OnChanged = func(bool) { filtra(); lista.Refresh() }
	filtro.OnChanged = func(string) { filtra(); lista.Refresh() }
	testaEventi := container.NewVBox(container.NewBorder(nil, nil, soloOK, nil, filtro),
		intestazione(larg, T("mr_quando"), T("mr_esito"), T("mr_utente"), T("mr_servizio"), "IP", T("mr_luogo")))

	scorri := func(o fyne.CanvasObject) fyne.CanvasObject { return container.NewVScroll(o) }
	schede := container.NewAppTabs(
		container.NewTabItem(T("mr_scheda_rilievi"), scorri(rilievi)),
		container.NewTabItem(T("mr_scheda_andamento"), scorri(andamento)),
		container.NewTabItem(T("mr_scheda_mappa"), scorri(mappa)),
		container.NewTabItem(T("mr_scheda_eventi"), container.NewBorder(testaEventi, nil, nil, nil, lista)),
		container.NewTabItem(T("mr_acc_fonti"), scorri(fontiBox)),
	)
	vuota := vuoto(T("mr_accessi_vuota"))
	corpo := container.NewStack(schede, vuota)

	aggiornaFonti := func() {
		c, err := osint.LoadAccessConfig(st.dir)
		if err != nil {
			impostaParagrafo(descrFonti, messaggio(err), "error")
			return
		}
		f := c.Sources
		auto := ""
		if len(f) == 0 {
			f, auto = osint.FontiDefault(), " "+T("mr_acc_automatiche")
		}
		var n []string
		for _, x := range f {
			n = append(n, x.ID+" ("+x.Kind+")")
		}
		if len(n) == 0 {
			impostaParagrafo(descrFonti, T("mr_acc_nessuna_fonte"), "warning")
			return
		}
		impostaParagrafo(descrFonti, T("mr_acc_fonti_attuali", strings.Join(n, ", "))+auto, "placeholder")
	}
	ultimo := ""
	aggiorna := func() {
		abilita(avvia, st.Lavoro == nil)
		s := st.Risultati[audit.KindAccess]
		if s == nil {
			impostaParagrafo(sintesi, "", "placeholder")
			impostaParagrafo(erroreScan, "", "error")
			vuota.Show()
			schede.Hide()
			ultimo = ""
			return
		}
		c, a := contaGravi(s)
		n := 0
		if s.Access != nil {
			for _, d := range s.Access.ByDay {
				n += d.OK + d.Failed
			}
		}
		bers := s.Target
		if bers == "all" {
			bers = T("mr_acc_tutte")
		}
		t := T("mr_ultimo", quando(s.Started), bers) + " · " + T("mr_sintesi_accessi", n, c, a)
		if s.Access != nil {
			t += " · " + s.Access.From.Local().Format("2006-01-02") + " → " + s.Access.To.Local().Format("2006-01-02")
		}
		impostaParagrafo(sintesi, t, "placeholder")
		impostaParagrafo(erroreScan, s.Error, "error")
		if s.ID == ultimo {
			return
		}
		ultimo = s.ID
		ac := s.Access
		if ac == nil {
			ac = &audit.Access{}
		}
		rilievi.Objects = costruisciRilievi(s)
		rilievi.Refresh()
		andamento.Objects = costruisciAndamento(ac)
		andamento.Refresh()
		mappa.Objects = costruisciMappa(ac)
		mappa.Refresh()
		fontiBox.Objects = costruisciFonti(ac)
		fontiBox.Refresh()
		tutti = ac.Events
		filtra()
		lista.Refresh()
		vuota.Hide()
		schede.Show()
		schede.SelectIndex(0)
	}
	st.ascolta(tOSINT, aggiornaFonti)
	st.ascolta(tLavoro, aggiorna)
	st.ascolta(tRisultati, aggiorna)
	aggiornaFonti()
	aggiorna()
	testa := container.NewVBox(aiuto, comandi, widget.NewSeparator(), sintesi, erroreScan)
	return container.NewBorder(testa, nil, nil, nil, corpo)
}

func luogoEvento(ev audit.AccessEvent) string {
	switch {
	case ev.City != "":
		return ev.City + ", " + ev.Country
	case ev.Country != "":
		return ev.Country
	}
	return ""
}

// dettaglioIP: rete, ASN e intestatario dell'indirizzo (RIPEstat).
func dettaglioIP(ev audit.AccessEvent) {
	stato := paragrafo(T("mr_acc_dettaglio_in_corso"), "placeholder")
	corpo := container.NewVBox(
		riga([]float32{110, 0}, cellaPiccola("IP", widget.LowImportance), cella(ev.IP, widget.MediumImportance)),
		riga([]float32{110, 0}, cellaPiccola(T("mr_luogo"), widget.LowImportance), cella(luogoEvento(ev), widget.MediumImportance)),
		stato)
	d := dialog.NewCustom(ev.IP, T("mr_chiudi"), corpo, st.win)
	d.Resize(fyne.NewSize(520, 260))
	ctx, annulla := context.WithTimeout(context.Background(), 20*time.Second)
	d.SetOnClosed(annulla)
	d.Show()
	go func() {
		ni, err := osint.DettaglioIP(ctx, ev.IP)
		nelThread(func() {
			if err != nil {
				impostaParagrafo(stato, messaggio(err), "error")
				return
			}
			impostaParagrafo(stato, "", "placeholder")
			if ni.Prefix != "" {
				corpo.Add(riga([]float32{110, 0}, cellaPiccola(T("mr_rete"), widget.LowImportance), cella(ni.Prefix, widget.MediumImportance)))
			}
			if ni.ASN > 0 {
				corpo.Add(riga([]float32{110, 0}, cellaPiccola("ASN", widget.LowImportance), cella(strings.TrimSpace("AS"+strconv.Itoa(ni.ASN)+" "+ni.Holder), widget.MediumImportance)))
			}
			if ni.Prefix == "" && ni.ASN == 0 {
				corpo.Add(paragrafo(T("mr_acc_ip_privato"), "placeholder"))
			}
		})
	}()
}

// --- grafici -------------------------------------------------------------------------

// barre: colonne in pila (riusciti sopra falliti) che riempiono lo spazio.
type barre struct {
	valori [][2]float64 // [riusciti, falliti]
	max    float64
}

func (b *barre) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	n := len(b.valori)
	if n == 0 || b.max <= 0 {
		return
	}
	passo := dim.Width / float32(n)
	larg := passo * 0.7
	for i, v := range b.valori {
		x := float32(i)*passo + (passo-larg)/2
		hKo := float32(v[1]/b.max) * dim.Height
		hOk := float32(v[0]/b.max) * dim.Height
		ko, ok := o[2*i], o[2*i+1]
		ko.Move(fyne.NewPos(x, dim.Height-hKo))
		ko.Resize(fyne.NewSize(larg, hKo))
		ok.Move(fyne.NewPos(x, dim.Height-hKo-hOk))
		ok.Resize(fyne.NewSize(larg, hOk))
	}
}

func (b *barre) MinSize([]fyne.CanvasObject) fyne.Size { return fyne.NewSize(200, 140) }

func grafico(valori [][2]float64, etichette []string, ogni int) fyne.CanvasObject {
	b := &barre{valori: valori}
	var o []fyne.CanvasObject
	for _, v := range valori {
		if s := v[0] + v[1]; s > b.max {
			b.max = s
		}
		o = append(o, canvas.NewRectangle(cCritico), canvas.NewRectangle(cOK))
	}
	area := container.New(b, o...)
	// etichette sotto, una ogni «ogni»
	et := container.NewGridWithColumns(max(1, len(etichette)))
	for i, e := range etichette {
		if ogni > 1 && i%ogni != 0 {
			e = ""
		}
		et.Add(testo(e, cTestoDim, 9))
	}
	massimo := testo(strconv.Itoa(int(b.max)), cTestoDim, 9)
	return container.NewBorder(massimo, et, nil, nil, sfondo(cSuperf, area))
}

func legenda() fyne.CanvasObject {
	q := func(c color.Color, t string) fyne.CanvasObject {
		r := canvas.NewRectangle(c)
		return container.NewHBox(container.NewCenter(container.NewGridWrap(fyne.NewSize(10, 10), r)), testo(t, cTestoDim, 11))
	}
	return container.NewHBox(q(cOK, T("mr_acc_riusciti")), q(cCritico, T("mr_acc_falliti")))
}

func costruisciAndamento(a *audit.Access) []fyne.CanvasObject {
	if len(a.ByDay) == 0 {
		return []fyne.CanvasObject{paragrafo(T("mr_acc_nessun_evento"), "placeholder")}
	}
	var giorni [][2]float64
	var et []string
	for _, d := range a.ByDay {
		giorni = append(giorni, [2]float64{float64(d.OK), float64(d.Failed)})
		et = append(et, d.Day[5:])
	}
	ogni := 1
	if len(et) > 10 {
		ogni = int(math.Ceil(float64(len(et)) / 10))
	}
	var ore [][2]float64
	var etOre []string
	for h := 0; h < 24 && len(a.ByHour) == 24; h++ {
		ore = append(ore, [2]float64{0, float64(a.ByHour[h])})
		etOre = append(etOre, strconv.Itoa(h))
	}
	o := []fyne.CanvasObject{legenda(), titoletto(T("mr_acc_per_giorno")), grafico(giorni, et, ogni)}
	if len(ore) == 24 {
		o = append(o, widget.NewSeparator(), titoletto(T("mr_acc_per_ora")), grafico(ore, etOre, 3))
	}
	return o
}

// mappaLayout: punti su una proiezione equirettangolare (2:1) con la
// griglia ogni 30°.
type mappaLayout struct {
	punti []puntoMappa
	n     int // oggetti della griglia prima dei punti
}

type puntoMappa struct {
	lat, lon float64
	r        float32
}

// quota: una barra orizzontale sottile lunga frac della larghezza.
type quota struct{ frac float32 }

func (q *quota) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	h := float32(6)
	o[0].Move(fyne.NewPos(0, (dim.Height-h)/2))
	o[0].Resize(fyne.NewSize(dim.Width, h))
	o[1].Move(fyne.NewPos(0, (dim.Height-h)/2))
	o[1].Resize(fyne.NewSize(max(2, dim.Width*q.frac), h))
}

func (q *quota) MinSize([]fyne.CanvasObject) fyne.Size { return fyne.NewSize(40, 10) }

func barraQuota(frac float64) fyne.CanvasObject {
	return container.New(&quota{float32(frac)}, canvas.NewRectangle(cSuperf), canvas.NewRectangle(cAccento))
}

func (m *mappaLayout) area(dim fyne.Size) (float32, float32, float32, float32) {
	w, h := dim.Width, dim.Width/2
	if h > dim.Height {
		h, w = dim.Height, dim.Height*2
	}
	return (dim.Width - w) / 2, (dim.Height - h) / 2, w, h
}

func (m *mappaLayout) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	x0, y0, w, h := m.area(dim)
	o[0].Move(fyne.NewPos(x0, y0))
	o[0].Resize(fyne.NewSize(w, h))
	k := 1
	for lon := -150; lon <= 150; lon += 30 {
		x := x0 + float32(lon+180)/360*w
		o[k].Move(fyne.NewPos(x, y0))
		o[k].Resize(fyne.NewSize(0, h))
		k++
	}
	for lat := -60; lat <= 60; lat += 30 {
		y := y0 + float32(90-lat)/180*h
		o[k].Move(fyne.NewPos(x0, y))
		o[k].Resize(fyne.NewSize(w, 0))
		k++
	}
	for i, p := range m.punti {
		x := x0 + float32(p.lon+180)/360*w
		y := y0 + float32(90-p.lat)/180*h
		o[m.n+2*i].Move(fyne.NewPos(x-p.r, y-p.r))
		o[m.n+2*i].Resize(fyne.NewSize(2*p.r, 2*p.r))
		et := o[m.n+2*i+1]
		et.Move(fyne.NewPos(x+p.r+2, y-et.MinSize().Height/2))
		et.Resize(et.MinSize())
	}
}

func (m *mappaLayout) MinSize([]fyne.CanvasObject) fyne.Size { return fyne.NewSize(480, 240) }

func costruisciMappa(a *audit.Access) []fyne.CanvasObject {
	type luogo struct {
		lat, lon float64
		ok, ko   int
		paese    string
	}
	luoghi := map[string]*luogo{}
	for _, ev := range a.Events {
		if ev.Lat == 0 && ev.Lon == 0 {
			continue
		}
		k := strconv.FormatFloat(math.Round(ev.Lat), 'f', 0, 64) + "," + strconv.FormatFloat(math.Round(ev.Lon), 'f', 0, 64)
		l := luoghi[k]
		if l == nil {
			l = &luogo{lat: ev.Lat, lon: ev.Lon, paese: ev.Country}
			luoghi[k] = l
		}
		if ev.OK {
			l.ok++
		} else {
			l.ko++
		}
	}
	var o []fyne.CanvasObject
	if len(luoghi) > 0 {
		m := &mappaLayout{}
		ogg := []fyne.CanvasObject{canvas.NewRectangle(cSuperf)}
		for i := 0; i < 11+5; i++ {
			l := canvas.NewLine(cLinea)
			l.StrokeWidth = 1
			ogg = append(ogg, l)
		}
		m.n = len(ogg)
		// prima i falliti, poi i riusciti sopra
		chiavi := make([]string, 0, len(luoghi))
		for k := range luoghi {
			chiavi = append(chiavi, k)
		}
		sort.Slice(chiavi, func(i, j int) bool { return luoghi[chiavi[i]].ok < luoghi[chiavi[j]].ok })
		for _, k := range chiavi {
			l := luoghi[k]
			col := cCritico
			if l.ok > 0 {
				col = cOK
			}
			c := canvas.NewCircle(color.NRGBA{col.R, col.G, col.B, 0xb0})
			r := float32(3 + 2*math.Log2(float64(l.ok+l.ko)+1))
			m.punti = append(m.punti, puntoMappa{l.lat, l.lon, r})
			ogg = append(ogg, c, testo(l.paese, cTestoDim, 9))
		}
		o = append(o, legenda(), container.New(m, ogg...))
	}
	// per paese
	if len(a.ByCountry) > 0 {
		type pc struct {
			p string
			n int
		}
		var l []pc
		tot := 0
		for p, n := range a.ByCountry {
			l = append(l, pc{p, n})
			tot += n
		}
		sort.Slice(l, func(i, j int) bool { return l[i].n > l[j].n })
		o = append(o, widget.NewSeparator(), titoletto(T("mr_acc_per_paese")))
		for i, x := range l {
			if i >= 30 {
				break
			}
			o = append(o, riga([]float32{60, 80, 0}, cella(x.p, widget.MediumImportance), cella(strconv.Itoa(x.n), widget.LowImportance),
				barraQuota(float64(x.n)/float64(l[0].n))))
		}
	} else if len(luoghi) == 0 {
		o = append(o, paragrafo(T("mr_acc_nessuna_posizione"), "placeholder"))
	}
	if a.GeoDB != "" {
		o = append(o, cellaPiccola(T("mr_acc_geodb_usato", a.GeoDB), widget.LowImportance))
	}
	return o
}

func costruisciFonti(a *audit.Access) []fyne.CanvasObject {
	l := []float32{140, 100, 0, 90}
	o := []fyne.CanvasObject{intestazione(l, T("mr_fonte"), T("mr_tipo"), T("mr_percorso"), T("mr_eventi"))}
	for _, f := range a.Sources {
		n := strconv.Itoa(f.Events)
		if f.Kind == "geo" || f.ID == "users" {
			n = ""
		}
		o = append(o, riga(l, cella(f.ID, widget.MediumImportance), cellaPiccola(f.Kind, widget.LowImportance),
			cellaPiccola(f.Path, widget.LowImportance), cella(n, widget.LowImportance)))
		if f.Error != "" {
			o = append(o, container.NewPadded(paragrafo(f.Error, "error")))
		}
	}
	o = append(o, layout.NewSpacer())
	return o
}
