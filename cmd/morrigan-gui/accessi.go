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

	// la mappa: paesi per eventi, un punto per indirizzo (verde: almeno un
	// accesso riuscito, magenta: solo tentativi)
	carta := nuovaMappa()
	carta.testoValore = func(_ string, v float64) string { return T("mr_acc_n_eventi", int(v)) }
	var perIP map[string]*osint.GeoIP
	carta.alTocco = func(paese string, punti []PuntoMappa) {
		var l []osint.GeoIP
		for _, p := range punti {
			if x, ok := p.Dati.(osint.GeoIP); ok {
				l = append(l, x)
			}
		}
		if len(l) == 0 && paese != "" {
			for _, x := range perIP {
				if x.Country == paese {
					l = append(l, *x)
				}
			}
			sort.Slice(l, func(i, j int) bool { return l[i].Count > l[j].Count })
		}
		if len(l) > 0 {
			dettaglioGeo(l)
		}
	}
	statistiche := container.NewVBox()
	tEv, tOK, tKO, tIP, tPaesi, tCrit := nuovaTessera(T("mr_acc_t_eventi")), nuovaTessera(T("mr_acc_t_riusciti")), nuovaTessera(T("mr_acc_t_falliti")),
		nuovaTessera(T("mr_acc_t_ip")), nuovaTessera(T("mr_geo_paesi")), nuovaTessera(T("mr_acc_t_critici"))
	schede := schede(
		container.NewTabItem(T("mr_scheda_rilievi"), scorri(rilievi)),
		container.NewTabItem(T("mr_scheda_mappa"), vistaMappa(carta, legendaPunti(cOK, T("mr_geo_con_accessi"), cCritico, T("mr_geo_solo_falliti")))),
		container.NewTabItem(T("mr_log_statistiche"), scorri(statistiche)),
		container.NewTabItem(T("mr_scheda_andamento"), scorri(andamento)),
		container.NewTabItem(T("mr_scheda_eventi"), container.NewBorder(testaEventi, nil, nil, nil, lista)),
		container.NewTabItem(T("mr_acc_fonti"), scorri(fontiBox)),
	)
	vuota := vuoto(T("mr_accessi_vuota"))
	corpo := container.NewStack(container.NewBorder(filaTessere(tEv, tOK, tKO, tIP, tPaesi, tCrit), nil, nil, nil, schede), vuota)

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
			corpo.Objects[0].Hide()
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
		// per indirizzo, per paese, per utente, per servizio, per host
		perIP = map[string]*osint.GeoIP{}
		paesi, utentiOK, ipKO, servizi, host := map[string]float64{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
		nOK, nKO := 0, 0
		for _, ev := range ac.Events {
			x := perIP[ev.IP]
			if x == nil {
				x = &osint.GeoIP{IP: ev.IP, Country: ev.Country, City: ev.City, Lat: ev.Lat, Lon: ev.Lon}
				perIP[ev.IP] = x
			}
			x.Count++
			if ev.OK {
				x.OK++
				nOK++
				utentiOK[ev.User]++
				if len(x.Names) < 20 && !contiene(x.Names, ev.User+"@"+ev.Host) {
					x.Names = append(x.Names, ev.User+"@"+ev.Host)
				}
			} else {
				x.Failed++
				nKO++
				ipKO[ev.IP]++
			}
			if ev.Country != "" {
				paesi[ev.Country]++
			}
			servizi[strings.TrimSpace(ev.Service+" "+ev.Method)]++
			host[ev.Host]++
		}
		var punti []PuntoMappa
		perPaese := map[string]int{}
		for _, x := range perIP {
			if x.Country != "" {
				perPaese[x.Country] = int(paesi[x.Country])
			}
			if x.Lat == 0 && x.Lon == 0 {
				continue
			}
			col := cCritico
			if x.OK > 0 {
				col = cOK
			}
			et := x.IP + " · " + strings.Trim(x.City+", "+nomePaese(x.Country), ", ") + " · " + T("mr_geo_ok_ko", x.OK, x.Failed)
			punti = append(punti, PuntoMappa{Lat: x.Lat, Lon: x.Lon, Peso: x.Count, Colore: col, Etichetta: et, Dati: *x})
		}
		carta.ImpostaDati(paesi, punti)
		carta.Vista(0, 15, 1)
		tEv.Numero(len(ac.Events), cAccento)
		tOK.Numero(nOK, cOK)
		tKO.Numero(nKO, cCritico)
		tIP.Numero(len(perIP), cAccento)
		tPaesi.Numero(len(paesi), cAccento)
		tCrit.Numero(c, cCritico)
		nomiPaesi := ordinaConti(perPaese)
		for i := range nomiPaesi {
			nomiPaesi[i].Nome = nomePaese(nomiPaesi[i].Nome) + " (" + nomiPaesi[i].Nome + ")"
		}
		ipL := ordinaConti(ipKO)
		for i := range ipL {
			if x := perIP[ipL[i].Nome]; x != nil && x.Country != "" {
				ipL[i].Nome += " · " + x.Country
			}
			ipL[i].Imp = widget.DangerImportance
		}
		utL := ordinaConti(utentiOK)
		for i := range utL {
			utL[i].Imp = widget.SuccessImportance
		}
		statistiche.Objects = []fyne.CanvasObject{
			colonneDue(classifica(T("mr_acc_top_utenti"), utL, 15), classifica(T("mr_acc_top_ip"), ipL, 15)),
			widget.NewSeparator(),
			colonneDue(classifica(T("mr_acc_per_paese"), nomiPaesi, 15), classifica(T("mr_acc_top_servizi"), ordinaConti(servizi), 15)),
			widget.NewSeparator(),
			classifica(T("mr_acc_top_host"), ordinaConti(host), 15),
		}
		statistiche.Refresh()
		fontiBox.Objects = costruisciFonti(ac)
		fontiBox.Refresh()
		tutti = ac.Events
		filtra()
		lista.Refresh()
		vuota.Hide()
		corpo.Objects[0].Show()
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
	larg := min(passo*0.7, 48) // poche colonne: non diventano blocchi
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
	return graficoColori(valori, etichette, ogni, cOK, cCritico)
}

// graficoColori: colonne in pila, sopra (valore 0) e sotto (valore 1) con i loro colori.
func graficoColori(valori [][2]float64, etichette []string, ogni int, sopra, sotto color.Color) fyne.CanvasObject {
	b := &barre{valori: valori}
	var o []fyne.CanvasObject
	for _, v := range valori {
		if s := v[0] + v[1]; s > b.max {
			b.max = s
		}
		o = append(o, canvas.NewRectangle(sotto), canvas.NewRectangle(sopra))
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
