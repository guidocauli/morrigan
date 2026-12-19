// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Mappa IP: posizione, rete e ASN degli indirizzi di una lista, di un file
// o di uno scan (accessi, superficie esterna, port scan), sulla mappa e in
// statistiche per paese, rete e intestatario. Esportazione in CSV.
// pannelloGeo si usa anche nelle pagine Esterno e Accessi.

package main

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/geo"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/osint"
)

// risultato di una geolocalizzazione
type esitoGeo struct {
	Origine string
	Fonti   string
	Errore  string
	IP      []osint.GeoIP
}

// cache delle geolocalizzazioni per scan (le pagine non rifanno il lavoro)
var (
	cacheGeoMu sync.Mutex
	cacheGeo   = map[string]*esitoGeo{}
)

// localizza: geolocalizza in sottofondo e chiama fatto nel thread della finestra.
func localizza(ctx context.Context, origine string, l []osint.GeoIP, progresso func(float64), fatto func(*esitoGeo)) {
	go func() {
		fonti, err := osint.Geolocalizza(ctx, st.dir, l, func(f, t int) {
			if progresso != nil && t > 0 {
				p := float64(f) / float64(t)
				nelThread(func() { progresso(p) })
			}
		})
		e := &esitoGeo{Origine: origine, Fonti: fonti, IP: l}
		if err != nil {
			e.Errore = messaggio(err)
		}
		nelThread(func() { fatto(e) })
	}()
}

// pannelloGeo: tessere, mappa, paesi, reti e indirizzi di un esito.
type pannelloGeo struct {
	tIP, tPub, tPaesi, tASN, tPriv *tessera
	mappa                          *mappa
	paesi, reti                    *fyne.Container
	lista                          *widget.List
	filtro                         *widget.Entry
	vista                          []osint.GeoIP
	tutti                          []osint.GeoIP
	fonti                          *widget.RichText
	schede                         *container.AppTabs
	accessi                        bool
	box                            fyne.CanvasObject
}

// nuovoPannelloGeo: compatto (dentro un'altra pagina) senza le tessere.
func nuovoPannelloGeo(compatto ...bool) *pannelloGeo {
	g := &pannelloGeo{tIP: nuovaTessera(T("mr_geo_indirizzi")), tPub: nuovaTessera(T("mr_geo_localizzati")),
		tPaesi: nuovaTessera(T("mr_geo_paesi")), tASN: nuovaTessera(T("mr_geo_asn")), tPriv: nuovaTessera(T("mr_geo_privati"))}
	g.mappa = nuovaMappa()
	g.mappa.testoValore = func(_ string, v float64) string { return T("mr_geo_n_indirizzi", int(v)) }
	g.mappa.alTocco = g.tocco
	g.paesi = container.NewVBox()
	g.reti = container.NewVBox()
	g.filtro = widget.NewEntry()
	g.filtro.SetPlaceHolder(T("mr_geo_filtro"))
	g.filtro.OnChanged = func(string) { g.filtra() }
	larg := []float32{140, 0, 0, 0, 140, 190}
	g.lista = widget.NewList(func() int { return len(g.vista) }, func() fyne.CanvasObject {
		return riga(larg, cella("", widget.MediumImportance), cella("", widget.MediumImportance), cellaPiccola("", widget.LowImportance),
			cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance))
	}, func(i widget.ListItemID, o fyne.CanvasObject) {
		if i >= len(g.vista) {
			return
		}
		x := g.vista[i]
		c := o.(*fyne.Container).Objects
		impIP := widget.MediumImportance
		if x.Private {
			impIP = widget.LowImportance
		}
		impostaCella(c[0].(*widget.Label), x.IP, impIP)
		luogo := nomePaese(x.Country)
		if x.City != "" {
			luogo = x.City + ", " + luogo
		}
		if x.Private {
			luogo = T("mr_geo_privato")
		}
		impostaCella(c[1].(*widget.Label), luogo, widget.MediumImportance)
		as := ""
		if x.ASN > 0 {
			as = "AS" + strconv.Itoa(x.ASN) + " " + x.Holder
		}
		impostaCella(c[2].(*widget.Label), as, widget.LowImportance)
		impostaCella(c[3].(*widget.Label), strings.Join(x.Names, ", "), widget.LowImportance)
		impostaCella(c[4].(*widget.Label), x.Prefix, widget.LowImportance)
		cont := ""
		imp := widget.LowImportance
		switch {
		case x.OK > 0 || x.Failed > 0:
			cont = T("mr_geo_ok_ko", x.OK, x.Failed)
			if x.OK > 0 {
				imp = widget.SuccessImportance
			} else if x.Failed > 0 {
				imp = widget.DangerImportance
			}
		case x.Count > 1:
			cont = "× " + strconv.Itoa(x.Count)
		}
		impostaCella(c[5].(*widget.Label), cont, imp)
	})
	g.lista.OnSelected = func(i widget.ListItemID) {
		if i < len(g.vista) {
			dettaglioGeo([]osint.GeoIP{g.vista[i]})
		}
		g.lista.UnselectAll()
	}
	g.fonti = paragrafo("", "placeholder")
	testaLista := container.NewVBox(g.filtro, intestazione(larg, "IP", T("mr_luogo"), "ASN", T("mr_nomi"), T("mr_rete"), T("mr_geo_conteggi")))
	g.schede = schede(
		container.NewTabItem(T("mr_scheda_mappa"), vistaMappa(g.mappa, legendaPunti(cOK, T("mr_geo_con_accessi"), cCritico, T("mr_geo_solo_falliti"), cAttenzion, T("mr_geo_altri")))),
		container.NewTabItem(T("mr_geo_scheda_paesi"), scorri(g.paesi)),
		container.NewTabItem(T("mr_geo_scheda_reti"), scorri(g.reti)),
		container.NewTabItem(T("mr_geo_scheda_indirizzi"), container.NewBorder(testaLista, nil, nil, nil, g.lista)),
	)
	if len(compatto) > 0 && compatto[0] {
		g.box = container.NewBorder(g.fonti, nil, nil, nil, g.schede)
	} else {
		g.box = container.NewBorder(container.NewVBox(filaTessere(g.tIP, g.tPub, g.tPaesi, g.tASN, g.tPriv), g.fonti), nil, nil, nil, g.schede)
	}
	return g
}

func nomePaese(iso string) string {
	if iso == "" {
		return ""
	}
	return geo.Nome(iso, i18n.Activate())
}

// Mostra: un nuovo esito.
func (g *pannelloGeo) Mostra(e *esitoGeo) {
	g.tutti = e.IP
	paesi, asn, prefissi, titolari := map[string]int{}, map[int]bool{}, map[string]int{}, map[string]int{}
	eventiPaese := map[string]int{}
	pub, loc, priv := 0, 0, 0
	var punti []PuntoMappa
	g.accessi = false
	for _, x := range e.IP {
		if x.OK+x.Failed > 0 {
			g.accessi = true
		}
	}
	for _, x := range e.IP {
		if x.Private {
			priv++
			continue
		}
		pub++
		if x.Country != "" {
			loc++
			paesi[x.Country]++
			eventiPaese[x.Country] += max(x.Count, 1)
		}
		if x.ASN > 0 {
			asn[x.ASN] = true
			titolari[strings.TrimSpace("AS"+strconv.Itoa(x.ASN)+" "+x.Holder)]++
		}
		if x.Prefix != "" {
			prefissi[x.Prefix]++
		}
		if x.Lat != 0 || x.Lon != 0 {
			col := cAttenzion
			if g.accessi {
				col = cCritico
				if x.OK > 0 {
					col = cOK
				}
			}
			et := x.IP
			if x.City != "" || x.Country != "" {
				et += " · " + strings.Trim(x.City+", "+nomePaese(x.Country), ", ")
			}
			if x.OK+x.Failed > 0 {
				et += " · " + T("mr_geo_ok_ko", x.OK, x.Failed)
			}
			punti = append(punti, PuntoMappa{Lat: x.Lat, Lon: x.Lon, Peso: max(x.Count, 1), Colore: col, Etichetta: et, Dati: x})
		}
	}
	g.tIP.Numero(len(e.IP), cAccento)
	g.tPub.Imposta(fmt.Sprintf("%d/%d", loc, pub), cAccento)
	g.tPaesi.Numero(len(paesi), cAccento)
	g.tASN.Numero(len(asn), cAccento)
	g.tPriv.Numero(priv, cTestoDim)
	valori := map[string]float64{}
	for k, v := range paesi {
		valori[k] = float64(v)
	}
	g.mappa.ImpostaDati(valori, punti)
	g.mappa.Adatta()
	// paesi: per indirizzi e (se ci sono) per eventi
	nomi := func(m map[string]int) []voceConto {
		l := ordinaConti(m)
		for i := range l {
			l[i].Nome = nomePaese(l[i].Nome) + " (" + l[i].Nome + ")"
		}
		return l
	}
	g.paesi.Objects = []fyne.CanvasObject{colonneDue(classifica(T("mr_geo_per_paese_ip"), nomi(paesi), 25),
		classifica(T("mr_geo_per_paese_eventi"), nomi(eventiPaese), 25))}
	g.paesi.Refresh()
	g.reti.Objects = []fyne.CanvasObject{colonneDue(classifica(T("mr_geo_per_titolare"), ordinaConti(titolari), 25),
		classifica(T("mr_geo_per_rete"), ordinaConti(prefissi), 25))}
	g.reti.Refresh()
	t := T("mr_geo_riassunto", len(e.IP), loc, pub, len(paesi), len(asn)) + " · " + T("mr_geo_fonti", e.Fonti)
	if e.Errore != "" {
		t += " · " + e.Errore
	}
	impostaParagrafo(g.fonti, t, "placeholder")
	g.filtra()
}

func (g *pannelloGeo) filtra() {
	f := strings.ToLower(strings.TrimSpace(g.filtro.Text))
	g.vista = g.vista[:0]
	for _, x := range g.tutti {
		if f == "" || strings.Contains(strings.ToLower(x.IP+" "+x.Country+" "+nomePaese(x.Country)+" "+x.City+" "+x.Holder+" AS"+strconv.Itoa(x.ASN)+" "+x.Prefix+" "+strings.Join(x.Names, " ")), f) {
			g.vista = append(g.vista, x)
		}
	}
	// prima quelli che compaiono di più
	sort.SliceStable(g.vista, func(i, j int) bool { return g.vista[i].Count+g.vista[i].OK*10 > g.vista[j].Count+g.vista[j].OK*10 })
	g.lista.Refresh()
}

func (g *pannelloGeo) tocco(paese string, punti []PuntoMappa) {
	var l []osint.GeoIP
	if len(punti) > 0 {
		for _, p := range punti {
			if x, ok := p.Dati.(osint.GeoIP); ok {
				l = append(l, x)
			}
		}
	} else {
		for _, x := range g.tutti {
			if x.Country == paese {
				l = append(l, x)
			}
		}
	}
	if len(l) == 0 {
		return
	}
	dettaglioGeo(l)
}

// dettaglioGeo: gli indirizzi scelti con tutto quello che si sa.
func dettaglioGeo(l []osint.GeoIP) {
	c := container.NewVBox()
	for i, x := range l {
		if i >= 50 {
			c.Add(paragrafo(T("mr_altri", len(l)-50), "placeholder"))
			break
		}
		if i > 0 {
			c.Add(widget.NewSeparator())
		}
		voce := func(n, v string) {
			if v != "" {
				c.Add(riga([]float32{110, 0}, cellaPiccola(n, widget.LowImportance), cella(v, widget.MediumImportance)))
			}
		}
		voce("IP", x.IP)
		luogo := strings.Trim(x.City+", "+nomePaese(x.Country), ", ")
		if x.Lat != 0 || x.Lon != 0 {
			luogo += fmt.Sprintf("  (%.3f, %.3f)", x.Lat, x.Lon)
		}
		if x.Private {
			luogo = T("mr_geo_privato")
		}
		voce(T("mr_luogo"), luogo)
		voce(T("mr_rete"), x.Prefix)
		if x.ASN > 0 {
			voce("ASN", "AS"+strconv.Itoa(x.ASN)+" "+x.Holder)
		}
		if x.OK+x.Failed > 0 {
			voce(T("mr_geo_conteggi"), T("mr_geo_ok_ko", x.OK, x.Failed))
		}
		voce(T("mr_nomi"), strings.Join(x.Names, ", "))
	}
	tit := l[0].IP
	if len(l) > 1 {
		tit = T("mr_geo_n_indirizzi", len(l))
	}
	var azioni []fyne.CanvasObject
	if len(l) == 1 {
		azioni = collegamentiSenzaMappa(l[0].IP)
	}
	nav.Apri(tit, vistaDettaglio(azioni, container.NewVScroll(c)))
}

// esportaCSV: gli indirizzi in un file CSV.
func esportaCSV(l []osint.GeoIP) {
	if len(l) == 0 {
		return
	}
	salvaFile(T("mr_geo_esporta"), "morrigan-geo.csv", []filtroFile{{"CSV", []string{".csv"}}}, func(p string) {
		w, err := os.Create(p)
		if err != nil {
			st.mostraErrore(err)
			return
		}
		defer w.Close()
		c := csv.NewWriter(w)
		_ = c.Write([]string{"ip", "country", "city", "lat", "lon", "prefix", "asn", "holder", "private", "count", "ok", "failed", "names"})
		for _, x := range l {
			_ = c.Write([]string{x.IP, x.Country, x.City, strconv.FormatFloat(x.Lat, 'f', 4, 64), strconv.FormatFloat(x.Lon, 'f', 4, 64),
				x.Prefix, strconv.Itoa(x.ASN), x.Holder, strconv.FormatBool(x.Private), strconv.Itoa(x.Count), strconv.Itoa(x.OK),
				strconv.Itoa(x.Failed), strings.Join(x.Names, " ")})
		}
		c.Flush()
		if err := c.Error(); err != nil {
			st.mostraErrore(err)
		}
	})
}

// --- pagina ---------------------------------------------------------------------------------

func paginaGeo() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_geo_aiuto"), "placeholder")
	origini := []string{T("mr_geo_da_elenco"), T("mr_geo_da_accessi"), T("mr_geo_da_esterno"), T("mr_geo_da_porte"), T("mr_geo_da_storico")}
	origine := widget.NewSelect(origini, nil)
	elenco := widget.NewMultiLineEntry()
	elenco.SetPlaceHolder("203.0.113.5\n198.51.100.7, 2001:db8::1")
	elenco.SetMinRowsVisible(3)
	apriFile := pulsanteLieve(T("mr_geo_apri_file"), func() {
		scegliFile(T("mr_geo_apri_file"), "", nil, func(p string) {
			f, err := os.Open(p)
			if err != nil {
				st.mostraErrore(err)
				return
			}
			defer f.Close()
			b, _ := io.ReadAll(io.LimitReader(f, 16<<20))
			ips := osint.IndirizziDaTesto(string(b))
			elenco.SetText(strings.Join(ips, "\n"))
		})
	})
	storico := widget.NewSelect(nil, nil)
	storico.PlaceHolder = T("mr_geo_scegli_scan")
	var idStorico []string
	esito := (*esitoGeo)(nil)
	pann := nuovoPannelloGeo()
	stato := paragrafo("", "placeholder")
	barra := widget.NewProgressBar()
	barra.Hide()
	var annulla context.CancelFunc
	var avvia, esporta, ferma *widget.Button
	ferma = pulsanteLieve(T("mr_ferma"), func() {
		if annulla != nil {
			annulla()
		}
	})
	ferma.Hide()
	vuota := vuoto(T("mr_geo_vuota"))
	corpo := container.NewStack(pann.box, vuota)
	pann.box.Hide()
	avvia = pulsante(T("mr_geo_localizza"), func() {
		var l []osint.GeoIP
		nome := origine.Selected
		var s *audit.Scan
		switch origine.SelectedIndex() {
		case 0:
			for _, ip := range osint.IndirizziDaTesto(elenco.Text) {
				l = append(l, osint.GeoIP{IP: ip, Count: 1})
			}
		case 1:
			s = st.Risultati[audit.KindAccess]
		case 2:
			s = st.Risultati[audit.KindExternal]
		case 3:
			s = st.Risultati[audit.KindPorts]
		case 4:
			if i := storico.SelectedIndex(); i >= 0 && i < len(idStorico) {
				x, err := audit.Load(idStorico[i])
				if err != nil {
					st.mostraErrore(err)
					return
				}
				s = x
				nome = storico.Selected
			}
		}
		if s != nil {
			l = osint.IndirizziDaScan(s)
			nome += " · " + quando(s.Started)
		}
		if len(l) == 0 {
			impostaParagrafo(stato, T("mr_geo_nessun_ip"), "warning")
			return
		}
		ctx, a := context.WithCancel(context.Background())
		annulla = a
		avvia.Disable()
		ferma.Show()
		barra.SetValue(0)
		barra.Show()
		impostaParagrafo(stato, T("mr_geo_in_corso", len(l)), "placeholder")
		localizza(ctx, nome, l, barra.SetValue, func(e *esitoGeo) {
			annulla = nil
			avvia.Enable()
			ferma.Hide()
			barra.Hide()
			if ctx.Err() != nil {
				impostaParagrafo(stato, T("mr_annullato"), "warning")
				return
			}
			esito = e
			impostaParagrafo(stato, T("mr_geo_fatto", e.Origine, len(e.IP)), "placeholder")
			pann.Mostra(e)
			vuota.Hide()
			pann.box.Show()
			abilita(esporta, true)
		})
	})
	esporta = pulsanteLieve(T("mr_geo_csv"), func() {
		if esito != nil {
			esportaCSV(esito.IP)
		}
	})
	esporta.Disable()
	zonaElenco := container.NewBorder(nil, nil, nil, apriFile, elenco)
	aggiornaOrigine := func() {
		zonaElenco.Hide()
		storico.Hide()
		switch origine.SelectedIndex() {
		case 0:
			zonaElenco.Show()
		case 4:
			storico.Show()
		}
	}
	origine.OnChanged = func(string) { aggiornaOrigine() }
	aggiornaStorico := func() {
		var voci []string
		idStorico = idStorico[:0]
		for _, x := range st.Storico {
			if x.Error != "" || x.Kind == audit.KindLocal {
				continue
			}
			voci = append(voci, quando(x.Started)+" · "+T("mr_tipo_"+x.Kind)+" · "+x.Target)
			idStorico = append(idStorico, x.ID)
		}
		storico.SetOptions(voci)
	}
	st.ascolta(tStorico, aggiornaStorico)
	aggiornaStorico()
	// all'apertura: gli accessi se ci sono, altrimenti l'elenco
	if st.Risultati[audit.KindAccess] != nil {
		origine.SetSelectedIndex(1)
	} else {
		origine.SetSelectedIndex(0)
	}
	aggiornaOrigine()
	// richieste dalle altre pagine (Mostra sulla mappa)
	st.ascolta(tGeo, func() {
		if st.GeoOrigine >= 0 {
			origine.SetSelectedIndex(st.GeoOrigine)
			if st.GeoOrigine == 0 && len(st.GeoElenco) > 0 {
				elenco.SetText(strings.Join(st.GeoElenco, "\n"))
				st.GeoElenco = nil
			}
			st.GeoOrigine = -1
			avvia.OnTapped()
		}
	})
	comandi := container.NewVBox(
		container.NewBorder(nil, nil, nil, container.NewHBox(ferma, esporta, avvia), campo(T("mr_geo_origine"), origine)),
		zonaElenco, storico, barra, stato)
	return container.NewBorder(container.NewVBox(aiuto, comandi, widget.NewSeparator()), nil, nil, nil, corpo)
}

// mostraSullaMappa: apre la pagina Mappa IP con lo scan di un tipo.
// mostraIndirizziSullaMappa: alcuni indirizzi sulla Mappa IP.
func mostraIndirizziSullaMappa(ip []string) {
	st.GeoElenco = append([]string(nil), ip...)
	st.GeoOrigine = 0
	st.vaiPagina("geo")
	st.avvisa(tGeo)
}

func mostraSullaMappa(kind string) {
	i := map[string]int{audit.KindAccess: 1, audit.KindExternal: 2, audit.KindPorts: 3}[kind]
	st.GeoOrigine = i
	st.vaiPagina("geo")
	st.avvisa(tGeo)
}
