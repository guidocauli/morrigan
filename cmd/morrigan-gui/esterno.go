// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Superficie esterna: in alto il perimetro e la recipe, «Avvia»; i moduli
// nelle opzioni avanzate. I risultati in schede: rilievi (con cosa fare),
// nomi, esposizione, posta, TLS, domini simili e violazioni, moduli.

package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/osint"
)

func paginaEsterno() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_esterno_aiuto"), "placeholder")
	sceltaPer := widget.NewSelect(nil, nil)
	sceltaPer.PlaceHolder = T("mr_per_nessuno")
	modifica := pulsanteLieve(T("mr_modifica"), func() {
		if p := st.perimetro(st.PerimetroScelto); p != nil {
			procPerimetro(p)
		}
	})
	nuovo := pulsanteLieve(T("mr_nuovo_breve"), func() { procPerimetro(nil) })
	nessunaRec := T("mr_rec_nessuna")
	sceltaRec := widget.NewSelect(nil, nil)
	attivi := widget.NewCheck(T("mr_moduli_attivi"), nil)
	// i moduli: una casella per modulo, con il motivo se non può girare
	caselle := map[string]*widget.Check{}
	motivi := map[string]*widget.Label{}
	griglia := container.NewVBox()
	for _, m := range osint.Moduli {
		m := m
		c := widget.NewCheck(T("mr_mod_"+m.ID), nil)
		c.SetChecked(m.ID != "lookalikes" && m.ID != "breaches" && !m.Attivo)
		caselle[m.ID] = c
		tipo := T("mr_mod_passivo")
		if m.Attivo {
			tipo = T("mr_mod_attivo")
		}
		// a destra il motivo se il modulo non può girare, altrimenti la descrizione
		mot := cellaPiccola(T("mr_mod_"+m.ID+"_desc"), widget.LowImportance)
		motivi[m.ID] = mot
		griglia.Add(riga([]float32{180, 64, 0}, c, cellaPiccola(tipo, widget.LowImportance), mot))
	}
	avanzate := widget.NewAccordion(widget.NewAccordionItem(T("mr_opzioni_avanzate"), container.NewVBox(attivi, griglia)))
	var avvia *widget.Button
	avvia = pulsante(T("mr_avvia"), func() {
		p := st.perimetro(st.PerimetroScelto)
		if p == nil {
			return
		}
		if sceltaRec.Selected != "" && sceltaRec.Selected != nessunaRec {
			st.avviaRecipe(sceltaRec.Selected, p.Name)
			return
		}
		var mod []string
		for _, m := range osint.Moduli {
			if caselle[m.ID].Checked && !caselle[m.ID].Disabled() {
				mod = append(mod, m.ID)
			}
		}
		if len(mod) == 0 {
			st.mostraErrore(errTesto("mr_err_moduli"))
			return
		}
		st.avvia(audit.Options{Kind: audit.KindExternal, Target: p.Name, Modules: mod, Active: attivi.Checked})
	})
	attivi.OnChanged = func(si bool) {
		if !si {
			return
		}
		confermaAttivi(st.perimetro(st.PerimetroScelto), func(ok bool) {
			if !ok {
				attivi.SetChecked(false)
			}
		})
	}
	chiavi := pulsanteLieve(T("mr_chiavi"), procChiavi)
	esporta := pulsanteLieve(T("mr_esporta"), esportaConfig)
	importa := pulsanteLieve(T("mr_importa"), importaConfig)
	nuovaRec := pulsanteLieve(T("mr_rec_nuova"), procRecipe)

	// perimetro e recipe affiancati, Avvia a destra
	riga1 := container.NewBorder(nil, nil, nil, container.NewVBox(layout.NewSpacer(), avvia),
		container.NewGridWithColumns(2,
			container.NewBorder(nil, nil, nil, container.NewVBox(layout.NewSpacer(), container.NewHBox(modifica, nuovo)), campo(T("mr_perimetro"), sceltaPer)),
			container.NewBorder(nil, nil, nil, container.NewVBox(layout.NewSpacer(), nuovaRec), campo(T("mr_recipe"), sceltaRec))))
	strumenti := container.NewHBox(layout.NewSpacer(), chiavi, esporta, importa)
	comandi := container.NewVBox(riga1, avanzate)

	// --- risultati ---
	sintesi := paragrafo("", "placeholder")
	erroreScan := paragrafo("", "error")
	rilievi := container.NewVBox()
	esposti := container.NewVBox()
	posta := container.NewVBox()
	tlsBox := container.NewVBox()
	fughe := container.NewVBox()
	moduli := container.NewVBox()
	var nomi []audit.Name
	listaNomi := widget.NewList(func() int { return len(nomi) }, func() fyne.CanvasObject {
		scan := pulsanteLieve(T("mr_porte_scan"), nil)
		return riga([]float32{0, 220, 160, 110, 100},
			cella("", widget.MediumImportance), cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance), scan)
	}, func(i widget.ListItemID, o fyne.CanvasObject) {
		if i >= len(nomi) {
			return
		}
		n := nomi[i]
		r := o.(*fyne.Container)
		scan := r.Objects[4].(*widget.Button)
		imp := widget.MediumImportance
		if !n.InPerimeter {
			imp = widget.LowImportance
		}
		if n.NXDomain {
			imp = widget.WarningImportance
		}
		impostaCella(r.Objects[0].(*widget.Label), n.Name, imp)
		ind := strings.Join(append(append([]string{}, n.A...), n.AAAA...), " ")
		if n.CNAME != "" {
			ind = "→ " + n.CNAME + " " + ind
		}
		if n.NXDomain {
			ind = "NXDOMAIN"
		}
		impostaCella(r.Objects[1].(*widget.Label), ind, widget.LowImportance)
		impostaCella(r.Objects[2].(*widget.Label), strings.Join(n.Sources, ", "), widget.LowImportance)
		zona := ""
		if n.InZone != nil {
			if *n.InZone {
				zona = T("mr_in_zona")
			} else {
				zona = T("mr_fuori_zona")
			}
		}
		impZ := widget.LowImportance
		if n.InZone != nil && !*n.InZone {
			impZ = widget.WarningImportance
		}
		impostaCella(r.Objects[3].(*widget.Label), zona, impZ)
		// il port scan solo sui nomi del perimetro che risolvono
		nome := n.Name
		scan.OnTapped = func() {
			st.BersaglioPorte = nome
			st.avvisa(tPorte)
			st.vaiPagina(audit.KindPorts)
		}
		if n.InPerimeter && !n.NXDomain && len(n.A)+len(n.AAAA) > 0 {
			scan.Show()
		} else {
			scan.Hide()
		}
	})
	testaNomi := intestazione([]float32{0, 220, 160, 110, 100}, T("mr_nome"), T("mr_indirizzi"), T("mr_fonti"), T("mr_zona"), "")
	// mappa degli indirizzi: si localizzano a richiesta (fonti esterne)
	geoP := nuovoPannelloGeo(true)
	geoStato := paragrafo(T("mr_est_geo_invito"), "placeholder")
	geoBarra := widget.NewProgressBar()
	geoBarra.Hide()
	var geoBott *widget.Button
	invitoBox := container.NewVBox(geoStato, geoBarra)
	invito := container.NewCenter(container.New(&larghezzaFissa{520}, invitoBox))
	geoBox := container.NewStack(geoP.box, invito)
	geoP.box.Hide()
	geoBott = pulsante(T("mr_geo_localizza"), func() {
		s := st.Risultati[audit.KindExternal]
		if s == nil {
			return
		}
		l := osint.IndirizziDaScan(s)
		if len(l) == 0 {
			impostaParagrafo(geoStato, T("mr_geo_nessun_ip"), "warning")
			return
		}
		geoBott.Disable()
		geoBarra.SetValue(0)
		geoBarra.Show()
		impostaParagrafo(geoStato, T("mr_geo_in_corso", len(l)), "placeholder")
		id := s.ID
		localizza(context.Background(), s.Target, l, geoBarra.SetValue, func(e *esitoGeo) {
			cacheGeoMu.Lock()
			cacheGeo[id] = e
			cacheGeoMu.Unlock()
			geoBott.Enable()
			geoBarra.Hide()
			if cur := st.Risultati[audit.KindExternal]; cur != nil && cur.ID == id {
				geoP.Mostra(e)
				invito.Hide()
				geoP.box.Show()
			}
		})
	})
	invitoBox.Add(container.NewCenter(geoBott))
	statistiche := container.NewVBox()
	tNomi, tOmbra, tEsposti, tCVE, tCrit, tAtt := nuovaTessera(T("mr_est_t_nomi")), nuovaTessera(T("mr_est_t_ombra")), nuovaTessera(T("mr_est_t_esposti")),
		nuovaTessera(T("mr_est_t_cve")), nuovaTessera(T("mr_acc_t_critici")), nuovaTessera(T("mr_est_t_attenzione"))
	schede := schede(
		container.NewTabItem(T("mr_scheda_rilievi"), scorri(rilievi)),
		container.NewTabItem(T("mr_scheda_mappa"), geoBox),
		container.NewTabItem(T("mr_log_statistiche"), scorri(statistiche)),
		container.NewTabItem(T("mr_scheda_nomi"), container.NewBorder(testaNomi, nil, nil, nil, listaNomi)),
		container.NewTabItem(T("mr_mod_exposure"), scorri(esposti)),
		container.NewTabItem(T("mr_mod_mail"), scorri(posta)),
		container.NewTabItem(T("mr_mod_tls"), scorri(tlsBox)),
		container.NewTabItem(T("mr_scheda_fughe"), scorri(fughe)),
		container.NewTabItem(T("mr_scheda_moduli"), scorri(moduli)),
	)
	primo := container.NewCenter(container.NewVBox(paragrafo(T("mr_primo_perimetro"), "foreground"),
		container.NewCenter(pulsante(T("mr_per_crea_primo"), func() { procPerimetro(nil) }))))
	vuota := vuoto(T("mr_esterno_vuota"))
	risultati := container.NewBorder(filaTessere(tNomi, tOmbra, tEsposti, tCVE, tCrit, tAtt), nil, nil, nil, schede)
	corpo := container.NewStack(risultati, vuota, primo)

	ultimo := ""
	aggiornaOSINT := func() {
		var nomiP []string
		for _, p := range st.Perimetri {
			nomiP = append(nomiP, p.Name)
		}
		sceltaPer.SetOptions(nomiP)
		if sceltaPer.Selected != st.PerimetroScelto {
			sceltaPer.SetSelected(st.PerimetroScelto)
		}
		rec := []string{nessunaRec}
		for _, r := range st.Ricette {
			if r.Kind == audit.KindExternal {
				rec = append(rec, r.Name)
			}
		}
		sceltaRec.SetOptions(rec)
		if sceltaRec.Selected == "" || indice(rec, sceltaRec.Selected) < 0 {
			sceltaRec.SetSelected(nessunaRec)
		}
		p := st.perimetro(st.PerimetroScelto)
		for _, s := range osint.StatoModuli(st.dir, p) {
			c := caselle[s.ID]
			t := ""
			if !s.Ready && s.Reason != "need_confirm" {
				t = motivoModulo(s)
				c.Disable()
			} else {
				c.Enable()
				if s.Reason == "need_confirm" && !attivi.Checked {
					t = T("mr_mod_need_confirm")
				}
			}
			if t == "" {
				impostaCella(motivi[s.ID], T("mr_mod_"+s.ID+"_desc"), widget.LowImportance)
			} else {
				impostaCella(motivi[s.ID], t, widget.WarningImportance)
			}
		}
		if p != nil && p.ActiveConfirmed && !attivi.Checked {
			attivi.SetChecked(true)
		}
	}
	sceltaPer.OnChanged = func(n string) {
		if n != st.PerimetroScelto {
			st.PerimetroScelto = n
			attivi.SetChecked(false)
			aggiornaOSINT()
		}
	}
	aggiorna := func() {
		abilita(avvia, st.Lavoro == nil && st.PerimetroScelto != "")
		abilita(modifica, st.PerimetroScelto != "")
		abilita(esporta, len(st.Perimetri)+len(st.Ricette) > 0)
		s := st.Risultati[audit.KindExternal]
		if len(st.Perimetri) == 0 && s == nil {
			primo.Show()
			vuota.Hide()
			risultati.Hide()
			impostaParagrafo(sintesi, "", "placeholder")
			return
		}
		primo.Hide()
		if s == nil {
			impostaParagrafo(sintesi, "", "placeholder")
			impostaParagrafo(erroreScan, "", "error")
			vuota.Show()
			risultati.Hide()
			ultimo = ""
			return
		}
		c, a := contaGravi(s)
		t := T("mr_ultimo", quando(s.Started), s.Target) + " · " + T("mr_sintesi_esterno", len(nomiDi(s)), c, a)
		if s.External != nil && s.External.Recipe != "" {
			t += " · " + s.External.Recipe
		}
		if ch := s.Changes; ch == nil {
			t += " · " + T("mr_primo_scan")
		} else {
			t += " · " + T("mr_cambi_esterno", len(ch.NewFindings), len(ch.Resolved), len(ch.NewNames))
		}
		impostaParagrafo(sintesi, t, "placeholder")
		impostaParagrafo(erroreScan, s.Error, "error")
		if s.ID == ultimo {
			return
		}
		ultimo = s.ID
		rilievi.Objects = costruisciRilievi(s)
		rilievi.Refresh()
		nomi = nomiDi(s)
		listaNomi.Refresh()
		listaNomi.ScrollToTop()
		e := s.External
		if e == nil {
			e = &audit.External{}
		}
		esposti.Objects = costruisciEsposti(e)
		esposti.Refresh()
		posta.Objects = costruisciPosta(e)
		posta.Refresh()
		tlsBox.Objects = costruisciTLS(e)
		tlsBox.Refresh()
		fughe.Objects = costruisciFughe(e)
		fughe.Refresh()
		moduli.Objects = costruisciModuli(e)
		moduli.Refresh()
		// tessere e statistiche
		ombra, cve := 0, 0
		fonti, emittenti, porte, titolari := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
		for _, n := range e.Names {
			if n.InZone != nil && !*n.InZone {
				ombra++
			}
			for _, f := range n.Sources {
				fonti[f]++
			}
			for _, x := range n.Issuers {
				emittenti[x]++
			}
		}
		for _, x := range e.Exposed {
			cve += len(x.Vulns)
			for _, p := range x.Ports {
				porte[strconv.Itoa(p)]++
			}
		}
		for _, n := range e.Networks {
			titolari[strings.TrimSpace("AS"+strconv.Itoa(n.ASN)+" "+n.Holder)]++
		}
		tNomi.Numero(len(e.Names), cAccento)
		tOmbra.Numero(ombra, cAttenzion)
		tEsposti.Numero(len(e.Exposed), cAccento)
		tCVE.Numero(cve, cCritico)
		tCrit.Numero(c, cCritico)
		tAtt.Numero(a, cAttenzion)
		statistiche.Objects = []fyne.CanvasObject{
			colonneDue(classifica(T("mr_est_per_fonte"), ordinaConti(fonti), 10), classifica(T("mr_est_per_emittente"), ordinaConti(emittenti), 10)),
			widget.NewSeparator(),
			colonneDue(classifica(T("mr_est_per_porta"), ordinaConti(porte), 15), classifica(T("mr_geo_per_titolare"), ordinaConti(titolari), 10)),
		}
		statistiche.Refresh()
		cacheGeoMu.Lock()
		eg := cacheGeo[s.ID]
		cacheGeoMu.Unlock()
		if eg != nil {
			geoP.Mostra(eg)
			invito.Hide()
			geoP.box.Show()
		} else {
			impostaParagrafo(geoStato, T("mr_est_geo_invito"), "placeholder")
			geoP.box.Hide()
			invito.Show()
		}
		vuota.Hide()
		risultati.Show()
		schede.SelectIndex(0)
	}
	st.ascolta(tOSINT, aggiornaOSINT)
	st.ascolta(tOSINT, aggiorna)
	st.ascolta(tLavoro, aggiorna)
	st.ascolta(tRisultati, aggiorna)
	st.caricaOSINT()
	aggiorna()
	testa := container.NewVBox(container.NewBorder(nil, nil, nil, strumenti, aiuto), comandi, widget.NewSeparator(), sintesi, erroreScan)
	return container.NewBorder(testa, nil, nil, nil, corpo)
}

func nomiDi(s *audit.Scan) []audit.Name {
	if s.External == nil {
		return nil
	}
	return s.External.Names
}

func motivoModulo(s osint.StatoModulo) string {
	switch s.Reason {
	case "need_key":
		return T("mr_mod_need_key", s.Arg)
	case "need_tool":
		return T("mr_mod_need_tool", s.Arg)
	case "need_confirm":
		return T("mr_mod_need_confirm")
	}
	return s.Reason
}

func costruisciEsposti(e *audit.External) []fyne.CanvasObject {
	if len(e.Exposed) == 0 {
		return []fyne.CanvasObject{paragrafo(T("mr_niente_esposto"), "placeholder")}
	}
	var o []fyne.CanvasObject
	l := []float32{150, 0, 200, 0}
	o = append(o, intestazione(l, "IP", T("mr_nomi"), T("mr_porte"), "CVE"))
	for _, x := range e.Exposed {
		porte := make([]string, len(x.Ports))
		for i, p := range x.Ports {
			porte[i] = strconv.Itoa(p)
		}
		impP := widget.MediumImportance
		for _, p := range x.Ports {
			if p != 80 && p != 443 {
				impP = widget.WarningImportance
			}
		}
		impC := widget.LowImportance
		if len(x.Vulns) > 0 {
			impC = widget.DangerImportance
		}
		nomi := strings.Join(x.Names, ", ")
		if nomi == "" {
			nomi = strings.Join(x.Hostnames, ", ")
		}
		o = append(o, riga(l, cella(x.IP, widget.MediumImportance), cellaPiccola(nomi, widget.LowImportance),
			cella(strings.Join(porte, " "), impP), cellaPiccola(strings.Join(x.Vulns, " "), impC)))
		var det []string
		if len(x.Tags) > 0 {
			det = append(det, strings.Join(x.Tags, ", "))
		}
		if len(x.CPEs) > 0 {
			det = append(det, strings.Join(x.CPEs, " "))
		}
		var srv []string
		for k, v := range x.Services {
			srv = append(srv, k+" "+v)
		}
		sort.Strings(srv)
		det = append(det, srv...)
		det = append(det, T("mr_fonti")+": "+strings.Join(x.Sources, ", "))
		o = append(o, container.NewPadded(cellaPiccola(strings.Join(det, " · "), widget.LowImportance)))
	}
	return o
}

func costruisciPosta(e *audit.External) []fyne.CanvasObject {
	if len(e.Mail) == 0 {
		return []fyne.CanvasObject{paragrafo(T("mr_modulo_non_eseguito"), "placeholder")}
	}
	var o []fyne.CanvasObject
	voce := func(nome, v string) fyne.CanvasObject {
		imp := widget.MediumImportance
		if v == "" {
			v, imp = "—", widget.WarningImportance
		}
		return riga([]float32{110, 0}, cellaPiccola(nome, widget.LowImportance), cella(v, imp))
	}
	for _, m := range e.Mail {
		o = append(o, titoletto(strings.ToUpper(m.Domain)))
		o = append(o, voce("MX", strings.Join(m.MX, ", ")), voce("SPF", m.SPF), voce("DMARC", m.DMARC),
			voce("DKIM", strings.Join(m.DKIM, ", ")), voce("MTA-STS", m.MTASTS), voce("TLS-RPT", m.TLSRPT))
		if m.BIMI != "" {
			o = append(o, voce("BIMI", m.BIMI))
		}
		if len(m.Blacklists) > 0 {
			o = append(o, riga([]float32{110, 0}, cellaPiccola("DNSBL", widget.LowImportance), cella(strings.Join(m.Blacklists, ", "), widget.DangerImportance)))
		}
		o = append(o, widget.NewSeparator())
	}
	return o
}

func costruisciTLS(e *audit.External) []fyne.CanvasObject {
	if len(e.TLS) == 0 {
		return []fyne.CanvasObject{paragrafo(T("mr_tls_vuoto"), "placeholder")}
	}
	var o []fyne.CanvasObject
	l := []float32{0, 120, 0, 150}
	o = append(o, intestazione(l, "HOST", T("mr_scadenza"), T("mr_emittente"), "TLS"))
	for _, x := range e.TLS {
		host := x.Host + ":" + strconv.Itoa(x.Port)
		if x.Error != "" {
			o = append(o, riga([]float32{0, 0}, cella(host, widget.MediumImportance), cellaPiccola(x.Error, widget.WarningImportance)))
			continue
		}
		scad := "—"
		impS := widget.MediumImportance
		if !x.NotAfter.IsZero() {
			scad = x.NotAfter.Local().Format("2006-01-02")
			giorni := int(time.Until(x.NotAfter).Hours() / 24)
			switch {
			case giorni < 0:
				impS = widget.DangerImportance
			case giorni < 21:
				impS = widget.WarningImportance
			}
		}
		impV := widget.MediumImportance
		for _, v := range x.Versions {
			if v == "TLS 1.0" || v == "TLS 1.1" {
				impV = widget.WarningImportance
			}
		}
		o = append(o, riga(l, cella(host, widget.MediumImportance), cella(scad, impS), cellaPiccola(x.Issuer, widget.LowImportance),
			cellaPiccola(strings.Join(x.Versions, " "), impV)))
		var det []string
		if len(x.Weak) > 0 {
			det = append(det, T("mr_cifrari_deboli")+": "+strings.Join(x.Weak, ", "))
		}
		var h []string
		for k := range x.Headers {
			h = append(h, k)
		}
		sort.Strings(h)
		if len(h) > 0 {
			det = append(det, strings.Join(h, ", "))
		}
		if x.Redirects != "" {
			det = append(det, "→ "+x.Redirects)
		}
		if x.Status > 0 {
			det = append(det, "HTTP "+strconv.Itoa(x.Status))
		}
		if len(det) > 0 {
			o = append(o, container.NewPadded(cellaPiccola(strings.Join(det, " · "), widget.LowImportance)))
		}
	}
	return o
}

func costruisciFughe(e *audit.External) []fyne.CanvasObject {
	var o []fyne.CanvasObject
	o = append(o, titoletto(T("mr_mod_lookalikes")))
	if len(e.Lookalikes) == 0 {
		o = append(o, paragrafo(T("mr_nessuno_trovato"), "placeholder"))
	}
	l := []float32{0, 120, 0, 0}
	if len(e.Lookalikes) > 0 {
		o = append(o, intestazione(l, T("mr_dominio"), T("mr_variante"), "A", "MX"))
	}
	for _, x := range e.Lookalikes {
		imp := widget.LowImportance
		if len(x.MX) > 0 {
			imp = widget.WarningImportance
		}
		o = append(o, riga(l, cella(x.Domain, widget.MediumImportance), cellaPiccola(x.Fuzzer, widget.LowImportance),
			cellaPiccola(strings.Join(x.A, " "), widget.LowImportance), cellaPiccola(strings.Join(x.MX, " "), imp)))
	}
	o = append(o, widget.NewSeparator(), titoletto(T("mr_mod_breaches")))
	if len(e.Breaches) == 0 {
		o = append(o, paragrafo(T("mr_nessuno_trovato"), "placeholder"))
	}
	for _, b := range e.Breaches {
		imp := widget.WarningImportance
		if contiene(b.Classes, "Passwords") {
			imp = widget.DangerImportance
		}
		o = append(o, riga([]float32{0, 110, 120}, cella(b.Name, imp), cellaPiccola(b.Date, widget.LowImportance),
			cellaPiccola(T("mr_caselle", len(b.Accounts)), widget.MediumImportance)))
		o = append(o, container.NewPadded(cellaPiccola(strings.Join(b.Accounts, ", ")+" · "+strings.Join(b.Classes, ", "), widget.LowImportance)))
	}
	return o
}

func costruisciModuli(e *audit.External) []fyne.CanvasObject {
	var o []fyne.CanvasObject
	l := []float32{180, 110, 80, 80, 0}
	o = append(o, intestazione(l, T("mr_modulo"), T("mr_stato"), T("mr_elementi"), T("mr_secondi"), ""))
	for _, m := range e.Modules {
		imp := widget.SuccessImportance
		switch m.State {
		case audit.ModSkipped:
			imp = widget.LowImportance
		case audit.ModError:
			imp = widget.DangerImportance
		}
		o = append(o, riga(l, cella(T("mr_mod_"+m.ID), widget.MediumImportance), cella(T("mr_mod_"+m.State), imp),
			cella(strconv.Itoa(m.Items), widget.LowImportance), cella(fmt.Sprintf("%.1f", m.Seconds), widget.LowImportance), cellaPiccola(m.Reason, widget.LowImportance)))
	}
	if len(e.Prefixes) > 0 {
		o = append(o, widget.NewSeparator(), titoletto(T("mr_prefissi")))
		for _, p := range e.Prefixes {
			imp := widget.MediumImportance
			if !p.Declared {
				imp = widget.WarningImportance
			}
			o = append(o, riga([]float32{200, 0}, cella(p.Prefix, imp), cellaPiccola("AS"+strconv.Itoa(p.ASN), widget.LowImportance)))
		}
	}
	if len(e.Networks) > 0 {
		o = append(o, widget.NewSeparator(), titoletto(T("mr_mod_networks")))
		for _, n := range e.Networks {
			imp := widget.MediumImportance
			if !n.InPerimeter {
				imp = widget.LowImportance
			}
			o = append(o, riga([]float32{150, 160, 0, 50}, cella(n.IP, imp), cellaPiccola(n.Prefix, widget.LowImportance),
				cellaPiccola(strings.TrimSpace("AS"+strconv.Itoa(n.ASN)+" "+n.Holder), widget.LowImportance), cellaPiccola(n.Country, widget.LowImportance)))
		}
	}
	return o
}
