// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Programmati: il timer del sistema e gli scan da ripetere (scoperta della
// LAN, port scan, audit locale), con notifica dei cambiamenti.

package main

import (
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/osint"
	"github.com/guidocauli/morrigan/internal/timer"
)

func paginaProgrammati() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_programmati_aiuto"), "placeholder")

	// --- timer ---
	timerTesto := paragrafo("", "placeholder")
	timerBott := pulsanteLieve("", nil)
	rigaTimer := container.NewBorder(nil, nil, nil, timerBott, timerTesto)

	// --- nuovo scan programmato ---
	tipi := []string{audit.KindARP, audit.KindPorts, audit.KindLocal}
	nomiTipi := []string{T("mr_tipo_arp"), T("mr_tipo_ports"), T("mr_tipo_local")}
	// a tendina: una fila di opzioni non va a capo e allargava la pagina
	tipo := widget.NewSelect(nomiTipi, nil)
	rete := widget.NewSelect(nil, nil)
	rete.PlaceHolder = T("mr_nessuna_rete")
	bersaglio := widget.NewEntry()
	bersaglio.SetPlaceHolder("192.168.1.10 · 10.0.0.0/24")
	nomiProfili := make([]string, len(profili))
	for i, p := range profili {
		nomiProfili[i] = T("mr_profilo_" + p)
	}
	profilo := widget.NewSelect(nomiProfili, nil)
	profilo.SetSelectedIndex(1)
	porte := widget.NewEntry()
	porte.SetPlaceHolder("22,80,443")
	frequenze := audit.Intervals
	nomiFreq := make([]string, len(frequenze))
	for i, f := range frequenze {
		nomiFreq[i] = T("mr_ogni_" + strconv.Itoa(f))
	}
	// a tendina: una fila di opzioni non va a capo e allargava la pagina
	freq := widget.NewSelect(nomiFreq, nil)
	freq.SetSelected(nomiFreq[1])
	notifica := widget.NewCheck(T("mr_notifica_cambi"), nil)
	notifica.SetChecked(true)

	campoRete := campo(T("mr_bersaglio"), rete)
	campoBers := campo(T("mr_bersaglio"), bersaglio)
	campoProf := campo(T("mr_profilo"), profilo)
	campoPorte := campo(T("mr_porte_opz"), porte)
	dettagli := grigliaColonne(3, campoRete, campoBers, campoProf, campoPorte)
	scegliTipo := func() string {
		for i, n := range nomiTipi {
			if n == tipo.Selected {
				return tipi[i]
			}
		}
		return audit.KindARP
	}
	mostraCampi := func() {
		k := scegliTipo()
		vis := func(o fyne.CanvasObject, si bool) {
			if si {
				o.Show()
			} else {
				o.Hide()
			}
		}
		vis(campoRete, k == audit.KindARP)
		vis(campoBers, k == audit.KindPorts)
		vis(campoProf, k == audit.KindPorts)
		vis(campoPorte, k == audit.KindPorts)
		vis(dettagli, k != audit.KindLocal)
		dettagli.Refresh()
	}
	tipo.OnChanged = func(string) { mostraCampi() }
	tipo.SetSelected(nomiTipi[0])
	aggiungi := pulsante(T("mr_aggiungi"), func() {
		k := scegliTipo()
		p := audit.Schedule{Kind: k, Enabled: true, Notify: notifica.Checked, Every: frequenze[1]}
		for i, n := range nomiFreq {
			if n == freq.Selected {
				p.Every = frequenze[i]
			}
		}
		switch k {
		case audit.KindARP:
			i := rete.SelectedIndex()
			if i < 0 || i >= len(st.Reti) {
				return
			}
			p.Target = st.Reti[i].CIDR
		case audit.KindPorts:
			p.Target = strings.Join(strings.FieldsFunc(bersaglio.Text, func(r rune) bool { return r == ',' || r == ' ' }), " ")
			if p.Target == "" {
				return
			}
			p.Profile = profili[max(0, profilo.SelectedIndex())]
			p.Ports = strings.TrimSpace(porte.Text)
		}
		st.salvaProgrammato(p)
		bersaglio.SetText("")
	})
	nuovo := container.NewVBox(titoletto(T("mr_nuovo_programmato")), tipo, dettagli,
		container.NewBorder(nil, nil, titoletto(T("mr_frequenza")), aCapo(notifica, aggiungi), freq))

	// --- elenco ---
	elenco := container.NewVBox()
	inCorso := paragrafo("", "primary")
	aggiorna := func() {
		if st.Timer.Installed {
			impostaParagrafo(timerTesto, T("mr_timer_si", st.Timer.Mechanism, timer.Minuti), "success")
			timerBott.SetText(T("mr_timer_rimuovi"))
			timerBott.OnTapped = func() { st.cambiaTimer(false) }
		} else {
			impostaParagrafo(timerTesto, T("mr_timer_no", st.Timer.Mechanism), "warning")
			timerBott.SetText(T("mr_timer_installa"))
			timerBott.OnTapped = func() { st.cambiaTimer(true) }
		}
		voci := make([]string, len(st.Reti))
		for i, r := range st.Reti {
			voci[i] = r.Interface + " · " + r.CIDR
		}
		rete.Options = voci
		if rete.SelectedIndex() < 0 && len(voci) > 0 {
			rete.SetSelectedIndex(0)
		}
		rete.Refresh()
		if st.InCorsoOra {
			impostaParagrafo(inCorso, T("mr_programmato_in_corso"), "primary")
		} else {
			impostaParagrafo(inCorso, "", "primary")
		}
		elenco.Objects = nil
		for _, p := range st.Programmi {
			elenco.Add(schedaProgrammato(p))
		}
		if len(st.Programmi) == 0 {
			elenco.Add(testo("—", cTestoDim, 0))
		}
		elenco.Refresh()
	}
	st.ascolta(tProgr, aggiorna)
	st.ascolta(tBase, aggiorna)
	aggiorna()
	mostraCampi()

	// --- recipe ---
	ricette := container.NewVBox()
	aggiornaRicette := func() {
		ricette.Objects = nil
		for _, r := range st.Ricette {
			ricette.Add(schedaRecipe(r))
		}
		ricette.Refresh()
	}
	st.ascolta(tOSINT, aggiornaRicette)
	st.ascolta(tLavoro, aggiornaRicette)
	if st.Ricette == nil {
		st.caricaOSINT()
	}
	aggiornaRicette()
	testaRic := container.NewBorder(nil, nil, titoletto(T("mr_recipe_titolo")), pulsanteLieve(T("mr_rec_nuova"), procRecipe))
	contenuto := container.NewVBox(elenco, widget.NewSeparator(), testaRic, paragrafo(T("mr_recipe_aiuto"), "placeholder"), ricette)
	testa := container.NewVBox(aiuto, rigaTimer, widget.NewSeparator(), nuovo, widget.NewSeparator(),
		titoletto(T("mr_programmati")), inCorso)
	return container.NewBorder(testa, nil, nil, nil, container.NewVScroll(contenuto))
}

// schedaRecipe: una recipe con la cadenza, le notifiche e l'ultimo giro.
func schedaRecipe(r osint.Recipe) fyne.CanvasObject {
	tit := r.Name + " · " + T("mr_tipo_"+r.Kind)
	if r.Perimeter != "" {
		tit += " · " + r.Perimeter
	}
	// il titolo (con bersaglio e porte, anche lunghi) si tronca con i puntini
	nome := widget.NewLabel(tit)
	nome.Truncation = fyne.TextTruncateEllipsis
	nomiFreq := make([]string, len(osint.Cadenze))
	scelta := 0
	for i, c := range osint.Cadenze {
		nomiFreq[i] = T("mr_ogni_" + strconv.Itoa(c))
		// le predefinite girano col timer solo dopo averle salvate
		if c == r.Every && !r.Builtin {
			scelta = i
		}
	}
	freq := widget.NewSelect(nomiFreq, nil)
	freq.SetSelectedIndex(scelta)
	freq.OnChanged = func(string) {
		q := r
		q.Every = osint.Cadenze[max(0, freq.SelectedIndex())]
		if q.Kind == audit.KindExternal && q.Perimeter == "" && q.Every > 0 {
			// programmata: serve un perimetro fisso
			q.Perimeter = st.PerimetroScelto
		}
		if err := osint.SaveRecipe(st.dir, &q); err != nil {
			st.mostraErrore(err)
		}
		st.caricaOSINT()
	}
	notif := widget.NewCheck(T("mr_notifiche"), func(v bool) {
		if v == r.Notify {
			return
		}
		q := r
		q.Notify = v
		if err := osint.SaveRecipe(st.dir, &q); err != nil {
			st.mostraErrore(err)
		}
		st.caricaOSINT()
	})
	notif.SetChecked(r.Notify)
	s := st.StatiRicette[r.Name]
	ultimo := T("mr_mai_eseguito")
	col := fyne.ThemeColorName("placeholder")
	if !s.Last.IsZero() {
		ultimo = T("mr_ultimo_giro", quando(s.Last))
	}
	if s.LastErr != "" {
		ultimo += " · " + T("mr_errore") + ": " + primaRiga(s.LastErr)
		col = "error"
	}
	// il perimetro scelto nella pagina Esterno solo per le recipe che non ne hanno uno
	per := ""
	if r.Perimeter == "" {
		per = st.PerimetroScelto
	}
	ora := pulsanteLieve(T("mr_esegui_ora"), func() { st.avviaRecipe(r.Name, per) })
	abilita(ora, st.Lavoro == nil && (r.Kind != audit.KindExternal || r.Perimeter != "" || st.PerimetroScelto != ""))
	apri := pulsanteLieve(T("mr_apri"), func() { st.apri(s.LastID) })
	if s.LastID == "" {
		apri.Hide()
	}
	togli := pulsanteLieve(T("mr_elimina"), func() {
		if err := osint.DeleteRecipe(st.dir, r.Name); err != nil {
			st.mostraErrore(err)
		}
		st.caricaOSINT()
	})
	if r.Builtin {
		togli.Hide()
	}
	destra := aCapo(freq, notif, ora, apri, togli)
	sinistra := container.NewVBox(nome, paragrafo(ultimo, col))
	return container.NewVBox(sfondo(cSuperf, container.NewBorder(nil, nil, nil, destra, sinistra)), widget.NewSeparator())
}

func schedaProgrammato(p audit.Schedule) fyne.CanvasObject {
	tit := T("mr_tipo_" + p.Kind)
	if p.Target != "" {
		tit += " · " + p.Target
	}
	if p.Kind == audit.KindPorts {
		tit += " · " + T("mr_profilo_"+p.Profile)
		if p.Ports != "" {
			tit += " · " + p.Ports
		}
	}
	// il titolo (con bersaglio e porte, anche lunghi) si tronca con i puntini
	nome := widget.NewLabel(tit)
	nome.Truncation = fyne.TextTruncateEllipsis
	ogni := testo(T("mr_ogni_"+strconv.Itoa(p.Every)), cAccento, 0)
	ultimo := T("mr_mai_eseguito")
	col := fyne.ThemeColorName("placeholder")
	if !p.Last.IsZero() {
		ultimo = T("mr_ultimo_giro", quando(p.Last))
	}
	if p.LastErr != "" {
		ultimo += " · " + T("mr_errore") + ": " + primaRiga(p.LastErr)
		col = "error"
	}
	attivo := widget.NewCheck(T("mr_attivo"), nil)
	attivo.SetChecked(p.Enabled)
	attivo.OnChanged = func(v bool) {
		q := p
		q.Enabled = v
		st.salvaProgrammato(q)
	}
	notif := widget.NewCheck(T("mr_notifiche"), nil)
	notif.SetChecked(p.Notify)
	notif.OnChanged = func(v bool) {
		q := p
		q.Notify = v
		st.salvaProgrammato(q)
	}
	ora := pulsanteLieve(T("mr_esegui_ora"), func() { st.eseguiOra(p.ID) })
	abilita(ora, !st.InCorsoOra)
	apri := pulsanteLieve(T("mr_apri"), func() { st.apri(p.LastID) })
	if p.LastID == "" {
		apri.Hide()
	}
	togli := pulsanteLieve(T("mr_elimina"), func() { st.togliProgrammato(p.ID) })
	destra := aCapo(attivo, notif, ora, apri, togli)
	sinistra := container.NewVBox(container.NewBorder(nil, nil, nil, ogni, nome), paragrafo(ultimo, col))
	return container.NewVBox(sfondo(cSuperf, container.NewBorder(nil, nil, nil, destra, sinistra)), widget.NewSeparator())
}
