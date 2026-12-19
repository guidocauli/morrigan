// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Log della macchina locale: journal per servizio, file di testo, registro
// di sistema (macOS, Windows). Filtri insieme: servizi, programmi, host,
// priorità, periodo, testo incluso ed escluso (anche regex). Righe e
// statistiche in schede; Segui aggiunge le nuove righe (al massimo due
// ridisegni al secondo, solo se ne sono arrivate).

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/logs"
	"github.com/guidocauli/morrigan/internal/osint"
)

var (
	periodiLog = []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 0}
	maxLog     = []int{1000, 5000, 20000, 100000}
)

func impPriorita(p int) widget.Importance {
	switch {
	case p < 0:
		return widget.LowImportance
	case p <= 3:
		return widget.DangerImportance
	case p == 4:
		return widget.WarningImportance
	case p == 5:
		return widget.MediumImportance
	case p == 7:
		return widget.LowImportance
	}
	return widget.MediumImportance
}

func nomePriorita(p int) string {
	if p >= 0 && p < len(logs.NomiPriorita) {
		return logs.NomiPriorita[p]
	}
	return ""
}

func paginaLog() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_log_aiuto"), "placeholder")
	// origini disponibili su questo sistema
	var codici []string
	if runtime.GOOS == "linux" {
		codici = append(codici, logs.Journal)
	}
	codici = append(codici, logs.File)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		codici = append([]string{logs.Sistema}, codici...)
	}
	nomiOrig := make([]string, len(codici))
	for i, c := range codici {
		nomiOrig[i] = T("mr_log_orig_" + c)
	}
	origine := widget.NewSelect(nomiOrig, nil)

	// journal
	servizi := []string{}
	bottServizi := pulsanteLieve(T("mr_log_servizi_tutti"), nil)
	soloAvvio := widget.NewCheck(T("mr_log_solo_avvio"), nil)
	cartella := widget.NewEntry()
	cartella.SetPlaceHolder(T("mr_log_cartella_ph"))
	// file
	var fileNoti []logs.FileLog
	sceltaFile := widget.NewSelect(nil, nil)
	sceltaFile.PlaceHolder = T("mr_log_scegli_file")
	altroFile := widget.NewEntry()
	altroFile.SetPlaceHolder("/var/log/remote/*/auth.log*")
	// registro di sistema (Windows: nomi dei registri)
	registri := widget.NewEntry()
	registri.SetPlaceHolder("System, Application, Security")

	// comuni
	nomiPrio := []string{T("mr_log_prio_tutte")}
	for i, n := range logs.NomiPriorita {
		nomiPrio = append(nomiPrio, T("mr_log_fino_a", strconv.Itoa(i)+" "+n))
	}
	prio := widget.NewSelect(nomiPrio, nil)
	prio.SetSelectedIndex(7) // fino a info
	nomiPer := []string{}
	for _, d := range periodiLog {
		if d == 0 {
			nomiPer = append(nomiPer, T("mr_log_tutto"))
		} else {
			nomiPer = append(nomiPer, durataBreve(d))
		}
	}
	periodo := widget.NewSelect(nomiPer, nil)
	periodo.SetSelectedIndex(1)
	nomiMax := []string{}
	for _, n := range maxLog {
		nomiMax = append(nomiMax, T("mr_log_ultime", n))
	}
	massimo := widget.NewSelect(nomiMax, nil)
	massimo.SetSelectedIndex(1)
	contiene := widget.NewEntry()
	contiene.SetPlaceHolder(T("mr_log_contiene_ph"))
	escludi := widget.NewEntry()
	escludi.SetPlaceHolder(T("mr_log_escludi_ph"))
	regex := widget.NewCheck("Regex", nil)
	maiusc := widget.NewCheck("Aa", nil)
	programma := widget.NewEntry()
	programma.SetPlaceHolder("sshd, kernel")
	host := widget.NewEntry()
	host.SetPlaceHolder(T("mr_log_host_ph"))

	// risultati
	var mu sync.Mutex
	var righe, vista []logs.Voce
	tRighe, tErr, tAvv, tProg, tPer := nuovaTessera(T("mr_log_t_righe")), nuovaTessera(T("mr_log_t_errori")),
		nuovaTessera(T("mr_log_t_avvisi")), nuovaTessera(T("mr_log_t_fonti")), nuovaTessera(T("mr_log_t_periodo"))
	larg := []float32{118, 64, 150, 0}
	lista := widget.NewList(func() int { return len(vista) }, func() fyne.CanvasObject {
		msg := cella("", widget.MediumImportance)
		msg.TextStyle.Monospace = true
		return riga(larg, cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance), cellaPiccola("", widget.LowImportance), msg)
	}, func(i widget.ListItemID, o fyne.CanvasObject) {
		if i >= len(vista) {
			return
		}
		e := vista[i]
		c := o.(*fyne.Container).Objects
		ora := ""
		if !e.Time.IsZero() {
			ora = e.Time.Local().Format("01-02 15:04:05")
		}
		impostaCella(c[0].(*widget.Label), ora, widget.LowImportance)
		impostaCella(c[1].(*widget.Label), nomePriorita(e.Priority), impPriorita(e.Priority))
		chi := e.Program
		if e.Unit != "" && !strings.Contains(e.Unit, string(os.PathSeparator)) {
			chi = e.Unit
		}
		impostaCella(c[2].(*widget.Label), chi, widget.LowImportance)
		imp := widget.MediumImportance
		if e.Priority >= 0 && e.Priority <= 4 {
			imp = impPriorita(e.Priority)
		}
		impostaCella(c[3].(*widget.Label), strings.ReplaceAll(e.Message, "\n", " ⏎ "), imp)
	})
	stats := container.NewVBox()
	stato := paragrafo("", "placeholder")
	vuota := vuoto(T("mr_log_vuota"))
	tabs := schede(
		container.NewTabItem(T("mr_log_righe"), container.NewBorder(intestazione(larg, T("mr_quando"), T("mr_log_prio"), T("mr_log_fonte"), T("mr_log_messaggio")), nil, nil, nil, lista)),
		container.NewTabItem(T("mr_log_statistiche"), scorri(stats)),
	)
	risultati := container.NewBorder(filaTessere(tRighe, tErr, tAvv, tProg, tPer), nil, nil, nil, tabs)
	corpo := container.NewStack(risultati, vuota)
	risultati.Hide()

	var leggi, segui, ferma, esporta *widget.Button
	var annulla context.CancelFunc
	seguendo := false

	filtro := func() (logs.Filtro, error) {
		f := logs.Filtro{Origine: codici[max(0, origine.SelectedIndex())], Priorita: prio.SelectedIndex() - 1,
			Regex: regex.Checked, Maiusc: maiusc.Checked, Host: strings.TrimSpace(host.Text), Max: maxLog[max(0, massimo.SelectedIndex())]}
		if d := periodiLog[max(0, periodo.SelectedIndex())]; d > 0 {
			f.Da = time.Now().Add(-d)
		}
		if t := strings.TrimSpace(contiene.Text); t != "" {
			if f.Regex {
				f.Testo = []string{t}
			} else {
				f.Testo = strings.Fields(t)
			}
		}
		if t := strings.TrimSpace(escludi.Text); t != "" {
			if f.Regex {
				f.Escludi = []string{t}
			} else {
				f.Escludi = strings.Fields(t)
			}
		}
		f.Programmi = listaTesto(programma.Text)
		switch f.Origine {
		case logs.Journal:
			f.Servizi, f.Boot, f.Cartella = append([]string{}, servizi...), soloAvvio.Checked, strings.TrimSpace(cartella.Text)
		case logs.File:
			if t := strings.TrimSpace(altroFile.Text); t != "" {
				f.File = listaTesto(t)
			} else if i := sceltaFile.SelectedIndex(); i >= 0 && i < len(fileNoti) {
				f.File = []string{fileNoti[i].Path}
			}
			if len(f.File) == 0 {
				return f, errTesto("mr_log_err_file")
			}
		case logs.Sistema:
			f.Servizi = listaTesto(registri.Text)
		}
		return f, nil
	}
	// mostra: tessere, righe, statistiche
	mostra := func(inFondo bool) {
		mu.Lock()
		vista = append(vista[:0], righe...)
		mu.Unlock()
		nErr, nAvv := 0, 0
		perFonte, perPrio := map[string]int{}, map[string]int{}
		perOra := map[int][2]int{}
		var primo, ultimo time.Time
		for _, e := range vista {
			switch {
			case e.Priority >= 0 && e.Priority <= 3:
				nErr++
			case e.Priority == 4:
				nAvv++
			}
			chi := e.Program
			if e.Unit != "" && !strings.Contains(e.Unit, string(os.PathSeparator)) {
				chi = e.Unit
			}
			if chi == "" {
				chi = "—"
			}
			perFonte[chi]++
			perPrio[strconv.Itoa(e.Priority)+" "+nomePriorita(e.Priority)]++
			if !e.Time.IsZero() {
				if primo.IsZero() || e.Time.Before(primo) {
					primo = e.Time
				}
				if e.Time.After(ultimo) {
					ultimo = e.Time
				}
				h := e.Time.Local().Hour()
				x := perOra[h]
				if e.Priority >= 0 && e.Priority <= 3 {
					x[1]++
				} else {
					x[0]++
				}
				perOra[h] = x
			}
		}
		tRighe.Numero(len(vista), cAccento)
		tErr.Numero(nErr, cCritico)
		tAvv.Numero(nAvv, cAttenzion)
		tProg.Numero(len(perFonte), cAccento)
		if !primo.IsZero() {
			tPer.Imposta(durataBreve(ultimo.Sub(primo)), cAccento)
		} else {
			tPer.Imposta("—", cTestoDim)
		}
		prioL := ordinaConti(perPrio)
		for i := range prioL {
			p, _ := strconv.Atoi(strings.Fields(prioL[i].Nome)[0])
			prioL[i].Imp = impPriorita(p)
		}
		var ore [][2]float64
		var etOre []string
		for h := 0; h < 24; h++ {
			ore = append(ore, [2]float64{float64(perOra[h][0]), float64(perOra[h][1])})
			etOre = append(etOre, strconv.Itoa(h))
		}
		stats.Objects = []fyne.CanvasObject{
			colonneDue(classifica(T("mr_log_per_fonte"), ordinaConti(perFonte), 20), classifica(T("mr_log_per_prio"), prioL, 8)),
			widget.NewSeparator(), titoletto(T("mr_log_per_ora")), legendaPunti(cOK, T("mr_log_altre"), cCritico, T("mr_log_t_errori")),
			grafico(ore, etOre, 3),
		}
		stats.Refresh()
		lista.Refresh()
		if inFondo && len(vista) > 0 {
			lista.ScrollToBottom()
		}
		if len(vista) == 0 {
			vuota.(*fyne.Container).Objects[1].(*widget.Label).SetText(T("mr_log_nessuna_riga"))
			vuota.Show()
			risultati.Hide()
		} else {
			vuota.Hide()
			risultati.Show()
		}
	}
	stop := func() {
		if annulla != nil {
			annulla()
			annulla = nil
		}
	}
	finito := func() {
		abilita(leggi, true)
		abilita(segui, true)
		ferma.Hide()
		seguendo = false
	}
	leggi = pulsante(T("mr_log_leggi"), func() {
		f, err := filtro()
		if err != nil {
			impostaParagrafo(stato, messaggio(err), "error")
			return
		}
		stop()
		ctx, a := context.WithCancel(context.Background())
		annulla = a
		abilita(leggi, false)
		abilita(segui, false)
		ferma.Show()
		impostaParagrafo(stato, T("mr_log_lettura"), "placeholder")
		inizio := time.Now()
		go func() {
			l, err := logs.Leggi(ctx, f)
			nelThread(func() {
				finito()
				if ctx.Err() != nil {
					impostaParagrafo(stato, T("mr_annullato"), "warning")
					return
				}
				mu.Lock()
				righe = l
				mu.Unlock()
				t := T("mr_log_lette", len(l), durata(time.Since(inizio)))
				col := fyne.ThemeColorName("placeholder")
				var avv *logs.Avviso
				switch {
				case errors.As(err, &avv):
					t += " · " + primaRiga(avv.Testo)
					col = "warning"
				case err != nil:
					t = messaggio(err)
					col = "error"
				}
				if len(l) == f.Max {
					t += " · " + T("mr_log_troncate", f.Max)
				}
				impostaParagrafo(stato, t, col)
				mostra(true)
			})
		}()
	})
	segui = pulsanteLieve(T("mr_log_segui"), func() {
		f, err := filtro()
		if err != nil {
			impostaParagrafo(stato, messaggio(err), "error")
			return
		}
		if f.Origine == logs.Sistema {
			impostaParagrafo(stato, T("mr_log_segui_no"), "warning")
			return
		}
		stop()
		ctx, a := context.WithCancel(context.Background())
		annulla = a
		seguendo = true
		abilita(leggi, false)
		abilita(segui, false)
		ferma.Show()
		impostaParagrafo(stato, T("mr_log_seguendo"), "success")
		nuove := 0
		go func() {
			// prima le ultime righe (come tail -f), poi quelle nuove
			l, _ := logs.Leggi(ctx, f)
			mu.Lock()
			righe = l
			nuove = 1
			mu.Unlock()
			err := logs.Segui(ctx, f, func(e logs.Voce) {
				mu.Lock()
				righe = append(righe, e)
				if len(righe) > f.Max {
					righe = righe[len(righe)-f.Max:]
				}
				nuove++
				mu.Unlock()
			})
			nelThread(func() {
				finito()
				if err != nil {
					impostaParagrafo(stato, messaggio(err), "error")
				} else {
					impostaParagrafo(stato, T("mr_log_fermato"), "placeholder")
				}
			})
		}()
		// due ridisegni al secondo al massimo, solo con righe nuove
		go func() {
			t := time.NewTicker(500 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					mu.Lock()
					n := nuove
					nuove = 0
					mu.Unlock()
					if n > 0 {
						nelThread(func() { mostra(true) })
					}
				}
			}
		}()
	})
	ferma = pulsanteLieve(T("mr_ferma"), stop)
	ferma.Hide()
	esporta = pulsanteLieve(T("mr_log_esporta"), func() {
		if len(vista) == 0 {
			return
		}
		copia := append([]logs.Voce(nil), vista...)
		salvaFile(T("mr_log_esporta"), "morrigan-log.txt", []filtroFile{{T("mr_filtro_testo"), []string{".txt", ".log"}}}, func(p string) {
			w, err := os.Create(p)
			if err != nil {
				st.mostraErrore(err)
				return
			}
			defer w.Close()
			for _, e := range copia {
				ora := ""
				if !e.Time.IsZero() {
					ora = e.Time.Local().Format(time.RFC3339)
				}
				fmt.Fprintf(w, "%s %s %s[%s] %s: %s\n", ora, e.Host, e.Program, nomePriorita(e.Priority), e.Unit, e.Message)
			}
		})
	})
	lista.OnSelected = func(i widget.ListItemID) {
		if i < len(vista) {
			dettaglioLog(vista[i], func(serv, prog string) {
				if serv != "" && codici[max(0, origine.SelectedIndex())] == logs.Journal {
					servizi = []string{serv}
					bottServizi.SetText(T("mr_log_servizi_n", serv))
				} else if prog != "" {
					programma.SetText(prog)
				}
				if !seguendo {
					leggi.OnTapped()
				}
			})
		}
		lista.UnselectAll()
	}
	for _, e := range []*widget.Entry{contiene, escludi, programma, host, altroFile, cartella, registri} {
		e.OnSubmitted = func(string) {
			if !seguendo && leggi.Disabled() == false {
				leggi.OnTapped()
			}
		}
	}
	bottServizi.OnTapped = func() {
		sceltaServizi(strings.TrimSpace(cartella.Text), servizi, func(l []string) {
			servizi = l
			switch len(l) {
			case 0:
				bottServizi.SetText(T("mr_log_servizi_tutti"))
			case 1:
				bottServizi.SetText(T("mr_log_servizi_n", l[0]))
			default:
				bottServizi.SetText(T("mr_log_servizi_n", strconv.Itoa(len(l))))
			}
		})
	}

	// righe dei controlli per origine
	rigaJournal := container.NewBorder(nil, nil, container.NewHBox(bottServizi, soloAvvio), nil, campoPercorso(cartella, modoCartella, T("mr_log_cartella_ph"), nil))
	rigaFile := container.NewGridWithColumns(2, sceltaFile, campoPercorso(altroFile, modoFile, T("mr_log_scegli_file"), nil))
	rigaSistema := container.NewBorder(nil, nil, widget.NewLabel(T("mr_log_registri")), nil, registri)
	aggiornaOrigine := func() {
		rigaJournal.Hide()
		rigaFile.Hide()
		rigaSistema.Hide()
		switch codici[max(0, origine.SelectedIndex())] {
		case logs.Journal:
			rigaJournal.Show()
		case logs.File:
			rigaFile.Show()
			if fileNoti == nil {
				fileNoti = logs.FileDisponibili()
				var voci []string
				for _, x := range fileNoti {
					v := x.Path + "  (" + dimensione(x.Size) + ")"
					if !x.Readable {
						v += " · " + T("mr_log_non_leggibile")
					}
					voci = append(voci, v)
				}
				sceltaFile.SetOptions(voci)
			}
		case logs.Sistema:
			if runtime.GOOS == "windows" {
				rigaSistema.Show()
			}
		}
	}
	origine.OnChanged = func(string) { aggiornaOrigine() }
	def := logs.OrigineDefault()
	for i, c := range codici {
		if c == def {
			origine.SetSelectedIndex(i)
		}
	}
	aggiornaOrigine()

	// origine e pulsanti sempre visibili; i filtri si possono chiudere
	testaOrig := container.NewBorder(nil, nil, nil, container.NewHBox(ferma, esporta, segui, leggi), campo(T("mr_log_origine"), origine))
	filtri := container.NewVBox(
		rigaJournal, rigaFile, rigaSistema,
		container.NewGridWithColumns(3, campo(T("mr_log_priorita"), prio), campo(T("mr_log_periodo"), periodo), campo(T("mr_log_righe_max"), massimo)),
		container.NewGridWithColumns(2,
			campo(T("mr_log_contiene"), container.NewBorder(nil, nil, nil, container.NewHBox(regex, maiusc), contiene)),
			campo(T("mr_log_escludi"), escludi)),
		container.NewGridWithColumns(2, campo(T("mr_log_programma"), programma), campo(T("mr_log_host"), host)),
	)
	avanzate := widget.NewAccordion(widget.NewAccordionItem(T("mr_log_filtri"), filtri))
	avanzate.Open(0)
	return container.NewBorder(container.NewVBox(aiuto, testaOrig, avanzate, stato, widget.NewSeparator()), nil, nil, nil, corpo)
}

func durataBreve(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		if n := int(d.Hours()/24 + 0.5); n != 1 {
			return T("mr_giorni", n)
		}
		return T("mr_un_giorno")
	case d >= time.Hour:
		if n := int(d.Hours() + 0.5); n != 1 {
			return T("mr_ore", n)
		}
		return T("mr_un_ora")
	case d >= time.Minute:
		return T("mr_minuti", int(d.Minutes()+0.5))
	}
	return T("mr_secondi_n", int(d.Seconds()))
}

func dimensione(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f kB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// dettaglioLog: la riga intera con tutti i campi; filtri rapidi.
func dettaglioLog(e logs.Voce, filtra func(servizio, programma string)) {
	c := container.NewVBox()
	voce := func(n, v string) {
		if v != "" {
			c.Add(riga([]float32{150, 0}, cellaPiccola(n, widget.LowImportance), cella(v, widget.MediumImportance)))
		}
	}
	if !e.Time.IsZero() {
		voce(T("mr_quando"), e.Time.Local().Format("2006-01-02 15:04:05.000"))
	}
	voce(T("mr_log_prio"), nomePriorita(e.Priority))
	voce("HOST", e.Host)
	voce(T("mr_log_servizio"), e.Unit)
	voce(T("mr_log_programma"), e.Program)
	if e.PID > 0 {
		voce("PID", strconv.Itoa(e.PID))
	}
	msg := widget.NewLabel(e.Message)
	msg.Wrapping = fyne.TextWrapWord
	msg.TextStyle.Monospace = true
	c.Add(widget.NewSeparator())
	c.Add(msg)
	if len(e.Fields) > 0 {
		var k []string
		for x := range e.Fields {
			if x != "MESSAGE" {
				k = append(k, x)
			}
		}
		sort.Strings(k)
		campi := container.NewVBox()
		for _, x := range k {
			campi.Add(riga([]float32{230, 0}, cellaPiccola(x, widget.LowImportance), cellaPiccola(e.Fields[x], widget.MediumImportance)))
		}
		c.Add(widget.NewAccordion(widget.NewAccordionItem(T("mr_log_campi", len(k)), campi)))
	}
	var azioni []fyne.CanvasObject
	if e.Unit != "" && !strings.Contains(e.Unit, string(os.PathSeparator)) {
		azioni = append(azioni, pulsanteLieve(T("mr_log_solo_servizio"), func() { nav.Chiudi(); filtra(e.Unit, "") }))
	}
	if e.Program != "" {
		azioni = append(azioni, pulsanteLieve(T("mr_log_solo_programma"), func() { nav.Chiudi(); filtra("", e.Program) }))
	}
	azioni = append(azioni, pulsanteLieve(T("mr_copia"), func() { st.win.Clipboard().SetContent(e.Message) }))
	// gli indirizzi nel messaggio: verso porte, mappa, indicatori
	if ip := osint.IndirizziDaTesto(e.Message); len(ip) > 0 {
		c.Add(widget.NewSeparator())
		for i, x := range ip {
			if i >= 5 {
				break
			}
			c.Add(container.NewBorder(nil, nil, cella(x, widget.MediumImportance), nil, container.NewHBox(collegamentiRisorsa(x)...)))
		}
	}
	titolo := T("mr_log_riga")
	if !e.Time.IsZero() {
		titolo += " · " + e.Time.Local().Format("15:04:05")
	}
	nav.Apri(titolo, vistaDettaglio(azioni, container.NewVScroll(c)))
}

// sceltaServizi: le unità del journal da mostrare, con la ricerca.
func sceltaServizi(cartella string, scelti []string, fatto func([]string)) {
	stato := paragrafo(T("mr_log_carico_servizi"), "placeholder")
	cerca := widget.NewEntry()
	cerca.SetPlaceHolder(T("mr_log_cerca_servizio"))
	sel := map[string]bool{}
	for _, s := range scelti {
		sel[s] = true
	}
	var tutti, vista []string
	lista := widget.NewList(func() int { return len(vista) }, func() fyne.CanvasObject { return widget.NewCheck("", nil) },
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i >= len(vista) {
				return
			}
			c := o.(*widget.Check)
			n := vista[i]
			c.OnChanged = nil
			c.SetText(n)
			c.SetChecked(sel[n])
			c.OnChanged = func(v bool) { sel[n] = v }
		})
	filtra := func() {
		f := strings.ToLower(cerca.Text)
		vista = vista[:0]
		for _, s := range tutti {
			if f == "" || strings.Contains(strings.ToLower(s), f) {
				vista = append(vista, s)
			}
		}
		lista.Refresh()
	}
	cerca.OnChanged = func(string) { filtra() }
	d := dialog.NewCustomConfirm(T("mr_log_servizi"), T("mr_log_applica"), T("mr_annulla"),
		container.NewBorder(container.NewVBox(cerca, stato), nil, nil, nil, lista), func(ok bool) {
			if !ok {
				return
			}
			var l []string
			for k, v := range sel {
				if v {
					l = append(l, k)
				}
			}
			sort.Strings(l)
			fatto(l)
		}, st.win)
	d.Resize(fyne.NewSize(480, 520))
	d.Show()
	go func() {
		ctx, a := context.WithTimeout(context.Background(), 30*time.Second)
		defer a()
		l, err := logs.Servizi(ctx, cartella)
		nelThread(func() {
			if err != nil {
				impostaParagrafo(stato, messaggio(err), "error")
				return
			}
			impostaParagrafo(stato, T("mr_log_n_servizi", len(l)), "placeholder")
			tutti = l
			filtra()
		})
	}()
}
