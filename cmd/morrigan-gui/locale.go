// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Questa macchina: audit locale (servizi in ascolto e loro esposizione,
// firewall, sshd, account, kernel, SUID), i pacchetti dei servizi con i
// loro CVE, i cambiamenti dal precedente.

package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
)

func paginaLocale() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_locale_aiuto"), "placeholder")
	priv := widget.NewCheck(T("mr_con_privilegi"), nil)
	var esegui *widget.Button
	esegui = pulsante(T("mr_esegui_audit"), func() {
		st.avvia(audit.Options{Kind: audit.KindLocal, Privileged: priv.Checked})
	})
	var cveBott *widget.Button
	cveBott = pulsanteLieve(T("mr_cve_cerca"), func() {
		if s := st.Risultati[audit.KindLocal]; s != nil {
			st.avviaCVE(s.ID, audit.KindLocal, !s.CVEChecked.IsZero())
		}
	})
	comandi := aCapo(priv, esegui, cveBott)
	sintesi := paragrafo("", "placeholder")
	erroreScan := paragrafo("", "error")
	rilievi, pacchetti, socket, suid, stat := container.NewVBox(), container.NewVBox(), container.NewVBox(), container.NewVBox(), container.NewVBox()
	tCrit, tAtt, tSock, tTutti, tPacc, tSuid := nuovaTessera(T("mr_acc_t_critici")), nuovaTessera(T("mr_est_t_attenzione")), nuovaTessera(T("mr_loc_t_socket")),
		nuovaTessera(T("mr_loc_t_esposti")), nuovaTessera(T("mr_loc_t_pacchetti_cve")), nuovaTessera("SUID")
	tabs := schede(
		container.NewTabItem(T("mr_scheda_rilievi"), scorri(rilievi)),
		container.NewTabItem(T("mr_loc_scheda_socket"), scorri(socket)),
		container.NewTabItem(T("mr_loc_scheda_pacchetti"), scorri(pacchetti)),
		container.NewTabItem("SUID", scorri(suid)),
		container.NewTabItem(T("mr_log_statistiche"), scorri(stat)),
	)
	scorriRis := container.NewBorder(filaTessere(tCrit, tAtt, tSock, tTutti, tPacc, tSuid), nil, nil, nil, tabs)
	vuota := vuoto(T("mr_locale_vuota"))
	corpo := container.NewStack(scorriRis, vuota)

	ultimo := ""
	aggiorna := func() {
		abilita(esegui, st.Lavoro == nil)
		if !st.Privilegi() {
			priv.SetChecked(false)
			priv.Disable()
		} else {
			priv.Enable()
		}
		s := st.Risultati[audit.KindLocal]
		abilita(cveBott, st.Lavoro == nil && s != nil && s.Error == "")
		if s == nil {
			impostaParagrafo(sintesi, "", "placeholder")
			impostaParagrafo(erroreScan, "", "error")
			vuota.Show()
			scorriRis.Hide()
			ultimo = ""
			return
		}
		if s.CVEChecked.IsZero() {
			cveBott.SetText(T("mr_cve_cerca"))
		} else {
			cveBott.SetText(T("mr_cve_aggiorna"))
		}
		crit, att := 0, 0
		for _, f := range s.Findings {
			switch f.Severity {
			case audit.Critical:
				crit++
			case audit.Warning:
				att++
			}
		}
		pv := T("mr_non_privilegiato")
		if s.Privileged {
			pv = T("mr_privilegiato")
		}
		t := T("mr_ultimo", quando(s.Started), s.Machine) + " · " + pv + " · " + T("mr_sintesi_locale", crit, att)
		if c := s.Changes; c == nil {
			t += " · " + T("mr_primo_scan")
		} else {
			t += " · " + T("mr_cambi_locale", len(c.NewFindings), len(c.Resolved))
		}
		impostaParagrafo(sintesi, t, "placeholder")
		impostaParagrafo(erroreScan, strings.TrimSpace(s.Error+"\n"+s.CVEError), "error")
		chiave := fmt.Sprintf("%s|%v", s.ID, s.CVEChecked)
		if chiave == ultimo {
			return
		}
		ultimo = chiave
		rilievi.Objects = costruisciRilievi(s)
		rilievi.Refresh()
		pacchetti.Objects = costruisciPacchetti(s)
		pacchetti.Refresh()
		socket.Objects = costruisciSocket(s)
		socket.Refresh()
		suid.Objects = costruisciSuid(s)
		suid.Refresh()
		// tessere e statistiche
		esposti, conCVE := 0, 0
		perProc, perEsp, perGrav := map[string]int{}, map[string]int{}, map[string]int{}
		for _, k := range s.Sockets {
			if k.Exposure == "all" {
				esposti++
			}
			p := k.Process
			if p == "" {
				p = "—"
			}
			perProc[p]++
			perEsp[T("mr_esp_"+k.Exposure)]++
		}
		for _, k := range s.Packages {
			for _, c := range k.CVEs {
				if !c.Fixed {
					conCVE++
					break
				}
			}
		}
		for _, f := range s.Findings {
			perGrav[T("mr_grav_"+f.Severity)]++
		}
		tCrit.Numero(crit, cCritico)
		tAtt.Numero(att, cAttenzion)
		tSock.Numero(len(s.Sockets), cAccento)
		tTutti.Numero(esposti, cAttenzion)
		tPacc.Numero(conCVE, cCritico)
		tSuid.Numero(len(s.Suid), cAccento)
		stat.Objects = []fyne.CanvasObject{
			colonneDue(classifica(T("mr_loc_per_processo"), ordinaConti(perProc), 15), classifica(T("mr_loc_per_esposizione"), ordinaConti(perEsp), 5)),
			widget.NewSeparator(), classifica(T("mr_loc_per_gravita"), ordinaConti(perGrav), 5),
		}
		stat.Refresh()
		vuota.Hide()
		scorriRis.Show()
		tabs.SelectIndex(0)
	}
	st.ascolta(tBase, aggiorna)
	st.ascolta(tLavoro, aggiorna)
	st.ascolta(tRisultati, aggiorna)
	aggiorna()
	testa := container.NewVBox(aiuto, comandi, widget.NewSeparator(), sintesi, erroreScan)
	return container.NewBorder(testa, nil, nil, nil, corpo)
}

// costruisciPacchetti: i pacchetti dei servizi con i loro CVE.
func costruisciPacchetti(s *audit.Scan) []fyne.CanvasObject {
	var o []fyne.CanvasObject
	if len(s.Packages) == 0 {
		return []fyne.CanvasObject{paragrafo(T("mr_pacchetti_nessuno"), "placeholder")}
	}
	larghezzeP := []float32{260, 0, 0}
	o = append(o, intestazione(larghezzeP, T("mr_pacchetto"), T("mr_programmi"), "CVE"))
	for _, k := range s.Packages {
		k := k
		var aperti []audit.CVE
		for _, c := range k.CVEs {
			if !c.Fixed {
				aperti = append(aperti, c)
			}
		}
		sort.SliceStable(aperti, func(i, j int) bool { return aperti[i].Score > aperti[j].Score })
		cve := cella("", widget.LowImportance)
		if len(aperti) > 0 {
			impostaCella(cve, T("mr_cve_pacchetto", len(aperti), aperti[0].ID, fmt.Sprintf("%.1f", aperti[0].Score)), impCVE(aperti[0].Severity))
		} else if !s.CVEChecked.IsZero() {
			impostaCella(cve, T("mr_cve_porta_nessuno"), widget.LowImportance)
		}
		prog := strings.Join(k.Programs, ", ") + " · " + strings.Join(k.Sockets, ", ")
		r := riga(larghezzeP, cella(k.Name+" "+k.Version, widget.MediumImportance), cellaPiccola(prog, impGravita(map[string]string{"all": "warning"}[k.Exposure])), cve)
		if len(aperti) > 0 {
			vai := pulsanteLieve("→", func() {
				st.FonteCVE = audit.KindLocal
				st.FiltroCVE = k.Name
				st.avvisa(tCVE)
				st.vaiPagina("cve")
			})
			o = append(o, container.NewBorder(nil, nil, nil, vai, r))
		} else {
			o = append(o, r)
		}
	}
	if s.CVEChecked.IsZero() {
		o = append(o, paragrafo(T("mr_cve_mai"), "placeholder"))
	}
	return o
}

// costruisciSocket: i socket in ascolto con il processo e l'esposizione.
func costruisciSocket(s *audit.Scan) []fyne.CanvasObject {
	larghezzeS := []float32{70, 260, 0, 160}
	o := []fyne.CanvasObject{intestazione(larghezzeS, "PROTO", T("mr_indirizzo"), T("mr_processo"), T("mr_esposizione"))}
	for _, k := range s.Sockets {
		proc := k.Process
		if k.PID > 0 {
			proc += " (" + strconv.Itoa(k.PID) + ")"
		}
		if proc == "" {
			proc = "—"
		}
		imp := widget.LowImportance
		if k.Exposure == "all" {
			imp = widget.WarningImportance
		}
		ind := k.Address + ":" + strconv.Itoa(k.Port)
		if strings.Contains(k.Address, ":") {
			ind = "[" + k.Address + "]:" + strconv.Itoa(k.Port)
		}
		o = append(o, riga(larghezzeS, cella(k.Proto, widget.MediumImportance), cella(ind, widget.MediumImportance), cella(proc, widget.MediumImportance), cella(T("mr_esp_"+k.Exposure), imp)))
	}
	return o
}

// costruisciSuid: i file SUID e SGID.
func costruisciSuid(s *audit.Scan) []fyne.CanvasObject {
	if len(s.Suid) == 0 {
		return []fyne.CanvasObject{paragrafo(T("mr_nessun_dato"), "placeholder")}
	}
	// a capo (i percorsi lunghi non allargano la pagina) e copiabili
	tutto := strings.Join(s.Suid, "\n")
	return []fyne.CanvasObject{
		container.NewBorder(nil, nil, nil, bottoneCopia(func() string { return tutto }), paragrafo(T("mr_suid_conta", len(s.Suid)), "placeholder")),
		testoMono(tutto)}
}
