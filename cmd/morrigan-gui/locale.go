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
	comandi := container.NewHBox(priv, esegui, cveBott)
	sintesi := paragrafo("", "placeholder")
	erroreScan := paragrafo("", "error")
	elenco := container.NewVBox()
	scorri := container.NewVScroll(elenco)
	vuota := vuoto(T("mr_locale_vuota"))
	corpo := container.NewStack(scorri, vuota)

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
			scorri.Hide()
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
		elenco.Objects = costruisciLocale(s)
		elenco.Refresh()
		vuota.Hide()
		scorri.Show()
		scorri.ScrollToTop()
	}
	st.ascolta(tBase, aggiorna)
	st.ascolta(tLavoro, aggiorna)
	st.ascolta(tRisultati, aggiorna)
	aggiorna()
	testa := container.NewVBox(aiuto, comandi, widget.NewSeparator(), sintesi, erroreScan)
	return container.NewBorder(testa, nil, nil, nil, corpo)
}

func costruisciLocale(s *audit.Scan) []fyne.CanvasObject {
	var o []fyne.CanvasObject
	nuovi := map[string]bool{}
	if s.Changes != nil {
		for _, f := range s.Changes.NewFindings {
			nuovi[f.Check+"|"+f.Subject] = true
		}
	}
	// risultati
	o = append(o, titoletto(T("mr_risultati")))
	for _, f := range s.Findings {
		g := testo(T("mr_grav_"+f.Severity), coloreGravita(f.Severity), 11)
		t := audit.FindingText(f)
		if nuovi[f.Check+"|"+f.Subject] {
			t += "  · " + T("mr_nuovo")
		}
		o = append(o, container.NewBorder(nil, nil, container.New(&larghezzaFissa{96}, g), nil, paragrafo(t, "foreground")))
	}
	// risolti
	if s.Changes != nil && len(s.Changes.Resolved) > 0 {
		o = append(o, widget.NewSeparator(), titoletto(T("mr_risolti")))
		for _, f := range s.Changes.Resolved {
			o = append(o, paragrafo("✓ "+audit.FindingText(f), "success"))
		}
	}
	// pacchetti dei servizi
	o = append(o, widget.NewSeparator(), titoletto(T("mr_pacchetti")))
	if len(s.Packages) == 0 {
		o = append(o, paragrafo(T("mr_pacchetti_nessuno"), "placeholder"))
	}
	larghezzeP := []float32{260, 0, 0}
	if len(s.Packages) > 0 {
		o = append(o, intestazione(larghezzeP, T("mr_pacchetto"), T("mr_programmi"), "CVE"))
	}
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
	// socket in ascolto
	o = append(o, widget.NewSeparator(), titoletto(T("mr_socket")))
	larghezzeS := []float32{70, 260, 0, 160}
	o = append(o, intestazione(larghezzeS, "PROTO", T("mr_indirizzo"), T("mr_processo"), T("mr_esposizione")))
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
	// SUID
	if len(s.Suid) > 0 {
		o = append(o, widget.NewSeparator(), paragrafo(T("mr_suid_conta", len(s.Suid)), "placeholder"))
		g := widget.NewTextGridFromString(strings.Join(s.Suid, "\n"))
		o = append(o, widget.NewAccordion(widget.NewAccordionItem(T("mr_suid"), g)))
	}
	return o
}
