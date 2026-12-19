// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Storico: gli scan salvati, con apertura, report HTML e JSON, eliminazione.

package main

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/engage"
)

func paginaStorico() fyne.CanvasObject {
	tipi := []string{"", audit.KindARP, audit.KindPorts, audit.KindLocal, audit.KindExternal, audit.KindAccess}
	nomiTipi := []string{T("mr_tutti")}
	for _, k := range tipi[1:] {
		nomiTipi = append(nomiTipi, T("mr_tipo_"+k))
	}
	filtro := widget.NewSelect(nomiTipi, nil)
	filtro.SetSelected(nomiTipi[0])
	cerca := widget.NewEntry()
	cerca.SetPlaceHolder(T("mr_storico_cerca"))

	var mostrati []audit.Summary
	larghezze := []float32{140, 150, 200, 0, 290}
	testa := intestazione(larghezze, "", "", T("mr_bersaglio"), strings.ToUpper(T("mr_riepilogo")), "")
	lista := widget.NewList(
		func() int { return len(mostrati) },
		func() fyne.CanvasObject {
			apri := pulsanteLieve(T("mr_apri"), nil)
			html := pulsanteLieve("HTML", nil)
			js := pulsanteLieve("JSON", nil)
			el := pulsanteLieve(T("mr_elimina"), nil)
			altro := pulsanteLieve("⋯", nil)
			return riga(larghezze, cella("", widget.MediumImportance), cella("", widget.HighImportance), cella("", widget.MediumImportance),
				cellaPiccola("", widget.LowImportance), container.NewHBox(apri, html, js, el, altro))
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i >= len(mostrati) {
				return
			}
			s := mostrati[i]
			c := o.(*fyne.Container).Objects
			q, tipo, bers, ries := c[0].(*widget.Label), c[1].(*widget.Label), c[2].(*widget.Label), c[3].(*widget.Label)
			impostaCella(q, quando(s.Started), widget.MediumImportance)
			impostaCella(tipo, T("mr_tipo_"+s.Kind), widget.HighImportance)
			t := s.Target
			if s.Scheduled {
				t += " · " + T("mr_programmato")
			}
			impostaCella(bers, t, widget.MediumImportance)
			r, imp := riepilogo(s)
			impostaCella(ries, r, imp)
			b := c[4].(*fyne.Container).Objects
			b[0].(*widget.Button).OnTapped = func() { st.apri(s.ID) }
			b[1].(*widget.Button).OnTapped = func() { st.report(s.ID, "html") }
			b[2].(*widget.Button).OnTapped = func() { st.report(s.ID, "json") }
			altro := b[4].(*widget.Button)
			altro.OnTapped = func() { menuScan(s, altro) }
			b[3].(*widget.Button).OnTapped = func() {
				dialog.ShowConfirm(T("mr_elimina"), T("mr_tipo_"+s.Kind)+" · "+s.Target+" · "+quando(s.Started)+"?",
					func(ok bool) {
						if ok {
							st.elimina(s.ID)
						}
					}, st.win)
			}
		})
	vuota := vuoto(T("mr_storico_vuoto"))
	tScan, tErr, tProg, tSett := nuovaTessera(T("mr_storico_t_scan")), nuovaTessera(T("mr_storico_t_errori")), nuovaTessera(T("mr_storico_t_programmati")), nuovaTessera(T("mr_storico_t_7g"))
	andamento := container.NewVBox()
	tabs := schede(
		container.NewTabItem(T("mr_storico_elenco"), container.NewBorder(testa, nil, nil, nil, lista)),
		container.NewTabItem(T("mr_scheda_andamento"), scorri(andamento)),
	)
	corpo := container.NewStack(container.NewBorder(filaTessere(tScan, tErr, tProg, tSett), nil, nil, nil, tabs), vuota)
	aggiorna := func() {
		tipo := ""
		for i, n := range nomiTipi {
			if n == filtro.Selected {
				tipo = tipi[i]
			}
		}
		mostrati = mostrati[:0]
		f := strings.ToLower(strings.TrimSpace(cerca.Text))
		for _, s := range st.Storico {
			if (tipo == "" || s.Kind == tipo) && (f == "" || strings.Contains(strings.ToLower(s.Target+" "+s.ID), f)) {
				mostrati = append(mostrati, s)
			}
		}
		nErr, nProg, nSett := 0, 0, 0
		for _, s := range mostrati {
			if s.Error != "" {
				nErr++
			}
			if s.Scheduled {
				nProg++
			}
			if time.Since(s.Started) < 7*24*time.Hour {
				nSett++
			}
		}
		tScan.Numero(len(mostrati), cAccento)
		tErr.Numero(nErr, cCritico)
		tProg.Numero(nProg, cAccento)
		tSett.Numero(nSett, cAccento)
		andamento.Objects = costruisciAndamentoStorico(mostrati, tipo)
		andamento.Refresh()
		if len(mostrati) == 0 {
			vuota.Show()
			corpo.Objects[0].Hide()
		} else {
			vuota.Hide()
			corpo.Objects[0].Show()
		}
		lista.Refresh()
	}
	filtro.OnChanged = func(string) { aggiorna() }
	cerca.OnChanged = func(string) { aggiorna() }
	st.ascolta(tStorico, aggiorna)
	aggiorna()
	barra := container.NewBorder(nil, nil, container.New(&larghezzaFissa{220}, filtro), nil, cerca)
	return container.NewBorder(container.NewVBox(barra, widget.NewSeparator()), nil, nil, nil, corpo)
}

// costruisciAndamentoStorico: rilievi e dimensione negli scan (dal più
// vecchio), al massimo gli ultimi 60.
func costruisciAndamentoStorico(l []audit.Summary, tipo string) []fyne.CanvasObject {
	if len(l) < 2 {
		return []fyne.CanvasObject{paragrafo(T("mr_storico_pochi"), "placeholder")}
	}
	n := min(len(l), 60)
	var ril, dim [][2]float64
	var et []string
	for i := n - 1; i >= 0; i-- {
		s := l[i]
		if s.Error != "" {
			continue
		}
		ril = append(ril, [2]float64{float64(s.Warning), float64(s.Critical)})
		d := 0
		switch s.Kind {
		case audit.KindARP:
			d = s.Devices
		case audit.KindPorts:
			d = s.OpenPorts
		case audit.KindExternal:
			d = s.Names
		case audit.KindAccess:
			d = s.Events
		case audit.KindLocal:
			d = s.CVEs
		}
		dim = append(dim, [2]float64{float64(d), 0})
		et = append(et, s.Started.Local().Format("01-02"))
	}
	// più scan nello stesso giorno: anche l'ora
	for i := 1; i < len(et); i++ {
		if et[i] == et[i-1] {
			et = et[:0]
			for k := n - 1; k >= 0; k-- {
				if l[k].Error == "" {
					et = append(et, l[k].Started.Local().Format("01-02 15:04"))
				}
			}
			break
		}
	}
	ogni := max(1, len(et)/12)
	o := []fyne.CanvasObject{titoletto(T("mr_storico_andamento_rilievi")),
		legendaPunti(cAttenzion, T("mr_est_t_attenzione"), cCritico, T("mr_acc_t_critici")),
		graficoColori(ril, et, ogni, cAttenzion, cCritico)}
	if tipo != "" {
		o = append(o, widget.NewSeparator(), titoletto(T("mr_storico_dim_"+tipo)), graficoColori(dim, et, ogni, cAccento, cCritico))
	} else {
		o = append(o, paragrafo(T("mr_storico_scegli_tipo"), "placeholder"))
	}
	return o
}

// riepilogo di uno scan dello storico, con il colore del più grave.
func riepilogo(s audit.Summary) (string, widget.Importance) {
	if s.Error != "" {
		return T("mr_errore") + ": " + primaRiga(s.Error), widget.DangerImportance
	}
	var p []string
	col := widget.LowImportance
	switch s.Kind {
	case audit.KindARP:
		p = append(p, T("mr_n_dispositivi", s.Devices))
	case audit.KindPorts:
		p = append(p, T("mr_sintesi_porte", s.Hosts, s.OpenPorts))
		if s.Notes > 0 {
			p = append(p, T("mr_sintesi_note", s.Notes))
			col = widget.WarningImportance
		}
	case audit.KindExternal:
		p = append(p, T("mr_sintesi_esterno", s.Names, s.Critical, s.Warning))
		col = coloreRiepilogo(s)
	case audit.KindAccess:
		p = append(p, T("mr_sintesi_accessi", s.Events, s.Critical, s.Warning))
		col = coloreRiepilogo(s)
	case audit.KindLocal:
		p = append(p, T("mr_sintesi_locale", s.Critical, s.Warning))
		if s.Warning > 0 {
			col = widget.WarningImportance
		}
		if s.Critical > 0 {
			col = widget.DangerImportance
		}
	}
	if s.CVEs > 0 {
		p = append(p, T("mr_sintesi_cve", s.CVEs, s.CVECritical))
		if s.CVECritical > 0 {
			col = widget.DangerImportance
		}
	}
	if s.Changes > 0 {
		p = append(p, T("mr_n_cambi", s.Changes))
	}
	if !s.Privileged {
		p = append(p, T("mr_non_privilegiato"))
	}
	return strings.Join(p, " · ") + fmt.Sprintf("  (%s)", durataSec(s.Seconds)), col
}

func durataSec(s float64) string { return durata(time.Duration(s * float64(time.Second))) }

func coloreRiepilogo(s audit.Summary) widget.Importance {
	switch {
	case s.Critical > 0:
		return widget.DangerImportance
	case s.Warning > 0:
		return widget.WarningImportance
	}
	return widget.LowImportance
}

// menuScan: le altre azioni su uno scan dello storico
func menuScan(s audit.Summary, da fyne.CanvasObject) {
	var voci []*fyne.MenuItem
	if s.Error == "" && s.Kind != audit.KindAccess {
		voci = append(voci, fyne.NewMenuItem(T("blue_approva"), func() {
			if _, err := blue.SetBaseline(s.ID, ""); err != nil {
				st.mostraErrore(err)
				return
			}
			st.avvisa(tStorico)
			dialog.ShowInformation(T("blue_tab_basi"), T("blue_base_impostata", audit.KindName(s.Kind), s.Target), st.win)
		}))
	}
	if id := st.IncaricoAttivo; id != "" && s.Error == "" {
		voci = append(voci, fyne.NewMenuItem(T("nav_importa_incarico"), func() {
			sc, err := audit.Load(s.ID)
			if err != nil {
				st.mostraErrore(err)
				return
			}
			es, err := engage.ImportScan(id, sc)
			if err != nil {
				st.mostraErrore(err)
				return
			}
			_ = engage.Record(id, engage.Action{Action: engage.ActScan, Kind: sc.Kind, Target: sc.Target, Scan: sc.ID, Detail: T("nav_importato_storico")})
			st.caricaIncarichi()
			dialog.ShowInformation(T("eng_incarico"), T("nav_importati", es.Nuovi, es.Ritrovati), st.win)
		}))
	}
	if b, _ := blue.BaselineOfSummary(s.Kind, s.Target, s.Profile, s.Ports); b != nil {
		voci = append(voci, fyne.NewMenuItem(T("blue_deviazioni"), func() {
			nav.ApriIn("defense", T("blue_deviazioni")+" · "+audit.KindName(b.Kind)+" · "+b.Target, corpoDeviazioni(*b))
		}))
	}
	if len(voci) == 0 {
		return
	}
	m := widget.NewPopUpMenu(fyne.NewMenu("", voci...), st.win.Canvas())
	pos := fyne.CurrentApp().Driver().AbsolutePositionForObject(da)
	m.ShowAtPosition(pos.AddXY(0, da.Size().Height))
}
