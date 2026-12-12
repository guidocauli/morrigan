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
)

func paginaStorico() fyne.CanvasObject {
	tipi := []string{"", audit.KindARP, audit.KindPorts, audit.KindLocal}
	nomiTipi := []string{T("mr_tutti"), T("mr_tipo_arp"), T("mr_tipo_ports"), T("mr_tipo_local")}
	filtro := widget.NewRadioGroup(nomiTipi, nil)
	filtro.Horizontal = true
	filtro.Required = true
	filtro.SetSelected(nomiTipi[0])

	var mostrati []audit.Summary
	larghezze := []float32{140, 150, 200, 0, 250}
	testa := intestazione(larghezze, "", "", T("mr_bersaglio"), strings.ToUpper(T("mr_riepilogo")), "")
	lista := widget.NewList(
		func() int { return len(mostrati) },
		func() fyne.CanvasObject {
			apri := pulsanteLieve(T("mr_apri"), nil)
			html := pulsanteLieve("HTML", nil)
			js := pulsanteLieve("JSON", nil)
			el := pulsanteLieve(T("mr_elimina"), nil)
			return riga(larghezze, cella("", widget.MediumImportance), cella("", widget.HighImportance), cella("", widget.MediumImportance),
				cellaPiccola("", widget.LowImportance), container.NewHBox(apri, html, js, el))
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
	corpo := container.NewStack(container.NewBorder(testa, nil, nil, nil, lista), vuota)
	aggiorna := func() {
		tipo := ""
		for i, n := range nomiTipi {
			if n == filtro.Selected {
				tipo = tipi[i]
			}
		}
		mostrati = mostrati[:0]
		for _, s := range st.Storico {
			if tipo == "" || s.Kind == tipo {
				mostrati = append(mostrati, s)
			}
		}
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
	st.ascolta(tStorico, aggiorna)
	aggiorna()
	return container.NewBorder(filtro, nil, nil, nil, corpo)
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
