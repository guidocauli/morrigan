// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Difesa: linee di base (lo stato approvato e le deviazioni), indicatori di
// compromissione (lista propria e liste pubbliche) e avvisi per posta e
// webhook.

package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
)

func paginaDifesa() fyne.CanvasObject {
	return container.NewBorder(paragrafo(T("blue_aiuto"), "placeholder"), nil, nil, nil, schede(
		container.NewTabItem(T("blue_tab_basi"), schedaBasi()),
		container.NewTabItem(T("blue_tab_ioc"), schedaIOC()),
		container.NewTabItem(T("blue_tab_avvisi"), schedaAvvisi()),
	))
}

// --- linee di base --------------------------------------------------------------------

func schedaBasi() fyne.CanvasObject {
	scansioni := widget.NewSelect(nil, nil)
	scansioni.PlaceHolder = T("blue_scegli_scan")
	nota := widget.NewEntry()
	nota.SetPlaceHolder(T("blue_nota_base"))
	esito := paragrafo("", "placeholder")
	var candidati []audit.Summary
	approva := pulsante(T("blue_approva"), func() {
		i := scansioni.SelectedIndex()
		if i < 0 || i >= len(candidati) {
			return
		}
		b, err := blue.SetBaseline(candidati[i].ID, nota.Text)
		if err != nil {
			impostaParagrafo(esito, err.Error(), "error")
			return
		}
		nota.SetText("")
		impostaParagrafo(esito, T("blue_base_impostata", audit.KindName(b.Kind), b.Target), "success")
		st.avvisa(tStorico)
	})
	elenco := container.NewVBox()
	larg := []float32{110, 0, 140, 140, 90, 80}
	aggiorna := func() {
		candidati = nil
		var voci []string
		for _, s := range st.Storico {
			if s.Error != "" || s.Kind == audit.KindAccess {
				continue
			}
			candidati = append(candidati, s)
			voci = append(voci, fmt.Sprintf("%s · %s · %s", audit.KindName(s.Kind), s.Target, quando(s.Started)))
			if len(candidati) >= 200 {
				break
			}
		}
		scansioni.Options = voci
		scansioni.Refresh()
		elenco.Objects = nil
		l := blue.Baselines()
		if len(l) == 0 {
			elenco.Add(vuoto(T("blue_nessuna_base")))
		}
		for _, b := range l {
			b := b
			dev := pulsanteLieve(T("blue_deviazioni"), func() { mostraDeviazioni(b) })
			togli := pulsanteLieve(T("mr_elimina"), func() {
				dialog.ShowConfirm(T("mr_elimina"), T("blue_togli_base", audit.KindName(b.Kind), b.Target), func(ok bool) {
					if ok {
						if err := blue.RemoveBaseline(b.Key); err != nil {
							st.mostraErrore(err)
						}
						st.avvisa(tStorico)
					}
				}, st.win)
			})
			elenco.Add(riga(larg, cella(audit.KindName(b.Kind), widget.HighImportance), cella(b.Target+"  "+b.Note, widget.MediumImportance),
				cella(quando(b.ScanTime), widget.LowImportance), cella(T("blue_da", b.Operator), widget.LowImportance), dev, togli))
		}
		elenco.Refresh()
	}
	st.ascolta(tStorico, aggiorna)
	aggiorna()
	testa := container.NewVBox(paragrafo(T("blue_basi_aiuto"), "placeholder"),
		container.NewBorder(nil, nil, nil, approva, container.NewGridWithColumns(2, scansioni, nota)), esito, widget.NewSeparator(),
		intestazione(larg, T("rep_tipo_scan"), T("rep_bersaglio"), T("blue_scan_approvato"), T("blue_approvato_da"), "", ""))
	return container.NewBorder(testa, nil, nil, nil, container.NewVScroll(elenco))
}

// le deviazioni dell'ultimo scan riuscito della serie
func mostraDeviazioni(b blue.Baseline) {
	nav.Apri(T("blue_deviazioni")+" · "+audit.KindName(b.Kind)+" · "+b.Target, corpoDeviazioni(b))
}

// corpoDeviazioni: la vista delle deviazioni, con i collegamenti agli scan
func corpoDeviazioni(b blue.Baseline) fyne.CanvasObject {
	id := ""
	for _, s := range st.Storico {
		if s.Kind == b.Kind && s.Target == b.Target && s.Profile == b.Profile && s.Ports == b.Ports && s.Error == "" {
			id = s.ID
			break
		}
	}
	c := container.NewVBox()
	var azioni []fyne.CanvasObject
	azioni = append(azioni, pulsanteLieve(T("blue_apri_base"), func() { st.apri(b.Scan) }))
	if id == "" || id == b.Scan {
		c.Add(paragrafo(T("blue_nessuno_scan_dopo"), "placeholder"))
	} else if _, l, err := blue.DriftOf(id); err != nil {
		c.Add(paragrafo(err.Error(), "error"))
	} else {
		var s audit.Summary
		for _, x := range st.Storico {
			if x.ID == id {
				s = x
			}
		}
		ultimo := id
		azioni = append(azioni, pulsanteLieve(T("nav_apri_scan"), func() { st.apri(ultimo) }),
			pulsanteLieve(T("blue_approva_ultimo"), func() {
				dialog.ShowConfirm(T("blue_approva"), T("blue_approva_ultimo_conferma", quando(s.Started)), func(ok bool) {
					if !ok {
						return
					}
					if _, err := blue.SetBaseline(ultimo, ""); err != nil {
						st.mostraErrore(err)
						return
					}
					st.avvisa(tStorico)
					nav.Chiudi()
				}, st.win)
			}))
		c.Add(paragrafo(T("blue_confronto", quando(s.Started), quando(b.ScanTime)), "placeholder"))
		if len(l) == 0 {
			c.Add(paragrafo(T("blue_nessuna_deviazione"), "success"))
		}
		for _, f := range l {
			c.Add(container.NewBorder(nil, nil, container.New(&larghezzaFissa{96}, testo(T("mr_grav_"+f.Severity), coloreGravita(f.Severity), 11)), nil,
				paragrafo(audit.FindingText(f), "foreground")))
		}
		if len(l) > 0 {
			c.Add(widget.NewSeparator())
			c.Add(paragrafo(T("blue_deviazioni_cosa"), "placeholder"))
		}
	}
	return vistaDettaglio(azioni, container.NewVScroll(c))
}

// --- indicatori ----------------------------------------------------------------------------

func schedaIOC() fyne.CanvasObject {
	valore := widget.NewEntry()
	valore.SetPlaceHolder("198.51.100.7 · 203.0.113.0/24 · dominio.example")
	nota := widget.NewEntry()
	nota.SetPlaceHolder(T("blue_nota_ioc"))
	esito := paragrafo("", "placeholder")
	propri := container.NewVBox()
	liste := container.NewVBox()
	var aggiorna func()
	aggiungi := pulsante(T("mr_aggiungi"), func() {
		v := strings.Fields(strings.ReplaceAll(valore.Text, ",", " "))
		if len(v) == 0 {
			return
		}
		if _, err := blue.AddOwn(v, nota.Text); err != nil {
			impostaParagrafo(esito, err.Error(), "error")
			return
		}
		valore.SetText("")
		nota.SetText("")
		impostaParagrafo(esito, "", "placeholder")
		aggiorna()
	})
	valore.OnSubmitted = func(string) { aggiungi.OnTapped() }
	importa := pulsanteLieve(T("mr_importa"), func() {
		scegliFile(T("mr_importa"), "", []filtroFile{{T("mr_filtro_testo"), []string{".txt", ".csv", ".list"}}}, func(p string) {
			n, err := blue.ImportOwn(p)
			if err != nil {
				impostaParagrafo(esito, err.Error(), "error")
			} else {
				impostaParagrafo(esito, T("blue_importati", n), "success")
			}
			aggiorna()
		})
	})
	prova := widget.NewEntry()
	prova.SetPlaceHolder(T("blue_prova_ioc"))
	esitoProva := paragrafo("", "placeholder")
	controlla := pulsanteLieve(T("eng_controlla"), func() {
		v := strings.TrimSpace(prova.Text)
		if v == "" {
			return
		}
		if h, ok := blue.Check(v); ok {
			f := h.Fonte
			if f == "own" {
				f = T("blue_lista_propria")
			}
			impostaParagrafo(esitoProva, T("blue_trovato", h.Valore, h.Indicatore, f), "error")
		} else {
			impostaParagrafo(esitoProva, T("blue_non_trovato", v), "success")
		}
	})
	prova.OnSubmitted = func(string) { controlla.OnTapped() }
	statoListe := paragrafo("", "placeholder")
	scarica := pulsanteLieve(T("blue_aggiorna_liste"), nil)
	scarica.OnTapped = func() {
		scarica.Disable()
		impostaParagrafo(statoListe, T("blue_scarico"), "primary")
		go func() {
			n, err := blue.UpdateFeeds(context.Background(), true)
			nelThread(func() {
				scarica.Enable()
				if err != nil {
					impostaParagrafo(statoListe, T("blue_liste_aggiornate", n)+" · "+err.Error(), "warning")
				} else {
					impostaParagrafo(statoListe, T("blue_liste_aggiornate", n), "success")
				}
				aggiorna()
			})
		}()
	}
	aggiorna = func() {
		propri.Objects = nil
		l := blue.Own()
		if len(l) == 0 {
			propri.Add(paragrafo(T("blue_lista_vuota"), "placeholder"))
		}
		for i, v := range l {
			if i >= 300 {
				propri.Add(paragrafo(T("eng_altre_righe", 300), "placeholder"))
				break
			}
			v := v
			togli := pulsanteLieve("✕", func() {
				if err := blue.RemoveOwn(v.Valore); err != nil {
					st.mostraErrore(err)
				}
				aggiorna()
			})
			propri.Add(riga([]float32{260, 0, 40}, cella(v.Valore, widget.MediumImportance), cella(v.Nota, widget.LowImportance), togli))
		}
		propri.Refresh()
		liste.Objects = nil
		stati := blue.StatiFeed()
		for _, f := range blue.Feeds() {
			f := f
			acceso := widget.NewCheck(f.Name, nil)
			acceso.SetChecked(f.Enabled)
			acceso.OnChanged = func(v bool) {
				l := blue.Feeds()
				for i := range l {
					if l[i].Name == f.Name {
						l[i].Enabled = v
					}
				}
				if err := blue.SaveFeeds(l); err != nil {
					st.mostraErrore(err)
				}
			}
			s := stati[f.Name]
			info, imp := T("blue_mai_scaricata"), widget.LowImportance
			if !s.Updated.IsZero() {
				info, imp = T("blue_voci", s.Count, quando(s.Updated)), widget.MediumImportance
			}
			if s.Error != "" {
				info, imp = info+" · "+primaRiga(s.Error), widget.WarningImportance
			}
			liste.Add(riga([]float32{180, 0, 280}, acceso, cellaPiccola(f.Note+"  "+f.URL, widget.LowImportance), cellaPiccola(info, imp)))
		}
		liste.Refresh()
	}
	aggiorna()
	corpo := container.NewVBox(
		paragrafo(T("blue_ioc_aiuto"), "placeholder"),
		titoletto(T("blue_lista_propria")),
		container.NewBorder(nil, nil, nil, container.NewHBox(aggiungi, importa), container.NewGridWithColumns(2, valore, nota)), esito,
		propri, widget.NewSeparator(),
		container.NewBorder(nil, nil, titoletto(T("blue_liste_pubbliche")), scarica), paragrafo(T("blue_liste_aiuto"), "placeholder"),
		liste, statoListe, widget.NewSeparator(),
		titoletto(T("blue_controllo")), container.NewBorder(nil, nil, nil, controlla, prova), esitoProva)
	return container.NewVScroll(corpo)
}

// --- avvisi -----------------------------------------------------------------------------------

func schedaAvvisi() fyne.CanvasObject {
	a := blue.LoadAlerts()
	soglie := []string{T("blue_soglia_warning"), T("blue_soglia_critical")}
	soglia := widget.NewRadioGroup(soglie, nil)
	soglia.Required = true
	soglia.SetSelected(soglie[0])
	if a.MinSeverity == audit.Critical {
		soglia.SetSelected(soglie[1])
	}
	tutti := widget.NewCheck(T("blue_anche_manuali"), nil)
	tutti.SetChecked(a.AllScans)
	errori := widget.NewCheck(T("blue_anche_errori"), nil)
	errori.SetChecked(a.Errors)

	posta := widget.NewCheck(T("blue_posta"), nil)
	posta.SetChecked(a.Email.Enabled)
	server := widget.NewEntry()
	server.SetText(a.Email.Host)
	server.SetPlaceHolder("smtp.esempio.it")
	porta := widget.NewEntry()
	if a.Email.Port > 0 {
		porta.SetText(strconv.Itoa(a.Email.Port))
	}
	porta.SetPlaceHolder("587")
	sicurezze := []string{"starttls", "tls", "none"}
	sicurezza := widget.NewSelect([]string{T("blue_sic_starttls"), T("blue_sic_tls"), T("blue_sic_none")}, nil)
	sicurezza.SetSelectedIndex(0)
	for i, s := range sicurezze {
		if s == a.Email.Security {
			sicurezza.SetSelectedIndex(i)
		}
	}
	utente := widget.NewEntry()
	utente.SetText(a.Email.User)
	password := widget.NewPasswordEntry()
	password.SetText(a.Email.Password)
	mittente := widget.NewEntry()
	mittente.SetText(a.Email.From)
	mittente.SetPlaceHolder("morrigan@esempio.it")
	destinatari := widget.NewEntry()
	destinatari.SetText(strings.Join(a.Email.To, ", "))
	destinatari.SetPlaceHolder("soc@esempio.it, sistemi@esempio.it")

	hook := widget.NewCheck(T("blue_webhook"), nil)
	hook.SetChecked(a.Webhook.Enabled)
	url := widget.NewEntry()
	url.SetText(a.Webhook.URL)
	url.SetPlaceHolder("https://chat.esempio.it/hooks/…")
	formati := []string{"json", "slack", "teams"}
	formato := widget.NewSelect([]string{T("blue_fmt_json"), T("blue_fmt_slack"), T("blue_fmt_teams")}, nil)
	formato.SetSelectedIndex(0)
	for i, f := range formati {
		if f == a.Webhook.Format {
			formato.SetSelectedIndex(i)
		}
	}
	esito := paragrafo("", "placeholder")
	ultimo := paragrafo("", "placeholder")
	mostraUltimo := func() {
		s := blue.AlertState()
		switch {
		case s.Last.IsZero():
			impostaParagrafo(ultimo, T("blue_mai_inviato"), "placeholder")
		case s.Error != "":
			impostaParagrafo(ultimo, T("blue_ultimo_invio", quando(s.Last))+" · "+s.Error, "error")
		default:
			impostaParagrafo(ultimo, T("blue_ultimo_invio", quando(s.Last)), "success")
		}
	}
	mostraUltimo()
	leggi := func() blue.Alerts {
		n := blue.Alerts{MinSeverity: audit.Warning, AllScans: tutti.Checked, Errors: errori.Checked}
		if soglia.Selected == soglie[1] {
			n.MinSeverity = audit.Critical
		}
		p, _ := strconv.Atoi(strings.TrimSpace(porta.Text))
		n.Email = blue.Email{Enabled: posta.Checked, Host: server.Text, Port: p, Security: sicurezze[max(0, sicurezza.SelectedIndex())],
			User: strings.TrimSpace(utente.Text), Password: password.Text, From: mittente.Text, To: []string{destinatari.Text}}
		n.Webhook = blue.Webhook{Enabled: hook.Checked, URL: url.Text, Format: formati[max(0, formato.SelectedIndex())]}
		return n
	}
	salva := pulsante(T("mr_salva"), func() {
		if err := blue.SaveAlerts(leggi()); err != nil {
			impostaParagrafo(esito, err.Error(), "error")
			return
		}
		impostaParagrafo(esito, T("blue_avvisi_salvati"), "success")
	})
	var provaB *widget.Button
	provaB = pulsanteLieve(T("blue_prova_avviso"), func() {
		if err := blue.SaveAlerts(leggi()); err != nil {
			impostaParagrafo(esito, err.Error(), "error")
			return
		}
		provaB.Disable()
		impostaParagrafo(esito, T("blue_invio"), "primary")
		go func() {
			err := blue.TestAlert(context.Background())
			nelThread(func() {
				provaB.Enable()
				if err != nil {
					impostaParagrafo(esito, err.Error(), "error")
				} else {
					impostaParagrafo(esito, T("blue_prova_inviata"), "success")
				}
			})
		}()
	})
	corpo := container.NewVBox(
		paragrafo(T("blue_avvisi_aiuto"), "placeholder"),
		soglia, tutti, errori, widget.NewSeparator(),
		posta,
		container.NewGridWithColumns(3, campo(T("blue_server"), server), campo(T("blue_porta"), porta), campo(T("blue_sicurezza"), sicurezza)),
		container.NewGridWithColumns(2, campo(T("blue_utente"), utente), campo(T("blue_password"), password)),
		container.NewGridWithColumns(2, campo(T("blue_mittente"), mittente), campo(T("blue_destinatari"), destinatari)),
		widget.NewSeparator(),
		hook,
		container.NewBorder(nil, nil, nil, container.New(&larghezzaFissa{260}, formato), campo(T("blue_indirizzo"), url)),
		widget.NewSeparator(),
		container.NewBorder(nil, nil, nil, container.NewHBox(provaB, salva), esito), ultimo)
	return container.NewVScroll(corpo)
}

// costruisciDifesa: deviazioni dalla linea di base e indicatori trovati in
// uno scan di rete o di porte (con l'invito a impostare la linea di base).
func costruisciDifesa(s *audit.Scan) []fyne.CanvasObject {
	o := []fyne.CanvasObject{}
	if b, _ := blue.BaselineOf(s); b == nil {
		o = append(o, paragrafo(T("blue_senza_base"), "placeholder"))
	} else {
		o = append(o, paragrafo(T("blue_con_base", quando(b.ScanTime)), "placeholder"))
	}
	if len(s.Findings) == 0 {
		return append(o, paragrafo(T("blue_niente_da_segnalare"), "success"))
	}
	return append(o, costruisciRilievi(s)...)
}
