// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Rete: scoperta dei dispositivi della LAN, confronto con lo scan
// precedente, dispositivi noti, port scan di un dispositivo.

package main

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
)

func paginaRete() fyne.CanvasObject {
	aiuto := paragrafo(T("mr_rete_aiuto"), "placeholder")
	var reti []audit.Network
	scelta := widget.NewSelect(nil, nil)
	scelta.PlaceHolder = T("mr_nessuna_rete")
	priv := widget.NewCheck(T("mr_con_privilegi"), nil)
	// identificazione: mDNS, UPnP, NetBIOS e DNS sempre; nmap -O solo con i privilegi
	identifica := widget.NewCheck(T("mr_identifica"), nil)
	identifica.SetChecked(true)
	profondo := widget.NewCheck(T("mr_identifica_os"), nil)
	aggiornaProfondo := func() {
		if priv.Checked && identifica.Checked && !priv.Disabled() {
			profondo.Enable()
		} else {
			profondo.SetChecked(false)
			profondo.Disable()
		}
	}
	priv.OnChanged = func(bool) { aggiornaProfondo() }
	identifica.OnChanged = func(bool) { aggiornaProfondo() }
	aggiornaProfondo()
	var scansiona *widget.Button
	scansiona = pulsante(T("mr_scansiona"), func() {
		i := scelta.SelectedIndex()
		if i < 0 || i >= len(reti) {
			return
		}
		st.avvia(audit.Options{Kind: audit.KindARP, Target: reti[i].CIDR, Privileged: priv.Checked,
			NoIdentify: !identifica.Checked, DeepIdentify: profondo.Checked})
	})
	// la rete su una riga a sé (il suo testo non si sovrappone alle caselle
	// nelle finestre strette), sotto le opzioni una per riga e il pulsante
	comandi := container.NewVBox(scelta, priv, identifica, profondo, container.NewHBox(scansiona))

	sintesi := paragrafo("", "placeholder")
	rigaSintesi := container.NewBorder(nil, nil, nil, bottoneEsporta(audit.KindARP, "morrigan-rete"), sintesi)
	erroreScan := paragrafo("", "error")
	spariti := paragrafo("", "warning")

	larghezze := []float32{130, 150, 0, 210, 230}
	testa := intestazione(larghezze, "IP", "MAC", T("mr_produttore"), T("mr_nome"), "")
	var dev []audit.Device
	nuovi := map[string]bool{}
	lista := widget.NewList(
		func() int { return len(dev) },
		func() fyne.CanvasObject {
			noto := widget.NewButton("", nil)
			noto.Importance = widget.LowImportance
			porte := widget.NewButton(T("mr_porte_di"), nil)
			porte.Importance = widget.LowImportance
			// sotto: tipo, marca e modello, sistema, nome annunciato
			dettagli := widget.NewLabel("")
			dettagli.Truncation = fyne.TextTruncateEllipsis
			dettagli.Importance = widget.LowImportance
			dettagli.TextStyle = fyne.TextStyle{Italic: true}
			return container.NewVBox(riga(larghezze, cella("", widget.MediumImportance), cella("", widget.MediumImportance), cella("", widget.LowImportance),
				cella("", widget.MediumImportance), aCapo(noto, porte, pulsanteLieve("⋯", nil))), dettagli)
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i >= len(dev) {
				return
			}
			d := dev[i]
			vb := o.(*fyne.Container).Objects
			c := vb[0].(*fyne.Container).Objects
			vb[1].(*widget.Label).SetText(dettagliDispositivo(d))
			ip, mac, prod, nome := c[0].(*widget.Label), c[1].(*widget.Label), c[2].(*widget.Label), c[3].(*widget.Label)
			impostaCella(ip, d.IP, widget.MediumImportance)
			impostaCella(mac, d.MAC, widget.MediumImportance)
			p := d.Vendor
			if d.Random {
				if p != "" {
					p += " · "
				}
				p += T("mr_mac_casuale")
			}
			impostaCella(prod, p, widget.LowImportance)
			switch {
			case nuovi[d.MAC]:
				t := T("mr_nuovo")
				if d.Name != "" {
					t += " · " + d.Name
				}
				impostaCella(nome, t, widget.DangerImportance)
			case d.Known:
				t := d.Name
				if t == "" {
					t = T("mr_noto")
				}
				impostaCella(nome, t, widget.SuccessImportance)
			default:
				impostaCella(nome, T("mr_sconosciuto"), widget.WarningImportance)
			}
			bott := c[4].(*fyne.Container).Objects
			noto, porte, altro := bott[0].(*widget.Button), bott[1].(*widget.Button), bott[2].(*widget.Button)
			altro.OnTapped = func() { menuRisorsa(d.IP, altro) }
			_, registrato := st.Noti[d.MAC]
			if d.Known && registrato {
				noto.SetText(T("mr_dimentica"))
				noto.OnTapped = func() { st.segnaNoto(d.MAC, "", true) }
			} else {
				noto.SetText(T("mr_segna_noto"))
				noto.OnTapped = func() { chiediNome(d) }
			}
			porte.OnTapped = func() {
				st.BersaglioPorte = d.IP
				st.avvisa(tPorte)
				st.vaiPagina(audit.KindPorts)
			}
		})
	tDisp, tNuovi, tSconosc, tConosc, tCas, tSpariti := nuovaTessera(T("mr_rete_t_dispositivi")), nuovaTessera(T("mr_rete_t_nuovi")),
		nuovaTessera(T("mr_rete_t_sconosciuti")), nuovaTessera(T("mr_rete_t_noti")), nuovaTessera(T("mr_rete_t_casuali")), nuovaTessera(T("mr_rete_t_spariti"))
	produttori := container.NewVBox()
	perTipo := container.NewVBox()
	cambi := container.NewVBox()
	difesa := container.NewVBox()
	tabs := schede(
		container.NewTabItem(T("mr_rete_scheda_dispositivi"), container.NewBorder(testa, nil, nil, nil, lista)),
		container.NewTabItem(T("mr_rete_scheda_cambi"), scorri(cambi)),
		container.NewTabItem(T("mr_scheda_difesa"), scorri(difesa)),
		container.NewTabItem(T("mr_rete_scheda_tipi"), scorri(perTipo)),
		container.NewTabItem(T("mr_rete_scheda_produttori"), scorri(produttori)),
	)
	risultati := container.NewBorder(filaTessere(tDisp, tNuovi, tSconosc, tConosc, tCas, tSpariti), nil, nil, nil, tabs)
	vuota := vuoto(T("mr_rete_vuota"))
	corpo := container.NewStack(risultati, vuota)

	aggiornaBase := func() {
		reti = st.Reti
		voci := make([]string, len(reti))
		for i, r := range reti {
			voci[i] = fmt.Sprintf("%s · %s  (%d %s)", r.Interface, r.CIDR, r.Hosts, T("mr_indirizzi"))
		}
		scelta.Options = voci
		if scelta.SelectedIndex() < 0 && len(voci) > 0 {
			scelta.SetSelectedIndex(0)
		}
		scelta.Refresh()
		pp := st.Privilegi()
		if !pp {
			priv.SetChecked(false)
			priv.Disable()
		} else {
			priv.Enable()
		}
	}
	aggiorna := func() {
		abilita(scansiona, st.Lavoro == nil && len(reti) > 0)
		s := st.Risultati[audit.KindARP]
		if s == nil {
			dev = nil
			impostaParagrafo(sintesi, "", "placeholder")
			impostaParagrafo(erroreScan, "", "error")
			impostaParagrafo(spariti, "", "warning")
			corpo.Objects[1].Show()
			corpo.Objects[0].Hide()
			return
		}
		dev = s.Devices
		difesa.Objects = costruisciDifesa(s)
		difesa.Refresh()
		nuovi = map[string]bool{}
		t := T("mr_ultimo", quando(s.Started), s.Target) + " · " + T("mr_n_dispositivi", len(s.Devices))
		if !s.Privileged {
			t += " · " + T("mr_non_privilegiato")
		}
		gone := ""
		if c := s.Changes; c == nil {
			t += " · " + T("mr_primo_scan")
		} else {
			t += " · " + T("mr_cambi_rete", len(c.NewDevices), len(c.GoneDevices), len(c.MovedIP))
			for _, d := range c.NewDevices {
				nuovi[d.MAC] = true
			}
			if len(c.GoneDevices) > 0 {
				var l []string
				for _, d := range c.GoneDevices {
					l = append(l, d.IP+" ("+d.MAC+")")
				}
				gone = T("mr_spariti", strings.Join(l, ", "))
			}
		}
		impostaParagrafo(sintesi, t, "placeholder")
		impostaParagrafo(erroreScan, s.Error, "error")
		impostaParagrafo(spariti, gone, "warning")
		// tessere, produttori, cambiamenti
		sconosc, noti, cas := 0, 0, 0
		perProd := map[string]int{}
		tipi := map[string]int{}
		for _, d := range s.Devices {
			if t := audit.NomeTipo(d.Type); t != "" {
				tipi[t]++
			} else {
				tipi[T("mr_sconosciuto")]++
			}
			switch {
			case d.Known:
				noti++
			case !nuovi[d.MAC]:
				sconosc++
			}
			if d.Random {
				cas++
			}
			p := d.Vendor
			if p == "" {
				p = T("mr_sconosciuto")
				if d.Random {
					p = T("mr_mac_casuale")
				}
			}
			perProd[p]++
		}
		nSpariti := 0
		cambi.Objects = nil
		if c := s.Changes; c != nil {
			nSpariti = len(c.GoneDevices)
			sezione := func(tit string, l []string, imp widget.Importance) {
				cambi.Add(titoletto(tit))
				if len(l) == 0 {
					cambi.Add(paragrafo(T("mr_nessuno"), "placeholder"))
				}
				for _, x := range l {
					cambi.Add(cella(x, imp))
				}
			}
			var a, b, m []string
			for _, d := range c.NewDevices {
				a = append(a, strings.TrimSpace(d.IP+"  "+d.MAC+"  "+d.Vendor))
			}
			for _, d := range c.GoneDevices {
				b = append(b, strings.TrimSpace(d.IP+"  "+d.MAC+"  "+d.Vendor))
			}
			for _, x := range c.MovedIP {
				m = append(m, strings.TrimSpace(x.IP+"  "+x.MAC+"  "+x.Vendor))
			}
			sezione(T("mr_rete_t_nuovi"), a, widget.DangerImportance)
			sezione(T("mr_rete_t_spariti"), b, widget.WarningImportance)
			sezione(T("mr_rete_ip_cambiati"), m, widget.MediumImportance)
		} else {
			cambi.Add(paragrafo(T("mr_primo_scan"), "placeholder"))
		}
		cambi.Refresh()
		tDisp.Numero(len(s.Devices), cAccento)
		tNuovi.Numero(len(nuovi), cCritico)
		tSconosc.Numero(sconosc, cAttenzion)
		tConosc.Numero(noti, cOK)
		tCas.Numero(cas, cAccento)
		tSpariti.Numero(nSpariti, cAttenzion)
		produttori.Objects = []fyne.CanvasObject{classifica(T("mr_rete_per_produttore"), ordinaConti(perProd), 30)}
		produttori.Refresh()
		perTipo.Objects = []fyne.CanvasObject{classifica(T("mr_rete_per_tipo"), ordinaConti(tipi), 30)}
		if !s.Identified {
			perTipo.Objects = append([]fyne.CanvasObject{paragrafo(T("mr_rete_non_identificati"), "placeholder")}, perTipo.Objects...)
		}
		perTipo.Refresh()
		if len(dev) == 0 && s.Changes == nil {
			corpo.Objects[1].(*fyne.Container).Objects[1].(*widget.Label).SetText(T("mr_nessun_dispositivo"))
			corpo.Objects[1].Show()
			corpo.Objects[0].Hide()
		} else {
			corpo.Objects[1].Hide()
			corpo.Objects[0].Show()
		}
		lista.Refresh()
	}
	st.ascolta(tBase, aggiornaBase)
	st.ascolta(tBase, aggiorna)
	st.ascolta(tLavoro, aggiorna)
	st.ascolta(tRisultati, aggiorna)
	st.ascolta(tNoti, func() { lista.Refresh() })
	aggiornaBase()
	aggiorna()
	testaPagina := container.NewVBox(aiuto, comandi, rigaSintesi, erroreScan, spariti)
	return container.NewBorder(testaPagina, nil, nil, nil, corpo)
}

// chiediNome: il nome con cui ricordare un dispositivo noto.
func chiediNome(d audit.Device) {
	e := widget.NewEntry()
	e.SetText(d.Name)
	e.SetPlaceHolder(d.IP + " · " + d.MAC)
	dlg := dialog.NewForm(T("mr_segna_noto"), T("mr_salva"), T("mr_annulla"),
		[]*widget.FormItem{widget.NewFormItem(T("mr_nome"), e)},
		func(ok bool) {
			if ok {
				st.segnaNoto(d.MAC, strings.TrimSpace(e.Text), false)
			}
		}, st.win)
	dlg.Resize(fyne.NewSize(420, 160))
	dlg.Show()
	st.win.Canvas().Focus(e)
}

// dettagliDispositivo: "Stampante · HP LaserJet Pro M404dn · Linux · NPI1A2B3C"
func dettagliDispositivo(d audit.Device) string {
	var l []string
	if t := audit.NomeTipo(d.Type); t != "" {
		l = append(l, t)
	}
	mm := strings.TrimSpace(d.Brand + " " + d.Model)
	// il modello contiene già la marca ("HP LaserJet…")
	if d.Brand != "" && strings.HasPrefix(strings.ToLower(d.Model), strings.ToLower(d.Brand)) {
		mm = d.Model
	}
	if mm != "" {
		l = append(l, mm)
	}
	if d.OS != "" {
		l = append(l, d.OS)
	}
	if d.Hostname != "" && !strings.EqualFold(d.Hostname, d.Name) {
		l = append(l, d.Hostname)
	}
	if len(l) == 0 {
		return "—"
	}
	return strings.Join(l, " · ")
}
