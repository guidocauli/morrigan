// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Porte: port scan con nmap (profili), host e porte trovati con le note
// dell'analisi, i CVE di ogni servizio, i cambiamenti dal precedente. I
// risultati si copiano in testo: tutto lo scan, un host, una porta, un
// rilievo o l'uscita di uno script (audit.ReportText e simili).

package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
)

var profili = []string{audit.ProfileDiscovery, audit.ProfileQuick, audit.ProfileFull, audit.ProfileFootprint, audit.ProfileVuln}

func paginaPorte() fyne.CanvasObject {
	bersaglio := widget.NewEntry()
	bersaglio.SetPlaceHolder("192.168.1.10 · 10.0.0.0/24")
	inventario := widget.NewSelect(nil, nil)
	inventario.PlaceHolder = T("mr_scegli_host")
	porte := widget.NewEntry()
	porte.SetPlaceHolder("22,80,443,8000-8100")
	nomiProfili := make([]string, len(profili))
	for i, p := range profili {
		nomiProfili[i] = T("mr_profilo_" + p)
	}
	// a tendina: una fila di opzioni non va a capo e allargava la pagina
	profilo := widget.NewSelect(nomiProfili, nil)
	profilo.SetSelected(nomiProfili[1])
	priv := widget.NewCheck(T("mr_con_privilegi"), nil)
	aiuto := paragrafo("", "placeholder")
	scelto := func() string {
		for i, n := range nomiProfili {
			if n == profilo.Selected {
				return profili[i]
			}
		}
		return audit.ProfileQuick
	}
	aggiornaAiuto := func() {
		t := T("mr_profilo_aiuto_" + scelto())
		if priv.Checked {
			t += " " + T("mr_porte_priv")
		} else {
			t += " " + T("mr_porte_nopriv")
		}
		impostaParagrafo(aiuto, t, "placeholder")
	}
	profilo.OnChanged = func(string) { aggiornaAiuto() }
	priv.OnChanged = func(bool) { aggiornaAiuto() }
	var host []string
	inventario.OnChanged = func(string) {
		i := inventario.SelectedIndex()
		if i >= 0 && i < len(host) {
			bersaglio.SetText(host[i])
		}
	}
	var scansiona *widget.Button
	scansiona = pulsante(T("mr_scansiona"), func() {
		t := strings.Join(strings.FieldsFunc(bersaglio.Text, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }), " ")
		if t == "" {
			return
		}
		st.avvia(audit.Options{Kind: audit.KindPorts, Target: t, Profile: scelto(), Ports: strings.TrimSpace(porte.Text), Privileged: priv.Checked})
	})
	bersaglio.OnSubmitted = func(string) { scansiona.OnTapped() }

	riga1 := grigliaColonne(4,
		campo(T("mr_bersaglio"), bersaglio),
		campo(T("mr_dall_inventario"), inventario),
		campo(T("mr_porte_opz"), porte),
		campo(T("mr_profilo"), profilo))
	riga2 := container.NewBorder(nil, nil, nil, aCapo(priv, scansiona))

	sintesi := paragrafo("", "placeholder")
	copiaTutto := widget.NewButtonWithIcon(T("mr_copia_tutto"), theme.ContentCopyIcon(), nil)
	copiaTutto.Importance = widget.LowImportance
	copiaTutto.OnTapped = func() {
		if s := st.Risultati[audit.KindPorts]; s != nil {
			copiaTesto(copiaTutto, audit.ReportText(s))
		}
	}
	rigaSintesi := container.NewBorder(nil, nil, nil, aCapo(bottoneEsporta(audit.KindPorts, "morrigan-host"), copiaTutto), sintesi)
	erroreScan := paragrafo("", "error")
	chiuse := paragrafo("", "warning")
	cveTesto := paragrafo("", "placeholder")
	var cveBott *widget.Button
	cveBott = pulsanteLieve(T("mr_cve_cerca"), func() {
		if s := st.Risultati[audit.KindPorts]; s != nil {
			st.avviaCVE(s.ID, audit.KindPorts, !s.CVEChecked.IsZero())
		}
	})
	rigaCVE := container.NewBorder(nil, nil, nil, cveBott, cveTesto)
	elenco := container.NewVBox()
	scorriHost := container.NewVScroll(container.NewPadded(elenco))
	servizi, cambi, stat := container.NewVBox(), container.NewVBox(), container.NewVBox()
	tHost, tAperte, tServ, tCVE, tGravi, tNuove := nuovaTessera(T("mr_porte_t_host")), nuovaTessera(T("mr_porte_t_aperte")), nuovaTessera(T("mr_porte_t_servizi")),
		nuovaTessera(T("mr_est_t_cve")), nuovaTessera(T("mr_porte_t_gravi")), nuovaTessera(T("mr_porte_t_nuove"))
	difesa := container.NewVBox()
	tabs := schede(
		container.NewTabItem(T("mr_porte_scheda_host"), scorriHost),
		container.NewTabItem(T("mr_porte_scheda_servizi"), scorri(servizi)),
		container.NewTabItem(T("mr_rete_scheda_cambi"), scorri(cambi)),
		container.NewTabItem(T("mr_scheda_difesa"), scorri(difesa)),
		container.NewTabItem(T("mr_log_statistiche"), scorri(stat)),
	)
	scorri := container.NewBorder(filaTessere(tHost, tAperte, tServ, tCVE, tGravi, tNuove), nil, nil, nil, tabs)
	vuota := vuoto(T("mr_porte_vuota"))
	corpo := container.NewStack(scorri, vuota)

	aggiornaBase := func() {
		host = host[:0]
		voci := []string{}
		for _, h := range st.Host {
			voci = append(voci, h.Name+" · "+h.Address)
			host = append(host, h.Address)
		}
		inventario.Options = voci
		inventario.Refresh()
		if len(voci) == 0 {
			inventario.Disable()
		} else {
			inventario.Enable()
		}
		if !st.Privilegi() {
			priv.SetChecked(false)
			priv.Disable()
		} else {
			priv.Enable()
		}
	}
	ultimo := ""
	aggiorna := func() {
		abilita(scansiona, st.Lavoro == nil)
		s := st.Risultati[audit.KindPorts]
		abilita(cveBott, st.Lavoro == nil && s != nil && s.Error == "" && len(s.Hosts) > 0)
		if s == nil {
			rigaCVE.Hide()
			impostaParagrafo(sintesi, "", "placeholder")
			copiaTutto.Hide()
			impostaParagrafo(erroreScan, "", "error")
			impostaParagrafo(chiuse, "", "warning")
			vuota.Show()
			scorri.Hide()
			ultimo = ""
			return
		}
		difesa.Objects = costruisciDifesa(s)
		difesa.Refresh()
		prof := s.Profile
		if prof == "" {
			prof = audit.ProfileQuick
		}
		t := T("mr_ultimo", quando(s.Started), s.Target) + " · " + T("mr_profilo_"+prof) + " · " + durata(s.Finished.Sub(s.Started))
		c := s.Changes
		var ch []string
		if c == nil {
			t += " · " + T("mr_primo_scan")
		} else {
			t += " · " + T("mr_cambi_porte", len(c.OpenedPorts), len(c.ClosedPorts), len(c.NewHosts), len(c.GoneHosts))
			for _, p := range c.ClosedPorts {
				ch = append(ch, T("mr_c_porta_chiusa", p.Host, fmt.Sprintf("%d/%s", p.Port, p.Proto), p.Service))
			}
			for _, h := range c.GoneHosts {
				ch = append(ch, T("mr_c_host_sparito", h))
			}
		}
		impostaParagrafo(sintesi, t, "placeholder")
		copiaTutto.Show()
		impostaParagrafo(erroreScan, strings.TrimSpace(s.Error+"\n"+s.CVEError), "error")
		impostaParagrafo(chiuse, "", "warning")
		// CVE
		aperti, gravi := contaCVE(s)
		if audit.WithCVE(prof) || !s.CVEChecked.IsZero() || prof != audit.ProfileDiscovery {
			rigaCVE.Show()
		} else {
			rigaCVE.Hide()
		}
		if !s.CVEChecked.IsZero() {
			cveBott.SetText(T("mr_cve_aggiorna"))
			impostaParagrafo(cveTesto, T("mr_cve_sintesi", aperti, gravi, quando(s.CVEChecked)), nomeColoreCVE(map[bool]string{true: "high"}[gravi > 0]))
		} else {
			cveBott.SetText(T("mr_cve_cerca"))
			impostaParagrafo(cveTesto, T("mr_cve_mai"), "placeholder")
		}
		// gli host si ricostruiscono solo se lo scan è un altro o è cambiato
		chiave := fmt.Sprintf("%s|%v|%v", s.ID, s.CVEChecked, s.Finished)
		if chiave == ultimo {
			return
		}
		// uno scan aperto (o appena fatto) ripropone i suoi parametri se il
		// campo del bersaglio è vuoto
		if strings.TrimSpace(bersaglio.Text) == "" {
			bersaglio.SetText(s.Target)
			porte.SetText(s.Ports)
			for i, p := range profili {
				if p == prof {
					profilo.SetSelected(nomiProfili[i])
				}
			}
		}
		ultimo = chiave
		// con i risultati la spiegazione del profilo si toglie (lascia posto
		// alla tabella); torna quando si cambia profilo o privilegi
		aiuto.Hide()
		elenco.Objects = nil
		aperte := map[string]bool{}
		nuoviHost := map[string]bool{}
		if c != nil {
			for _, p := range c.OpenedPorts {
				aperte[fmt.Sprintf("%s|%s|%d", p.Host, p.Proto, p.Port)] = true
			}
			for _, h := range c.NewHosts {
				nuoviHost[h] = true
			}
		}
		for _, h := range s.Hosts {
			elenco.Add(schedaHost(h, nuoviHost[h.Address], aperte))
		}
		// servizi: porta, servizio e prodotto con gli host che li hanno
		type chiaveServ struct{ porta, serv, prod string }
		perServ := map[chiaveServ][]string{}
		perPorta, perNome, perOS := map[string]int{}, map[string]int{}, map[string]int{}
		nAperte := 0
		pubblici := false
		for _, h := range s.Hosts {
			if ip := net.ParseIP(h.Address); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
				pubblici = true
			}
			if h.OS != "" {
				perOS[h.OS]++
			}
			for _, p := range h.Ports {
				if p.State != "open" {
					continue
				}
				nAperte++
				k := chiaveServ{fmt.Sprintf("%d/%s", p.Port, p.Proto), p.Service, strings.TrimSpace(p.Product + " " + p.Version)}
				perServ[k] = append(perServ[k], h.Address)
				perPorta[k.porta]++
				if p.Service != "" {
					perNome[p.Service]++
				}
			}
		}
		chiavi := make([]chiaveServ, 0, len(perServ))
		for k := range perServ {
			chiavi = append(chiavi, k)
		}
		sort.Slice(chiavi, func(i, j int) bool {
			if len(perServ[chiavi[i]]) != len(perServ[chiavi[j]]) {
				return len(perServ[chiavi[i]]) > len(perServ[chiavi[j]])
			}
			return chiavi[i].porta < chiavi[j].porta
		})
		lS := []float32{100, 130, 0, 70, 0}
		servizi.Objects = []fyne.CanvasObject{intestazione(lS, T("mr_porta"), T("mr_servizio"), T("mr_versione"), "HOST", "")}
		for _, k := range chiavi {
			h := perServ[k]
			servizi.Add(riga(lS, cella(k.porta, widget.MediumImportance), cella(k.serv, widget.MediumImportance), cellaPiccola(k.prod, widget.LowImportance),
				cella(strconv.Itoa(len(h)), widget.MediumImportance), cellaPiccola(strings.Join(h, " "), widget.LowImportance)))
		}
		if len(chiavi) == 0 {
			servizi.Objects = []fyne.CanvasObject{paragrafo(T("mr_nessuna_porta"), "placeholder")}
		}
		servizi.Refresh()
		// cambiamenti
		cambi.Objects = nil
		if c != nil {
			sez := func(tit string, l []string, imp widget.Importance) {
				cambi.Add(titoletto(tit))
				if len(l) == 0 {
					cambi.Add(paragrafo(T("mr_nessuno"), "placeholder"))
				}
				for _, x := range l {
					cambi.Add(cella(x, imp))
				}
			}
			var ap, cl []string
			for _, p := range c.OpenedPorts {
				ap = append(ap, fmt.Sprintf("%s  %d/%s  %s", p.Host, p.Port, p.Proto, p.Service))
			}
			for _, p := range c.ClosedPorts {
				cl = append(cl, fmt.Sprintf("%s  %d/%s  %s", p.Host, p.Port, p.Proto, p.Service))
			}
			sez(T("mr_porte_aperte_nuove"), ap, widget.DangerImportance)
			sez(T("mr_porte_chiuse"), cl, widget.WarningImportance)
			sez(T("mr_porte_host_nuovi"), c.NewHosts, widget.DangerImportance)
			sez(T("mr_porte_host_spariti"), c.GoneHosts, widget.WarningImportance)
			tNuove.Numero(len(c.OpenedPorts), cCritico)
		} else {
			cambi.Add(paragrafo(T("mr_primo_scan"), "placeholder"))
			tNuove.Imposta("—", cTestoDim)
		}
		cambi.Refresh()
		tHost.Numero(len(s.Hosts), cAccento)
		tAperte.Numero(nAperte, cAccento)
		tServ.Numero(len(perNome), cAccento)
		tCVE.Numero(aperti, cAttenzion)
		tGravi.Numero(gravi, cCritico)
		stat.Objects = []fyne.CanvasObject{
			colonneDue(classifica(T("mr_porte_per_porta"), ordinaConti(perPorta), 15), classifica(T("mr_porte_per_servizio"), ordinaConti(perNome), 15)),
			widget.NewSeparator(), classifica(T("mr_porte_per_os"), ordinaConti(perOS), 10),
		}
		if pubblici {
			stat.Add(aCapo(pulsanteLieve(T("mr_geo_mostra_mappa"), func() { mostraSullaMappa(audit.KindPorts) })))
		}
		stat.Refresh()
		_ = ch
		if len(s.Hosts) == 0 {
			l := vuota.(*fyne.Container).Objects[1].(*widget.Label)
			if s.Error == "" {
				l.SetText(T("mr_nessun_host"))
			} else {
				l.SetText(T("mr_porte_vuota"))
			}
			vuota.Show()
			scorri.Hide()
		} else {
			vuota.Hide()
			scorri.Show()
			scorriHost.ScrollToTop()
			tabs.SelectIndex(0)
		}
		elenco.Refresh()
	}
	st.ascolta(tBase, aggiornaBase)
	st.ascolta(tLavoro, aggiorna)
	st.ascolta(tRisultati, aggiorna)
	st.ascolta(tPorte, func() {
		if st.BersaglioPorte != "" {
			bersaglio.SetText(st.BersaglioPorte)
			st.BersaglioPorte = ""
		}
	})
	aggiornaBase()
	aggiornaAiuto()
	aggiorna()
	if st.BersaglioPorte != "" {
		bersaglio.SetText(st.BersaglioPorte)
		st.BersaglioPorte = ""
	}
	testa := container.NewVBox(riga1, riga2, aiuto, widget.NewSeparator(), rigaSintesi, erroreScan, chiuse, rigaCVE)
	return container.NewBorder(testa, nil, nil, nil, corpo)
}

// contaCVE: CVE aperti (non corretti) sulle porte aperte, e quanti critici o alti.
func contaCVE(s *audit.Scan) (int, int) {
	n, g := 0, 0
	for _, h := range s.Hosts {
		for _, p := range h.Ports {
			for _, c := range p.CVEs {
				if c.Fixed {
					continue
				}
				n++
				if c.Severity == "critical" || c.Severity == "high" {
					g++
				}
			}
		}
	}
	return n, g
}

// porta, stato, servizio, versione, copia
var larghezzePorte = []float32{90, 110, 150, 0, 36}

// una versione più lunga di così si legge intera sotto la riga
const versioneLunga = 44

// schedaHost: un host con le sue porte; ogni porta, ogni rilievo e l'uscita
// degli script si copiano, come l'host intero.
func schedaHost(h audit.Host, nuovo bool, aperte map[string]bool) fyne.CanvasObject {
	nomi := []string{}
	for _, x := range []string{h.Hostname} {
		if x != "" {
			nomi = append(nomi, x)
		}
	}
	if h.Name != "" {
		nomi = append(nomi, "« "+h.Name+" »")
	}
	tit := testo(h.Address, cAccento, 16)
	tit.TextStyle.Bold = true
	segno := testo("", cCritico, 0)
	if nuovo {
		segno.Text = T("mr_nuovo")
	}
	det := []string{}
	if h.MAC != "" {
		det = append(det, h.MAC+" "+h.Vendor)
	}
	if t := audit.NomeTipo(h.Type); t != "" {
		det = append(det, t)
	}
	if h.OS != "" {
		det = append(det, h.OS)
	}
	var altro *widget.Button
	altro = pulsanteLieve("⋯", func() { menuRisorsa(h.Address, altro) })
	copiaHost := widget.NewButtonWithIcon(T("mr_copia_host"), theme.ContentCopyIcon(), nil)
	copiaHost.Importance = widget.LowImportance
	copiaHost.OnTapped = func() { copiaTesto(copiaHost, audit.HostText(h)) }
	// indirizzo e pulsanti in testa; nomi e dettagli (anche lunghi) sotto,
	// a capo
	box := container.NewVBox(container.NewBorder(nil, nil, aCapo(tit, segno), aCapo(copiaHost, altro)))
	if len(nomi) > 0 {
		box.Add(paragrafo(strings.Join(nomi, "  "), theme.ColorNameForeground))
	}
	if len(det) > 0 {
		box.Add(paragrafo(strings.Join(det, " · "), theme.ColorNamePlaceHolder))
	}
	for _, n := range h.Notes {
		box.Add(rigaRilievo(n))
	}
	if len(h.Scripts) > 0 {
		box.Add(scriptPorta(h.Scripts))
	}
	if len(h.Ports) == 0 {
		box.Add(testo(T("mr_nessuna_porta"), cTestoDim, 0))
	} else {
		box.Add(intestazione(larghezzePorte, T("mr_porta"), T("mr_stato"), T("mr_servizio"), T("mr_versione"), ""))
	}
	for _, p := range h.Ports {
		aperta := p.State == "open"
		nuova := aperte[fmt.Sprintf("%s|%s|%d", h.Address, p.Proto, p.Port)]
		statoT, statoImp := p.State, widget.LowImportance
		if aperta {
			statoImp = widget.SuccessImportance
		}
		if nuova {
			statoT += " · " + T("mr_nuova")
			statoImp = widget.DangerImportance
		}
		serv := p.Service
		if p.Tunnel != "" {
			serv = p.Tunnel + "/" + serv
		}
		ver := strings.TrimSpace(p.Product + " " + p.Version)
		// una versione lunga (con le informazioni in più di nmap) va per
		// intero sotto la riga, a capo; nella colonna resta il prodotto
		lunga := len([]rune(ver)) > versioneLunga
		colVer := ver
		if lunga {
			colVer = p.Product
		}
		porta := p
		box.Add(riga(larghezzePorte, cella(fmt.Sprintf("%d/%s", p.Port, p.Proto), widget.MediumImportance), cella(statoT, statoImp),
			cella(serv, widget.MediumImportance), cella(colVer, widget.LowImportance),
			bottoneCopia(func() string { return audit.PortText(h, porta) })))
		if lunga {
			box.Add(container.NewPadded(paragrafo(ver, "placeholder")))
		}
		for _, n := range p.Notes {
			box.Add(container.NewPadded(rigaRilievo(n)))
		}
		if len(p.CVEs) > 0 {
			box.Add(rigaCVEPorta(h, p))
		}
		if len(p.Scripts) > 0 {
			box.Add(scriptPorta(p.Scripts))
		}
	}
	return container.NewVBox(sfondo(cSuperf, box), widget.NewSeparator())
}

// rigaRilievo: un rilievo dell'analisi (va a capo) con il suo pulsante copia.
func rigaRilievo(n audit.Finding) fyne.CanvasObject {
	return container.NewBorder(nil, nil, nil, bottoneCopia(func() string { return audit.FindingLine(n) }),
		paragrafo("▲ "+audit.FindingText(n), nomeColoreGravita(n.Severity)))
}

// bottoneCopia: solo l'icona; il testo si calcola al clic.
func bottoneCopia(t func() string) *widget.Button {
	var b *widget.Button
	b = widget.NewButtonWithIcon("", theme.ContentCopyIcon(), func() { copiaTesto(b, t()) })
	b.Importance = widget.LowImportance
	return b
}

// copiaTesto: negli appunti, e il pulsante lo conferma per un momento.
func copiaTesto(b *widget.Button, t string) {
	st.win.Clipboard().SetContent(t)
	if b == nil {
		return
	}
	// si torna sempre all'icona della copia (due clic di seguito non devono
	// lasciare la spunta)
	b.SetIcon(theme.ConfirmIcon())
	time.AfterFunc(1200*time.Millisecond, func() { fyne.Do(func() { b.SetIcon(theme.ContentCopyIcon()) }) })
}

// rigaCVEPorta: quanti CVE aperti, il più grave, e il passaggio alla pagina CVE.
func rigaCVEPorta(h audit.Host, p audit.Port) fyne.CanvasObject {
	var aperti []audit.CVE
	corretti := 0
	distro := ""
	for _, c := range p.CVEs {
		if c.Fixed {
			corretti++
			distro = c.Distro
		} else {
			aperti = append(aperti, c)
		}
	}
	sort.SliceStable(aperti, func(i, j int) bool { return aperti[i].Score > aperti[j].Score })
	t := T("mr_cve_porta_nessuno")
	col := "placeholder"
	if len(aperti) > 0 {
		t = T("mr_cve_porta", len(aperti), aperti[0].ID, fmt.Sprintf("%.1f", aperti[0].Score))
		col = string(nomeColoreCVE(aperti[0].Severity))
	}
	if corretti > 0 {
		t += "  ·  " + T("mr_cve_porta_corretti", corretti, distro)
	}
	vai := pulsanteLieve(T("mr_sez_cve")+" →", func() {
		st.FonteCVE = audit.KindPorts
		st.FiltroCVE = fmt.Sprintf("%s %d/%s", h.Address, p.Port, p.Proto)
		st.avvisa(tCVE)
		st.vaiPagina("cve")
	})
	return container.NewBorder(nil, nil, nil, vai, paragrafo(t, fyne.ThemeColorName(col)))
}

// scriptPorta: l'uscita degli script NSE, chiusa di serie. Le righe vanno a
// capo (niente scorrimento orizzontale, che si mangiava la rotella della
// pagina) e ogni script si copia da solo, oppure tutti insieme.
func scriptPorta(s map[string]string) fyne.CanvasObject {
	nomi := make([]string, 0, len(s))
	for k := range s {
		nomi = append(nomi, k)
	}
	sort.Strings(nomi)
	tutto := ""
	corpo := container.NewVBox()
	for _, k := range nomi {
		uscita := strings.TrimRight(s[k], " \n\t")
		righe := []string{}
		for _, l := range strings.Split(strings.TrimSpace(uscita), "\n") {
			righe = append(righe, strings.TrimRight(l, " \t\r"))
		}
		blocco := k + ":\n  " + strings.Join(righe, "\n  ")
		tutto += blocco + "\n"
		tit := testo(k, cAccento, 12)
		tit.TextStyle.Bold = true
		corpo.Add(container.NewBorder(nil, nil, nil, bottoneCopia(func() string { return blocco }), tit))
		corpo.Add(testoMono(strings.Join(righe, "\n")))
	}
	if len(nomi) > 1 {
		copiaTutti := widget.NewButtonWithIcon(T("mr_copia_script"), theme.ContentCopyIcon(), nil)
		copiaTutti.Importance = widget.LowImportance
		copiaTutti.OnTapped = func() { copiaTesto(copiaTutti, strings.TrimRight(tutto, "\n")) }
		corpo.Objects = append([]fyne.CanvasObject{aCapo(copiaTutti)}, corpo.Objects...)
	}
	return widget.NewAccordion(widget.NewAccordionItem("NSE · "+strings.Join(nomi, ", "), corpo))
}
