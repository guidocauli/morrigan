// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// CVE: i bollettini dei servizi trovati da un port scan o dei pacchetti
// dell'audit locale, con filtro, dettaglio e chiave dell'API NVD.

package main

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/engage"
)

// voceCVE: un CVE con le porte (o i pacchetti) che colpisce.
type voceCVE struct {
	audit.CVE
	colpiti []string // "host 22/tcp · OpenSSH 9.2p1" o "openssh-server 1:9.6p1"
	cerca   string   // testo in minuscolo per il filtro
}

func elencoCVE(s *audit.Scan) []voceCVE {
	idx := map[string]int{}
	var l []voceCVE
	agg := func(c audit.CVE, dove, testoExtra string) {
		if i, ok := idx[c.ID]; ok {
			l[i].colpiti = append(l[i].colpiti, dove)
			l[i].cerca += " " + strings.ToLower(dove+" "+testoExtra)
			// aperto da qualche parte: aperto
			if !c.Fixed {
				l[i].Fixed = false
			}
			return
		}
		idx[c.ID] = len(l)
		l = append(l, voceCVE{CVE: c, colpiti: []string{dove}, cerca: strings.ToLower(c.ID + " " + c.Summary + " " + dove + " " + testoExtra)})
	}
	if s == nil {
		return nil
	}
	for _, h := range s.Hosts {
		for _, p := range h.Ports {
			prod := strings.TrimSpace(p.Product + " " + p.Version)
			for _, c := range p.CVEs {
				agg(c, fmt.Sprintf("%s %d/%s · %s", h.Address, p.Port, p.Proto, prod), h.Hostname+" "+h.Name)
			}
		}
	}
	for _, k := range s.Packages {
		for _, c := range k.CVEs {
			agg(c, k.Name+" "+k.Version, strings.Join(k.Programs, " "))
		}
	}
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].Fixed != l[j].Fixed {
			return !l[i].Fixed
		}
		return l[i].Score > l[j].Score
	})
	return l
}

func paginaCVE() fyne.CanvasObject {
	fonti := []string{audit.KindPorts, audit.KindLocal}
	nomiFonti := []string{T("mr_cve_fonte_ports"), T("mr_cve_fonte_local")}
	// a tendina: una fila di opzioni non va a capo e allargava la pagina
	fonte := widget.NewSelect(nomiFonti, nil)
	filtro := widget.NewEntry()
	filtro.SetPlaceHolder("CVE-2024-…, openssh, 192.168.1.10 22/tcp")
	corretti := widget.NewCheck("", nil)
	var cerca *widget.Button
	cerca = pulsanteLieve(T("mr_cve_cerca"), func() {
		if s := st.Risultati[st.FonteCVE]; s != nil {
			st.avviaCVE(s.ID, st.FonteCVE, !s.CVEChecked.IsZero())
		}
	})
	sintesi := paragrafo("", "placeholder")

	var tutti, mostrati []voceCVE
	scelto := ""
	lista := widget.NewList(
		func() int { return len(mostrati) },
		func() fyne.CanvasObject {
			return container.NewVBox(
				riga([]float32{170, 0}, cella("", widget.MediumImportance), cellaPiccola("", widget.LowImportance)),
				cellaPiccola("", widget.LowImportance))
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i >= len(mostrati) {
				return
			}
			c := mostrati[i]
			b := o.(*fyne.Container).Objects
			su := b[0].(*fyne.Container).Objects
			id, grav, giu := su[0].(*widget.Label), su[1].(*widget.Label), b[1].(*widget.Label)
			imp := widget.MediumImportance
			if c.Fixed {
				imp = widget.LowImportance
			}
			impostaCella(id, c.ID, imp)
			impostaCella(grav, punteggio(c.CVE), impCVE(c.Severity))
			if c.Fixed {
				impostaCella(giu, T("mr_cve_corretto", c.Distro), widget.LowImportance)
			} else {
				impostaCella(giu, strings.Join(c.colpiti, ", "), widget.LowImportance)
			}
		})

	// dettaglio
	dTitolo := testo("", cAccento, 18)
	dTitolo.TextStyle.Bold = true
	dMeta := paragrafo("", "placeholder")
	dSommario := paragrafo("", "foreground")
	dStato := paragrafo("", "placeholder")
	dColpiti := container.NewVBox()
	dRif := container.NewVBox()
	dettaglio := container.NewVBox(dTitolo, dMeta, dSommario, dStato,
		titoletto(T("mr_cve_colpiti")), dColpiti, titoletto(T("mr_cve_riferimenti")), dRif)
	scorriDett := container.NewVScroll(container.NewPadded(dettaglio))
	scorriDett.Hide()
	mostraDettaglio := func(c *voceCVE) {
		if c == nil {
			scorriDett.Hide()
			return
		}
		dTitolo.Text = c.ID
		dTitolo.Refresh()
		meta := []string{punteggioLungo(c.CVE)}
		if c.Published != "" {
			meta = append(meta, T("mr_cve_pubblicato", c.Published))
		}
		up := make([]string, len(c.Sources))
		for i, x := range c.Sources {
			up[i] = strings.ToUpper(x)
		}
		meta = append(meta, T("mr_cve_fonti", strings.Join(up, " + ")))
		impostaParagrafo(dMeta, strings.Join(meta, "  ·  "), nomeColoreCVE(c.Severity))
		impostaParagrafo(dSommario, c.Summary, "foreground")
		if c.Fixed {
			impostaParagrafo(dStato, T("mr_cve_corretto_lungo", c.Distro), "success")
		} else {
			impostaParagrafo(dStato, T("mr_cve_aperto_lungo", c.Distro), "warning")
		}
		// le porte colpite: verso l'host; il rilievo nell'incarico, se c'è
		dColpiti.Objects = nil
		for i, x := range c.colpiti {
			if i >= 40 {
				dColpiti.Add(paragrafo(T("mr_altri", len(c.colpiti)-40), "placeholder"))
				break
			}
			var azioni []fyne.CanvasObject
			if h := strings.Fields(x); len(h) > 0 && net.ParseIP(h[0]) != nil {
				host := h[0]
				azioni = append(azioni, pulsanteLieve(T("nav_port_scan_host"), func() {
					st.BersaglioPorte = host
					st.avvisa(tPorte)
					nav.VaiRadice(audit.KindPorts)
				}))
			}
			dColpiti.Add(container.NewBorder(nil, nil, nil, aCapo(azioni...), cellaPiccola(x, widget.MediumImportance)))
		}
		if id := st.IncaricoAttivo; id != "" {
			if fs, err := engage.Findings(id); err == nil {
				for _, f := range fs {
					if f.CVE == c.ID {
						fid := f.ID
						dColpiti.Add(container.NewBorder(nil, nil, nil, pulsanteLieve(T("eng_apri"), func() { apriRilievo(id, fid) }),
							cellaPiccola(T("nav_rilievo_incarico", f.ID, T("eng_st_"+f.Status)), widget.HighImportance)))
					}
				}
			}
		}
		dColpiti.Refresh()
		dRif.Objects = nil
		visti := map[string]bool{}
		for _, r := range append([]string{"https://nvd.nist.gov/vuln/detail/" + c.ID}, c.Refs...) {
			if visti[r] {
				continue
			}
			visti[r] = true
			if u, err := url.Parse(r); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
				h := widget.NewHyperlink(r, u)
				h.Wrapping = fyne.TextWrapBreak
				dRif.Add(h)
			}
		}
		dRif.Refresh()
		scorriDett.Show()
		scorriDett.ScrollToTop()
	}
	lista.OnSelected = func(i widget.ListItemID) {
		if i < len(mostrati) {
			scelto = mostrati[i].ID
			mostraDettaglio(&mostrati[i])
		}
	}

	// chiave NVD
	chiaveTesto := paragrafo("", "placeholder")
	chiave := widget.NewPasswordEntry()
	chiave.SetPlaceHolder("NVD API key")
	salvaChiave := pulsanteLieve(T("mr_cve_chiave_salva"), nil)
	togliChiave := pulsanteLieve(T("mr_cve_chiave_togli"), nil)
	rigaChiave := container.NewBorder(nil, nil, nil, aCapo(salvaChiave, togliChiave), chiave)
	aggiornaChiave := func() {
		if audit.NVDKey(st.dir) != "" {
			impostaParagrafo(chiaveTesto, T("mr_cve_chiave_si"), "success")
			chiave.Hide()
			salvaChiave.Hide()
			togliChiave.Show()
		} else {
			impostaParagrafo(chiaveTesto, T("mr_cve_chiave_no")+" https://nvd.nist.gov/developers/request-an-api-key", "placeholder")
			chiave.Show()
			salvaChiave.Show()
			togliChiave.Hide()
		}
	}
	salvaChiave.OnTapped = func() {
		if k := strings.TrimSpace(chiave.Text); k != "" {
			if err := audit.SetNVDKey(st.dir, k); err != nil {
				st.mostraErrore(err)
			}
			chiave.SetText("")
			aggiornaChiave()
		}
	}
	togliChiave.OnTapped = func() {
		if err := audit.SetNVDKey(st.dir, ""); err != nil {
			st.mostraErrore(err)
		}
		aggiornaChiave()
	}

	filtra := func() {
		f := strings.Fields(strings.ToLower(filtro.Text))
		mostrati = mostrati[:0]
		for _, c := range tutti {
			if c.Fixed && !corretti.Checked {
				continue
			}
			ok := true
			for _, x := range f {
				if !strings.Contains(c.cerca, x) {
					ok = false
					break
				}
			}
			if ok {
				mostrati = append(mostrati, c)
			}
		}
		lista.UnselectAll()
		lista.Refresh()
		trovato := false
		for i := range mostrati {
			if mostrati[i].ID == scelto {
				lista.Select(i)
				trovato = true
				break
			}
		}
		if !trovato {
			mostraDettaglio(nil)
		}
	}
	vuota := vuoto("")
	corpo := container.NewStack(container.NewHSplit(lista, scorriDett), vuota)
	corpo.Objects[0].(*container.Split).Offset = 0.42

	aggiorna := func() {
		s := st.Risultati[st.FonteCVE]
		abilita(cerca, st.Lavoro == nil && s != nil && s.Error == "")
		for i, f := range fonti {
			if f == st.FonteCVE && fonte.Selected != nomiFonti[i] {
				fonte.SetSelected(nomiFonti[i])
			}
		}
		if filtro.Text != st.FiltroCVE {
			filtro.SetText(st.FiltroCVE)
		}
		tutti = elencoCVE(s)
		nc := 0
		for _, c := range tutti {
			if c.Fixed {
				nc++
			}
		}
		corretti.Text = T("mr_cve_mostra_corretti", nc)
		corretti.Refresh()
		lab := vuota.(*fyne.Container).Objects[1].(*widget.Label)
		switch {
		case s == nil:
			if st.FonteCVE == audit.KindLocal {
				lab.SetText(T("mr_cve_senza_locale"))
			} else {
				lab.SetText(T("mr_cve_senza_scan"))
			}
			impostaParagrafo(sintesi, "", "placeholder")
		case s.CVEChecked.IsZero():
			lab.SetText(T("mr_cve_vuoto"))
			impostaParagrafo(sintesi, T("mr_ultimo", quando(s.Started), s.Target)+" · "+T("mr_cve_mai"), "placeholder")
		default:
			impostaParagrafo(sintesi, T("mr_ultimo", quando(s.Started), s.Target)+" · "+T("mr_cve_elenco", len(tutti)-nc, nc, quando(s.CVEChecked)), "placeholder")
			lab.SetText(T("mr_cve_nessuno"))
		}
		if s != nil && !s.CVEChecked.IsZero() {
			cerca.SetText(T("mr_cve_aggiorna"))
		} else {
			cerca.SetText(T("mr_cve_cerca"))
		}
		filtra()
		if len(mostrati) == 0 {
			if len(tutti) > 0 {
				lab.SetText(T("mr_cve_nessuno_filtro"))
			}
			vuota.Show()
			corpo.Objects[0].Hide()
		} else {
			vuota.Hide()
			corpo.Objects[0].Show()
		}
	}
	fonte.OnChanged = func(v string) {
		for i, n := range nomiFonti {
			if n == v && st.FonteCVE != fonti[i] {
				st.FonteCVE = fonti[i]
				st.FiltroCVE = ""
				aggiorna()
			}
		}
	}
	filtro.OnChanged = func(v string) {
		if v != st.FiltroCVE {
			st.FiltroCVE = v
			aggiorna()
		}
	}
	corretti.OnChanged = func(bool) { aggiorna() }
	st.ascolta(tRisultati, aggiorna)
	st.ascolta(tLavoro, func() {
		s := st.Risultati[st.FonteCVE]
		abilita(cerca, st.Lavoro == nil && s != nil && s.Error == "")
	})
	st.ascolta(tCVE, aggiorna)
	aggiornaChiave()
	aggiorna()
	// fonte e filtro in colonne (una sotto l'altra se la finestra è stretta)
	comandi := container.NewVBox(grigliaColonne(2, campo(T("mr_cve_fonte"), fonte), campo(T("mr_cve_filtro"), filtro)),
		aCapo(corretti, cerca))
	testa := container.NewVBox(comandi, sintesi)
	piede := container.NewVBox(widget.NewSeparator(), chiaveTesto, rigaChiave)
	return container.NewBorder(testa, piede, nil, nil, corpo)
}

func punteggio(c audit.CVE) string {
	if c.Score > 0 {
		return fmt.Sprintf("%.1f %s", c.Score, T("mr_gravita_"+c.Severity))
	}
	if c.Severity == "" {
		return T("mr_gravita_nd")
	}
	return T("mr_gravita_" + c.Severity)
}

func punteggioLungo(c audit.CVE) string {
	if c.Score > 0 {
		return fmt.Sprintf("CVSS %.1f · %s", c.Score, T("mr_gravita_"+c.Severity))
	}
	return punteggio(c)
}
