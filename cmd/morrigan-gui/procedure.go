// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Procedure guidate: nuovo perimetro (dal dominio, con le reti proposte),
// modifica del perimetro, chiavi API con la prova, nuova recipe, fonti
// degli accessi, conferma dei moduli attivi.

package main

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/osint"
)

// procedura: una finestra a passi (Indietro, Avanti, Fine).
type procedura struct {
	d       dialog.Dialog
	passi   []func() fyne.CanvasObject
	prima   []func() error // controllo prima di passare al successivo
	i       int
	corpo   *fyne.Container
	titolo  *widget.Label
	errore  *widget.RichText
	indiet  *widget.Button
	avanti  *widget.Button
	fine    func() error
	nomi    []string
	lavoro  bool
	annulla context.CancelFunc
}

func nuovaProcedura(titolo string, nomi []string, passi []func() fyne.CanvasObject, prima []func() error, fine func() error) *procedura {
	p := &procedura{passi: passi, prima: prima, fine: fine, nomi: nomi}
	p.corpo = container.NewStack()
	p.titolo = widget.NewLabel("")
	p.titolo.Importance = widget.HighImportance
	p.errore = paragrafo("", "error")
	p.indiet = pulsanteLieve(T("mr_indietro"), func() { p.vai(p.i - 1) })
	p.avanti = pulsante(T("mr_avanti"), p.prossimo)
	chiudi := pulsanteLieve(T("mr_annulla"), func() {
		if p.annulla != nil {
			p.annulla()
		}
		p.d.Hide()
	})
	basso := container.NewHBox(chiudi, layout.NewSpacer(), p.indiet, p.avanti)
	cont := container.NewBorder(container.NewVBox(p.titolo, widget.NewSeparator()), container.NewVBox(p.errore, basso), nil, nil, p.corpo)
	p.d = dialog.NewCustomWithoutButtons(titolo, cont, st.win)
	p.d.Resize(fyne.NewSize(640, 520))
	p.vai(0)
	return p
}

func (p *procedura) vai(i int) {
	if i < 0 || i >= len(p.passi) {
		return
	}
	p.i = i
	impostaParagrafo(p.errore, "", "error")
	p.titolo.SetText(T("mr_passo", i+1, len(p.passi)) + " · " + p.nomi[i])
	p.corpo.Objects = []fyne.CanvasObject{container.NewVScroll(p.passi[i]())}
	p.corpo.Refresh()
	abilita(p.indiet, i > 0)
	if i == len(p.passi)-1 {
		p.avanti.SetText(T("mr_salva"))
	} else {
		p.avanti.SetText(T("mr_avanti"))
	}
}

func (p *procedura) prossimo() {
	if p.lavoro {
		return
	}
	if p.i < len(p.prima) && p.prima[p.i] != nil {
		if err := p.prima[p.i](); err != nil {
			impostaParagrafo(p.errore, messaggio(err), "error")
			return
		}
	}
	if p.i < len(p.passi)-1 {
		p.vai(p.i + 1)
		return
	}
	if err := p.fine(); err != nil {
		impostaParagrafo(p.errore, messaggio(err), "error")
		return
	}
	p.d.Hide()
}

// inLavoro: durante un'interrogazione i pulsanti sono spenti.
func (p *procedura) inLavoro(si bool) {
	p.lavoro = si
	abilita(p.avanti, !si)
	abilita(p.indiet, !si && p.i > 0)
}

func righeMulti(ph string) *widget.Entry {
	e := widget.NewMultiLineEntry()
	e.SetPlaceHolder(ph)
	e.Wrapping = fyne.TextWrapWord
	e.SetMinRowsVisible(3)
	return e
}

func asnDaTesto(s string) ([]int, error) {
	var l []int
	for _, x := range listaTesto(s) {
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(x), "AS"))
		if err != nil || n <= 0 {
			return nil, errTesto("mr_err_asn", x)
		}
		l = append(l, n)
	}
	return l, nil
}

type erroreTesto string

func (e erroreTesto) Error() string { return string(e) }

func errTesto(k string, args ...any) error { return erroreTesto(T(k, args...)) }

// --- perimetro ---------------------------------------------------------------------

// procPerimetro: nuovo perimetro a passi (dominio → reti proposte →
// esclusioni) o modifica di uno esistente (gli stessi passi, già riempiti).
func procPerimetro(vecchio *osint.Perimeter) {
	p := &osint.Perimeter{}
	if vecchio != nil {
		c := *vecchio
		p = &c
	}
	nome := widget.NewEntry()
	nome.SetPlaceHolder("ente")
	nome.SetText(p.Name)
	if vecchio != nil {
		nome.Disable()
	}
	descr := widget.NewEntry()
	descr.SetText(p.Description)
	domini := righeMulti("example.it\nexample.org")
	domini.SetText(strings.Join(p.Domains, "\n"))
	reti := righeMulti("192.0.2.0/24")
	reti.SetText(strings.Join(p.Networks, "\n"))
	asn := widget.NewEntry()
	asn.SetPlaceHolder("AS137")
	var asnT []string
	for _, a := range p.ASNs {
		asnT = append(asnT, "AS"+strconv.Itoa(a))
	}
	asn.SetText(strings.Join(asnT, " "))
	esclusi := righeMulti("test.example.it")
	esclusi.SetText(strings.Join(p.Exclude, "\n"))
	ca := widget.NewEntry()
	ca.SetPlaceHolder("Let's Encrypt, Sectigo")
	ca.SetText(strings.Join(p.ExpectedCAs, ", "))
	dnsdesk := widget.NewSelect([]string{T("mr_dnsdesk_auto"), T("mr_dnsdesk_off")}, nil)
	switch p.DNSDesk {
	case "off":
		dnsdesk.SetSelectedIndex(1)
	default:
		dnsdesk.SetSelectedIndex(0)
	}
	zone := righeMulti("/etc/bind/db.example.it")
	zone.SetText(strings.Join(p.ZoneFiles, "\n"))

	// passo 2: le reti proposte da RIPEstat
	proposte := container.NewVBox()
	statoProp := paragrafo("", "placeholder")
	var proc *procedura
	cerca := func() {
		d := listaTesto(domini.Text)
		if len(d) == 0 {
			return
		}
		ctx, annulla := context.WithCancel(context.Background())
		proc.annulla = annulla
		proc.inLavoro(true)
		impostaParagrafo(statoProp, T("mr_proponi_in_corso", d[0]), "placeholder")
		proposte.RemoveAll()
		go func() {
			pr, err := osint.SuggerisciPerimetro(ctx, d[0])
			nelThread(func() {
				proc.inLavoro(false)
				proc.annulla = nil
				if err != nil {
					impostaParagrafo(statoProp, messaggio(err), "error")
					return
				}
				if len(pr.Prefixes)+len(pr.ASNs) == 0 {
					impostaParagrafo(statoProp, T("mr_proponi_niente"), "placeholder")
					return
				}
				impostaParagrafo(statoProp, T("mr_proponi_aiuto", strings.Join(pr.IPs, ", ")), "placeholder")
				for _, x := range pr.Prefixes {
					x := x
					c := widget.NewCheck(x, func(si bool) {
						l := listaTesto(reti.Text)
						reti.SetText(strings.Join(toggle(l, x, si), "\n"))
					})
					c.SetChecked(contiene(listaTesto(reti.Text), x))
					proposte.Add(c)
				}
				for i, a := range pr.ASNs {
					s := "AS" + strconv.Itoa(a)
					c := widget.NewCheck(pr.Holders[i], func(si bool) {
						asn.SetText(strings.Join(toggle(listaTesto(asn.Text), s, si), " "))
					})
					c.SetChecked(contiene(listaTesto(asn.Text), s))
					proposte.Add(c)
				}
				proposte.Add(paragrafo(T("mr_proponi_avviso"), "warning"))
			})
		}()
	}
	passo1 := func() fyne.CanvasObject {
		return container.NewVBox(paragrafo(T("mr_per_passo1"), "placeholder"),
			campo(T("mr_per_nome"), nome), campo(T("mr_per_descr"), descr), campo(T("mr_per_domini"), domini))
	}
	passo2 := func() fyne.CanvasObject {
		return container.NewVBox(paragrafo(T("mr_per_passo2"), "placeholder"),
			container.NewHBox(pulsanteLieve(T("mr_proponi"), cerca)), statoProp, proposte,
			campo(T("mr_per_reti"), reti), campo(T("mr_per_asn"), asn))
	}
	passo3 := func() fyne.CanvasObject {
		return container.NewVBox(paragrafo(T("mr_per_passo3"), "placeholder"),
			campo(T("mr_per_esclusi"), esclusi), campo(T("mr_per_ca"), ca),
			campo(T("mr_per_dnsdesk"), dnsdesk), campo(T("mr_per_zone"), zone))
	}
	costruisci := func() (*osint.Perimeter, error) {
		q := *p
		q.Name = strings.TrimSpace(nome.Text)
		q.Description = strings.TrimSpace(descr.Text)
		q.Domains = listaTesto(domini.Text)
		q.Networks = listaTesto(reti.Text)
		a, err := asnDaTesto(asn.Text)
		if err != nil {
			return nil, err
		}
		q.ASNs = a
		q.Exclude = listaTesto(esclusi.Text)
		q.ExpectedCAs = nil
		for _, x := range strings.Split(ca.Text, ",") {
			if x = strings.TrimSpace(x); x != "" {
				q.ExpectedCAs = append(q.ExpectedCAs, x)
			}
		}
		q.DNSDesk = map[int]string{0: "auto", 1: "off"}[dnsdesk.SelectedIndex()]
		q.ZoneFiles = listaTesto(zone.Text)
		if err := q.Normalize(); err != nil {
			return nil, err
		}
		return &q, nil
	}
	controllo1 := func() error {
		if !osint.ValidName(strings.TrimSpace(nome.Text)) {
			return errTesto("mr_err_nome")
		}
		if vecchio == nil && st.perimetro(strings.TrimSpace(nome.Text)) != nil {
			return errTesto("mr_err_nome_esiste", nome.Text)
		}
		if len(listaTesto(domini.Text)) == 0 {
			return errTesto("mr_err_domini")
		}
		return nil
	}
	controllo2 := func() error { _, err := costruisci(); return err }
	titolo := T("mr_per_nuovo")
	if vecchio != nil {
		titolo = T("mr_per_modifica")
	}
	proc = nuovaProcedura(titolo, []string{T("mr_per_t1"), T("mr_per_t2"), T("mr_per_t3")},
		[]func() fyne.CanvasObject{passo1, passo2, passo3}, []func() error{controllo1, controllo2},
		func() error {
			q, err := costruisci()
			if err != nil {
				return err
			}
			if err := osint.SavePerimeter(st.dir, q); err != nil {
				return err
			}
			st.PerimetroScelto = q.Name
			st.caricaOSINT()
			return nil
		})
	proc.d.Show()
}

func contiene(l []string, x string) bool {
	for _, y := range l {
		if strings.EqualFold(y, x) {
			return true
		}
	}
	return false
}

func toggle(l []string, x string, si bool) []string {
	var out []string
	for _, y := range l {
		if !strings.EqualFold(y, x) {
			out = append(out, y)
		}
	}
	if si {
		out = append(out, x)
	}
	return out
}

// confermaAttivi: i moduli attivi si connettono agli host del perimetro;
// la conferma resta nel perimetro.
func confermaAttivi(p *osint.Perimeter, fatto func(bool)) {
	if p == nil {
		fatto(false)
		return
	}
	if p.ActiveConfirmed {
		fatto(true)
		return
	}
	autorizzo := widget.NewCheck(T("mr_attivi_autorizzo"), nil)
	corpo := container.NewVBox(paragrafo(T("mr_attivi_spiega", p.Name), "foreground"),
		paragrafo(strings.Join(append(append([]string{}, p.Domains...), p.Networks...), ", "), "placeholder"), autorizzo)
	d := dialog.NewCustomConfirm(T("mr_attivi_titolo"), T("mr_conferma"), T("mr_annulla"), corpo, func(ok bool) {
		if !ok || !autorizzo.Checked {
			fatto(false)
			return
		}
		q := *p
		q.ActiveConfirmed = true
		if err := osint.SavePerimeter(st.dir, &q); err != nil {
			st.mostraErrore(err)
			fatto(false)
			return
		}
		st.caricaOSINT()
		fatto(true)
	}, st.win)
	d.Resize(fyne.NewSize(560, 320))
	d.Show()
}

// --- chiavi API ----------------------------------------------------------------------

func procChiavi() {
	elenco := container.NewVBox(paragrafo(T("mr_chiavi_aiuto"), "placeholder"))
	for _, k := range osint.Keys(st.dir) {
		k := k
		stato := cellaPiccola("", widget.LowImportance)
		aggiornaStato := func(t string, imp widget.Importance) { impostaCella(stato, t, imp) }
		switch {
		case k.FromEnv:
			aggiornaStato(T("mr_chiave_env"), widget.SuccessImportance)
		case k.Set:
			aggiornaStato(T("mr_chiave_presente"), widget.SuccessImportance)
		case k.Required:
			aggiornaStato(T("mr_chiave_manca"), widget.WarningImportance)
		default:
			aggiornaStato(T("mr_chiave_facoltativa"), widget.LowImportance)
		}
		valore := widget.NewPasswordEntry()
		valore.SetPlaceHolder(T("mr_chiave_incolla"))
		var prova, salva, togli *widget.Button
		prova = pulsanteLieve(T("mr_prova"), func() {
			v := strings.TrimSpace(valore.Text)
			if v == "" {
				v = osint.Key(st.dir, k.ID)
			}
			if v == "" {
				return
			}
			aggiornaStato(T("mr_prova_in_corso"), widget.LowImportance)
			prova.Disable()
			go func() {
				err := osint.ProvaChiave(context.Background(), k.ID, v)
				nelThread(func() {
					prova.Enable()
					if err != nil {
						aggiornaStato(messaggio(err), widget.DangerImportance)
					} else {
						aggiornaStato(T("mr_prova_ok"), widget.SuccessImportance)
					}
				})
			}()
		})
		salva = pulsante(T("mr_salva"), func() {
			v := strings.TrimSpace(valore.Text)
			if v == "" {
				return
			}
			if err := osint.SetKey(st.dir, k.ID, v); err != nil {
				aggiornaStato(messaggio(err), widget.DangerImportance)
				return
			}
			valore.SetText("")
			aggiornaStato(T("mr_chiave_presente"), widget.SuccessImportance)
			st.avvisa(tOSINT)
		})
		togli = pulsanteLieve(T("mr_togli"), func() {
			if err := osint.SetKey(st.dir, k.ID, ""); err == nil {
				aggiornaStato(T("mr_chiave_manca"), widget.WarningImportance)
				st.avvisa(tOSINT)
			}
		})
		link := widget.NewHyperlink(T("mr_chiave_dove"), nil)
		if u, err := url.Parse(k.URL); err == nil {
			link.URL = u
		}
		elenco.Add(widget.NewSeparator())
		elenco.Add(container.NewBorder(nil, nil, widget.NewLabelWithStyle(k.Name, fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), link, stato))
		elenco.Add(container.NewBorder(nil, nil, nil, container.NewHBox(prova, salva, togli), valore))
	}
	d := dialog.NewCustom(T("mr_chiavi"), T("mr_chiudi"), container.NewVScroll(elenco), st.win)
	d.Resize(fyne.NewSize(680, 460))
	d.Show()
}

// --- recipe -------------------------------------------------------------------------

var scopi = []string{"new_domain", "mail", "exposure", "access"}

func procRecipe() {
	nomiScopi := make([]string, len(scopi))
	for i, s := range scopi {
		nomiScopi[i] = T("mr_scopo_" + s)
	}
	scopo := widget.NewRadioGroup(nomiScopi, nil)
	scopo.Required = true
	scopo.SetSelected(nomiScopi[0])
	var nomiPer []string
	for _, p := range st.Perimetri {
		nomiPer = append(nomiPer, p.Name)
	}
	per := widget.NewSelect(nomiPer, nil)
	if st.PerimetroScelto != "" {
		per.SetSelected(st.PerimetroScelto)
	}
	nomiFreq := make([]string, len(osint.Cadenze))
	for i, c := range osint.Cadenze {
		nomiFreq[i] = T("mr_ogni_" + strconv.Itoa(c))
	}
	freq := widget.NewSelect(nomiFreq, nil)
	freq.SetSelectedIndex(4)
	notifica := widget.NewCheck(T("mr_notifica_cambi"), nil)
	notifica.SetChecked(true)
	report := widget.NewSelect([]string{T("mr_report_no"), "HTML", "JSON"}, nil)
	report.SetSelectedIndex(1)
	webhook := widget.NewEntry()
	webhook.SetPlaceHolder("https://…")
	nome := widget.NewEntry()
	giorni := widget.NewEntry()
	giorni.SetText("7")
	scopoScelto := func() string { return scopi[max(0, indice(nomiScopi, scopo.Selected))] }

	passo1 := func() fyne.CanvasObject {
		return container.NewVBox(paragrafo(T("mr_rec_passo1"), "placeholder"), scopo)
	}
	passo2 := func() fyne.CanvasObject {
		c := container.NewVBox(paragrafo(T("mr_rec_passo2"), "placeholder"))
		if scopoScelto() == "access" {
			c.Add(campo(T("mr_acc_giorni"), giorni))
		} else {
			c.Add(campo(T("mr_per_nome"), per))
			mod := osint.ModuliPerScopo(scopoScelto())
			var n []string
			for _, m := range mod {
				n = append(n, T("mr_mod_"+m))
			}
			c.Add(paragrafo(T("mr_rec_moduli", strings.Join(n, ", ")), "placeholder"))
		}
		c.Add(campo(T("mr_frequenza"), freq))
		return c
	}
	passo3 := func() fyne.CanvasObject {
		if nome.Text == "" {
			s := scopoScelto()
			if per.Selected != "" && s != "access" {
				s = per.Selected + "-" + s
			}
			nome.SetText(strings.ReplaceAll(s, "_", "-"))
		}
		return container.NewVBox(paragrafo(T("mr_rec_passo3"), "placeholder"), campo(T("mr_rec_nome"), nome),
			notifica, campo(T("mr_report"), report), campo(T("mr_webhook"), webhook))
	}
	costruisci := func() (*osint.Recipe, error) {
		s := scopoScelto()
		r := &osint.Recipe{Name: strings.TrimSpace(nome.Text), Purpose: s, Every: osint.Cadenze[max(0, freq.SelectedIndex())],
			Notify: notifica.Checked, Webhook: strings.TrimSpace(webhook.Text)}
		r.Report = map[int]string{1: "html", 2: "json"}[report.SelectedIndex()]
		if s == "access" {
			r.Kind = audit.KindAccess
			g, err := strconv.Atoi(strings.TrimSpace(giorni.Text))
			if err != nil {
				return nil, errTesto("mr_err_giorni")
			}
			r.Days = g
		} else {
			r.Kind = audit.KindExternal
			r.Perimeter = per.Selected
			r.Modules = osint.ModuliPerScopo(s)
			if r.Perimeter == "" {
				return nil, errTesto("mr_err_perimetro")
			}
		}
		return r, r.Normalize()
	}
	var proc *procedura
	proc = nuovaProcedura(T("mr_rec_nuova"), []string{T("mr_rec_t1"), T("mr_rec_t2"), T("mr_rec_t3")},
		[]func() fyne.CanvasObject{passo1, passo2, passo3},
		[]func() error{nil, func() error {
			if scopoScelto() != "access" && per.Selected == "" {
				return errTesto("mr_err_perimetro")
			}
			return nil
		}},
		func() error {
			r, err := costruisci()
			if err != nil {
				return err
			}
			// l'esposizione con TLS: moduli attivi, da confermare sul perimetro
			if r.Kind == audit.KindExternal && contiene(r.Modules, "tls") {
				if p := st.perimetro(r.Perimeter); p != nil && !p.ActiveConfirmed {
					r.Active = false
					confermaAttivi(p, func(ok bool) {
						if ok {
							r.Active = true
							_ = osint.SaveRecipe(st.dir, r)
							st.caricaOSINT()
						}
					})
				} else {
					r.Active = true
				}
			}
			if err := osint.SaveRecipe(st.dir, r); err != nil {
				return err
			}
			st.caricaOSINT()
			return nil
		})
	_ = proc
	proc.d.Show()
}

func indice(l []string, x string) int {
	for i, y := range l {
		if y == x {
			return i
		}
	}
	return -1
}

// --- fonti degli accessi --------------------------------------------------------------

var tipiFonte = []string{"journal", "syslog", "opnsense", "wazuh", "windows"}

func procAccessi() {
	c, err := osint.LoadAccessConfig(st.dir)
	if err != nil {
		st.mostraErrore(err)
		return
	}
	fonti := append([]osint.FonteAccessi(nil), c.Sources...)
	if len(fonti) == 0 {
		fonti = osint.FontiDefault()
	}
	elenco := container.NewVBox()
	var ridisegna func()
	ridisegna = func() {
		elenco.RemoveAll()
		if len(fonti) == 0 {
			elenco.Add(paragrafo(T("mr_acc_nessuna_fonte"), "warning"))
		}
		for i, f := range fonti {
			i := i
			det := f.Path
			if f.Host != "" {
				det += " · " + f.Host
			}
			elenco.Add(container.NewBorder(nil, nil, nil, pulsanteLieve(T("mr_togli"), func() {
				fonti = append(fonti[:i], fonti[i+1:]...)
				ridisegna()
			}), riga([]float32{120, 100, 0}, cella(f.ID, widget.MediumImportance), cella(f.Kind, widget.HighImportance), cellaPiccola(det, widget.LowImportance))))
		}
	}
	ridisegna()
	tipo := widget.NewSelect(tipiFonte, nil)
	tipo.SetSelected("syslog")
	percorso := widget.NewEntry()
	percorso.SetPlaceHolder("/var/log/remote/*/auth.log*")
	host := widget.NewEntry()
	host.SetPlaceHolder(T("mr_acc_host_ph"))
	id := widget.NewEntry()
	id.SetPlaceHolder("bastione")
	aggiungiErr := paragrafo("", "error")
	aggiungi := pulsanteLieve(T("mr_aggiungi"), func() {
		f := osint.FonteAccessi{ID: strings.TrimSpace(id.Text), Kind: tipo.Selected, Path: strings.TrimSpace(percorso.Text), Host: strings.TrimSpace(host.Text)}
		if f.ID == "" {
			f.ID = f.Kind + strconv.Itoa(len(fonti)+1)
		}
		prova := osint.ConfigAccessi{Sources: []osint.FonteAccessi{f}}
		if err := prova.Valida(); err != nil {
			impostaParagrafo(aggiungiErr, messaggio(err), "error")
			return
		}
		impostaParagrafo(aggiungiErr, "", "error")
		fonti = append(fonti, f)
		id.SetText("")
		percorso.SetText("")
		host.SetText("")
		ridisegna()
	})
	nuova := container.NewVBox(titoletto(T("mr_acc_nuova_fonte")),
		riga([]float32{120, 120, 0}, id, tipo, campoPercorso(percorso, modoFile, T("mr_acc_scegli_log"), nil)), container.NewBorder(nil, nil, nil, aggiungi, host), aggiungiErr)

	utenti := widget.NewSelect([]string{T("mr_acc_utenti_no"), "FreeIPA", T("mr_acc_utenti_file")}, nil)
	fileUtenti := widget.NewEntry()
	fileUtenti.SetPlaceHolder("/etc/morrigan/utenti.txt")
	switch {
	case c.Users == "freeipa":
		utenti.SetSelectedIndex(1)
	case strings.HasPrefix(c.Users, "file:"):
		utenti.SetSelectedIndex(2)
		fileUtenti.SetText(strings.TrimPrefix(c.Users, "file:"))
	default:
		utenti.SetSelectedIndex(0)
	}
	paesi := widget.NewEntry()
	paesi.SetPlaceHolder("IT")
	paesi.SetText(strings.Join(c.HomeCountries, ", "))
	oraDa, oraA := widget.NewEntry(), widget.NewEntry()
	if c.WorkHours != [2]int{} {
		oraDa.SetText(strconv.Itoa(c.WorkHours[0]))
		oraA.SetText(strconv.Itoa(c.WorkHours[1]))
	}
	oraDa.SetPlaceHolder("7")
	oraA.SetPlaceHolder("20")
	soglia := widget.NewEntry()
	soglia.SetText(strconv.Itoa(c.FailThreshold))
	ignora := righeMulti("10.0.0.0/8")
	ignora.SetText(strings.Join(c.Ignore, "\n"))
	geodb := widget.NewEntry()
	geodb.SetText(c.GeoDB)
	trovato := osint.TrovaGeoDB(&osint.ConfigAccessi{})
	if trovato != "" {
		geodb.SetPlaceHolder(trovato)
	} else {
		geodb.SetPlaceHolder(T("mr_acc_geodb_ph"))
	}
	errore := paragrafo("", "error")
	corpo := container.NewVBox(paragrafo(T("mr_acc_aiuto_fonti"), "placeholder"), elenco, widget.NewSeparator(), nuova, widget.NewSeparator(),
		campo(T("mr_acc_utenti"), container.NewBorder(nil, nil, utenti, nil, campoPercorso(fileUtenti, modoFile, T("mr_acc_utenti_file"), nil))),
		campo(T("mr_acc_paesi"), paesi),
		campo(T("mr_acc_orario"), riga([]float32{80, 80, 0}, oraDa, oraA, layout.NewSpacer())),
		campo(T("mr_acc_soglia"), container.New(&larghezzaFissa{120}, soglia)),
		campo(T("mr_acc_ignora"), ignora),
		campo(T("mr_acc_geodb"), campoPercorso(geodb, modoFile, T("mr_acc_geodb"), []filtroFile{{"MaxMind (mmdb)", []string{".mmdb"}}})), errore)
	var d dialog.Dialog
	salva := pulsante(T("mr_salva"), func() {
		n := &osint.ConfigAccessi{Sources: fonti, GeoDB: strings.TrimSpace(geodb.Text), Ignore: listaTesto(ignora.Text)}
		switch utenti.SelectedIndex() {
		case 1:
			n.Users = "freeipa"
		case 2:
			n.Users = "file:" + strings.TrimSpace(fileUtenti.Text)
		}
		for _, x := range listaTesto(paesi.Text) {
			n.HomeCountries = append(n.HomeCountries, x)
		}
		if oraDa.Text != "" || oraA.Text != "" {
			a, e1 := strconv.Atoi(strings.TrimSpace(oraDa.Text))
			b, e2 := strconv.Atoi(strings.TrimSpace(oraA.Text))
			if e1 != nil || e2 != nil {
				impostaParagrafo(errore, T("mr_err_orario"), "error")
				return
			}
			n.WorkHours = [2]int{a, b}
		}
		if v, err := strconv.Atoi(strings.TrimSpace(soglia.Text)); err == nil {
			n.FailThreshold = v
		}
		// le fonti di default non si salvano: restano automatiche
		if len(c.Sources) == 0 && fontiUguali(fonti, osint.FontiDefault()) {
			n.Sources = nil
		}
		if err := osint.SaveAccessConfig(st.dir, n); err != nil {
			impostaParagrafo(errore, messaggio(err), "error")
			return
		}
		st.avvisa(tOSINT)
		d.Hide()
	})
	chiudi := pulsanteLieve(T("mr_annulla"), func() { d.Hide() })
	d = dialog.NewCustomWithoutButtons(T("mr_acc_fonti"), container.NewBorder(nil, container.NewHBox(layout.NewSpacer(), chiudi, salva), nil, nil, container.NewVScroll(corpo)), st.win)
	d.Resize(fyne.NewSize(720, 600))
	d.Show()
}

func fontiUguali(a, b []osint.FonteAccessi) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
