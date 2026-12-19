// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Incarichi: il lavoro autorizzato. Perimetro, autorizzazione e periodo;
// con l'incarico attivo gli scan fuori perimetro vengono fermati, ogni scan
// entra nel registro delle azioni e i suoi rilievi nell'elenco, dove si
// seguono fino alla verifica della correzione.

package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/engage"
	"github.com/guidocauli/morrigan/internal/paths"
)

// massimo di righe mostrate (rilievi, registro): il resto con la riga di comando
const maxRighe = 400

func paginaIncarichi() fyne.CanvasObject {
	aiuto := paragrafo(T("eng_aiuto"), "placeholder")

	scelta := widget.NewSelect(nil, nil)
	scelta.PlaceHolder = T("eng_nessuno")
	nuovo := pulsante(T("eng_nuovo"), func() { formIncarico(nil) })
	report := pulsanteLieve(T("eng_report"), nil)
	modifica := pulsanteLieve(T("eng_modifica"), nil)
	attiva := pulsanteLieve("", nil)
	chiudi := pulsanteLieve("", nil)
	statoAttivo := paragrafo("", "placeholder")

	tAperti := nuovaTessera(T("eng_t_aperti"))
	tGravi := nuovaTessera(T("eng_t_gravi"))
	tRisolti := nuovaTessera(T("eng_t_risolti"))
	tAzioni := nuovaTessera(T("eng_t_azioni"))

	// --- rilievi ---
	stati := append([]string{"", "open"}, engage.Statuses...)
	nomiStati := make([]string, len(stati))
	for i, s := range stati {
		switch s {
		case "":
			nomiStati[i] = T("eng_filtro_tutti")
		case "open":
			nomiStati[i] = T("eng_filtro_aperti")
		default:
			nomiStati[i] = T("eng_st_" + s)
		}
	}
	filtro := widget.NewSelect(nomiStati, nil)
	filtro.SetSelectedIndex(1)
	aggiungiRil := pulsanteLieve(T("eng_f_aggiungi"), nil)
	larg := []float32{64, 84, 150, 200, 0, 60}
	testaRil := intestazione(larg, T("eng_f_id"), T("eng_f_gravita"), T("eng_f_stato"), T("eng_f_risorsa"), T("eng_f_titolo"), "")
	elencoRil := container.NewVBox()
	schedaRil := container.NewBorder(container.NewVBox(container.NewBorder(nil, nil, nil, aggiungiRil, filtro), testaRil), nil, nil, nil,
		container.NewVScroll(elencoRil))

	// --- registro ---
	verifica := pulsanteLieve(T("eng_verifica"), nil)
	esitoVerifica := paragrafo("", "placeholder")
	nota := widget.NewEntry()
	nota.SetPlaceHolder(T("eng_nota_segnaposto"))
	aggiungiNota := pulsanteLieve(T("eng_nota_aggiungi"), nil)
	elencoReg := container.NewVBox()
	schedaReg := container.NewBorder(container.NewVBox(container.NewBorder(nil, nil, nil, verifica, esitoVerifica),
		container.NewBorder(nil, nil, nil, aggiungiNota, nota), widget.NewSeparator()), nil, nil, nil, container.NewVScroll(elencoReg))

	// --- perimetro ---
	dettagli := container.NewVBox()
	prova := widget.NewEntry()
	prova.SetPlaceHolder("10.0.0.5 · 10.0.0.0/24 · www.esempio.it")
	esitoProva := paragrafo("", "placeholder")
	controlla := pulsanteLieve(T("eng_controlla"), nil)
	schedaPer := container.NewVScroll(container.NewVBox(dettagli, widget.NewSeparator(), titoletto(T("eng_prova_bersaglio")),
		container.NewBorder(nil, nil, nil, controlla, prova), esitoProva))

	tabs := schede(
		container.NewTabItem(T("eng_tab_rilievi"), schedaRil),
		container.NewTabItem(T("eng_tab_registro"), schedaReg),
		container.NewTabItem(T("eng_tab_perimetro"), schedaPer),
	)
	corpo := container.NewStack()

	var mostrato *engage.Engagement
	var rilievi []*engage.Finding
	var registro []engage.Action

	disegnaRilievi := func() {
		elencoRil.Objects = nil
		f := stati[max(0, filtro.SelectedIndex())]
		n := 0
		for _, r := range rilievi {
			if f != "" && r.Status != f && !(f == "open" && engage.OpenStatus(r.Status)) {
				continue
			}
			if n++; n > maxRighe {
				elencoRil.Add(paragrafo(T("eng_altre_righe", maxRighe), "placeholder"))
				break
			}
			r := r
			stato := T("eng_st_" + r.Status)
			if r.Absent && engage.OpenStatus(r.Status) {
				stato += " · " + T("eng_assente")
			}
			impSt := widget.LowImportance
			if engage.OpenStatus(r.Status) {
				impSt = widget.MediumImportance
			}
			if r.Status == engage.StReopened {
				impSt = widget.WarningImportance
			}
			if r.Status == engage.StVerified {
				impSt = widget.SuccessImportance
			}
			idInc := mostrato.ID
			apri := pulsanteLieve(T("eng_apri"), func() { nav.Apri(r.ID+" · "+r.Title, vistaRilievo(idInc, r)) })
			elencoRil.Add(riga(larg, cella(r.ID, widget.LowImportance), cella(T("eng_g_"+r.Severity), impCVE(r.Severity)),
				cella(stato, impSt), cella(r.Asset, widget.MediumImportance), cella(r.Title, widget.MediumImportance), apri))
		}
		if n == 0 {
			elencoRil.Add(vuoto(T("eng_nessun_rilievo")))
		}
		elencoRil.Refresh()
	}
	filtro.OnChanged = func(string) { disegnaRilievi() }

	disegnaRegistro := func() {
		elencoReg.Objects = nil
		for i := len(registro) - 1; i >= 0 && len(registro)-i <= maxRighe; i-- {
			a := registro[i]
			imp := widget.MediumImportance
			switch a.Action {
			case engage.ActRefused:
				imp = widget.DangerImportance
			case engage.ActScan:
				imp = widget.HighImportance
			case engage.ActNote:
				imp = widget.WarningImportance
			}
			// lo scan o il rilievo della riga si aprono
			var apri fyne.CanvasObject = layout.NewSpacer()
			idInc := mostrato.ID
			switch {
			case a.Finding != "":
				fid := a.Finding
				apri = pulsanteLieve(T("eng_apri"), func() { apriRilievo(idInc, fid) })
			case a.Scan != "":
				sid := a.Scan
				apri = pulsanteLieve(T("eng_apri"), func() { st.apri(sid) })
			}
			elencoReg.Add(riga([]float32{130, 150, 110, 0, 60},
				cellaPiccola(a.Time.Local().Format("2006-01-02 15:04:05"), widget.LowImportance),
				cellaPiccola(a.Operator, widget.LowImportance),
				cellaPiccola(T("eng_az_"+a.Action), imp),
				cellaPiccola(testoAzione(a), widget.MediumImportance), apri))
		}
		if len(registro) == 0 {
			elencoReg.Add(vuoto("—"))
		}
		elencoReg.Refresh()
	}

	disegnaDettagli := func(e *engage.Engagement) {
		dettagli.Objects = nil
		voce := func(k, v string) {
			if v != "" {
				dettagli.Add(campo(T(k), paragrafo(v, "foreground")))
			}
		}
		voce("eng_tipo", T("eng_tipo_"+e.Kind))
		voce("eng_cliente", e.Client)
		voce("eng_autorizzazione", e.Authorization)
		voce("eng_autorizzato_da", e.AuthorizedBy)
		if !e.From.IsZero() || !e.To.IsZero() {
			voce("eng_periodo", dataBreve(e.From)+" → "+dataBreve(e.To))
		}
		voce("eng_perimetro", strings.Join(e.Scope, "\n"))
		voce("eng_esclusi", strings.Join(e.Exclude, "\n"))
		voce("eng_regole", e.Rules)
		voce("eng_note", e.Notes)
		voce("eng_cartella", engage.Dir(e.ID))
		dettagli.Refresh()
	}

	// rilegge rilievi e registro dell'incarico mostrato (fuori dal thread
	// dell'interfaccia: il registro può essere lungo)
	ricarica := func() {
		e := mostrato
		if e == nil {
			return
		}
		go func() {
			f, _ := engage.Findings(e.ID)
			l, _ := engage.Log(e.ID)
			nelThread(func() {
				if mostrato == nil || mostrato.ID != e.ID {
					return
				}
				rilievi, registro = f, l
				aperti, gravi, risolti := 0, 0, 0
				for _, r := range f {
					if engage.OpenStatus(r.Status) {
						aperti++
						if r.Severity == engage.SevCritical || r.Severity == engage.SevHigh {
							gravi++
						}
					} else if r.Status == engage.StResolved || r.Status == engage.StVerified {
						risolti++
					}
				}
				tAperti.Numero(aperti, cAccento)
				col := cTestoDim
				if gravi > 0 {
					col = cCritico
				}
				tGravi.Numero(gravi, col)
				tRisolti.Numero(risolti, cOK)
				tAzioni.Numero(len(l), cTesto)
				disegnaRilievi()
				disegnaRegistro()
			})
		}()
	}

	aggiorna := func() {
		nomi := make([]string, len(st.Incarichi))
		i0 := -1
		for i, e := range st.Incarichi {
			nomi[i] = e.Name
			if e.ID == st.IncaricoAttivo {
				nomi[i] = "● " + nomi[i]
			}
			if e.Status == engage.Closed {
				nomi[i] += " · " + T("eng_stato_closed")
			}
			if e.ID == st.IncaricoScelto {
				i0 = i
			}
		}
		scelta.Options = nomi
		if i0 >= 0 {
			scelta.SetSelectedIndex(i0)
		} else {
			scelta.ClearSelected()
		}
		scelta.Refresh()
		mostrato = nil
		if i0 >= 0 {
			mostrato = st.Incarichi[i0]
		}
		if mostrato == nil {
			corpo.Objects = []fyne.CanvasObject{vuoto(T("eng_vuoto"))}
			corpo.Refresh()
			modifica.Hide()
			attiva.Hide()
			chiudi.Hide()
			report.Hide()
			impostaParagrafo(statoAttivo, "", "placeholder")
			return
		}
		e := mostrato
		corpo.Objects = []fyne.CanvasObject{container.NewBorder(filaTessere(tAperti, tGravi, tRisolti, tAzioni), nil, nil, nil, tabs)}
		corpo.Refresh()
		modifica.Show()
		attiva.Show()
		chiudi.Show()
		report.Show()
		modifica.OnTapped = func() { formIncarico(e) }
		report.OnTapped = func() { formReport(e) }
		if st.IncaricoAttivo == e.ID {
			attiva.SetText(T("eng_disattiva"))
			attiva.OnTapped = func() { st.attivaIncarico("") }
			testo := T("eng_attivo_si")
			col := fyne.ThemeColorName("success")
			if err := e.InPeriod(time.Now()); err != nil {
				testo, col = err.Error(), "warning"
			}
			impostaParagrafo(statoAttivo, testo, col)
		} else {
			attiva.SetText(T("eng_attiva"))
			attiva.OnTapped = func() { st.attivaIncarico(e.ID) }
			impostaParagrafo(statoAttivo, T("eng_attivo_no"), "placeholder")
		}
		abilita(attiva, e.Status == engage.Open)
		if e.Status == engage.Open {
			chiudi.SetText(T("eng_chiudi"))
			chiudi.OnTapped = func() {
				dialog.ShowConfirm(T("eng_chiudi"), T("eng_chiudi_conferma", e.Name), func(ok bool) {
					if ok {
						st.esitoIncarico(engage.Close(e.ID))
					}
				}, st.win)
			}
		} else {
			chiudi.SetText(T("eng_riapri"))
			chiudi.OnTapped = func() { st.esitoIncarico(engage.Reopen(e.ID)) }
		}
		aggiungiRil.OnTapped = func() { formRilievo(e.ID, "") }
		verifica.OnTapped = func() {
			n, rotta, err := engage.Verify(e.ID)
			if err != nil {
				impostaParagrafo(esitoVerifica, T("eng_verifica_rotta", rotta)+" "+err.Error(), "error")
			} else {
				impostaParagrafo(esitoVerifica, T("eng_verifica_ok", n), "success")
			}
		}
		impostaParagrafo(esitoVerifica, "", "placeholder")
		aggiungiNota.OnTapped = func() {
			t := strings.TrimSpace(nota.Text)
			if t == "" {
				return
			}
			if err := engage.Record(e.ID, engage.Action{Action: engage.ActNote, Detail: t}); err != nil {
				st.mostraErrore(err)
				return
			}
			nota.SetText("")
			ricarica()
		}
		controlla.OnTapped = func() {
			t := strings.TrimSpace(prova.Text)
			if t == "" {
				return
			}
			if err := e.InScope(t); err != nil {
				impostaParagrafo(esitoProva, err.Error(), "error")
			} else {
				impostaParagrafo(esitoProva, T("eng_nel_perimetro", t), "success")
			}
		}
		prova.OnSubmitted = func(string) { controlla.OnTapped() }
		disegnaDettagli(e)
		ricarica()
	}
	scelta.OnChanged = func(string) {
		i := scelta.SelectedIndex()
		if i >= 0 && i < len(st.Incarichi) && st.Incarichi[i].ID != st.IncaricoScelto {
			st.IncaricoScelto = st.Incarichi[i].ID
			aggiorna()
		}
	}
	st.ascolta(tIncarichi, aggiorna)
	aggiorna()

	testa := container.NewVBox(aiuto,
		container.NewBorder(nil, nil, titoletto(T("eng_incarico")), container.NewHBox(report, modifica, attiva, chiudi, nuovo), scelta),
		statoAttivo, widget.NewSeparator())
	return container.NewBorder(testa, nil, nil, nil, corpo)
}

func dataBreve(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	if t.Hour() == 0 && t.Minute() == 0 {
		return t.Format("2006-01-02")
	}
	return t.Format("2006-01-02 15:04")
}

// il dettaglio di una riga del registro
func testoAzione(a engage.Action) string {
	var p []string
	if a.Kind != "" {
		p = append(p, T("mr_tipo_"+a.Kind))
	}
	for _, x := range []string{a.Target, a.Finding, a.Detail} {
		if x != "" {
			p = append(p, x)
		}
	}
	if v := a.Data["status"]; v != "" {
		s := T("eng_st_" + v)
		if f := a.Data["from"]; f != "" {
			s = T("eng_st_"+f) + " → " + s
		}
		p = append(p, s)
	}
	if v := a.Data["severity"]; v != "" && a.Action == engage.ActFinding {
		p = append(p, T("eng_g_"+v))
	}
	if v := a.Data["error"]; v != "" {
		p = append(p, primaRiga(v))
	}
	if a.Action == engage.ActScope {
		p = append(p, a.Data["scope"])
	}
	return strings.Join(p, " · ")
}

// --- azioni -------------------------------------------------------------------------

func (s *stato) attivaIncarico(id string) {
	s.esitoIncarico(engage.SetActive(id))
}

func (s *stato) esitoIncarico(err error) {
	if err != nil {
		s.mostraErrore(err)
	}
	s.caricaIncarichi()
}

// --- incarico: nuovo o da modificare -----------------------------------------------------

func formIncarico(e *engage.Engagement) {
	nuovo := e == nil
	if nuovo {
		e = &engage.Engagement{Kind: engage.KindAudit}
	}
	nome := widget.NewEntry()
	nome.SetText(e.Name)
	nomiTipi := make([]string, len(engage.Kinds))
	for i, k := range engage.Kinds {
		nomiTipi[i] = T("eng_tipo_" + k)
	}
	tipo := widget.NewSelect(nomiTipi, nil)
	for i, k := range engage.Kinds {
		if k == e.Kind {
			tipo.SetSelectedIndex(i)
		}
	}
	cliente := widget.NewEntry()
	cliente.SetText(e.Client)
	aut := widget.NewEntry()
	aut.SetText(e.Authorization)
	aut.SetPlaceHolder(T("eng_autorizzazione_segnaposto"))
	autDa := widget.NewEntry()
	autDa.SetText(e.AuthorizedBy)
	dal, al := widget.NewEntry(), widget.NewEntry()
	for _, x := range []*widget.Entry{dal, al} {
		x.SetPlaceHolder("2026-12-31")
	}
	if !e.From.IsZero() {
		dal.SetText(dataBreve(e.From))
	}
	if !e.To.IsZero() {
		al.SetText(dataBreve(e.To))
	}
	multi := func(v string, righe int) *widget.Entry {
		x := widget.NewMultiLineEntry()
		x.SetText(v)
		x.SetMinRowsVisible(righe)
		x.Wrapping = fyne.TextWrapWord
		return x
	}
	perimetro := multi(strings.Join(e.Scope, "\n"), 4)
	perimetro.SetPlaceHolder("10.0.0.0/24\n192.168.1.10-20\nesempio.it")
	esclusi := multi(strings.Join(e.Exclude, "\n"), 2)
	regole := multi(e.Rules, 3)
	regole.SetPlaceHolder(T("eng_regole_segnaposto"))
	note := multi(e.Notes, 2)
	usa := widget.NewCheck(T("eng_rendi_attivo"), nil)
	usa.SetChecked(nuovo)
	errore := paragrafo("", "error")

	corpo := container.NewVBox(
		container.NewGridWithColumns(2, campo(T("eng_nome"), nome), campo(T("eng_tipo"), tipo)),
		container.NewGridWithColumns(2, campo(T("eng_cliente"), cliente), campo(T("eng_autorizzato_da"), autDa)),
		campo(T("eng_autorizzazione"), aut),
		container.NewGridWithColumns(2, campo(T("eng_dal"), dal), campo(T("eng_al"), al)),
		paragrafo(T("eng_perimetro_aiuto"), "placeholder"),
		container.NewGridWithColumns(2, campo(T("eng_perimetro"), perimetro), campo(T("eng_esclusi"), esclusi)),
		campo(T("eng_regole"), regole), campo(T("eng_note"), note), usa, errore)
	if !nuovo {
		usa.Hide()
	}
	var d dialog.Dialog
	salva := pulsante(T("mr_salva"), func() {
		q := *e
		q.Name = nome.Text
		if i := tipo.SelectedIndex(); i >= 0 {
			q.Kind = engage.Kinds[i]
		}
		q.Client, q.Authorization, q.AuthorizedBy = cliente.Text, aut.Text, autDa.Text
		var err error
		for _, x := range []struct {
			e   *widget.Entry
			dst *time.Time
		}{{dal, &q.From}, {al, &q.To}} {
			if *x.dst, err = leggiDataGUI(x.e.Text); err != nil {
				impostaParagrafo(errore, err.Error(), "error")
				return
			}
		}
		q.Scope, q.Exclude = []string{perimetro.Text}, []string{esclusi.Text}
		q.Rules, q.Notes = strings.TrimSpace(regole.Text), strings.TrimSpace(note.Text)
		if nuovo {
			q.ID = engage.Slug(q.Name)
			// un nome già usato: -2, -3…
			for i := 2; ; i++ {
				if _, err := engage.Load(q.ID); err != nil {
					break
				}
				q.ID = fmt.Sprintf("%s-%d", engage.Slug(q.Name), i)
			}
		}
		if err := engage.Save(&q); err != nil {
			impostaParagrafo(errore, err.Error(), "error")
			return
		}
		if nuovo && usa.Checked {
			if err := engage.SetActive(q.ID); err != nil {
				impostaParagrafo(errore, err.Error(), "error")
				return
			}
		}
		st.IncaricoScelto = q.ID
		d.Hide()
		st.caricaIncarichi()
	})
	annulla := pulsanteLieve(T("mr_annulla"), func() { d.Hide() })
	titolo := T("eng_nuovo")
	if !nuovo {
		titolo = T("eng_modifica") + " · " + e.Name
	}
	d = dialog.NewCustomWithoutButtons(titolo, container.NewBorder(nil, container.NewHBox(layout.NewSpacer(), annulla, salva), nil, nil,
		container.NewVScroll(corpo)), st.win)
	d.Resize(fyne.NewSize(720, 640))
	d.Show()
}

func leggiDataGUI(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	for _, f := range []string{"2006-01-02", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(f, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%s", T("eng_data_errata", s))
}

// --- rilievi --------------------------------------------------------------------------

func selezioneGravita(v string) (*widget.Select, func() string) {
	nomi := make([]string, len(engage.Severities))
	for i, g := range engage.Severities {
		nomi[i] = T("eng_g_" + g)
	}
	s := widget.NewSelect(nomi, nil)
	for i, g := range engage.Severities {
		if g == v {
			s.SetSelectedIndex(i)
		}
	}
	return s, func() string { return engage.Severities[max(0, s.SelectedIndex())] }
}

func formRilievo(id, asset string) {
	titolo := widget.NewEntry()
	gravita, valGravita := selezioneGravita(engage.SevMedium)
	risorsa := widget.NewEntry()
	risorsa.SetPlaceHolder("10.0.0.5:443/tcp · www.esempio.it")
	risorsa.SetText(asset)
	descr := widget.NewMultiLineEntry()
	descr.SetMinRowsVisible(3)
	descr.Wrapping = fyne.TextWrapWord
	racc := widget.NewMultiLineEntry()
	racc.SetMinRowsVisible(2)
	racc.Wrapping = fyne.TextWrapWord
	prova := widget.NewMultiLineEntry()
	prova.SetMinRowsVisible(2)
	prova.Wrapping = fyne.TextWrapWord
	errore := paragrafo("", "error")
	corpo := container.NewVBox(campo(T("eng_f_titolo"), titolo),
		container.NewGridWithColumns(2, campo(T("eng_f_gravita"), gravita), campo(T("eng_f_risorsa"), risorsa)),
		campo(T("eng_f_descrizione"), descr), campo(T("eng_f_raccomandazione"), racc), campo(T("eng_f_prova"), prova), errore)
	var d dialog.Dialog
	salva := pulsante(T("mr_salva"), func() {
		f := engage.Finding{Title: titolo.Text, Severity: valGravita(), Asset: strings.TrimSpace(risorsa.Text),
			Description: strings.TrimSpace(descr.Text), Recommendation: strings.TrimSpace(racc.Text)}
		if p := strings.TrimSpace(prova.Text); p != "" {
			f.Evidence = []engage.Evidence{{Time: time.Now(), Text: p}}
		}
		if _, err := engage.AddFinding(id, f); err != nil {
			impostaParagrafo(errore, err.Error(), "error")
			return
		}
		d.Hide()
		st.caricaIncarichi()
	})
	d = dialog.NewCustomWithoutButtons(T("eng_f_aggiungi"), container.NewBorder(nil,
		container.NewHBox(layout.NewSpacer(), pulsanteLieve(T("mr_annulla"), func() { d.Hide() }), salva), nil, nil,
		container.NewVScroll(corpo)), st.win)
	d.Resize(fyne.NewSize(640, 560))
	d.Show()
}

// apriRilievo: il dettaglio di un rilievo nella pagina degli incarichi.
func apriRilievo(id, fid string) {
	fs, err := engage.Findings(id)
	if err != nil {
		st.mostraErrore(err)
		return
	}
	for _, f := range fs {
		if f.ID == fid {
			mostraIncarico(id)
			nav.ApriIn("engagement", f.ID+" · "+f.Title, vistaRilievo(id, f))
			return
		}
	}
}

// mostraIncarico: la pagina degli incarichi su un incarico.
func mostraIncarico(id string) {
	if st.IncaricoScelto != id {
		st.IncaricoScelto = id
		st.avvisa(tIncarichi)
	}
	nav.VaiRadice("engagement")
}

// host: l'indirizzo o il nome di una risorsa (10.0.0.5:443/tcp → 10.0.0.5)
func hostDiRisorsa(a string) string {
	a = strings.TrimSpace(a)
	if i := strings.IndexByte(a, '/'); i >= 0 && strings.Count(a, ":") == 1 {
		a = a[:i]
	}
	if h, _, err := net.SplitHostPort(a); err == nil {
		return h
	}
	if net.ParseIP(a) != nil {
		return a
	}
	if strings.Contains(a, ".") && !strings.ContainsAny(a, " /|") {
		return a
	}
	return ""
}

// collegamenti: dove portano un host, uno scan, un CVE
func collegamentiRisorsa(host string) []fyne.CanvasObject {
	if host == "" {
		return nil
	}
	var o []fyne.CanvasObject
	o = append(o, pulsanteLieve(T("nav_port_scan_host"), func() {
		st.BersaglioPorte = host
		st.avvisa(tPorte)
		nav.VaiRadice(audit.KindPorts)
	}))
	if ip := net.ParseIP(host); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
		o = append(o, pulsanteLieve(T("nav_mappa_ip"), func() { mostraIndirizziSullaMappa([]string{host}) }))
	}
	o = append(o, pulsanteLieve(T("nav_indicatori"), func() {
		if h, ok := blue.Check(host); ok {
			dialog.ShowInformation(T("blue_tab_ioc"), T("blue_trovato", h.Valore, h.Indicatore, h.Fonte), st.win)
		} else {
			dialog.ShowInformation(T("blue_tab_ioc"), T("blue_non_trovato", host), st.win)
		}
	}))
	return o
}

// menuRisorsa: le azioni su un host (mappa, indicatori, rilievo
// nell'incarico attivo) in un menu.
func menuRisorsa(host string, da fyne.CanvasObject) {
	var voci []*fyne.MenuItem
	if ip := net.ParseIP(host); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
		voci = append(voci, fyne.NewMenuItem(T("nav_mappa_ip"), func() { mostraIndirizziSullaMappa([]string{host}) }))
	}
	voci = append(voci, fyne.NewMenuItem(T("nav_indicatori"), func() {
		if h, ok := blue.Check(host); ok {
			dialog.ShowInformation(T("blue_tab_ioc"), T("blue_trovato", h.Valore, h.Indicatore, h.Fonte), st.win)
		} else {
			dialog.ShowInformation(T("blue_tab_ioc"), T("blue_non_trovato", host), st.win)
		}
	}))
	if id := st.IncaricoAttivo; id != "" {
		voci = append(voci, fyne.NewMenuItem(T("nav_rilievo_su_host"), func() { formRilievo(id, host) }))
	}
	m := widget.NewPopUpMenu(fyne.NewMenu("", voci...), st.win.Canvas())
	pos := fyne.CurrentApp().Driver().AbsolutePositionForObject(da)
	m.ShowAtPosition(pos.AddXY(0, da.Size().Height))
}

// collegamentiSenzaMappa: come collegamentiRisorsa, già sulla mappa
func collegamentiSenzaMappa(host string) []fyne.CanvasObject {
	var o []fyne.CanvasObject
	for _, x := range collegamentiRisorsa(host) {
		if b, ok := x.(*widget.Button); ok && b.Text == T("nav_mappa_ip") {
			continue
		}
		o = append(o, x)
	}
	return o
}

// vistaRilievo: il dettaglio di un rilievo, con stato, responsabile,
// scadenza, nota e prova da aggiungere, storia e collegamenti.
func vistaRilievo(id string, f *engage.Finding) fyne.CanvasObject {
	nomiStati := make([]string, len(engage.Statuses))
	for i, s := range engage.Statuses {
		nomiStati[i] = T("eng_st_" + s)
	}
	stato := widget.NewSelect(nomiStati, nil)
	for i, s := range engage.Statuses {
		if s == f.Status {
			stato.SetSelectedIndex(i)
		}
	}
	gravita, valGravita := selezioneGravita(f.Severity)
	resp := widget.NewEntry()
	resp.SetText(f.Owner)
	scad := widget.NewEntry()
	scad.SetPlaceHolder("2026-12-31")
	if !f.Due.IsZero() {
		scad.SetText(dataBreve(f.Due))
	}
	racc := widget.NewMultiLineEntry()
	racc.SetText(f.Recommendation)
	racc.SetMinRowsVisible(2)
	racc.Wrapping = fyne.TextWrapWord
	nota := widget.NewMultiLineEntry()
	nota.SetMinRowsVisible(2)
	nota.Wrapping = fyne.TextWrapWord
	nota.SetPlaceHolder(T("eng_f_nota_segnaposto"))
	prova := widget.NewMultiLineEntry()
	prova.SetMinRowsVisible(2)
	prova.Wrapping = fyne.TextWrapWord
	errore := paragrafo("", "error")

	titolo := widget.NewRichText(&widget.TextSegment{Text: f.Title, Style: widget.RichTextStyleSubHeading})
	titolo.Wrapping = fyne.TextWrapWord
	grav := testo(T("eng_g_"+f.Severity), coloreCVE(f.Severity), 12)
	grav.TextStyle.Bold = true
	sotto := container.NewHBox(grav, testo("· "+T("eng_st_"+f.Status)+" · "+fonteRilievo(f.Source)+" · "+f.ID, cTestoDim, 12))

	info := container.NewVBox()
	riga := func(k, v string) {
		if v != "" {
			info.Add(campo(T(k), paragrafo(v, "foreground")))
		}
	}
	riga("eng_f_risorsa", f.Asset)
	if !f.FirstSeen.IsZero() {
		v := dataBreve(f.FirstSeen) + " → " + dataBreve(f.LastSeen)
		if f.Absent {
			v += " · " + T("eng_assente")
		}
		riga("eng_f_visto", v)
	}
	riga("eng_f_descrizione", f.Description)
	// le prove: gli scan si aprono
	if len(f.Evidence) > 0 {
		prove := container.NewVBox()
		for i := len(f.Evidence) - 1; i >= 0; i-- {
			e := f.Evidence[i]
			t := strings.TrimSpace(dataBreve(e.Time.Local()) + "  " + e.Text)
			if e.Scan != "" {
				scan := e.Scan
				prove.Add(container.NewBorder(nil, nil, nil, pulsanteLieve(T("nav_apri_scan"), func() { st.apri(scan) }), cellaPiccola(t, widget.MediumImportance)))
			} else {
				prove.Add(cellaPiccola(t, widget.MediumImportance))
			}
		}
		info.Add(campo(T("eng_f_prove"), prove))
	}
	if len(f.History) > 0 {
		var b strings.Builder
		for i := len(f.History) - 1; i >= 0; i-- {
			h := f.History[i]
			c := ""
			if h.To != "" {
				c = T("eng_st_" + h.To)
				if h.From != "" {
					c = T("eng_st_"+h.From) + " → " + c
				}
			}
			b.WriteString(strings.TrimSpace(h.Time.Local().Format("2006-01-02 15:04") + "  " + h.Operator + "  " + c + "  " + h.Note))
			b.WriteByte('\n')
		}
		riga("eng_f_storia", strings.TrimSpace(b.String()))
	}
	// collegamenti: host, CVE
	var link []fyne.CanvasObject
	link = append(link, collegamentiRisorsa(hostDiRisorsa(f.Asset))...)
	if f.CVE != "" {
		cve := f.CVE
		link = append(link, pulsanteLieve(T("nav_scheda_nvd"), func() { st.apriURL("https://nvd.nist.gov/vuln/detail/" + cve) }))
	}
	esito := paragrafo("", "success")
	var salva *widget.Button
	salva = pulsante(T("mr_salva"), func() {
		s := engage.Statuses[max(0, stato.SelectedIndex())]
		g := valGravita()
		o, r := resp.Text, racc.Text
		due, err := leggiDataGUI(scad.Text)
		if err != nil {
			impostaParagrafo(errore, err.Error(), "error")
			return
		}
		c := engage.Cambi{Status: &s, Severity: &g, Owner: &o, Recommendation: &r, Due: &due,
			Note: nota.Text, Evidence: prova.Text}
		nf, err := engage.UpdateFinding(id, f.ID, c)
		if err != nil {
			impostaParagrafo(errore, err.Error(), "error")
			return
		}
		st.caricaIncarichi()
		// la vista rifatta sul rilievo aggiornato (stessa voce di percorso)
		nav.Sostituisci(nf.ID+" · "+nf.Title, vistaRilievo(id, nf))
	})
	_ = esito
	corpo := container.NewVBox(titolo, sotto,
		container.NewHBox(link...), widget.NewSeparator(),
		container.NewGridWithColumns(2, campo(T("eng_f_stato"), stato), campo(T("eng_f_gravita"), gravita)),
		container.NewGridWithColumns(2, campo(T("eng_f_responsabile"), resp), campo(T("eng_f_scadenza"), scad)),
		campo(T("eng_f_raccomandazione"), racc), campo(T("eng_f_nota"), nota), campo(T("eng_f_prova"), prova), errore,
		widget.NewSeparator(), info)
	return vistaDettaglio([]fyne.CanvasObject{salva}, container.NewVScroll(corpo))
}

func fonteRilievo(s string) string {
	if s == "manual" {
		return T("eng_f_manuale")
	}
	return T("mr_tipo_" + s)
}

// --- report -----------------------------------------------------------------------------

func formReport(e *engage.Engagement) {
	nomiFormati := make([]string, len(engage.Formats))
	for i, f := range engage.Formats {
		nomiFormati[i] = T("eng_rep_fmt_" + f)
	}
	formato := widget.NewSelect(nomiFormati, nil)
	formato.SetSelectedIndex(0)
	tagli := []string{T("eng_rep_full"), T("eng_rep_summary")}
	taglio := widget.NewRadioGroup(tagli, nil)
	taglio.Required = true
	taglio.SetSelected(tagli[0])
	soloAperti := widget.NewCheck(T("eng_rep_solo_aperti"), nil)
	nomiGrav := []string{T("eng_rep_tutte_gravita")}
	for _, g := range engage.Severities {
		nomiGrav = append(nomiGrav, T("eng_rep_da", T("eng_g_"+g)))
	}
	gravita := widget.NewSelect(nomiGrav, nil)
	gravita.SetSelectedIndex(0)
	registro := widget.NewCheck(T("eng_rep_registro"), nil)
	registro.SetChecked(true)
	taglio.OnChanged = func(v string) {
		if v == tagli[1] {
			registro.Disable()
		} else {
			registro.Enable()
		}
	}
	esito := paragrafo("", "placeholder")
	corpo := container.NewVBox(paragrafo(T("eng_rep_aiuto"), "placeholder"),
		campo(T("eng_rep_formato"), formato), taglio,
		container.NewGridWithColumns(2, soloAperti, gravita), registro, esito)
	var d dialog.Dialog
	// prepara il report con le scelte del dialogo
	prepara := func() (*engage.Report, string, bool) {
		o := engage.ReportOptions{Version: version, NoLog: !registro.Checked}
		if taglio.Selected == tagli[1] {
			o.Cut = engage.CutSummary
		}
		if soloAperti.Checked {
			o.Statuses = []string{"open"}
		}
		if i := gravita.SelectedIndex(); i > 0 {
			o.MinSeverity = engage.Severities[i-1]
		}
		f := engage.Formats[max(0, formato.SelectedIndex())]
		r, err := engage.BuildReport(e.ID, o)
		if err != nil {
			impostaParagrafo(esito, err.Error(), "error")
			return nil, "", false
		}
		return r, f, true
	}
	scrivi := func(r *engage.Report, f, dove string) {
		p, err := engage.WriteReport(r, f, dove)
		if err != nil {
			impostaParagrafo(esito, err.Error(), "error")
			return
		}
		d.Hide()
		st.caricaIncarichi()
		st.apriURL((&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String())
	}
	genera := pulsante(T("eng_rep_genera"), func() {
		if r, f, ok := prepara(); ok {
			scrivi(r, f, "")
		}
	})
	salvaCome := pulsanteLieve(T("eng_rep_salva_come"), func() {
		r, f, ok := prepara()
		if !ok {
			return
		}
		salvaFile(T("eng_rep_salva_come"), r.FileName(f), []filtroFile{{T("eng_rep_fmt_" + f), []string{"." + f}}}, func(p string) {
			scrivi(r, f, p)
		})
	})
	cartella := pulsanteLieve(T("eng_rep_cartella"), func() {
		p := filepath.Join(paths.ReportDir(), e.ID)
		_ = os.MkdirAll(p, 0o700)
		st.apriURL((&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String())
	})
	d = dialog.NewCustomWithoutButtons(T("eng_report")+" · "+e.Name, container.NewBorder(nil,
		container.NewHBox(cartella, layout.NewSpacer(), pulsanteLieve(T("mr_annulla"), func() { d.Hide() }), salvaCome, genera), nil, nil, corpo), st.win)
	d.Resize(fyne.NewSize(560, 420))
	d.Show()
}
