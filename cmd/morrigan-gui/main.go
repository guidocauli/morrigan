// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// morrigan-gui: l'interfaccia grafica di Morrigan (Fyne). Sezioni a
// sinistra (Rete, Porte, CVE, Questa macchina, Storico, Programmati), la
// pagina a destra, in basso lo scan in corso e gli errori.
//
//	morrigan-gui [--lang CODICE] [--scan BERSAGLIO | --arp | --local]
//	morrigan-gui run-scheduled [ID]     (dal timer di Windows: senza finestra)

package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/engage"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/osint"
	"github.com/guidocauli/morrigan/internal/paths"
)

var version = "dev"

// una sezione della finestra
type sezione struct {
	id, chiave string
	gruppo     string // titolo del gruppo nel menu
	crea       func() fyne.CanvasObject
	pagina     fyne.CanvasObject
	voce       *widget.Button
	puntino    *canvas.Circle
	// navigazione: le schede della pagina e i dettagli aperti
	schede *container.AppTabs
	pila   []*dettaglio
}

func main() {
	lingua := os.Getenv("MORRIGAN_LANG")
	azione, bersaglio := "", ""
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--lang":
			if i+1 < len(args) {
				lingua = args[i+1]
				i++
			}
		case "--scan":
			azione = "ports"
			if i+1 < len(args) {
				bersaglio = args[i+1]
				i++
			}
		case "--arp":
			azione = "arp"
		case "--local":
			azione = "local"
		case "run-scheduled":
			// il timer di Windows avvia la GUI (niente console): qui si fa il
			// giro e si esce, senza finestra
			preparaLingua(lingua)
			id := ""
			if i+1 < len(args) {
				id = args[i+1]
			}
			engage.Install()
			blue.Install()
			// le liste degli indicatori scadute, prima degli scan
			_, _ = blue.UpdateFeeds(context.Background(), false)
			if _, err := audit.RunScheduled(context.Background(), paths.ConfigDir(), id); err != nil {
				fmt.Fprintln(os.Stderr, "morrigan-gui: "+err.Error())
				os.Exit(1)
			}
			if id == "" {
				if _, err := osint.RunScheduledRecipes(context.Background(), paths.ConfigDir()); err != nil {
					fmt.Fprintln(os.Stderr, "morrigan-gui: "+err.Error())
					os.Exit(1)
				}
			}
			return
		case "--version", "version":
			fmt.Printf("morrigan-gui %s — Guido Cauli <guido.cauli@gmail.com>\n", version)
			return
		}
	}
	preparaLingua(lingua)
	osint.Version = version

	a := app.NewWithID("io.github.guidocauli.morrigan")
	a.Settings().SetTheme(temaNext{})
	a.SetIcon(risorsaIcona)
	st = nuovoStato(a, paths.ConfigDir())
	w := a.NewWindow("Morrigan")
	st.win = w
	w.SetIcon(risorsaIcona)
	w.SetContent(riallinea(finestra(azione, bersaglio)))
	nav.tasti(w.Canvas())
	w.Resize(fyne.NewSize(1180, 760))
	st.caricaBase()
	w.ShowAndRun()
}

func preparaLingua(lingua string) {
	if lingua == "" {
		lingua = i18n.FromEnv()
	}
	i18n.Set(lingua, paths.ConfigDir()+string(os.PathSeparator)+"lang")
	paths.ImportFromCoreWM()
	engage.Install()
	blue.Install()
}

func finestra(azione, bersaglio string) fyne.CanvasObject {
	sezioni := []*sezione{
		{id: "engagement", chiave: "mr_sez_incarichi", crea: paginaIncarichi, gruppo: "mr_gruppo_lavoro"},
		{id: "defense", chiave: "mr_sez_difesa", crea: paginaDifesa, gruppo: "mr_gruppo_lavoro"},
		{id: audit.KindARP, chiave: "mr_sez_rete", crea: paginaRete, gruppo: "mr_gruppo_rete"},
		{id: audit.KindPorts, chiave: "mr_sez_porte", crea: paginaPorte, gruppo: "mr_gruppo_rete"},
		{id: "cve", chiave: "mr_sez_cve", crea: paginaCVE, gruppo: "mr_gruppo_rete"},
		{id: audit.KindLocal, chiave: "mr_sez_locale", crea: paginaLocale, gruppo: "mr_gruppo_macchina"},
		{id: "logs", chiave: "mr_sez_log", crea: paginaLog, gruppo: "mr_gruppo_macchina"},
		{id: audit.KindExternal, chiave: "mr_sez_esterno", crea: paginaEsterno, gruppo: "mr_gruppo_osint"},
		{id: audit.KindAccess, chiave: "mr_sez_accessi", crea: paginaAccessi, gruppo: "mr_gruppo_osint"},
		{id: "geo", chiave: "mr_sez_geo", crea: paginaGeo, gruppo: "mr_gruppo_osint"},
		{id: "history", chiave: "mr_sez_storico", crea: paginaStorico, gruppo: "mr_gruppo_archivio"},
		{id: "schedules", chiave: "mr_sez_programmati", crea: paginaProgrammati, gruppo: "mr_gruppo_archivio"},
		{id: "deps", chiave: "mr_sez_dipendenze", crea: paginaDipendenze, gruppo: "mr_gruppo_sistema"},
	}
	nav = nuovoNavigatore(sezioni)
	nav.dopoCambio = func(attiva *sezione) {
		for _, s := range sezioni {
			imp := widget.LowImportance
			if s == attiva {
				imp = widget.HighImportance
			}
			if s.voce != nil && s.voce.Importance != imp {
				s.voce.Importance = imp
				s.voce.Refresh()
			}
		}
	}
	vai := nav.Vai
	st.vaiPagina = nav.VaiRadice

	// --- sezioni ---
	titolo := canvas.NewText("MORRIGAN", cCritico)
	titolo.TextSize = 22
	titolo.TextStyle.Bold = true
	sotto := paragrafo(T("mr_sottotitolo"), "placeholder")
	// l'incarico attivo: gli scan vengono controllati e registrati
	incarico := pulsanteLieve("", func() { vai("engagement") })
	incarico.Alignment = widget.ButtonAlignLeading
	incarico.Hide()
	st.ascolta(tIncarichi, func() {
		nome := ""
		for _, e := range st.Incarichi {
			if e.ID == st.IncaricoAttivo {
				nome = e.Name
			}
		}
		if nome == "" {
			incarico.Hide()
			return
		}
		incarico.SetText("● " + nome)
		incarico.Show()
	})
	menu := container.NewVBox(container.NewPadded(titolo), sotto, incarico, widget.NewSeparator())
	gruppo := ""
	for _, s := range sezioni {
		s := s
		// i gruppi del menu: un titoletto prima della prima voce di ognuno
		if s.gruppo != gruppo {
			gruppo = s.gruppo
			g := testo(T(gruppo), cTestoDim, 10)
			g.TextStyle.Bold = true
			menu.Add(container.NewPadded(g))
		}
		// la voce della sezione aperta torna alla sua radice; le altre
		// riportano la sezione com'era
		s.voce = widget.NewButton(T(s.chiave), func() {
			if nav.attiva == s {
				nav.VaiRadice(s.id)
			} else {
				vai(s.id)
			}
		})
		s.voce.Alignment = widget.ButtonAlignLeading
		s.voce.Importance = widget.LowImportance
		// puntino: lo scan in corso di questo tipo
		s.puntino = canvas.NewCircle(cCritico)
		s.puntino.Hide()
		p := container.NewHBox(layout.NewSpacer(), container.NewCenter(container.NewGridWrap(fyne.NewSize(8, 8), s.puntino)), widget.NewLabel(""))
		menu.Add(container.NewStack(s.voce, p))
	}
	mancano := paragrafo("", "error")
	vaiDipendenze := pulsanteLieve(T("mr_sez_dipendenze"), func() { vai("deps") })
	vaiDipendenze.Hide()
	aggiornaMancano := func() {
		var m []string
		for k, v := range st.Strumenti {
			if !v && (k == "nmap" || k == "arp-scan" || k == "privileges") {
				m = append(m, strings.TrimPrefix(k, "privileges"))
			}
		}
		t := ""
		if len(m) > 0 {
			for i, x := range m {
				if x == "" {
					m[i] = "pkexec / doas / sudo"
				}
			}
			t = T("mr_mancano", strings.Join(m, ", "))
		}
		impostaParagrafo(mancano, t, "error")
		if t != "" {
			vaiDipendenze.Show()
		} else {
			vaiDipendenze.Hide()
		}
	}
	st.ascolta(tBase, aggiornaMancano)
	crediti := testo("Guido Cauli <guido.cauli@gmail.com>", cTestoDim, 10)
	lato := container.NewBorder(menu, container.NewVBox(mancano, vaiDipendenze, crediti), nil, nil)
	latoFisso := container.New(&larghezzaFissa{200}, lato)

	// --- stato: scan in corso, errori ---
	inCorso := testo("", cAccento, 12)
	barra := widget.NewProgressBar()
	barraInf := widget.NewProgressBarInfinite()
	barraInf.Stop()
	barraInf.Hide()
	annulla := pulsanteLieve(T("mr_annulla"), func() { st.ferma() })
	// l'errore si tronca con i puntini: una riga lunga non allarga la finestra
	errore := widget.NewLabel("")
	errore.Importance = widget.DangerImportance
	errore.Truncation = fyne.TextTruncateEllipsis
	riquadroLavoro := aCapo(inCorso, container.New(&larghezzaFissa{220}, container.NewStack(barra, barraInf)), annulla)
	aggiornaStato := func() {
		l := st.Lavoro
		for _, s := range sezioni {
			on := l != nil && (l.Kind == s.id && !l.CVE || s.id == "cve" && l.CVE)
			if on != s.puntino.Visible() {
				if on {
					s.puntino.Show()
				} else {
					s.puntino.Hide()
				}
			}
		}
		if l == nil {
			riquadroLavoro.Hide()
			barraInf.Stop()
			errore.SetText(primaRiga(st.Errore))
			errore.Show()
			return
		}
		errore.Hide()
		riquadroLavoro.Show()
		t := T("mr_in_corso", T("mr_tipo_"+l.Kind))
		if l.Task != "" {
			t += " · " + l.Task
		}
		inCorso.Text = accorcia(t, 60)
		inCorso.Refresh()
		// l'animazione della barra senza avanzamento gira solo mentre si vede
		if l.Percent < 0 {
			barra.Hide()
			if !barraInf.Visible() {
				barraInf.Show()
				barraInf.Start()
			}
		} else {
			barraInf.Stop()
			barraInf.Hide()
			barra.Show()
			barra.SetValue(l.Percent / 100)
		}
	}
	riquadroLavoro.Hide()
	st.ascolta(tLavoro, aggiornaStato)
	statoBasso := container.NewVBox(widget.NewSeparator(), container.NewStack(riquadroLavoro, errore))

	vai(azione0(azione))
	if azione == audit.KindPorts {
		st.BersaglioPorte = bersaglio
		st.avvisa(tPorte)
	}
	destra := container.NewBorder(nav.barra(), nil, nil, nil, nav.contenuto)
	corpo := container.NewBorder(nil, nil, container.NewHBox(latoFisso, widget.NewSeparator()), nil, container.NewPadded(destra))
	return container.NewBorder(nil, statoBasso, nil, nil, corpo)
}

func azione0(a string) string {
	if a == "" {
		return audit.KindARP
	}
	return a
}

func primaRiga(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// larghezzaFissa: un contenitore largo quanto dice (alto quanto serve).
type larghezzaFissa struct{ w float32 }

func (l *larghezzaFissa) Layout(o []fyne.CanvasObject, dim fyne.Size) {
	for _, x := range o {
		x.Move(fyne.NewPos(0, 0))
		x.Resize(fyne.NewSize(l.w, dim.Height))
	}
}

func (l *larghezzaFissa) MinSize(o []fyne.CanvasObject) fyne.Size {
	h := float32(0)
	for _, x := range o {
		if m := x.MinSize(); m.Height > h {
			h = m.Height
		}
	}
	return fyne.NewSize(l.w, h)
}
