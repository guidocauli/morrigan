// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lo stato condiviso dell'interfaccia: strumenti, reti, inventario, lo scan
// in corso (uno alla volta, nel processo, annullabile), l'ultimo risultato
// di ogni tipo, storico, dispositivi noti e scan programmati. Le pagine si
// iscrivono ai cambiamenti e si ridisegnano solo quando cambia qualcosa.

package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/engage"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/inventory"
	"github.com/guidocauli/morrigan/internal/osint"
	"github.com/guidocauli/morrigan/internal/paths"
	"github.com/guidocauli/morrigan/internal/timer"
)

// Lavoro: lo scan in corso.
type Lavoro struct {
	Kind    string
	Percent float64 // -1: senza avanzamento
	Task    string
	CVE     bool
}

type stato struct {
	// poi: da chiamare alla fine dello scan in corso (verifica di un rilievo)
	poi func(*audit.Scan, error)
	dir string
	app fyne.App
	win fyne.Window

	Strumenti map[string]bool
	Reti      []audit.Network
	Host      []inventory.Host

	Lavoro     *Lavoro
	annulla    context.CancelFunc
	Errore     string
	Risultati  map[string]*audit.Scan
	Storico    []audit.Summary
	Noti       map[string]string
	Programmi  []audit.Schedule
	Timer      timer.Stato
	InCorsoOra bool // uno scan programmato lanciato con "Esegui ora"

	// dalla pagina Rete o dalla riga di comando alla pagina Porte
	BersaglioPorte string
	// la pagina CVE: di quale risultato ("ports" o "local") e con che filtro
	FonteCVE  string
	FiltroCVE string

	// OSINT: perimetri, recipe e il loro stato; il perimetro scelto
	Perimetri       []*osint.Perimeter
	Ricette         []osint.Recipe
	StatiRicette    map[string]osint.StatoRecipe
	PerimetroScelto string
	// Mappa IP: l'origine chiesta da un'altra pagina (-1: nessuna)
	GeoOrigine int
	// Mappa IP: gli indirizzi chiesti da un'altra pagina (con GeoOrigine 0)
	GeoElenco []string

	// incarichi: tutti, l'attivo e quello mostrato nella pagina
	Incarichi      []*engage.Engagement
	IncaricoAttivo string
	IncaricoScelto string

	mu        sync.Mutex
	ascolto   map[string][]func()
	vaiPagina func(string)
}

var st *stato

func nuovoStato(a fyne.App, dir string) *stato {
	return &stato{
		dir: dir, app: a,
		Risultati:  map[string]*audit.Scan{},
		GeoOrigine: -1,
		Noti:       map[string]string{},
		FonteCVE:   audit.KindPorts,
		ascolto:    map[string][]func(){},
	}
}

// --- avvisi ---------------------------------------------------------------------

// argomenti dei cambiamenti
const (
	tLavoro    = "lavoro"
	tRisultati = "risultati"
	tStorico   = "storico"
	tNoti      = "noti"
	tProgr     = "programmati"
	tBase      = "base" // strumenti, reti, host
	tPorte     = "porte"
	tCVE       = "cve"
	tOSINT     = "osint" // perimetri, recipe, chiavi, fonti degli accessi
	tGeo       = "geo"   // richiesta di mostrare uno scan sulla Mappa IP
	tIncarichi = "incarichi"
)

func (s *stato) ascolta(argomento string, f func()) {
	s.ascolto[argomento] = append(s.ascolto[argomento], f)
}

// avvisa chiama chi ascolta (sempre nel thread dell'interfaccia).
func (s *stato) avvisa(argomenti ...string) {
	for _, a := range argomenti {
		for _, f := range s.ascolto[a] {
			f()
		}
	}
}

// nelThread: dai goroutine all'interfaccia.
func nelThread(f func()) { fyne.Do(f) }

// --- caricamenti ----------------------------------------------------------------

func (s *stato) caricaBase() {
	go func() {
		t := audit.Strumenti()
		reti := audit.Networks()
		var host []inventory.Host
		if inv, err := inventory.Load(s.dir); err == nil {
			host = inv.List()
		}
		tm := timer.Leggi()
		nelThread(func() {
			s.Strumenti, s.Reti, s.Host, s.Timer = t, reti, host, tm
			s.avvisa(tBase, tProgr)
		})
	}()
	s.caricaStorico()
	s.caricaNoti()
	s.caricaProgrammati()
	s.caricaIncarichi()
}

// caricaIncarichi rilegge incarichi e incarico attivo (rilievi e registro
// li rilegge la pagina quando cambiano).
func (s *stato) caricaIncarichi() {
	go func() {
		l, att := engage.List(), engage.Active()
		nelThread(func() {
			s.Incarichi, s.IncaricoAttivo = l, att
			if s.IncaricoScelto == "" {
				s.IncaricoScelto = att
			}
			s.avvisa(tIncarichi)
		})
	}()
}

func (s *stato) caricaStorico() {
	primo := s.Storico == nil
	go func() {
		l, err := audit.History()
		// all'avvio: l'ultimo scan riuscito di ogni tipo nella sua pagina
		ultimi := map[string]*audit.Scan{}
		if primo && err == nil {
			visti := map[string]bool{}
			for _, x := range l { // dal più nuovo
				if visti[x.Kind] || x.Error != "" {
					continue
				}
				visti[x.Kind] = true
				if sc, e := audit.Load(x.ID); e == nil {
					ultimi[x.Kind] = sc
				}
			}
		}
		nelThread(func() {
			if err != nil {
				s.mostraErrore(err)
			}
			if l == nil {
				l = []audit.Summary{}
			}
			s.Storico = l
			cambiati := false
			for k, sc := range ultimi {
				if s.Risultati[k] == nil {
					s.Risultati[k] = sc
					cambiati = true
				}
			}
			s.avvisa(tStorico)
			if cambiati {
				s.avvisa(tRisultati)
			}
		})
	}()
}

func (s *stato) caricaNoti() {
	n := audit.Known(s.dir)
	s.Noti = n
	s.avvisa(tNoti)
}

func (s *stato) caricaProgrammati() {
	s.Programmi = audit.Schedules(s.dir)
	s.avvisa(tProgr)
}

func (s *stato) mostraErrore(err error) {
	if err == nil {
		s.Errore = ""
	} else {
		s.Errore = err.Error()
	}
	s.avvisa(tLavoro)
}

// --- scan -------------------------------------------------------------------------

// Privilegi: se si possono chiedere su questo sistema.
func (s *stato) Privilegi() bool {
	if audit.Amministratore() {
		return true
	}
	return audit.HavePkexec()
}

// avvia uno scan nel processo; i progressi arrivano all'interfaccia.
func (s *stato) avvia(o audit.Options) {
	if s.Lavoro != nil {
		return
	}
	ctx, annulla := context.WithCancel(context.Background())
	s.annulla = annulla
	s.Errore = ""
	s.Lavoro = &Lavoro{Kind: o.Kind, Percent: -1}
	o.Dir = s.dir
	o.Progress = s.progresso
	s.avvisa(tLavoro)
	go func() {
		scan, err := audit.Run(ctx, o)
		nelThread(func() { s.fine(scan, err) })
	}()
}

// avviaCVE: CVE (e analisi delle porte) di uno scan salvato.
func (s *stato) avviaCVE(id, kind string, rifai bool) {
	if s.Lavoro != nil || id == "" {
		return
	}
	ctx, annulla := context.WithCancel(context.Background())
	s.annulla = annulla
	s.Errore = ""
	s.Lavoro = &Lavoro{Kind: kind, Percent: 0, Task: "CVE", CVE: true}
	s.avvisa(tLavoro)
	go func() {
		scan, err := audit.RefreshCVE(ctx, id, audit.CVEOptions{Dir: s.dir, Refresh: rifai, Progress: s.progresso})
		nelThread(func() { s.fine(scan, err) })
	}()
}

// progresso: dal goroutine dello scan. Si aggiorna l'interfaccia solo se
// cambia il punto percentuale o il compito (nmap ne manda molti).
func (s *stato) progresso(p float64, task string) {
	nelThread(func() {
		l := s.Lavoro
		if l == nil {
			return
		}
		if int(p) == int(l.Percent) && task == l.Task {
			return
		}
		l.Percent, l.Task = p, task
		s.avvisa(tLavoro)
	})
}

// avviaPoi: lo scan e, alla fine, una funzione (con lo scan e l'errore).
func (s *stato) avviaPoi(o audit.Options, poi func(*audit.Scan, error)) {
	if s.Lavoro != nil {
		return
	}
	s.poi = poi
	s.avvia(o)
}

func (s *stato) fine(scan *audit.Scan, err error) {
	s.Lavoro = nil
	s.annulla = nil
	if p := s.poi; p != nil {
		s.poi = nil
		defer p(scan, err)
	}
	if err != nil && !errors.Is(err, audit.ErrCancelled) {
		s.Errore = err.Error()
	}
	if scan != nil {
		s.Risultati[scan.Kind] = scan
	}
	s.avvisa(tLavoro, tRisultati)
	s.caricaStorico()
	// uno scan fatto con l'incarico attivo ne cambia registro e rilievi
	s.caricaIncarichi()
}

func (s *stato) ferma() {
	if s.annulla != nil {
		s.annulla()
	}
}

// --- storico ------------------------------------------------------------------------

// apri uno scan dello storico nella sua pagina.
func (s *stato) apri(id string) {
	scan, err := audit.Load(id)
	if err != nil {
		s.mostraErrore(err)
		return
	}
	s.Risultati[scan.Kind] = scan
	s.avvisa(tRisultati)
	if s.vaiPagina != nil {
		s.vaiPagina(scan.Kind)
	}
}

func (s *stato) elimina(id string) {
	if err := audit.Delete(id); err != nil {
		s.mostraErrore(err)
	}
	for k, r := range s.Risultati {
		if r != nil && r.ID == id {
			delete(s.Risultati, k)
		}
	}
	s.avvisa(tRisultati)
	s.caricaStorico()
}

// report: scritto in Documenti/Morrigan e aperto con l'app di sistema.
func (s *stato) report(id, formato string) {
	scan, err := audit.Load(id)
	if err != nil {
		s.mostraErrore(err)
		return
	}
	var b []byte
	if formato == "json" {
		b, err = audit.ReportJSON(scan)
	} else {
		b, err = audit.ReportHTML(scan)
	}
	if err != nil {
		s.mostraErrore(err)
		return
	}
	p := filepath.Join(paths.ReportDir(), audit.ReportName(scan, formato))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		s.mostraErrore(err)
		return
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		s.mostraErrore(err)
		return
	}
	s.apriURL((&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String())
}

// apriURL: pagine web e file con l'app di sistema.
func (s *stato) apriURL(u string) {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "file:") {
		return
	}
	if p, err := url.Parse(u); err == nil {
		if err := s.app.OpenURL(p); err != nil {
			s.mostraErrore(err)
		}
	}
}

// --- dispositivi noti -----------------------------------------------------------------

func (s *stato) segnaNoto(mac, nome string, togli bool) {
	if err := audit.SetKnown(s.dir, mac, nome, togli); err != nil {
		s.mostraErrore(err)
		return
	}
	s.caricaNoti()
	// nell'ultimo scan ARP mostrato il dispositivo cambia subito
	if r := s.Risultati[audit.KindARP]; r != nil {
		mac = strings.ToLower(mac)
		for i := range r.Devices {
			if r.Devices[i].MAC == mac {
				r.Devices[i].Known = !togli
				if togli {
					r.Devices[i].Name = ""
				} else if nome != "" {
					r.Devices[i].Name = nome
				}
			}
		}
		s.avvisa(tRisultati)
	}
}

// --- scan programmati -----------------------------------------------------------------

func (s *stato) salvaProgrammato(p audit.Schedule) {
	if _, err := audit.SetSchedule(s.dir, p); err != nil {
		s.mostraErrore(err)
		return
	}
	s.Errore = ""
	s.caricaProgrammati()
	s.avvisa(tLavoro)
}

func (s *stato) togliProgrammato(id string) {
	if err := audit.DeleteSchedule(s.dir, id); err != nil {
		s.mostraErrore(err)
	}
	s.caricaProgrammati()
}

// eseguiOra: uno scan programmato subito, senza privilegi come gli altri.
func (s *stato) eseguiOra(id string) {
	if s.InCorsoOra {
		return
	}
	s.InCorsoOra = true
	s.avvisa(tProgr)
	go func() {
		_, err := audit.RunScheduled(context.Background(), s.dir, id)
		nelThread(func() {
			s.InCorsoOra = false
			if err != nil {
				s.Errore = err.Error()
				s.avvisa(tLavoro)
			}
			s.caricaProgrammati()
			s.caricaStorico()
		})
	}()
}

func (s *stato) cambiaTimer(installa bool) {
	go func() {
		var t timer.Stato
		var err error
		if installa {
			t, err = timer.Installa()
		} else {
			t, err = timer.Rimuovi()
		}
		nelThread(func() {
			s.Timer = t
			if err != nil {
				s.Errore = err.Error()
				s.Timer = timer.Leggi()
				s.avvisa(tLavoro)
			}
			s.avvisa(tProgr)
		})
	}()
}

// --- testi ----------------------------------------------------------------------------

func T(chiave string, args ...any) string { return i18n.T("ui."+chiave, args...) }

func quando(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func durata(d time.Duration) string {
	s := int(d.Round(time.Second).Seconds())
	if s < 60 {
		return i18n.Sprintf("%d s", s)
	}
	return i18n.Sprintf("%d min %d s", s/60, s%60)
}
