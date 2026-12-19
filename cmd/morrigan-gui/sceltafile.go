// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Scelta di file e cartelle con i dialoghi del sistema: sotto Core:WM e
// negli altri desktop Linux e BSD il portale XDG (org.freedesktop.portal.
// FileChooser: il selettore del desktop, con i suoi segnalibri e le sue
// cartelle recenti); senza portale zenity; su Windows e macOS i dialoghi
// nativi. Il dialogo di Fyne solo se nessuno di questi c'è.
//
// Un dialogo alla volta; la cartella dell'ultima scelta resta per la
// successiva. Il campo percorso comune (campoPercorso) unisce una casella
// di testo e «Sfoglia…».

package main

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"github.com/ncruces/zenity"
)

// filtroFile: un tipo di file nel dialogo (estensioni con il punto).
type filtroFile struct {
	nome       string
	estensioni []string
}

// modi del campo percorso e dei dialoghi
const (
	modoFile = iota
	modoCartella
	modoSalva
)

// richiesta: un dialogo da aprire
type richiesta struct {
	modo     int
	titolo   string
	nome     string // nome proposto (salva)
	cartella string // da dove partire
	filtri   []filtroFile
	multipli bool
}

var (
	muScelta       sync.Mutex
	sceltaAperta   bool
	ultimaCartella string
)

// errore dei dialoghi che non ci sono (si passa al successivo)
var errNonDisponibile = errors.New("dialogo non disponibile")

// partenza: la cartella da cui aprire il dialogo
func partenza(suggerita string) string {
	if suggerita != "" {
		if fi, err := os.Stat(suggerita); err == nil {
			if fi.IsDir() {
				return suggerita
			}
			return filepath.Dir(suggerita)
		}
		if d := filepath.Dir(suggerita); d != "." {
			if fi, err := os.Stat(d); err == nil && fi.IsDir() {
				return d
			}
		}
	}
	muScelta.Lock()
	u := ultimaCartella
	muScelta.Unlock()
	if u != "" {
		return u
	}
	h, _ := os.UserHomeDir()
	return h
}

// apriDialogo apre il dialogo e chiama fatto con i percorsi scelti (nel
// thread dell'interfaccia; niente se si annulla).
func apriDialogo(r richiesta, fatto func([]string)) {
	muScelta.Lock()
	if sceltaAperta {
		muScelta.Unlock()
		return
	}
	sceltaAperta = true
	muScelta.Unlock()
	r.cartella = partenza(r.cartella)
	fine := func(p []string) {
		muScelta.Lock()
		sceltaAperta = false
		if len(p) > 0 {
			d := p[0]
			if r.modo != modoCartella {
				d = filepath.Dir(d)
			}
			ultimaCartella = d
		}
		muScelta.Unlock()
		if len(p) > 0 {
			fatto(p)
		}
	}
	go func() {
		p, err := dialogoSistema(r)
		if errors.Is(err, errNonDisponibile) {
			// nessun dialogo del sistema: quello di Fyne
			nelThread(func() { dialogoFyne(r, fine) })
			return
		}
		nelThread(func() { fine(p) })
	}()
}

// dialogoSistema: portale, poi zenity (o i nativi di Windows e macOS)
func dialogoSistema(r richiesta) ([]string, error) {
	if os.Getenv("MORRIGAN_DIALOGHI") == "fyne" {
		return nil, errNonDisponibile
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" && os.Getenv("MORRIGAN_DIALOGHI") != "zenity" {
		p, err := dialogoPortale(r)
		if !errors.Is(err, errNonDisponibile) {
			return p, err
		}
	}
	return dialogoZenity(r)
}

func dialogoZenity(r richiesta) ([]string, error) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		// su Linux e BSD la libreria usa il programma zenity (o qarma, matedialog)
		trovato := false
		for _, n := range []string{"zenity", "qarma", "matedialog"} {
			if _, err := execLookPath(n); err == nil {
				trovato = true
			}
		}
		if !trovato {
			return nil, errNonDisponibile
		}
	}
	opz := []zenity.Option{zenity.Title(r.titolo)}
	if r.cartella != "" {
		sep := string(filepath.Separator)
		opz = append(opz, zenity.Filename(strings.TrimSuffix(r.cartella, sep)+sep+r.nome))
	}
	var fl zenity.FileFilters
	for _, f := range r.filtri {
		var pat []string
		for _, e := range f.estensioni {
			pat = append(pat, "*"+e)
		}
		fl = append(fl, zenity.FileFilter{Name: f.nome, Patterns: pat})
	}
	if len(fl) > 0 {
		opz = append(opz, fl)
	}
	var p []string
	var err error
	switch r.modo {
	case modoCartella:
		var x string
		x, err = zenity.SelectFile(append(opz, zenity.Directory())...)
		p = []string{x}
	case modoSalva:
		var x string
		x, err = zenity.SelectFileSave(append(opz, zenity.ConfirmOverwrite())...)
		p = []string{x}
	default:
		if r.multipli {
			p, err = zenity.SelectFileMultiple(opz...)
		} else {
			var x string
			x, err = zenity.SelectFile(opz...)
			p = []string{x}
		}
	}
	if errors.Is(err, zenity.ErrCanceled) {
		return nil, nil
	}
	if err != nil {
		return nil, errNonDisponibile
	}
	var out []string
	for _, x := range p {
		if x != "" {
			out = append(out, x)
		}
	}
	return out, nil
}

// dialogoFyne: il dialogo di Fyne, ultima scelta
func dialogoFyne(r richiesta, fine func([]string)) {
	var filtro storage.FileFilter
	var est []string
	for _, f := range r.filtri {
		est = append(est, f.estensioni...)
	}
	if len(est) > 0 {
		filtro = storage.NewExtensionFileFilter(est)
	}
	var luogo fyne.ListableURI
	if r.cartella != "" {
		if u, err := storage.ListerForURI(storage.NewFileURI(r.cartella)); err == nil {
			luogo = u
		}
	}
	switch r.modo {
	case modoCartella:
		d := dialog.NewFolderOpen(func(u fyne.ListableURI, err error) {
			if err != nil || u == nil {
				fine(nil)
				return
			}
			fine([]string{u.Path()})
		}, st.win)
		if luogo != nil {
			d.SetLocation(luogo)
		}
		d.Resize(fyne.NewSize(820, 560))
		d.Show()
	case modoSalva:
		d := dialog.NewFileSave(func(w fyne.URIWriteCloser, err error) {
			if err != nil || w == nil {
				fine(nil)
				return
			}
			p := w.URI().Path()
			w.Close()
			fine([]string{p})
		}, st.win)
		d.SetFileName(r.nome)
		if filtro != nil {
			d.SetFilter(filtro)
		}
		if luogo != nil {
			d.SetLocation(luogo)
		}
		d.Resize(fyne.NewSize(820, 560))
		d.Show()
	default:
		d := dialog.NewFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				fine(nil)
				return
			}
			p := rc.URI().Path()
			rc.Close()
			fine([]string{p})
		}, st.win)
		if filtro != nil {
			d.SetFilter(filtro)
		}
		if luogo != nil {
			d.SetLocation(luogo)
		}
		d.Resize(fyne.NewSize(820, 560))
		d.Show()
	}
}

// percorsoDaURI: file:///percorso → /percorso
func percorsoDaURI(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "file" {
		return ""
	}
	p := u.Path
	if runtime.GOOS == "windows" {
		p = filepath.FromSlash(strings.TrimPrefix(p, "/"))
	}
	return p
}

// --- scorciatoie ------------------------------------------------------------------------

// scegliFile: un file da aprire.
func scegliFile(titolo, da string, filtri []filtroFile, fatto func(string)) {
	apriDialogo(richiesta{modo: modoFile, titolo: titolo, cartella: da, filtri: filtri}, func(p []string) { fatto(p[0]) })
}

// scegliCartella: una cartella.
func scegliCartella(titolo, da string, fatto func(string)) {
	apriDialogo(richiesta{modo: modoCartella, titolo: titolo, cartella: da}, func(p []string) { fatto(p[0]) })
}

// salvaFile: dove salvare un file (il dialogo chiede se sovrascrivere).
func salvaFile(titolo, nome string, filtri []filtroFile, fatto func(string)) {
	apriDialogo(richiesta{modo: modoSalva, titolo: titolo, nome: nome, filtri: filtri}, func(p []string) { fatto(p[0]) })
}

// campoPercorso: casella del percorso e «Sfoglia…» (il selettore riparte
// da ciò che c'è scritto). Nella scelta di un file, un percorso con
// caratteri jolly (*) resta scrivibile a mano.
func campoPercorso(e *widget.Entry, modo int, titolo string, filtri []filtroFile) fyne.CanvasObject {
	sfoglia := pulsanteLieve(T("mr_sfoglia"), func() {
		da := strings.TrimSpace(e.Text)
		if strings.ContainsAny(da, "*?[") {
			da = filepath.Dir(da)
		}
		r := richiesta{modo: modo, titolo: titolo, cartella: da, filtri: filtri}
		if modo == modoSalva {
			r.nome = filepath.Base(da)
		}
		apriDialogo(r, func(p []string) {
			e.SetText(p[0])
			if e.OnSubmitted != nil {
				e.OnSubmitted(p[0])
			}
		})
	})
	return container.NewBorder(nil, nil, nil, sfoglia, e)
}
