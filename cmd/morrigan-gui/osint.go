// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// OSINT nell'interfaccia: stato condiviso (perimetri, recipe), le
// esecuzioni delle recipe, l'elenco dei rilievi con «cosa fare»,
// l'esportazione e l'importazione delle configurazioni.

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/osint"
)

// caricaOSINT rilegge perimetri, recipe e il loro stato.
func (s *stato) caricaOSINT() {
	s.Perimetri = osint.Perimeters(s.dir)
	s.Ricette = osint.Recipes(s.dir)
	s.StatiRicette = osint.StatiRecipe()
	trovato := false
	for _, p := range s.Perimetri {
		trovato = trovato || p.Name == s.PerimetroScelto
	}
	if !trovato {
		s.PerimetroScelto = ""
		if len(s.Perimetri) > 0 {
			s.PerimetroScelto = s.Perimetri[0].Name
		}
	}
	s.avvisa(tOSINT)
}

// perimetro: quello con il nome dato (nil se non c'è).
func (s *stato) perimetro(nome string) *osint.Perimeter {
	for _, p := range s.Perimetri {
		if p.Name == nome {
			return p
		}
	}
	return nil
}

// avviaRecipe: una recipe nel processo, come gli altri scan.
func (s *stato) avviaRecipe(nome, perimetro string) {
	if s.Lavoro != nil {
		return
	}
	var r *osint.Recipe
	for i := range s.Ricette {
		if s.Ricette[i].Name == nome {
			r = &s.Ricette[i]
		}
	}
	if r == nil {
		return
	}
	ctx, annulla := context.WithCancel(context.Background())
	s.annulla = annulla
	s.Errore = ""
	s.Lavoro = &Lavoro{Kind: r.Kind, Percent: -1, Task: nome}
	s.avvisa(tLavoro)
	go func() {
		scan, err := osint.RunRecipe(ctx, s.dir, nome, osint.OpzioniRecipe{Perimeter: perimetro, Progress: s.progresso})
		nelThread(func() {
			s.fine(scan, err)
			s.caricaOSINT()
		})
	}()
}

// costruisciRilievi: i rilievi di uno scan, i più gravi prima, ciascuno
// con «cosa fare» sotto; i nuovi segnati.
func costruisciRilievi(s *audit.Scan) []fyne.CanvasObject {
	var o []fyne.CanvasObject
	nuovi := map[string]bool{}
	if s.Changes != nil {
		for _, f := range s.Changes.NewFindings {
			nuovi[f.Check+"|"+f.Subject] = true
		}
	}
	if len(s.Findings) == 0 {
		o = append(o, paragrafo(T("mr_nessun_rilievo"), "placeholder"))
	}
	for _, f := range s.Findings {
		g := testo(T("mr_grav_"+f.Severity), coloreGravita(f.Severity), 11)
		t := audit.FindingText(f)
		if nuovi[f.Check+"|"+f.Subject] {
			t += "  · " + T("mr_nuovo")
		}
		corpo := container.NewVBox(paragrafo(t, "foreground"))
		if fix := T("mr_fix_" + f.Check); !strings.HasPrefix(fix, "ui.") && f.Severity != audit.OK {
			corpo.Add(paragrafo("→ "+fix, "placeholder"))
		}
		o = append(o, container.NewBorder(nil, nil, container.New(&larghezzaFissa{96}, container.NewVBox(container.NewPadded(g))), nil, corpo))
	}
	if s.Changes != nil && len(s.Changes.Resolved) > 0 {
		o = append(o, widget.NewSeparator(), titoletto(T("mr_risolti")))
		for _, f := range s.Changes.Resolved {
			o = append(o, paragrafo("✓ "+audit.FindingText(f), "success"))
		}
	}
	return o
}

// contaGravi: critici e attenzioni.
func contaGravi(s *audit.Scan) (int, int) {
	c, a := 0, 0
	for _, f := range s.Findings {
		switch f.Severity {
		case audit.Critical:
			c++
		case audit.Warning:
			a++
		}
	}
	return c, a
}

// --- esportazione e importazione ----------------------------------------------------

func esportaConfig() {
	if len(st.Perimetri) == 0 && len(st.Ricette) == 0 {
		return
	}
	d := dialog.NewFileSave(func(w fyne.URIWriteCloser, err error) {
		if err != nil || w == nil {
			return
		}
		p := w.URI().Path()
		w.Close()
		n, err := osint.Esporta(st.dir, p, nil, nil)
		if err != nil {
			_ = os.Remove(p)
			st.mostraErrore(err)
			return
		}
		dialog.ShowInformation(T("mr_esporta"), T("mr_esportati", n, filepath.Base(p)), st.win)
	}, st.win)
	d.SetFileName("morrigan.morrigan")
	d.SetFilter(storage.NewExtensionFileFilter([]string{".morrigan"}))
	d.Show()
}

func importaConfig() {
	d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		if err != nil || r == nil {
			return
		}
		p := r.URI().Path()
		r.Close()
		pl, err := osint.PianoImport(st.dir, p)
		if err != nil {
			st.mostraErrore(err)
			return
		}
		// il piano: cosa entra e cosa si sostituisce
		elenco := container.NewVBox()
		voci := append([]osint.VocePiano(nil), pl.Voci...)
		sort.Slice(voci, func(i, j int) bool { return voci[i].Kind+voci[i].Name < voci[j].Kind+voci[j].Name })
		for _, v := range voci {
			stato := T("mr_imp_nuovo")
			imp := widget.SuccessImportance
			if v.Replace {
				stato, imp = T("mr_imp_sostituisce"), widget.WarningImportance
			}
			elenco.Add(riga([]float32{110, 0, 140}, cella(T("mr_imp_"+v.Kind), widget.LowImportance), cella(v.Name, widget.MediumImportance), cella(stato, imp)))
		}
		corpo := container.NewVBox(paragrafo(T("mr_imp_aiuto"), "placeholder"), elenco)
		dialog.ShowCustomConfirm(T("mr_importa"), T("mr_importa"), T("mr_annulla"), corpo, func(ok bool) {
			if !ok {
				return
			}
			if err := osint.Importa(st.dir, pl); err != nil {
				st.mostraErrore(err)
				return
			}
			st.caricaOSINT()
		}, st.win)
	}, st.win)
	d.SetFilter(storage.NewExtensionFileFilter([]string{".morrigan"}))
	d.Show()
}

// errore leggibile (prima riga) per le procedure
func messaggio(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return ""
	}
	return primaRiga(err.Error())
}

// listaTesto: righe o virgole in una lista pulita.
func listaTesto(s string) []string {
	var l []string
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\t' }) {
		if x = strings.TrimSpace(x); x != "" {
			l = append(l, x)
		}
	}
	return l
}
