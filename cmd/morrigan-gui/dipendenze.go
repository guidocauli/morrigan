// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Dipendenze: i programmi che Morrigan usa su questo sistema (necessari,
// consigliati, facoltativi), se ci sono, a cosa servono e il comando per
// installare quelli che mancano con il gestore dei pacchetti della macchina.

package main

import (
	"runtime"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/deps"
)

func paginaDipendenze() fyne.CanvasObject {
	aiuto := paragrafo(T("deps_aiuto"), "placeholder")
	sistema := paragrafo("", "placeholder")
	elenco := container.NewVBox()
	tutto := container.NewVBox()
	ricontrolla := pulsanteLieve(T("deps_ricontrolla"), nil)

	// pulsante che copia un comando negli appunti (per un attimo dice «copiato»)
	copia := func(c string) *widget.Button {
		var b *widget.Button
		b = pulsanteLieve(T("deps_copia"), func() {
			st.win.Clipboard().SetContent(c)
			b.SetText(T("deps_copiato"))
			time.AfterFunc(1500*time.Millisecond, func() { nelThread(func() { b.SetText(T("deps_copia")) }) })
		})
		return b
	}
	riga := func(d deps.Dipendenza) fyne.CanvasObject {
		segno, col := "✗ "+T("deps_assente"), cCritico
		if d.Presente {
			segno, col = "✓ "+T("deps_presente"), cOK
		} else if d.Ruolo == deps.Facoltativa {
			col = cAttenzion
		}
		nome := testo(d.Nome, cTesto, 14)
		nome.TextStyle.Bold = true
		stato := testo(segno, col, 12)
		funzione := paragrafo(T(d.Funzione), "foreground")
		dettagli := container.NewVBox(funzione)
		if d.Presente {
			dettagli.Add(testo(d.Percorso, cTestoDim, 11))
		} else {
			if d.Comando != "" {
				cmd := widget.NewLabel(d.Comando)
				cmd.TextStyle.Monospace = true
				cmd.Wrapping = fyne.TextWrapBreak
				dettagli.Add(container.NewBorder(nil, nil, nil, copia(d.Comando), cmd))
			}
			if d.Nota != "" {
				dettagli.Add(paragrafo(T(d.Nota), "placeholder"))
			}
		}
		testa := container.NewBorder(nil, nil, nome, stato)
		return container.NewVBox(sfondo(cSuperf, container.NewPadded(container.NewVBox(testa, dettagli))), widget.NewSeparator())
	}
	carica := func() {
		abilita(ricontrolla, false)
		go func() {
			l := deps.Controlla()
			g := deps.Gestore()
			nelThread(func() {
				abilita(ricontrolla, true)
				if g == "" {
					g = "—"
				}
				impostaParagrafo(sistema, T("deps_gestore", runtime.GOOS+"/"+runtime.GOARCH, g), "placeholder")
				elenco.Objects = nil
				ruolo := ""
				var mancanti []string
				for _, d := range l {
					if d.Ruolo != ruolo {
						ruolo = d.Ruolo
						elenco.Add(container.NewPadded(titoletto(strings.ToUpper(T("deps_r_" + ruolo)))))
					}
					elenco.Add(riga(d))
					if !d.Presente && d.Ruolo != deps.Facoltativa {
						mancanti = append(mancanti, d.Nome)
					}
				}
				elenco.Refresh()
				tutto.Objects = nil
				if c := deps.Mancanti(l, deps.Facoltativa); len(c) > 0 {
					tutto.Add(titoletto(strings.ToUpper(T("deps_comandi"))))
					for _, x := range c {
						cmd := widget.NewLabel(x)
						cmd.TextStyle.Monospace = true
						cmd.Wrapping = fyne.TextWrapBreak
						tutto.Add(container.NewBorder(nil, nil, nil, copia(x), cmd))
					}
				} else {
					tutto.Add(paragrafo(T("deps_tutto"), "success"))
				}
				tutto.Refresh()
				// la barra laterale riprende lo stato degli strumenti
				st.caricaBase()
			})
		}()
	}
	ricontrolla.OnTapped = carica
	carica()
	testa := container.NewVBox(container.NewBorder(nil, nil, nil, ricontrolla, aiuto), sistema, widget.NewSeparator())
	return container.NewBorder(testa, nil, nil, nil, container.NewVScroll(container.NewVBox(elenco, tutto)))
}
