// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// «Esporta…»: l'elenco di uno scan (dispositivi della rete, host dello scan
// delle porte). Un menu sceglie il formato: testo, Markdown, CSV, TSV,
// JSON, HTML, oppure le connessioni per Remmina (i profili in una cartella,
// proposta quella di Remmina), Monarch/Core:WM (voci di hosts.toml) e
// RexDesk (.rexdesk.json da importare).

package main

import (
	"os"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
)

// bottoneEsporta: il pulsante per l'ultimo scan di quel tipo
func bottoneEsporta(kind, prefisso string) *widget.Button {
	b := widget.NewButtonWithIcon(T("mr_esporta_elenco"), theme.DocumentSaveIcon(), nil)
	b.Importance = widget.LowImportance
	b.OnTapped = func() {
		s := st.Risultati[kind]
		if s == nil {
			return
		}
		var voci []*fyne.MenuItem
		for i, f := range audit.FormatiEsportazione {
			f := f
			// i formati delle connessioni dopo un separatore
			if f == "remmina" && i > 0 {
				voci = append(voci, fyne.NewMenuItemSeparator())
			}
			voci = append(voci, fyne.NewMenuItem(T("mr_esp_fmt_"+f), func() { esportaScan(s, prefisso, f) }))
		}
		m := widget.NewPopUpMenu(fyne.NewMenu("", voci...), st.win.Canvas())
		pos := fyne.CurrentApp().Driver().AbsolutePositionForObject(b)
		m.ShowAtPosition(pos.Add(fyne.NewPos(0, b.Size().Height)))
	}
	return b
}

func esportaScan(s *audit.Scan, prefisso, formato string) {
	if formato == "remmina" {
		esportaRemmina(s)
		return
	}
	est := audit.EstensioneFormato(formato)
	nome := prefisso + "-" + s.Started.Format("20060102-1504") + est
	filtri := []filtroFile{{T("mr_esp_fmt_" + formato), []string{est}}}
	salvaFile(T("mr_esporta_elenco"), nome, filtri, func(p string) {
		if !strings.HasSuffix(strings.ToLower(p), est) && audit.FormatoDa(p) != formato {
			p += est
		}
		b, err := audit.Esporta(s, formato)
		if err == nil {
			err = os.WriteFile(p, b, 0o600)
		}
		if err != nil {
			st.mostraErrore(err)
		}
	})
}

// esportaRemmina: i profili in una cartella (proposta quella di Remmina,
// dove compaiono subito; RexDesk sa importare anche la cartella).
func esportaRemmina(s *audit.Scan) {
	if len(audit.FileRemmina(s)) == 0 {
		dialog.ShowInformation(T("mr_esporta_elenco"), T("mr_esp_remmina_nessuno"), st.win)
		return
	}
	da := audit.CartellaRemmina()
	if da == "" {
		da, _ = os.UserHomeDir()
	}
	scegliCartella(T("mr_esp_remmina_cartella"), da, func(dir string) {
		n, err := audit.ScriviRemmina(s, dir)
		if err != nil {
			st.mostraErrore(err)
			return
		}
		dialog.ShowInformation(T("mr_esporta_elenco"), T("mr_esp_remmina_scritti", n, filepath.Clean(dir)), st.win)
	})
}
