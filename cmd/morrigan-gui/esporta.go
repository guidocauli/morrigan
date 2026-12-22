// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// «Esporta…»: l'elenco di uno scan (dispositivi della rete, host dello scan
// delle porte) in .txt, .md, .csv, .tsv, .json o .html; il formato si
// sceglie con l'estensione del file (senza estensione: .txt).

package main

import (
	"os"
	"strings"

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
		esportaScan(s, prefisso)
	}
	return b
}

func esportaScan(s *audit.Scan, prefisso string) {
	var filtri []filtroFile
	for _, f := range audit.FormatiEsportazione {
		filtri = append(filtri, filtroFile{T("mr_esp_fmt_" + f), []string{"." + f}})
	}
	nome := prefisso + "-" + s.Started.Format("20060102-1504") + ".csv"
	salvaFile(T("mr_esporta_elenco"), nome, filtri, func(p string) {
		f := audit.FormatoDa(p)
		if f == "" {
			f = "txt"
			if !strings.HasSuffix(strings.ToLower(p), ".txt") {
				p += ".txt"
			}
		}
		b, err := audit.Esporta(s, f)
		if err == nil {
			err = os.WriteFile(p, b, 0o600)
		}
		if err != nil {
			st.mostraErrore(err)
		}
	})
}
