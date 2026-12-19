// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// L'aggancio della difesa agli scan.

package blue

import "github.com/guidocauli/morrigan/internal/audit"

// Install aggancia linee di base, indicatori e avvisi agli scan (una volta,
// all'avvio, dopo gli incarichi).
func Install() {
	audit.Analizzatori = append(audit.Analizzatori, analizzaBase, analizzaIOC)
	audit.DopoScan = append(audit.DopoScan, avvisaScan)
}
