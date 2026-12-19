// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// L'aggancio agli scan: con un incarico attivo ogni scan viene controllato
// (periodo autorizzato, perimetro dei bersagli), registrato e i suoi
// rilievi entrano nell'incarico. Gli scan rifiutati restano nel registro.

package engage

import (
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

// Install aggancia gli incarichi agli scan (una volta, all'avvio).
func Install() {
	audit.ControllaIncarico = controlla
	audit.RegistraIncarico = registraScan
}

func controlla(kind string, targets []string) (string, error) {
	id := Active()
	if id == "" {
		return "", nil
	}
	e, err := Load(id)
	if err != nil {
		return "", err
	}
	rifiuta := func(target string, err error) (string, error) {
		_ = Record(id, Action{Action: ActRefused, Kind: kind, Target: target, Detail: err.Error()})
		return "", err
	}
	if err := e.InPeriod(time.Now()); err != nil {
		return rifiuta(strings.Join(targets, " "), err)
	}
	for _, t := range targets {
		if t == "" {
			continue
		}
		if err := e.InScope(t); err != nil {
			return rifiuta(t, err)
		}
	}
	return id, nil
}

func registraScan(s *audit.Scan) error {
	e, err := Load(s.Engagement)
	if err != nil || e.Status != Open {
		// incarico tolto o chiuso dopo lo scan: lo scan resta nello storico
		return nil
	}
	sum := s.Summarize()
	dati := map[string]string{"profile": s.Profile, "privileged": boolTesto(s.Privileged)}
	if s.Scheduled {
		dati["scheduled"] = "true"
	}
	if s.Error != "" {
		dati["error"] = s.Error
	}
	dati["hosts"], dati["open_ports"] = itoa(sum.Hosts), itoa(sum.OpenPorts)
	if err := Record(e.ID, Action{Action: ActScan, Kind: s.Kind, Target: s.Target, Scan: s.ID, Data: dati}); err != nil {
		return err
	}
	// i rilievi dopo lo scan: nel registro seguono la sua riga
	_, err = ImportScan(e.ID, s)
	return err
}

func boolTesto(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func itoa(n int) string { return strconv.Itoa(n) }
