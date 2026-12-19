// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// I rilievi di un incarico e il loro ciclo di vita:
//
//	new → confirmed → remediation → resolved → verified
//	                              ↘ accepted (rischio accettato)
//	        ↘ false_positive
//	resolved/verified → reopened (se uno scan lo ritrova)
//
// Gli scan fatti con l'incarico attivo portano i loro rilievi: la chiave
// di correlazione (tipo, risorsa, controllo) fa sì che lo stesso problema
// visto in più scan resti un solo rilievo, con le prove di ciascuno. Uno
// scan che copre la risorsa e non lo trova più lo segna assente; se era
// risolto, diventa verificato.

package engage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
)

// Stati dei rilievi.
const (
	StNew           = "new"
	StConfirmed     = "confirmed"
	StRemediation   = "remediation"
	StResolved      = "resolved"
	StVerified      = "verified"
	StAccepted      = "accepted"
	StFalsePositive = "false_positive"
	StReopened      = "reopened"
)

// Statuses: gli stati, nell'ordine del ciclo di vita.
var Statuses = []string{StNew, StReopened, StConfirmed, StRemediation, StResolved, StVerified, StAccepted, StFalsePositive}

// Gravità dei rilievi.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
)

// Severities: dalla più grave.
var Severities = []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}

// SeverityRank: 0 la più grave.
func SeverityRank(s string) int {
	for i, x := range Severities {
		if x == s {
			return i
		}
	}
	return len(Severities)
}

// Open: lo stato chiede ancora lavoro.
func OpenStatus(s string) bool {
	return s == StNew || s == StReopened || s == StConfirmed || s == StRemediation
}

// Evidence: una prova del rilievo (uno scan o un testo dell'operatore).
type Evidence struct {
	Time time.Time `json:"time"`
	Scan string    `json:"scan,omitempty"`
	Text string    `json:"text,omitempty"`
	// File: un file allegato (percorso nella cartella dell'incarico) con la
	// sua impronta, registrata anche nel registro delle azioni
	File   string `json:"file,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

// Change: un cambio di stato o una nota.
type Change struct {
	Time     time.Time `json:"time"`
	Operator string    `json:"operator"`
	From     string    `json:"from,omitempty"`
	To       string    `json:"to,omitempty"`
	Note     string    `json:"note,omitempty"`
}

// Finding è un rilievo dell'incarico.
type Finding struct {
	ID       string `json:"id"` // F-0001
	Key      string `json:"key,omitempty"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	// Asset: la risorsa (indirizzo, indirizzo:porta/proto, macchina, nome)
	Asset string `json:"asset,omitempty"`
	// Source: il tipo di scan, o "manual"
	Source string  `json:"source"`
	Check  string  `json:"check,omitempty"`
	CVE    string  `json:"cve,omitempty"`
	Score  float64 `json:"score,omitempty"`

	Description    string    `json:"description,omitempty"`
	Recommendation string    `json:"recommendation,omitempty"`
	Owner          string    `json:"owner,omitempty"`
	Due            time.Time `json:"due,omitzero"`

	// Coverage: cosa deve coprire uno scan per dire se il rilievo c'è ancora
	Coverage string `json:"coverage,omitempty"`
	// Absent: l'ultimo scan che copre la risorsa non l'ha trovato
	Absent bool `json:"absent,omitempty"`

	FirstSeen time.Time  `json:"first_seen,omitzero"`
	LastSeen  time.Time  `json:"last_seen,omitzero"`
	Evidence  []Evidence `json:"evidence,omitempty"`
	History   []Change   `json:"history,omitempty"`
	Created   time.Time  `json:"created"`
	Updated   time.Time  `json:"updated"`
}

// MaxEvidence: prove tenute per rilievo (le più recenti).
const MaxEvidence = 20

func findingsPath(id string) string { return filepath.Join(dir(id), "findings.json") }

func leggiRilievi(id string) ([]*Finding, error) {
	b, err := os.ReadFile(findingsPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l []*Finding
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	return l, nil
}

// Findings elenca i rilievi: aperti prima, poi per gravità e numero.
func Findings(id string) ([]*Finding, error) {
	if _, err := Load(id); err != nil {
		return nil, err
	}
	l, err := leggiRilievi(id)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(l, func(i, j int) bool {
		a, b := l[i], l[j]
		if OpenStatus(a.Status) != OpenStatus(b.Status) {
			return OpenStatus(a.Status)
		}
		if SeverityRank(a.Severity) != SeverityRank(b.Severity) {
			return SeverityRank(a.Severity) < SeverityRank(b.Severity)
		}
		return a.ID < b.ID
	})
	return l, nil
}

// prossimo numero libero
func prossimoID(l []*Finding) string {
	n := 0
	for _, f := range l {
		if v, err := strconv.Atoi(strings.TrimPrefix(f.ID, "F-")); err == nil && v > n {
			n = v
		}
	}
	return fmt.Sprintf("F-%04d", n+1)
}

func valido(lista []string, v string) bool {
	for _, x := range lista {
		if x == v {
			return true
		}
	}
	return false
}

// modifica i rilievi sotto il lucchetto e li riscrive
func modifica(id string, f func(l []*Finding) ([]*Finding, error)) error {
	if _, err := Load(id); err != nil {
		return err
	}
	return conLucchetto(id, func() error {
		l, err := leggiRilievi(id)
		if err != nil {
			return err
		}
		if l, err = f(l); err != nil {
			return err
		}
		if l == nil {
			l = []*Finding{}
		}
		return scriviJSON(findingsPath(id), l)
	})
}

// AddFinding aggiunge un rilievo scritto dall'operatore.
func AddFinding(id string, f Finding) (*Finding, error) {
	f.Title = strings.TrimSpace(f.Title)
	if f.Title == "" {
		return nil, i18n.Errorf("the finding needs a title")
	}
	if f.Severity == "" {
		f.Severity = SevMedium
	}
	if !valido(Severities, f.Severity) {
		return nil, i18n.Errorf("unknown severity: %s (critical, high, medium, low, info)", f.Severity)
	}
	if f.Status == "" {
		f.Status = StNew
	}
	if !valido(Statuses, f.Status) {
		return nil, i18n.Errorf("unknown status: %s", f.Status)
	}
	if f.Source == "" {
		f.Source = "manual"
	}
	var nuovo *Finding
	err := modifica(id, func(l []*Finding) ([]*Finding, error) {
		ora := time.Now()
		f.ID = prossimoID(l)
		f.Key = ""
		f.Created, f.Updated = ora, ora
		f.History = []Change{{Time: ora, Operator: Operatore(), To: f.Status}}
		nuovo = &f
		if err := registra(id, Action{Action: ActFinding, Finding: f.ID, Detail: f.Title,
			Data: map[string]string{"status": f.Status, "severity": f.Severity, "asset": f.Asset}}); err != nil {
			return nil, err
		}
		return append(l, nuovo), nil
	})
	if err != nil {
		return nil, err
	}
	return nuovo, nil
}

// Cambi a un rilievo; i campi nil restano come sono.
type Cambi struct {
	Status, Severity, Title, Asset, Description, Recommendation, Owner *string
	Due                                                                *time.Time
	Note                                                               string
	Evidence                                                           string
}

// UpdateFinding cambia un rilievo e registra il cambio.
func UpdateFinding(id, fid string, c Cambi) (*Finding, error) {
	var out *Finding
	err := modifica(id, func(l []*Finding) ([]*Finding, error) {
		var f *Finding
		for _, x := range l {
			if x.ID == fid {
				f = x
			}
		}
		if f == nil {
			return nil, i18n.Errorf("no finding %s", fid)
		}
		ora := time.Now()
		data := map[string]string{}
		ch := Change{Time: ora, Operator: Operatore(), Note: strings.TrimSpace(c.Note)}
		if c.Status != nil && *c.Status != f.Status {
			if !valido(Statuses, *c.Status) {
				return nil, i18n.Errorf("unknown status: %s", *c.Status)
			}
			ch.From, ch.To = f.Status, *c.Status
			data["from"], data["status"] = f.Status, *c.Status
			f.Status = *c.Status
		}
		if c.Severity != nil && *c.Severity != f.Severity {
			if !valido(Severities, *c.Severity) {
				return nil, i18n.Errorf("unknown severity: %s (critical, high, medium, low, info)", *c.Severity)
			}
			data["severity"] = *c.Severity
			f.Severity = *c.Severity
		}
		campo := func(dst *string, v *string, nome string) {
			if v != nil && strings.TrimSpace(*v) != *dst {
				*dst = strings.TrimSpace(*v)
				data[nome] = "changed"
			}
		}
		if c.Title != nil && strings.TrimSpace(*c.Title) == "" {
			return nil, i18n.Errorf("the finding needs a title")
		}
		campo(&f.Title, c.Title, "title")
		campo(&f.Asset, c.Asset, "asset")
		campo(&f.Description, c.Description, "description")
		campo(&f.Recommendation, c.Recommendation, "recommendation")
		campo(&f.Owner, c.Owner, "owner")
		if c.Due != nil && !c.Due.Equal(f.Due) {
			f.Due = *c.Due
			data["due"] = f.Due.Format("2006-01-02")
		}
		if e := strings.TrimSpace(c.Evidence); e != "" {
			f.Evidence = append(f.Evidence, Evidence{Time: ora, Text: e})
			data["evidence"] = "added"
		}
		if len(data) == 0 && ch.Note == "" {
			out = f
			return l, nil
		}
		if ch.To != "" || ch.Note != "" {
			f.History = append(f.History, ch)
		}
		f.Updated = ora
		out = f
		return l, registra(id, Action{Action: ActFinding, Finding: f.ID, Detail: ch.Note, Data: data})
	})
	return out, err
}

// --- dagli scan ---------------------------------------------------------------------

// visto: un rilievo trovato in uno scan
type visto struct {
	Finding
	prova string
}

func gravitaAudit(s string) string {
	switch s {
	case audit.Critical:
		return SevCritical
	case audit.Warning:
		return SevMedium
	}
	return ""
}

func gravitaCVE(s string) string {
	if valido(Severities, s) {
		return s
	}
	return SevMedium
}

// Estrai i rilievi di uno scan e le coperture (le risorse che ha guardato).
func Estrai(s *audit.Scan) (out []visto, coperture map[string]bool) {
	coperture = map[string]bool{}
	serie := "serie|" + s.Kind + "|" + s.Target
	if s.Error != "" {
		// uno scan fallito non dice che un rilievo è sparito
		coperture = map[string]bool{}
	} else {
		coperture[serie] = true
	}
	agg := func(v visto) { out = append(out, v) }
	// le porte chieste esplicitamente (nil: quelle del profilo)
	var spec map[string]bool
	if s.Kind == audit.KindPorts && strings.TrimSpace(s.Ports) != "" {
		spec = PorteChieste(s.Ports)
	}
	for _, f := range s.Findings {
		g := gravitaAudit(f.Severity)
		if g == "" {
			continue
		}
		asset := s.Target
		// superficie esterna, linea di base e indicatori: la risorsa è il
		// soggetto (fino al primo |)
		if f.Subject != "" && (s.Kind == audit.KindExternal || strings.HasPrefix(f.Check, "b_") || strings.HasPrefix(f.Check, "i_")) {
			asset, _, _ = strings.Cut(f.Subject, "|")
		}
		agg(visto{Finding: Finding{Key: s.Kind + "|" + s.Target + "|" + f.Check + "|" + f.Subject, Title: audit.FindingText(f),
			Severity: g, Asset: asset, Source: s.Kind, Check: f.Check, Coverage: serie}, prova: f.Subject})
	}
	for _, h := range s.Hosts {
		if h.Status != "up" {
			continue
		}
		cop := "host|" + h.Address
		if s.Error == "" {
			if spec == nil {
				// porte scelte dal profilo: lo scan copre l'host intero
				coperture[cop] = true
			} else {
				// porte scelte a mano: solo quelle (e non le note dell'host)
				for k := range spec {
					coperture["port|"+h.Address+"|"+k] = true
				}
			}
		}
		for _, n := range h.Notes {
			if g := gravitaAudit(n.Severity); g != "" {
				agg(visto{Finding: Finding{Key: "host|" + h.Address + "|" + n.Check + "|" + n.Subject, Title: audit.FindingText(n),
					Severity: g, Asset: h.Address, Source: s.Kind, Check: n.Check, Coverage: cop}})
			}
		}
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			porta := fmt.Sprintf("%s:%d/%s", h.Address, p.Port, p.Proto)
			copPorta := fmt.Sprintf("port|%s|%d/%s", h.Address, p.Port, p.Proto)
			servizio := strings.TrimSpace(p.Product + " " + p.Version)
			for _, n := range p.Notes {
				if g := gravitaAudit(n.Severity); g != "" {
					agg(visto{Finding: Finding{Key: "port|" + porta + "|" + n.Check + "|" + n.Subject, Title: audit.FindingText(n),
						Severity: g, Asset: porta, Source: s.Kind, Check: n.Check, Coverage: copPorta}, prova: servizio})
				}
			}
			for _, c := range p.CVEs {
				if c.Fixed {
					continue
				}
				agg(visto{Finding: Finding{Key: "cve|" + porta + "|" + c.ID, Title: strings.TrimSpace(c.ID + " " + servizio),
					Severity: gravitaCVE(c.Severity), Asset: porta, Source: s.Kind, CVE: c.ID, Score: c.Score,
					Description: c.Summary, Coverage: copPorta}, prova: servizio})
			}
		}
	}
	for _, p := range s.Packages {
		for _, c := range p.CVEs {
			if c.Fixed {
				continue
			}
			agg(visto{Finding: Finding{Key: "cve|" + s.Target + "|" + p.Name + "|" + c.ID, Title: c.ID + " " + p.Name + " " + p.Version,
				Severity: gravitaCVE(c.Severity), Asset: s.Target, Source: s.Kind, CVE: c.ID, Score: c.Score,
				Description: c.Summary, Coverage: serie}, prova: p.Name + " " + p.Version})
		}
	}
	return out, coperture
}

// Esito dell'importazione di uno scan.
type Esito struct {
	Nuovi, Ritrovati, Riaperti, Assenti, Verificati int
}

// ImportScan porta nell'incarico i rilievi di uno scan.
func ImportScan(id string, s *audit.Scan) (Esito, error) {
	var es Esito
	trovati, coperture := Estrai(s)
	quando := s.Finished
	if quando.IsZero() {
		quando = time.Now()
	}
	err := modifica(id, func(l []*Finding) ([]*Finding, error) {
		perChiave := map[string]*Finding{}
		for _, f := range l {
			if f.Key != "" {
				perChiave[f.Key] = f
			}
		}
		visti := map[string]bool{}
		op := Operatore()
		for _, v := range trovati {
			if visti[v.Key] {
				continue
			}
			visti[v.Key] = true
			prova := Evidence{Time: quando, Scan: s.ID, Text: v.prova}
			f := perChiave[v.Key]
			if f == nil {
				n := v.Finding
				n.ID = prossimoID(l)
				n.Status = StNew
				n.FirstSeen, n.LastSeen = quando, quando
				n.Evidence = []Evidence{prova}
				n.Created, n.Updated = time.Now(), time.Now()
				n.History = []Change{{Time: time.Now(), Operator: op, To: StNew, Note: i18n.Sprintf("found by scan %s", s.ID)}}
				l = append(l, &n)
				perChiave[n.Key] = &n
				es.Nuovi++
				if err := registra(id, Action{Action: ActFinding, Finding: n.ID, Scan: s.ID, Detail: n.Title,
					Data: map[string]string{"status": StNew, "severity": n.Severity, "asset": n.Asset}}); err != nil {
					return nil, err
				}
				continue
			}
			es.Ritrovati++
			f.LastSeen, f.Absent, f.Updated = quando, false, time.Now()
			f.Evidence = append(f.Evidence, prova)
			if len(f.Evidence) > MaxEvidence {
				f.Evidence = f.Evidence[len(f.Evidence)-MaxEvidence:]
			}
			// la gravità dei CVE può cambiare (punteggio aggiornato)
			if v.CVE != "" && v.Severity != f.Severity {
				f.Severity, f.Score = v.Severity, v.Score
			}
			if f.Status == StResolved || f.Status == StVerified {
				f.History = append(f.History, Change{Time: time.Now(), Operator: op, From: f.Status, To: StReopened,
					Note: i18n.Sprintf("found again by scan %s", s.ID)})
				if err := registra(id, Action{Action: ActFinding, Finding: f.ID, Scan: s.ID,
					Data: map[string]string{"from": f.Status, "status": StReopened}}); err != nil {
					return nil, err
				}
				f.Status = StReopened
				es.Riaperti++
			}
		}
		// assenti: la risorsa è stata guardata e il rilievo non c'era
		for _, f := range l {
			if f.Key == "" || visti[f.Key] || !rilievoCoperto(coperture, f.Coverage) || (f.Absent && f.Status != StResolved) {
				continue
			}
			if !f.Absent {
				es.Assenti++
			}
			f.Absent, f.Updated = true, time.Now()
			if f.Status == StResolved {
				f.History = append(f.History, Change{Time: time.Now(), Operator: op, From: StResolved, To: StVerified,
					Note: i18n.Sprintf("not found by scan %s", s.ID)})
				f.Status = StVerified
				es.Verificati++
				if err := registra(id, Action{Action: ActFinding, Finding: f.ID, Scan: s.ID,
					Data: map[string]string{"from": StResolved, "status": StVerified}}); err != nil {
					return nil, err
				}
			}
		}
		return l, nil
	})
	return es, err
}

// coperto: lo scan ha guardato dove sta il rilievo (una porta è coperta
// anche dallo scan dell'host intero)
func rilievoCoperto(c map[string]bool, cov string) bool {
	if c[cov] {
		return true
	}
	if strings.HasPrefix(cov, "port|") {
		p := strings.Split(cov, "|")
		return len(p) == 3 && c["host|"+p[1]]
	}
	return false
}

// PorteChieste: le porte di una specifica di nmap (22,80,1000-1010,T:443,
// U:53) come "porta/protocollo"; al più 65535 per protocollo.
func PorteChieste(spec string) map[string]bool {
	out := map[string]bool{}
	proto := "tcp"
	for _, x := range strings.Split(strings.ReplaceAll(spec, " ", ""), ",") {
		switch {
		case strings.HasPrefix(x, "T:"):
			proto, x = "tcp", x[2:]
		case strings.HasPrefix(x, "U:"):
			proto, x = "udp", x[2:]
		case strings.HasPrefix(x, "S:"):
			proto, x = "sctp", x[2:]
		}
		if x == "" {
			continue
		}
		da, a := x, x
		if i := strings.IndexByte(x, '-'); i >= 0 {
			da, a = x[:i], x[i+1:]
			if da == "" {
				da = "1"
			}
			if a == "" {
				a = "65535"
			}
		}
		d, e1 := strconv.Atoi(da)
		f, e2 := strconv.Atoi(a)
		if e1 != nil || e2 != nil || d < 0 || f > 65535 || d > f {
			continue
		}
		for n := d; n <= f; n++ {
			out[fmt.Sprintf("%d/%s", n, proto)] = true
		}
	}
	return out
}
