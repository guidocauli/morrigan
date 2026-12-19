// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Scan programmati: li avvia "morrigan run-scheduled" ogni pochi minuti,
// dal timer del sistema. Girano senza privilegi (nessuno è lì a dare la
// password) e, se qualcosa cambia rispetto allo scan precedente, mandano
// una notifica.

package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Schedule è uno scan programmato.
type Schedule struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Target  string    `json:"target"`
	Profile string    `json:"profile,omitempty"`
	Ports   string    `json:"ports,omitempty"`
	Every   int       `json:"every"` // minuti
	Enabled bool      `json:"enabled"`
	Notify  bool      `json:"notify"`
	Last    time.Time `json:"last,omitempty"`
	LastID  string    `json:"last_id,omitempty"`
	LastErr string    `json:"last_error,omitempty"`
}

// Intervalli ammessi, in minuti.
var Intervals = []int{15, 60, 360, 1440, 10080}

func schedulesPath(dir string) string { return filepath.Join(configDir(dir), "schedules.json") }

// Schedules legge gli scan programmati.
func Schedules(dir string) []Schedule {
	var l []Schedule
	b, err := os.ReadFile(schedulesPath(dir))
	if err == nil {
		_ = json.Unmarshal(b, &l)
	}
	if l == nil {
		l = []Schedule{}
	}
	return l
}

func saveSchedules(dir string, l []Schedule) error {
	if err := os.MkdirAll(configDir(dir), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(l, "", " ")
	tmp := schedulesPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, schedulesPath(dir))
}

// ValidateSchedule controlla uno scan programmato.
func ValidateSchedule(s *Schedule) error {
	switch s.Kind {
	case KindARP:
		if _, ok := networkFor(s.Target); !ok {
			return i18n.Errorf("network %s not found on this machine", s.Target)
		}
	case KindPorts:
		if _, err := SplitTargets(s.Target); err != nil {
			return err
		}
		if s.Profile == "" {
			s.Profile = ProfileQuick
		}
		if _, err := NmapArgs(s.Profile, s.Ports, false, nil); err != nil {
			return err
		}
	case KindLocal:
		s.Target = ""
	default:
		return i18n.Errorf("unknown scan type: %s (arp, ports, local, external, access)", s.Kind)
	}
	ok := false
	for _, v := range Intervals {
		ok = ok || v == s.Every
	}
	if !ok {
		return i18n.Errorf("invalid interval: %d minutes (15, 60, 360, 1440, 10080)", s.Every)
	}
	return nil
}

// SetSchedule aggiunge (ID vuoto) o cambia uno scan programmato.
func SetSchedule(dir string, s Schedule) (Schedule, error) {
	if err := ValidateSchedule(&s); err != nil {
		return s, err
	}
	l := Schedules(dir)
	if s.ID == "" {
		s.ID = strconv.FormatInt(time.Now().UnixNano(), 36)
		l = append(l, s)
	} else {
		trovato := false
		for i := range l {
			if l[i].ID == s.ID {
				// l'ultimo giro resta
				s.Last, s.LastID, s.LastErr = l[i].Last, l[i].LastID, l[i].LastErr
				l[i] = s
				trovato = true
			}
		}
		if !trovato {
			return s, i18n.Errorf("scheduled scan %s not found", s.ID)
		}
	}
	return s, saveSchedules(dir, l)
}

// DeleteSchedule toglie uno scan programmato.
func DeleteSchedule(dir, id string) error {
	l := Schedules(dir)
	out := l[:0]
	for _, s := range l {
		if s.ID != id {
			out = append(out, s)
		}
	}
	if len(out) == len(l) {
		return i18n.Errorf("scheduled scan %s not found", id)
	}
	return saveSchedules(dir, out)
}

// Due dice se uno scan programmato va eseguito adesso.
func (s Schedule) Due(now time.Time) bool {
	return s.Enabled && (s.Last.IsZero() || now.Sub(s.Last) >= time.Duration(s.Every)*time.Minute)
}

// RunScheduled esegue gli scan programmati scaduti (o solo id, subito).
// Un solo giro alla volta (lucchetto sul file).
func RunScheduled(ctx context.Context, dir, only string) (int, error) {
	if err := os.MkdirAll(DataDir(), 0o700); err != nil {
		return 0, err
	}
	lock, err := os.OpenFile(filepath.Join(DataDir(), "scheduled.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	if !blocca(lock) {
		return 0, nil // un altro giro è già in corso
	}
	defer sblocca(lock)

	n := 0
	for _, s := range Schedules(dir) {
		if only != "" && s.ID != only {
			continue
		}
		if only == "" && !s.Due(time.Now()) {
			continue
		}
		scan, err := Run(ctx, Options{Kind: s.Kind, Target: s.Target, Profile: s.Profile, Ports: s.Ports, Scheduled: true, Dir: dir})
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		n++
		// si rilegge: nel frattempo l'elenco può essere cambiato
		l := Schedules(dir)
		for i := range l {
			if l[i].ID == s.ID {
				l[i].Last = time.Now()
				l[i].LastErr = ""
				if scan != nil {
					l[i].LastID = scan.ID
				}
				if err != nil {
					l[i].LastErr = err.Error()
				}
			}
		}
		_ = saveSchedules(dir, l)
		if err == nil && s.Notify && scan != nil {
			NotifyChanges(scan)
		}
	}
	return n, nil
}

// NotifyChanges: una notifica con i cambiamenti che contano (dispositivi
// sconosciuti comparsi, porte aperte, problemi nuovi, nomi e domini simili
// nuovi, violazioni nuove).
func NotifyChanges(s *Scan) {
	righe, critica := ChangeLines(s)
	if len(righe) == 0 {
		return
	}
	if len(righe) > 6 {
		righe = append(righe[:6], i18n.T("ui.mr_notif_altri", len(righe)-6))
	}
	titolo := i18n.T("ui.mr_notif_titolo", KindName(s.Kind), s.Target)
	notifica(titolo, strings.Join(righe, "\n"), critica)
}

// ChangeLines: i cambiamenti che contano, una riga ciascuno, e se ce n'è
// uno critico (dispositivi sconosciuti comparsi compresi).
func ChangeLines(s *Scan) (righe []string, critica bool) {
	c := s.Changes
	if c.Empty() {
		return nil, false
	}
	for _, d := range c.NewDevices {
		if d.Known {
			continue
		}
		v := d.Vendor
		if v == "" {
			v = "?"
		}
		righe = append(righe, i18n.T("ui.mr_notif_device", d.IP, d.MAC, v))
	}
	for _, p := range c.OpenedPorts {
		righe = append(righe, i18n.T("ui.mr_notif_port", p.Host, fmt.Sprintf("%d/%s", p.Port, p.Proto), p.Service))
	}
	for _, h := range c.NewHosts {
		righe = append(righe, i18n.T("ui.mr_notif_host", h))
	}
	for _, f := range c.NewFindings {
		if f.Severity == Critical || f.Severity == Warning {
			critica = critica || f.Severity == Critical
			righe = append(righe, FindingText(f))
		}
	}
	// CVE nuovi critici o alti sui servizi, note nuove dell'analisi delle porte
	for _, x := range c.NewCVEs {
		if x.Severity == "critical" || x.Severity == "high" {
			critica = critica || x.Severity == "critical"
			if x.Package != "" {
				righe = append(righe, i18n.T("ui.mr_notif_cve", x.ID, fmt.Sprintf("%.1f", x.Score), x.Package, x.Version))
			} else {
				righe = append(righe, i18n.T("ui.mr_notif_cve", x.ID, fmt.Sprintf("%.1f", x.Score), x.Host, fmt.Sprintf("%d/%s", x.Port, x.Proto)))
			}
		}
	}
	for _, n := range c.NewNames {
		righe = append(righe, i18n.T("ui.mr_notif_name", n))
	}
	for _, d := range c.NewLookalikes {
		righe = append(righe, i18n.T("ui.mr_notif_lookalike", d))
	}
	for _, b := range c.NewBreaches {
		critica = true
		righe = append(righe, i18n.T("ui.mr_notif_breach", b))
	}
	for _, n := range c.NewNotes {
		critica = critica || n.Note.Severity == Critical
		righe = append(righe, n.Host+" · "+FindingText(n.Note))
	}
	for _, d := range c.NewDevices {
		critica = critica || !d.Known
	}
	return righe, critica
}

// KindName: il nome del tipo di scan nella lingua attiva.
func KindName(k string) string { return i18n.T("ui.mr_tipo_" + k) }

// FindingText: il testo di un risultato dell'audit nella lingua attiva.
func FindingText(f Finding) string {
	args := make([]any, len(f.Args))
	for i, a := range f.Args {
		args[i] = a
	}
	t := i18n.T("ui.mr_f_" + f.Check)
	// i segnaposto in più restano vuoti, quelli in meno si ignorano
	n := strings.Count(t, "%s") + strings.Count(t, "%d")
	for len(args) < n {
		args = append(args, "")
	}
	return fmt.Sprintf(t, args[:n]...)
}
