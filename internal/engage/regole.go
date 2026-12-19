// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Le regole di ingaggio applicate agli scan: finestra di giorni e ore,
// profili del port scan ammessi, privilegi, moduli attivi della superficie
// esterna, ritmo di nmap. Un incarico sospeso ferma ogni scan.

package engage

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
)

// ore: "09:00-18:00" in minuti dalla mezzanotte
func leggiOre(s string) (da, a int, err error) {
	p := strings.SplitN(strings.TrimSpace(s), "-", 2)
	if len(p) != 2 {
		return 0, 0, i18n.Errorf("invalid hours: %s (HH:MM-HH:MM)", s)
	}
	m := func(x string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(x))
		if err != nil {
			return 0, i18n.Errorf("invalid hours: %s (HH:MM-HH:MM)", s)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	if da, err = m(p[0]); err != nil {
		return
	}
	if a, err = m(p[1]); err != nil {
		return
	}
	if da == a {
		return 0, 0, i18n.Errorf("invalid hours: %s (HH:MM-HH:MM)", s)
	}
	return da, a, nil
}

func validaRegole(e *Engagement) error {
	if e.Hours != "" {
		if _, _, err := leggiOre(e.Hours); err != nil {
			return err
		}
	}
	visti := map[int]bool{}
	var giorni []int
	for _, d := range e.Days {
		if d < 1 || d > 7 {
			return i18n.Errorf("invalid day: %d (1 Monday … 7 Sunday)", d)
		}
		if !visti[d] {
			visti[d] = true
			giorni = append(giorni, d)
		}
	}
	sort.Ints(giorni)
	if len(giorni) == 7 {
		giorni = nil
	}
	e.Days = giorni
	for _, p := range e.Profiles {
		ok := false
		for _, x := range audit.Profiles {
			ok = ok || x == p
		}
		if !ok {
			return i18n.Errorf("unknown profile: %s (discovery, quick, full, footprint, vuln)", p)
		}
	}
	if e.MaxRate < 0 {
		e.MaxRate = 0
	}
	if e.Timing != "" && e.Timing != "2" && e.Timing != "3" && e.Timing != "4" {
		return i18n.Errorf("invalid timing: %s (2, 3 or 4)", e.Timing)
	}
	return nil
}

// InWindow: l'ora t è nella finestra di giorni e ore delle regole.
func (e *Engagement) InWindow(t time.Time) error {
	g := int(t.Weekday())
	if g == 0 {
		g = 7
	}
	if len(e.Days) > 0 {
		ok := false
		for _, d := range e.Days {
			ok = ok || d == g
		}
		if !ok {
			return i18n.Errorf("outside the days allowed by the rules of engagement (%s)", e.WindowText())
		}
	}
	if e.Hours != "" {
		da, a, err := leggiOre(e.Hours)
		if err != nil {
			return err
		}
		m := t.Hour()*60 + t.Minute()
		dentro := m >= da && m < a
		if a < da { // a cavallo della mezzanotte
			dentro = m >= da || m < a
		}
		if !dentro {
			return i18n.Errorf("outside the hours allowed by the rules of engagement (%s)", e.WindowText())
		}
	}
	return nil
}

// WindowText: la finestra in parole ("lun-ven 09:00-18:00").
func (e *Engagement) WindowText() string {
	var p []string
	if len(e.Days) > 0 {
		var n []string
		for _, d := range e.Days {
			n = append(n, i18n.T("ui.eng_giorno_"+strconv.Itoa(d)))
		}
		p = append(p, strings.Join(n, " "))
	}
	if e.Hours != "" {
		p = append(p, e.Hours)
	}
	if len(p) == 0 {
		return i18n.T("ui.eng_sempre")
	}
	return strings.Join(p, " ")
}

// Ammesso: le regole permettono lo scan (tipo, profilo, privilegi, moduli
// attivi)?
func (e *Engagement) Ammesso(s *audit.Scan, o audit.Options) error {
	if e.NoPrivileged && o.Privileged && (s.Kind == audit.KindARP || s.Kind == audit.KindPorts || s.Kind == audit.KindLocal) {
		return i18n.Errorf("the rules of engagement do not allow scans with privileges")
	}
	if s.Kind == audit.KindPorts && len(e.Profiles) > 0 {
		p := s.Profile
		if p == "" {
			p = audit.ProfileQuick
		}
		ok := false
		for _, x := range e.Profiles {
			ok = ok || x == p
		}
		if !ok {
			return i18n.Errorf("the rules of engagement do not allow the %s profile (allowed: %s)", p, strings.Join(e.Profiles, ", "))
		}
	}
	if s.Kind == audit.KindExternal && e.NoActiveOSINT && o.Active {
		return i18n.Errorf("the rules of engagement do not allow active modules on the external surface")
	}
	return nil
}

// RulesText: le regole applicate in una riga per il registro e i report.
func (e *Engagement) RulesText() string {
	p := []string{i18n.T("ui.eng_finestra") + ": " + e.WindowText()}
	if len(e.Profiles) > 0 {
		p = append(p, i18n.T("ui.eng_profili")+": "+strings.Join(e.Profiles, ", "))
	}
	if e.NoPrivileged {
		p = append(p, i18n.T("ui.eng_no_privilegi"))
	}
	if e.NoActiveOSINT {
		p = append(p, i18n.T("ui.eng_no_osint_attivo"))
	}
	if e.MaxRate > 0 {
		p = append(p, fmt.Sprintf("%s: %d/s", i18n.T("ui.eng_max_rate"), e.MaxRate))
	}
	if e.Timing != "" {
		p = append(p, "nmap -T"+e.Timing)
	}
	return strings.Join(p, " · ")
}

// Pause sospende un incarico (ogni scan viene fermato) e Resume lo riprende.
func Pause(id string) error  { return cambiaStato(id, Paused) }
func Resume(id string) error { return cambiaStato(id, Open) }

func cambiaStato(id, stato string) error {
	e, err := Load(id)
	if err != nil {
		return err
	}
	if e.Status == Closed {
		return i18n.Errorf("the engagement %s is closed", id)
	}
	if e.Status == stato {
		return nil
	}
	e.Status = stato
	return Save(e)
}
