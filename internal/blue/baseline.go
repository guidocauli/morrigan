// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Package blue: la difesa. Linee di base (lo stato approvato di una rete,
// di una macchina o della superficie esterna) e deviazioni, indicatori di
// compromissione (liste proprie e liste pubbliche) e avvisi per posta e
// webhook. Le analisi aggiungono rilievi agli scan prima che si salvino:
// li vedono le pagine, i confronti, le notifiche, gli incarichi e i report.
//
// Linea di base: una copia dello scan approvato per ogni serie (tipo,
// bersaglio, profilo, porte) in paths.DataDir()/baselines; l'elenco in
// paths.ConfigDir()/baselines.json. Ogni scan riuscito della serie viene
// confrontato con la sua linea di base; ciò che non c'era è una deviazione
// finché non si corregge o non si approva un nuovo stato.
package blue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// Baseline: la linea di base di una serie di scan.
type Baseline struct {
	Key      string    `json:"key"`
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Profile  string    `json:"profile,omitempty"`
	Ports    string    `json:"ports,omitempty"`
	Scan     string    `json:"scan"`
	ScanTime time.Time `json:"scan_time"`
	Set      time.Time `json:"set"`
	Operator string    `json:"operator"`
	Note     string    `json:"note,omitempty"`
}

// Serie: la chiave della serie di uno scan (come per il confronto).
func Serie(s *audit.Scan) string {
	return s.Kind + "|" + s.Target + "|" + s.Profile + "|" + s.Ports
}

func elencoPath() string { return filepath.Join(paths.ConfigDir(), "baselines.json") }

func copiaPath(key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(paths.DataDir(), "baselines", hex.EncodeToString(h[:8])+".json")
}

var muBase sync.Mutex

// Baselines elenca le linee di base.
func Baselines() []Baseline {
	b, err := os.ReadFile(elencoPath())
	if err != nil {
		return nil
	}
	var l []Baseline
	if json.Unmarshal(b, &l) != nil {
		return nil
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Key < l[j].Key })
	return l
}

func scriviElenco(l []Baseline) error {
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return err
	}
	return scriviJSON(elencoPath(), l)
}

func scriviJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// SetBaseline approva uno scan come linea di base della sua serie.
func SetBaseline(id, nota string) (*Baseline, error) {
	s, err := audit.Load(id)
	if err != nil {
		return nil, err
	}
	if s.Error != "" {
		return nil, i18n.Errorf("scan %s failed: it cannot be a baseline", id)
	}
	if s.Kind == audit.KindAccess {
		return nil, i18n.Errorf("access scans have no baseline: their rules learn from the previous scans")
	}
	// la copia non porta i rilievi della linea di base precedente
	c := *s
	var tenuti []audit.Finding
	for _, f := range c.Findings {
		if !strings.HasPrefix(f.Check, "b_") && !strings.HasPrefix(f.Check, "i_") {
			tenuti = append(tenuti, f)
		}
	}
	c.Findings = tenuti
	k := Serie(s)
	muBase.Lock()
	defer muBase.Unlock()
	if err := scriviJSON(copiaPath(k), &c); err != nil {
		return nil, err
	}
	b := Baseline{Key: k, Kind: s.Kind, Target: s.Target, Profile: s.Profile, Ports: s.Ports, Scan: s.ID,
		ScanTime: s.Started, Set: time.Now(), Operator: operatore(), Note: strings.TrimSpace(nota)}
	l := Baselines()
	trovata := false
	for i := range l {
		if l[i].Key == k {
			l[i], trovata = b, true
		}
	}
	if !trovata {
		l = append(l, b)
	}
	return &b, scriviElenco(l)
}

// RemoveBaseline toglie la linea di base (per chiave di serie o per id
// dello scan approvato).
func RemoveBaseline(chiave string) error {
	muBase.Lock()
	defer muBase.Unlock()
	l := Baselines()
	var out []Baseline
	tolta := false
	for _, b := range l {
		if b.Key == chiave || b.Scan == chiave {
			_ = os.Remove(copiaPath(b.Key))
			tolta = true
			continue
		}
		out = append(out, b)
	}
	if !tolta {
		return i18n.Errorf("no baseline %s", chiave)
	}
	return scriviElenco(out)
}

// BaselineOfSummary: la linea di base di una serie (senza la copia).
func BaselineOfSummary(kind, target, profile, ports string) (*Baseline, bool) {
	k := kind + "|" + target + "|" + profile + "|" + ports
	for _, b := range Baselines() {
		if b.Key == k {
			return &b, true
		}
	}
	return nil, false
}

// BaselineOf: la linea di base della serie dello scan e la sua copia.
func BaselineOf(s *audit.Scan) (*Baseline, *audit.Scan) {
	k := Serie(s)
	for _, b := range Baselines() {
		if b.Key != k {
			continue
		}
		raw, err := os.ReadFile(copiaPath(k))
		if err != nil {
			return &b, nil
		}
		var c audit.Scan
		if json.Unmarshal(raw, &c) != nil {
			return &b, nil
		}
		return &b, &c
	}
	return nil, nil
}

func operatore() string {
	n := ""
	if u, err := user.Current(); err == nil {
		n = u.Username
		if i := strings.LastIndexByte(n, '\\'); i >= 0 {
			n = n[i+1:]
		}
	}
	h, _ := os.Hostname()
	if h != "" {
		return n + "@" + h
	}
	return n
}

// --- deviazioni ------------------------------------------------------------------

// Drift: le deviazioni di cur dalla linea di base (stesso tipo).
func Drift(base, cur *audit.Scan) []audit.Finding {
	var out []audit.Finding
	add := func(check, sev, subject string, args ...string) {
		out = append(out, audit.Finding{Check: check, Severity: sev, Subject: subject, Args: args})
	}
	switch cur.Kind {
	case audit.KindARP:
		prima := map[string]audit.Device{}
		for _, d := range base.Devices {
			prima[strings.ToLower(d.MAC)] = d
		}
		for _, d := range cur.Devices {
			p, ok := prima[strings.ToLower(d.MAC)]
			v := d.Vendor
			if v == "" {
				v = "?"
			}
			switch {
			case !ok:
				add("b_new_device", audit.Warning, d.IP+"|"+strings.ToLower(d.MAC), d.IP, d.MAC, v)
			case p.IP != d.IP:
				add("b_device_ip", audit.Info, d.IP+"|"+strings.ToLower(d.MAC), d.MAC, p.IP, d.IP)
			}
		}
	case audit.KindPorts:
		host, porte := map[string]bool{}, map[string]audit.Port{}
		for _, h := range base.Hosts {
			if h.Status != "up" {
				continue
			}
			host[h.Address] = true
			for _, p := range h.Ports {
				if p.State == "open" {
					porte[fmt.Sprintf("%s:%d/%s", h.Address, p.Port, p.Proto)] = p
				}
			}
		}
		for _, h := range cur.Hosts {
			if h.Status != "up" {
				continue
			}
			if !host[h.Address] {
				add("b_new_host", audit.Warning, h.Address, h.Address)
			}
			for _, p := range h.Ports {
				if p.State != "open" {
					continue
				}
				k := fmt.Sprintf("%s:%d/%s", h.Address, p.Port, p.Proto)
				vecchia, ok := porte[k]
				servizio := strings.TrimSpace(p.Service + " " + p.Product + " " + p.Version)
				switch {
				case !ok:
					add("b_new_port", audit.Warning, k, h.Address, fmt.Sprintf("%d/%s", p.Port, p.Proto), servizio)
				case vecchia.Product != "" && (vecchia.Product != p.Product || vecchia.Service != p.Service):
					add("b_service_changed", audit.Warning, k, k,
						strings.TrimSpace(vecchia.Service+" "+vecchia.Product), strings.TrimSpace(p.Service+" "+p.Product))
				}
			}
		}
	case audit.KindLocal:
		ascolto := map[string]bool{}
		for _, x := range base.Sockets {
			ascolto[fmt.Sprintf("%s|%d|%s", x.Proto, x.Port, x.Process)] = true
		}
		for _, x := range cur.Sockets {
			if x.Exposure == "local" || ascolto[fmt.Sprintf("%s|%d|%s", x.Proto, x.Port, x.Process)] {
				continue
			}
			pr := x.Process
			if pr == "" {
				pr = "?"
			}
			add("b_new_socket", audit.Warning, fmt.Sprintf("%s|%s/%d|%s", cur.Target, x.Proto, x.Port, x.Process),
				x.Proto, fmt.Sprintf("%s:%d", x.Address, x.Port), pr)
		}
		suid := map[string]bool{}
		for _, p := range base.Suid {
			suid[p] = true
		}
		for _, p := range cur.Suid {
			if len(base.Suid) > 0 && !suid[p] {
				add("b_new_suid", audit.Critical, cur.Target+"|"+p, p)
			}
		}
	case audit.KindExternal:
		if base.External == nil || cur.External == nil {
			break
		}
		nomi := map[string]bool{}
		for _, n := range base.External.Names {
			nomi[n.Name] = true
		}
		for _, n := range cur.External.Names {
			if !nomi[n.Name] && !n.NXDomain {
				add("b_new_name", audit.Warning, n.Name, n.Name)
			}
		}
		esposte := map[string]bool{}
		for _, x := range base.External.Exposed {
			for _, p := range x.Ports {
				esposte[fmt.Sprintf("%s:%d", x.IP, p)] = true
			}
		}
		for _, x := range cur.External.Exposed {
			for _, p := range x.Ports {
				if k := fmt.Sprintf("%s:%d", x.IP, p); !esposte[k] {
					add("b_new_exposed", audit.Warning, k, x.IP, fmt.Sprint(p))
				}
			}
		}
	}
	return out
}

// analisi: le deviazioni dello scan, se la sua serie ha una linea di base
func analizzaBase(s *audit.Scan) {
	b, base := BaselineOf(s)
	if b == nil || base == nil || b.Scan == s.ID {
		return
	}
	s.Findings = append(s.Findings, Drift(base, s)...)
}

// DriftOf: le deviazioni di uno scan salvato dalla sua linea di base.
func DriftOf(id string) (*Baseline, []audit.Finding, error) {
	s, err := audit.Load(id)
	if err != nil {
		return nil, nil, err
	}
	b, base := BaselineOf(s)
	if b == nil {
		return nil, nil, i18n.Errorf("scan %s has no baseline", id)
	}
	if base == nil {
		return b, nil, errors.New(i18n.Msg("the copy of the baseline is missing: set it again"))
	}
	return b, Drift(base, s), nil
}
