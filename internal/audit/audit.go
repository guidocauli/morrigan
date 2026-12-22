// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Morrigan: l'auditor di sicurezza di Core:WM. Scoperta della LAN (ARP),
// port scan (nmap), audit di questa macchina, storico con il confronto fra
// uno scan e il precedente, report e scan programmati.
//
// Lo storico sta in paths.DataDir()/scans (un JSON per scan); dispositivi
// noti, scan programmati e chiavi in paths.ConfigDir().

package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/paths"
)

// Tipi di scan.
const (
	KindARP   = "arp"
	KindPorts = "ports"
	KindLocal = "local"
)

// Gravità dei risultati dell'audit locale.
const (
	Critical = "critical"
	Warning  = "warning"
	Info     = "info"
	OK       = "ok"
)

// Device è un dispositivo trovato sulla LAN.
type Device struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Vendor string `json:"vendor,omitempty"`
	// Name: dai dispositivi noti o dall'inventario host di Core:WM
	Name  string `json:"name,omitempty"`
	Known bool   `json:"known"`
	// Random: MAC amministrato localmente (spesso casuale: telefoni, portatili)
	Random bool `json:"random,omitempty"`
	// identificazione (identifica.go): nome annunciato dal dispositivo,
	// marca, modello, sistema, tipo (TipoRouter…), gruppo di lavoro NetBIOS,
	// servizi mDNS e da dove vengono le informazioni (mdns, upnp, ssdp,
	// netbios, dns, nmap, gateway, nome, oui)
	Hostname  string   `json:"hostname,omitempty"`
	Brand     string   `json:"brand,omitempty"`
	Model     string   `json:"model,omitempty"`
	OS        string   `json:"os,omitempty"`
	Type      string   `json:"type,omitempty"`
	Workgroup string   `json:"workgroup,omitempty"`
	Services  []string `json:"services,omitempty"`
	Via       []string `json:"via,omitempty"`
}

// Port è una porta di un host.
type Port struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	// Scripts: uscita degli script NSE (profili completo, footprint, vuln)
	Scripts map[string]string `json:"scripts,omitempty"`
	// Tunnel: "ssl" se il servizio parla dentro TLS
	Tunnel string `json:"tunnel,omitempty"`
	// CPE: identificativi del prodotto trovati da nmap (cpe:/a:openbsd:openssh:9.2p1)
	CPE []string `json:"cpe,omitempty"`
	// Notes: l'analisi della porta (servizi in chiaro, TLS e SSH deboli,
	// configurazioni rischiose, vulnerabilità segnalate dagli script)
	Notes []Finding `json:"notes,omitempty"`
	// CVEs: bollettini CVE del prodotto e della versione (NVD e OSV)
	CVEs []CVE `json:"cves,omitempty"`
}

// Host è un host trovato da nmap.
type Host struct {
	Address  string `json:"address"`
	Hostname string `json:"hostname,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	OS       string `json:"os,omitempty"`
	Status   string `json:"status"`
	Ports    []Port `json:"ports"`
	// Name: nome dell'host nell'inventario di Core:WM
	Name string `json:"name,omitempty"`
	// Scripts: script NSE dell'host (smb-os-discovery, smb2-security-mode…)
	Scripts map[string]string `json:"scripts,omitempty"`
	// Notes: l'analisi dell'host (dagli script dell'host)
	Notes []Finding `json:"notes,omitempty"`
	// dalla classe del sistema di nmap (-O): tipo (general purpose, router…),
	// produttore e famiglia; Type: il tipo di dispositivo (TipoRouter…)
	OSType   string `json:"os_type,omitempty"`
	OSVendor string `json:"os_vendor,omitempty"`
	OSFamily string `json:"os_family,omitempty"`
	Type     string `json:"type,omitempty"`
}

// Finding è un risultato dell'audit locale. Il testo si ricava dalla chiave
// ui.mr_f_<Check> con Args; Subject distingue più risultati dello stesso
// controllo (una porta, un file, un utente) ed è la chiave del confronto.
type Finding struct {
	Check    string   `json:"check"`
	Severity string   `json:"severity"`
	Subject  string   `json:"subject,omitempty"`
	Args     []string `json:"args,omitempty"`
}

// Socket è un socket in ascolto su questa macchina.
type Socket struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
	// Exposure: all (tutte le interfacce), local (solo loopback), address
	Exposure string `json:"exposure"`
}

// Changes: cosa è cambiato rispetto allo scan precedente con lo stesso
// tipo, bersaglio e profilo.
type Changes struct {
	Previous    string    `json:"previous"`
	NewDevices  []Device  `json:"new_devices,omitempty"`
	GoneDevices []Device  `json:"gone_devices,omitempty"`
	MovedIP     []Device  `json:"moved_ip,omitempty"` // stesso MAC, IP diverso
	NewHosts    []string  `json:"new_hosts,omitempty"`
	GoneHosts   []string  `json:"gone_hosts,omitempty"`
	OpenedPorts []PortRef `json:"opened_ports,omitempty"`
	ClosedPorts []PortRef `json:"closed_ports,omitempty"`
	NewFindings []Finding `json:"new_findings,omitempty"`
	Resolved    []Finding `json:"resolved,omitempty"`
	// NewCVEs: CVE aperti comparsi su una porta (nuovi bollettini o nuove
	// versioni); NewNotes: note nuove dell'analisi delle porte
	NewCVEs []CVERef `json:"new_cves,omitempty"`
	// superficie esterna: nomi comparsi e spariti (nel perimetro), domini
	// simili nuovi, violazioni nuove
	NewNames      []string  `json:"new_names,omitempty"`
	GoneNames     []string  `json:"gone_names,omitempty"`
	NewLookalikes []string  `json:"new_lookalikes,omitempty"`
	NewBreaches   []string  `json:"new_breaches,omitempty"`
	NewNotes      []NoteRef `json:"new_notes,omitempty"`
}

// CVERef: un CVE su una porta di un host, per il confronto e le notifiche.
type CVERef struct {
	Host string `json:"host"`
	// Package: audit locale, il pacchetto (con la versione in Version)
	Package  string  `json:"package,omitempty"`
	Version  string  `json:"version,omitempty"`
	Proto    string  `json:"proto"`
	Port     int     `json:"port"`
	ID       string  `json:"id"`
	Severity string  `json:"severity,omitempty"`
	Score    float64 `json:"score,omitempty"`
}

// NoteRef: una nota dell'analisi delle porte di un host.
type NoteRef struct {
	Host string  `json:"host"`
	Note Finding `json:"note"`
}

// PortRef è una porta di un host, per il confronto.
type PortRef struct {
	Host    string `json:"host"`
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// Empty dice se non è cambiato niente.
func (c *Changes) Empty() bool {
	return c == nil || len(c.NewDevices)+len(c.GoneDevices)+len(c.MovedIP)+len(c.NewHosts)+len(c.GoneHosts)+
		len(c.OpenedPorts)+len(c.ClosedPorts)+len(c.NewFindings)+len(c.Resolved)+len(c.NewCVEs)+len(c.NewNotes)+
		len(c.NewNames)+len(c.GoneNames)+len(c.NewLookalikes)+len(c.NewBreaches) == 0
}

// Scan è uno scan salvato nello storico.
type Scan struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target"`
	Profile    string    `json:"profile,omitempty"`
	Ports      string    `json:"ports,omitempty"`
	Privileged bool      `json:"privileged"`
	Scheduled  bool      `json:"scheduled,omitempty"`
	Machine    string    `json:"machine"`
	Started    time.Time `json:"started"`
	Finished   time.Time `json:"finished"`
	Command    string    `json:"command,omitempty"`
	// ritmo di nmap imposto dalle regole dell'incarico: pacchetti al secondo
	// (0: senza limite) e modello di tempi (-T2…-T4; vuoto: -T4)
	MaxRate int      `json:"max_rate,omitempty"`
	Timing  string   `json:"timing,omitempty"`
	Error   string   `json:"error,omitempty"`
	Devices []Device `json:"devices,omitempty"`
	// Identified: i dispositivi sono stati identificati (marca, modello, tipo…)
	Identified bool      `json:"identified,omitempty"`
	Hosts      []Host    `json:"hosts,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`
	Sockets    []Socket  `json:"sockets,omitempty"`
	Suid       []string  `json:"suid,omitempty"`
	// Packages: audit locale, i pacchetti dei programmi in ascolto con i CVE
	Packages []Package `json:"packages,omitempty"`
	// External e Access: gli scan OSINT (superficie esterna, accessi)
	External *External `json:"external,omitempty"`
	Access   *Access   `json:"access,omitempty"`
	Changes  *Changes  `json:"changes,omitempty"`
	// CVEChecked: quando si sono cercati i CVE dei servizi; CVEError: perché
	// la ricerca non è riuscita (in tutto o in parte)
	CVEChecked time.Time `json:"cve_checked,omitempty"`
	CVEError   string    `json:"cve_error,omitempty"`
	// Analyzed: le porte hanno le note dell'analisi (scan fatti prima
	// dell'analisi non le hanno: nel confronto non danno note "nuove")
	Analyzed bool `json:"analyzed,omitempty"`
	// Engagement: l'incarico attivo quando è stato fatto lo scan
	Engagement string `json:"engagement,omitempty"`
}

// Summary è la riga dello storico.
type Summary struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target"`
	Profile    string    `json:"profile,omitempty"`
	Ports      string    `json:"ports,omitempty"`
	Privileged bool      `json:"privileged"`
	Scheduled  bool      `json:"scheduled,omitempty"`
	Started    time.Time `json:"started"`
	Seconds    float64   `json:"seconds"`
	Error      string    `json:"error,omitempty"`
	Devices    int       `json:"devices"`
	Hosts      int       `json:"hosts"`
	// CVEs: CVE ancora aperti (non corretti dalla distribuzione) sulle porte
	// aperte; CVECritical: quanti critici o alti
	CVEs        int `json:"cves,omitempty"`
	CVECritical int `json:"cve_critical,omitempty"`
	// Notes: note dell'analisi delle porte critiche o di attenzione
	Notes     int `json:"notes,omitempty"`
	OpenPorts int `json:"open_ports"`
	Critical  int `json:"critical"`
	Warning   int `json:"warning"`
	Changes   int `json:"changes"`
	// OSINT: nomi trovati (superficie esterna), eventi letti (accessi)
	Names  int `json:"names,omitempty"`
	Events int `json:"events,omitempty"`
	// l'incarico dello scan
	Engagement string `json:"engagement,omitempty"`
}

// Summarize riassume uno scan.
func (s *Scan) Summarize() Summary {
	r := Summary{ID: s.ID, Kind: s.Kind, Target: s.Target, Profile: s.Profile, Ports: s.Ports, Privileged: s.Privileged, Scheduled: s.Scheduled,
		Started: s.Started, Seconds: s.Finished.Sub(s.Started).Seconds(), Error: s.Error, Devices: len(s.Devices), Engagement: s.Engagement}
	for _, h := range s.Hosts {
		if h.Status == "up" {
			r.Hosts++
		}
		for _, n := range h.Notes {
			if n.Severity == Critical || n.Severity == Warning {
				r.Notes++
			}
		}
		for _, p := range h.Ports {
			if p.State == "open" {
				r.OpenPorts++
				for _, n := range p.Notes {
					if n.Severity == Critical || n.Severity == Warning {
						r.Notes++
					}
				}
				for _, c := range p.CVEs {
					if c.Fixed {
						continue
					}
					r.CVEs++
					if c.Severity == "critical" || c.Severity == "high" {
						r.CVECritical++
					}
				}
			}
		}
	}
	for _, p := range s.Packages {
		for _, c := range p.CVEs {
			if c.Fixed {
				continue
			}
			r.CVEs++
			if c.Severity == "critical" || c.Severity == "high" {
				r.CVECritical++
			}
		}
	}
	for _, f := range s.Findings {
		switch f.Severity {
		case Critical:
			r.Critical++
		case Warning:
			r.Warning++
		}
	}
	if c := s.Changes; c != nil {
		r.Changes = len(c.NewDevices) + len(c.GoneDevices) + len(c.MovedIP) + len(c.NewHosts) + len(c.GoneHosts) +
			len(c.OpenedPorts) + len(c.ClosedPorts) + len(c.NewFindings) + len(c.Resolved) + len(c.NewCVEs) + len(c.NewNotes) +
			len(c.NewNames) + len(c.GoneNames) + len(c.NewLookalikes) + len(c.NewBreaches)
	}
	if s.External != nil {
		r.Names = len(s.External.Names)
	}
	if s.Access != nil {
		r.Events = len(s.Access.Events)
	}
	return r
}

// --- cartelle ------------------------------------------------------------

// DataDir è la cartella dello storico (paths.DataDir).
func DataDir() string { return paths.DataDir() }

func scansDir() string { return filepath.Join(DataDir(), "scans") }

var reID = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9]{3}-(arp|ports|local|external|access)$`)

// ValidID controlla un identificativo di scan (finisce in un nome di file).
func ValidID(id string) bool { return reID.MatchString(id) }

func newID(kind string, t time.Time) string {
	return t.Format("20060102-150405") + fmt.Sprintf("-%03d-", t.Nanosecond()/1e6) + kind
}

// --- storico ---------------------------------------------------------------

// Save scrive lo scan e lo confronta con il precedente dello stesso tipo e
// bersaglio. Tiene al più MaxPerTarget scan per bersaglio.
func Save(s *Scan) error {
	if s.ID == "" {
		s.ID = newID(s.Kind, s.Started)
	}
	if s.Error == "" {
		if prev, err := Previous(s); err == nil && prev != nil {
			s.Changes = Compare(prev, s)
		}
	}
	if err := os.MkdirAll(scansDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	p := filepath.Join(scansDir(), s.ID+".json")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	prune(s)
	return nil
}

// MaxPerTarget: scan tenuti per tipo e bersaglio.
const MaxPerTarget = 50

func sameSeries(a, b *Scan) bool {
	return a.Kind == b.Kind && a.Target == b.Target && a.Profile == b.Profile && a.Ports == b.Ports
}

// toglie i più vecchi della stessa serie oltre MaxPerTarget
func prune(s *Scan) {
	l, err := loadAll()
	if err != nil {
		return
	}
	var serie []*Scan
	for _, x := range l {
		if sameSeries(x, s) {
			serie = append(serie, x)
		}
	}
	for i := 0; i+MaxPerTarget < len(serie); i++ {
		_ = os.Remove(filepath.Join(scansDir(), serie[i].ID+".json"))
	}
}

func loadAll() ([]*Scan, error) {
	m, err := filepath.Glob(filepath.Join(scansDir(), "*.json"))
	if err != nil {
		return nil, err
	}
	var l []*Scan
	for _, p := range m {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		if !ValidID(id) {
			continue
		}
		s, err := Load(id)
		if err == nil {
			l = append(l, s)
		}
	}
	// dal più vecchio
	sort.Slice(l, func(i, j int) bool { return l[i].ID < l[j].ID })
	return l, nil
}

// Load legge uno scan dello storico.
func Load(id string) (*Scan, error) {
	if !ValidID(id) {
		return nil, errors.New("invalid scan id: " + id)
	}
	b, err := os.ReadFile(filepath.Join(scansDir(), id+".json"))
	if err != nil {
		return nil, err
	}
	var s Scan
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// History elenca lo storico, dal più recente.
func History() ([]Summary, error) {
	l, err := loadAll()
	if err != nil {
		return nil, err
	}
	out := make([]Summary, 0, len(l))
	for i := len(l) - 1; i >= 0; i-- {
		out = append(out, l[i].Summarize())
	}
	return out, nil
}

// Delete toglie uno scan dallo storico.
func Delete(id string) error {
	if !ValidID(id) {
		return errors.New("invalid scan id: " + id)
	}
	return os.Remove(filepath.Join(scansDir(), id+".json"))
}

// Previous è l'ultimo scan riuscito della stessa serie prima di s.
func Previous(s *Scan) (*Scan, error) {
	l, err := loadAll()
	if err != nil {
		return nil, err
	}
	for i := len(l) - 1; i >= 0; i-- {
		x := l[i]
		if x.ID != s.ID && sameSeries(x, s) && x.Error == "" && x.Started.Before(s.Started) {
			return x, nil
		}
	}
	return nil, nil
}

// --- confronto -------------------------------------------------------------

// Compare dice cosa è cambiato da prev a cur.
func Compare(prev, cur *Scan) *Changes {
	c := &Changes{Previous: prev.ID}
	switch cur.Kind {
	case KindARP:
		confrontaRilievi(prev, cur, c)
		prima := map[string]Device{}
		for _, d := range prev.Devices {
			prima[strings.ToLower(d.MAC)] = d
		}
		ora := map[string]bool{}
		for _, d := range cur.Devices {
			k := strings.ToLower(d.MAC)
			ora[k] = true
			p, ok := prima[k]
			switch {
			case !ok:
				c.NewDevices = append(c.NewDevices, d)
			case p.IP != d.IP:
				c.MovedIP = append(c.MovedIP, d)
			}
		}
		for _, d := range prev.Devices {
			if !ora[strings.ToLower(d.MAC)] {
				c.GoneDevices = append(c.GoneDevices, d)
			}
		}
	case KindPorts:
		aperte := func(s *Scan) (map[string]bool, map[PortRef]bool) {
			hosts, porte := map[string]bool{}, map[PortRef]bool{}
			for _, h := range s.Hosts {
				if h.Status != "up" {
					continue
				}
				hosts[h.Address] = true
				for _, p := range h.Ports {
					if p.State == "open" {
						porte[PortRef{Host: h.Address, Proto: p.Proto, Port: p.Port}] = true
					}
				}
			}
			return hosts, porte
		}
		h1, p1 := aperte(prev)
		h2, p2 := aperte(cur)
		// il servizio di quando la porta era aperta
		servizi := func(s *Scan) map[PortRef]string {
			m := map[PortRef]string{}
			for _, h := range s.Hosts {
				for _, p := range h.Ports {
					m[PortRef{Host: h.Address, Proto: p.Proto, Port: p.Port}] = p.Service
				}
			}
			return m
		}
		sPrima, sOra := servizi(prev), servizi(cur)
		for h := range h2 {
			if !h1[h] {
				c.NewHosts = append(c.NewHosts, h)
			}
		}
		for h := range h1 {
			if !h2[h] {
				c.GoneHosts = append(c.GoneHosts, h)
			}
		}
		for p := range p2 {
			if !p1[p] {
				q := p
				q.Service = sOra[p]
				c.OpenedPorts = append(c.OpenedPorts, q)
			}
		}
		// una porta "chiusa" solo se l'host c'è ancora (un host spento non chiude niente)
		for p := range p1 {
			if !p2[p] && h2[p.Host] {
				q := p
				q.Service = sPrima[p]
				c.ClosedPorts = append(c.ClosedPorts, q)
			}
		}
		sort.Strings(c.NewHosts)
		sort.Strings(c.GoneHosts)
		ordina := func(l []PortRef) {
			sort.Slice(l, func(i, j int) bool {
				if l[i].Host != l[j].Host {
					return l[i].Host < l[j].Host
				}
				return l[i].Port < l[j].Port
			})
		}
		ordina(c.OpenedPorts)
		ordina(c.ClosedPorts)
		c.NewCVEs, c.NewNotes = cveENoteNuove(prev, cur)
		confrontaRilievi(prev, cur, c)
	case KindLocal:
		c.NewCVEs = cvePacchettiNuovi(prev, cur)
		confrontaRilievi(prev, cur, c)
		// file SUID comparsi da allora
		vecchi := map[string]bool{}
		for _, p := range prev.Suid {
			vecchi[p] = true
		}
		for _, p := range cur.Suid {
			if len(prev.Suid) > 0 && !vecchi[p] {
				c.NewFindings = append(c.NewFindings, Finding{Check: "suid_new", Severity: Warning, Subject: p, Args: []string{p}})
			}
		}
	case KindExternal:
		confrontaRilievi(prev, cur, c)
		confrontaEsterno(prev.External, cur.External, c)
	case KindAccess:
		confrontaRilievi(prev, cur, c)
	}
	return c
}

// confrontaRilievi: i rilievi nuovi e quelli risolti (gli OK non contano).
func confrontaRilievi(prev, cur *Scan, c *Changes) {
	chiave := func(f Finding) string { return f.Check + "|" + f.Subject }
	prima := map[string]bool{}
	for _, f := range prev.Findings {
		if f.Severity != OK {
			prima[chiave(f)] = true
		}
	}
	ora := map[string]bool{}
	for _, f := range cur.Findings {
		if f.Severity == OK {
			continue
		}
		ora[chiave(f)] = true
		if !prima[chiave(f)] {
			c.NewFindings = append(c.NewFindings, f)
		}
	}
	for _, f := range prev.Findings {
		if f.Severity != OK && !ora[chiave(f)] {
			c.Resolved = append(c.Resolved, f)
		}
	}
}

// confrontaEsterno: nomi del perimetro comparsi e spariti, porte esposte
// aperte e chiuse, domini simili e violazioni nuove.
func confrontaEsterno(prev, cur *External, c *Changes) {
	if prev == nil || cur == nil {
		return
	}
	// un modulo che questa volta non ha girato non dà differenze
	girato := func(e *External, id string) bool {
		for _, m := range e.Modules {
			if m.ID == id && m.State == ModOK {
				return true
			}
		}
		return false
	}
	insieme := func(l []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range l {
			m[x] = true
		}
		return m
	}
	nomi := func(e *External) []string {
		var l []string
		for _, n := range e.Names {
			if n.InPerimeter {
				l = append(l, n.Name)
			}
		}
		return l
	}
	if girato(prev, "subdomains") && girato(cur, "subdomains") {
		p, o := insieme(nomi(prev)), insieme(nomi(cur))
		for n := range o {
			if !p[n] {
				c.NewNames = append(c.NewNames, n)
			}
		}
		for n := range p {
			if !o[n] {
				c.GoneNames = append(c.GoneNames, n)
			}
		}
	}
	if girato(prev, "exposure") && girato(cur, "exposure") {
		porte := func(e *External) map[PortRef]bool {
			m := map[PortRef]bool{}
			for _, x := range e.Exposed {
				for _, p := range x.Ports {
					m[PortRef{Host: x.IP, Proto: "tcp", Port: p}] = true
				}
			}
			return m
		}
		p, o := porte(prev), porte(cur)
		ip := map[string]bool{}
		for r := range o {
			ip[r.Host] = true
			if !p[r] {
				c.OpenedPorts = append(c.OpenedPorts, r)
			}
		}
		for r := range p {
			if !o[r] && ip[r.Host] {
				c.ClosedPorts = append(c.ClosedPorts, r)
			}
		}
	}
	if girato(prev, "lookalikes") && girato(cur, "lookalikes") {
		p := map[string]bool{}
		for _, l := range prev.Lookalikes {
			p[l.Domain] = true
		}
		for _, l := range cur.Lookalikes {
			if !p[l.Domain] {
				c.NewLookalikes = append(c.NewLookalikes, l.Domain)
			}
		}
	}
	if girato(prev, "breaches") && girato(cur, "breaches") {
		p := map[string]bool{}
		for _, b := range prev.Breaches {
			p[b.Name] = true
		}
		for _, b := range cur.Breaches {
			if !p[b.Name] {
				c.NewBreaches = append(c.NewBreaches, b.Name)
			}
		}
	}
	sort.Strings(c.NewNames)
	sort.Strings(c.GoneNames)
	sort.Strings(c.NewLookalikes)
	sort.Strings(c.NewBreaches)
	sort.Slice(c.OpenedPorts, func(i, j int) bool {
		if c.OpenedPorts[i].Host != c.OpenedPorts[j].Host {
			return c.OpenedPorts[i].Host < c.OpenedPorts[j].Host
		}
		return c.OpenedPorts[i].Port < c.OpenedPorts[j].Port
	})
}

// --- dispositivi noti ------------------------------------------------------

// configDir: la configurazione di Morrigan (dir è già la sua cartella).
func configDir(dir string) string { return dir }

// Known: MAC (minuscolo) → nome dato dall'utente.
func Known(dir string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(filepath.Join(configDir(dir), "known.json"))
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

var reMAC = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// SetKnown segna (o toglie, con nome vuoto e remove) un dispositivo noto.
func SetKnown(dir, mac, name string, remove bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !reMAC.MatchString(mac) {
		return errors.New("invalid MAC address: " + mac)
	}
	m := Known(dir)
	if remove {
		delete(m, mac)
	} else {
		m[mac] = strings.TrimSpace(name)
	}
	if err := os.MkdirAll(configDir(dir), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m, "", " ")
	return os.WriteFile(filepath.Join(configDir(dir), "known.json"), b, 0o600)
}
