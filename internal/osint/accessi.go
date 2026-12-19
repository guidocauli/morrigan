// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Accessi (fase 5): gli accessi riusciti e i tentativi letti dai log
// (journal, file syslog/rsyslog, OPNsense, Wazuh, registro Sicurezza di
// Windows), con la posizione dell'indirizzo e il confronto con gli utenti
// di FreeIPA. Cerca accessi abusivi e violazioni: raffiche di tentativi,
// tentativi seguiti da un accesso, accessi di utenti sconosciuti, da paesi
// o in ore insolite, spostamenti impossibili. Non costruisce profili delle
// persone: per ogni utente conta solo dove e quando è già entrato.

package osint

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/oschwald/maxminddb-golang"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// FonteAccessi: un log da leggere.
type FonteAccessi struct {
	ID   string `toml:"id" json:"id"`
	Kind string `toml:"kind" json:"kind"` // journal, syslog, opnsense, wazuh, windows
	// Path: file o glob (syslog, opnsense, wazuh), cartella del journal (journal)
	Path string `toml:"path,omitempty" json:"path,omitempty"`
	// Host: il nome da mostrare se il log non lo riporta
	Host string `toml:"host,omitempty" json:"host,omitempty"`
}

// ConfigAccessi: <config>/access.toml.
type ConfigAccessi struct {
	SchemaVersion int            `toml:"schema_version" json:"schema_version"`
	Sources       []FonteAccessi `toml:"sources" json:"sources"`
	// GeoDB: file mmdb (GeoLite2/DB-IP Lite City o Country); vuoto: si
	// cerca nei posti soliti, poi RIPEstat
	GeoDB string `toml:"geodb,omitempty" json:"geodb,omitempty"`
	// Users: "freeipa", "file:PERCORSO" (un utente per riga) o vuoto
	Users string `toml:"users,omitempty" json:"users,omitempty"`
	// HomeCountries: i paesi da cui ci si aspetta di entrare (ISO 3166)
	HomeCountries []string `toml:"home_countries,omitempty" json:"home_countries,omitempty"`
	// WorkHours: [inizio, fine) in ore locali; [0,0] spento
	WorkHours [2]int `toml:"work_hours" json:"work_hours"`
	// FailThreshold: tentativi falliti da uno stesso indirizzo per la raffica
	FailThreshold int `toml:"fail_threshold" json:"fail_threshold"`
	// Days: il periodo letto se lo scan non ne indica uno
	Days int `toml:"days" json:"days"`
	// Ignore: reti da non considerare (le proprie postazioni, i bastioni)
	Ignore []string `toml:"ignore,omitempty" json:"ignore,omitempty"`
}

// MaxFalliti: i tentativi falliti tenuti nello scan (i più recenti); i
// conteggi usano tutti gli eventi.
const MaxFalliti = 5000

// MaxGeoRete: gli indirizzi geolocalizzati con RIPEstat senza un mmdb.
var MaxGeoRete = 300

// VelocitaMax (km/h): oltre, lo spostamento tra due accessi è impossibile.
const VelocitaMax = 900

func fileConfigAccessi(dir string) string { return filepath.Join(dir, "access.toml") }

// LoadAccessConfig legge la configurazione (o quella di default).
func LoadAccessConfig(dir string) (*ConfigAccessi, error) {
	c := &ConfigAccessi{}
	b, err := os.ReadFile(fileConfigAccessi(dir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if _, err := toml.Decode(string(b), c); err != nil {
			return nil, fmt.Errorf("%s: %w", fileConfigAccessi(dir), err)
		}
	}
	c.Normalize()
	return c, nil
}

// Normalize: i valori di default.
func (c *ConfigAccessi) Normalize() {
	c.SchemaVersion = 1
	if c.FailThreshold <= 0 {
		c.FailThreshold = 20
	}
	if c.Days <= 0 {
		c.Days = 7
	}
	for i := range c.HomeCountries {
		c.HomeCountries[i] = strings.ToUpper(strings.TrimSpace(c.HomeCountries[i]))
	}
	for i := range c.Sources {
		if c.Sources[i].ID == "" {
			c.Sources[i].ID = c.Sources[i].Kind + strconv.Itoa(i+1)
		}
	}
}

// Valida controlla la configurazione.
func (c *ConfigAccessi) Valida() error {
	for _, f := range c.Sources {
		switch f.Kind {
		case "journal", "windows":
		case "syslog", "opnsense", "wazuh":
			if f.Path == "" {
				return i18n.Errorf("source %s: path required", f.ID)
			}
		default:
			return i18n.Errorf("source %s: unknown kind %s (journal, syslog, opnsense, wazuh, windows)", f.ID, f.Kind)
		}
	}
	for _, r := range c.Ignore {
		if _, _, err := net.ParseCIDR(r); err != nil && net.ParseIP(r) == nil {
			return i18n.Errorf("invalid network: %s", r)
		}
	}
	if c.WorkHours[0] < 0 || c.WorkHours[0] > 24 || c.WorkHours[1] < 0 || c.WorkHours[1] > 24 {
		return i18n.Errorf("work hours out of range")
	}
	if c.Users != "" && c.Users != "freeipa" && !strings.HasPrefix(c.Users, "file:") {
		return i18n.Errorf("users: freeipa, file:PATH or empty")
	}
	return nil
}

// SaveAccessConfig scrive la configurazione.
func SaveAccessConfig(dir string, c *ConfigAccessi) error {
	c.Normalize()
	if err := c.Valida(); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("# Morrigan — fonti degli accessi\n")
	if err := toml.NewEncoder(&sb).Encode(c); err != nil {
		return err
	}
	return scriviFile(fileConfigAccessi(dir), []byte(sb.String()), 0o600)
}

// FontiDefault: le fonti del sistema se non ne sono configurate.
func FontiDefault() []FonteAccessi {
	switch runtime.GOOS {
	case "windows":
		return []FonteAccessi{{ID: "windows", Kind: "windows"}}
	case "linux":
		if _, err := exec.LookPath("journalctl"); err == nil {
			return []FonteAccessi{{ID: "journal", Kind: "journal"}}
		}
	}
	var l []FonteAccessi
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/authlog"} {
		if fileEsiste(p) {
			l = append(l, FonteAccessi{ID: filepath.Base(p), Kind: "syslog", Path: p + "*"})
		}
	}
	return l
}

func fileEsiste(p string) bool { _, err := os.Stat(p); return err == nil }

// --- lettura dei log ---------------------------------------------------------------

var (
	reAccettato = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	reFallito   = regexp.MustCompile(`Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)`)
	reInvalido  = regexp.MustCompile(`Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	reGUIOk     = regexp.MustCompile(`Successful login for user '([^']*)' from: (\S+)`)
	reGUIKo     = regexp.MustCompile(`(?:Web GUI )?authentication error for user '([^']*)' from: (\S+)`)
	// "Dec 12 10:00:00 host prog[pid]: msg"
	reBSD = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[ ]+)(?:\[\d+\])?: (.*)$`)
	// "2026-12-12T10:00:00.123+01:00 host prog[pid]: msg" (rsyslog RFC 3339)
	reISO = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (\S+) ([^:\[ ]+)(?:\[\d+\])?: (.*)$`)
	// "<38>1 2026-12-12T10:00:00+01:00 host prog pid - - msg" (RFC 5424, OPNsense)
	re5424 = regexp.MustCompile(`^(?:<\d+>)?1 (\S+) (\S+) (\S+) \S+ \S+ (?:-|\[.*?\]) ?(.*)$`)
)

// lettore: legge una fonte e passa gli eventi a emetti.
type lettore struct {
	da, a  time.Time
	ora    func() time.Time
	emetti func(audit.AccessEvent)
	fonte  FonteAccessi
}

// ParseMessaggio: un messaggio di sshd (o della GUI di OPNsense) in evento.
func ParseMessaggio(prog, msg string) (audit.AccessEvent, bool) {
	ev := audit.AccessEvent{Service: "sshd"}
	switch {
	case reAccettato.MatchString(msg):
		m := reAccettato.FindStringSubmatch(msg)
		ev.Method, ev.User, ev.IP, ev.OK = m[1], m[2], m[3], true
		ev.Port, _ = strconv.Atoi(m[4])
	case reFallito.MatchString(msg):
		m := reFallito.FindStringSubmatch(msg)
		ev.Method, ev.User, ev.IP = m[1], m[3], m[4]
		ev.Port, _ = strconv.Atoi(m[5])
		if m[2] != "" {
			f := false
			ev.KnownUser = &f
		}
	case reInvalido.MatchString(msg):
		m := reInvalido.FindStringSubmatch(msg)
		ev.User, ev.IP, ev.Method = m[1], m[2], "invalid"
		ev.Port, _ = strconv.Atoi(m[3])
		f := false
		ev.KnownUser = &f
	case reGUIOk.MatchString(msg):
		m := reGUIOk.FindStringSubmatch(msg)
		ev.Service, ev.User, ev.IP, ev.OK, ev.Method = "webgui", m[1], m[2], true, "password"
	case reGUIKo.MatchString(msg):
		m := reGUIKo.FindStringSubmatch(msg)
		ev.Service, ev.User, ev.IP, ev.Method = "webgui", m[1], m[2], "password"
	default:
		return ev, false
	}
	if prog != "" && !strings.HasPrefix(prog, "sshd") && ev.Service == "sshd" && !strings.Contains(prog, "php") {
		ev.Service = prog
	}
	if net.ParseIP(ev.IP) == nil {
		return ev, false
	}
	return ev, true
}

// ParseRiga: una riga di syslog (BSD, RFC 3339 o RFC 5424). ora serve per
// l'anno dei timestamp BSD che non lo hanno.
func ParseRiga(riga string, ora time.Time) (audit.AccessEvent, bool) {
	var quando time.Time
	var host, prog, msg string
	if m := reISO.FindStringSubmatch(riga); m != nil {
		t, err := parseISO(m[1])
		if err != nil {
			return audit.AccessEvent{}, false
		}
		quando, host, prog, msg = t, m[2], m[3], m[4]
	} else if m := re5424.FindStringSubmatch(riga); m != nil {
		t, err := parseISO(m[1])
		if err != nil {
			return audit.AccessEvent{}, false
		}
		quando, host, prog, msg = t, m[2], m[3], m[4]
	} else if m := reBSD.FindStringSubmatch(riga); m != nil {
		t, err := time.ParseInLocation("Jan _2 15:04:05 2006", m[1]+" "+strconv.Itoa(ora.Year()), time.Local)
		if err != nil {
			return audit.AccessEvent{}, false
		}
		// a gennaio, le righe di dicembre sono dell'anno prima
		if t.After(ora.Add(48 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		quando, host, prog, msg = t, m[2], m[3], m[4]
	} else {
		return audit.AccessEvent{}, false
	}
	ev, ok := ParseMessaggio(prog, msg)
	ev.Time, ev.Host = quando, host
	return ev, ok
}

func parseISO(s string) (time.Time, error) {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("bad time %q", s)
}

// apri: un file, anche compresso (.gz).
func apri(p string) (io.ReadCloser, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(p, ".gz") {
		return f, nil
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{z, f}, nil
}

// fileDi: i file di un glob, i più vecchi prima (auth.log.2.gz, auth.log.1, auth.log).
func fileDi(glob string) ([]string, error) {
	l, err := filepath.Glob(glob)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, i18n.Errorf("%s: no files", glob)
	}
	sort.Slice(l, func(i, j int) bool {
		fi, _ := os.Stat(l[i])
		fj, _ := os.Stat(l[j])
		if fi == nil || fj == nil {
			return l[i] < l[j]
		}
		return fi.ModTime().Before(fj.ModTime())
	})
	return l, nil
}

func (r *lettore) tieni(ev audit.AccessEvent) {
	if ev.Time.Before(r.da) || ev.Time.After(r.a) {
		return
	}
	if ev.Host == "" {
		ev.Host = r.fonte.Host
	}
	ev.Source = r.fonte.ID
	r.emetti(ev)
}

func (r *lettore) syslog(ctx context.Context) error {
	l, err := fileDi(r.fonte.Path)
	if err != nil {
		return err
	}
	for _, p := range l {
		if fi, err := os.Stat(p); err == nil && fi.ModTime().Before(r.da) {
			continue // ruotato prima del periodo
		}
		f, err := apri(p)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for i := 0; sc.Scan(); i++ {
			if i%4096 == 0 && ctx.Err() != nil {
				f.Close()
				return ctx.Err()
			}
			if ev, ok := ParseRiga(sc.Text(), r.ora()); ok {
				r.tieni(ev)
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// allarme di Wazuh (alerts.json, un oggetto per riga)
type allarmeWazuh struct {
	Timestamp string `json:"timestamp"`
	Rule      struct {
		Groups []string `json:"groups"`
	} `json:"rule"`
	Agent struct {
		Name string `json:"name"`
	} `json:"agent"`
	Data struct {
		SrcIP   string `json:"srcip"`
		SrcPort string `json:"srcport"`
		DstUser string `json:"dstuser"`
		SrcUser string `json:"srcuser"`
	} `json:"data"`
	Decoder struct {
		Name string `json:"name"`
	} `json:"decoder"`
	FullLog string `json:"full_log"`
}

// ParseWazuh: un allarme di Wazuh in evento.
func ParseWazuh(riga []byte, ora time.Time) (audit.AccessEvent, bool) {
	var a allarmeWazuh
	if json.Unmarshal(riga, &a) != nil {
		return audit.AccessEvent{}, false
	}
	t, err := parseISO(a.Timestamp)
	if err != nil {
		return audit.AccessEvent{}, false
	}
	// prima il messaggio originale, poi i campi decodificati
	if ev, ok := ParseRiga(a.FullLog, ora); ok {
		ev.Time, ev.Host = t, a.Agent.Name
		return ev, true
	}
	ok, ko := false, false
	for _, g := range a.Rule.Groups {
		ok = ok || g == "authentication_success"
		ko = ko || g == "authentication_failed" || g == "authentication_failures" || g == "invalid_login"
	}
	if (!ok && !ko) || net.ParseIP(a.Data.SrcIP) == nil {
		return audit.AccessEvent{}, false
	}
	u := a.Data.DstUser
	if u == "" {
		u = a.Data.SrcUser
	}
	ev := audit.AccessEvent{Time: t, Host: a.Agent.Name, Service: a.Decoder.Name, User: u, IP: a.Data.SrcIP, OK: ok && !ko}
	ev.Port, _ = strconv.Atoi(a.Data.SrcPort)
	if ev.Service == "" {
		ev.Service = "wazuh"
	}
	return ev, true
}

func (r *lettore) wazuh(ctx context.Context) error {
	l, err := fileDi(r.fonte.Path)
	if err != nil {
		return err
	}
	for _, p := range l {
		f, err := apri(p)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 256*1024), 4*1024*1024)
		for i := 0; sc.Scan(); i++ {
			if i%4096 == 0 && ctx.Err() != nil {
				f.Close()
				return ctx.Err()
			}
			if ev, ok := ParseWazuh(sc.Bytes(), r.ora()); ok {
				r.tieni(ev)
			}
		}
		f.Close()
	}
	return nil
}

// voce del journal (journalctl -o json)
type voceJournal struct {
	Time    string `json:"__REALTIME_TIMESTAMP"`
	Host    string `json:"_HOSTNAME"`
	Ident   string `json:"SYSLOG_IDENTIFIER"`
	Message any    `json:"MESSAGE"` // stringa o array di byte
}

// ParseJournal: una voce del journal in evento.
func ParseJournal(riga []byte) (audit.AccessEvent, bool) {
	var v voceJournal
	if json.Unmarshal(riga, &v) != nil {
		return audit.AccessEvent{}, false
	}
	msg := ""
	switch m := v.Message.(type) {
	case string:
		msg = m
	case []any:
		b := make([]byte, 0, len(m))
		for _, x := range m {
			if f, ok := x.(float64); ok {
				b = append(b, byte(f))
			}
		}
		msg = string(b)
	}
	us, err := strconv.ParseInt(v.Time, 10, 64)
	if err != nil {
		return audit.AccessEvent{}, false
	}
	ev, ok := ParseMessaggio(v.Ident, msg)
	ev.Time, ev.Host = time.UnixMicro(us), v.Host
	return ev, ok
}

func (r *lettore) journal(ctx context.Context) error {
	args := []string{"-o", "json", "--no-pager", "-q", "--since", r.da.Format("2006-01-02 15:04:05"),
		"--until", r.a.Format("2006-01-02 15:04:05"), "-t", "sshd", "-t", "sshd-session"}
	if r.fonte.Path != "" {
		args = append(args, "-D", r.fonte.Path)
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if ev, ok := ParseJournal(sc.Bytes()); ok {
			r.tieni(ev)
		}
	}
	if err := cmd.Wait(); err != nil {
		if s := strings.TrimSpace(errBuf.String()); s != "" {
			return errors.New(s)
		}
		return err
	}
	return nil
}

// registro Sicurezza di Windows: 4624 (accesso) e 4625 (fallito), solo
// accessi di rete (3) e desktop remoto (10) con un indirizzo
const psAccessi = `$ErrorActionPreference='Stop'
$da=[datetime]::Parse($env:MORRIGAN_DA)
$l=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$da} -ErrorAction SilentlyContinue | ForEach-Object {
 $x=[xml]$_.ToXml(); $d=@{}; foreach($p in $x.Event.EventData.Data){ $d[$p.Name]=$p.'#text' }
 if(($d.LogonType -eq '3' -or $d.LogonType -eq '10') -and $d.IpAddress -and $d.IpAddress -ne '-'){
  [pscustomobject]@{t=$_.TimeCreated.ToUniversalTime().ToString('o');id=$_.Id;u=$d.TargetUserName;ip=$d.IpAddress;p=$d.IpPort;lt=$d.LogonType;h=$_.MachineName}
 }}
ConvertTo-Json -Compress -InputObject @($l)`

// ParseWindows: l'uscita di psAccessi.
func ParseWindows(b []byte) ([]audit.AccessEvent, error) {
	var l []struct {
		T  string `json:"t"`
		ID int    `json:"id"`
		U  string `json:"u"`
		IP string `json:"ip"`
		P  string `json:"p"`
		LT string `json:"lt"`
		H  string `json:"h"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	var out []audit.AccessEvent
	for _, x := range l {
		t, err := parseISO(x.T)
		if err != nil || net.ParseIP(x.IP) == nil {
			continue
		}
		ev := audit.AccessEvent{Time: t, Host: x.H, Service: "windows-logon", User: x.U, IP: x.IP, OK: x.ID == 4624, Method: "network"}
		if x.LT == "10" {
			ev.Service, ev.Method = "rdp", "remote-interactive"
		}
		ev.Port, _ = strconv.Atoi(x.P)
		out = append(out, ev)
	}
	return out, nil
}

func (r *lettore) windows(ctx context.Context) error {
	if runtime.GOOS != "windows" {
		return i18n.Errorf("the Windows Security log is readable only on Windows")
	}
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psAccessi)
	cmd.Env = append(os.Environ(), "MORRIGAN_DA="+r.da.Format(time.RFC3339))
	b, err := cmd.Output()
	if err != nil {
		return i18n.Errorf("Security log: %v (administrator rights needed)", err)
	}
	l, err := ParseWindows(b)
	if err != nil {
		return err
	}
	for _, ev := range l {
		r.tieni(ev)
	}
	return nil
}

// --- geolocalizzazione e utenti ------------------------------------------------------

// posizione di un indirizzo
type posizione struct {
	Country, City string
	Lat, Lon      float64
}

// percorsi soliti dei database mmdb
func percorsiGeoDB() []string {
	var l []string
	nomi := []string{"GeoLite2-City.mmdb", "dbip-city-lite.mmdb", "GeoLite2-Country.mmdb", "dbip-country-lite.mmdb"}
	for _, d := range []string{paths.ConfigDir(), "/usr/share/GeoIP", "/var/lib/GeoIP", "/usr/local/share/GeoIP", "/opt/homebrew/var/GeoIP", "/usr/local/var/GeoIP"} {
		for _, n := range nomi {
			l = append(l, filepath.Join(d, n))
		}
	}
	return l
}

// TrovaGeoDB: il database configurato o il primo trovato.
func TrovaGeoDB(c *ConfigAccessi) string {
	if c.GeoDB != "" {
		return c.GeoDB
	}
	for _, p := range percorsiGeoDB() {
		if fileEsiste(p) {
			return p
		}
	}
	return ""
}

type recordMMDB struct {
	Country struct {
		ISO string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Lat float64 `maxminddb:"latitude"`
		Lon float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

// geolocalizza: la posizione degli indirizzi pubblici (mmdb o RIPEstat).
func geolocalizza(ctx context.Context, rete *Rete, db string, ips []string) (map[string]posizione, string, error) {
	out := map[string]posizione{}
	if db != "" {
		r, err := maxminddb.Open(db)
		if err != nil {
			return out, db, err
		}
		defer r.Close()
		for _, s := range ips {
			var rec recordMMDB
			if err := r.Lookup(net.ParseIP(s), &rec); err == nil && rec.Country.ISO != "" {
				out[s] = posizione{rec.Country.ISO, rec.City.Names["en"], rec.Location.Lat, rec.Location.Lon}
			}
		}
		return out, db, nil
	}
	var primo error
	for i, s := range ips {
		if i >= MaxGeoRete {
			break
		}
		if ctx.Err() != nil {
			return out, "ripestat", ctx.Err()
		}
		var g struct {
			Data struct {
				Located []struct {
					Locations []struct {
						Country string  `json:"country"`
						City    string  `json:"city"`
						Lat     float64 `json:"latitude"`
						Lon     float64 `json:"longitude"`
					} `json:"locations"`
				} `json:"located_resources"`
			} `json:"data"`
		}
		u := Basi["ripestat"] + "/data/maxmind-geo-lite/data.json?sourceapp=morrigan&resource=" + Q(s)
		if err := rete.JSON(ctx, Richiesta{Fonte: "ripestat", URL: u}, &g); err != nil {
			if primo == nil {
				primo = err
			}
			continue
		}
		if len(g.Data.Located) > 0 && len(g.Data.Located[0].Locations) > 0 {
			x := g.Data.Located[0].Locations[0]
			out[s] = posizione{x.Country, x.City, x.Lat, x.Lon}
		}
	}
	if len(out) == 0 && primo != nil {
		return out, "ripestat", primo
	}
	return out, "ripestat", nil
}

var reUID = regexp.MustCompile(`(?m)^\s*(?:User login|uid):\s*(\S+)\s*$`)

// utentiNoti: gli utenti registrati (FreeIPA o un file); nil se non si sa.
func utentiNoti(ctx context.Context, c *ConfigAccessi) (map[string]bool, error) {
	var testo string
	switch {
	case c.Users == "":
		return nil, nil
	case c.Users == "freeipa":
		cmd := exec.CommandContext(ctx, "ipa", "user-find", "--sizelimit=0", "--pkey-only", "--raw")
		b, err := cmd.Output()
		if err != nil {
			return nil, i18n.Errorf("FreeIPA users: %v (kinit needed?)", err)
		}
		testo = string(b)
		u := map[string]bool{}
		for _, m := range reUID.FindAllStringSubmatch(testo, -1) {
			u[m[1]] = true
		}
		if len(u) == 0 {
			return nil, i18n.Errorf("FreeIPA users: empty list")
		}
		return u, nil
	default:
		b, err := os.ReadFile(strings.TrimPrefix(c.Users, "file:"))
		if err != nil {
			return nil, err
		}
		u := map[string]bool{}
		for _, r := range strings.Split(string(b), "\n") {
			if r = strings.TrimSpace(r); r != "" && !strings.HasPrefix(r, "#") {
				u[r] = true
			}
		}
		return u, nil
	}
}

// --- esecuzione e regole ---------------------------------------------------------------

func init() {
	audit.EseguiAccessi = EseguiAccessi
}

// EseguiAccessi: lo scan degli accessi (registrato in audit.EseguiAccessi).
func EseguiAccessi(ctx context.Context, o audit.Options, s *audit.Scan) error {
	c, err := LoadAccessConfig(o.Dir)
	if err != nil {
		return err
	}
	fonti := c.Sources
	if len(fonti) == 0 {
		fonti = FontiDefault()
	}
	if len(fonti) == 0 {
		return i18n.Errorf("no access sources: configure them first")
	}
	// o.Target (una fonte) o o.Modules (più fonti, dalle recipe): per id
	scelte := o.Modules
	if o.Target != "" {
		scelte = []string{o.Target}
	}
	if len(scelte) > 0 {
		var una []FonteAccessi
		for _, f := range fonti {
			for _, id := range scelte {
				if f.ID == id {
					una = append(una, f)
				}
			}
		}
		if len(una) == 0 {
			return i18n.Errorf("access source %s not found", strings.Join(scelte, ", "))
		}
		fonti = una
	}
	ora := time.Now()
	da := o.Since
	if da.IsZero() {
		da = ora.AddDate(0, 0, -c.Days)
	}
	if o.Target == "" {
		s.Target = "all"
	}
	ris := &audit.Access{From: da, To: ora}
	s.Access = ris
	progress := func(p float64, t string) {
		if o.Progress != nil {
			o.Progress(p, t)
		}
	}
	var ignora []*net.IPNet
	for _, r := range c.Ignore {
		if !strings.Contains(r, "/") {
			if strings.Contains(r, ":") {
				r += "/128"
			} else {
				r += "/32"
			}
		}
		if _, n, err := net.ParseCIDR(r); err == nil {
			ignora = append(ignora, n)
		}
	}
	var eventi []audit.AccessEvent
	for i, f := range fonti {
		progress(float64(i)/float64(len(fonti))*60, T("mr_acc_reading", f.ID))
		run := audit.SourceRun{ID: f.ID, Kind: f.Kind, Path: f.Path}
		prima := len(eventi)
		l := &lettore{da: da, a: ora, ora: func() time.Time { return ora }, fonte: f, emetti: func(ev audit.AccessEvent) {
			ip := net.ParseIP(ev.IP)
			for _, n := range ignora {
				if n.Contains(ip) {
					return
				}
			}
			eventi = append(eventi, ev)
		}}
		var err error
		switch f.Kind {
		case "journal":
			err = l.journal(ctx)
		case "syslog", "opnsense":
			err = l.syslog(ctx)
		case "wazuh":
			err = l.wazuh(ctx)
		case "windows":
			err = l.windows(ctx)
		default:
			err = i18n.Errorf("source %s: unknown kind %s (journal, syslog, opnsense, wazuh, windows)", f.ID, f.Kind)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		run.Events = len(eventi) - prima
		if err != nil {
			run.Error = err.Error()
		}
		ris.Sources = append(ris.Sources, run)
	}
	sort.SliceStable(eventi, func(i, j int) bool { return eventi[i].Time.Before(eventi[j].Time) })
	// posizione degli indirizzi pubblici
	progress(65, T("mr_acc_geo"))
	visti := map[string]bool{}
	var pubblici []string
	for _, ev := range eventi {
		ip := net.ParseIP(ev.IP)
		if visti[ev.IP] || ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		visti[ev.IP] = true
		pubblici = append(pubblici, ev.IP)
	}
	// prima gli indirizzi degli accessi riusciti (contano di più)
	riusciti := map[string]bool{}
	for _, ev := range eventi {
		if ev.OK {
			riusciti[ev.IP] = true
		}
	}
	sort.SliceStable(pubblici, func(i, j int) bool { return riusciti[pubblici[i]] && !riusciti[pubblici[j]] })
	db := TrovaGeoDB(c)
	pos, fonteGeo, errGeo := geolocalizza(ctx, NuovaRete(), db, pubblici)
	ris.GeoDB = fonteGeo
	if errGeo != nil {
		ris.Sources = append(ris.Sources, audit.SourceRun{ID: "geo", Kind: "geo", Path: fonteGeo, Error: errGeo.Error()})
	}
	// utenti registrati
	progress(75, T("mr_acc_users"))
	noti, errUtenti := utentiNoti(ctx, c)
	if errUtenti != nil {
		ris.Sources = append(ris.Sources, audit.SourceRun{ID: "users", Kind: c.Users, Error: errUtenti.Error()})
	}
	for i := range eventi {
		ev := &eventi[i]
		if p, ok := pos[ev.IP]; ok {
			ev.Country, ev.City, ev.Lat, ev.Lon = p.Country, p.City, p.Lat, p.Lon
		}
		if noti != nil && ev.User != "" {
			k := noti[ev.User]
			ev.KnownUser = &k
		}
	}
	progress(85, T("mr_acc_rules"))
	ValutaAccessi(c, eventi, baseAccessi(s.ID), func(check, sev, subject string, args ...string) {
		for _, f := range s.Findings {
			if f.Check == check && f.Subject == subject {
				return
			}
		}
		s.Findings = append(s.Findings, audit.Finding{Check: check, Severity: sev, Subject: subject, Args: args})
	})
	statistiche(ris, eventi)
	// nello scan: tutti i riusciti e i falliti più recenti
	nf := 0
	for i := len(eventi) - 1; i >= 0; i-- {
		if !eventi[i].OK {
			nf++
			if nf > MaxFalliti {
				continue
			}
		}
		ris.Events = append(ris.Events, eventi[i])
	}
	for i, j := 0, len(ris.Events)-1; i < j; i, j = i+1, j-1 {
		ris.Events[i], ris.Events[j] = ris.Events[j], ris.Events[i]
	}
	ordinaRilievi(s)
	progress(100, "")
	// tutte le fonti fallite: lo scan è un errore
	ok := false
	for _, r := range ris.Sources {
		if r.Kind != "geo" && r.ID != "users" && r.Error == "" {
			ok = true
		}
	}
	if !ok {
		return i18n.Errorf("no access source could be read")
	}
	return nil
}

// Base: dove e quando ogni utente è già entrato (dagli scan precedenti).
type Base struct {
	Paesi map[string]map[string]bool // utente → paesi
	Ore   map[string]map[int]bool    // utente → ore
}

// baseAccessi: la base dagli ultimi scan degli accessi (fino a 8).
func baseAccessi(escludi string) *Base {
	b := &Base{Paesi: map[string]map[string]bool{}, Ore: map[string]map[int]bool{}}
	h, err := audit.History()
	if err != nil {
		return b
	}
	n := 0
	// lo storico è dal più nuovo al più vecchio
	for i := 0; i < len(h) && n < 8; i++ {
		if h[i].Kind != audit.KindAccess || h[i].ID == escludi || h[i].Error != "" {
			continue
		}
		sc, err := audit.Load(h[i].ID)
		if err != nil || sc.Access == nil {
			continue
		}
		n++
		for _, ev := range sc.Access.Events {
			b.Aggiungi(ev)
		}
	}
	return b
}

// Aggiungi: un accesso riuscito nella base.
func (b *Base) Aggiungi(ev audit.AccessEvent) {
	if !ev.OK || ev.User == "" {
		return
	}
	if ev.Country != "" {
		if b.Paesi[ev.User] == nil {
			b.Paesi[ev.User] = map[string]bool{}
		}
		b.Paesi[ev.User][ev.Country] = true
	}
	if b.Ore[ev.User] == nil {
		b.Ore[ev.User] = map[int]bool{}
	}
	b.Ore[ev.User][ev.Time.Local().Hour()] = true
}

// distanza in km (formula dell'emisenoverso)
func distanzaKm(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371
	rad := math.Pi / 180
	dlat, dlon := (lat2-lat1)*rad, (lon2-lon1)*rad
	a := math.Sin(dlat/2)*math.Sin(dlat/2) + math.Cos(lat1*rad)*math.Cos(lat2*rad)*math.Sin(dlon/2)*math.Sin(dlon/2)
	return 2 * r * math.Asin(math.Sqrt(a))
}

func luogo(ev audit.AccessEvent) string {
	switch {
	case ev.City != "" && ev.Country != "":
		return ev.City + ", " + ev.Country
	case ev.Country != "":
		return ev.Country
	}
	return "?"
}

func chi(ev audit.AccessEvent) string {
	h := ev.Host
	if h == "" {
		h = "?"
	}
	return ev.User + "@" + h
}

// Soglie del password spraying (utenti diversi da un indirizzo) e
// dell'attacco distribuito (indirizzi diversi su un utente).
var (
	SprayUtenti   = 10
	DistribuitoIP = 10
)

// ValutaAccessi: le regole sugli eventi (ordinati per tempo).
func ValutaAccessi(c *ConfigAccessi, eventi []audit.AccessEvent, base *Base, ril func(check, sev, subject string, args ...string)) {
	if base == nil {
		base = &Base{Paesi: map[string]map[string]bool{}, Ore: map[string]map[int]bool{}}
	}
	casa := map[string]bool{}
	for _, p := range c.HomeCountries {
		casa[p] = true
	}
	type perIP struct {
		falliti, inesistenti int
		utenti               map[string]bool
		paese                string
	}
	ips := map[string]*perIP{}
	// tentativi falliti per utente, da quanti indirizzi
	type perUtente struct {
		falliti int
		ips     map[string]bool
	}
	utenti := map[string]*perUtente{}
	// ultimo accesso riuscito (con posizione) per utente
	ultimo := map[string]audit.AccessEvent{}
	nuovi := &Base{Paesi: map[string]map[string]bool{}, Ore: map[string]map[int]bool{}}
	for _, ev := range eventi {
		x := ips[ev.IP]
		if x == nil {
			x = &perIP{utenti: map[string]bool{}}
			ips[ev.IP] = x
		}
		if ev.Country != "" {
			x.paese = ev.Country
		}
		if !ev.OK {
			x.falliti++
			if ev.KnownUser != nil && !*ev.KnownUser {
				x.inesistenti++
			}
			if ev.User != "" && len(x.utenti) < 50 {
				x.utenti[ev.User] = true
			}
			if ev.User != "" {
				u := utenti[ev.User]
				if u == nil {
					u = &perUtente{ips: map[string]bool{}}
					utenti[ev.User] = u
				}
				u.falliti++
				if len(u.ips) < 500 {
					u.ips[ev.IP] = true
				}
			}
			continue
		}
		// accesso riuscito
		quando := ev.Time.Local().Format("2006-01-02 15:04")
		if x.falliti >= c.FailThreshold {
			ril("a_fail_then_ok", audit.Critical, ev.IP+"|"+ev.User, chi(ev), ev.IP, strconv.Itoa(x.falliti), quando)
		}
		if ev.KnownUser != nil && !*ev.KnownUser {
			ril("a_ok_unknown_user", audit.Critical, ev.User+"|"+ev.Host, chi(ev), ev.IP, quando)
		}
		if ev.User == "root" || ev.User == "Administrator" {
			ril("a_ok_root", audit.Warning, ev.User+"|"+ev.Host+"|"+ev.IP, chi(ev), ev.IP, quando)
		}
		if ev.Country != "" {
			switch {
			case len(casa) > 0 && !casa[ev.Country]:
				ril("a_ok_foreign", audit.Warning, ev.User+"|"+ev.Country, chi(ev), luogo(ev), ev.IP, quando)
			case len(casa) == 0 && len(base.Paesi[ev.User]) > 0 && !base.Paesi[ev.User][ev.Country] && !nuovi.Paesi[ev.User][ev.Country]:
				ril("a_ok_new_country", audit.Warning, ev.User+"|"+ev.Country, chi(ev), luogo(ev), ev.IP, quando)
			}
		}
		h := ev.Time.Local().Hour()
		if c.WorkHours != [2]int{} {
			inizio, fine := c.WorkHours[0], c.WorkHours[1]
			dentro := (inizio <= fine && h >= inizio && h < fine) || (inizio > fine && (h >= inizio || h < fine))
			if !dentro && !base.Ore[ev.User][h] {
				ril("a_ok_hour", audit.Info, ev.User+"|"+ev.Host+"|"+strconv.Itoa(h), chi(ev), ev.IP, quando)
			}
		}
		// spostamento impossibile
		if ev.Lat != 0 || ev.Lon != 0 {
			if p, ok := ultimo[ev.User]; ok && p.IP != ev.IP && p.Country != "" {
				km := distanzaKm(p.Lat, p.Lon, ev.Lat, ev.Lon)
				ore := ev.Time.Sub(p.Time).Hours()
				if km > 500 && (ore <= 0 || km/ore > VelocitaMax) {
					ril("a_travel", audit.Critical, ev.User+"|"+p.IP+"|"+ev.IP, ev.User, luogo(p), luogo(ev),
						strconv.Itoa(int(km)), strconv.Itoa(int(math.Round(ore*60))), quando)
				}
			}
			ultimo[ev.User] = ev
		}
		nuovi.Aggiungi(ev)
	}
	// password spraying: da un indirizzo, pochi tentativi su molti utenti
	for ip, x := range ips {
		if n := len(x.utenti); n >= SprayUtenti && x.falliti <= 3*n {
			sev := audit.Warning
			if n >= 3*SprayUtenti {
				sev = audit.Critical
			}
			ril("a_spray", sev, ip, ip, strconv.Itoa(n), strconv.Itoa(x.falliti))
		}
	}
	// attacco distribuito: un utente provato da molti indirizzi
	for u, x := range utenti {
		if len(x.ips) >= DistribuitoIP {
			ril("a_distributed", audit.Warning, u, u, strconv.Itoa(len(x.ips)), strconv.Itoa(x.falliti))
		}
	}
	// raffiche di tentativi
	for ip, x := range ips {
		if x.falliti >= c.FailThreshold {
			sev := audit.Warning
			if x.falliti >= 10*c.FailThreshold {
				sev = audit.Critical
			}
			p := x.paese
			if p == "" {
				p = "?"
			}
			ril("a_fail_burst", sev, ip, ip, p, strconv.Itoa(x.falliti), strconv.Itoa(len(x.utenti)))
		} else if x.inesistenti >= 5 {
			ril("a_unknown_users", audit.Info, ip, ip, strconv.Itoa(x.inesistenti))
		}
	}
	// nessun accesso riuscito da fuori casa: un OK per la sintesi
	if len(eventi) > 0 {
		ril("a_read", audit.OK, "read", strconv.Itoa(len(eventi)))
	}
}

// statistiche: per paese, per ora (tentativi falliti) e per giorno.
func statistiche(a *audit.Access, eventi []audit.AccessEvent) {
	a.ByCountry = map[string]int{}
	a.ByHour = make([]int, 24)
	giorni := map[string]*audit.DayCount{}
	for _, ev := range eventi {
		if ev.Country != "" {
			a.ByCountry[ev.Country]++
		}
		g := ev.Time.Local().Format("2006-01-02")
		d := giorni[g]
		if d == nil {
			d = &audit.DayCount{Day: g}
			giorni[g] = d
		}
		if ev.OK {
			d.OK++
		} else {
			d.Failed++
			a.ByHour[ev.Time.Local().Hour()]++
		}
	}
	// anche i giorni senza eventi, perché l'andamento sia leggibile
	if !a.From.IsZero() && a.To.Sub(a.From) <= 400*24*time.Hour {
		for g := a.From.Local(); !g.After(a.To.Local()); g = g.AddDate(0, 0, 1) {
			k := g.Format("2006-01-02")
			if giorni[k] == nil {
				giorni[k] = &audit.DayCount{Day: k}
			}
		}
	}
	for _, d := range giorni {
		a.ByDay = append(a.ByDay, *d)
	}
	sort.Slice(a.ByDay, func(i, j int) bool { return a.ByDay[i].Day < a.ByDay[j].Day })
}
