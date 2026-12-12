// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// CVE dell'audit locale: i programmi dietro i socket in ascolto di questa
// macchina, il pacchetto che li installa (dpkg, rpm, pacman) e i bollettini
// che lo riguardano. Per Debian, Ubuntu, AlmaLinux, Rocky Linux e Alpine
// OSV dice quali CVE colpiscono ancora la revisione installata (con le
// correzioni riportate dalla distribuzione); per i servizi noti NVD dà i
// bollettini della versione originale, uniti come per il port scan.

package audit

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Package è un pacchetto che fornisce un servizio in ascolto.
type Package struct {
	Name     string `json:"name"`             // pacchetto binario (openssh-server)
	Source   string `json:"source,omitempty"` // pacchetto sorgente (openssh)
	Version  string `json:"version"`          // versione del pacchetto (1:9.6p1-3ubuntu13.5)
	Upstream string `json:"upstream,omitempty"`
	// SourceVersion: la versione del pacchetto sorgente (quella di OSV per
	// Debian e Ubuntu), se diversa da Version
	SourceVersion string   `json:"source_version,omitempty"`
	Manager       string   `json:"manager"` // dpkg, rpm, pacman
	Ecosystem     string   `json:"ecosystem,omitempty"`
	Programs      []string `json:"programs"`
	Sockets       []string `json:"sockets"`  // tcp 0.0.0.0:22
	Exposure      string   `json:"exposure"` // all, address, local: la più ampia
	CVEs          []CVE    `json:"cves,omitempty"`
}

// sistema: la distribuzione da /etc/os-release
type sistema struct {
	ID, Like, Versione, VersioneLunga string
}

func leggiOSRelease(percorso string) sistema {
	var s sistema
	f, err := os.Open(percorso)
	if err != nil {
		return s
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			s.ID = v
		case "ID_LIKE":
			s.Like = v
		case "VERSION_ID":
			s.Versione = v
		case "VERSION":
			s.VersioneLunga = v
		}
	}
	return s
}

// ecosistemaOSV: il nome dell'ecosistema di OSV per la distribuzione e la
// sua etichetta; vuoto se OSV non la copre.
func ecosistemaOSV(s sistema) (string, string) {
	maggiore := strings.SplitN(s.Versione, ".", 2)[0]
	switch s.ID {
	case "debian":
		if maggiore != "" {
			return "Debian:" + maggiore, "Debian " + maggiore
		}
	case "ubuntu":
		if s.Versione != "" {
			e := "Ubuntu:" + s.Versione
			if strings.Contains(s.VersioneLunga, "LTS") {
				e += ":LTS"
			}
			return e, "Ubuntu " + s.Versione
		}
	case "almalinux":
		if maggiore != "" {
			return "AlmaLinux:" + maggiore, "AlmaLinux " + maggiore
		}
	case "rocky":
		if maggiore != "" {
			return "Rocky Linux:" + maggiore, "Rocky Linux " + maggiore
		}
	case "alpine":
		p := strings.Split(s.Versione, ".")
		if len(p) >= 2 {
			return "Alpine:v" + p[0] + "." + p[1], "Alpine " + p[0] + "." + p[1]
		}
	}
	return "", ""
}

// cpeServizi: i CPE (fornitore:prodotto) di NVD dei servizi più comuni,
// dal pacchetto sorgente o dal nome del pacchetto
var cpeServizi = map[string]string{
	"openssh": "openbsd:openssh", "openssh-server": "openbsd:openssh",
	"nginx": "f5:nginx", "apache2": "apache:http_server", "httpd": "apache:http_server", "apache": "apache:http_server",
	"lighttpd": "lighttpd:lighttpd", "haproxy": "haproxy:haproxy", "squid": "squid-cache:squid",
	"postfix": "postfix:postfix", "exim4": "exim:exim", "exim": "exim:exim", "dovecot": "dovecot:dovecot",
	"bind9": "isc:bind", "bind": "isc:bind", "dnsmasq": "thekelleys:dnsmasq", "unbound": "nlnetlabs:unbound",
	"samba": "samba:samba", "cups": "openprinting:cups", "avahi": "avahi:avahi",
	"mariadb": "mariadb:mariadb", "mariadb-server": "mariadb:mariadb", "mysql-server": "oracle:mysql",
	"postgresql": "postgresql:postgresql", "redis": "redis:redis", "redis-server": "redis:redis",
	"memcached": "memcached:memcached", "vsftpd": "beasts:vsftpd", "proftpd-dfsg": "proftpd:proftpd", "proftpd": "proftpd:proftpd",
	"chrony": "chrony_project:chrony", "ntp": "ntp:ntp", "ntpsec": "ntpsec:ntpsec", "rpcbind": "rpcbind_project:rpcbind",
	"nfs-utils": "linux-nfs:nfs-utils", "openvpn": "openvpn:openvpn", "strongswan": "strongswan:strongswan",
	"xrdp": "neutrinolabs:xrdp", "tigervnc": "tigervnc:tigervnc", "cockpit": "cockpit-project:cockpit",
}

// versioneOriginale: la versione originale da quella del pacchetto
// (1:9.6p1-3ubuntu13.5 → 9.6p1; 2.4.62-1~deb12u2 → 2.4.62; 9.9p2-1 → 9.9p2)
func versioneOriginale(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i > 0 {
		v = v[:i]
	}
	// +dfsg, ~ds e simili dei pacchetti Debian
	for _, sep := range []string{"+dfsg", "+ds", "~ds", "+really", "+repack"} {
		if i := strings.Index(v, sep); i > 0 {
			v = v[:i]
		}
	}
	return v
}

// eseguibileDi: il programma di un socket: /proc/PID/exe se leggibile,
// altrimenti il nome del processo nel PATH (sshd → /usr/sbin/sshd).
func eseguibileDi(k Socket) string {
	if k.PID > 0 {
		if p, err := os.Readlink("/proc/" + strconv.Itoa(k.PID) + "/exe"); err == nil {
			return strings.TrimSuffix(p, " (deleted)")
		}
	}
	if k.Process == "" || strings.ContainsAny(k.Process, "/ ") {
		return ""
	}
	if p, err := Find(k.Process); err == nil {
		return p
	}
	return ""
}

// proprietario: il pacchetto che installa il file (nome, sorgente,
// versione, gestore); ok falso se nessun gestore lo conosce.
type proprietario func(ctx context.Context, file string) (Package, bool)

func proprietarioDpkg(ctx context.Context, file string) (Package, bool) {
	// /usr/sbin/sshd e /sbin/sshd: con /usr unito dpkg conosce uno dei due
	candidati := []string{file}
	if r, err := filepath.EvalSymlinks(file); err == nil && r != file {
		candidati = append(candidati, r)
	}
	for _, c := range append([]string{}, candidati...) {
		if strings.HasPrefix(c, "/usr/") {
			candidati = append(candidati, strings.TrimPrefix(c, "/usr"))
		} else {
			candidati = append(candidati, "/usr"+c)
		}
	}
	for _, c := range candidati {
		out, err := exec.CommandContext(ctx, "dpkg-query", "-S", c).Output()
		if err != nil {
			continue
		}
		riga := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
		nome, _, ok := strings.Cut(riga, ": ")
		if !ok || strings.Contains(nome, ",") {
			continue // diversion o più pacchetti
		}
		nome = strings.TrimSpace(nome)
		out, err = exec.CommandContext(ctx, "dpkg-query", "-W", "-f", "${Version}\t${source:Package}\t${source:Version}", nome).Output()
		if err != nil {
			continue
		}
		f := strings.Split(strings.TrimSpace(string(out)), "\t")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		p := Package{Name: strings.SplitN(nome, ":", 2)[0], Version: f[0], Source: f[1], Manager: "dpkg", Upstream: versioneOriginale(f[2])}
		if f[2] != f[0] {
			p.SourceVersion = f[2]
		}
		return p, true
	}
	return Package{}, false
}

func proprietarioRpm(ctx context.Context, file string) (Package, bool) {
	out, err := exec.CommandContext(ctx, "rpm", "-qf", "--qf", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{SOURCERPM}\n", file).Output()
	if err != nil {
		return Package{}, false
	}
	f := strings.Split(strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0], "\t")
	if len(f) < 5 {
		return Package{}, false
	}
	v := f[2] + "-" + f[3]
	if f[1] != "" && f[1] != "0" {
		v = f[1] + ":" + v
	}
	// sorgente: openssh-8.7p1-38.el9.src.rpm → openssh
	src := strings.TrimSuffix(f[4], ".src.rpm")
	for i := 0; i < 2; i++ {
		if j := strings.LastIndexByte(src, '-'); j > 0 {
			src = src[:j]
		}
	}
	return Package{Name: f[0], Version: v, Source: src, Upstream: f[2], Manager: "rpm"}, true
}

func proprietarioPacman(ctx context.Context, file string) (Package, bool) {
	out, err := exec.CommandContext(ctx, "pacman", "-Qqo", file).Output()
	if err != nil {
		return Package{}, false
	}
	nome := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	out, err = exec.CommandContext(ctx, "pacman", "-Q", nome).Output()
	if err != nil {
		return Package{}, false
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return Package{}, false
	}
	return Package{Name: nome, Version: f[1], Source: nome, Upstream: versioneOriginale(f[1]), Manager: "pacman"}, true
}

// gestorePacchetti: la funzione per il gestore dei pacchetti di questa macchina.
func gestorePacchetti() proprietario {
	for _, g := range []struct {
		prog string
		f    proprietario
	}{{"dpkg-query", proprietarioDpkg}, {"rpm", proprietarioRpm}, {"pacman", proprietarioPacman}} {
		if _, err := exec.LookPath(g.prog); err == nil {
			return g.f
		}
	}
	return nil
}

var gradoEsposizione = map[string]int{"local": 0, "address": 1, "all": 2}

// LocalPackages: i pacchetti dei programmi in ascolto, uno per pacchetto.
func LocalPackages(ctx context.Context, socks []Socket) []Package {
	g := gestorePacchetti()
	if g == nil {
		return nil
	}
	eco, _ := ecosistemaOSV(leggiOSRelease("/etc/os-release"))
	perNome := map[string]*Package{}
	perFile := map[string]*Package{}
	var ordine []string
	for _, k := range socks {
		file := eseguibileDi(k)
		if file == "" {
			continue
		}
		p, visto := perFile[file]
		if !visto {
			x, ok := g(ctx, file)
			if !ok {
				perFile[file] = nil
				continue
			}
			if q := perNome[x.Name]; q != nil {
				p = q
			} else {
				x.Ecosystem = eco
				x.Exposure = k.Exposure
				p = &x
				perNome[x.Name] = p
				ordine = append(ordine, x.Name)
			}
			perFile[file] = p
		}
		if p == nil {
			continue
		}
		prog := filepath.Base(file)
		if !contiene(p.Programs, prog) {
			p.Programs = append(p.Programs, prog)
		}
		sock := k.Proto + " " + joinHostPort(k.Address, k.Port)
		if !contiene(p.Sockets, sock) {
			p.Sockets = append(p.Sockets, sock)
		}
		if gradoEsposizione[k.Exposure] > gradoEsposizione[p.Exposure] {
			p.Exposure = k.Exposure
		}
	}
	out := make([]Package, 0, len(ordine))
	for _, n := range ordine {
		out = append(out, *perNome[n])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := gradoEsposizione[out[i].Exposure], gradoEsposizione[out[j].Exposure]; a != b {
			return a > b
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func contiene(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

func joinHostPort(a string, p int) string {
	if strings.Contains(a, ":") {
		return "[" + a + "]:" + strconv.Itoa(p)
	}
	return a + ":" + strconv.Itoa(p)
}

// domandaPacchetto: la ricerca dei CVE di un pacchetto (NVD per i servizi
// noti, OSV per le distribuzioni coperte).
func domandaPacchetto(p Package, etichetta string) (domanda, bool) {
	d := domanda{Nome: p.Name + " " + p.Version}
	if c, ok := cpeServizi[p.Source]; ok && p.Upstream != "" {
		d.CPE = cpe23("cpe:/a:"+c+":"+strings.ToLower(p.Upstream), "")
	} else if c, ok := cpeServizi[p.Name]; ok && p.Upstream != "" {
		d.CPE = cpe23("cpe:/a:"+c+":"+strings.ToLower(p.Upstream), "")
	}
	if p.Ecosystem != "" {
		nome := p.Source
		// AlmaLinux, Rocky e Alpine elencano i pacchetti binari
		if p.Manager == "rpm" || strings.HasPrefix(p.Ecosystem, "Alpine") || nome == "" {
			nome = p.Name
		}
		v := p.Version
		if p.SourceVersion != "" && p.Manager == "dpkg" {
			v = p.SourceVersion
		}
		d.Distro = &pacchettoDistro{Nome: nome, Ecosistema: p.Ecosystem, Versione: v, Etichetta: etichetta}
	}
	return d, len(d.CPE) > 0 || d.Distro != nil
}

// LookupLocalCVE cerca i CVE dei pacchetti dell'audit locale.
func LookupLocalCVE(ctx context.Context, s *Scan, o CVEOptions) error {
	_, etichetta := ecosistemaOSV(leggiOSRelease("/etc/os-release"))
	c := nuovoCercatore(o)
	risposte := map[string][]CVE{}
	var primoErr error
	for i, p := range s.Packages {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		d, ok := domandaPacchetto(p, etichetta)
		if !ok {
			s.Packages[i].CVEs = nil
			continue
		}
		k := d.chiave()
		if _, gia := risposte[k]; !gia {
			if o.Progress != nil {
				o.Progress(100*float64(i)/float64(len(s.Packages)), "CVE "+p.Name)
			}
			l, err := c.cerca(ctx, k, d)
			if err != nil {
				if errors.Is(err, ErrCancelled) {
					return err
				}
				if primoErr == nil {
					primoErr = err
				}
				continue // restano i CVE di prima
			}
			risposte[k] = l
		}
		s.Packages[i].CVEs = risposte[k]
	}
	if o.Progress != nil {
		o.Progress(100, "CVE")
	}
	return primoErr
}

// cvePacchettiNuovi: CVE aperti comparsi nei pacchetti dell'audit locale.
func cvePacchettiNuovi(prev, cur *Scan) []CVERef {
	if prev.CVEChecked.IsZero() || cur.CVEChecked.IsZero() {
		return nil
	}
	prima := map[string]bool{}
	for _, p := range prev.Packages {
		for _, c := range p.CVEs {
			if !c.Fixed {
				prima[p.Name+"|"+c.ID] = true
			}
		}
	}
	var out []CVERef
	for _, p := range cur.Packages {
		for _, c := range p.CVEs {
			if !c.Fixed && !prima[p.Name+"|"+c.ID] {
				out = append(out, CVERef{Host: cur.Target, Package: p.Name, Version: p.Version, ID: c.ID, Severity: c.Severity, Score: c.Score})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}
