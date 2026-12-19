// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Le dipendenze di Morrigan su questo sistema: quali programmi servono
// (necessari, consigliati, facoltativi), a cosa servono, se ci sono, e il
// comando per installare quelli che mancano con il gestore dei pacchetti
// di questa macchina. Lo usano "morrigan deps" e la pagina Dipendenze.

package deps

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/osint"
)

// Ruoli
const (
	Necessaria  = "required"
	Consigliata = "recommended"
	Facoltativa = "optional"
)

// Dipendenza: un programma (o un file) e come averlo
type Dipendenza struct {
	ID       string `json:"id"`
	Nome     string `json:"name"`
	Ruolo    string `json:"role"`
	Funzione string `json:"feature"` // chiave dei testi: deps_f_<id>
	Presente bool   `json:"present"`
	Percorso string `json:"path,omitempty"`
	// Pacchetto: il nome per il gestore di questa macchina ("" se non c'è)
	Pacchetto string `json:"package,omitempty"`
	// Comando: per installarla qui ("" se non si sa)
	Comando string `json:"command,omitempty"`
	// Nota: come averla quando non c'è un pacchetto (chiave dei testi)
	Nota string `json:"note,omitempty"`
}

// definizione: programmi alternativi, sistemi, pacchetti per gestore
type definizione struct {
	id        string
	nome      string
	ruolo     string
	programmi []string          // basta uno
	sistemi   []string          // vuoto: tutti; "unix": tutti tranne Windows
	pacchetti map[string]string // gestore → pacchetto ("-": nessuno)
	generico  string            // comando quando il gestore non ha il pacchetto
	nota      string
	file      func() string // dipendenza che è un file (database)
}

var tutti = map[string]string{"apt": "", "dnf": "", "yum": "", "pacman": "", "zypper": "", "apk": "", "xbps": "",
	"pkg": "", "pkg_add": "", "pkgin": "", "brew": "", "winget": ""}

func uguali(nome string, eccezioni map[string]string) map[string]string {
	m := map[string]string{}
	for k := range tutti {
		m[k] = nome
	}
	for k, v := range eccezioni {
		m[k] = v
	}
	return m
}

func definizioni() []definizione {
	return []definizione{
		{id: "nmap", nome: "nmap", ruolo: Necessaria, programmi: []string{"nmap"},
			pacchetti: uguali("nmap", map[string]string{"winget": "Insecure.Nmap"})},
		{id: "npcap", nome: "Npcap", ruolo: Necessaria, sistemi: []string{"windows"},
			pacchetti: map[string]string{"winget": "Insecure.Npcap"}, nota: "deps_n_npcap",
			file: func() string {
				p := filepath.Join(os.Getenv("SystemRoot"), "System32", "Npcap")
				if _, err := os.Stat(p); err == nil {
					return p
				}
				return ""
			}},
		{id: "arp-scan", nome: "arp-scan", ruolo: Consigliata, programmi: []string{"arp-scan"}, sistemi: []string{"unix"},
			pacchetti: uguali("arp-scan", map[string]string{"winget": "-"})},
		{id: "privileges", nome: "pkexec / doas / sudo", ruolo: Consigliata, programmi: []string{"pkexec", "doas", "sudo"},
			sistemi: []string{"linux", "freebsd", "openbsd", "netbsd"},
			pacchetti: map[string]string{"apt": "pkexec", "dnf": "polkit", "yum": "polkit", "pacman": "polkit", "zypper": "polkit",
				"apk": "doas", "xbps": "polkit", "pkg": "sudo", "pkg_add": "-", "pkgin": "sudo"}},
		{id: "notify", nome: "notify-send", ruolo: Facoltativa, programmi: []string{"notify-send"},
			sistemi: []string{"linux", "freebsd", "openbsd", "netbsd"},
			pacchetti: map[string]string{"apt": "libnotify-bin", "dnf": "libnotify", "yum": "libnotify", "pacman": "libnotify",
				"zypper": "libnotify-tools", "apk": "libnotify", "xbps": "libnotify", "pkg": "libnotify", "pkg_add": "libnotify", "pkgin": "libnotify"}},
		{id: "journal", nome: "journalctl", ruolo: Facoltativa, programmi: []string{"journalctl"}, sistemi: []string{"linux"},
			pacchetti: map[string]string{"apt": "systemd", "dnf": "systemd", "yum": "systemd", "pacman": "systemd", "zypper": "systemd"},
			nota:      "deps_n_journal"},
		{id: "dnstwist", nome: "dnstwist", ruolo: Facoltativa, programmi: []string{"dnstwist"},
			pacchetti: map[string]string{"apt": "dnstwist", "brew": "dnstwist"}, generico: "pipx install dnstwist"},
		{id: "subfinder", nome: "subfinder", ruolo: Facoltativa, programmi: []string{"subfinder"},
			pacchetti: map[string]string{"brew": "subfinder", "pkg": "subfinder"},
			generico:  "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
		{id: "ipa", nome: "ipa (FreeIPA)", ruolo: Facoltativa, programmi: []string{"ipa"}, sistemi: []string{"linux"},
			pacchetti: map[string]string{"apt": "freeipa-client", "dnf": "ipa-client", "yum": "ipa-client", "pacman": "-"}},
		{id: "dnsadm", nome: "dnsadm (DNSDesk)", ruolo: Facoltativa, programmi: []string{"dnsadm"},
			nota: "deps_n_dnsadm"},
		{id: "geoip", nome: "GeoLite2 / DB-IP (mmdb)", ruolo: Facoltativa, nota: "deps_n_geoip",
			pacchetti: map[string]string{"apt": "geoipupdate", "dnf": "geoipupdate", "yum": "geoipupdate", "pacman": "geoipupdate",
				"zypper": "geoipupdate", "brew": "geoipupdate", "pkg": "geoipupdate"},
			file: func() string {
				if p := osint.TrovaGeoDB(&osint.ConfigAccessi{}); p != "" {
					return p
				}
				return osint.TrovaASNDB()
			}},
	}
}

// Gestore: il gestore dei pacchetti di questa macchina ("" se nessuno noto)
func Gestore() string {
	switch runtime.GOOS {
	case "windows":
		if cerca("winget") {
			return "winget"
		}
		return ""
	case "darwin":
		if cerca("brew") {
			return "brew"
		}
		return ""
	case "freebsd":
		return "pkg"
	case "openbsd":
		return "pkg_add"
	case "netbsd":
		return "pkgin"
	}
	for _, g := range [][2]string{{"apt-get", "apt"}, {"dnf", "dnf"}, {"yum", "yum"}, {"pacman", "pacman"},
		{"zypper", "zypper"}, {"apk", "apk"}, {"xbps-install", "xbps"}} {
		if cerca(g[0]) {
			return g[1]
		}
	}
	return ""
}

var cercaProgramma = func(p string) (string, error) { return audit.Find(p) }

func cerca(p string) bool {
	if _, err := exec.LookPath(p); err == nil {
		return true
	}
	_, err := cercaProgramma(p)
	return err == nil
}

// ComandoInstalla: il comando per installare i pacchetti con il gestore
func ComandoInstalla(gestore string, pacchetti []string) string {
	if len(pacchetti) == 0 {
		return ""
	}
	p := strings.Join(pacchetti, " ")
	switch gestore {
	case "apt":
		return "sudo apt install " + p
	case "dnf", "yum":
		return "sudo " + gestore + " install " + p
	case "pacman":
		return "sudo pacman -S --needed " + p
	case "zypper":
		return "sudo zypper install " + p
	case "apk":
		return "doas apk add " + p
	case "xbps":
		return "sudo xbps-install " + p
	case "pkg":
		return "sudo pkg install " + p
	case "pkg_add":
		return "doas pkg_add " + p
	case "pkgin":
		return "sudo pkgin install " + p
	case "brew":
		return "brew install " + p
	case "winget":
		l := make([]string, len(pacchetti))
		for i, x := range pacchetti {
			l[i] = "winget install -e --id " + x
		}
		return strings.Join(l, "; ")
	}
	return ""
}

func valeQui(sistemi []string) bool {
	if len(sistemi) == 0 {
		return true
	}
	for _, s := range sistemi {
		if s == runtime.GOOS || (s == "unix" && runtime.GOOS != "windows") {
			return true
		}
	}
	return false
}

// Controlla: le dipendenze di questo sistema, nell'ordine necessarie,
// consigliate, facoltative
func Controlla() []Dipendenza {
	g := Gestore()
	var out []Dipendenza
	for _, d := range definizioni() {
		if !valeQui(d.sistemi) {
			continue
		}
		x := Dipendenza{ID: d.id, Nome: d.nome, Ruolo: d.ruolo, Funzione: "deps_f_" + strings.ReplaceAll(d.id, "-", "_"), Nota: d.nota}
		if d.file != nil {
			x.Percorso = d.file()
		}
		for _, p := range d.programmi {
			if q, err := exec.LookPath(p); err == nil {
				x.Percorso = q
				break
			}
			if q, err := cercaProgramma(p); err == nil {
				x.Percorso = q
				break
			}
		}
		x.Presente = x.Percorso != ""
		if pk := d.pacchetti[g]; pk != "" && pk != "-" {
			x.Pacchetto = pk
			x.Comando = ComandoInstalla(g, []string{pk})
		} else if d.generico != "" {
			x.Comando = d.generico
		}
		out = append(out, x)
	}
	ordine := map[string]int{Necessaria: 0, Consigliata: 1, Facoltativa: 2}
	sort.SliceStable(out, func(i, j int) bool { return ordine[out[i].Ruolo] < ordine[out[j].Ruolo] })
	return out
}

// Mancanti: il comando per installare tutte quelle che mancano (fino al
// ruolo dato: Necessaria, Consigliata o Facoltativa), con un solo comando
// del gestore; più gli altri comandi per quelle senza pacchetto
func Mancanti(l []Dipendenza, finoA string) []string {
	ordine := map[string]int{Necessaria: 0, Consigliata: 1, Facoltativa: 2}
	var pk, altri []string
	for _, d := range l {
		if d.Presente || ordine[d.Ruolo] > ordine[finoA] {
			continue
		}
		if d.Pacchetto != "" {
			pk = append(pk, d.Pacchetto)
		} else if d.Comando != "" {
			altri = append(altri, d.Comando)
		}
	}
	var out []string
	if c := ComandoInstalla(Gestore(), pk); c != "" {
		out = append(out, c)
	}
	return append(out, altri...)
}
