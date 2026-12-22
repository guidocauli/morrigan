// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Esportazione degli elenchi verso i client di connessione:
//
//	remmina  un file .remmina per connessione (SSH, RDP, VNC): in una
//	         cartella (quella di Remmina, ~/.local/share/remmina, li mostra
//	         subito) o in un archivio .zip
//	monarch  voci [host."nome"] di hosts.toml, l'inventario degli host di
//	         Core:WM e Monarch: tutti i dispositivi, con tipo e note
//	rexdesk  l'esportazione di RexDesk (.json, «Importa» → RexDesk): le
//	         connessioni SSH, RDP e VNC nel gruppo Morrigan/<rete>
//
// Le connessioni vengono dai servizi trovati: le porte aperte dello scan
// delle porte, i servizi annunciati (mDNS) della scoperta della rete; senza
// servizi noti, dal tipo e dal sistema (Windows: RDP; computer, server,
// router, NAS…: SSH). Utenti e password non ci sono: li chiedono i client.

package audit

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Connessione: un modo di raggiungere un host.
type Connessione struct {
	Protocollo string // ssh, rdp, vnc, https, http, ftp
	Porta      int
	Dedotta    bool // dal tipo o dal sistema, non da un servizio trovato
}

// Bersaglio: un host o dispositivo dell'elenco con le sue connessioni.
type Bersaglio struct {
	Nome        string
	Indirizzo   string
	Tipo        string
	MAC         string
	Descrizione string // marca, modello, sistema
	Connessioni []Connessione
}

var portaDefault = map[string]int{"ssh": 22, "rdp": 3389, "vnc": 5900, "https": 443, "http": 80, "ftp": 21}

// protocolloPorta: il protocollo di una porta aperta (dal servizio di nmap,
// altrimenti dal numero)
func protocolloPorta(p Port) string {
	s := strings.ToLower(p.Service)
	switch {
	case s == "ssh" || (s == "" && p.Port == 22):
		return "ssh"
	case s == "ms-wbt-server" || s == "rdp" || (s == "" && p.Port == 3389):
		return "rdp"
	case strings.HasPrefix(s, "vnc") || (s == "" && p.Port >= 5900 && p.Port <= 5909):
		return "vnc"
	case s == "https" || s == "https-alt" || ((s == "http" || s == "http-proxy" || s == "http-alt") && p.Tunnel == "ssl") || (s == "" && (p.Port == 443 || p.Port == 8443)):
		return "https"
	case s == "http" || s == "http-proxy" || s == "http-alt" || (s == "" && (p.Port == 80 || p.Port == 8080)):
		return "http"
	case s == "ftp" || (s == "" && p.Port == 21):
		return "ftp"
	}
	return ""
}

// ordine dei protocolli: il primo è quello principale
var ordineProto = map[string]int{"ssh": 0, "rdp": 1, "vnc": 2, "https": 3, "http": 4, "ftp": 5}

func aggiungiConn(l []Connessione, c Connessione) []Connessione {
	for _, x := range l {
		if x == c {
			return l
		}
	}
	return append(l, c)
}

func ordinaConn(l []Connessione) {
	sort.SliceStable(l, func(i, j int) bool {
		if ordineProto[l[i].Protocollo] != ordineProto[l[j].Protocollo] {
			return ordineProto[l[i].Protocollo] < ordineProto[l[j].Protocollo]
		}
		return l[i].Porta < l[j].Porta
	})
}

// dedotte: le connessioni dal tipo e dal sistema, quando non si conosce
// nessun servizio (la scoperta della rete non apre porte)
func dedotte(tipo, so string) []Connessione {
	so = strings.ToLower(so)
	switch {
	case strings.Contains(so, "windows"):
		return []Connessione{{"rdp", 3389, true}}
	case tipo == TipoComputer || tipo == TipoServer || tipo == TipoNAS || tipo == TipoRouter || tipo == TipoFirewall ||
		tipo == TipoSwitch || tipo == TipoVM || tipo == TipoSBC || strings.Contains(so, "linux") || strings.Contains(so, "bsd"):
		return []Connessione{{"ssh", 22, true}}
	}
	return nil
}

// Bersagli: gli host (scan delle porte) o i dispositivi (scoperta della
// rete) dello scan, con le connessioni.
func Bersagli(s *Scan) []Bersaglio {
	var out []Bersaglio
	switch s.Kind {
	case KindPorts:
		for _, h := range s.Hosts {
			b := Bersaglio{Nome: primo(h.Name, h.Hostname, h.Address), Indirizzo: h.Address, Tipo: h.Type, MAC: h.MAC,
				Descrizione: unisciTesti(h.OSVendor, h.OS, h.Vendor)}
			for _, p := range h.Ports {
				if p.State != "open" {
					continue
				}
				if pr := protocolloPorta(p); pr != "" {
					b.Connessioni = aggiungiConn(b.Connessioni, Connessione{pr, p.Port, false})
				}
			}
			ordinaConn(b.Connessioni)
			out = append(out, b)
		}
	case KindARP:
		for _, d := range s.Devices {
			b := Bersaglio{Nome: primo(d.Name, d.Hostname, strings.TrimSpace(d.Brand+" "+d.Model), d.IP), Indirizzo: d.IP, Tipo: d.Type,
				MAC: d.MAC, Descrizione: unisciTesti(strings.TrimSpace(d.Brand+" "+d.Model), d.OS, d.Vendor)}
			for _, sv := range d.Services {
				switch sv {
				case "_ssh._tcp", "_sftp-ssh._tcp":
					b.Connessioni = aggiungiConn(b.Connessioni, Connessione{"ssh", 22, false})
				case "_rfb._tcp":
					b.Connessioni = aggiungiConn(b.Connessioni, Connessione{"vnc", 5900, false})
				case "_rdp._tcp":
					b.Connessioni = aggiungiConn(b.Connessioni, Connessione{"rdp", 3389, false})
				case "_https._tcp":
					b.Connessioni = aggiungiConn(b.Connessioni, Connessione{"https", 443, false})
				case "_http._tcp":
					b.Connessioni = aggiungiConn(b.Connessioni, Connessione{"http", 80, false})
				}
			}
			// i soli servizi web (stampanti, telecamere) non dicono come
			// amministrare un computer: si aggiunge quel che dice il tipo
			solo := true
			for _, c := range b.Connessioni {
				if c.Protocollo == "ssh" || c.Protocollo == "rdp" || c.Protocollo == "vnc" {
					solo = false
				}
			}
			if solo {
				for _, c := range dedotte(d.Type, d.OS) {
					b.Connessioni = aggiungiConn(b.Connessioni, c)
				}
			}
			ordinaConn(b.Connessioni)
			out = append(out, b)
		}
	}
	return out
}

func primo(v ...string) string {
	for _, x := range v {
		if x = strings.TrimSpace(x); x != "" {
			return x
		}
	}
	return ""
}

func unisciTesti(v ...string) string {
	var l []string
	visti := map[string]bool{}
	for _, x := range v {
		x = strings.TrimSpace(x)
		if x != "" && !visti[strings.ToLower(x)] {
			visti[strings.ToLower(x)] = true
			l = append(l, x)
		}
	}
	return strings.Join(l, " · ")
}

// pulisci: i caratteri di controllo (i nomi vengono dalla rete) via
func pulisci(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// gruppoTarget: il bersaglio dello scan come nome di gruppo; «/» separa i
// livelli dei gruppi in Remmina e RexDesk (192.168.1.0/24 → 192.168.1.0-24)
func gruppoTarget(t string) string {
	t = strings.TrimSpace(strings.NewReplacer("/", "-", "\\", "-").Replace(pulisci(t)))
	if t == "" {
		t = "scan"
	}
	return t
}

// desktop: le connessioni che Remmina e RexDesk aprono (SSH, RDP, VNC)
func desktop(l []Connessione) []Connessione {
	var out []Connessione
	for _, c := range l {
		if _, ok := protoRemmina[c.Protocollo]; ok {
			out = append(out, c)
		}
	}
	return out
}

// nomiUnici: lo stesso nome per due bersagli diversi prende un suffisso
func nomiUnici(l []Bersaglio) {
	visti := map[string]int{}
	for i := range l {
		n := pulisci(l[i].Nome)
		k := strings.ToLower(n)
		visti[k]++
		if visti[k] > 1 {
			n = fmt.Sprintf("%s (%s)", n, l[i].Indirizzo)
		}
		l[i].Nome = n
	}
}

// --- Remmina ---------------------------------------------------------------------

var nonFile = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

var protoRemmina = map[string]string{"ssh": "SSH", "rdp": "RDP", "vnc": "VNC"}

// FileRemmina: nome del file → contenuto, un profilo per connessione SSH,
// RDP o VNC. Nomi fissi per host e protocollo: esportare di nuovo aggiorna
// gli stessi profili.
func FileRemmina(s *Scan) map[string][]byte {
	l := Bersagli(s)
	nomiUnici(l)
	// Morrigan e sotto la rete (Remmina fa i sottogruppi con «/»)
	gruppo := "Morrigan/" + gruppoTarget(s.Target)
	out := map[string][]byte{}
	for _, b := range l {
		conn := desktop(b.Connessioni)
		for _, c := range conn {
			p := protoRemmina[c.Protocollo]
			nome := b.Nome
			if len(conn) > 1 {
				nome += " (" + p + ")"
			}
			server := hostPorta(b.Indirizzo, c.Porta, portaDefault[c.Protocollo])
			var t strings.Builder
			fmt.Fprintf(&t, "[remmina]\nname=%s\ngroup=%s\nprotocol=%s\nserver=%s\n", nome, gruppo, p, server)
			if c.Protocollo == "ssh" {
				t.WriteString("ssh_auth=0\n")
			}
			fmt.Fprintf(&t, "notes_text=%s\n", strings.ReplaceAll(unisciTesti("Morrigan", NomeTipo(b.Tipo), b.Descrizione, b.MAC), "\n", " "))
			f := "morrigan_" + strings.ToLower(p) + "_" + strings.Trim(nonFile.ReplaceAllString(b.Indirizzo, "-"), "-") +
				"_" + strconv.Itoa(c.Porta) + ".remmina"
			out[f] = []byte(t.String())
		}
	}
	return out
}

func hostPorta(h string, p, def int) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		h = "[" + h + "]" // IPv6
	}
	if p == 0 || p == def {
		return h
	}
	return h + ":" + strconv.Itoa(p)
}

// CartellaRemmina: dove Remmina tiene i profili (la prima che esiste), o ""
func CartellaRemmina() string {
	casa, _ := os.UserHomeDir()
	dati := os.Getenv("XDG_DATA_HOME")
	if dati == "" && casa != "" {
		dati = filepath.Join(casa, ".local", "share")
	}
	for _, d := range []string{
		filepath.Join(dati, "remmina"),
		filepath.Join(casa, ".var", "app", "org.remmina.Remmina", "data", "remmina"), // Flatpak
		filepath.Join(casa, "snap", "remmina", "current", ".local", "share", "remmina"),
	} {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return d
		}
	}
	return ""
}

// ScriviRemmina scrive i profili nella cartella; restituisce quanti.
func ScriviRemmina(s *Scan, dir string) (int, error) {
	f := FileRemmina(s)
	for n, b := range f {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			return 0, err
		}
	}
	return len(f), nil
}

func zipRemmina(s *Scan) ([]byte, error) {
	f := FileRemmina(s)
	nomi := make([]string, 0, len(f))
	for n := range f {
		nomi = append(nomi, n)
	}
	sort.Strings(nomi)
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, n := range nomi {
		w, err := z.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: s.Started})
		if err != nil {
			return nil, err
		}
		w.Write(f[n])
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// --- Monarch (hosts.toml di Core:WM) --------------------------------------------------

// tomlStr: stringa TOML di base (gli escape di TOML, non quelli di Go)
func tomlStr(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// esportaMonarch: le voci [host."nome"] di hosts.toml per tutti i
// dispositivi; il protocollo è il primo che Core:WM apre (ssh, https,
// http, ftp), la porta se non è quella del protocollo.
func esportaMonarch(s *Scan) []byte {
	l := Bersagli(s)
	nomiUnici(l)
	var b strings.Builder
	fmt.Fprintf(&b, "# Morrigan — %s (%s, %s)\n", pulisci(s.Target), s.Started.Format("2006-01-02 15:04"), pulisci(s.Machine))
	fmt.Fprintf(&b, "# %s\n", i18n.T("ui.mr_esp_monarch_nota"))
	gruppo := "morrigan"
	for _, x := range l {
		fmt.Fprintf(&b, "\n[host.%s]\naddress = %s\n", tomlStr(x.Nome), tomlStr(x.Indirizzo))
		for _, c := range x.Connessioni {
			if c.Protocollo == "rdp" || c.Protocollo == "vnc" {
				continue // Core:WM non apre desktop remoti
			}
			if c.Protocollo != "ssh" {
				fmt.Fprintf(&b, "protocol = %s\n", tomlStr(c.Protocollo))
			}
			if c.Porta != portaDefault[c.Protocollo] {
				fmt.Fprintf(&b, "port = %d\n", c.Porta)
			}
			break
		}
		if x.Tipo != "" {
			fmt.Fprintf(&b, "type = %s\n", tomlStr(x.Tipo))
		}
		fmt.Fprintf(&b, "group = %s\n", tomlStr(gruppo))
		var note []string
		if x.Descrizione != "" {
			note = append(note, pulisci(x.Descrizione))
		}
		if x.MAC != "" {
			note = append(note, "MAC "+x.MAC)
		}
		var servizi []string
		for _, c := range x.Connessioni {
			if !c.Dedotta { // solo i servizi trovati davvero
				servizi = append(servizi, c.Protocollo+"/"+strconv.Itoa(c.Porta))
			}
		}
		if len(servizi) > 0 {
			note = append(note, strings.Join(servizi, " "))
		}
		note = append(note, "Morrigan "+s.Started.Format("2006-01-02"))
		fmt.Fprintf(&b, "notes = %s\n", tomlStr(strings.Join(note, " · ")))
	}
	return []byte(b.String())
}

// --- RexDesk ----------------------------------------------------------------------------

type rexDefaults struct {
	SSHPort int `json:"ssh_port,omitempty"`
}

type rexGruppo struct {
	Name        string      `json:"name"`
	Parent      string      `json:"parent,omitempty"`
	Description string      `json:"description,omitempty"`
	Defaults    rexDefaults `json:"defaults"`
}

type rexServer struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Protocol    string   `json:"protocol"`
	Host        string   `json:"host"`
	Port        int      `json:"port,omitempty"`
	Groups      []string `json:"groups"`
	Tags        []string `json:"tags,omitempty"`
	Source      string   `json:"source"`
	rexDefaults
}

// esportaRexDesk: il formato di «Esporta» di RexDesk (format "rexdesk",
// version 1), che RexDesk reimporta; un server per connessione SSH, RDP o
// VNC, nel gruppo «Morrigan/<rete>».
func esportaRexDesk(s *Scan) ([]byte, error) {
	l := Bersagli(s)
	nomiUnici(l)
	// RexDesk: un gruppo è un nome con il suo genitore (Morrigan › rete)
	gruppo := gruppoTarget(s.Target)
	ex := struct {
		Format  string      `json:"format"`
		Version int         `json:"version"`
		Groups  []rexGruppo `json:"groups"`
		Servers []rexServer `json:"servers"`
	}{Format: "rexdesk", Version: 1, Servers: []rexServer{},
		Groups: []rexGruppo{{Name: "Morrigan"}, {Name: gruppo, Parent: "Morrigan", Description: "Morrigan " + s.Started.Format("2006-01-02 15:04")}}}
	for _, b := range l {
		var tags []string
		if b.Tipo != "" {
			tags = append(tags, b.Tipo)
		}
		conn := desktop(b.Connessioni)
		for _, c := range conn {
			nome := b.Nome
			if len(conn) > 1 {
				nome += " (" + strings.ToUpper(c.Protocollo) + ")"
			}
			x := rexServer{
				ID:   "morrigan-" + c.Protocollo + "-" + strings.Trim(nonFile.ReplaceAllString(b.Indirizzo, "-"), "-") + "-" + strconv.Itoa(c.Porta),
				Name: nome, Description: unisciTesti(NomeTipo(b.Tipo), b.Descrizione, b.MAC),
				Protocol: c.Protocollo, Host: b.Indirizzo, Groups: []string{gruppo}, Tags: tags, Source: "morrigan",
			}
			// SSH usa ssh_port, gli altri port (come in RexDesk)
			if c.Protocollo == "ssh" {
				if c.Porta != 22 {
					x.SSHPort = c.Porta
				}
			} else if c.Porta != portaDefault[c.Protocollo] {
				x.Port = c.Porta
			}
			ex.Servers = append(ex.Servers, x)
		}
	}
	return json.MarshalIndent(ex, "", "  ")
}
