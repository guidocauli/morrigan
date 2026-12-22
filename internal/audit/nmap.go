// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Port scan con nmap: profili, controllo del bersaglio, avanzamento e
// lettura dell'uscita XML.

package audit

import (
	"context"
	"encoding/xml"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Profili del port scan.
const (
	ProfileDiscovery = "discovery" // solo host attivi
	ProfileQuick     = "quick"     // 100 porte più comuni, versioni leggere
	ProfileFull      = "full"      // 1000 porte, versioni, script NSE di base, sistema operativo
	// ProfileFootprint: 1000 porte, versioni con tutte le sonde, script NSE
	// sicuri (banner, certificati e cifrari TLS, HTTP, SSH, SMB, RDP…),
	// sistema operativo con i privilegi; poi l'analisi delle porte e i CVE
	ProfileFootprint = "footprint"
	// ProfileVuln: come footprint più gli script NSE "vuln", che provano le
	// vulnerabilità note: più rumorosi (possono far scattare un IDS), da
	// usare solo su macchine proprie o con l'autorizzazione
	ProfileVuln = "vuln"
)

// script NSE del footprinting: sicuri, senza rete esterna, senza forza
// bruta, DoS, fuzzing né broadcast
const scriptSicuri = "(default or safe) and not (broadcast or external or brute or dos or fuzzer or intrusive)"

// Profiles: i profili del port scan, nell'ordine dell'interfaccia.
var Profiles = []string{ProfileDiscovery, ProfileQuick, ProfileFull, ProfileFootprint, ProfileVuln}

// WithCVE dice se il profilo cerca i CVE dei servizi trovati.
func WithCVE(profile string) bool { return profile == ProfileFootprint || profile == ProfileVuln }

var (
	reBersaglio = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:/\-]*$`)
	rePorte     = regexp.MustCompile(`^[0-9TUtu:,\-]+$`)
	// intervallo alla nmap: 10.0.0.1-20, 10.0.1-3.1
	reIntervallo = regexp.MustCompile(`^[0-9.]*[0-9]-[0-9.]+$`)
	reAvanz      = regexp.MustCompile(`<taskprogress task="([^"]*)"[^>]*percent="([0-9.]+)"`)
)

// SplitTargets divide e controlla i bersagli (separati da spazi o virgole):
// indirizzi, reti CIDR, intervalli nmap (10.0.0.1-20), nomi di host.
func SplitTargets(t string) ([]string, error) {
	f := strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\n' })
	if len(f) == 0 {
		return nil, i18n.Errorf("no target")
	}
	if len(f) > 32 {
		return nil, i18n.Errorf("too many targets (at most %d)", 32)
	}
	for _, x := range f {
		// niente che nmap possa prendere per un'opzione
		if !reBersaglio.MatchString(x) {
			return nil, i18n.Errorf("invalid target: %s", x)
		}
	}
	return f, nil
}

// Ritmo applica agli argomenti di nmap il modello di tempi (2, 3 o 4) e il
// limite di pacchetti al secondo.
func Ritmo(args []string, timing string, maxRate int) []string {
	out := append([]string(nil), args...)
	if timing == "2" || timing == "3" || timing == "4" {
		for i, a := range out {
			if a == "-T4" {
				out[i] = "-T" + timing
			}
		}
	}
	if maxRate > 0 {
		out = append(out, "--max-rate", strconv.Itoa(maxRate))
	}
	return out
}

// NmapArgs costruisce gli argomenti di nmap (senza i bersagli).
func NmapArgs(profile, ports string, priv bool, targets []string) ([]string, error) {
	args := []string{"-oX", "-", "--stats-every", "2s", "-T4", "--host-timeout", "15m"}
	if ports != "" && !rePorte.MatchString(ports) {
		return nil, i18n.Errorf("invalid ports: %s", ports)
	}
	tipo := "-sT"
	if priv {
		tipo = "-sS"
	}
	// un host solo (non una rete): si scansiona anche se non risponde al ping
	singoli := true
	for _, t := range targets {
		if strings.ContainsAny(t, "/*") || reIntervallo.MatchString(t) {
			singoli = false
		}
	}
	// IPv6: nmap vuole -6 e non mescola le due famiglie
	v6, v4 := 0, 0
	for _, t := range targets {
		if strings.Contains(t, ":") {
			v6++
		} else {
			v4++
		}
	}
	if v6 > 0 && v4 > 0 {
		return nil, i18n.Errorf("IPv4 and IPv6 targets cannot be mixed in one scan")
	}
	if v6 > 0 {
		args = append(args, "-6")
	}
	switch profile {
	case ProfileDiscovery:
		args = append(args, "-sn")
		return args, nil
	case "", ProfileQuick:
		args = append(args, tipo, "-sV", "--version-light")
		if ports == "" {
			args = append(args, "--top-ports", "100")
		}
	case ProfileFull:
		args = append(args, tipo, "-sV", "-sC")
		if ports == "" {
			args = append(args, "--top-ports", "1000")
		}
		if priv {
			args = append(args, "-O", "--osscan-limit")
		}
	case ProfileFootprint, ProfileVuln:
		script := scriptSicuri
		if profile == ProfileVuln {
			script = "(" + scriptSicuri + ") or (vuln and not (dos or brute or external))"
		}
		// alcuni script (i ragni HTTP) possono girare a lungo: un limite a testa
		args = append(args, tipo, "-sV", "--version-all", "--script", script, "--script-timeout", "45s")
		if ports == "" {
			args = append(args, "--top-ports", "1000")
		}
		if priv {
			args = append(args, "-O", "--osscan-limit")
		}
	default:
		return nil, i18n.Errorf("unknown profile: %s (discovery, quick, full, footprint, vuln)", profile)
	}
	if ports != "" {
		args = append(args, "-p", ports)
	}
	if singoli && len(targets) <= 4 {
		args = append(args, "-Pn")
	}
	return args, nil
}

// --- XML di nmap -----------------------------------------------------------

type xRun struct {
	Hosts []struct {
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []struct {
			Addr   string `xml:"addr,attr"`
			Type   string `xml:"addrtype,attr"`
			Vendor string `xml:"vendor,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostnames>hostname"`
		Ports []struct {
			Proto string `xml:"protocol,attr"`
			ID    int    `xml:"portid,attr"`
			State struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name      string   `xml:"name,attr"`
				Product   string   `xml:"product,attr"`
				Version   string   `xml:"version,attr"`
				ExtraInfo string   `xml:"extrainfo,attr"`
				Tunnel    string   `xml:"tunnel,attr"`
				CPE       []string `xml:"cpe"`
			} `xml:"service"`
			Scripts []struct {
				ID     string `xml:"id,attr"`
				Output string `xml:"output,attr"`
			} `xml:"script"`
		} `xml:"ports>port"`
		OS []struct {
			Name     string `xml:"name,attr"`
			Accuracy int    `xml:"accuracy,attr"`
			Class    []struct {
				Type   string `xml:"type,attr"`
				Vendor string `xml:"vendor,attr"`
				Family string `xml:"osfamily,attr"`
			} `xml:"osclass"`
		} `xml:"os>osmatch"`
		HostScripts []struct {
			ID     string `xml:"id,attr"`
			Output string `xml:"output,attr"`
		} `xml:"hostscript>script"`
	} `xml:"host"`
}

// ParseNmapXML legge l'uscita XML di nmap.
func ParseNmapXML(b []byte) ([]Host, error) {
	// le righe di avanzamento stanno dentro il documento: xml le salta
	var r xRun
	if err := xml.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []Host
	for _, x := range r.Hosts {
		h := Host{Status: x.Status.State, Ports: []Port{}}
		for _, a := range x.Addresses {
			switch a.Type {
			case "ipv4", "ipv6":
				if h.Address == "" {
					h.Address = a.Addr
				}
			case "mac":
				h.MAC = strings.ToLower(a.Addr)
				h.Vendor = a.Vendor
			}
		}
		if len(x.Hostnames) > 0 {
			h.Hostname = x.Hostnames[0].Name
		}
		if len(x.OS) > 0 {
			h.OS = x.OS[0].Name
			if c := x.OS[0].Class; len(c) > 0 {
				h.OSType, h.OSVendor, h.OSFamily = c[0].Type, c[0].Vendor, c[0].Family
				h.Type = tipiNmap[strings.ToLower(c[0].Type)]
			}
		}
		for _, sc := range x.HostScripts {
			if h.Scripts == nil {
				h.Scripts = map[string]string{}
			}
			h.Scripts[sc.ID] = strings.TrimSpace(sc.Output)
		}
		for _, p := range x.Ports {
			q := Port{Proto: p.Proto, Port: p.ID, State: p.State.State, Service: p.Service.Name, Product: p.Service.Product, Version: p.Service.Version,
				Tunnel: p.Service.Tunnel}
			for _, c := range p.Service.CPE {
				if c = strings.TrimSpace(c); c != "" {
					q.CPE = append(q.CPE, c)
				}
			}
			if p.Service.Tunnel == "ssl" && q.Service != "" && !strings.HasSuffix(q.Service, "s") {
				q.Service = "ssl/" + q.Service
			}
			if p.Service.ExtraInfo != "" {
				q.Version = strings.TrimSpace(q.Version + " (" + p.Service.ExtraInfo + ")")
			}
			for _, s := range p.Scripts {
				if q.Scripts == nil {
					q.Scripts = map[string]string{}
				}
				q.Scripts[s.ID] = strings.TrimSpace(s.Output)
			}
			h.Ports = append(h.Ports, q)
		}
		sort.Slice(h.Ports, func(i, j int) bool {
			if h.Ports[i].Port != h.Ports[j].Port {
				return h.Ports[i].Port < h.Ports[j].Port
			}
			return h.Ports[i].Proto < h.Ports[j].Proto
		})
		if h.Address != "" {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].Address, out[j].Address) })
	return out, nil
}

// scanPorts esegue nmap e ne legge i risultati.
func scanPorts(ctx context.Context, targets []string, profile, ports string, priv bool, progress func(float64, string), s *Scan) ([]Host, error) {
	args, err := NmapArgs(profile, ports, priv, targets)
	if err != nil {
		return nil, err
	}
	args = Ritmo(args, s.Timing, s.MaxRate)
	args = append(args, targets...)
	s.Command = "nmap " + strings.Join(args, " ")
	out, err := execTool(ctx, priv, func(l string) {
		if m := reAvanz.FindStringSubmatch(l); m != nil && progress != nil {
			p, _ := strconv.ParseFloat(m[2], 64)
			progress(p, m[1])
		}
	}, "nmap", args...)
	if err != nil {
		return nil, err
	}
	return ParseNmapXML(out)
}
