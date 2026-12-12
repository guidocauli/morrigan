// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Modulo Esposizione (passivo): come vedono gli indirizzi del perimetro i
// motori di ricerca di Internet. Shodan InternetDB senza chiave (porte,
// CPE, etichette, CVE note); Censys con la chiave (servizi per porta;
// piano gratuito: 100 crediti al mese, uno per host, per questo c'è un
// tetto per esecuzione). Il confronto con l'ultimo port scan interno dello
// stesso indirizzo e con i suoi CVE dà le priorità: la stessa CVE vista da
// dentro e da fuori è la prima da correggere.

package osint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/guidocauli/morrigan/internal/audit"
)

// MaxCensys: host chiesti a Censys per esecuzione (crediti).
var MaxCensys = 25

// porte che da Internet non dovrebbero vedersi, con la gravità
var porteRischiose = map[int]struct {
	nome, sev string
}{
	23: {"telnet", audit.Critical}, 445: {"smb", audit.Critical}, 139: {"netbios", audit.Critical},
	3389: {"rdp", audit.Warning}, 5900: {"vnc", audit.Critical}, 2375: {"docker", audit.Critical},
	2379: {"etcd", audit.Critical}, 10250: {"kubelet", audit.Critical}, 6443: {"kubernetes", audit.Warning},
	3306: {"mysql", audit.Critical}, 5432: {"postgresql", audit.Critical}, 1433: {"mssql", audit.Critical},
	1521: {"oracle", audit.Critical}, 27017: {"mongodb", audit.Critical}, 6379: {"redis", audit.Critical},
	9200: {"elasticsearch", audit.Critical}, 11211: {"memcached", audit.Critical}, 5984: {"couchdb", audit.Critical},
	161: {"snmp", audit.Warning}, 111: {"rpcbind", audit.Warning}, 2049: {"nfs", audit.Critical},
	21: {"ftp", audit.Warning}, 69: {"tftp", audit.Warning}, 873: {"rsync", audit.Warning},
	8080: {"http-alt", audit.Info}, 9090: {"admin", audit.Info}, 8006: {"proxmox", audit.Warning},
	623: {"ipmi", audit.Critical}, 5985: {"winrm", audit.Warning}, 5986: {"winrm", audit.Warning},
}

// etichette di InternetDB che contano
var etichetteRischiose = map[string]string{
	"malware": audit.Critical, "doublepulsar": audit.Critical, "ssh-bad-key": audit.Critical,
	"eol-os": audit.Warning, "eol-product": audit.Warning,
}

// indirizziDaGuardare: gli IP pubblici del perimetro (con le reti
// dichiarate), altrimenti quelli dei nomi del perimetro.
func indirizziDaGuardare(e *Esecuzione) map[string][]string {
	out := map[string][]string{}
	for _, n := range e.NomiOrdinati() {
		if !n.InPerimeter {
			continue
		}
		for _, a := range append(append([]string{}, n.A...), n.AAAA...) {
			ip := net.ParseIP(a)
			if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			// con reti o ASN dichiarati: solo indirizzi del perimetro
			if (len(e.Per.reti) > 0 || len(e.prefissi) > 0) && !e.Per.IPInPerimeter(ip, e.prefissi) {
				continue
			}
			out[a] = aggiungi(out[a], n.Name)
		}
	}
	// gli indirizzi singoli dichiarati nel perimetro
	for _, r := range e.Per.reti {
		if o, b := r.Mask.Size(); o == b {
			s := r.IP.String()
			if _, c := out[s]; !c {
				out[s] = nil
			}
		}
	}
	return out
}

func moduloEsposizione(ctx context.Context, e *Esecuzione) (int, error) {
	if err := caricaPrefissi(ctx, e); err != nil && errors.Is(err, audit.ErrCancelled) {
		return 0, err
	}
	ips := indirizziDaGuardare(e)
	lista := make([]string, 0, len(ips))
	for ip := range ips {
		lista = append(lista, ip)
	}
	sort.Strings(lista)
	if len(lista) > MaxIndirizzi {
		lista = lista[:MaxIndirizzi]
	}
	chiaveCensys := Key(e.Dir, "censys")
	chiestiCensys := 0
	interni := scanInterni()
	for i, ip := range lista {
		e.Avanza(float64(i)/float64(len(lista)), ip)
		x := audit.Exposed{IP: ip, Names: ips[ip]}
		var d struct {
			CPEs      []string `json:"cpes"`
			Hostnames []string `json:"hostnames"`
			Ports     []int    `json:"ports"`
			Tags      []string `json:"tags"`
			Vulns     []string `json:"vulns"`
			Detail    string   `json:"detail"`
		}
		err := e.Rete.JSON(ctx, Richiesta{Fonte: "internetdb", URL: Basi["internetdb"] + "/" + ip}, &d)
		switch {
		case errors.Is(err, audit.ErrCancelled):
			return i, err
		case err == nil && d.Detail == "":
			x.Ports, x.CPEs, x.Tags, x.Vulns, x.Hostnames = d.Ports, d.CPEs, d.Tags, d.Vulns, d.Hostnames
			x.Sources = append(x.Sources, "internetdb")
		}
		if chiaveCensys != "" && chiestiCensys < MaxCensys {
			chiestiCensys++
			if servizi, err := censysHost(ctx, e, chiaveCensys, ip); err == nil {
				x.Services = servizi
				x.Sources = append(x.Sources, "censys")
				for k := range servizi {
					if p, err := strconv.Atoi(strings.SplitN(k, "/", 2)[0]); err == nil && !contieneInt(x.Ports, p) {
						x.Ports = append(x.Ports, p)
					}
				}
			} else if errors.Is(err, audit.ErrCancelled) {
				return i, err
			} else if errors.Is(err, ErrChiave) {
				chiaveCensys = "" // inutile riprovare con gli altri
			}
		}
		if len(x.Sources) == 0 {
			continue
		}
		sort.Ints(x.Ports)
		e.Ris.Exposed = append(e.Ris.Exposed, x)
		valutaEsposizione(e, x, interni[ip])
	}
	return len(e.Ris.Exposed), nil
}

func contieneInt(l []int, x int) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// valutaEsposizione: i rilievi di un indirizzo, con il port scan interno.
func valutaEsposizione(e *Esecuzione, x audit.Exposed, interno *audit.Host) {
	chi := x.IP
	if len(x.Names) > 0 {
		chi = x.Names[0] + " (" + x.IP + ")"
	}
	for _, p := range x.Ports {
		if r, ok := porteRischiose[p]; ok {
			e.Rilievo("x_exposed_port", r.sev, x.IP+"|"+strconv.Itoa(p), chi, strconv.Itoa(p), r.nome)
		}
	}
	for _, t := range x.Tags {
		if sev, ok := etichetteRischiose[t]; ok {
			e.Rilievo("x_exposed_tag", sev, x.IP+"|"+t, chi, t)
		}
	}
	// CVE: da fuori, e quelle che anche il port scan interno ha trovato
	if len(x.Vulns) > 0 {
		interne := map[string]bool{}
		if interno != nil {
			for _, p := range interno.Ports {
				for _, c := range p.CVEs {
					if !c.Fixed {
						interne[c.ID] = true
					}
				}
			}
		}
		var entrambe []string
		for _, v := range x.Vulns {
			if interne[v] {
				entrambe = append(entrambe, v)
			}
		}
		if len(entrambe) > 0 {
			e.Rilievo("x_cve_both", audit.Critical, x.IP, chi, strconv.Itoa(len(entrambe)), primi(entrambe, 5))
		} else {
			e.Rilievo("x_exposed_cve", audit.Warning, x.IP, chi, strconv.Itoa(len(x.Vulns)), primi(x.Vulns, 5))
		}
	}
	// porte viste da fuori e dal port scan interno
	if interno != nil {
		dentro := map[int]bool{}
		for _, p := range interno.Ports {
			if p.State == "open" {
				dentro[p.Port] = true
			}
		}
		var soloFuori []string
		for _, p := range x.Ports {
			if !dentro[p] {
				soloFuori = append(soloFuori, strconv.Itoa(p))
			}
		}
		if len(soloFuori) > 0 {
			e.Rilievo("x_port_mismatch", audit.Info, x.IP, chi, strings.Join(soloFuori, ", "))
		}
	}
}

func primi(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, ", ")
	}
	return strings.Join(l[:n], ", ") + fmt.Sprintf(" (+%d)", len(l)-n)
}

// scanInterni: per ogni IP l'host dell'ultimo port scan dello storico che
// lo ha visto attivo.
func scanInterni() map[string]*audit.Host {
	out := map[string]*audit.Host{}
	st, err := audit.History()
	if err != nil {
		return out
	}
	// lo storico è dal più nuovo al più vecchio: si legge al contrario,
	// così i più nuovi sovrascrivono
	for i := len(st) - 1; i >= 0; i-- {
		s := st[i]
		if s.Kind != audit.KindPorts || s.Error != "" {
			continue
		}
		scan, err := audit.Load(s.ID)
		if err != nil {
			continue
		}
		for i := range scan.Hosts {
			h := scan.Hosts[i]
			if h.Status == "up" {
				out[h.Address] = &h
			}
		}
	}
	return out
}

// censysHost: i servizi di un host secondo Censys (API della piattaforma).
func censysHost(ctx context.Context, e *Esecuzione, chiave, ip string) (map[string]string, error) {
	var r struct {
		Result struct {
			Resource struct {
				Services []struct {
					Port              int    `json:"port"`
					Protocol          string `json:"protocol"`
					TransportProtocol string `json:"transport_protocol"`
				} `json:"services"`
			} `json:"resource"`
		} `json:"result"`
	}
	q := Richiesta{Fonte: "censys", URL: Basi["censys"] + "/v3/global/asset/host/" + ip,
		Header: map[string]string{"Authorization": "Bearer " + chiave}}
	if err := e.Rete.JSON(ctx, q, &r); err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, s := range r.Result.Resource.Services {
		t := strings.ToLower(s.TransportProtocol)
		if t == "" {
			t = "tcp"
		}
		m[strconv.Itoa(s.Port)+"/"+t] = strings.ToLower(s.Protocol)
	}
	return m, nil
}
