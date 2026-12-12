// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Geolocalizzazione degli indirizzi IP: posizione (database mmdb locale o
// RIPEstat), rete, ASN e intestatario (mmdb ASN locale o RIPEstat). Gli
// indirizzi si prendono da una lista o da uno scan (accessi, superficie
// esterna, port scan). Solo indirizzi pubblici: i privati restano segnati.

package osint

import (
	"context"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/paths"
)

// GeoIP: dove sta un indirizzo e di chi è la rete.
type GeoIP struct {
	IP      string  `json:"ip"`
	Country string  `json:"country,omitempty"`
	City    string  `json:"city,omitempty"`
	Lat     float64 `json:"lat,omitempty"`
	Lon     float64 `json:"lon,omitempty"`
	Prefix  string  `json:"prefix,omitempty"`
	ASN     int     `json:"asn,omitempty"`
	Holder  string  `json:"holder,omitempty"`
	Private bool    `json:"private,omitempty"`
	// dallo scan: quante volte compare, quanti accessi riusciti e falliti,
	// e i nomi o gli host che lo usano
	Count  int      `json:"count,omitempty"`
	OK     int      `json:"ok,omitempty"`
	Failed int      `json:"failed,omitempty"`
	Names  []string `json:"names,omitempty"`
}

// MaxASNRete: gli indirizzi di cui chiedere rete e ASN a RIPEstat senza un mmdb ASN.
var MaxASNRete = 300

// TrovaASNDB: il database mmdb degli ASN, se c'è.
func TrovaASNDB() string {
	nomi := []string{"GeoLite2-ASN.mmdb", "dbip-asn-lite.mmdb"}
	for _, d := range []string{paths.ConfigDir(), "/usr/share/GeoIP", "/var/lib/GeoIP", "/usr/local/share/GeoIP", "/opt/homebrew/var/GeoIP", "/usr/local/var/GeoIP"} {
		for _, n := range nomi {
			if p := filepath.Join(d, n); fileEsiste(p) {
				return p
			}
		}
	}
	return ""
}

func privato(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
}

// IndirizziDaTesto: gli indirizzi IP in un testo (righe, virgole, spazi).
func IndirizziDaTesto(t string) []string {
	var l []string
	visti := map[string]bool{}
	for _, x := range strings.FieldsFunc(t, func(r rune) bool {
		return r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ',' || r == ';'
	}) {
		x = strings.Trim(x, "[]()\"'")
		if ip := net.ParseIP(x); ip != nil && !visti[ip.String()] {
			visti[ip.String()] = true
			l = append(l, ip.String())
		}
	}
	return l
}

// IndirizziDaScan: gli indirizzi di uno scan, con conteggi e nomi.
func IndirizziDaScan(s *audit.Scan) []GeoIP {
	per := map[string]*GeoIP{}
	var ordine []string
	prendi := func(ip string) *GeoIP {
		x := net.ParseIP(ip)
		if x == nil {
			return nil
		}
		k := x.String()
		g := per[k]
		if g == nil {
			g = &GeoIP{IP: k}
			per[k] = g
			ordine = append(ordine, k)
		}
		return g
	}
	nome := func(g *GeoIP, n string) {
		if n == "" || len(g.Names) >= 20 {
			return
		}
		for _, y := range g.Names {
			if y == n {
				return
			}
		}
		g.Names = append(g.Names, n)
	}
	if a := s.Access; a != nil {
		for _, ev := range a.Events {
			if g := prendi(ev.IP); g != nil {
				g.Count++
				if ev.OK {
					g.OK++
					nome(g, ev.User+"@"+ev.Host)
				} else {
					g.Failed++
				}
			}
		}
	}
	if e := s.External; e != nil {
		for _, n := range e.Names {
			for _, ip := range append(append([]string{}, n.A...), n.AAAA...) {
				if g := prendi(ip); g != nil {
					g.Count++
					nome(g, n.Name)
				}
			}
		}
		for _, x := range e.Exposed {
			if g := prendi(x.IP); g != nil {
				for _, n := range x.Names {
					nome(g, n)
				}
			}
		}
	}
	for _, h := range s.Hosts {
		if g := prendi(h.Address); g != nil {
			g.Count++
			nome(g, h.Hostname)
		}
	}
	for _, d := range s.Devices {
		if g := prendi(d.IP); g != nil {
			g.Count++
			nome(g, d.Name)
		}
	}
	out := make([]GeoIP, 0, len(ordine))
	for _, k := range ordine {
		out = append(out, *per[k])
	}
	return out
}

type recordASN struct {
	ASN    uint   `maxminddb:"autonomous_system_number"`
	Holder string `maxminddb:"autonomous_system_organization"`
}

// Geolocalizza completa la posizione, la rete e l'ASN degli indirizzi
// (in place); restituisce le fonti usate. progress riceve fatti e totale.
func Geolocalizza(ctx context.Context, dir string, l []GeoIP, progress func(fatti, tot int)) (string, error) {
	var pubblici []string
	for i := range l {
		ip := net.ParseIP(l[i].IP)
		if ip == nil || privato(ip) {
			l[i].Private = true
			continue
		}
		pubblici = append(pubblici, l[i].IP)
	}
	// prima quelli che compaiono di più (contano di più se RIPEstat ha un limite)
	peso := map[string]int{}
	for _, g := range l {
		peso[g.IP] = g.Count + 10*g.OK
	}
	sort.SliceStable(pubblici, func(i, j int) bool { return peso[pubblici[i]] > peso[pubblici[j]] })
	cfg, _ := LoadAccessConfig(dir)
	if cfg == nil {
		cfg = &ConfigAccessi{}
	}
	rete := NuovaRete()
	pos, fonteGeo, errGeo := geolocalizza(ctx, rete, TrovaGeoDB(cfg), pubblici)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	asn := map[string]GeoIP{}
	fonteASN := ""
	if db := TrovaASNDB(); db != "" {
		fonteASN = db
		if r, err := maxminddb.Open(db); err == nil {
			for _, s := range pubblici {
				var rec recordASN
				if rete, ok, err := r.LookupNetwork(net.ParseIP(s), &rec); err == nil && ok {
					asn[s] = GeoIP{ASN: int(rec.ASN), Holder: rec.Holder, Prefix: rete.String()}
				}
			}
			r.Close()
		}
	} else {
		fonteASN = "ripestat"
		e := &Esecuzione{Rete: rete}
		titolari := map[string]string{}
		for i, s := range pubblici {
			if i >= MaxASNRete || ctx.Err() != nil {
				break
			}
			if progress != nil {
				progress(i, min(len(pubblici), MaxASNRete))
			}
			var n struct {
				ASNs   []string `json:"asns"`
				Prefix string   `json:"prefix"`
			}
			if ripe(ctx, e, "network-info", s, &n) != nil {
				continue
			}
			g := GeoIP{Prefix: n.Prefix}
			if len(n.ASNs) > 0 {
				g.ASN, _ = strconv.Atoi(n.ASNs[0])
				h, ok := titolari[n.ASNs[0]]
				if !ok {
					var o struct {
						Holder string `json:"holder"`
					}
					_ = ripe(ctx, e, "as-overview", "AS"+n.ASNs[0], &o)
					h = o.Holder
					titolari[n.ASNs[0]] = h
				}
				g.Holder = h
			}
			asn[s] = g
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	for i := range l {
		if p, ok := pos[l[i].IP]; ok {
			l[i].Country, l[i].City, l[i].Lat, l[i].Lon = p.Country, p.City, p.Lat, p.Lon
		}
		if a, ok := asn[l[i].IP]; ok {
			l[i].ASN, l[i].Holder, l[i].Prefix = a.ASN, a.Holder, a.Prefix
		}
	}
	if progress != nil {
		progress(len(pubblici), len(pubblici))
	}
	fonti := filepath.Base(fonteGeo)
	if fonteASN != "" && filepath.Base(fonteASN) != fonti {
		fonti += ", " + filepath.Base(fonteASN)
	}
	if len(pos) == 0 && errGeo != nil {
		return fonti, errGeo
	}
	return fonti, nil
}
