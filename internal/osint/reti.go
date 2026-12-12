// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Modulo Reti e ASN (passivo, RIPEstat): i prefissi annunciati dagli ASN
// del perimetro, e per ogni indirizzo dei nomi trovati la rete che lo
// annuncia, il suo intestatario e il paese. Un nome del perimetro ospitato
// fuori dalle reti dichiarate (un servizio cloud, un fornitore) è un
// rilievo informativo; un prefisso annunciato ma non dichiarato pure.

package osint

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/guidocauli/morrigan/internal/audit"
)

// MaxIndirizzi: oltre, gli indirizzi in più non si interrogano.
const MaxIndirizzi = 400

func ripe(ctx context.Context, e *Esecuzione, dato, risorsa string, out any) error {
	var r struct {
		Data any `json:"data"`
	}
	r.Data = out
	u := Basi["ripestat"] + "/data/" + dato + "/data.json?sourceapp=morrigan&resource=" + Q(risorsa)
	return e.Rete.JSON(ctx, Richiesta{Fonte: "ripestat", URL: u}, &r)
}

// prefissiASN: i prefissi annunciati da un ASN.
func prefissiASN(ctx context.Context, e *Esecuzione, asn int) ([]string, error) {
	var d struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	}
	if err := ripe(ctx, e, "announced-prefixes", "AS"+strconv.Itoa(asn), &d); err != nil {
		return nil, err
	}
	var l []string
	for _, p := range d.Prefixes {
		l = append(l, p.Prefix)
	}
	return l, nil
}

// caricaPrefissi: i prefissi degli ASN del perimetro in e.prefissi (lo
// usano anche i moduli che girano senza quello delle reti).
func caricaPrefissi(ctx context.Context, e *Esecuzione) error {
	if e.prefissi != nil || len(e.Per.ASNs) == 0 {
		return nil
	}
	for _, a := range e.Per.ASNs {
		l, err := prefissiASN(ctx, e, a)
		if err != nil {
			return err
		}
		for _, p := range l {
			_, n, err := net.ParseCIDR(p)
			if err != nil {
				continue
			}
			e.prefissi = append(e.prefissi, n)
			dichiarato := false
			for _, r := range e.Per.reti {
				dichiarato = dichiarato || contieneRete(r, n)
			}
			e.Ris.Prefixes = append(e.Ris.Prefixes, audit.Prefix{Prefix: n.String(), ASN: a, Declared: dichiarato})
		}
	}
	return nil
}

// contieneRete: a contiene tutta b.
func contieneRete(a, b *net.IPNet) bool {
	oa, _ := a.Mask.Size()
	ob, _ := b.Mask.Size()
	return oa <= ob && a.Contains(b.IP)
}

func moduloReti(ctx context.Context, e *Esecuzione) (int, error) {
	if err := caricaPrefissi(ctx, e); err != nil {
		return 0, err
	}
	if len(e.Per.reti) > 0 {
		for _, p := range e.Ris.Prefixes {
			if !p.Declared {
				e.Rilievo("x_prefix_undeclared", audit.Info, p.Prefix, p.Prefix, "AS"+strconv.Itoa(p.ASN))
			}
		}
	}
	// gli indirizzi dei nomi, con i nomi che li usano
	perIP := map[string][]string{}
	for _, n := range e.NomiOrdinati() {
		for _, a := range append(append([]string{}, n.A...), n.AAAA...) {
			perIP[a] = aggiungi(perIP[a], n.Name)
		}
	}
	ips := make([]string, 0, len(perIP))
	for ip := range perIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	if len(ips) > MaxIndirizzi {
		ips = ips[:MaxIndirizzi]
	}
	titolari := map[int]string{}
	for i, s := range ips {
		e.Avanza(float64(i)/float64(len(ips)), s)
		ni := audit.NetInfo{IP: s, Names: perIP[s], InPerimeter: e.Per.IPInPerimeter(net.ParseIP(s), e.prefissi)}
		var d struct {
			ASNs   []string `json:"asns"`
			Prefix string   `json:"prefix"`
		}
		if err := ripe(ctx, e, "network-info", s, &d); err != nil {
			if errors.Is(err, audit.ErrCancelled) {
				return i, err
			}
		} else {
			ni.Prefix = d.Prefix
			if len(d.ASNs) > 0 {
				ni.ASN, _ = strconv.Atoi(d.ASNs[0])
			}
		}
		if ni.ASN > 0 {
			if h, ok := titolari[ni.ASN]; ok {
				ni.Holder = h
			} else {
				var o struct {
					Holder string `json:"holder"`
				}
				if ripe(ctx, e, "as-overview", "AS"+strconv.Itoa(ni.ASN), &o) == nil {
					ni.Holder = o.Holder
				}
				titolari[ni.ASN] = ni.Holder
			}
			for _, a := range e.Per.ASNs {
				ni.InPerimeter = ni.InPerimeter || a == ni.ASN
			}
		}
		var g struct {
			Located []struct {
				Locations []struct {
					Country string `json:"country"`
				} `json:"locations"`
			} `json:"located_resources"`
		}
		if ripe(ctx, e, "maxmind-geo-lite", s, &g) == nil && len(g.Located) > 0 && len(g.Located[0].Locations) > 0 {
			ni.Country = g.Located[0].Locations[0].Country
		}
		e.Ris.Networks = append(e.Ris.Networks, ni)
	}
	// nomi del perimetro ospitati fuori dalle reti dichiarate
	if len(e.Per.reti) > 0 || len(e.Per.ASNs) > 0 {
		for _, ni := range e.Ris.Networks {
			if ni.InPerimeter {
				continue
			}
			ip := net.ParseIP(ni.IP)
			if ip == nil || ip.IsPrivate() || ip.IsLoopback() {
				continue
			}
			for _, n := range ni.Names {
				if e.Per.NameInPerimeter(n) {
					titolare := ni.Holder
					if titolare == "" {
						titolare = "AS" + strconv.Itoa(ni.ASN)
					}
					e.Rilievo("x_hosted_outside", audit.Info, n+"|"+ni.IP, n, ni.IP, strings.TrimSpace(titolare))
				}
			}
		}
	}
	return len(e.Ris.Networks), nil
}
