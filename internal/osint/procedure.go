// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Aiuti per le procedure guidate: il perimetro proposto da un dominio
// (indirizzi, reti e ASN da RIPEstat) e la prova di una chiave API.

package osint

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
)

// Proposta: cosa suggerire per un nuovo perimetro.
type Proposta struct {
	Domain   string   `json:"domain"`
	IPs      []string `json:"ips"`
	Prefixes []string `json:"prefixes"` // le reti che annunciano gli indirizzi
	ASNs     []int    `json:"asns"`
	Holders  []string `json:"holders"` // "AS137 Consortium GARR"
}

// SuggerisciPerimetro: dal dominio (e dai nomi soliti www, mail, mx) le reti
// e gli ASN da proporre. Solo interrogazioni DNS e RIPEstat: passivo.
func SuggerisciPerimetro(ctx context.Context, dominio string) (*Proposta, error) {
	dominio = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dominio)), ".")
	if !reDominio.MatchString(dominio) {
		return nil, i18n.Errorf("invalid domain: %s", dominio)
	}
	p := &Proposta{Domain: dominio}
	r := nuovoRisolutore()
	visti := map[string]bool{}
	nx := true
	for _, n := range []string{dominio, "www." + dominio, "mail." + dominio, "mx." + dominio} {
		_, a, aaaa, nonEsiste, err := risolvi(ctx, r, n)
		if err == nil && n == dominio && !nonEsiste {
			nx = false
		}
		if err == nil && len(a)+len(aaaa) > 0 {
			nx = false
		}
		for _, ip := range append(a, aaaa...) {
			x := net.ParseIP(ip)
			if x == nil || x.IsPrivate() || x.IsLoopback() || visti[ip] {
				continue
			}
			visti[ip] = true
			p.IPs = append(p.IPs, ip)
		}
	}
	if nx {
		return nil, i18n.Errorf("the domain %s does not exist (NXDOMAIN)", dominio)
	}
	e := &Esecuzione{Rete: NuovaRete()}
	asn := map[int]string{}
	prefissi := map[string]bool{}
	for _, ip := range p.IPs {
		var ni struct {
			ASNs   []string `json:"asns"`
			Prefix string   `json:"prefix"`
		}
		if err := ripe(ctx, e, "network-info", ip, &ni); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if ni.Prefix != "" {
			prefissi[ni.Prefix] = true
		}
		for _, a := range ni.ASNs {
			var n int
			for _, c := range a {
				if c >= '0' && c <= '9' {
					n = n*10 + int(c-'0')
				}
			}
			if n > 0 {
				asn[n] = ""
			}
		}
	}
	for a := range asn {
		var o struct {
			Holder string `json:"holder"`
		}
		_ = ripe(ctx, e, "as-overview", "AS"+itoa(a), &o)
		p.ASNs = append(p.ASNs, a)
		p.Holders = append(p.Holders, strings.TrimSpace("AS"+itoa(a)+" "+o.Holder))
	}
	for x := range prefissi {
		p.Prefixes = append(p.Prefixes, x)
	}
	sort.Ints(p.ASNs)
	sort.Strings(p.Holders)
	sort.Strings(p.Prefixes)
	return p, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ProvaChiave: una richiesta leggera alla fonte con la chiave data (non
// salvata); nil se la fonte la accetta.
func ProvaChiave(ctx context.Context, id, chiave string) error {
	ctx, annulla := context.WithTimeout(ctx, 20*time.Second)
	defer annulla()
	r := NuovaRete()
	r.Refresh = true
	var q Richiesta
	switch id {
	case "certspotter":
		q = Richiesta{Fonte: id, URL: Basi["certspotter"] + "/v1/issuances?domain=example.com&include_subdomains=false",
			Header: map[string]string{"Authorization": "Bearer " + chiave}}
	case "censys":
		q = Richiesta{Fonte: id, URL: Basi["censys"] + "/v3/global/asset/host/1.1.1.1",
			Header: map[string]string{"Authorization": "Bearer " + chiave}}
	case "hibp":
		q = Richiesta{Fonte: id, URL: Basi["hibp"] + "/api/v3/subscription/status",
			Header: map[string]string{"hibp-api-key": chiave}}
	default:
		return i18n.Errorf("unknown source: %s", id)
	}
	q.NoCache = true
	_, err := r.Grezzo(ctx, q)
	if errors.Is(err, ErrNonTrovato) {
		return nil // la chiave è passata, la risorsa non c'è
	}
	return err
}

// DettaglioIP: rete, ASN, intestatario e paese di un indirizzo (RIPEstat).
func DettaglioIP(ctx context.Context, ip string) (*audit.NetInfo, error) {
	x := net.ParseIP(ip)
	if x == nil {
		return nil, i18n.Errorf("invalid address: %s", ip)
	}
	ni := &audit.NetInfo{IP: ip}
	if x.IsPrivate() || x.IsLoopback() {
		return ni, nil
	}
	e := &Esecuzione{Rete: NuovaRete()}
	var n struct {
		ASNs   []string `json:"asns"`
		Prefix string   `json:"prefix"`
	}
	if err := ripe(ctx, e, "network-info", ip, &n); err != nil {
		return nil, err
	}
	ni.Prefix = n.Prefix
	if len(n.ASNs) > 0 {
		ni.ASN, _ = strconv.Atoi(n.ASNs[0])
		var o struct {
			Holder string `json:"holder"`
		}
		if ripe(ctx, e, "as-overview", "AS"+n.ASNs[0], &o) == nil {
			ni.Holder = o.Holder
		}
	}
	var g struct {
		Located []struct {
			Locations []struct {
				Country string `json:"country"`
			} `json:"locations"`
		} `json:"located_resources"`
	}
	if ripe(ctx, e, "maxmind-geo-lite", ip, &g) == nil && len(g.Located) > 0 && len(g.Located[0].Locations) > 0 {
		ni.Country = g.Located[0].Locations[0].Country
	}
	return ni, nil
}
