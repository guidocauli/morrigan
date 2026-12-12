// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Le zone conosciute dall'organizzazione, per il confronto con ciò che si
// vede da fuori: quelle gestite in DNSDesk (con il suo comando dnsadm) e i
// file di zona elencati nel perimetro. Da ogni zona servono i nomi e i loro
// valori A, AAAA e CNAME.

package osint

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/guidocauli/morrigan/internal/audit"
)

// zone conosciute: nome → valori (A, AAAA, CNAME), più le origini delle
// zone lette (un nome si giudica solo se sta sotto una di queste)
type zoneConosciute map[string][]string

// zoneLette: i nomi e le origini delle zone.
type zoneLette struct {
	nomi    zoneConosciute
	origini []string
}

// copre: il nome sta sotto una zona letta.
func (z *zoneLette) copre(nome string) bool {
	if z == nil {
		return false
	}
	for _, o := range z.origini {
		if dominioDi(nome, o) {
			return true
		}
	}
	return false
}

func leggiZone(ctx context.Context, p *Perimeter) (*zoneLette, error) {
	zl := &zoneLette{nomi: zoneConosciute{}}
	z := zl.nomi
	var ultimo error
	for _, f := range p.ZoneFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			ultimo = err
			continue
		}
		// l'origine: il dominio del perimetro di cui il file parla
		origine := ""
		for _, d := range p.Domains {
			if strings.Contains(strings.ToLower(f), d) {
				origine = d
			}
		}
		if origine == "" && len(p.Domains) > 0 {
			origine = p.Domains[0]
		}
		LeggiZona(b, origine, z)
		zl.origini = aggiungi(zl.origini, origine)
	}
	if p.DNSDesk != "off" {
		if err := zoneDNSDesk(ctx, p, zl); err != nil {
			ultimo = err
		}
	}
	if len(zl.origini) == 0 {
		return nil, ultimo
	}
	return zl, ultimo
}

// LeggiZona aggiunge i nomi di un file di zona (formato RFC 1035).
func LeggiZona(b []byte, origine string, z zoneConosciute) {
	zp := dns.NewZoneParser(bytes.NewReader(b), dns.Fqdn(origine), "")
	zp.SetIncludeAllowed(false)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		n := strings.TrimSuffix(strings.ToLower(rr.Header().Name), ".")
		var v string
		switch x := rr.(type) {
		case *dns.A:
			v = x.A.String()
		case *dns.AAAA:
			v = x.AAAA.String()
		case *dns.CNAME:
			v = strings.TrimSuffix(strings.ToLower(x.Target), ".")
		default:
			if _, c := z[n]; !c {
				z[n] = nil
			}
			continue
		}
		z[n] = aggiungi(z[n], v)
	}
}

// zoneDNSDesk: le zone dei server di DNSDesk che riguardano il perimetro
// (p.DNSDesk: un server; "" o "auto": tutti).
func zoneDNSDesk(ctx context.Context, p *Perimeter, zl *zoneLette) error {
	adm, err := audit.Find("dnsadm")
	if err != nil {
		if adm, err = exec.LookPath("dnsadm"); err != nil {
			return nil // DNSDesk non c'è: nessun confronto
		}
	}
	esegui := func(args ...string) ([]byte, error) {
		c, annulla := context.WithTimeout(ctx, 90*time.Second)
		defer annulla()
		return exec.CommandContext(c, adm, args...).Output()
	}
	var server []string
	if p.DNSDesk != "" && p.DNSDesk != "auto" {
		server = []string{p.DNSDesk}
	} else {
		out, err := esegui("servers")
		if err != nil {
			return err
		}
		server = PrimaColonna(out)
	}
	for _, s := range server {
		out, err := esegui("zones", s)
		if err != nil {
			continue
		}
		for _, zona := range PrimaColonna(out) {
			zona = strings.ToLower(strings.TrimSuffix(zona, "."))
			if !zonaDelPerimetro(zona, p) {
				continue
			}
			testo, err := esegui("show", s, zona)
			if err != nil {
				continue
			}
			LeggiZona(testo, zona, zl.nomi)
			zl.origini = aggiungi(zl.origini, zona)
		}
	}
	return nil
}

// PrimaColonna: la prima colonna di una tabella di dnsadm (senza
// intestazione; "zona [vista]" diventa "zona").
func PrimaColonna(out []byte) []string {
	var l []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	prima := true
	for sc.Scan() {
		if prima {
			prima = false
			continue
		}
		c := strings.Fields(sc.Text())
		if len(c) > 0 {
			l = append(l, c[0])
		}
	}
	return l
}

func zonaDelPerimetro(zona string, p *Perimeter) bool {
	for _, d := range p.Domains {
		if dominioDi(zona, d) || dominioDi(d, zona) {
			return true
		}
	}
	return false
}
