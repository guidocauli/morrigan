// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Modulo DNS: risolve i nomi trovati (CNAME, A, AAAA) con il risolutore del
// sistema, e per ogni dominio del perimetro controlla NS, CAA, DNSSEC e i
// nomi jolly. Il trasferimento di zona (AXFR) è attivo: lo si prova solo
// con i moduli attivi permessi e solo verso server DNS del perimetro.

package osint

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/guidocauli/morrigan/internal/audit"
)

// MaxNomi: oltre, i nomi in più non si risolvono (perimetri enormi).
const MaxNomi = 3000

// Risolutore: le domande DNS (sostituibile nelle prove).
type Risolutore interface {
	Chiedi(ctx context.Context, nome string, tipo uint16) (*dns.Msg, error)
}

// RisolutoreDefault: quello delle prove, se impostato.
var RisolutoreDefault Risolutore

// risolutoreSistema: i server di /etc/resolv.conf (MORRIGAN_DNS li sostituisce;
// su Windows, senza resolv.conf, due risolutori pubblici).
type risolutoreSistema struct {
	server []string
	c      *dns.Client
}

func nuovoRisolutore() Risolutore {
	if RisolutoreDefault != nil {
		return RisolutoreDefault
	}
	var srv []string
	if v := os.Getenv("MORRIGAN_DNS"); v != "" {
		for _, s := range strings.Split(v, ",") {
			srv = append(srv, conPorta(strings.TrimSpace(s)))
		}
	} else if runtime.GOOS != "windows" {
		if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil {
			for _, s := range cfg.Servers {
				srv = append(srv, net.JoinHostPort(s, cfg.Port))
			}
		}
	}
	if len(srv) == 0 {
		srv = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return &risolutoreSistema{server: srv, c: &dns.Client{Timeout: 5 * time.Second}}
}

func conPorta(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "53")
}

func (r *risolutoreSistema) Chiedi(ctx context.Context, nome string, tipo uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(nome), tipo)
	m.SetEdns0(4096, true)
	var ultimo error
	for _, s := range r.server {
		risp, _, err := r.c.ExchangeContext(ctx, m, s)
		if err == nil && risp.Truncated {
			tcp := &dns.Client{Net: "tcp", Timeout: r.c.Timeout}
			risp, _, err = tcp.ExchangeContext(ctx, m, s)
		}
		if err == nil && risp.Rcode != dns.RcodeServerFailure && risp.Rcode != dns.RcodeRefused {
			return risp, nil
		}
		if err == nil {
			err = errors.New(dns.RcodeToString[risp.Rcode])
		}
		ultimo = err
		if ctx.Err() != nil {
			return nil, audit.ErrCancelled
		}
	}
	return nil, ultimo
}

// risolvi: CNAME (il primo), A, AAAA e NXDOMAIN di un nome.
func risolvi(ctx context.Context, r Risolutore, nome string) (cname string, a, aaaa []string, nx bool, err error) {
	for _, tipo := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m, e := r.Chiedi(ctx, nome, tipo)
		if e != nil {
			err = e
			continue
		}
		if m.Rcode == dns.RcodeNameError {
			// NXDOMAIN: con un CNAME davanti, è il bersaglio che non esiste
			nx = true
		}
		for _, rr := range m.Answer {
			switch x := rr.(type) {
			case *dns.CNAME:
				if cname == "" {
					cname = strings.TrimSuffix(strings.ToLower(x.Target), ".")
				}
			case *dns.A:
				a = aggiungi(a, x.A.String())
			case *dns.AAAA:
				aaaa = aggiungi(aaaa, x.AAAA.String())
			}
		}
	}
	return
}

func moduloDNS(ctx context.Context, e *Esecuzione) (int, error) {
	r := nuovoRisolutore()
	nomi := e.NomiOrdinati()
	if len(nomi) > MaxNomi {
		nomi = nomi[:MaxNomi]
	}
	// in parallelo, sedici alla volta
	var wg sync.WaitGroup
	lavori := make(chan *audit.Name)
	var fatti int
	var mu sync.Mutex
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range lavori {
				cn, a, aaaa, nx, _ := risolvi(ctx, r, n.Name)
				e.mu.Lock()
				n.CNAME, n.A, n.AAAA, n.NXDomain = cn, a, aaaa, nx && len(a) == 0 && len(aaaa) == 0
				e.mu.Unlock()
				mu.Lock()
				fatti++
				k := fatti
				mu.Unlock()
				if k%20 == 0 {
					e.Avanza(0.8*float64(k)/float64(len(nomi)), n.Name)
				}
			}
		}()
	}
	for _, n := range nomi {
		if ctx.Err() != nil {
			break
		}
		lavori <- n
	}
	close(lavori)
	wg.Wait()
	if ctx.Err() != nil {
		return fatti, audit.ErrCancelled
	}
	// rilievi sui nomi
	for _, n := range nomi {
		if !n.InPerimeter {
			continue
		}
		switch {
		case n.CNAME != "" && n.NXDomain:
			e.Rilievo("x_cname_dangling", audit.Warning, n.Name, n.Name, n.CNAME)
		case n.NXDomain && contiene(n.Sources, "ct"):
			e.Rilievo("x_name_stale", audit.Info, n.Name, n.Name)
		}
		for _, s := range n.A {
			if ip := net.ParseIP(s); ip != nil && (ip.IsPrivate() || ip.IsLoopback()) {
				e.Rilievo("x_private_ip", audit.Info, n.Name, n.Name, s)
			}
		}
	}
	// i domini del perimetro
	for i, d := range e.Per.Domains {
		e.Avanza(0.8+0.2*float64(i)/float64(len(e.Per.Domains)), d)
		controlliDominio(ctx, e, r, d)
	}
	return fatti, nil
}

func contiene(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// valori: le risposte di un tipo per un nome
func valori(ctx context.Context, r Risolutore, nome string, tipo uint16) ([]dns.RR, int, error) {
	m, err := r.Chiedi(ctx, nome, tipo)
	if err != nil {
		return nil, 0, err
	}
	var l []dns.RR
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == tipo {
			l = append(l, rr)
		}
	}
	return l, m.Rcode, nil
}

func controlliDominio(ctx context.Context, e *Esecuzione, r Risolutore, d string) {
	ns, rc, err := valori(ctx, r, d, dns.TypeNS)
	if err != nil {
		return
	}
	if rc == dns.RcodeNameError {
		e.Rilievo("x_domain_nx", audit.Critical, d, d)
		return
	}
	// CAA: chi può emettere certificati per il dominio
	if caa, _, err := valori(ctx, r, d, dns.TypeCAA); err == nil && len(caa) == 0 {
		e.Rilievo("x_caa_missing", audit.Info, d, d)
	}
	// DNSSEC: il DS nella zona superiore
	if ds, _, err := valori(ctx, r, d, dns.TypeDS); err == nil && len(ds) == 0 {
		e.Rilievo("x_dnssec_off", audit.Info, d, d)
	}
	// nome jolly: un nome a caso che risolve
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	if _, a, aaaa, _, err := risolvi(ctx, r, "morrigan-"+hex.EncodeToString(b)+"."+d); err == nil && len(a)+len(aaaa) > 0 {
		e.Rilievo("x_wildcard", audit.Info, d, d)
	}
	// AXFR: solo moduli attivi permessi, solo server DNS del perimetro
	for _, rr := range ns {
		server := strings.TrimSuffix(strings.ToLower(rr.(*dns.NS).Ns), ".")
		n := e.Nome(server)
		if len(n.A)+len(n.AAAA) == 0 {
			_, n.A, n.AAAA, _, _ = risolvi(ctx, r, server)
		}
		if !e.Toccabile(server) {
			continue
		}
		if axfrAperto(ctx, d, e.Indirizzi(n)) {
			e.Rilievo("x_axfr_open", audit.Critical, d+"|"+server, d, server)
		}
	}
}

// axfrAperto: il server concede il trasferimento di zona.
func axfrAperto(ctx context.Context, zona string, ip []net.IP) bool {
	for _, a := range ip {
		if ctx.Err() != nil {
			return false
		}
		t := &dns.Transfer{DialTimeout: AttesaConnessione, ReadTimeout: 2 * AttesaConnessione}
		m := new(dns.Msg)
		m.SetAxfr(dns.Fqdn(zona))
		ch, err := t.In(m, net.JoinHostPort(a.String(), "53"))
		if err != nil {
			continue
		}
		primo, ok := <-ch
		// il resto si scarica senza tenerlo: la goroutine di Transfer finisce
		go func() {
			for range ch {
			}
		}()
		if ok && primo.Error == nil && len(primo.RR) > 0 {
			return true
		}
	}
	return false
}
