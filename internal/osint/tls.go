// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Modulo TLS e web (attivo, solo host del perimetro: la guardia è
// Esecuzione.Toccabile). Per ogni nome del perimetro sulle porte HTTPS
// (443 più quelle viste dal modulo Esposizione): certificato e catena,
// scadenza, versioni di TLS accettate, cifrari deboli; poi la pagina:
// HSTS e intestazioni di sicurezza, il server che si presenta, e il
// redirect da HTTP a HTTPS.

package osint

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

// MaxTLS: servizi controllati per esecuzione.
const MaxTLS = 200

// PorteHTTPS: le porte TLS da provare oltre a quelle viste da fuori.
var PorteHTTPS = []int{443}

// porte TLS note tra quelle viste dal modulo Esposizione
var porteTLSNote = map[int]bool{443: true, 8443: true, 9443: true, 4443: true, 993: true, 995: true, 465: true, 636: true, 8006: true}

// RadiciTLS: le CA per la verifica (nil: quelle del sistema; le prove ne
// mettono una propria).
var RadiciTLS *x509.CertPool

// PortaHTTP: la porta del controllo del redirect (le prove la cambiano).
var PortaHTTP = 80

// AttesaConnessione: quanto aspettare una connessione (TLS, HTTP, AXFR).
var AttesaConnessione = 8 * time.Second

type bersaglioTLS struct {
	host string
	port int
	ip   string
}

func moduloTLS(ctx context.Context, e *Esecuzione) (int, error) {
	var lista []bersaglioTLS
	visti := map[string]bool{}
	porteDi := map[string][]int{}
	for _, x := range e.Ris.Exposed {
		for _, p := range x.Ports {
			if porteTLSNote[p] {
				porteDi[x.IP] = append(porteDi[x.IP], p)
			}
		}
	}
	for _, n := range e.NomiOrdinati() {
		if !n.InPerimeter || n.NXDomain || len(n.A)+len(n.AAAA) == 0 || !e.Toccabile(n.Name) {
			continue
		}
		ip := ""
		if len(n.A) > 0 {
			ip = n.A[0]
		} else {
			ip = n.AAAA[0]
		}
		porte := append([]int{}, PorteHTTPS...)
		for _, a := range append(append([]string{}, n.A...), n.AAAA...) {
			porte = append(porte, porteDi[a]...)
		}
		for _, p := range porte {
			k := n.Name + ":" + strconv.Itoa(p)
			if !visti[k] {
				visti[k] = true
				lista = append(lista, bersaglioTLS{n.Name, p, ip})
			}
		}
	}
	if len(lista) > MaxTLS {
		lista = lista[:MaxTLS]
	}
	for i, b := range lista {
		e.Avanza(float64(i)/float64(len(lista)), b.host+":"+strconv.Itoa(b.port))
		if ctx.Err() != nil {
			return i, audit.ErrCancelled
		}
		info, ok := controllaTLS(ctx, b)
		if !ok {
			continue // la porta non risponde in TLS: niente da dire
		}
		if b.port == PorteHTTPS[0] {
			controllaWeb(ctx, b, &info)
		}
		e.Ris.TLS = append(e.Ris.TLS, info)
		valutaTLS(e, info)
	}
	return len(e.Ris.TLS), nil
}

// dial: una connessione TLS a host:porta (all'indirizzo già risolto).
func dial(ctx context.Context, b bersaglioTLS, cfg *tls.Config) (*tls.Conn, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: AttesaConnessione}, Config: cfg}
	ctx, annulla := context.WithTimeout(ctx, AttesaConnessione+4*time.Second)
	defer annulla()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(b.ip, strconv.Itoa(b.port)))
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

// controllaTLS: certificato, verifica, versioni e cifrari deboli.
func controllaTLS(ctx context.Context, b bersaglioTLS) (audit.TLSInfo, bool) {
	info := audit.TLSInfo{Host: b.host, Port: b.port, IP: b.ip}
	// la verifica si fa sotto, a mano: qui serve solo leggere il certificato
	c, err := dial(ctx, b, &tls.Config{ServerName: b.host, InsecureSkipVerify: true}) // #nosec G402
	if err != nil {
		return info, false
	}
	st := c.ConnectionState()
	c.Close()
	if len(st.PeerCertificates) == 0 {
		return info, false
	}
	cert := st.PeerCertificates[0]
	info.Subject = cert.Subject.CommonName
	info.Issuer = cert.Issuer.CommonName
	if len(cert.Issuer.Organization) > 0 {
		info.Issuer = cert.Issuer.Organization[0] + " " + cert.Issuer.CommonName
	}
	info.NotAfter = cert.NotAfter
	info.DNSNames = cert.DNSNames
	inter := x509.NewCertPool()
	for _, x := range st.PeerCertificates[1:] {
		inter.AddCert(x)
	}
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: b.host, Intermediates: inter, Roots: RadiciTLS}); err != nil {
		info.Error = erroreCert(err)
	}
	// versioni accettate (le vecchie si provano una per una)
	for _, v := range []struct {
		id   uint16
		nome string
	}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}, {tls.VersionTLS12, "TLS 1.2"}, {tls.VersionTLS13, "TLS 1.3"}} {
		cfg := &tls.Config{ServerName: b.host, InsecureSkipVerify: true, MinVersion: v.id, MaxVersion: v.id} // #nosec G402
		if v.id < tls.VersionTLS12 {
			cfg.CipherSuites = tuttiICifrari()
		}
		if c, err := dial(ctx, b, cfg); err == nil {
			c.Close()
			info.Versions = append(info.Versions, v.nome)
		}
	}
	// cifrari deboli con TLS 1.2 (RC4, 3DES, CBC con SHA-1…)
	for _, cs := range tls.InsecureCipherSuites() {
		cfg := &tls.Config{ServerName: b.host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, // #nosec G402
			CipherSuites: []uint16{cs.ID}}
		if c, err := dial(ctx, b, cfg); err == nil {
			c.Close()
			info.Weak = append(info.Weak, cs.Name)
		}
	}
	return info, true
}

func tuttiICifrari() []uint16 {
	var l []uint16
	for _, c := range tls.CipherSuites() {
		l = append(l, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		l = append(l, c.ID)
	}
	return l
}

// erroreCert: il motivo breve della verifica fallita.
func erroreCert(err error) string {
	var h x509.HostnameError
	var u x509.UnknownAuthorityError
	var c x509.CertificateInvalidError
	switch {
	case errors.As(err, &h):
		return "hostname"
	case errors.As(err, &u):
		return "unknown_authority"
	case errors.As(err, &c) && c.Reason == x509.Expired:
		return "expired"
	}
	return "invalid"
}

// intestazioni di sicurezza controllate
var intestazioniSicurezza = []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"}

// clientVerso: un client HTTP che si connette sempre all'indirizzo dato.
func clientVerso(ip string, porta int, conTLS bool, host string) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, rete, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: AttesaConnessione}).DialContext(ctx, rete, net.JoinHostPort(ip, strconv.Itoa(porta)))
		},
	}
	if conTLS {
		tr.TLSClientConfig = &tls.Config{ServerName: host, InsecureSkipVerify: true} // #nosec G402: verifica in controllaTLS
	}
	return &http.Client{Transport: tr, Timeout: 2 * AttesaConnessione,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// controllaWeb: la pagina HTTPS (intestazioni) e il redirect da HTTP.
func controllaWeb(ctx context.Context, b bersaglioTLS, info *audit.TLSInfo) {
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+b.host+"/", nil); err == nil {
		req.Header.Set("User-Agent", "Morrigan/"+Version)
		if res, err := clientVerso(b.ip, b.port, true, b.host).Do(req); err == nil {
			res.Body.Close()
			info.Status = res.StatusCode
			info.Headers = map[string]string{}
			for _, h := range intestazioniSicurezza {
				if v := res.Header.Get(h); v != "" {
					info.Headers[h] = v
				}
			}
			if s := res.Header.Get("Server"); s != "" {
				info.Headers["Server"] = s
			}
		}
	}
	// HTTP: dovrebbe portare a HTTPS
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+b.host+"/", nil); err == nil {
		req.Header.Set("User-Agent", "Morrigan/"+Version)
		if res, err := clientVerso(b.ip, PortaHTTP, false, b.host).Do(req); err == nil {
			res.Body.Close()
			loc := res.Header.Get("Location")
			switch {
			case res.StatusCode >= 300 && res.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://"):
				info.Redirects = "https"
			case res.StatusCode >= 300 && res.StatusCode < 400:
				info.Redirects = loc
			default:
				info.Redirects = "none"
			}
		}
	}
}

// valutaTLS: i rilievi di un servizio.
func valutaTLS(e *Esecuzione, t audit.TLSInfo) {
	dove := t.Host + ":" + strconv.Itoa(t.Port)
	giorni := int(time.Until(t.NotAfter).Hours() / 24)
	switch {
	case t.Error == "expired" || (!t.NotAfter.IsZero() && time.Now().After(t.NotAfter)):
		e.Rilievo("x_tls_expired", audit.Critical, dove, dove, t.NotAfter.Format("2006-01-02"))
	case t.Error != "":
		e.Rilievo("x_tls_invalid", audit.Warning, dove, dove, T("mr_tlserr_"+t.Error))
	case giorni < 21:
		e.Rilievo("x_tls_expiring", audit.Warning, dove, dove, t.NotAfter.Format("2006-01-02"), strconv.Itoa(giorni))
	}
	var vecchie []string
	ha13 := false
	for _, v := range t.Versions {
		switch v {
		case "TLS 1.0", "TLS 1.1":
			vecchie = append(vecchie, v)
		case "TLS 1.3":
			ha13 = true
		}
	}
	if len(vecchie) > 0 {
		e.Rilievo("x_tls_old", audit.Warning, dove, dove, strings.Join(vecchie, ", "))
	}
	if !ha13 && len(t.Versions) > 0 {
		e.Rilievo("x_tls_no13", audit.Info, dove, dove)
	}
	if len(t.Weak) > 0 {
		e.Rilievo("x_tls_weak", audit.Warning, dove, dove, primi(t.Weak, 3))
	}
	if t.Status > 0 {
		if _, ok := t.Headers["Strict-Transport-Security"]; !ok {
			e.Rilievo("x_hsts_missing", audit.Warning, t.Host, t.Host)
		}
		var mancano []string
		for _, h := range intestazioniSicurezza[1:] {
			if _, ok := t.Headers[h]; !ok {
				mancano = append(mancano, h)
			}
		}
		sort.Strings(mancano)
		if len(mancano) > 0 {
			e.Rilievo("x_headers_missing", audit.Info, t.Host, t.Host, strings.Join(mancano, ", "))
		}
		if s := t.Headers["Server"]; strings.ContainsAny(s, "0123456789") {
			e.Rilievo("x_server_banner", audit.Info, t.Host, t.Host, s)
		}
	}
	if t.Redirects == "none" {
		e.Rilievo("x_http_no_redirect", audit.Info, t.Host, t.Host)
	}
}
