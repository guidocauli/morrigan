// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Prove dello scan della superficie esterna senza rete: fonti HTTP finte,
// risolutore DNS finto, un server TLS locale come sito del perimetro.

package osint

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
)

// --- risolutore finto ----------------------------------------------------------

type risposta struct {
	rr []string // righe in formato di zona
	nx bool
}

type risolutoreFinto map[string]risposta // "nome tipo" → risposta

func (f risolutoreFinto) Chiedi(_ context.Context, nome string, tipo uint16) (*dns.Msg, error) {
	nome = strings.TrimSuffix(strings.ToLower(nome), ".")
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(nome), tipo)
	r, ok := f[nome+" "+dns.TypeToString[tipo]]
	if !ok {
		// un nome senza alcun record è NXDOMAIN; con altri tipi, risposta vuota
		esiste := false
		for k := range f {
			if strings.HasPrefix(k, nome+" ") {
				esiste = true
			}
		}
		if !esiste {
			m.Rcode = dns.RcodeNameError
		}
		return m, nil
	}
	if r.nx {
		m.Rcode = dns.RcodeNameError
	}
	for _, s := range r.rr {
		rr, err := dns.NewRR(s)
		if err != nil {
			return nil, err
		}
		m.Answer = append(m.Answer, rr)
	}
	return m, nil
}

// --- fonti finte ---------------------------------------------------------------

func fontiFinte(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/issuances", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			fmt.Fprint(w, "[]")
			return
		}
		scad := time.Now().Add(60 * 24 * time.Hour).UTC().Format(time.RFC3339)
		fmt.Fprintf(w, `[
 {"id":"1","dns_names":["example.it","www.example.it"],"issuer":{"friendly_name":"Let's Encrypt"},"not_after":%q},
 {"id":"2","dns_names":["old.example.it","cdn.example.it","shop.example.it","api.example.it"],"issuer":{"friendly_name":"Let's Encrypt"},"not_after":%q},
 {"id":"3","dns_names":["secure.example.it","intranet.example.it"],"issuer":{"friendly_name":"Shady CA"},"not_after":%q},
 {"id":"4","dns_names":["partner.other.org"],"issuer":{"friendly_name":"Let's Encrypt"},"not_after":%q}]`, scad, scad, scad, scad)
	})
	mux.HandleFunc("/data/announced-prefixes/data.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"prefixes":[{"prefix":"192.0.2.0/24"},{"prefix":"198.51.100.0/24"}]}}`)
	})
	mux.HandleFunc("/data/network-info/data.json", func(w http.ResponseWriter, r *http.Request) {
		ip := r.URL.Query().Get("resource")
		asn, pref := "64500", "192.0.2.0/24"
		if strings.HasPrefix(ip, "203.0.113.") {
			asn, pref = "64999", "203.0.113.0/24"
		}
		fmt.Fprintf(w, `{"data":{"asns":["%s"],"prefix":"%s"}}`, asn, pref)
	})
	mux.HandleFunc("/data/as-overview/data.json", func(w http.ResponseWriter, r *http.Request) {
		h := "Example Org"
		if r.URL.Query().Get("resource") == "AS64999" {
			h = "CloudCo Hosting"
		}
		fmt.Fprintf(w, `{"data":{"holder":%q}}`, h)
	})
	mux.HandleFunc("/data/maxmind-geo-lite/data.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"located_resources":[{"locations":[{"country":"IT"}]}]}}`)
	})
	mux.HandleFunc("/192.0.2.10", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"192.0.2.10","ports":[22,443,3306],"cpes":["cpe:/a:openbsd:openssh:9.2"],"tags":["eol-product"],"vulns":["CVE-2024-1111","CVE-2024-2222"],"hostnames":["www.example.it"]}`)
	})
	mux.HandleFunc("/192.0.2.20", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"192.0.2.20","ports":[443],"cpes":[],"tags":[],"vulns":[],"hostnames":[]}`)
	})
	mux.HandleFunc("/api/v3/breaches", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"Name":"BigLeak","BreachDate":"2025-03-01","AddedDate":"2025-04-01T00:00:00Z","DataClasses":["Email addresses","Passwords"]}]`)
	})
	mux.HandleFunc("/api/v3/breacheddomain/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hibp-api-key") != "chiave-di-prova-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"info":["BigLeak"],"segreteria":["BigLeak"]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// --- preparazione --------------------------------------------------------------

type ambiente struct {
	dir   string
	tls   *httptest.Server
	ris   risolutoreFinto
	fonti *httptest.Server
}

func prepara(t *testing.T) *ambiente {
	t.Helper()
	i18n.Set("it", "")
	dir := t.TempDir()
	t.Setenv("MORRIGAN_CONFIG", dir)
	t.Setenv("MORRIGAN_DATA", filepath.Join(dir, "stato"))
	t.Setenv("MORRIGAN_CACHE", filepath.Join(dir, "cache"))
	t.Setenv("MORRIGAN_KEY_HIBP", "chiave-di-prova-123")
	t.Setenv("PATH", "/nonesiste") // niente subfinder, dnstwist, dnsadm
	fonti := fontiFinte(t)
	for _, k := range []string{"certspotter", "ripestat", "internetdb", "hibp", "crtsh"} {
		Basi[k] = fonti.URL
	}
	for k := range pause {
		pause[k] = 0
	}
	AttesaConnessione = 300 * time.Millisecond
	// il sito TLS del perimetro (cert di httptest: example.com e 127.0.0.1)
	sito := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Frame-Options", "DENY")
		fmt.Fprint(w, "ok")
	}))
	// i rifiuti delle versioni e dei cifrari vecchi sono attesi: niente log
	sito.Config.ErrorLog = log.New(io.Discard, "", 0)
	sito.StartTLS()
	t.Cleanup(sito.Close)
	chiaro := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "in chiaro") }))
	t.Cleanup(chiaro.Close)
	u, _ := url.Parse(sito.URL)
	p, _ := strconv.Atoi(u.Port())
	PorteHTTPS = []int{p}
	u2, _ := url.Parse(chiaro.URL)
	PortaHTTP, _ = strconv.Atoi(u2.Port())
	RadiciTLS = x509.NewCertPool()
	RadiciTLS.AddCert(sito.Certificate())
	t.Cleanup(func() { RadiciTLS = nil; PorteHTTPS = []int{443}; PortaHTTP = 80 })

	ris := risolutoreFinto{
		"example.it NS":                       {rr: []string{"example.it. 300 IN NS ns1.example.it."}},
		"example.it MX":                       {rr: []string{"example.it. 300 IN MX 10 mx.example.it."}},
		"example.it TXT":                      {rr: []string{`example.it. 300 IN TXT "v=spf1 include:spf.a.test include:spf.b.test ~all"`}},
		"example.it A":                        {rr: []string{"example.it. 300 IN A 192.0.2.10"}},
		"spf.a.test TXT":                      {rr: []string{`spf.a.test. 300 IN TXT "v=spf1 a mx include:spf.c.test -all"`}},
		"spf.b.test TXT":                      {rr: []string{`spf.b.test. 300 IN TXT "v=spf1 a mx ptr exists:x.test -all"`}},
		"spf.c.test TXT":                      {rr: []string{`spf.c.test. 300 IN TXT "v=spf1 a mx a:z.test mx:z.test -all"`}},
		"_dmarc.example.it TXT":               {rr: []string{`_dmarc.example.it. 300 IN TXT "v=DMARC1; p=none"`}},
		"selector1._domainkey.example.it TXT": {rr: []string{`selector1._domainkey.example.it. 300 IN TXT "v=DKIM1; k=rsa; p=MIIB"`}},
		"ns1.example.it A":                    {rr: []string{"ns1.example.it. 300 IN A 192.0.2.53"}},
		"mx.example.it A":                     {rr: []string{"mx.example.it. 300 IN A 192.0.2.25"}},
		"25.2.0.192.zen.spamhaus.org A":       {rr: []string{"25.2.0.192.zen.spamhaus.org. 60 IN A 127.0.0.2"}},
		"25.2.0.192.bl.spamcop.net A":         {rr: []string{"25.2.0.192.bl.spamcop.net. 60 IN A 127.255.255.254"}},
		"www.example.it A":                    {rr: []string{"www.example.it. 300 IN A 192.0.2.10"}},
		"api.example.it A":                    {rr: []string{"api.example.it. 300 IN A 192.0.2.20"}},
		"cdn.example.it A":                    {rr: []string{"cdn.example.it. 300 IN CNAME gone.cdn-vendor.test."}, nx: true},
		"shop.example.it A":                   {rr: []string{"shop.example.it. 300 IN A 203.0.113.5"}},
		"intranet.example.it A":               {rr: []string{"intranet.example.it. 300 IN A 10.0.0.5"}},
		"secure.example.it A":                 {rr: []string{"secure.example.it. 300 IN A 127.0.0.1"}},
		"partner.other.org A":                 {rr: []string{"partner.other.org. 300 IN A 203.0.113.9"}},
	}
	RisolutoreDefault = ris
	t.Cleanup(func() { RisolutoreDefault = nil })

	zona := `$ORIGIN example.it.
$TTL 300
@ IN SOA ns1 hostmaster 1 3600 600 86400 300
@ IN NS ns1
@ IN A 192.0.2.10
www IN A 192.0.2.99
api IN A 192.0.2.20
mx IN A 192.0.2.25
ns1 IN A 192.0.2.53
secure IN A 127.0.0.1
intranet IN A 10.0.0.5
`
	zf := filepath.Join(dir, "db.example.it")
	if err := os.WriteFile(zf, []byte(zona), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.toml"), []byte("[host.web]\naddress = \"192.0.2.10\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	per := &Perimeter{Name: "prova", Domains: []string{"Example.IT"}, Networks: []string{"192.0.2.0/24", "127.0.0.1"},
		ASNs: []int{64500}, ExpectedCAs: []string{"Let's Encrypt"}, ZoneFiles: []string{zf}, DNSDesk: "off", ActiveConfirmed: true}
	if err := SavePerimeter(dir, per); err != nil {
		t.Fatal(err)
	}
	// un port scan interno nello storico: 192.0.2.10 con una CVE vista anche da fuori
	interno := &audit.Scan{Kind: audit.KindPorts, Target: "192.0.2.10", Profile: "quick", Started: time.Now().Add(-time.Hour), Finished: time.Now().Add(-time.Hour),
		Hosts: []audit.Host{{Address: "192.0.2.10", Status: "up", Ports: []audit.Port{
			{Proto: "tcp", Port: 22, State: "open"}, {Proto: "tcp", Port: 3306, State: "open", CVEs: []audit.CVE{{ID: "CVE-2024-1111", Severity: "high"}}}}}}}
	if err := audit.Save(interno); err != nil {
		t.Fatal(err)
	}
	return &ambiente{dir: dir, tls: sito, ris: ris, fonti: fonti}
}

func rilievi(s *audit.Scan) map[string]audit.Finding {
	m := map[string]audit.Finding{}
	for _, f := range s.Findings {
		m[f.Check+"|"+f.Subject] = f
	}
	return m
}

func chiavi(m map[string]audit.Finding) string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return strings.Join(l, "\n")
}

// --- prove ---------------------------------------------------------------------

func TestPerimetro(t *testing.T) {
	p := &Perimeter{Name: "p", Domains: []string{"*.Example.IT.", "example.it"}, Networks: []string{"192.0.2.0/24", "198.51.100.7"},
		Exclude: []string{"legacy.example.it", "192.0.2.128/25"}}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Domains, ",") != "example.it" || strings.Join(p.Networks, ",") != "192.0.2.0/24,198.51.100.7/32" {
		t.Fatalf("normalizzato: %+v", p)
	}
	casi := map[string]bool{"a.example.it": true, "example.it": true, "x.legacy.example.it": false, "badexample.it": false, "example.it.evil.org": false}
	for n, atteso := range casi {
		if p.NameInPerimeter(n) != atteso {
			t.Errorf("NameInPerimeter(%s) != %v", n, atteso)
		}
	}
	ip := func(s string) []net.IP { return []net.IP{net.ParseIP(s)} }
	if !p.InPerimeter("a.example.it", ip("192.0.2.5"), nil) {
		t.Error("nome e IP del perimetro")
	}
	if p.InPerimeter("a.example.it", ip("203.0.113.1"), nil) {
		t.Error("nome del perimetro su IP esterno: non si tocca")
	}
	if p.InPerimeter("192.0.2.200", nil, nil) {
		t.Error("IP escluso")
	}
	if p.InPerimeter("a.example.it", nil, nil) {
		t.Error("nome non risolto: non si tocca")
	}
	vuoto := &Perimeter{Name: "v"}
	if vuoto.Normalize() == nil {
		t.Error("perimetro vuoto accettato")
	}
	nuovo := &Perimeter{Name: "n", SchemaVersion: 99, Domains: []string{"a.it"}}
	if nuovo.Normalize() == nil {
		t.Error("versione più nuova accettata")
	}
}

func TestScanEsterno(t *testing.T) {
	a := prepara(t)
	s, err := audit.Run(context.Background(), audit.Options{Kind: audit.KindExternal, Target: "prova", Dir: a.dir,
		Modules: []string{"subdomains", "dns", "networks", "mail", "exposure", "tls", "breaches"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.External == nil {
		t.Fatal("niente risultati esterni")
	}
	for _, m := range s.External.Modules {
		if m.State != audit.ModOK {
			t.Errorf("modulo %s: %s %s", m.ID, m.State, m.Reason)
		}
	}
	r := rilievi(s)
	attesi := []string{
		"x_ca_unexpected|secure.example.it|Shady CA",
		"x_cname_dangling|cdn.example.it",
		"x_name_stale|old.example.it",
		"x_private_ip|intranet.example.it",
		"x_caa_missing|example.it",
		"x_dnssec_off|example.it",
		"x_prefix_undeclared|198.51.100.0/24",
		"x_hosted_outside|shop.example.it|203.0.113.5",
		"x_spf_softfail|example.it",
		"x_spf_lookups|example.it",
		"x_dmarc_none|example.it",
		"x_mtasts_missing|example.it",
		"x_tlsrpt_missing|example.it",
		"x_mx_blacklisted|192.0.2.25|zen.spamhaus.org",
		"x_exposed_port|192.0.2.10|3306",
		"x_exposed_tag|192.0.2.10|eol-product",
		"x_cve_both|192.0.2.10",
		"x_port_mismatch|192.0.2.10",
		"x_tls_invalid|secure.example.it:" + strconv.Itoa(PorteHTTPS[0]),
		"x_hsts_missing|secure.example.it",
		"x_headers_missing|secure.example.it",
		"x_server_banner|secure.example.it",
		"x_http_no_redirect|secure.example.it",
		"x_breach|BigLeak",
		"x_shadow_host|shop.example.it",
		"x_dns_mismatch|www.example.it",
		"x_not_in_inventory|192.0.2.20",
	}
	for _, k := range attesi {
		if _, ok := r[k]; !ok {
			t.Errorf("manca il rilievo %s", k)
		}
	}
	nonAttesi := []string{"x_mx_blacklisted|192.0.2.25|bl.spamcop.net", "x_hosted_outside|partner.other.org|203.0.113.9",
		"x_shadow_host|old.example.it", "x_not_in_inventory|192.0.2.10", "x_spf_missing|example.it"}
	for _, k := range nonAttesi {
		if _, ok := r[k]; ok {
			t.Errorf("rilievo non atteso %s", k)
		}
	}
	if t.Failed() {
		t.Log("rilievi:\n" + chiavi(r))
	}
	if f := r["x_breach|BigLeak"]; f.Severity != audit.Critical || f.Args[1] != "2" {
		t.Errorf("violazione: %+v", f)
	}
	// i nomi fuori perimetro restano, segnati come tali
	for _, n := range s.External.Names {
		if n.Name == "partner.other.org" && n.InPerimeter {
			t.Error("partner.other.org nel perimetro")
		}
		if n.Name == "www.example.it" && (n.InZone == nil || !*n.InZone) {
			t.Error("www.example.it dovrebbe essere nella zona")
		}
	}
	// la violazione: caselle del dominio
	if len(s.External.Breaches) != 1 || strings.Join(s.External.Breaches[0].Accounts, ",") != "info@example.it,segreteria@example.it" {
		t.Errorf("violazioni: %+v", s.External.Breaches)
	}
	// testo di ogni rilievo e riga «cosa fare» presenti nel catalogo
	for _, f := range s.Findings {
		if strings.HasPrefix(audit.FindingText(f), "ui.") {
			t.Errorf("testo mancante per %s", f.Check)
		}
	}
	// i dati si salvano e si rileggono uguali
	l, err := audit.Load(s.ID)
	if err != nil || l.External == nil || len(l.External.Names) != len(s.External.Names) {
		t.Fatalf("rilettura: %v", err)
	}
	b, _ := json.Marshal(l.External)
	if strings.Contains(string(b), "chiave-di-prova-123") {
		t.Error("la chiave HIBP è finita nello scan")
	}
}

func TestModuliSpentiEConfronto(t *testing.T) {
	a := prepara(t)
	os.Unsetenv("MORRIGAN_KEY_HIBP")
	p, _ := LoadPerimeter(a.dir, "prova")
	p.ActiveConfirmed = false
	if err := SavePerimeter(a.dir, p); err != nil {
		t.Fatal(err)
	}
	st := map[string]StatoModulo{}
	for _, x := range StatoModuli(a.dir, p) {
		st[x.ID] = x
	}
	if st["breaches"].Ready || st["breaches"].Reason != "need_key" {
		t.Errorf("violazioni senza chiave: %+v", st["breaches"])
	}
	if st["lookalikes"].Ready || st["lookalikes"].Reason != "need_tool" {
		t.Errorf("dnstwist assente: %+v", st["lookalikes"])
	}
	if st["tls"].Ready || st["tls"].Reason != "need_confirm" {
		t.Errorf("TLS senza conferma: %+v", st["tls"])
	}
	s1, err := audit.Run(context.Background(), audit.Options{Kind: audit.KindExternal, Target: "prova", Dir: a.dir,
		Modules: []string{"subdomains", "dns", "tls", "breaches"}})
	if err != nil {
		t.Fatal(err)
	}
	stati := map[string]string{}
	for _, m := range s1.External.Modules {
		stati[m.ID] = m.State
	}
	if stati["tls"] != audit.ModSkipped || stati["breaches"] != audit.ModSkipped || stati["subdomains"] != audit.ModOK {
		t.Errorf("stati dei moduli: %v", stati)
	}
	if len(s1.External.TLS) != 0 {
		t.Error("TLS è girato senza conferma")
	}
	// un nome nuovo nei certificati: il secondo scan lo segnala
	a.ris["new.example.it A"] = risposta{rr: []string{"new.example.it. 300 IN A 192.0.2.30"}}
	vecchio := Basi["certspotter"]
	nuovo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			fmt.Fprint(w, "[]")
			return
		}
		fmt.Fprint(w, `[{"id":"9","dns_names":["www.example.it","new.example.it"],"issuer":{"friendly_name":"Let's Encrypt"},"not_after":"2099-01-01T00:00:00Z"}]`)
	}))
	defer nuovo.Close()
	Basi["certspotter"] = nuovo.URL
	defer func() { Basi["certspotter"] = vecchio }()
	// la cache del primo scan non deve rispondere al posto della fonte
	os.RemoveAll(filepath.Join(a.dir, "cache"))
	s2, err := audit.Run(context.Background(), audit.Options{Kind: audit.KindExternal, Target: "prova", Dir: a.dir,
		Modules: []string{"subdomains", "dns"}})
	if err != nil {
		t.Fatal(err)
	}
	if s2.Changes == nil || !contiene(s2.Changes.NewNames, "new.example.it") || !contiene(s2.Changes.GoneNames, "old.example.it") {
		t.Fatalf("cambiamenti: %+v", s2.Changes)
	}
}

func TestDnstwistEZone(t *testing.T) {
	out := []byte(`[{"fuzzer":"*original","domain":"example.it","dns_a":["192.0.2.10"]},
	{"fuzzer":"homoglyph","domain":"examp1e.it","dns_a":["203.0.113.66"],"dns_mx":["mail.examp1e.it"]},
	{"fuzzer":"addition","domain":"examplea.it","dns_ns":["ns.parking.test"]},
	{"fuzzer":"bitsquatting","domain":"exampld.it"}]`)
	l, err := LeggiDnstwist(out, "example.it")
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 2 || l[0].Domain != "examp1e.it" || len(l[0].MX) != 1 {
		t.Fatalf("dnstwist: %+v", l)
	}
	if c := PrimaColonna([]byte("ZONE  KIND  VIEW\nexample.it  master  \n10.in-addr.arpa [interna]  master interna\n")); strings.Join(c, ",") != "example.it,10.in-addr.arpa" {
		t.Fatalf("prima colonna: %v", c)
	}
}

func TestRecipe(t *testing.T) {
	dir := t.TempDir()
	r := &Recipe{Name: "settimanale", Perimeter: "prova", Modules: []string{"dns", "mail"}, Every: 10080, Notify: true, Webhook: "https://hooks.example.it/x"}
	if err := SaveRecipe(dir, r); err != nil {
		t.Fatal(err)
	}
	x, err := LoadRecipe(dir, "settimanale")
	if err != nil || x.Kind != audit.KindExternal || x.SchemaVersion != SchemaRecipe {
		t.Fatalf("rilettura: %+v %v", x, err)
	}
	for _, sbagliata := range []*Recipe{
		{Name: "a", Modules: []string{"boh"}},
		{Name: "b", Every: 7},
		{Name: "c", Webhook: "ftp://x"},
		{Name: "../d"},
		{Name: "e", Report: "pdf"},
	} {
		if sbagliata.Normalize() == nil {
			t.Errorf("recipe accettata: %+v", sbagliata)
		}
	}
	nomi := map[string]bool{}
	for _, r := range Recipes(dir) {
		nomi[r.Name] = true
	}
	if !nomi["settimanale"] || !nomi["new-domain"] || !nomi["ssh-access"] {
		t.Fatalf("elenco: %v", nomi)
	}
}
