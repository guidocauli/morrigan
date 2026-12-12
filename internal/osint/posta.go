// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Modulo Posta (passivo): per ogni dominio del perimetro MX, SPF, DMARC,
// DKIM (selettori comuni), MTA-STS, TLS-RPT e BIMI, più le liste nere
// (DNSBL) per gli indirizzi dei server di posta. Un dominio che non manda
// posta dovrebbe dirlo (SPF -all e DMARC reject), altrimenti chiunque può
// usarlo come mittente.

package osint

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/guidocauli/morrigan/internal/audit"
)

// SelettoriDKIM: quelli più diffusi (Microsoft 365, Google, provider, default).
var SelettoriDKIM = []string{"default", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "mx", "key1", "sig1", "everlytickey1", "mandrill", "protonmail"}

// ListeDNSBL: liste nere interrogate per gli IP dei server MX.
var ListeDNSBL = []string{"zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "psbl.surriel.com"}

func testi(ctx context.Context, r Risolutore, nome string) ([]string, error) {
	l, _, err := valori(ctx, r, nome, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range l {
		out = append(out, strings.Join(rr.(*dns.TXT).Txt, ""))
	}
	return out, nil
}

func conPrefisso(l []string, p string) []string {
	var out []string
	for _, s := range l {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), strings.ToLower(p)) {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func moduloPosta(ctx context.Context, e *Esecuzione) (int, error) {
	r := nuovoRisolutore()
	for i, d := range e.Per.Domains {
		e.Avanza(float64(i)/float64(len(e.Per.Domains)), d)
		mi, err := controllaPosta(ctx, e, r, d)
		if err != nil {
			if ctx.Err() != nil {
				return i, audit.ErrCancelled
			}
			continue
		}
		e.Ris.Mail = append(e.Ris.Mail, mi)
	}
	return len(e.Ris.Mail), nil
}

func controllaPosta(ctx context.Context, e *Esecuzione, r Risolutore, d string) (audit.MailInfo, error) {
	mi := audit.MailInfo{Domain: d}
	mx, _, err := valori(ctx, r, d, dns.TypeMX)
	if err != nil {
		return mi, err
	}
	nullMX := false
	for _, rr := range mx {
		m := rr.(*dns.MX)
		h := strings.TrimSuffix(strings.ToLower(m.Mx), ".")
		if h == "" {
			nullMX = true
			continue
		}
		mi.MX = append(mi.MX, strconv.Itoa(int(m.Preference))+" "+h)
	}
	riceve := len(mi.MX) > 0
	// SPF
	txt, _ := testi(ctx, r, d)
	spf := conPrefisso(txt, "v=spf1")
	switch {
	case len(spf) > 1:
		mi.SPF = spf[0]
		e.Rilievo("x_spf_multiple", audit.Warning, d, d)
	case len(spf) == 1:
		mi.SPF = spf[0]
	}
	if mi.SPF == "" {
		if riceve {
			e.Rilievo("x_spf_missing", audit.Warning, d, d)
		} else {
			e.Rilievo("x_spf_missing_nomail", audit.Warning, d, d)
		}
	} else {
		valutaSPF(ctx, e, r, d, mi.SPF)
	}
	// DMARC
	dm := conPrefisso(mustTesti(ctx, r, "_dmarc."+d), "v=DMARC1")
	if len(dm) > 0 {
		mi.DMARC = dm[0]
		valutaDMARC(e, d, mi.DMARC, riceve || nullMX)
	} else {
		e.Rilievo("x_dmarc_missing", audit.Warning, d, d)
	}
	// DKIM: i selettori comuni (uno sconosciuto non si può trovare)
	for _, s := range SelettoriDKIM {
		if t := mustTesti(ctx, r, s+"._domainkey."+d); len(t) > 0 {
			for _, x := range t {
				if strings.Contains(x, "p=") {
					mi.DKIM = aggiungi(mi.DKIM, s)
				}
			}
		}
	}
	if riceve && len(mi.DKIM) == 0 {
		e.Rilievo("x_dkim_unknown", audit.Info, d, d)
	}
	// MTA-STS e TLS-RPT (servono a chi riceve posta)
	if riceve {
		if st := conPrefisso(mustTesti(ctx, r, "_mta-sts."+d), "v=STSv1"); len(st) > 0 {
			mi.MTASTS = st[0]
			if modo := politicaMTASTS(ctx, e, d); modo != "" {
				mi.MTASTS += " · mode: " + modo
				if modo != "enforce" {
					e.Rilievo("x_mtasts_testing", audit.Info, d, d, modo)
				}
			}
		} else {
			e.Rilievo("x_mtasts_missing", audit.Info, d, d)
		}
		if tr := conPrefisso(mustTesti(ctx, r, "_smtp._tls."+d), "v=TLSRPTv1"); len(tr) > 0 {
			mi.TLSRPT = tr[0]
		} else {
			e.Rilievo("x_tlsrpt_missing", audit.Info, d, d)
		}
	}
	if b := conPrefisso(mustTesti(ctx, r, "default._bimi."+d), "v=BIMI1"); len(b) > 0 {
		mi.BIMI = b[0]
	}
	// liste nere degli IP dei server MX
	for _, m := range mi.MX {
		h := m[strings.IndexByte(m, ' ')+1:]
		_, a, _, _, _ := risolvi(ctx, r, h)
		for _, ip := range a {
			for _, lista := range dnsbl(ctx, r, ip) {
				mi.Blacklists = aggiungi(mi.Blacklists, ip+" "+lista)
				e.Rilievo("x_mx_blacklisted", audit.Critical, ip+"|"+lista, h, ip, lista)
			}
		}
	}
	return mi, nil
}

func mustTesti(ctx context.Context, r Risolutore, nome string) []string {
	l, _ := testi(ctx, r, nome)
	return l
}

// valutaSPF: il qualificatore di all e le interrogazioni DNS (massimo 10).
func valutaSPF(ctx context.Context, e *Esecuzione, r Risolutore, d, spf string) {
	all := ""
	for _, t := range strings.Fields(strings.ToLower(spf)) {
		switch t {
		case "+all", "all":
			all = "+"
		case "?all":
			all = "?"
		case "~all":
			all = "~"
		case "-all":
			all = "-"
		}
		if strings.HasPrefix(t, "ptr") {
			e.Rilievo("x_spf_ptr", audit.Info, d, d)
		}
	}
	switch all {
	case "+":
		e.Rilievo("x_spf_pass_all", audit.Critical, d, d)
	case "?", "":
		if !strings.Contains(strings.ToLower(spf), "redirect=") {
			e.Rilievo("x_spf_neutral", audit.Warning, d, d)
		}
	case "~":
		e.Rilievo("x_spf_softfail", audit.Info, d, d)
	}
	if n := contaLookupSPF(ctx, r, spf, 0, map[string]bool{}); n > 10 {
		e.Rilievo("x_spf_lookups", audit.Warning, d, d, strconv.Itoa(n))
	}
}

// contaLookupSPF: i meccanismi che costano un'interrogazione DNS, seguendo
// include e redirect (RFC 7208, limite 10).
func contaLookupSPF(ctx context.Context, r Risolutore, spf string, prof int, visti map[string]bool) int {
	if prof > 10 {
		return 0
	}
	n := 0
	for _, t := range strings.Fields(strings.ToLower(spf)) {
		t = strings.TrimLeft(t, "+-~?")
		switch {
		case strings.HasPrefix(t, "include:"), strings.HasPrefix(t, "redirect="):
			n++
			dom := t[strings.IndexAny(t, ":=")+1:]
			if !visti[dom] {
				visti[dom] = true
				for _, s := range conPrefisso(mustTesti(ctx, r, dom), "v=spf1") {
					n += contaLookupSPF(ctx, r, s, prof+1, visti)
				}
			}
		case t == "a", strings.HasPrefix(t, "a:"), strings.HasPrefix(t, "a/"),
			t == "mx", strings.HasPrefix(t, "mx:"), strings.HasPrefix(t, "mx/"),
			strings.HasPrefix(t, "ptr"), strings.HasPrefix(t, "exists:"):
			n++
		}
	}
	return n
}

// valutaDMARC: politica, rapporti e percentuale.
func valutaDMARC(e *Esecuzione, d, rec string, riceve bool) {
	tag := map[string]string{}
	for _, p := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok {
			tag[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	switch strings.ToLower(tag["p"]) {
	case "reject":
		e.Rilievo("x_dmarc_reject", audit.OK, d, d)
	case "quarantine":
		e.Rilievo("x_dmarc_quarantine", audit.Info, d, d)
	default:
		e.Rilievo("x_dmarc_none", audit.Warning, d, d)
	}
	if tag["rua"] == "" && riceve {
		e.Rilievo("x_dmarc_no_rua", audit.Info, d, d)
	}
	if p, ok := tag["pct"]; ok && p != "100" {
		e.Rilievo("x_dmarc_pct", audit.Info, d, d, p)
	}
}

// politicaMTASTS: il modo della politica pubblicata (enforce, testing, none).
func politicaMTASTS(ctx context.Context, e *Esecuzione, d string) string {
	u := "https://mta-sts." + d + "/.well-known/mta-sts.txt"
	ctx, annulla := context.WithTimeout(ctx, 15*time.Second)
	defer annulla()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	res, err := e.Rete.Client.Do(req)
	if err != nil {
		e.Rilievo("x_mtasts_policy", audit.Warning, d, d)
		return ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusOK {
		e.Rilievo("x_mtasts_policy", audit.Warning, d, d)
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.TrimSpace(strings.ToLower(k)) == "mode" {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

// dnsbl: le liste in cui l'IPv4 compare (le risposte 127.255.255.x sono
// errori della lista, per esempio Spamhaus con un risolutore pubblico).
func dnsbl(ctx context.Context, r Risolutore, ip string) []string {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return nil
	}
	rev := strconv.Itoa(int(v4[3])) + "." + strconv.Itoa(int(v4[2])) + "." + strconv.Itoa(int(v4[1])) + "." + strconv.Itoa(int(v4[0]))
	var out []string
	for _, l := range ListeDNSBL {
		a, _, err := valori(ctx, r, rev+"."+l, dns.TypeA)
		if err != nil {
			continue
		}
		for _, rr := range a {
			x := rr.(*dns.A).A.To4()
			if x != nil && x[0] == 127 && !(x[1] == 255 && x[2] == 255) {
				out = append(out, l)
				break
			}
		}
	}
	return out
}
