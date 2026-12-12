// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Analisi delle porte (footprinting): dai servizi trovati da nmap e
// dall'uscita degli script NSE ricava le note di sicurezza di ogni porta e
// di ogni host: servizi in chiaro, certificati e protocolli TLS deboli,
// algoritmi SSH deboli, configurazioni HTTP, FTP, SMB, DNS e SNMP rischiose,
// database raggiungibili, vulnerabilità confermate dagli script "vuln". I
// testi stanno in ui.mr_f_<Check> come per l'audit locale.

package audit

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// servizi in chiaro: la gravità (critica per quelli con le credenziali in
// chiaro e senza alternative cifrate nello stesso protocollo)
var serviziInChiaro = map[string]string{
	"telnet": Critical, "login": Critical, "shell": Critical, "exec": Critical, "rlogin": Critical, "rsh": Critical,
	"ftp": Warning, "tftp": Warning, "pop3": Warning, "imap": Warning, "vnc": Warning, "x11": Warning,
	"snmp": Warning, "ldap": Warning, "nntp": Warning, "irc": Info,
}

// database e cache che di solito non dovrebbero essere raggiungibili dalla rete
var databasi = map[string]bool{
	"mysql": true, "postgresql": true, "ms-sql-s": true, "oracle-tns": true, "mongodb": true, "mongod": true,
	"redis": true, "memcached": true, "elasticsearch": true, "couchdb": true, "cassandra": true,
	"zookeeper": true, "rethinkdb": true, "influxdb": true,
}

// algoritmi SSH deboli (ssh2-enum-algos)
var sshDeboli = []string{
	"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
	"ssh-dss", "arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc",
	"aes128-cbc", "aes192-cbc", "aes256-cbc", "hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com",
}

var (
	reNonDopo     = regexp.MustCompile(`Not valid after:\s*(\d{4}-\d{2}-\d{2})`)
	reSoggetto    = regexp.MustCompile(`(?m)^Subject:\s*(.+)$`)
	reEmittente   = regexp.MustCompile(`(?m)^Issuer:\s*(.+)$`)
	reBitChiave   = regexp.MustCompile(`Public Key bits:\s*(\d+)`)
	reTipoChiave  = regexp.MustCompile(`Public Key type:\s*(\w+)`)
	reFirma       = regexp.MustCompile(`Signature Algorithm:\s*(\S+)`)
	reForzaMinima = regexp.MustCompile(`least strength:\s*([A-F])`)
	reCVEScript   = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	reMetodi      = regexp.MustCompile(`Potentially risky methods:\s*(.+)`)
)

// AnalyzePorts scrive le note di ogni porta aperta e di ogni host.
func AnalyzePorts(hosts []Host, ora time.Time) {
	for i := range hosts {
		h := &hosts[i]
		h.Notes = analizzaHost(h)
		// su questa stessa macchina (loopback) servizi in chiaro e database
		// non sono raggiungibili dalla rete
		locale := false
		if ip := net.ParseIP(h.Address); ip != nil && ip.IsLoopback() {
			locale = true
		}
		for j := range h.Ports {
			p := &h.Ports[j]
			if p.State != "open" {
				p.Notes = nil
				continue
			}
			p.Notes = analizzaPorta(p, ora)
			if locale {
				tenute := p.Notes[:0]
				for _, n := range p.Notes {
					if n.Check != "p_cleartext" && n.Check != "p_database" {
						tenute = append(tenute, n)
					}
				}
				p.Notes = tenute
			}
		}
	}
}

func nota(sev, check, subject string, args ...string) Finding {
	return Finding{Check: check, Severity: sev, Subject: subject, Args: args}
}

func analizzaPorta(p *Port, ora time.Time) []Finding {
	var out []Finding
	porta := strconv.Itoa(p.Port) + "/" + p.Proto
	sub := func(c string) string { return porta + ":" + c }
	servizio := strings.TrimPrefix(p.Service, "ssl/")
	tls := p.Tunnel == "ssl" || strings.HasPrefix(p.Service, "ssl/") || p.Scripts["ssl-cert"] != ""

	// --- servizi in chiaro ---
	if sev, ok := serviziInChiaro[servizio]; ok && !tls {
		// SMTP, IMAP e POP3 con STARTTLS hanno l'alternativa cifrata
		if !strings.Contains(strings.ToUpper(p.Scripts["imap-capabilities"]+p.Scripts["pop3-capabilities"]), "STARTTLS") &&
			!strings.Contains(strings.ToUpper(p.Scripts["imap-capabilities"]+p.Scripts["pop3-capabilities"]), "STLS") {
			out = append(out, nota(sev, "p_cleartext", sub("cleartext"), servizio, porta))
		}
	}
	if servizio == "smtp" && p.Scripts["smtp-commands"] != "" && !strings.Contains(strings.ToUpper(p.Scripts["smtp-commands"]), "STARTTLS") {
		out = append(out, nota(Warning, "p_smtp_no_starttls", sub("starttls"), porta))
	}
	if (servizio == "http" || servizio == "http-proxy") && !tls && strings.Contains(p.Scripts["http-auth"], "Basic") {
		out = append(out, nota(Warning, "p_http_basic_clear", sub("basic"), porta))
	}

	// --- database e cache raggiungibili ---
	if databasi[servizio] {
		out = append(out, nota(Warning, "p_database", sub("database"), servizio, porta))
		// risposte senza autenticazione
		for _, sc := range []string{"redis-info", "mongodb-info", "memcached-info", "couchdb-stats"} {
			if o := p.Scripts[sc]; o != "" && !strings.Contains(strings.ToLower(o), "authentication") && !strings.Contains(strings.ToLower(o), "error") {
				out = append(out, nota(Critical, "p_noauth", sub("noauth"), servizio, porta))
				break
			}
		}
	}

	// --- certificato TLS ---
	if c := p.Scripts["ssl-cert"]; c != "" {
		if m := reNonDopo.FindStringSubmatch(c); m != nil {
			if t, err := time.Parse("2006-01-02", m[1]); err == nil {
				switch giorni := int(t.Sub(ora).Hours() / 24); {
				case giorni < 0:
					out = append(out, nota(Critical, "p_cert_expired", sub("cert"), porta, m[1]))
				case giorni < 30:
					out = append(out, nota(Warning, "p_cert_expiring", sub("cert"), porta, m[1], strconv.Itoa(giorni)))
				}
			}
		}
		so, em := reSoggetto.FindStringSubmatch(c), reEmittente.FindStringSubmatch(c)
		if so != nil && em != nil && strings.TrimSpace(so[1]) == strings.TrimSpace(em[1]) {
			out = append(out, nota(Warning, "p_cert_selfsigned", sub("selfsigned"), porta))
		}
		if m := reBitChiave.FindStringSubmatch(c); m != nil {
			bit, _ := strconv.Atoi(m[1])
			tipo := "rsa"
			if t := reTipoChiave.FindStringSubmatch(c); t != nil {
				tipo = strings.ToLower(t[1])
			}
			if (tipo == "rsa" || tipo == "dsa") && bit > 0 && bit < 2048 {
				out = append(out, nota(Warning, "p_cert_weak_key", sub("key"), porta, tipo, m[1]))
			}
		}
		if m := reFirma.FindStringSubmatch(c); m != nil {
			f := strings.ToLower(m[1])
			if strings.Contains(f, "md5") || strings.Contains(f, "sha1") {
				out = append(out, nota(Warning, "p_cert_weak_sig", sub("sig"), porta, m[1]))
			}
		}
	}
	// --- protocolli e cifrari TLS ---
	if c := p.Scripts["ssl-enum-ciphers"]; c != "" {
		var vecchi []string
		for _, v := range []string{"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"} {
			if strings.Contains(c, v+":") {
				vecchi = append(vecchi, v)
			}
		}
		if len(vecchi) > 0 {
			sev := Warning
			if vecchi[0] == "SSLv2" || vecchi[0] == "SSLv3" {
				sev = Critical
			}
			out = append(out, nota(sev, "p_tls_old", sub("tlsold"), porta, strings.Join(vecchi, ", ")))
		}
		if m := reForzaMinima.FindStringSubmatch(c); m != nil && m[1] >= "C" {
			sev := Warning
			if m[1] == "F" {
				sev = Critical
			}
			out = append(out, nota(sev, "p_tls_weak_ciphers", sub("ciphers"), porta, m[1]))
		}
	}
	for _, sc := range []string{"ssl-heartbleed", "ssl-poodle", "ssl-ccs-injection", "ssl-dh-params", "sslv2-drown"} {
		if vulnerabile(p.Scripts[sc]) {
			out = append(out, nota(Critical, "p_vuln", sub("vuln-"+sc), porta, sc, titoloVuln(p.Scripts[sc]), cveScript(p.Scripts[sc])))
		}
	}

	// --- SSH ---
	if c := p.Scripts["ssh2-enum-algos"]; c != "" {
		var deboli []string
		for _, a := range sshDeboli {
			if regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(a) + `\s*$`).MatchString(c) {
				deboli = append(deboli, a)
			}
		}
		if len(deboli) > 0 {
			out = append(out, nota(Warning, "p_ssh_weak_algos", sub("sshalgos"), porta, strings.Join(deboli, ", ")))
		}
	}
	if c := p.Scripts["ssh-hostkey"]; c != "" {
		for _, riga := range strings.Split(c, "\n") {
			f := strings.Fields(riga)
			if len(f) >= 3 {
				bit, _ := strconv.Atoi(f[0])
				tipo := strings.Trim(f[len(f)-1], "()")
				if tipo == "DSA" || (tipo == "RSA" && bit > 0 && bit < 2048) {
					out = append(out, nota(Warning, "p_ssh_weak_hostkey", sub("hostkey"), porta, tipo, f[0]))
					break
				}
			}
		}
	}
	if strings.Contains(p.Scripts["sshv1"], "supports SSHv1") {
		out = append(out, nota(Critical, "p_sshv1", sub("sshv1"), porta))
	}

	// --- HTTP ---
	if m := reMetodi.FindStringSubmatch(p.Scripts["http-methods"]); m != nil {
		out = append(out, nota(Warning, "p_http_methods", sub("methods"), porta, strings.TrimSpace(m[1])))
	}
	if strings.Contains(p.Scripts["http-title"], "Index of /") || p.Scripts["http-ls"] != "" {
		out = append(out, nota(Warning, "p_http_listing", sub("listing"), porta))
	}
	if p.Scripts["http-git"] != "" {
		out = append(out, nota(Critical, "p_http_git", sub("git"), porta))
	}
	if tls && strings.HasPrefix(servizio, "http") {
		if h := p.Scripts["http-headers"]; h != "" && !strings.Contains(strings.ToLower(h), "strict-transport-security") {
			out = append(out, nota(Info, "p_http_no_hsts", sub("hsts"), porta))
		}
	}
	if strings.Contains(strings.ToLower(p.Scripts["http-open-proxy"]), "potentially open proxy") {
		out = append(out, nota(Critical, "p_open_proxy", sub("proxy"), porta))
	}

	// --- FTP, DNS, SNMP ---
	if o := p.Scripts["ftp-anon"]; strings.Contains(o, "Anonymous FTP login allowed") {
		sev := Warning
		if strings.Contains(o, "WRITEABLE") || strings.Contains(o, "WRITABLE") {
			sev = Critical
		}
		out = append(out, nota(sev, "p_ftp_anon", sub("ftpanon"), porta))
	}
	if strings.Contains(p.Scripts["dns-recursion"], "Recursion appears to be enabled") {
		out = append(out, nota(Warning, "p_dns_recursion", sub("recursion"), porta))
	}
	if p.Scripts["snmp-info"] != "" || p.Scripts["snmp-sysdescr"] != "" {
		out = append(out, nota(Warning, "p_snmp_public", sub("snmppublic"), porta))
	}

	// --- vulnerabilità confermate dagli script (profilo vuln) ---
	for _, id := range chiaviOrdinate(p.Scripts) {
		if strings.HasPrefix(id, "ssl-") || id == "sslv2-drown" {
			continue // già sopra
		}
		if vulnerabile(p.Scripts[id]) {
			out = append(out, nota(Critical, "p_vuln", sub("vuln-"+id), porta, id, titoloVuln(p.Scripts[id]), cveScript(p.Scripts[id])))
		}
	}
	return out
}

func analizzaHost(h *Host) []Finding {
	var out []Finding
	sc := h.Scripts
	if sc == nil {
		return nil
	}
	if o := sc["smb2-security-mode"]; strings.Contains(o, "not required") {
		out = append(out, nota(Warning, "p_smb_signing", "host:smbsigning"))
	}
	if o := strings.ToLower(sc["smb-security-mode"]); strings.Contains(o, "message_signing: disabled") {
		out = append(out, nota(Warning, "p_smb_signing", "host:smbsigning"))
	}
	if o := strings.ToLower(sc["smb-security-mode"]); strings.Contains(o, "account_used: guest") {
		out = append(out, nota(Warning, "p_smb_guest", "host:smbguest"))
	}
	if o := sc["smb-protocols"]; strings.Contains(o, "SMBv1") || strings.Contains(o, "NT LM 0.12") {
		out = append(out, nota(Critical, "p_smbv1", "host:smbv1"))
	}
	for _, id := range chiaviOrdinate(sc) {
		if vulnerabile(sc[id]) {
			out = append(out, nota(Critical, "p_vuln_host", "host:vuln-"+id, id, titoloVuln(sc[id]), cveScript(sc[id])))
		}
	}
	// note doppie (smb2 e smb insieme) una volta sola
	visti := map[string]bool{}
	pulite := out[:0]
	for _, n := range out {
		if !visti[n.Subject] {
			visti[n.Subject] = true
			pulite = append(pulite, n)
		}
	}
	return pulite
}

// vulnerabile: l'uscita di uno script vuln dice VULNERABLE (anche LIKELY).
func vulnerabile(o string) bool {
	return strings.Contains(o, "State: VULNERABLE") || strings.Contains(o, "State: LIKELY VULNERABLE")
}

// titoloVuln: la riga dopo "VULNERABLE:" negli script vuln.
func titoloVuln(o string) string {
	righe := strings.Split(o, "\n")
	for i, r := range righe {
		if strings.HasSuffix(strings.TrimSpace(r), "VULNERABLE:") && i+1 < len(righe) {
			return strings.TrimSpace(righe[i+1])
		}
	}
	return ""
}

// cveScript: i CVE citati dall'uscita di uno script.
func cveScript(o string) string {
	l := reCVEScript.FindAllString(o, -1)
	sort.Strings(l)
	var u []string
	for i, x := range l {
		if i == 0 || x != l[i-1] {
			u = append(u, x)
		}
	}
	return strings.Join(u, ", ")
}

func chiaviOrdinate(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// cveENoteNuove: CVE aperti e note di attenzione comparsi da prev a cur
// (solo se anche prev aveva cercato i CVE, o il primo footprint
// segnalerebbe tutto come nuovo).
func cveENoteNuove(prev, cur *Scan) ([]CVERef, []NoteRef) {
	cvePrima, notePrima := map[string]bool{}, map[string]bool{}
	for _, h := range prev.Hosts {
		for _, n := range h.Notes {
			notePrima[h.Address+"|"+n.Check+"|"+n.Subject] = true
		}
		for _, p := range h.Ports {
			for _, n := range p.Notes {
				notePrima[h.Address+"|"+n.Check+"|"+n.Subject] = true
			}
			for _, c := range p.CVEs {
				if !c.Fixed {
					cvePrima[fmt.Sprintf("%s|%d/%s|%s", h.Address, p.Port, p.Proto, c.ID)] = true
				}
			}
		}
	}
	var cve []CVERef
	var note []NoteRef
	confrontaNote := prev.Analyzed && cur.Analyzed
	for _, h := range cur.Hosts {
		tutte := append([]Finding{}, h.Notes...)
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			tutte = append(tutte, p.Notes...)
			if prev.CVEChecked.IsZero() || cur.CVEChecked.IsZero() {
				continue
			}
			for _, c := range p.CVEs {
				if !c.Fixed && !cvePrima[fmt.Sprintf("%s|%d/%s|%s", h.Address, p.Port, p.Proto, c.ID)] {
					cve = append(cve, CVERef{Host: h.Address, Proto: p.Proto, Port: p.Port, ID: c.ID, Severity: c.Severity, Score: c.Score})
				}
			}
		}
		if !confrontaNote {
			continue
		}
		for _, n := range tutte {
			if (n.Severity == Critical || n.Severity == Warning) && !notePrima[h.Address+"|"+n.Check+"|"+n.Subject] {
				note = append(note, NoteRef{Host: h.Address, Note: n})
			}
		}
	}
	sort.SliceStable(cve, func(i, j int) bool { return cve[i].Score > cve[j].Score })
	return cve, note
}
