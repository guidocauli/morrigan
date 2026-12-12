// cve_test.go — Guido Cauli <guido.cauli@gmail.com>

package audit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCPE23(t *testing.T) {
	l := cpe23("cpe:/a:openbsd:openssh:9.2p1", "")
	if len(l) != 2 || l[0] != "cpe:2.3:a:openbsd:openssh:9.2p1" || l[1] != "cpe:2.3:a:openbsd:openssh:9.2:p1" {
		t.Fatalf("openssh %q", l)
	}
	if l := cpe23("cpe:/a:igor_sysoev:nginx", "1.22.1"); len(l) != 1 || l[0] != "cpe:2.3:a:igor_sysoev:nginx:1.22.1" {
		t.Fatalf("senza versione nel CPE %q", l)
	}
	if l := cpe23("cpe:/o:linux:linux_kernel", ""); l != nil {
		t.Fatalf("senza versione %q", l)
	}
}

func TestDistroDaBanner(t *testing.T) {
	d := distroDaBanner(Port{Product: "OpenSSH", Version: "9.2p1 Debian 2+deb12u3 (protocol 2.0)"})
	if d == nil || d.Ecosistema != "Debian:12" || d.Versione != "1:9.2p1-2+deb12u3" || d.Nome != "openssh" {
		t.Fatalf("debian %+v", d)
	}
	d = distroDaBanner(Port{Product: "OpenSSH", Version: "8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)"})
	if d == nil || d.Ecosistema != "Ubuntu:22.04:LTS" || d.Versione != "1:8.9p1-3ubuntu0.6" {
		t.Fatalf("ubuntu %+v", d)
	}
	if distroDaBanner(Port{Product: "nginx", Version: "1.22.1"}) != nil {
		t.Fatal("nginx non ha la revisione")
	}
}

// NVD trova due CVE per OpenSSH 9.2:p1 (non per 9.2p1); OSV dice che per la
// revisione Debian ne resta aperto uno solo e ne aggiunge uno suo
func TestLookupCVE(t *testing.T) {
	var richieste []string
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cpe := r.URL.Query().Get("virtualMatchString")
		richieste = append(richieste, cpe)
		if r.Header.Get("apiKey") != "" {
			t.Error("chiave inattesa")
		}
		if cpe != "cpe:2.3:a:openbsd:openssh:9.2:p1" {
			io.WriteString(w, `{"vulnerabilities":[]}`)
			return
		}
		io.WriteString(w, `{"vulnerabilities":[
		 {"cve":{"id":"CVE-2023-38408","published":"2023-07-20T03:15:10.170","descriptions":[{"lang":"en","value":"PKCS#11 in ssh-agent"}],
		  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}]},
		  "references":[{"url":"https://example.org/a"}]}},
		 {"cve":{"id":"CVE-2023-48795","published":"2023-12-18T16:15:10.897","descriptions":[{"lang":"en","value":"Terrapin"}],
		  "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5.9,"baseSeverity":"MEDIUM"}}]}}}]}`)
	}))
	defer nvd.Close()
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Version string
			Package struct{ Name, Ecosystem string }
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Package.Ecosystem != "Debian:12" || q.Version != "1:9.2p1-2+deb12u3" {
			t.Errorf("OSV %+v", q)
		}
		io.WriteString(w, `{"vulns":[{"id":"DEBIAN-CVE-2023-48795","upstream":["CVE-2023-48795"]},
		 {"id":"DEBIAN-CVE-2025-26465","upstream":["CVE-2025-26465"],"summary":"solo Debian"}]}`)
	}))
	defer osv.Close()
	s := &Scan{Kind: KindPorts, Hosts: []Host{{Address: "10.0.0.5", Status: "up", Ports: []Port{
		{Proto: "tcp", Port: 22, State: "open", Product: "OpenSSH", Version: "9.2p1 Debian 2+deb12u3 (protocol 2.0)", CPE: []string{"cpe:/a:openbsd:openssh:9.2p1"}},
		{Proto: "tcp", Port: 2222, State: "open", Product: "OpenSSH", Version: "9.2p1 Debian 2+deb12u3 (protocol 2.0)", CPE: []string{"cpe:/a:openbsd:openssh:9.2p1"}},
		{Proto: "tcp", Port: 80, State: "closed", CPE: []string{"cpe:/a:apache:http_server:2.4.57"}},
	}}}}
	t.Setenv("NVD_API_KEY", "")
	o := CVEOptions{Dir: t.TempDir(), Client: nvd.Client(), NVDURL: nvd.URL, OSVURL: osv.URL, CacheDir: t.TempDir(), Pause: time.Millisecond}
	if err := LookupCVE(context.Background(), s, o); err != nil {
		t.Fatal(err)
	}
	// una sola domanda per le due porte uguali: 9.2p1, poi 9.2:p1
	if strings.Join(richieste, " ") != "cpe:2.3:a:openbsd:openssh:9.2p1 cpe:2.3:a:openbsd:openssh:9.2:p1" {
		t.Fatalf("richieste %q", richieste)
	}
	l := s.Hosts[0].Ports[0].CVEs
	if len(l) != 3 || len(s.Hosts[0].Ports[1].CVEs) != 3 || s.Hosts[0].Ports[2].CVEs != nil {
		t.Fatalf("cve %+v", l)
	}
	// aperti prima (per punteggio), corretti in fondo
	if l[0].ID != "CVE-2023-48795" || l[0].Fixed || l[0].Severity != "medium" || strings.Join(l[0].Sources, "+") != "nvd+osv" {
		t.Errorf("primo %+v", l[0])
	}
	if l[1].ID != "CVE-2025-26465" || l[1].Fixed || l[1].Summary != "solo Debian" {
		t.Errorf("secondo %+v", l[1])
	}
	if l[2].ID != "CVE-2023-38408" || !l[2].Fixed || l[2].Distro != "Debian 12" || l[2].Score != 9.8 || l[2].Severity != "critical" {
		t.Errorf("terzo %+v", l[2])
	}
	// seconda volta: dalla cache, nessuna richiesta
	richieste = nil
	if err := LookupCVE(context.Background(), s, o); err != nil || len(richieste) != 0 {
		t.Fatalf("cache: %v %q", err, richieste)
	}
	// NVD che rifiuta: errore, nessun CVE
	rifiuta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer rifiuta.Close()
	o.NVDURL, o.Refresh = rifiuta.URL, true
	if err := LookupCVE(context.Background(), s, o); err == nil || len(s.Hosts[0].Ports[0].CVEs) != 3 {
		t.Fatalf("rifiuto: %v %+v", err, s.Hosts[0].Ports[0].CVEs)
	}
	// porta senza versione nel CPE né nel servizio: nessuna domanda, niente panico
	if _, ok := domandaPorta(Port{Product: "x", CPE: []string{"cpe:/a:x:y"}}); ok {
		t.Fatal("domanda senza versione")
	}
	if d, ok := domandaPorta(Port{Product: "nginx", CPE: []string{"cpe:/a:igor_sysoev:nginx:1.22.1"}}); !ok || d.Nome != "nginx" {
		t.Fatalf("senza versione del servizio %+v", d)
	}
}

// sulla stessa macchina niente servizi in chiaro né database "dalla rete"
func TestAnalyzeLoopback(t *testing.T) {
	h := []Host{{Address: "127.0.0.1", Status: "up", Ports: []Port{{Proto: "tcp", Port: 23, State: "open", Service: "telnet"}, {Proto: "tcp", Port: 6379, State: "open", Service: "redis"}}}}
	AnalyzePorts(h, time.Now())
	if len(h[0].Ports[0].Notes)+len(h[0].Ports[1].Notes) != 0 {
		t.Fatalf("%+v", h[0].Ports)
	}
}

func TestAnalyzePorts(t *testing.T) {
	ora := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	h := []Host{{Address: "10.0.0.9", Status: "up",
		Scripts: map[string]string{"smb2-security-mode": "3:1:1: \n  Message signing enabled but not required", "smb-protocols": "dialects: \n  NT LM 0.12 (SMBv1) [dangerous, but default]"},
		Ports: []Port{
			{Proto: "tcp", Port: 23, State: "open", Service: "telnet"},
			{Proto: "tcp", Port: 443, State: "open", Service: "https", Tunnel: "ssl", Scripts: map[string]string{
				"ssl-cert":         "Subject: commonName=x\nIssuer: commonName=x\nPublic Key type: rsa\nPublic Key bits: 1024\nSignature Algorithm: sha1WithRSAEncryption\nNot valid after:  2026-01-01T00:00:00",
				"ssl-enum-ciphers": "  TLSv1.0: \n  TLSv1.2: \n  least strength: C",
				"http-headers":     "Server: x",
			}},
			{Proto: "tcp", Port: 22, State: "open", Service: "ssh", Scripts: map[string]string{
				"ssh2-enum-algos": "  kex_algorithms: (2)\n      curve25519-sha256\n      diffie-hellman-group1-sha1\n  encryption_algorithms: (1)\n      aes128-cbc",
				"ssh-hostkey":     "  1024 aa:bb (DSA)\n  256 cc:dd (ED25519)",
			}},
			{Proto: "tcp", Port: 6379, State: "open", Service: "redis", Scripts: map[string]string{"redis-info": "Version: 7.0.11"}},
			{Proto: "tcp", Port: 445, State: "open", Service: "microsoft-ds", Scripts: map[string]string{
				"smb-vuln-ms17-010": "VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n    State: VULNERABLE\n    IDs:  CVE:CVE-2017-0143",
			}},
			{Proto: "tcp", Port: 25, State: "closed", Service: "smtp"},
		}}}
	AnalyzePorts(h, ora)
	controlli := func(l []Finding) string {
		var c []string
		for _, f := range l {
			c = append(c, f.Check+":"+f.Severity)
		}
		return strings.Join(c, " ")
	}
	attesi := []string{
		"p_cleartext:critical",
		"p_cert_expired:critical p_cert_selfsigned:warning p_cert_weak_key:warning p_cert_weak_sig:warning p_tls_old:warning p_tls_weak_ciphers:warning p_http_no_hsts:info",
		"p_ssh_weak_algos:warning p_ssh_weak_hostkey:warning",
		"p_database:warning p_noauth:critical",
		"p_vuln:critical",
		"",
	}
	for i, a := range attesi {
		if g := controlli(h[0].Ports[i].Notes); g != a {
			t.Errorf("porta %d: %q, attese %q", h[0].Ports[i].Port, g, a)
		}
	}
	if g := controlli(h[0].Notes); g != "p_smb_signing:warning p_smbv1:critical" {
		t.Errorf("host: %q", g)
	}
	if a := h[0].Ports[4].Notes[0].Args; a[3] != "CVE-2017-0143" || !strings.Contains(a[2], "ms17-010") {
		t.Errorf("vuln %q", a)
	}
	if a := h[0].Ports[2].Notes[0].Args; a[1] != "diffie-hellman-group1-sha1, aes128-cbc" {
		t.Errorf("ssh %q", a)
	}
}

// CVE nuovi tra due scan con i CVE cercati
func TestCompareCVE(t *testing.T) {
	porta := func(cve ...CVE) []Port { return []Port{{Proto: "tcp", Port: 22, State: "open", CVEs: cve}} }
	prev := &Scan{ID: "a", Kind: KindPorts, Profile: ProfileFootprint, CVEChecked: time.Now(), Analyzed: true,
		Hosts: []Host{{Address: "10.0.0.5", Status: "up", Ports: porta(CVE{ID: "CVE-1", Severity: "high"})}}}
	cur := &Scan{ID: "b", Kind: KindPorts, Profile: ProfileFootprint, CVEChecked: time.Now(), Analyzed: true,
		Hosts: []Host{{Address: "10.0.0.5", Status: "up", Ports: porta(CVE{ID: "CVE-1", Severity: "high"}, CVE{ID: "CVE-2", Severity: "critical", Score: 9.8}, CVE{ID: "CVE-3", Fixed: true})}}}
	c := Compare(prev, cur)
	if len(c.NewCVEs) != 1 || c.NewCVEs[0].ID != "CVE-2" || c.Empty() {
		t.Fatalf("%+v", c.NewCVEs)
	}
	// senza CVE cercati nel precedente: niente "nuovi"
	prev.CVEChecked = time.Time{}
	if c := Compare(prev, cur); len(c.NewCVEs) != 0 {
		t.Fatalf("%+v", c.NewCVEs)
	}
}

func TestParseCPE(t *testing.T) {
	x := `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1 Debian 2+deb12u3" extrainfo="protocol 2.0"><cpe>cpe:/a:openbsd:openssh:9.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port></ports>
<hostscript><script id="smb2-security-mode" output="signing not required"/></hostscript></host></nmaprun>`
	h, err := ParseNmapXML([]byte(x))
	if err != nil || len(h) != 1 {
		t.Fatal(err)
	}
	if p := h[0].Ports[0]; len(p.CPE) != 2 || p.CPE[0] != "cpe:/a:openbsd:openssh:9.2p1" {
		t.Fatalf("cpe %+v", p.CPE)
	}
	if h[0].Scripts["smb2-security-mode"] != "signing not required" {
		t.Fatalf("script dell'host %+v", h[0].Scripts)
	}
}

func TestDomandaPorta(t *testing.T) {
	d, ok := domandaPorta(Port{Product: "OpenSSH", Version: "9.2p1 Debian 2+deb12u3", CPE: []string{"cpe:/a:openbsd:openssh:9.2p1", "cpe:/o:linux:linux_kernel"}})
	if !ok || len(d.CPE) != 2 || strings.Contains(strings.Join(d.CPE, " "), "linux") {
		t.Fatalf("%q", d.CPE)
	}
}

func TestPunteggioCVSS3(t *testing.T) {
	for v, atteso := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N": 5.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
		"CVSS:4.0/AV:N": 0,
	} {
		if p := punteggioCVSS3(v); p != atteso {
			t.Errorf("%s: %v, atteso %v", v, p, atteso)
		}
	}
}

func TestVersioneOriginale(t *testing.T) {
	for v, a := range map[string]string{"1:9.6p1-3ubuntu13.5": "9.6p1", "2.4.62-1~deb12u2": "2.4.62", "9.9p2-1": "9.9p2", "1.2.3+dfsg-4": "1.2.3", "5.1": "5.1"} {
		if g := versioneOriginale(v); g != a {
			t.Errorf("%s: %s", v, g)
		}
	}
}

func TestEcosistemaOSV(t *testing.T) {
	for _, x := range []struct {
		s    sistema
		e, l string
	}{
		{sistema{ID: "debian", Versione: "12"}, "Debian:12", "Debian 12"},
		{sistema{ID: "ubuntu", Versione: "24.04", VersioneLunga: "24.04.5 LTS (Noble Numbat)"}, "Ubuntu:24.04:LTS", "Ubuntu 24.04"},
		{sistema{ID: "ubuntu", Versione: "24.10"}, "Ubuntu:24.10", "Ubuntu 24.10"},
		{sistema{ID: "almalinux", Versione: "9.5"}, "AlmaLinux:9", "AlmaLinux 9"},
		{sistema{ID: "arch"}, "", ""},
	} {
		if e, l := ecosistemaOSV(x.s); e != x.e || l != x.l {
			t.Errorf("%+v: %s %s", x.s, e, l)
		}
	}
}

func TestDomandaPacchetto(t *testing.T) {
	d, ok := domandaPacchetto(Package{Name: "openssh-server", Source: "openssh", Version: "1:9.6p1-3ubuntu13.5", Upstream: "9.6p1", Manager: "dpkg", Ecosystem: "Ubuntu:24.04:LTS"}, "Ubuntu 24.04")
	if !ok || d.CPE[0] != "cpe:2.3:a:openbsd:openssh:9.6p1" || d.Distro.Nome != "openssh" || d.Distro.Versione != "1:9.6p1-3ubuntu13.5" {
		t.Fatalf("%+v %+v", d, d.Distro)
	}
	// Arch: niente OSV, solo NVD per i servizi noti
	d, ok = domandaPacchetto(Package{Name: "nginx", Source: "nginx", Version: "1.26.2-1", Upstream: "1.26.2", Manager: "pacman"}, "")
	if !ok || d.Distro != nil || d.CPE[0] != "cpe:2.3:a:f5:nginx:1.26.2" {
		t.Fatalf("%+v", d)
	}
	if _, ok := domandaPacchetto(Package{Name: "foo", Version: "1-1", Manager: "pacman"}, ""); ok {
		t.Fatal("pacchetto sconosciuto senza ecosistema")
	}
}

func TestParseSSPID(t *testing.T) {
	l := ParseSS(`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))`)
	if len(l) != 1 || l[0].Process != "sshd" || l[0].PID != 812 {
		t.Fatalf("%+v", l)
	}
}

func TestPrimaRiga(t *testing.T) {
	if g := primaRiga("uno\\r\\n\\r\\ndue\nsecondo"); g != "uno due" {
		t.Errorf("%q", g)
	}
}

// Record OSV diversi dello stesso CVE: i riferimenti non si ripetono.
func TestRiferimentiUnici(t *testing.T) {
	var l []string
	for _, u := range []string{"https://a", "https://b", "https://a", "https://b", "https://c"} {
		l = aggiungiRif(l, u)
	}
	if len(l) != 3 {
		t.Fatal(l)
	}
}
