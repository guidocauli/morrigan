// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0

package blue

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

func ambiente(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	t.Setenv("MORRIGAN_DATA", filepath.Join(d, "dati"))
	t.Setenv("MORRIGAN_CONFIG", filepath.Join(d, "conf"))
	t.Setenv("MORRIGAN_CACHE", filepath.Join(d, "cache"))
	indiceCache.Lock()
	indiceCache.firma, indiceCache.x = "", nil
	indiceCache.Unlock()
}

func checks(l []audit.Finding) map[string]audit.Finding {
	m := map[string]audit.Finding{}
	for _, f := range l {
		m[f.Check+" "+f.Subject] = f
	}
	return m
}

func TestDrift(t *testing.T) {
	base := &audit.Scan{Kind: audit.KindPorts, Hosts: []audit.Host{{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{
		{Proto: "tcp", Port: 22, State: "open", Service: "ssh", Product: "OpenSSH"},
		{Proto: "tcp", Port: 80, State: "open", Service: "http", Product: "nginx"}}}}}
	cur := &audit.Scan{Kind: audit.KindPorts, Hosts: []audit.Host{
		{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{
			{Proto: "tcp", Port: 22, State: "open", Service: "ssh", Product: "OpenSSH"},
			{Proto: "tcp", Port: 80, State: "open", Service: "http", Product: "Apache httpd"},
			{Proto: "tcp", Port: 3389, State: "open", Service: "ms-wbt-server"},
			{Proto: "tcp", Port: 23, State: "closed"}}},
		{Address: "10.0.0.9", Status: "up"},
		{Address: "10.0.0.10", Status: "down"}}}
	m := checks(Drift(base, cur))
	for _, k := range []string{"b_new_port 10.0.0.5:3389/tcp", "b_service_changed 10.0.0.5:80/tcp", "b_new_host 10.0.0.9"} {
		if _, ok := m[k]; !ok {
			t.Errorf("manca %s: %v", k, m)
		}
	}
	if len(m) != 3 {
		t.Errorf("deviazioni %v", m)
	}

	bArp := &audit.Scan{Kind: audit.KindARP, Devices: []audit.Device{{IP: "10.0.0.2", MAC: "AA:BB:CC:00:00:01"}}}
	cArp := &audit.Scan{Kind: audit.KindARP, Devices: []audit.Device{{IP: "10.0.0.3", MAC: "aa:bb:cc:00:00:01"}, {IP: "10.0.0.4", MAC: "aa:bb:cc:00:00:02"}}}
	m = checks(Drift(bArp, cArp))
	if m["b_new_device 10.0.0.4|aa:bb:cc:00:00:02"].Severity != audit.Warning || m["b_device_ip 10.0.0.3|aa:bb:cc:00:00:01"].Severity != audit.Info {
		t.Errorf("arp %v", m)
	}

	bLoc := &audit.Scan{Kind: audit.KindLocal, Target: "pc", Suid: []string{"/usr/bin/sudo"},
		Sockets: []audit.Socket{{Proto: "tcp", Port: 22, Process: "sshd", Exposure: "all"}}}
	cLoc := &audit.Scan{Kind: audit.KindLocal, Target: "pc", Suid: []string{"/usr/bin/sudo", "/tmp/x"},
		Sockets: []audit.Socket{{Proto: "tcp", Port: 22, Process: "sshd", Exposure: "all"}, {Proto: "tcp", Port: 4444, Address: "0.0.0.0", Process: "nc", Exposure: "all"},
			{Proto: "tcp", Port: 631, Process: "cupsd", Exposure: "local"}}}
	m = checks(Drift(bLoc, cLoc))
	if m["b_new_suid pc|/tmp/x"].Severity != audit.Critical || m["b_new_socket pc|tcp/4444|nc"].Args[1] != "0.0.0.0:4444" || len(m) != 2 {
		t.Errorf("locale %v", m)
	}

	bEst := &audit.Scan{Kind: audit.KindExternal, External: &audit.External{Names: []audit.Name{{Name: "www.es.it"}},
		Exposed: []audit.Exposed{{IP: "192.0.2.1", Ports: []int{443}}}}}
	cEst := &audit.Scan{Kind: audit.KindExternal, External: &audit.External{Names: []audit.Name{{Name: "www.es.it"}, {Name: "dev.es.it"}, {Name: "old.es.it", NXDomain: true}},
		Exposed: []audit.Exposed{{IP: "192.0.2.1", Ports: []int{443, 8080}}}}}
	m = checks(Drift(bEst, cEst))
	if _, ok := m["b_new_name dev.es.it"]; !ok || len(m) != 2 {
		t.Errorf("esterno %v", m)
	}
}

func TestLineaDiBase(t *testing.T) {
	ambiente(t)
	Install()
	defer func() { audit.Analizzatori, audit.DopoScan = nil, nil }()
	t0 := time.Now().Add(-time.Hour)
	s1 := &audit.Scan{Kind: audit.KindPorts, Target: "10.0.0.5", Profile: "quick", Started: t0, Finished: t0,
		Hosts:    []audit.Host{{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{{Proto: "tcp", Port: 22, State: "open"}}}},
		Findings: []audit.Finding{{Check: "b_new_port", Severity: audit.Warning, Subject: "vecchio"}}}
	if err := audit.Save(s1); err != nil {
		t.Fatal(err)
	}
	b, err := SetBaseline(s1.ID, "approvato dal responsabile")
	if err != nil || b.Key != "ports|10.0.0.5|quick|" {
		t.Fatal(b, err)
	}
	_, copia := BaselineOf(s1)
	if copia == nil || len(copia.Findings) != 0 {
		t.Fatal("la copia porta le deviazioni vecchie")
	}
	// un nuovo scan della stessa serie: la porta 3389 è una deviazione
	s2 := &audit.Scan{Kind: audit.KindPorts, Target: "10.0.0.5", Profile: "quick", Started: time.Now(), Finished: time.Now(),
		Hosts: []audit.Host{{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{{Proto: "tcp", Port: 22, State: "open"}, {Proto: "tcp", Port: 3389, State: "open"}}}}}
	for _, f := range audit.Analizzatori {
		f(s2)
	}
	if len(s2.Findings) != 1 || s2.Findings[0].Check != "b_new_port" {
		t.Fatalf("%+v", s2.Findings)
	}
	if err := audit.Save(s2); err != nil {
		t.Fatal(err)
	}
	if _, l, err := DriftOf(s2.ID); err != nil || len(l) != 1 {
		t.Error(l, err)
	}
	// le deviazioni sono "nuove" rispetto allo scan precedente
	if s2.Changes == nil || len(s2.Changes.NewFindings) != 1 {
		t.Errorf("cambiamenti %+v", s2.Changes)
	}
	if err := RemoveBaseline(s1.ID); err != nil || len(Baselines()) != 0 {
		t.Error(err)
	}
	if RemoveBaseline("niente") == nil {
		t.Error("tolta una linea di base inesistente")
	}
	fallito := &audit.Scan{Kind: audit.KindPorts, Target: "x", Started: time.Now(), Error: "boom"}
	_ = audit.Save(fallito)
	if _, err := SetBaseline(fallito.ID, ""); err == nil {
		t.Error("uno scan fallito come linea di base")
	}
}

func TestVociIOC(t *testing.T) {
	testo := `# commento
198.51.100.7 # C2 di prova
203.0.113.0/24
0.0.0.0 cattivo.example
"hxxp://malware[.]example/path"
192.0.2.9,botnet,2026-12-01
; altro commento
localhost
non valido!
10.0.0.300
EVIL.Example.ORG.`
	l := leggiVoci([]byte(testo))
	var v []string
	for _, x := range l {
		v = append(v, x.Valore)
	}
	got := strings.Join(v, " ")
	if got != "198.51.100.7 203.0.113.0/24 cattivo.example malware.example 192.0.2.9 evil.example.org" {
		t.Errorf("%q", got)
	}
	if l[0].Nota != "C2 di prova" {
		t.Errorf("nota %q", l[0].Nota)
	}
}

func TestIndiceECerca(t *testing.T) {
	ambiente(t)
	if _, err := AddOwn([]string{"198.51.100.7", "203.0.113.0/24", "cattivo.example"}, "prova"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddOwn([]string{"non valido"}, ""); err == nil {
		t.Error("voce non valida accettata")
	}
	for v, ok := range map[string]bool{"198.51.100.7": true, "203.0.113.200": true, "x.y.cattivo.example": true, "cattivo.example": true,
		"buono.example": false, "198.51.100.8": false, "example": false} {
		if _, trovato := Check(v); trovato != ok {
			t.Errorf("%s: %v", v, trovato)
		}
	}
	h, _ := Check("203.0.113.5")
	if h.Indicatore != "203.0.113.0/24" || h.Fonte != "own" || h.Nota != "prova" {
		t.Errorf("%+v", h)
	}
	if err := RemoveOwn("198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	if _, ok := Check("198.51.100.7"); ok {
		t.Error("tolto ma trovato")
	}
	p := filepath.Join(t.TempDir(), "l.txt")
	_ = os.WriteFile(p, []byte("192.0.2.1\n192.0.2.1\ncattivo.example\n"), 0o600)
	if n, err := ImportOwn(p); n != 1 || err != nil {
		t.Errorf("importati %d %v", n, err)
	}
}

func TestAnalisiIOC(t *testing.T) {
	ambiente(t)
	_, _ = AddOwn([]string{"198.51.100.7", "cattivo.example"}, "")
	acc := &audit.Scan{Kind: audit.KindAccess, Access: &audit.Access{Events: []audit.AccessEvent{
		{IP: "198.51.100.7", User: "mario", Host: "srv", OK: false},
		{IP: "198.51.100.7", User: "mario", Host: "srv", OK: false},
		{IP: "198.51.100.7", User: "mario", Host: "srv", OK: true, Time: time.Now()},
		{IP: "192.0.2.1", User: "anna", Host: "srv", OK: true}}}}
	analizzaIOC(acc)
	m := checks(acc.Findings)
	if m["i_access_ok 198.51.100.7|mario@srv"].Severity != audit.Critical || m["i_access_fail 198.51.100.7"].Args[1] != "2" || len(m) != 2 {
		t.Errorf("%v", m)
	}
	est := &audit.Scan{Kind: audit.KindExternal, External: &audit.External{Names: []audit.Name{{Name: "www.es.it", CNAME: "cdn.cattivo.example", A: []string{"198.51.100.7"}}}}}
	analizzaIOC(est)
	if len(est.Findings) != 2 {
		t.Errorf("esterno %+v", est.Findings)
	}
	// nessun indicatore: nessuna analisi
	ambiente(t)
	s := &audit.Scan{Kind: audit.KindARP, Devices: []audit.Device{{IP: "198.51.100.7"}}}
	analizzaIOC(s)
	if len(s.Findings) != 0 {
		t.Error("rilievi senza indicatori")
	}
}

func TestAggiornaListe(t *testing.T) {
	ambiente(t)
	chiamate := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chiamate++
		if r.URL.Path == "/rotta" {
			http.Error(w, "no", 403)
			return
		}
		fmt.Fprint(w, "# lista\n192.0.2.66\n198.18.0.0/15 ; SBL1\n")
	}))
	defer srv.Close()
	l := Feeds()
	if len(l) != len(FeedPredefinite) {
		t.Fatal("predefinite")
	}
	l = append(l, Feed{Name: "prova", URL: srv.URL + "/l.txt", Enabled: true}, Feed{Name: "rotta", URL: srv.URL + "/rotta", Enabled: true})
	if err := SaveFeeds(l); err != nil {
		t.Fatal(err)
	}
	if SaveFeeds([]Feed{{Name: "a b", URL: "https://x"}}) == nil || SaveFeeds([]Feed{{Name: "a", URL: "ftp://x"}}) == nil {
		t.Error("liste non valide accettate")
	}
	n, err := UpdateFeeds(context.Background(), false)
	if n != 1 || err == nil {
		t.Errorf("aggiornate %d, errore %v", n, err)
	}
	st := StatiFeed()
	if st["prova"].Count != 2 || st["rotta"].Error == "" {
		t.Errorf("%+v", st)
	}
	if h, ok := Check("198.19.1.1"); !ok || h.Fonte != "prova" {
		t.Errorf("%+v %v", h, ok)
	}
	// non scadute: niente download
	prima := chiamate
	_, _ = UpdateFeeds(context.Background(), false)
	if chiamate != prima {
		t.Error("scaricate prima della scadenza")
	}
	_, _ = UpdateFeeds(context.Background(), true)
	if chiamate == prima {
		t.Error("forza ignorato")
	}
}

func TestMessaggi(t *testing.T) {
	a := Alerts{MinSeverity: audit.Warning}
	s := &audit.Scan{ID: "x", Kind: audit.KindPorts, Target: "10.0.0.5", Scheduled: false,
		Changes: &audit.Changes{OpenedPorts: []audit.PortRef{{Host: "10.0.0.5", Proto: "tcp", Port: 3389}}}}
	if _, ok := MessaggioScan(a, s); ok {
		t.Error("avviso per uno scan a mano")
	}
	s.Scheduled = true
	m, ok := MessaggioScan(a, s)
	if !ok || len(m.Righe) != 1 || m.Critico {
		t.Fatalf("%+v", m)
	}
	a.MinSeverity = audit.Critical
	if _, ok := MessaggioScan(a, s); ok {
		t.Error("avviso sotto la soglia")
	}
	s.Changes.NewFindings = []audit.Finding{{Check: "i_hit", Severity: audit.Critical, Args: []string{"198.51.100.7", "LAN", "lista"}}}
	if m, ok = MessaggioScan(a, s); !ok || !m.Critico {
		t.Error("critico non mandato")
	}
	primo := &audit.Scan{Kind: audit.KindARP, Target: "10.0.0.0/24", Scheduled: true,
		Findings: []audit.Finding{{Check: "i_hit", Severity: audit.Critical, Args: []string{"10.0.0.66", "LAN", "lista"}}}}
	if m, ok := MessaggioScan(a, primo); !ok || !m.Critico {
		t.Error("primo scan con un indicatore: niente avviso")
	}
	f := &audit.Scan{Kind: audit.KindLocal, Target: "pc", Scheduled: true, Error: "boom"}
	if _, ok := MessaggioScan(a, f); ok {
		t.Error("errore senza l'opzione")
	}
	a.Errors = true
	if m, ok := MessaggioScan(a, f); !ok || m.Righe[0] != "boom" {
		t.Error("errore non mandato")
	}
	if g := intestazione("Città\r\nBcc: x"); strings.ContainsAny(g, "\r\n") || !strings.HasPrefix(g, "=?UTF-8?b?") {
		t.Errorf("%q", g)
	}
}

func TestWebhook(t *testing.T) {
	var corpi []map[string]any
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		corpi = append(corpi, m)
		mu.Unlock()
		if r.URL.Path == "/no" {
			w.WriteHeader(403)
		}
	}))
	defer srv.Close()
	m := &Messaggio{Titolo: "T", Righe: []string{"a", "b"}, Critico: true}
	for _, f := range []string{"json", "slack", "teams"} {
		if err := inviaWebhook(context.Background(), Webhook{Enabled: true, URL: srv.URL, Format: f}, m); err != nil {
			t.Fatal(f, err)
		}
	}
	if corpi[0]["title"] != "T" || !strings.Contains(corpi[1]["text"].(string), "• a") || corpi[2]["themeColor"] != "FF2BD6" {
		t.Errorf("%v", corpi)
	}
	if err := inviaWebhook(context.Background(), Webhook{Enabled: true, URL: srv.URL + "/no"}, m); err == nil {
		t.Error("403 accettato")
	}
}

// un server SMTP minimo, in chiaro, che tiene il messaggio
func smtpFinto(t *testing.T) (string, func() string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var msg strings.Builder
	fatto := make(chan struct{})
	go func() {
		defer close(fatto)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
		w("220 finto")
		dati := false
		for {
			riga, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if dati {
				if riga == ".\r\n" {
					dati = false
					w("250 ok")
					continue
				}
				msg.WriteString(riga)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(riga)); {
			case strings.HasPrefix(cmd, "EHLO"):
				w("250-finto")
				w("250 8BITMIME")
			case cmd == "DATA":
				dati = true
				w("354 vai")
			case cmd == "QUIT":
				w("221 ciao")
				return
			default:
				w("250 ok")
			}
		}
	}()
	return l.Addr().String(), func() string { <-fatto; l.Close(); return msg.String() }
}

func TestPosta(t *testing.T) {
	ind, leggi := smtpFinto(t)
	host, porta, _ := net.SplitHostPort(ind)
	var p int
	fmt.Sscan(porta, &p)
	e := Email{Enabled: true, Host: host, Port: p, Security: "none", From: "morrigan@es.it", To: []string{"soc@es.it"}}
	m := &Messaggio{Titolo: "Port scan · 10.0.0.5", Righe: []string{"porta 3389 aperta"}, Critico: true, Scan: "x"}
	if err := inviaPosta(e, m); err != nil {
		t.Fatal(err)
	}
	msg := leggi()
	for _, x := range []string{"Subject: Morrigan · Port scan", "To: soc@es.it", "X-Priority: 1", "• porta 3389 aperta"} {
		if !strings.Contains(msg, x) && !strings.Contains(msg, "Subject: =?UTF-8?") {
			t.Errorf("manca %q in\n%s", x, msg)
		}
	}
	// STARTTLS chiesto ma non offerto: errore, niente posta in chiaro
	ind2, leggi2 := smtpFinto(t)
	_, porta2, _ := net.SplitHostPort(ind2)
	fmt.Sscan(porta2, &p)
	e.Port, e.Security = p, "starttls"
	if err := inviaPosta(e, m); err == nil {
		t.Error("posta in chiaro senza STARTTLS")
	}
	leggi2()
}

func TestConfigAvvisi(t *testing.T) {
	ambiente(t)
	a := LoadAlerts()
	if a.MinSeverity != audit.Warning {
		t.Error("predefinito")
	}
	a.Email = Email{Enabled: true, Host: "smtp.es.it", From: "m@es.it", To: []string{"a@es.it, b@es.it"}}
	if err := SaveAlerts(a); err != nil {
		t.Fatal(err)
	}
	if l := LoadAlerts(); len(l.Email.To) != 2 || l.Email.Security != "starttls" {
		t.Errorf("%+v", l.Email)
	}
	a.Email.To = []string{"x@es.it\r\nBcc: y@z"}
	if SaveAlerts(a) == nil {
		t.Error("indirizzo con a capo accettato")
	}
	a.Email.To = []string{"a@es.it"}
	a.Webhook = Webhook{Enabled: true, URL: "ftp://x"}
	if SaveAlerts(a) == nil {
		t.Error("webhook non http accettato")
	}
	// i permessi Unix (su Windows valgono le ACL della cartella dell'utente)
	if fi, err := os.Stat(alertsPath()); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Error("permessi del file degli avvisi")
	}
}

// L'indirizzo di un webhook è un segreto: un errore di rete non lo riporta.
func TestErroreWebhookSenzaSegreto(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	ind := srv.URL
	srv.Close()
	err := inviaWebhook(context.Background(), Webhook{URL: ind + "/services/SEGRETO", Format: "json"}, &Messaggio{Titolo: "x"})
	if err == nil {
		t.Fatal("il server è chiuso: serviva un errore")
	}
	if strings.Contains(err.Error(), "SEGRETO") {
		t.Errorf("il segreto è nell'errore: %v", err)
	}
}
