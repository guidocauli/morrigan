// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0

package osint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

func TestParseRighe(t *testing.T) {
	ora := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	casi := []struct {
		riga         string
		ok, riuscito bool
		utente, ip   string
		anno         int
	}{
		{"Dec 31 23:59:01 bastione sshd[123]: Accepted publickey for guido from 203.0.113.5 port 50122 ssh2: ED25519 SHA256:x", true, true, "guido", "203.0.113.5", 2026},
		{"Jan  2 09:00:00 bastione sshd[9]: Failed password for invalid user admin from 198.51.100.9 port 4242 ssh2", true, false, "admin", "198.51.100.9", 2027},
		{"2027-01-02T09:00:00.123+01:00 nodo1 sshd-session[77]: Invalid user oracle from 2001:db8::5 port 22", true, false, "oracle", "2001:db8::5", 2027},
		{"<38>1 2027-01-02T08:00:00+01:00 opnsense.lan sshd 4321 - - Accepted keyboard-interactive/pam for root from 10.0.0.9 port 6000 ssh2", true, true, "root", "10.0.0.9", 2027},
		{"<13>1 2027-01-02T08:00:00+01:00 opnsense.lan php-fpm 99 - [meta sequenceId=\"1\"] /index.php: Successful login for user 'admin' from: 10.0.0.9 (Local Database)", true, true, "admin", "10.0.0.9", 2027},
		{"Jan  2 09:00:00 bastione sshd[9]: Connection closed by 198.51.100.9 port 4242 [preauth]", false, false, "", "", 0},
		{"Jan  2 09:00:00 bastione CRON[9]: pam_unix(cron:session): session opened for user root", false, false, "", "", 0},
	}
	for _, c := range casi {
		ev, ok := ParseRiga(c.riga, ora)
		if ok != c.ok {
			t.Errorf("%q: ok=%v", c.riga, ok)
			continue
		}
		if !ok {
			continue
		}
		if ev.OK != c.riuscito || ev.User != c.utente || ev.IP != c.ip || ev.Time.Year() != c.anno {
			t.Errorf("%q: %+v", c.riga, ev)
		}
	}
	if ev, ok := ParseRiga(casi[4].riga, ora); !ok || ev.Service != "webgui" {
		t.Errorf("GUI di OPNsense: %+v", ev)
	}
	j := `{"__REALTIME_TIMESTAMP":"1798794000000000","_HOSTNAME":"nodo2","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted password for mario from 192.0.2.1 port 1 ssh2"}`
	if ev, ok := ParseJournal([]byte(j)); !ok || ev.User != "mario" || ev.Host != "nodo2" || !ev.OK {
		t.Errorf("journal: %+v", ev)
	}
	w := `[{"t":"2027-01-02T08:00:00.0000000Z","id":4625,"u":"Administrator","ip":"198.51.100.2","p":"0","lt":"10","h":"WIN1"}]`
	if l, err := ParseWindows([]byte(w)); err != nil || len(l) != 1 || l[0].Service != "rdp" || l[0].OK {
		t.Errorf("windows: %+v %v", l, err)
	}
	wz := `{"timestamp":"2027-01-02T08:00:00.000+0100","rule":{"groups":["syslog","sshd","authentication_success"]},"agent":{"name":"nodo3"},"data":{"srcip":"198.51.100.3","dstuser":"lucia"},"decoder":{"name":"sshd"},"full_log":"Jan  2 08:00:00 nodo3 sshd[1]: Accepted publickey for lucia from 198.51.100.3 port 1 ssh2"}`
	if ev, ok := ParseWazuh([]byte(wz), ora); !ok || ev.User != "lucia" || ev.Host != "nodo3" || !ev.OK {
		t.Errorf("wazuh: %+v", ev)
	}
	wz2 := `{"timestamp":"2027-01-02T08:00:00.000+0100","rule":{"groups":["authentication_failed"]},"agent":{"name":"nodo3"},"data":{"srcip":"198.51.100.4","dstuser":"x"},"full_log":"qualcosa"}`
	if ev, ok := ParseWazuh([]byte(wz2), ora); !ok || ev.OK || ev.IP != "198.51.100.4" {
		t.Errorf("wazuh senza riga: %+v", ev)
	}
}

func TestScanAccessi(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MORRIGAN_CONFIG", dir)
	t.Setenv("MORRIGAN_DATA", filepath.Join(dir, "stato"))
	t.Setenv("MORRIGAN_CACHE", filepath.Join(dir, "cache"))
	geo := map[string]string{
		"203.0.113.5":  `{"country":"CN","city":"Beijing","latitude":39.9,"longitude":116.4}`,
		"198.51.100.7": `{"country":"IT","city":"Bari","latitude":41.12,"longitude":16.87}`,
		"198.51.100.8": `{"country":"US","city":"New York","latitude":40.71,"longitude":-74.0}`,
		"198.51.100.9": `{"country":"NL","city":"","latitude":52.3,"longitude":4.9}`,
	}
	ripe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := geo[r.URL.Query().Get("resource")]
		if l == "" {
			l = `{"country":""}`
		}
		fmt.Fprintf(w, `{"data":{"located_resources":[{"locations":[%s]}]}}`, l)
	}))
	defer ripe.Close()
	Basi["ripestat"] = ripe.URL
	pause["ripestat"] = 0
	giorno := time.Now().Add(-48 * time.Hour).Truncate(24 * time.Hour).In(time.Local)
	giorno = time.Date(giorno.Year(), giorno.Month(), giorno.Day(), 0, 0, 0, 0, time.Local)
	ts := func(h, m, s int) string {
		return giorno.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(s)*time.Second).Format(time.RFC3339)
	}
	var sb strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&sb, "%s bastione sshd[1]: Failed password for guido from 203.0.113.5 port %d ssh2\n", ts(10, 0, i), 40000+i)
	}
	fmt.Fprintf(&sb, "%s bastione sshd[1]: Accepted password for guido from 203.0.113.5 port 41000 ssh2\n", ts(10, 1, 0))
	fmt.Fprintf(&sb, "%s bastione sshd[1]: Accepted publickey for lucia from 198.51.100.7 port 1 ssh2\n", ts(9, 0, 0))
	fmt.Fprintf(&sb, "%s bastione sshd[1]: Accepted publickey for lucia from 198.51.100.8 port 1 ssh2\n", ts(9, 30, 0))
	fmt.Fprintf(&sb, "%s nodo1 sshd[1]: Accepted publickey for root from 10.0.0.5 port 1 ssh2\n", ts(11, 0, 0))
	fmt.Fprintf(&sb, "%s nodo1 sshd[1]: Accepted password for intruso from 10.0.0.6 port 1 ssh2\n", ts(12, 0, 0))
	fmt.Fprintf(&sb, "%s nodo1 sshd[1]: Accepted publickey for lucia from 10.0.0.5 port 1 ssh2\n", ts(3, 0, 0))
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&sb, "%s nodo1 sshd[1]: Invalid user admin%d from 198.51.100.9 port %d\n", ts(4, 0, i), i, 100+i)
	}
	// righe vecchie (fuori periodo) e una postazione da ignorare
	fmt.Fprintf(&sb, "%s nodo1 sshd[1]: Accepted password for intruso from 10.0.0.6 port 1 ssh2\n", giorno.AddDate(0, 0, -30).Format(time.RFC3339))
	fmt.Fprintf(&sb, "%s nodo1 sshd[1]: Accepted password for intruso from 10.9.9.9 port 1 ssh2\n", ts(12, 5, 0))
	log := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(log, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	wz := filepath.Join(dir, "alerts.json")
	_ = os.WriteFile(wz, []byte(fmt.Sprintf(`{"timestamp":%q,"rule":{"groups":["authentication_success"]},"agent":{"name":"nodo3"},"data":{"srcip":"10.0.0.7","dstuser":"lucia"},"full_log":"x"}`+"\n", ts(9, 15, 0))), 0o600)
	utenti := filepath.Join(dir, "utenti.txt")
	_ = os.WriteFile(utenti, []byte("# FreeIPA\nguido\nlucia\nroot\n"), 0o600)
	c := &ConfigAccessi{Sources: []FonteAccessi{{ID: "auth", Kind: "syslog", Path: log}, {ID: "wazuh", Kind: "wazuh", Path: wz},
		{ID: "manca", Kind: "syslog", Path: filepath.Join(dir, "nonce*")}},
		Users: "file:" + utenti, HomeCountries: []string{"it"}, WorkHours: [2]int{7, 20}, Ignore: []string{"10.9.9.0/24"}, GeoDB: ""}
	if err := SaveAccessConfig(dir, c); err != nil {
		t.Fatal(err)
	}
	MaxGeoRete = 300
	s, err := audit.Run(context.Background(), audit.Options{Kind: audit.KindAccess, Dir: dir, Since: giorno.AddDate(0, 0, -1)})
	if err != nil {
		t.Fatal(err)
	}
	a := s.Access
	if a == nil || len(a.Sources) < 3 {
		t.Fatalf("fonti: %+v", a)
	}
	if a.Sources[0].Events != 42 || a.Sources[1].Events != 1 || a.Sources[2].Error == "" {
		t.Errorf("fonti: %+v", a.Sources)
	}
	trovati := map[string]audit.Finding{}
	for _, f := range s.Findings {
		trovati[f.Check] = f
		if strings.Contains(audit.FindingText(f), "%!") {
			t.Errorf("testo: %s", audit.FindingText(f))
		}
	}
	for _, k := range []string{"a_fail_then_ok", "a_fail_burst", "a_ok_unknown_user", "a_ok_root", "a_ok_foreign", "a_travel", "a_ok_hour", "a_unknown_users", "a_read"} {
		if _, ok := trovati[k]; !ok {
			t.Errorf("manca %s; trovati: %v", k, s.Findings)
		}
	}
	if f := trovati["a_ok_unknown_user"]; !strings.Contains(f.Args[0], "intruso") {
		t.Errorf("utente sconosciuto: %+v", f)
	}
	if f := trovati["a_travel"]; !strings.Contains(f.Args[1], "Bari") || !strings.Contains(f.Args[2], "New York") {
		t.Errorf("spostamento: %+v", f)
	}
	if s.Findings[0].Severity != audit.Critical {
		t.Errorf("ordine: %+v", s.Findings[0])
	}
	if a.ByCountry["CN"] != 31 || a.ByHour[10] != 30 || len(a.ByDay) < 2 || contaOK(a.ByDay) != 7 {
		t.Errorf("statistiche: %v %v %+v", a.ByCountry, a.ByHour, a.ByDay)
	}
	if a.GeoDB != "ripestat" {
		t.Errorf("geodb: %s", a.GeoDB)
	}
	// secondo giro: la base conosce i paesi di lucia, niente nuovo paese
	c.HomeCountries = nil
	_ = SaveAccessConfig(dir, c)
	s2, err := audit.Run(context.Background(), audit.Options{Kind: audit.KindAccess, Dir: dir, Since: giorno.AddDate(0, 0, -1)})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range s2.Findings {
		if f.Check == "a_ok_new_country" || f.Check == "a_ok_foreign" {
			t.Errorf("paese già visto: %+v", f)
		}
	}
	// una fonte inesistente da sola: errore
	if _, err := audit.Run(context.Background(), audit.Options{Kind: audit.KindAccess, Dir: dir, Target: "manca"}); err == nil {
		t.Error("fonte illeggibile senza errore")
	}
	if err := SaveAccessConfig(dir, &ConfigAccessi{Sources: []FonteAccessi{{Kind: "boh"}}}); err == nil {
		t.Error("tipo di fonte sconosciuto accettato")
	}
}

func TestPaeseNuovo(t *testing.T) {
	base := &Base{Paesi: map[string]map[string]bool{"lucia": {"IT": true}}, Ore: map[string]map[int]bool{}}
	c := &ConfigAccessi{}
	c.Normalize()
	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	ev := []audit.AccessEvent{
		{Time: t0, User: "lucia", IP: "198.51.100.1", OK: true, Country: "FR", Host: "h"},
		{Time: t0.Add(time.Hour), User: "lucia", IP: "198.51.100.2", OK: true, Country: "FR", Host: "h"},
		{Time: t0, User: "mario", IP: "198.51.100.3", OK: true, Country: "FR", Host: "h"}, // senza base: niente
	}
	n := 0
	ValutaAccessi(c, ev, base, func(check, sev, subject string, args ...string) {
		if check == "a_ok_new_country" {
			n++
			if args[0] != "lucia@h" {
				t.Errorf("%v", args)
			}
		}
	})
	if n != 1 {
		t.Errorf("paesi nuovi: %d", n)
	}
}

func contaOK(l []audit.DayCount) int {
	n := 0
	for _, d := range l {
		n += d.OK
	}
	return n
}

func TestGeoIP(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MORRIGAN_CONFIG", dir)
	t.Setenv("MORRIGAN_CACHE", filepath.Join(dir, "cache"))
	ripe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "maxmind-geo-lite"):
			fmt.Fprint(w, `{"data":{"located_resources":[{"locations":[{"country":"IT","city":"Bari","latitude":41.1,"longitude":16.8}]}]}}`)
		case strings.Contains(r.URL.Path, "network-info"):
			fmt.Fprint(w, `{"data":{"asns":["137"],"prefix":"193.204.0.0/15"}}`)
		case strings.Contains(r.URL.Path, "as-overview"):
			fmt.Fprint(w, `{"data":{"holder":"GARR"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ripe.Close()
	Basi["ripestat"] = ripe.URL
	pause["ripestat"] = 0
	ips := IndirizziDaTesto("193.205.33.14, 10.0.0.1\n[2001:db8::1] testo 193.205.33.14 999.1.1.1")
	if len(ips) != 3 {
		t.Fatalf("dal testo: %v", ips)
	}
	var l []GeoIP
	for _, ip := range ips {
		l = append(l, GeoIP{IP: ip})
	}
	fonti, err := Geolocalizza(context.Background(), dir, l, nil)
	if err != nil || fonti == "" {
		t.Fatalf("%v %s", err, fonti)
	}
	if l[0].Country != "IT" || l[0].ASN != 137 || l[0].Holder != "GARR" || l[0].Prefix != "193.204.0.0/15" || l[0].Lat == 0 {
		t.Errorf("pubblico: %+v", l[0])
	}
	if !l[1].Private || l[1].Country != "" {
		t.Errorf("privato: %+v", l[1])
	}
	s := &audit.Scan{Access: &audit.Access{Events: []audit.AccessEvent{
		{IP: "193.205.33.14", OK: true, User: "guido", Host: "h"}, {IP: "193.205.33.14"}, {IP: "203.0.113.9"}}},
		External: &audit.External{Names: []audit.Name{{Name: "www.example.it", A: []string{"203.0.113.9"}}}}}
	d := IndirizziDaScan(s)
	if len(d) != 2 || d[0].OK != 1 || d[0].Failed != 1 || d[1].Count != 2 || d[1].Names[0] != "www.example.it" {
		t.Errorf("dallo scan: %+v", d)
	}
}
