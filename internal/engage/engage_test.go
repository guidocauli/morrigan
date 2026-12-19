// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package engage

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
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
	vecchio := Risolvi
	Risolvi = func(n string) []netip.Addr {
		switch n {
		case "www.esempio.it":
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}
		case "altro.net":
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}
		case "dentro.net":
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}
		}
		return nil
	}
	t.Cleanup(func() { Risolvi = vecchio })
}

func TestVoci(t *testing.T) {
	buone := map[string][2]string{
		"10.0.0.5":           {"10.0.0.5", "10.0.0.5"},
		"10.0.0.0/24":        {"10.0.0.0", "10.0.0.255"},
		"10.0.0.7/24":        {"10.0.0.0", "10.0.0.255"},
		"10.0.0.10-20":       {"10.0.0.10", "10.0.0.20"},
		"10.0.0.10-10.0.1.3": {"10.0.0.10", "10.0.1.3"},
		"2001:db8::/126":     {"2001:db8::", "2001:db8::3"},
		"192.168.1.0/31":     {"192.168.1.0", "192.168.1.1"},
	}
	for s, w := range buone {
		v, err := ParseVoce(s)
		if err != nil || v.Da.String() != w[0] || v.A.String() != w[1] {
			t.Errorf("%s: %v %v-%v, atteso %v", s, err, v.Da, v.A, w)
		}
	}
	for _, s := range []string{"esempio.it", "*.esempio.it", "host-1.esempio.it", "a_b.local"} {
		if v, err := ParseVoce(s); err != nil || v.Nome == "" {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"10.0.0.20-10", "300.1.1.1", "-x.it", "a b", "10.0.0.0/33", "esempio..it", ""} {
		if _, err := ParseVoce(s); err == nil {
			t.Errorf("%s: accettata", s)
		}
	}
}

func TestPerimetro(t *testing.T) {
	ambiente(t)
	e := &Engagement{Name: "Prova", Scope: []string{"10.0.0.0/25, 10.0.0.128/25", "esempio.it", "*.lab.net"},
		Exclude: []string{"10.0.0.1", "segreto.esempio.it"}}
	if err := Validate(e); err != nil {
		t.Fatal(err)
	}
	dentro := []string{"10.0.0.5", "10.0.0.0/24" + "", "10.0.0.130-140", "www.esempio.it", "esempio.it", "x.lab.net", "dentro.net"}
	fuori := []string{"10.0.0.1", "10.0.0.0/24", "10.0.1.5", "segreto.esempio.it", "lab.net", "altro.net", "nessuno.org", "10.0.0.0/23"}
	// 10.0.0.0/24 contiene l'escluso 10.0.0.1: fuori
	dentro = dentro[:1]
	dentro = append(dentro, "10.0.0.130-140", "www.esempio.it", "esempio.it", "x.lab.net", "dentro.net", "10.0.0.2-10.0.0.200")
	for _, s := range dentro {
		if err := e.InScope(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range fuori {
		err := e.InScope(s)
		var f *Fuori
		if !errors.As(err, &f) {
			t.Errorf("%s: dentro (%v)", s, err)
		}
	}
}

func TestPeriodo(t *testing.T) {
	g := func(s string) time.Time { x, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local); return x }
	e := &Engagement{From: g("2026-12-01 00:00"), To: g("2026-12-10 00:00")}
	for s, ok := range map[string]bool{"2026-11-30 23:59": false, "2026-12-01 00:00": true, "2026-12-10 23:59": true, "2026-12-11 00:00": false} {
		if err := e.InPeriod(g(s)); (err == nil) != ok {
			t.Errorf("%s: %v", s, err)
		}
	}
	e.To = g("2026-12-10 18:00")
	if e.InPeriod(g("2026-12-10 18:30")) == nil {
		t.Error("dopo l'ora di fine")
	}
}

func TestIncaricoERegistro(t *testing.T) {
	ambiente(t)
	e := &Engagement{Name: "Verifica Rete Lab", Kind: KindRed, Scope: []string{"10.0.0.0/24"}, Authorization: "contratto 12/2026"}
	if err := Save(e); err != nil {
		t.Fatal(err)
	}
	if e.ID != "verifica-rete-lab" {
		t.Errorf("id %q", e.ID)
	}
	if err := SetActive(e.ID); err != nil {
		t.Fatal(err)
	}
	if Active() != e.ID {
		t.Fatal("non attivo")
	}
	e.Scope = append(e.Scope, "10.0.1.0/24")
	if err := Save(e); err != nil {
		t.Fatal(err)
	}
	if err := Record(e.ID, Action{Action: ActNote, Detail: "inizio"}); err != nil {
		t.Fatal(err)
	}
	l, _ := Log(e.ID)
	var azioni []string
	for _, a := range l {
		azioni = append(azioni, a.Action)
	}
	if strings.Join(azioni, ",") != "create,use,scope,note" {
		t.Errorf("azioni %v", azioni)
	}
	if n, rotta, err := Verify(e.ID); n != 4 || rotta != 0 || err != nil {
		t.Fatalf("verifica %d %d %v", n, rotta, err)
	}
	// una riga cambiata a mano
	p := logPath(e.ID)
	b, _ := os.ReadFile(p)
	cambiato := strings.Replace(string(b), `"detail":"inizio"`, `"detail":"fine"`, 1)
	_ = os.WriteFile(p, []byte(cambiato), 0o600)
	if _, rotta, err := Verify(e.ID); rotta != 4 || err == nil {
		t.Errorf("riga cambiata: %d %v", rotta, err)
	}
	// una riga tolta
	righe := strings.Split(strings.TrimSpace(string(b)), "\n")
	_ = os.WriteFile(p, []byte(strings.Join(append(righe[:1], righe[2:]...), "\n")+"\n"), 0o600)
	if _, rotta, err := Verify(e.ID); rotta != 2 || err == nil {
		t.Errorf("riga tolta: %d %v", rotta, err)
	}
	_ = os.WriteFile(p, b, 0o600)
	if err := Close(e.ID); err != nil {
		t.Fatal(err)
	}
	if Active() != "" {
		t.Error("chiuso ma attivo")
	}
	if SetActive(e.ID) == nil {
		t.Error("attivato un incarico chiuso")
	}
}

func TestRegistroConcorrente(t *testing.T) {
	ambiente(t)
	e := &Engagement{Name: "c", Scope: []string{"10.0.0.1"}}
	if err := Save(e); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = Record(e.ID, Action{Action: ActNote}) }()
	}
	wg.Wait()
	if n, rotta, err := Verify(e.ID); n != 21 || rotta != 0 {
		t.Errorf("%d %d %v", n, rotta, err)
	}
}

// uno scan delle porte con una nota e un CVE
func scanPorte(id string, quando time.Time, cve bool, errore string) *audit.Scan {
	p := audit.Port{Proto: "tcp", Port: 22, State: "open", Product: "OpenSSH", Version: "8.0",
		Notes: []audit.Finding{{Check: "telnet", Severity: audit.Critical}}}
	if cve {
		p.CVEs = []audit.CVE{{ID: "CVE-2024-6387", Severity: "high", Score: 8.1}}
	}
	return &audit.Scan{ID: id, Kind: audit.KindPorts, Target: "10.0.0.5", Started: quando, Finished: quando, Error: errore,
		Hosts: []audit.Host{{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{p}}}}
}

func stato(t *testing.T, id string) map[string]*Finding {
	l, err := Findings(id)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]*Finding{}
	for _, f := range l {
		m[f.CVE+f.Check] = f
	}
	return m
}

func TestCicloDiVita(t *testing.T) {
	ambiente(t)
	e := &Engagement{Name: "ciclo", Scope: []string{"10.0.0.0/24"}}
	if err := Save(e); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	es, err := ImportScan(e.ID, scanPorte("s1", t0, true, ""))
	if err != nil || es.Nuovi != 2 {
		t.Fatalf("%+v %v", es, err)
	}
	m := stato(t, e.ID)
	if m["CVE-2024-6387"] == nil || m["telnet"] == nil || m["telnet"].Severity != SevCritical {
		t.Fatalf("%+v", m)
	}
	// stesso scan di nuovo: nessun doppione
	es, _ = ImportScan(e.ID, scanPorte("s2", t0.Add(time.Hour), true, ""))
	if es.Nuovi != 0 || es.Ritrovati != 2 || len(stato(t, e.ID)) != 2 {
		t.Fatalf("%+v", es)
	}
	cve := m["CVE-2024-6387"].ID
	res := StResolved
	if _, err := UpdateFinding(e.ID, cve, Cambi{Status: &res, Note: "aggiornato openssh"}); err != nil {
		t.Fatal(err)
	}
	// uno scan fallito non verifica niente
	ImportScan(e.ID, scanPorte("s3", t0.Add(2*time.Hour), false, "nmap: errore"))
	if stato(t, e.ID)["CVE-2024-6387"].Status != StResolved {
		t.Error("verificato da uno scan fallito")
	}
	// il CVE non c'è più: verificato
	es, _ = ImportScan(e.ID, scanPorte("s4", t0.Add(3*time.Hour), false, ""))
	m = stato(t, e.ID)
	if es.Verificati != 1 || m["CVE-2024-6387"].Status != StVerified || !m["CVE-2024-6387"].Absent {
		t.Errorf("%+v %+v", es, m["CVE-2024-6387"])
	}
	// riappare: riaperto
	es, _ = ImportScan(e.ID, scanPorte("s5", t0.Add(4*time.Hour), true, ""))
	m = stato(t, e.ID)
	if es.Riaperti != 1 || m["CVE-2024-6387"].Status != StReopened || m["CVE-2024-6387"].Absent {
		t.Errorf("%+v %+v", es, m["CVE-2024-6387"])
	}
	// rischio accettato: resta tale anche se ritrovato
	acc := StAccepted
	UpdateFinding(e.ID, m["telnet"].ID, Cambi{Status: &acc})
	ImportScan(e.ID, scanPorte("s6", t0.Add(5*time.Hour), true, ""))
	if stato(t, e.ID)["telnet"].Status != StAccepted {
		t.Error("rischio accettato cambiato")
	}
	// un risolto già assente si verifica al prossimo scan che non lo trova
	UpdateFinding(e.ID, cve, Cambi{Status: &res})
	ImportScan(e.ID, scanPorte("s7", t0.Add(6*time.Hour), false, ""))
	if s := stato(t, e.ID)["CVE-2024-6387"].Status; s != StVerified {
		t.Errorf("stato %s", s)
	}
	f, err := AddFinding(e.ID, Finding{Title: "Password di default sul router", Severity: SevCritical, Asset: "10.0.0.1"})
	if err != nil || f.ID != "F-0003" {
		t.Fatalf("%+v %v", f, err)
	}
	if l, _ := Findings(e.ID); l[0].ID != "F-0003" {
		t.Errorf("ordine: %s", l[0].ID)
	}
	if _, err := UpdateFinding(e.ID, "F-0099", Cambi{Note: "x"}); err == nil {
		t.Error("rilievo inesistente")
	}
	if n, rotta, err := Verify(e.ID); rotta != 0 || n < 8 {
		t.Errorf("registro %d %d %v", n, rotta, err)
	}
}

func TestAggancio(t *testing.T) {
	ambiente(t)
	Install()
	defer func() { audit.ControllaIncarico, audit.RegistraIncarico = nil, nil }()
	// nessun incarico attivo: tutto ammesso
	if id, err := controlla(&audit.Scan{Kind: audit.KindPorts}, audit.Options{}, []string{"8.8.8.8"}); id != "" || err != nil {
		t.Fatal(id, err)
	}
	e := &Engagement{Name: "agg", Scope: []string{"10.0.0.0/24"}}
	_ = Save(e)
	_ = SetActive(e.ID)
	if id, err := controlla(&audit.Scan{Kind: audit.KindPorts}, audit.Options{}, []string{"10.0.0.5"}); id != e.ID || err != nil {
		t.Fatal(id, err)
	}
	if _, err := controlla(&audit.Scan{Kind: audit.KindPorts}, audit.Options{}, []string{"10.0.0.5", "8.8.8.8"}); err == nil {
		t.Fatal("fuori perimetro ammesso")
	}
	if id, err := controlla(&audit.Scan{Kind: audit.KindLocal}, audit.Options{}, nil); id != e.ID || err != nil {
		t.Fatal(id, err)
	}
	s := scanPorte("20261219-100000-000-ports", time.Now(), true, "")
	s.Engagement = e.ID
	if err := registraScan(s); err != nil {
		t.Fatal(err)
	}
	l, _ := Log(e.ID)
	var azioni []string
	for _, a := range l {
		azioni = append(azioni, a.Action)
	}
	if got := strings.Join(azioni, ","); got != "create,use,refused,scan,finding,finding" {
		t.Errorf("registro %s", got)
	}
	if l[2].Target != "8.8.8.8" {
		t.Errorf("rifiuto %+v", l[2])
	}
	// periodo scaduto
	e.To = time.Now().AddDate(0, 0, -2)
	e.From = time.Now().AddDate(0, 0, -5)
	_ = Save(e)
	if _, err := controlla(&audit.Scan{Kind: audit.KindLocal}, audit.Options{}, nil); err == nil {
		t.Error("periodo scaduto ammesso")
	}
}

func TestSlug(t *testing.T) {
	for in, w := range map[string]string{"Verifica Rete — Città": "verifica-rete-citta", "  ": "incarico", "A/B 2026": "a-b-2026"} {
		if g := Slug(in); g != w {
			t.Errorf("%q: %q", in, g)
		}
	}
}
