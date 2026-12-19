// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package engage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

func TestFinestra(t *testing.T) {
	g := func(s string) time.Time { x, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local); return x }
	// 2026-12-21 è un lunedì
	e := &Engagement{Name: "f", Scope: []string{"10.0.0.1"}, Days: []int{5, 1, 2, 3, 4, 1}, Hours: "09:00-18:00"}
	if err := Validate(e); err != nil || len(e.Days) != 5 {
		t.Fatal(e.Days, err)
	}
	for s, ok := range map[string]bool{"2026-12-21 09:00": true, "2026-12-21 17:59": true, "2026-12-21 18:00": false,
		"2026-12-21 08:59": false, "2026-12-26 10:00": false, "2026-12-25 12:00": true} {
		if err := e.InWindow(g(s)); (err == nil) != ok {
			t.Errorf("%s: %v", s, err)
		}
	}
	// a cavallo della mezzanotte, tutti i giorni
	n := &Engagement{Hours: "22:00-06:00"}
	for s, ok := range map[string]bool{"2026-12-21 23:30": true, "2026-12-21 05:59": true, "2026-12-21 06:00": false, "2026-12-21 12:00": false} {
		if err := n.InWindow(g(s)); (err == nil) != ok {
			t.Errorf("notte %s: %v", s, err)
		}
	}
	for _, x := range []*Engagement{{Hours: "9-18"}, {Hours: "10:00-10:00"}, {Days: []int{8}}, {Profiles: []string{"boh"}}, {Timing: "5"}} {
		x.Name, x.Scope = "x", []string{"10.0.0.1"}
		if Validate(x) == nil {
			t.Errorf("regole non valide accettate: %+v", x)
		}
	}
	tutti := &Engagement{Name: "t", Scope: []string{"10.0.0.1"}, Days: []int{1, 2, 3, 4, 5, 6, 7}}
	if Validate(tutti); tutti.Days != nil {
		t.Error("tutti i giorni: nessun limite")
	}
}

func TestRegoleEScanFermati(t *testing.T) {
	ambiente(t)
	Install()
	defer func() { audit.ControllaIncarico, audit.RegistraIncarico = nil, nil }()
	e := &Engagement{Name: "regole", Kind: KindRed, Scope: []string{"10.0.0.0/24"}, Profiles: []string{audit.ProfileQuick, audit.ProfileFootprint},
		NoPrivileged: true, NoActiveOSINT: true, MaxRate: 50, Timing: "2"}
	if err := Save(e); err != nil {
		t.Fatal(err)
	}
	_ = SetActive(e.ID)
	s := &audit.Scan{Kind: audit.KindPorts, Profile: audit.ProfileFootprint}
	if id, err := controlla(s, audit.Options{}, []string{"10.0.0.5"}); id != e.ID || err != nil || s.MaxRate != 50 || s.Timing != "2" {
		t.Fatalf("%s %v %+v", id, err, s)
	}
	casi := []struct {
		s *audit.Scan
		o audit.Options
	}{
		{&audit.Scan{Kind: audit.KindPorts, Profile: audit.ProfileVuln}, audit.Options{}},
		{&audit.Scan{Kind: audit.KindPorts, Profile: audit.ProfileQuick}, audit.Options{Privileged: true}},
		{&audit.Scan{Kind: audit.KindExternal}, audit.Options{Active: true}},
	}
	for _, c := range casi {
		if _, err := controlla(c.s, c.o, []string{"10.0.0.5"}); err == nil {
			t.Errorf("ammesso: %+v %+v", c.s, c.o)
		}
	}
	// sospeso: tutto fermo; ripreso: di nuovo ammesso
	if err := Pause(e.ID); err != nil {
		t.Fatal(err)
	}
	if Active() != e.ID {
		t.Fatal("sospeso ma non più attivo")
	}
	if _, err := controlla(&audit.Scan{Kind: audit.KindLocal}, audit.Options{}, nil); err == nil || !strings.Contains(err.Error(), e.ID) {
		t.Errorf("sospeso: %v", err)
	}
	_ = Resume(e.ID)
	if _, err := controlla(&audit.Scan{Kind: audit.KindLocal}, audit.Options{}, nil); err != nil {
		t.Errorf("ripreso: %v", err)
	}
	l, _ := Log(e.ID)
	var azioni []string
	for _, a := range l {
		azioni = append(azioni, a.Action)
	}
	if got := strings.Join(azioni, ","); got != "create,use,refused,refused,refused,pause,refused,resume" {
		t.Errorf("registro %s", got)
	}
	if n, rotta, _ := Verify(e.ID); rotta != 0 || n != 8 {
		t.Error("catena")
	}
	if !strings.Contains(e.RulesText(), "50/s") || !strings.Contains(e.RulesText(), "-T2") {
		t.Errorf("%s", e.RulesText())
	}
	_ = Close(e.ID)
	if Pause(e.ID) == nil {
		t.Error("sospeso un incarico chiuso")
	}
}

func TestRitmo(t *testing.T) {
	a := audit.Ritmo([]string{"-oX", "-", "-T4", "-sV"}, "2", 100)
	if strings.Join(a, " ") != "-oX - -T2 -sV --max-rate 100" {
		t.Errorf("%v", a)
	}
	if b := audit.Ritmo([]string{"-T4"}, "", 0); strings.Join(b, " ") != "-T4" {
		t.Errorf("%v", b)
	}
}

func TestPorteChieste(t *testing.T) {
	p := PorteChieste("22,80, 1000-1002,U:53,T:443,-3")
	for _, k := range []string{"22/tcp", "80/tcp", "1000/tcp", "1002/tcp", "53/udp", "443/tcp", "1/tcp", "3/tcp"} {
		if !p[k] {
			t.Errorf("manca %s", k)
		}
	}
	if p["53/tcp"] || p["1003/tcp"] || len(p) != 10 {
		t.Errorf("%d porte: %v", len(p), p)
	}
	if len(PorteChieste("70000,x,5-1")) != 0 {
		t.Error("porte non valide")
	}
}

// la verifica di una porta non tocca i rilievi delle altre porte
func TestVerificaPorta(t *testing.T) {
	ambiente(t)
	e := &Engagement{Name: "v", Scope: []string{"10.0.0.0/24"}}
	_ = Save(e)
	t0 := time.Now()
	completo := &audit.Scan{ID: "s1", Kind: audit.KindPorts, Target: "10.0.0.5", Started: t0, Finished: t0,
		Hosts: []audit.Host{{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{
			{Proto: "tcp", Port: 22, State: "open", Notes: []audit.Finding{{Check: "p_ssh_weak_algos", Severity: audit.Warning}}},
			{Proto: "tcp", Port: 443, State: "open", Notes: []audit.Finding{{Check: "p_tls_old", Severity: audit.Warning}}}},
			Notes: []audit.Finding{{Check: "p_smbv1", Severity: audit.Critical}}}}}
	if _, err := ImportScan(e.ID, completo); err != nil {
		t.Fatal(err)
	}
	fs, _ := Findings(e.ID)
	var tls *Finding
	for _, f := range fs {
		if f.Check == "p_tls_old" {
			tls = f
		}
	}
	o, err := RetestOptions(tls)
	if err != nil || o.Kind != audit.KindPorts || o.Target != "10.0.0.5" || o.Ports != "T:443" || o.Profile != audit.ProfileFootprint {
		t.Fatalf("%+v %v", o, err)
	}
	res := StResolved
	_, _ = UpdateFinding(e.ID, tls.ID, Cambi{Status: &res})
	// la verifica: solo la 443, corretta
	mirata := &audit.Scan{ID: "s2", Kind: audit.KindPorts, Target: "10.0.0.5", Ports: "T:443", Started: t0, Finished: t0.Add(time.Hour),
		Hosts: []audit.Host{{Address: "10.0.0.5", Status: "up", Ports: []audit.Port{{Proto: "tcp", Port: 443, State: "open"}}}}}
	es, _ := ImportScan(e.ID, mirata)
	if es.Verificati != 1 || es.Assenti != 1 {
		t.Errorf("%+v", es)
	}
	fs, _ = Findings(e.ID)
	for _, f := range fs {
		switch f.Check {
		case "p_tls_old":
			if f.Status != StVerified {
				t.Errorf("tls %s", f.Status)
			}
		default:
			// ssh sulla 22 e smbv1 dell'host: non guardati dalla verifica
			if f.Absent {
				t.Errorf("%s segnato assente da uno scan che non l'ha guardato", f.Check)
			}
		}
	}
	// un rilievo senza scan né porta: niente verifica automatica
	if _, err := RetestOptions(&Finding{ID: "F-9", Asset: "politica delle password", Source: "manual"}); err == nil {
		t.Error("verifica di un rilievo non verificabile")
	}
	if o, err := RetestOptions(&Finding{ID: "F-8", Asset: "10.0.0.7", Source: "manual"}); err != nil || o.Profile != audit.ProfileFootprint || o.Ports != "" {
		t.Errorf("%+v %v", o, err)
	}
}

func TestAllegati(t *testing.T) {
	ambiente(t)
	e := &Engagement{Name: "a", Scope: []string{"10.0.0.1"}}
	_ = Save(e)
	f, _ := AddFinding(e.ID, Finding{Title: "x"})
	p := filepath.Join(t.TempDir(), "schermata:1.png")
	_ = os.WriteFile(p, []byte("immagine"), 0o600)
	ev, err := AttachEvidence(e.ID, f.ID, p, "schermata del pannello")
	if err != nil || ev.SHA256 == "" || ev.Size != 8 || strings.Contains(ev.File, ":") {
		t.Fatalf("%+v %v", ev, err)
	}
	if err := VerifyEvidence(e.ID, *ev); err != nil {
		t.Error(err)
	}
	_ = os.WriteFile(EvidencePath(e.ID, *ev), []byte("cambiata"), 0o600)
	if VerifyEvidence(e.ID, *ev) == nil {
		t.Error("allegato cambiato non visto")
	}
	if _, err := AttachEvidence(e.ID, "F-0099", p, ""); err == nil {
		t.Error("rilievo inesistente")
	}
	if _, err := AttachEvidence(e.ID, f.ID, t.TempDir(), ""); err == nil {
		t.Error("cartella allegata")
	}
	l, _ := Log(e.ID)
	if l[len(l)-1].Action != ActEvidence || l[len(l)-1].Data["sha256"] != ev.SHA256 {
		t.Errorf("%+v", l[len(l)-1])
	}
}
