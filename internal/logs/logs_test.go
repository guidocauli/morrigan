// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0

package logs

import (
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseRiga(t *testing.T) {
	ora := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	casi := []struct {
		riga       string
		host, prog string
		prio, pid  int
		anno       int
		messaggio  string
	}{
		{"Dec 31 23:59:01 nodo1 sshd[123]: Accepted publickey for guido", "nodo1", "sshd", 6, 123, 2026, "Accepted publickey for guido"},
		{"2027-01-02T09:00:00.123+01:00 nodo2 kernel: EXT4-fs error (device sda1)", "nodo2", "kernel", 3, 0, 2027, "EXT4-fs error (device sda1)"},
		{"<28>1 2027-01-02T08:00:00+01:00 fw filterlog 77 - - block in on igb0", "fw", "filterlog", 4, 77, 2027, "block in on igb0"},
		{"2027-01-02 08:00:00,123 WARNING something odd", "", "", 4, 0, 2027, "WARNING something odd"},
		{"testo senza ora", "", "", 6, 0, 1, "testo senza ora"},
	}
	for _, c := range casi {
		e := ParseRiga(c.riga, ora)
		if e.Host != c.host || e.Program != c.prog || e.Priority != c.prio || e.PID != c.pid || e.Time.Year() != c.anno || e.Message != c.messaggio {
			t.Errorf("%q: %+v", c.riga, e)
		}
	}
}

func TestLeggiFile(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	var a, b strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&a, "%s nodo1 sshd[%d]: Failed password for root from 10.0.0.%d\n", base.Add(time.Duration(i)*time.Minute).Format(time.RFC3339), i, i)
	}
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "%s nodo2 cron[1]: (root) CMD (run-parts) error %d\n", base.Add(-time.Duration(i+1)*time.Hour).Format(time.RFC3339), i)
	}
	_ = os.WriteFile(filepath.Join(dir, "auth.log"), []byte(a.String()), 0o600)
	fz, _ := os.Create(filepath.Join(dir, "auth.log.1.gz"))
	z := gzip.NewWriter(fz)
	_, _ = z.Write([]byte(b.String()))
	z.Close()
	fz.Close()
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(filepath.Join(dir, "auth.log.1.gz"), old, old)
	f := Filtro{Origine: File, File: []string{filepath.Join(dir, "auth.log*")}, Priorita: -1, Max: 1000}
	l, err := Leggi(context.Background(), f)
	if err != nil || len(l) != 60 || !l[0].Time.Before(l[59].Time) {
		t.Fatalf("tutte: %d %v", len(l), err)
	}
	// filtri insieme: testo, esclusione, host, ultime righe
	f.Testo, f.Escludi, f.Host, f.Max = []string{"failed", "root"}, []string{"10.0.0.49"}, "nodo1", 5
	l, _ = Leggi(context.Background(), f)
	if len(l) != 5 || !strings.HasSuffix(l[4].Message, "10.0.0.48") {
		t.Fatalf("filtrate: %+v", l)
	}
	// regex e priorità
	f = Filtro{Origine: File, File: []string{filepath.Join(dir, "auth.log*")}, Priorita: 3, Regex: true, Testo: []string{`error [0-4]$`}, Max: 100}
	l, _ = Leggi(context.Background(), f)
	if len(l) != 5 {
		t.Fatalf("regex: %d", len(l))
	}
	f.Testo = []string{"("}
	if _, err := Leggi(context.Background(), f); err == nil {
		t.Error("regex sbagliata accettata")
	}
	// periodo: il .gz vecchio si salta
	f = Filtro{Origine: File, File: []string{filepath.Join(dir, "auth.log*")}, Priorita: -1, Da: time.Now().Add(-3 * time.Hour), Max: 100}
	if l, _ = Leggi(context.Background(), f); len(l) != 50 {
		t.Errorf("periodo: %d", len(l))
	}
	if _, err := Leggi(context.Background(), Filtro{Origine: File, File: []string{filepath.Join(dir, "nonce*")}}); err == nil {
		t.Error("file inesistente")
	}
}

func TestSeguiFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app.log")
	_ = os.WriteFile(p, []byte("2027-01-02 08:00:00 vecchia\n"), 0o600)
	ctx, annulla := context.WithCancel(context.Background())
	arrivate := make(chan Voce, 10)
	go func() {
		_ = Segui(ctx, Filtro{Origine: File, File: []string{p}, Priorita: -1, Testo: []string{"nuova"}}, func(e Voce) { arrivate <- e })
	}()
	time.Sleep(300 * time.Millisecond)
	fh, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = fh.WriteString("2027-01-02 08:00:01 nuova riga\n2027-01-02 08:00:02 altra\n")
	fh.Close()
	select {
	case e := <-arrivate:
		if e.Message != "nuova riga" {
			t.Errorf("%+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("niente")
	}
	annulla()
	select {
	case e := <-arrivate:
		t.Errorf("in più: %+v", e)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestFormati(t *testing.T) {
	j := `{"__REALTIME_TIMESTAMP":"1798794000000000","__CURSOR":"x","_HOSTNAME":"n","_SYSTEMD_UNIT":"nginx.service","SYSLOG_IDENTIFIER":"nginx","PRIORITY":"3","_PID":"42","MESSAGE":[104,105]}`
	e, ok := voceJournal([]byte(j))
	if !ok || e.Message != "hi" || e.Unit != "nginx.service" || e.Priority != 3 || e.PID != 42 || e.Fields["__CURSOR"] != "" {
		t.Errorf("journal: %+v", e)
	}
	a := argomentiJournal(Filtro{Servizi: []string{"sshd.service"}, Priorita: 4, Boot: true}, false)
	if s := strings.Join(a, " "); !strings.Contains(s, "-u sshd.service") || !strings.Contains(s, "-p 4") || !strings.Contains(s, "-b") {
		t.Errorf("argomenti: %s", s)
	}
	w := `[{"t":"2027-01-02T08:00:01Z","l":2,"log":"System","p":"disk","id":7,"pid":4,"h":"W","m":"bad block"},{"t":"2027-01-02T08:00:00Z","l":4,"log":"System","p":"x","id":1,"pid":4,"h":"W","m":"ok"}]`
	l, err := ParseEventiWindows([]byte(w))
	if err != nil || len(l) != 2 || l[0].Message != "ok" || l[1].Priority != 3 {
		t.Errorf("windows: %+v %v", l, err)
	}
	m, ok := ParseMac([]byte(`{"timestamp":"2027-01-02 08:00:00.123456+0100","messageType":"Error","processImagePath":"/usr/libexec/x","processID":9,"subsystem":"com.apple.x","eventMessage":"boom"}`))
	if !ok || m.Priority != 3 || m.Program != "x" || m.Time.Year() != 2027 {
		t.Errorf("mac: %+v", m)
	}
}

// TestJournal: un journal vero (scritto con systemd-journal-remote, se c'è).
func TestJournal(t *testing.T) {
	remoto := "/usr/lib/systemd/systemd-journal-remote"
	if _, err := os.Stat(remoto); err != nil {
		t.Skip("systemd-journal-remote assente")
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		t.Skip("journalctl assente")
	}
	dir := t.TempDir()
	ora := time.Now().Add(-10 * time.Minute)
	var b strings.Builder
	voci := []struct{ unita, prog, msg, prio string }{
		{"sshd.service", "sshd", "Failed password for root from 203.0.113.5 port 22 ssh2", "5"},
		{"sshd.service", "sshd", "Accepted publickey for guido from 198.51.100.7 port 22 ssh2", "6"},
		{"nginx.service", "nginx", "upstream timed out", "3"},
		{"cron.service", "CRON", "(root) CMD (run-parts)", "6"},
	}
	for i, v := range voci {
		us := ora.Add(time.Duration(i) * time.Minute).UnixMicro()
		fmt.Fprintf(&b, "__REALTIME_TIMESTAMP=%d\n__MONOTONIC_TIMESTAMP=%d\n_BOOT_ID=0123456789abcdef0123456789abcdef\n_HOSTNAME=nodo1\n_SYSTEMD_UNIT=%s\nSYSLOG_IDENTIFIER=%s\nPRIORITY=%s\nMESSAGE=%s\n\n",
			us, us, v.unita, v.prog, v.prio, v.msg)
	}
	exp := filepath.Join(dir, "export.txt")
	_ = os.WriteFile(exp, []byte(b.String()), 0o600)
	if out, err := exec.Command(remoto, "-o", filepath.Join(dir, "prova.journal"), exp).CombinedOutput(); err != nil {
		t.Skipf("journal-remote: %v %s", err, out)
	}
	f := Filtro{Origine: Journal, Cartella: dir, Priorita: -1, Da: time.Now().Add(-time.Hour), Max: 100}
	l, err := Leggi(context.Background(), f)
	if err != nil || len(l) != 4 {
		t.Fatalf("tutte: %d %v", len(l), err)
	}
	f.Servizi = []string{"sshd.service"}
	f.Testo = []string{"accepted"}
	l, _ = Leggi(context.Background(), f)
	if len(l) != 1 || l[0].Unit != "sshd.service" || l[0].Priority != 6 || l[0].Host != "nodo1" {
		t.Fatalf("filtrate: %+v", l)
	}
	f = Filtro{Origine: Journal, Cartella: dir, Priorita: 3, Max: 100}
	if l, _ = Leggi(context.Background(), f); len(l) != 1 || l[0].Program != "nginx" {
		t.Fatalf("priorità: %+v", l)
	}
	s, err := Servizi(context.Background(), dir)
	if err != nil || len(s) != 3 {
		t.Fatalf("servizi: %v %v", s, err)
	}
}
