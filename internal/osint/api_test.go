// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0

package osint

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// client HTTP sopra un socket Unix
func clientUnix(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}

func TestAPI(t *testing.T) {
	a := prepara(t)
	t.Setenv("MORRIGAN_KEY_CENSYS", "segretissima-censys")
	ctx, annulla := context.WithCancel(context.Background())
	defer annulla()
	pronto := make(chan [2]string, 1)
	sock := filepath.Join(t.TempDir(), "m.sock")
	go func() {
		_ = Servi(ctx, OpzioniServer{Dir: a.dir, Socket: sock, TCP: "127.0.0.1:0", Web: true,
			Pronto: func(s, tcp string) { pronto <- [2]string{s, tcp} }})
	}()
	var ind [2]string
	select {
	case ind = <-pronto:
	case <-time.After(5 * time.Second):
		t.Fatal("il server non parte")
	}
	u := clientUnix(ind[0])
	chiedi := func(c *http.Client, base, metodo, p string, corpo any, tok string) (int, []byte) {
		var r io.Reader
		if corpo != nil {
			b, _ := json.Marshal(corpo)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(metodo, base+p, r)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	// socket: niente token
	st, b := chiedi(u, "http://m", "GET", "/v1/perimeters", nil, "")
	if st != 200 || !strings.Contains(string(b), `"prova"`) {
		t.Fatalf("perimetri: %d %s", st, b)
	}
	// la conferma dei moduli attivi non si dà dall'API
	st, b = chiedi(u, "http://m", "PUT", "/v1/perimeters/nuovo", map[string]any{"domains": []string{"nuovo.it"}, "active_confirmed": true}, "")
	if st != 200 || strings.Contains(string(b), `"active_confirmed": true`) {
		t.Fatalf("perimetro nuovo: %d %s", st, b)
	}
	st, _ = chiedi(u, "http://m", "PUT", "/v1/perimeters/vuoto", map[string]any{"domains": []string{}}, "")
	if st != 400 {
		t.Fatalf("perimetro vuoto accettato: %d", st)
	}
	// le chiavi: mai il valore
	_, b = chiedi(u, "http://m", "GET", "/v1/keys", nil, "")
	if strings.Contains(string(b), "segretissima") || !strings.Contains(string(b), `"set": true`) {
		t.Fatalf("chiavi: %s", b)
	}
	// TCP: token obbligatorio
	tcp := &http.Client{}
	base := "http://" + ind[1]
	if st, _ = chiedi(tcp, base, "GET", "/v1/perimeters", nil, "sbagliato"); st != 401 {
		t.Fatalf("token sbagliato: %d", st)
	}
	tok, _ := Token(a.dir)
	if st, _ = chiedi(tcp, base, "GET", "/v1/perimeters", nil, tok); st != 200 {
		t.Fatalf("token giusto: %d", st)
	}
	if st, b = chiedi(tcp, base, "GET", "/", nil, ""); st != 200 || !strings.Contains(string(b), "MORRIGAN") {
		t.Fatalf("pagina web: %d", st)
	}
	// un'esecuzione: superficie esterna, poi rilievi
	st, b = chiedi(u, "http://m", "POST", "/v1/runs", map[string]any{"kind": "external", "perimeter": "prova", "modules": []string{"subdomains", "dns", "mail"}}, "")
	if st != 202 {
		t.Fatalf("avvio: %d %s", st, b)
	}
	var c corsa
	_ = json.Unmarshal(b, &c)
	for i := 0; i < 100; i++ {
		_, b = chiedi(u, "http://m", "GET", "/v1/runs/"+c.ID, nil, "")
		_ = json.Unmarshal(b, &c)
		if c.State != "running" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c.State != "done" || c.ScanID == "" {
		t.Fatalf("esecuzione: %+v", c)
	}
	_, b = chiedi(u, "http://m", "GET", "/v1/findings?severity=critical&kind=external", nil, "")
	var ril []rilievoAPI
	_ = json.Unmarshal(b, &ril)
	if len(ril) == 0 || ril[0].Severity != "critical" || ril[0].Text == "" || strings.HasPrefix(ril[0].Text, "ui.") {
		t.Fatalf("rilievi: %s", b)
	}
	if st, _ = chiedi(u, "http://m", "POST", "/v1/runs", map[string]any{"kind": "ports", "target": "10.0.0.1"}, ""); st != 400 {
		t.Fatalf("port scan dall API: %d", st)
	}
	if st, _ = chiedi(u, "http://m", "POST", "/v1/runs", map[string]any{"kind": "external", "perimeter": "nonce"}, ""); st != 400 {
		t.Fatalf("perimetro inesistente: %d", st)
	}
	if st, b = chiedi(u, "http://m", "GET", "/v1/schemas/recipe", nil, ""); st != 200 || !strings.Contains(string(b), "json-schema.org") {
		t.Fatalf("schema: %d", st)
	}
	// il token resta nel file con permessi 600
	if fi, err := os.Stat(FileToken(a.dir)); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("token: %v %v", err, fi.Mode())
	}
}

func TestPacchetto(t *testing.T) {
	da, a := t.TempDir(), t.TempDir()
	p := &Perimeter{Name: "org", Domains: []string{"org.it"}, ActiveConfirmed: true}
	if err := SavePerimeter(da, p); err != nil {
		t.Fatal(err)
	}
	if err := SaveRecipe(da, &Recipe{Name: "posta", Perimeter: "org", Modules: []string{"mail"}}); err != nil {
		t.Fatal(err)
	}
	if err := SetKey(da, "hibp", "chiave-da-non-esportare"); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "conf.morrigan")
	n, err := Esporta(da, f, nil, nil)
	if err != nil || n != 2 {
		t.Fatalf("esportati %d: %v", n, err)
	}
	b, _ := os.ReadFile(f)
	if bytes.Contains(b, []byte("chiave-da-non-esportare")) {
		t.Fatal("chiave nel pacchetto")
	}
	// in a c'è già un perimetro org: sarà sostituito
	_ = SavePerimeter(a, &Perimeter{Name: "org", Domains: []string{"vecchio.it"}})
	pl, err := PianoImport(a, f)
	if err != nil || len(pl.Voci) != 2 {
		t.Fatalf("piano: %+v %v", pl, err)
	}
	for _, v := range pl.Voci {
		if v.Kind == "perimeter" && !v.Replace || v.Kind == "recipe" && v.Replace {
			t.Errorf("voce: %+v", v)
		}
	}
	if err := Importa(a, pl); err != nil {
		t.Fatal(err)
	}
	x, err := LoadPerimeter(a, "org")
	if err != nil || x.Domains[0] != "org.it" || x.ActiveConfirmed {
		t.Fatalf("importato: %+v %v", x, err)
	}
	if _, err := PianoImport(a, "/etc/hostname"); err == nil {
		t.Fatal("file qualsiasi accettato come pacchetto")
	}
	dir := t.TempDir()
	if err := ScriviSchemi(dir); err != nil {
		t.Fatal(err)
	}
	for _, nome := range NomiSchemi() {
		var v map[string]any
		b, _ := os.ReadFile(filepath.Join(dir, nome+".schema.json"))
		if json.Unmarshal(b, &v) != nil || v["$schema"] == nil {
			t.Errorf("schema %s", nome)
		}
	}
}
