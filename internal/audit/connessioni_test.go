// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
package audit

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

func scanProva() *Scan {
	return &Scan{ID: "x", Kind: KindARP, Target: "192.168.1.0/24", Machine: "pc", Started: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC),
		Devices: []Device{
			{IP: "192.168.1.1", MAC: "aa:bb:cc:00:00:01", Hostname: "router", Type: TipoRouter, Brand: "AVM", Model: "FRITZ!Box 7590"},
			{IP: "192.168.1.10", Hostname: "nas", Type: TipoNAS, Services: []string{"_ssh._tcp", "_http._tcp"}},
			{IP: "192.168.1.20", Hostname: "win", Type: TipoComputer, OS: "Windows 11"},
			{IP: "192.168.1.30", Hostname: "mac", Type: TipoComputer, Services: []string{"_rfb._tcp", "_ssh._tcp"}},
			{IP: "192.168.1.40", Hostname: "stampante", Type: TipoPrinter, Services: []string{"_http._tcp"}},
			{IP: "192.168.1.50", Hostname: "router", Type: TipoPhone}, // stesso nome: diventa unico
			{IP: "192.168.1.60", Name: "a\"b\\c\nd", Type: TipoServer},
		}}
}

func TestBersagli(t *testing.T) {
	l := Bersagli(scanProva())
	prot := func(i int) string {
		var v []string
		for _, c := range l[i].Connessioni {
			v = append(v, c.Protocollo)
		}
		return strings.Join(v, ",")
	}
	for i, w := range []string{"ssh", "ssh,http", "rdp", "ssh,vnc", "http", "", "ssh"} {
		if g := prot(i); g != w {
			t.Errorf("%s: %q, atteso %q", l[i].Nome, g, w)
		}
	}
	p := &Scan{Kind: KindPorts, Hosts: []Host{{Address: "10.0.0.5", Hostname: "srv", Ports: []Port{
		{Proto: "tcp", Port: 2222, State: "open", Service: "ssh"},
		{Proto: "tcp", Port: 3389, State: "open", Service: "ms-wbt-server"},
		{Proto: "tcp", Port: 8443, State: "open", Service: "http", Tunnel: "ssl"},
		{Proto: "tcp", Port: 25, State: "open", Service: "smtp"},
		{Proto: "tcp", Port: 5901, State: "closed", Service: "vnc"},
	}}}}
	b := Bersagli(p)[0]
	if len(b.Connessioni) != 3 || b.Connessioni[0] != (Connessione{"ssh", 2222, false}) || b.Connessioni[2] != (Connessione{"https", 8443, false}) {
		t.Errorf("porte: %+v", b.Connessioni)
	}
}

func TestRemmina(t *testing.T) {
	f := FileRemmina(scanProva())
	// router ssh, nas ssh, win rdp, mac ssh+vnc, server ssh (stampante e telefono no)
	if len(f) != 6 {
		t.Fatalf("%d profili: %v", len(f), f)
	}
	mac := string(f["morrigan_vnc_192.168.1.30_5900.remmina"])
	if !strings.Contains(mac, "protocol=VNC\n") || !strings.Contains(mac, "server=192.168.1.30\n") || !strings.Contains(mac, "name=mac (VNC)\n") {
		t.Errorf("vnc: %s", mac)
	}
	if strings.Contains(string(f["morrigan_ssh_192.168.1.60_22.remmina"]), "c\nd") {
		t.Error("a capo in un nome: rompe il file")
	}
	d := t.TempDir()
	if n, err := ScriviRemmina(scanProva(), d); err != nil || n != 6 {
		t.Fatal(n, err)
	}
	if m, _ := filepath.Glob(filepath.Join(d, "*.remmina")); len(m) != 6 {
		t.Error(m)
	}
	z, err := Esporta(scanProva(), "remmina")
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil || len(r.File) != 6 {
		t.Fatal(err)
	}
}

func TestMonarch(t *testing.T) {
	b, err := Esporta(scanProva(), "monarch")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Host map[string]struct {
			Address, Protocol, Type, Group, Notes string
			Port                                  int
		}
	}
	if _, err := toml.Decode(string(b), &f); err != nil {
		t.Fatalf("TOML non valido: %v\n%s", err, b)
	}
	if len(f.Host) != 7 {
		t.Fatalf("%d host", len(f.Host))
	}
	if h := f.Host["router (192.168.1.50)"]; h.Address != "192.168.1.50" {
		t.Errorf("nome unico: %+v", f.Host)
	}
	if h := f.Host["stampante"]; h.Protocol != "http" || h.Type != "printer" || h.Group != "morrigan" {
		t.Errorf("stampante: %+v", h)
	}
	if h := f.Host["win"]; h.Protocol != "" {
		t.Errorf("rdp non va in Core:WM: %+v", h)
	}
	if _, ok := f.Host["a\"b\\c d"]; !ok {
		t.Errorf("nome con virgolette: %v", f.Host)
	}
}

func TestRexDesk(t *testing.T) {
	b, err := Esporta(scanProva(), "rexdesk")
	if err != nil {
		t.Fatal(err)
	}
	var ex struct {
		Format  string
		Version int
		Groups  []struct{ Name string }
		Servers []struct {
			ID, Name, Protocol, Host string
			Port                     int
			SSHPort                  int `json:"ssh_port"`
			Groups                   []string
		}
	}
	if err := json.Unmarshal(b, &ex); err != nil {
		t.Fatal(err)
	}
	if ex.Format != "rexdesk" || ex.Version != 1 || len(ex.Groups) != 2 || len(ex.Servers) != 6 {
		t.Fatalf("%+v", ex)
	}
	ids := map[string]bool{}
	for _, s := range ex.Servers {
		if ids[s.ID] {
			t.Error("id ripetuto", s.ID)
		}
		ids[s.ID] = true
		if s.Groups[0] != ex.Groups[1].Name || s.Groups[0] != "192.168.1.0-24" {
			t.Error("gruppo")
		}
	}
}

func TestFormatoDaConnessioni(t *testing.T) {
	for p, w := range map[string]string{"a.rexdesk.json": "rexdesk", "a.json": "json", "h.toml": "monarch", "r.zip": "remmina", "x.remmina": ""} {
		if g := FormatoDa(p); g != w {
			t.Errorf("%s: %q", p, g)
		}
	}
}
