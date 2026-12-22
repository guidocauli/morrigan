// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
package audit

import (
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestIdentificaMDNS(t *testing.T) {
	casi := []struct {
		nome             string
		ip               string
		rr               []string
		tipo, marca, mod string
		so               string
	}{
		{"iPhone", "192.168.1.20", []string{
			"_companion-link._tcp.local. 10 IN PTR Telefono\\032di\\032Guido._companion-link._tcp.local.",
			"Telefono\\032di\\032Guido._companion-link._tcp.local. 10 IN TXT \"rpMd=iPhone14,2\" \"rpVr=510.1\"",
			"iPhone-di-Guido.local. 10 IN A 192.168.1.20",
		}, TipoPhone, "Apple", "iPhone14,2", "iOS"},
		{"Chromecast", "192.168.1.21", []string{
			"_googlecast._tcp.local. 10 IN PTR Chromecast-abc._googlecast._tcp.local.",
			"Chromecast-abc._googlecast._tcp.local. 10 IN TXT \"md=Chromecast Ultra\" \"fn=Salotto\"",
		}, TipoMedia, "Google", "Chromecast Ultra", "Google Cast"},
		{"Nest Mini", "192.168.1.22", []string{
			"_googlecast._tcp.local. 10 IN PTR Nest._googlecast._tcp.local.",
			"Nest._googlecast._tcp.local. 10 IN TXT \"md=Google Nest Mini\"",
		}, TipoSpeaker, "Google", "Google Nest Mini", "Google Cast"},
		{"stampante", "192.168.1.30", []string{
			"_ipp._tcp.local. 10 IN PTR HP\\032LaserJet._ipp._tcp.local.",
			"HP\\032LaserJet._ipp._tcp.local. 10 IN TXT \"ty=HP LaserJet Pro M404dn\" \"usb_MFG=HP\" \"usb_MDL=LaserJet Pro M404dn\"",
		}, TipoPrinter, "HP", "HP LaserJet Pro M404dn", ""},
		{"Linux con Avahi", "192.168.1.40", []string{
			"_workstation._tcp.local. 10 IN PTR laptop\\032[aa:bb:cc:dd:ee:ff]._workstation._tcp.local.",
			"laptop.local. 10 IN A 192.168.1.40",
		}, TipoComputer, "", "", "Linux"},
	}
	for _, c := range casi {
		p := nuovaProva()
		var l []dns.RR
		for _, s := range c.rr {
			l = append(l, rr(t, s))
		}
		leggiMDNS(p, c.ip, l, nil)
		d := Device{IP: c.ip, MAC: "aa:bb:cc:00:00:01"}
		classifica(&d, p, false)
		if d.Type != c.tipo || d.Brand != c.marca || d.Model != c.mod || d.OS != c.so {
			t.Errorf("%s: tipo %q marca %q modello %q so %q", c.nome, d.Type, d.Brand, d.Model, d.OS)
		}
		if len(d.Via) == 0 || d.Via[0] != "mdns" {
			t.Errorf("%s: fonti %v", c.nome, d.Via)
		}
	}
	// il nome leggibile dall'istanza, se manca un nome .local
	p := nuovaProva()
	leggiMDNS(p, "192.168.1.22", []dns.RR{rr(t, "_googlecast._tcp.local. 10 IN PTR Cucina\\032Nest._googlecast._tcp.local.")}, nil)
	d := Device{IP: "192.168.1.22"}
	classifica(&d, p, false)
	if d.Hostname != "Cucina Nest" {
		t.Errorf("nome dall'istanza: %q", d.Hostname)
	}
}

func TestIdentificaUPnP(t *testing.T) {
	x := `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>FRITZ!Box 7590</friendlyName><manufacturer>AVM Berlin</manufacturer>
<modelName>FRITZ!Box 7590</modelName><modelNumber>avm</modelNumber>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType></device></deviceList>
</device></root>`
	l := leggiUPnP([]byte(x))
	if len(l) != 2 || l[0].Manufacturer != "AVM Berlin" {
		t.Fatalf("%+v", l)
	}
	p := nuovaProva()
	p.upnp = l
	p.server = "FRITZ!OS UPnP/1.0 AVM FRITZ!Box 7590 154.07.57"
	p.via["upnp"] = true
	d := Device{IP: "192.168.178.1"}
	classifica(&d, p, false)
	if d.Type != TipoRouter || d.Brand != "AVM (FRITZ!)" || d.Model != "FRITZ!Box 7590 avm" || d.Hostname != "FRITZ!Box 7590" {
		t.Errorf("%+v", d)
	}
	// un documento che non è UPnP non dà nulla
	if len(leggiUPnP([]byte("<html><body>no</body></html>"))) != 0 {
		t.Error("html come UPnP")
	}
}

// risposta NBSTAT costruita a mano: un nome unico e un gruppo
func TestNetBIOS(t *testing.T) {
	q := nbstatQuery(7)
	if len(q) != 50 || binary.BigEndian.Uint16(q) != 7 || q[12] != 32 || q[13] != 'C' || q[14] != 'K' {
		t.Fatalf("richiesta %x", q)
	}
	b := make([]byte, 56)
	b = append(b, 2)
	voce := func(n string, suff byte, gruppo bool) []byte {
		v := []byte(n + strings.Repeat(" ", 15-len(n)))
		v = append(v, suff, 0, 0)
		if gruppo {
			v[16] = 0x80
		}
		return v
	}
	b = append(b, voce("UFFICIO-PC", 0, false)...)
	b = append(b, voce("CNR", 0, true)...)
	nome, gruppo, ok := leggiNBSTAT(b)
	if !ok || nome != "UFFICIO-PC" || gruppo != "CNR" {
		t.Fatalf("%q %q %v", nome, gruppo, ok)
	}
	if _, _, ok := leggiNBSTAT(b[:30]); ok {
		t.Error("risposta corta accettata")
	}
	p := nuovaProva()
	p.netbios, p.gruppo = true, "CNR"
	aggiungiNome(p, "UFFICIO-PC")
	d := Device{IP: "10.0.0.5"}
	classifica(&d, p, false)
	if d.Type != TipoComputer || d.OS != "Windows / Samba" || d.Workgroup != "CNR" {
		t.Errorf("%+v", d)
	}
}

func TestClassificaFallback(t *testing.T) {
	casi := []struct {
		d    Device
		gw   bool
		tipo string
	}{
		{Device{IP: "1", Vendor: "Raspberry Pi Trading Ltd"}, false, TipoSBC},
		{Device{IP: "2", Vendor: "Proxmox Server Solutions GmbH"}, false, TipoVM},
		{Device{IP: "3", Vendor: "Hikvision Digital Technology"}, false, TipoCamera},
		{Device{IP: "4", Random: true}, false, TipoMobile},
		{Device{IP: "5", Vendor: "Intel Corporate"}, true, TipoRouter},
		{Device{IP: "6", Hostname: "DESKTOP-AB12CD3"}, false, TipoComputer},
	}
	for _, c := range casi {
		d := c.d
		classifica(&d, nuovaProva(), c.gw)
		if d.Type != c.tipo {
			t.Errorf("%+v: tipo %q", c.d, d.Type)
		}
	}
	d := Device{Vendor: "Hon Hai Precision Ind. Co.,Ltd."}
	classifica(&d, nuovaProva(), false)
	if d.Brand != "Hon Hai Precision Ind" {
		t.Errorf("marca %q", d.Brand)
	}
	d = Device{Hostname: "DESKTOP-AB12CD3"}
	classifica(&d, nuovaProva(), false)
	if d.OS != "Windows" {
		t.Errorf("so %q", d.OS)
	}
	if osDaServer("Linux/4.9.0 UPnP/1.0 Portable SDK") != "Linux 4.9.0" || osDaServer("Microsoft-Windows/10.0 UPnP/1.0") != "Windows 10.0" {
		t.Error("so dall'intestazione SERVER")
	}
}

func TestGateway(t *testing.T) {
	r := "Iface\tDestination\tGateway \tFlags\nwlan0\t0000A8C0\t00000000\t0001\nwlan0\t00000000\t0101A8C0\t0003\n"
	if g := gatewayDaRoute(r); g != "192.168.1.1" {
		t.Errorf("%q", g)
	}
}

func TestEsporta(t *testing.T) {
	s := &Scan{ID: "x", Kind: KindARP, Target: "192.168.1.0/24", Machine: "pc", Started: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC),
		Devices: []Device{
			{IP: "192.168.1.1", MAC: "aa:bb:cc:dd:ee:01", Vendor: "AVM GmbH", Type: TipoRouter, Brand: "AVM (FRITZ!)", Model: "FRITZ!Box 7590", Via: []string{"upnp"}},
			{IP: "192.168.1.9", MAC: "aa:bb:cc:dd:ee:09", Hostname: "=cmd|' /C calc'!A0", Model: "a|b"},
		}}
	for _, f := range FormatiEsportazione {
		b, err := Esporta(s, f)
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v", f, err)
		}
		v := string(b)
		switch f {
		case "csv":
			r, err := csv.NewReader(strings.NewReader(v)).ReadAll()
			if err != nil || len(r) != 3 || r[2][4] != "'=cmd|' /C calc'!A0" {
				t.Errorf("csv: %v %q", err, r)
			}
		case "tsv":
			if strings.Count(strings.Split(v, "\n")[1], "\t") != 11 {
				t.Errorf("tsv: %q", v)
			}
		case "json":
			var x map[string]any
			if json.Unmarshal(b, &x) != nil || len(x["items"].([]any)) != 2 {
				t.Errorf("json: %s", v)
			}
		case "md":
			if !strings.Contains(v, "a\\|b") || !strings.Contains(v, "FRITZ!Box 7590") {
				t.Errorf("md: %s", v)
			}
		case "html":
			if strings.Contains(v, "<cmd") || !strings.Contains(v, "<table>") {
				t.Errorf("html: %s", v)
			}
		case "txt":
			if !strings.Contains(v, "192.168.1.1") || strings.Contains(v, "\t") {
				t.Errorf("txt: %s", v)
			}
		}
	}
	if _, err := Esporta(s, "xls"); err == nil {
		t.Error("formato sconosciuto accettato")
	}
	if FormatoDa("/tmp/rete.CSV") != "csv" || FormatoDa("x.markdown") != "md" || FormatoDa("x.pdf") != "" {
		t.Error("formato dall'estensione")
	}
	_ = net.IPv4len
}
