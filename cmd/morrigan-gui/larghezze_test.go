// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"github.com/guidocauli/morrigan/internal/audit"
)

// larghezza massima che una pagina può chiedere: la finestra tiling più
// stretta ragionevole meno la barra delle sezioni
const largMax = 520

func scanPorteProva() *audit.Scan {
	lungo := strings.Repeat("molto-lungo-", 12)
	return &audit.Scan{ID: "20261221-100000-000-ports", Kind: audit.KindPorts, Target: "10.0.0.1 10.0.0.2 " + lungo, Profile: audit.ProfileQuick,
		Started: time.Now().Add(-time.Minute), Finished: time.Now(), Command: "nmap -sV --script vuln " + lungo,
		Hosts: []audit.Host{{Address: "10.0.0.1", Hostname: "host-" + lungo + ".elixirservices.lan", Name: "pve-" + lungo, Status: "up",
			MAC: "aa:bb:cc:dd:ee:ff", Vendor: "Vendor " + lungo, OS: "Linux " + lungo,
			Scripts: map[string]string{"smb-os-discovery": "OS: " + lungo},
			Notes:   []audit.Finding{{Check: "x", Severity: "warning", Args: []string{lungo}}},
			Ports: []audit.Port{{Proto: "tcp", Port: 22, State: "open", Service: "ssh-" + lungo, Product: "OpenSSH", Version: "9.2p1 " + lungo,
				CVEs:    []audit.CVE{{ID: "CVE-2024-6387", Score: 8.1, Severity: "high", Summary: lungo, Sources: []string{"nvd"}}},
				Scripts: map[string]string{"vulners": "cpe:/a:openbsd:openssh:9.2p1:\n  CVE-2024-6387 8.1 https://vulners.com/cve/CVE-2024-6387 " + lungo},
				Notes:   []audit.Finding{{Check: "y", Severity: "critical", Args: []string{lungo}}}}}}},
		CVEChecked: time.Now()}
}

func TestLarghezzaMinimaPagine(t *testing.T) {
	t.Setenv("MORRIGAN_DATA", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a := test.NewApp()
	defer a.Quit()
	a.Settings().SetTheme(temaNext{})
	preparaLingua("it")
	st = nuovoStato(a, t.TempDir())
	st.win = a.NewWindow("prova")
	c := finestra("", "")
	st.Risultati[audit.KindPorts] = scanPorteProva()
	lungo := strings.Repeat("molto-lungo-", 12)
	st.Risultati[audit.KindARP] = &audit.Scan{ID: "20261221-100000-000-arp", Kind: audit.KindARP, Target: "192.168.1.0/24", Started: time.Now(), Finished: time.Now(),
		Devices: []audit.Device{{IP: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:ff", Vendor: "Vendor " + lungo, Name: "nome-" + lungo}}}
	st.Risultati[audit.KindLocal] = &audit.Scan{ID: "20261221-100000-000-local", Kind: audit.KindLocal, Target: "localhost", Started: time.Now(), Finished: time.Now(),
		Findings: []audit.Finding{{Check: "x", Severity: "warning", Args: []string{lungo}}},
		Sockets:  []audit.Socket{{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "proc-" + lungo, Exposure: "all"}},
		Suid:     []string{"/usr/bin/" + lungo},
		Packages: []audit.Package{{Name: "pkg-" + lungo, Version: "1.0-" + lungo, Manager: "dpkg", Programs: []string{"/usr/sbin/" + lungo}}}}
	pagine := map[string]fyne.CanvasObject{}
	for _, s := range nav.sezioni {
		pagine[s.id] = s.crea()
	}
	st.avvisa(tRisultati, tBase, tLavoro)
	time.Sleep(100 * time.Millisecond)
	if w := c.MinSize().Width; w > largMax+260 {
		t.Errorf("finestra: %.0f", w)
	}
	for _, s := range nav.sezioni {
		p := pagine[s.id]
		w := p.MinSize().Width
		if w > largMax {
			t.Errorf("%s: larghezza minima %.0f (massimo %d)", s.id, w, largMax)
			if os.Getenv("LARGHI") != "" {
				larghi(t, p, 0)
			}
		}
	}
}

// larghi: chi allarga la pagina (le foglie larghe che non vanno a capo)
func larghi(t *testing.T, o fyne.CanvasObject, prof int) {
	w := o.MinSize().Width
	var figli []fyne.CanvasObject
	desc := fmt.Sprintf("%T", o)
	foglia := false
	switch x := o.(type) {
	case *fyne.Container:
		figli = x.Objects
		desc += fmt.Sprintf("(%T)", x.Layout)
	case *widget.Label:
		desc += " «" + x.Text + "»"
		foglia = true
	case *widget.Button:
		desc += " «" + x.Text + "»"
		foglia = true
	case *canvas.Text:
		desc += " «" + x.Text + "»"
		foglia = true
	case *widget.RadioGroup:
		desc += fmt.Sprint(x.Options)
		foglia = true
	case *widget.Check:
		desc += " «" + x.Text + "»"
		foglia = true
	case *widget.Select, *widget.Entry, *widget.RichText:
		foglia = true
	case *container.AppTabs:
		for _, it := range x.Items {
			figli = append(figli, it.Content)
		}
	case *container.Scroll:
		figli = []fyne.CanvasObject{x.Content}
	case fyne.Widget:
		figli = test.TempWidgetRenderer(t, x).Objects()
	}
	if foglia && w > 200 || !foglia && w > largMax && prof < 14 {
		t.Logf("%s%.0f %s", strings.Repeat("  ", prof), w, desc)
	}
	if w > largMax || prof < 2 {
		for _, f := range figli {
			larghi(t, f, prof+1)
		}
	}
}
