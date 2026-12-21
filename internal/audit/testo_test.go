// Morrigan — Guido Cauli <guido.cauli@gmail.com>
package audit

import (
	"strings"
	"testing"
	"time"
)

func TestReportText(t *testing.T) {
	h := Host{Address: "10.0.0.1", Hostname: "pve-01.lan", Name: "pve-01", Status: "up", OS: "Linux 6",
		Scripts: map[string]string{"smb-os-discovery": "OS: Linux\n  Computer: pve"},
		Ports: []Port{
			{Proto: "tcp", Port: 22, State: "open", Service: "ssh", Product: "OpenSSH", Version: "9.2p1",
				CVEs:    []CVE{{ID: "CVE-2023-1", Score: 5, Severity: "medium", Summary: "a\n  b"}, {ID: "CVE-2024-6387", Score: 8.1, Severity: "high", Summary: "regreSSHion"}},
				Scripts: map[string]string{"ssh2-enum-algos": "kex:\n  curve25519"}},
			{Proto: "tcp", Port: 443, State: "open", Service: "http", Tunnel: "ssl"},
		}}
	s := &Scan{Kind: KindPorts, Target: "10.0.0.1", Started: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), Hosts: []Host{h}, Command: "nmap -sV 10.0.0.1"}
	out := ReportText(s)
	for _, want := range []string{"10.0.0.1  pve-01.lan  « pve-01 »  (up)", "22/tcp", "OpenSSH 9.2p1", "ssl/http",
		"CVE-2024-6387 8.1 high — regreSSHion", "CVE-2023-1 5.0 medium — a b", "ssh2-enum-algos:", "curve25519",
		"smb-os-discovery:", "$ nmap -sV 10.0.0.1"} {
		if !strings.Contains(out, want) {
			t.Errorf("manca %q in\n%s", want, out)
		}
	}
	// il CVE più grave prima
	if strings.Index(out, "CVE-2024-6387") > strings.Index(out, "CVE-2023-1") {
		t.Error("ordine dei CVE")
	}
	p := PortText(h, h.Ports[0])
	if !strings.HasPrefix(p, "10.0.0.1  22/tcp") || strings.Contains(p, "443") || !strings.Contains(p, "curve25519") {
		t.Errorf("porta:\n%s", p)
	}
	if strings.HasSuffix(HostText(h), "\n") {
		t.Error("a capo finale")
	}
}
