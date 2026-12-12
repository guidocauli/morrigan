// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package audit

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTargets(t *testing.T) {
	l, err := SplitTargets("10.0.0.1, pve-01  192.168.1.0/24 10.0.0.1-20")
	if err != nil || len(l) != 4 {
		t.Fatalf("%v %v", l, err)
	}
	for _, x := range []string{"-oN /tmp/x", "--script=x", "a;b", "$(id)", "a b c\n-iL"} {
		if _, err := SplitTargets(x); err == nil {
			t.Errorf("%q accettato", x)
		}
	}
	if _, err := NmapArgs("quick", "22;rm", false, nil); err == nil {
		t.Error("porte non valide accettate")
	}
	a, _ := NmapArgs("quick", "", false, []string{"10.0.0.5"})
	if !has(a, "-sT") || !has(a, "-Pn") || !has(a, "--top-ports") {
		t.Errorf("rapido senza privilegi su un host: %v", a)
	}
	a, _ = NmapArgs("full", "22,80", true, []string{"10.0.0.0/24"})
	if !has(a, "-sS") || has(a, "-Pn") || !has(a, "-O") || !has(a, "-p") || has(a, "--top-ports") {
		t.Errorf("completo con privilegi su una rete: %v", a)
	}
	a, _ = NmapArgs("quick", "", false, []string{"10.0.0.1-20"})
	if has(a, "-Pn") {
		t.Errorf("un intervallo non è un host solo: %v", a)
	}
	a, _ = NmapArgs("quick", "", false, []string{"pve-01"})
	if !has(a, "-Pn") {
		t.Errorf("un nome con il trattino è un host solo: %v", a)
	}
	if a, err := NmapArgs("quick", "", false, []string{"fe80::1", "2001:db8::/64"}); err != nil || !has(a, "-6") {
		t.Errorf("IPv6: %v %v", a, err)
	}
	if _, err := NmapArgs("quick", "", false, []string{"10.0.0.1", "fe80::1"}); err == nil {
		t.Error("IPv4 e IPv6 mescolati accettati")
	}
	if _, err := NmapArgs("aggressive", "", false, nil); err == nil {
		t.Error("profilo sconosciuto accettato")
	}
}

func has(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

const nmapXML = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -oX - 10.0.0.0/24">
<taskprogress task="Connect Scan" time="1" percent="45.00" remaining="10" etc="2"/>
<host><status state="up" reason="syn-ack"/>
<address addr="10.0.0.5" addrtype="ipv4"/><address addr="BC:24:11:AA:BB:CC" addrtype="mac" vendor="Proxmox Server Solutions"/>
<hostnames><hostname name="pve-01.lan" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="8006"><state state="open"/><service name="https" product="pve-api-daemon" tunnel="ssl"/>
<script id="ssl-cert" output="Subject: commonName=pve-01"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1" extrainfo="protocol 2.0"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port></ports>
<os><osmatch name="Linux 5.0 - 6.2" accuracy="98"/></os></host>
<host><status state="down"/><address addr="10.0.0.9" addrtype="ipv4"/></host>
</nmaprun>`

func TestNmapXML(t *testing.T) {
	h, err := ParseNmapXML([]byte(nmapXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 || h[0].Address != "10.0.0.5" || h[0].MAC != "bc:24:11:aa:bb:cc" || h[0].Hostname != "pve-01.lan" || h[0].OS == "" {
		t.Fatalf("%+v", h)
	}
	p := h[0].Ports
	if len(p) != 3 || p[0].Port != 22 || p[0].Version != "9.2p1 (protocol 2.0)" || p[2].Service != "https" || p[2].Scripts["ssl-cert"] == "" {
		t.Fatalf("porte: %+v", p)
	}
	if h[1].Status != "down" {
		t.Errorf("host spento: %+v", h[1])
	}
	if m := reAvanz.FindStringSubmatch(`<taskprogress task="Connect Scan" time="1" percent="45.00" remaining="10"/>`); m == nil || m[2] != "45.00" {
		t.Errorf("avanzamento: %v", m)
	}
}

func TestArp(t *testing.T) {
	d := ParseArpScan("192.168.1.1\taa:bb:cc:dd:ee:ff\tAVM GmbH\n192.168.1.1\taa:bb:cc:dd:ee:ff\tAVM GmbH (DUP: 2)\n192.168.1.7\t12:34:56:78:9a:bc\t(Unknown: locally administered)\nrumore\n")
	if len(d) != 2 || d[0].Vendor != "AVM GmbH" || d[1].Vendor != "" {
		t.Fatalf("%+v", d)
	}
	if !randomMAC("12:34:56:78:9a:bc") || randomMAC("bc:24:11:00:00:01") {
		t.Error("MAC locali")
	}
	_, rete, _ := net.ParseCIDR("192.168.1.0/24")
	proc := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.0.1         0x1         0x2         11:22:33:44:55:66     *        eth0
192.168.1.9      0x1         0x2         22:22:33:44:55:66     *        wlan0`
	l := ParseProcArp(proc, "eth0", rete)
	if len(l) != 1 || l[0].IP != "192.168.1.1" {
		t.Fatalf("/proc/net/arp: %+v", l)
	}
	if !ipLess("10.0.0.9", "10.0.0.10") || ipLess("10.0.1.1", "10.0.0.200") {
		t.Error("ordine degli IP")
	}
}

func TestLocale(t *testing.T) {
	ss := `tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))
tcp   LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*
tcp   LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*
udp   UNCONN 0 0 192.168.1.10:5353 0.0.0.0:*
tcp   ESTAB  0 0 10.0.0.1:22 10.0.0.2:5555`
	l := ParseSS(ss)
	if len(l) != 5 {
		t.Fatalf("%+v", l)
	}
	if l[0].Port != 22 || l[0].Exposure != "all" || l[0].Process != "sshd" {
		t.Errorf("sshd: %+v", l[0])
	}
	esp := map[int]string{}
	for _, s := range l {
		esp[s.Port] = s.Exposure
	}
	if esp[631] != "local" || esp[53] != "local" || esp[5353] != "address" {
		t.Errorf("esposizione: %v", esp)
	}
	// /proc/net/tcp: 0.0.0.0:22 in ascolto, 127.0.0.1:631 in ascolto, una connessione
	tcp := `  sl  local_address rem_address   st
   0: 00000000:0016 00000000:0000 0A 00000000:00000000
   1: 0100007F:0277 00000000:0000 0A 00000000:00000000
   2: 0100007F:0016 0200007F:D431 01 00000000:00000000`
	l = ParseSS(ParseProcNet(tcp, "tcp"))
	if len(l) != 2 || l[0].Port != 22 || l[0].Exposure != "all" || l[1].Port != 631 || l[1].Exposure != "local" {
		t.Fatalf("/proc/net/tcp: %+v", l)
	}
	tcp6 := `  sl  local_address                         rem_address                           st
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A`
	l = ParseSS(ParseProcNet(tcp6, "tcp"))
	if len(l) != 1 || l[0].Address != "::" || l[0].Exposure != "all" {
		t.Fatalf("/proc/net/tcp6: %+v", l)
	}

	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "sshd_config.d"), 0o755)
	os.WriteFile(filepath.Join(d, "sshd_config.d", "10-x.conf"), []byte("PasswordAuthentication no\n"), 0o644)
	os.WriteFile(filepath.Join(d, "sshd_config"), []byte("# commento\nInclude "+d+"/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin=yes\nMatch User x\nX11Forwarding yes\n"), 0o644)
	m := SSHDConfig(filepath.Join(d, "sshd_config"))
	if m["passwordauthentication"] != "no" || m["permitrootlogin"] != "yes" || m["x11forwarding"] != "" {
		t.Errorf("sshd_config: %v", m)
	}
	if m := ParseSSHDT("permitrootlogin prohibit-password\npasswordauthentication no\n"); m["permitrootlogin"] != "prohibit-password" {
		t.Errorf("sshd -T: %v", m)
	}
	f := Finding{Check: "exposed", Args: []string{"tcp", "0.0.0.0:22"}}
	if s := FindingText(f); !strings.Contains(s, "0.0.0.0:22") || strings.Contains(s, "%!") {
		t.Errorf("testo: %q", s)
	}
}

func TestStoricoEConfronto(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("MORRIGAN_DATA", "")
	t0 := time.Now().Add(-time.Hour)
	a := &Scan{Kind: KindARP, Target: "192.168.1.0/24", Started: t0, Finished: t0.Add(time.Second),
		Devices: []Device{{IP: "192.168.1.1", MAC: "aa:aa:aa:aa:aa:01"}, {IP: "192.168.1.2", MAC: "aa:aa:aa:aa:aa:02"}}}
	if err := Save(a); err != nil {
		t.Fatal(err)
	}
	b := &Scan{Kind: KindARP, Target: "192.168.1.0/24", Started: t0.Add(time.Minute), Finished: t0.Add(2 * time.Minute),
		Devices: []Device{{IP: "192.168.1.1", MAC: "aa:aa:aa:aa:aa:01"}, {IP: "192.168.1.9", MAC: "aa:aa:aa:aa:aa:02"}, {IP: "192.168.1.3", MAC: "aa:aa:aa:aa:aa:03"}}}
	if err := Save(b); err != nil {
		t.Fatal(err)
	}
	c := b.Changes
	if c == nil || c.Previous != a.ID || len(c.NewDevices) != 1 || len(c.MovedIP) != 1 || len(c.GoneDevices) != 0 {
		t.Fatalf("arp: %+v", c)
	}
	// porte: una aperta in più, una chiusa, un host spento non chiude niente
	p1 := &Scan{Kind: KindPorts, Target: "10.0.0.0/24", Profile: "quick", Started: t0, Finished: t0,
		Hosts: []Host{{Address: "10.0.0.1", Status: "up", Ports: []Port{{Proto: "tcp", Port: 22, State: "open", Service: "ssh"}, {Proto: "tcp", Port: 80, State: "open", Service: "http"}}},
			{Address: "10.0.0.2", Status: "up", Ports: []Port{{Proto: "tcp", Port: 22, State: "open"}}}}}
	p2 := &Scan{Kind: KindPorts, Target: "10.0.0.0/24", Profile: "quick", Started: t0.Add(time.Minute), Finished: t0.Add(time.Minute),
		Hosts: []Host{{Address: "10.0.0.1", Status: "up", Ports: []Port{{Proto: "tcp", Port: 22, State: "open"}, {Proto: "tcp", Port: 80, State: "closed", Service: "http-alt"}, {Proto: "tcp", Port: 3306, State: "open", Service: "mysql"}}}}}
	Save(p1)
	Save(p2)
	c = p2.Changes
	if c == nil || len(c.OpenedPorts) != 1 || c.OpenedPorts[0].Port != 3306 || len(c.ClosedPorts) != 1 || c.ClosedPorts[0].Service != "http" || len(c.GoneHosts) != 1 {
		t.Fatalf("porte: %+v", c)
	}
	// profilo diverso: un'altra serie, nessun confronto
	p3 := &Scan{Kind: KindPorts, Target: "10.0.0.0/24", Profile: "full", Started: t0.Add(2 * time.Minute), Finished: t0.Add(2 * time.Minute)}
	Save(p3)
	if p3.Changes != nil {
		t.Errorf("serie diverse confrontate: %+v", p3.Changes)
	}
	// locale
	l1 := &Scan{Kind: KindLocal, Target: "m", Started: t0, Finished: t0, Suid: []string{"/usr/bin/su"},
		Findings: []Finding{{Check: "ssh_password", Severity: Warning}, {Check: "firewall_active", Severity: OK}}}
	l2 := &Scan{Kind: KindLocal, Target: "m", Started: t0.Add(time.Minute), Finished: t0.Add(time.Minute), Suid: []string{"/usr/bin/su", "/tmp/x"},
		Findings: []Finding{{Check: "uid0", Severity: Critical, Subject: "toor", Args: []string{"toor"}}}}
	Save(l1)
	Save(l2)
	c = l2.Changes
	if c == nil || len(c.NewFindings) != 2 || len(c.Resolved) != 1 || c.Resolved[0].Check != "ssh_password" {
		t.Fatalf("locale: %+v", c)
	}
	h, _ := History()
	if len(h) != 7 || h[0].ID != l2.ID && h[0].Started.Before(h[len(h)-1].Started) {
		t.Errorf("storico: %d", len(h))
	}
	if _, err := Load("../../etc/passwd"); err == nil {
		t.Error("identificativo non valido accettato")
	}
	if err := Delete(a.ID); err != nil {
		t.Error(err)
	}
	r, err := ReportHTML(p2)
	if err != nil || !strings.Contains(string(r), "3306") {
		t.Errorf("report: %v", err)
	}
	if r, err := ReportHTML(l2); err != nil || !strings.Contains(string(r), "toor") {
		t.Errorf("report locale: %v", err)
	}
}

func TestProgrammati(t *testing.T) {
	d := t.TempDir()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("MORRIGAN_DATA", "")
	if _, err := SetSchedule(d, Schedule{Kind: KindPorts, Target: "-oN x", Every: 60}); err == nil {
		t.Error("bersaglio non valido accettato")
	}
	if _, err := SetSchedule(d, Schedule{Kind: KindLocal, Every: 7}); err == nil {
		t.Error("intervallo non valido accettato")
	}
	s, err := SetSchedule(d, Schedule{Kind: KindLocal, Every: 60, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Due(time.Now()) {
		t.Error("mai eseguito: è da fare")
	}
	s.Last = time.Now()
	if s.Due(time.Now().Add(30*time.Minute)) || !s.Due(time.Now().Add(61*time.Minute)) {
		t.Error("scadenza")
	}
	s.Enabled = false
	if _, err := SetSchedule(d, s); err != nil {
		t.Fatal(err)
	}
	if l := Schedules(d); len(l) != 1 || l[0].Enabled {
		t.Errorf("%+v", l)
	}
	// disattivato: run-scheduled non fa niente
	if n, err := RunScheduled(context.Background(), d, ""); err != nil || n != 0 {
		t.Errorf("giro: %d %v", n, err)
	}
	if err := DeleteSchedule(d, s.ID); err != nil || len(Schedules(d)) != 0 {
		t.Error("eliminazione")
	}
	if err := SetKnown(d, "AA:BB:CC:DD:EE:FF", "Router", false); err != nil || Known(d)["aa:bb:cc:dd:ee:ff"] != "Router" {
		t.Error("noti")
	}
	if err := SetKnown(d, "x", "y", false); err == nil {
		t.Error("MAC non valido accettato")
	}
}
