// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package audit

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestParseArpTable(t *testing.T) {
	_, rete, _ := net.ParseCIDR("192.168.1.0/24")
	mac := `? (192.168.1.1) at 0:1b:2c:d:e:f on en0 ifscope [ethernet]
? (192.168.1.20) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (10.0.0.1) at aa:bb:cc:dd:ee:ff on en1 [ethernet]`
	l := ParseArpTable(mac, rete)
	if len(l) != 1 || l[0].IP != "192.168.1.1" || l[0].MAC != "00:1b:2c:0d:0e:0f" {
		t.Fatalf("macOS: %+v", l)
	}
	win := `
Interfaccia: 192.168.1.10 --- 0x5
  Indirizzo Internet    Indirizzo fisico      Tipo
  192.168.1.1           00-1b-2c-0d-0e-0f     dinamico
  192.168.1.30          a4-5e-60-11-22-33     dinamico
  192.168.1.255         ff-ff-ff-ff-ff-ff     statico
  224.0.0.22            01-00-5e-00-00-16     statico`
	l = ParseArpTable(win, rete)
	if len(l) != 2 || l[1].MAC != "a4:5e:60:11:22:33" {
		t.Fatalf("Windows: %+v", l)
	}
	obsd := `Host                                 Ethernet Address   Netif Expire    Flags
192.168.1.1                          00:1b:2c:0d:0e:0f    em0 19m59s`
	if l = ParseArpTable(obsd, rete); len(l) != 1 {
		t.Fatalf("OpenBSD: %+v", l)
	}
}

func TestParseSocketSistemi(t *testing.T) {
	// FreeBSD
	fb := `USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd       812   4   tcp6   *:22                  *:*
root     sshd       812   5   tcp4   *:22                  *:*
root     sendmail   700   3   tcp4   127.0.0.1:25          *:*
root     syslogd    500   6   udp4   *:514                 *:*
?        ?          ?     ?   tcp4   *:111                 *:*`
	s := ParseSS(ParseSockstat(fb))
	// *:22 su IPv4 e IPv6 è un socket solo, come in ss
	if len(s) != 4 {
		t.Fatalf("FreeBSD: %+v", s)
	}
	trova := func(l []Socket, proto string, porta int, addr string) Socket {
		for _, k := range l {
			if k.Proto == proto && k.Port == porta && k.Address == addr {
				return k
			}
		}
		t.Fatalf("manca %s/%d %s in %+v", proto, porta, addr, l)
		return Socket{}
	}
	if k := trova(s, "tcp", 25, "127.0.0.1"); k.Exposure != "local" || k.Process != "sendmail" || k.PID != 700 {
		t.Fatalf("FreeBSD sendmail: %+v", k)
	}
	if k := trova(s, "udp", 514, "*"); k.Exposure != "all" {
		t.Fatalf("FreeBSD syslogd: %+v", k)
	}

	// macOS: netstat + lsof
	ns := `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.22                   *.*                    LISTEN
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp4       0      0  192.168.1.10.52344     17.57.146.1.443        ESTABLISHED
udp4       0      0  *.5353                 *.*
udp4       0      0  192.168.1.10.60000     8.8.8.8.53`
	lsof := `COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
launchd     1 root   10u  IPv4 0x1    0t0  TCP *:22 (LISTEN)
mDNSRespo 300 _mdns   8u  IPv4 0x2    0t0  UDP *:5353`
	s = ParseSS(ParseNetstatBSD(ns, ParseLsof(lsof)))
	if len(s) != 3 {
		t.Fatalf("macOS: %+v", s)
	}
	if k := trova(s, "tcp", 22, "*"); k.Process != "launchd" || k.Exposure != "all" {
		t.Fatalf("macOS ssh: %+v", k)
	}
	if k := trova(s, "tcp", 631, "::1"); k.Exposure != "local" {
		t.Fatalf("macOS cups: %+v", k)
	}

	// Windows
	nw := `
Connessioni attive

  Proto  Indirizzo locale       Indirizzo esterno      Stato           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1012
  TCP    127.0.0.1:5939         0.0.0.0:0              LISTENING       4400
  TCP    192.168.1.10:50000     52.1.1.1:443           ESTABLISHED     900
  TCP    [::]:445               [::]:0                 LISTENING       4
  UDP    0.0.0.0:500            *:*                                    3200
  UDP    [fe80::1%5]:1900       *:*                                    2800`
	tl := `"System","4","Services","0","144 K"
"svchost.exe","1012","Services","0","10.000 K"
"TeamViewer_Service.exe","4400","Services","0","20.000 K"`
	s = ParseSS(ParseNetstatWindows(nw, ParseTasklist(tl)))
	if len(s) != 5 {
		t.Fatalf("Windows: %+v", s)
	}
	if k := trova(s, "tcp", 135, "0.0.0.0"); k.Process != "svchost.exe" || k.PID != 1012 || k.Exposure != "all" {
		t.Fatalf("Windows rpc: %+v", k)
	}
	if k := trova(s, "tcp", 5939, "127.0.0.1"); k.Exposure != "local" {
		t.Fatalf("Windows teamviewer: %+v", k)
	}
	trova(s, "udp", 1900, "fe80::1")
}

func TestNormMAC(t *testing.T) {
	for in, out := range map[string]string{"0:1B:2c:d:e:F": "00:1b:2c:0d:0e:0f", "AA-BB-CC-DD-EE-FF": "aa:bb:cc:dd:ee:ff"} {
		if g := NormMAC(in); g != out {
			t.Errorf("%s → %s, atteso %s", in, g, out)
		}
	}
}

func TestControlliAltriSistemi(t *testing.T) {
	var got []string
	add := func(check, sev, subject string, args ...string) { got = append(got, check+":"+sev) }
	val := map[string]string{
		"security.bsd.see_other_uids": "1", "security.bsd.unprivileged_proc_debug": "0",
		"net.inet.tcp.blackhole": "2", "net.inet.udp.blackhole": "0", "kern.securelevel": "-1",
		"net.inet.ip.forwarding": "1",
	}
	valutaSysctl(sysctlPerSistema["freebsd"], func(k string) (string, bool) { v, ok := val[k]; return v, ok }, add)
	atteso := "sec_see_other_uids:info sec_blackhole:info sec_securelevel:info ip_forward:info"
	if strings.Join(got, " ") != atteso {
		t.Fatalf("FreeBSD: %v", got)
	}
	got = nil
	valutaMac("sip", "System Integrity Protection status: disabled.", add)
	valutaMac("gatekeeper", "assessments enabled", add)
	valutaMac("filevault", "FileVault is Off.", add)
	if strings.Join(got, " ") != "mac_sip_off:critical mac_filevault_off:warning" {
		t.Fatalf("macOS: %v", got)
	}
	if n := ContaRegole("ipfw", "00100 allow ip from any to any via lo0\n65535 deny ip from any to any\n"); n != 1 {
		t.Fatalf("ipfw: %d", n)
	}
	if n := ContaRegole("pf", "block return all\npass out all\n"); n != 2 {
		t.Fatalf("pf: %d", n)
	}
}

func TestControlliWindows(t *testing.T) {
	js := `{"users":[{"name":"Administrator","enabled":true,"password_required":true,"sid":"S-1-5-21-1-2-3-500"},
	{"name":"Guest","enabled":false,"password_required":false,"sid":"S-1-5-21-1-2-3-501"},
	{"name":"mario","enabled":true,"password_required":false,"sid":"S-1-5-21-1-2-3-1001"}],
	"admins":["PC\\Administrator","PC\\mario"],"uac":1,"rdp":1,"nla":0,"smb1":-1,"defender":0,"fw_rules":42}`
	var s SicurezzaWindows
	if err := json.Unmarshal([]byte(js), &s); err != nil {
		t.Fatal(err)
	}
	var got []string
	ValutaWindows(s, func(check, sev, subject string, args ...string) { got = append(got, check+":"+sev) })
	atteso := "win_admin:warning win_nopassword:critical win_admins:info win_rdp_nla:warning win_defender_off:warning win_fw_rules:info"
	if strings.Join(got, " ") != atteso {
		t.Fatalf("Windows: %v", got)
	}
}
