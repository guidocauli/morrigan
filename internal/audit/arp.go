// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Scoperta della LAN: arp-scan con i privilegi (pkexec); senza, nmap -sn
// fa rispondere i vicini e i MAC si leggono dalla tabella ARP del kernel.

package audit

import (
	"bufio"
	"context"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Network è una rete IPv4 di un'interfaccia di questa macchina.
type Network struct {
	Interface string `json:"interface"`
	CIDR      string `json:"cidr"`    // rete (192.168.1.0/24)
	Address   string `json:"address"` // indirizzo della macchina
	Hosts     int    `json:"hosts"`   // indirizzi nella rete
}

// Networks elenca le reti IPv4 delle interfacce attive (non loopback).
func Networks() []Network {
	var out []Network
	ifs, _ := net.Interfaces()
	for _, it := range ifs {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			uni, bit := ipn.Mask.Size()
			if bit != 32 || uni >= 31 {
				continue
			}
			rete := &net.IPNet{IP: ipn.IP.Mask(ipn.Mask), Mask: ipn.Mask}
			out = append(out, Network{Interface: it.Name, CIDR: rete.String(), Address: ipn.IP.String(), Hosts: (1 << (32 - uni)) - 2})
		}
	}
	return out
}

// networkFor trova l'interfaccia per una rete scritta come CIDR o nome di interfaccia.
func networkFor(target string) (Network, bool) {
	for _, n := range Networks() {
		if n.Interface == target || n.CIDR == target {
			return n, true
		}
	}
	return Network{}, false
}

// MaxFallbackHosts: senza privilegi la scansione passa per nmap -sn, troppo
// lenta oltre una /22.
const MaxFallbackHosts = 1022

// --- produttori (OUI) ------------------------------------------------------

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

// i file OUI di arp-scan e di nmap: prefisso esadecimale (2-12 cifre) e produttore
func loadOUI() {
	ouiMap = map[string]string{}
	for _, f := range []string{"/usr/share/nmap/nmap-mac-prefixes", "/usr/share/arp-scan/ieee-oui.txt", "/usr/local/share/arp-scan/ieee-oui.txt"} {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			l := sc.Text()
			if l == "" || l[0] == '#' {
				continue
			}
			i := strings.IndexAny(l, " \t")
			if i < 2 {
				continue
			}
			ouiMap[strings.ToLower(l[:i])] = strings.TrimSpace(l[i+1:])
		}
		fh.Close()
	}
}

// Vendor: il produttore di un MAC (il prefisso più lungo che si conosce).
func Vendor(mac string) string {
	ouiOnce.Do(loadOUI)
	h := strings.ToLower(strings.NewReplacer(":", "", "-", "").Replace(mac))
	for n := len(h); n >= 6; n-- {
		if v, ok := ouiMap[h[:n]]; ok {
			return v
		}
	}
	return ""
}

// randomMAC: bit "amministrato localmente" del primo ottetto
func randomMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&0x02 != 0
}

// --- scan ------------------------------------------------------------------

// ParseArpScan legge l'uscita di arp-scan --plain: IP, MAC, produttore.
func ParseArpScan(out string) []Device {
	visti := map[string]bool{}
	var l []Device
	for _, r := range strings.Split(out, "\n") {
		c := strings.Split(r, "\t")
		if len(c) < 2 || net.ParseIP(c[0]) == nil {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(c[1]))
		if visti[c[0]+mac] {
			continue
		}
		visti[c[0]+mac] = true
		d := Device{IP: c[0], MAC: mac}
		if len(c) > 2 {
			d.Vendor = strings.TrimSpace(c[2])
			// "(DUP: 2)" e "(Unknown)" non sono produttori
			if strings.HasPrefix(d.Vendor, "(") {
				d.Vendor = ""
			}
		}
		l = append(l, d)
	}
	return l
}

// ParseProcArp legge /proc/net/arp: le voci complete di un'interfaccia dentro la rete.
func ParseProcArp(out, iface string, rete *net.IPNet) []Device {
	var l []Device
	for i, r := range strings.Split(out, "\n") {
		c := strings.Fields(r)
		if i == 0 || len(c) < 6 || c[5] != iface || c[2] != "0x2" {
			continue
		}
		ip := net.ParseIP(c[0])
		mac := strings.ToLower(c[3])
		if ip == nil || mac == "00:00:00:00:00:00" || (rete != nil && !rete.Contains(ip)) {
			continue
		}
		l = append(l, Device{IP: c[0], MAC: mac})
	}
	return l
}

// scanARP scopre i dispositivi della rete (nome di interfaccia o CIDR).
func scanARP(ctx context.Context, target string, priv bool, s *Scan) ([]Device, error) {
	n, ok := networkFor(target)
	if !ok {
		return nil, i18n.Errorf("network %s not found on this machine", target)
	}
	// la rete come bersaglio (eth0 e 192.168.1.0/24 sono la stessa serie)
	s.Target = n.CIDR
	_, rete, _ := net.ParseCIDR(n.CIDR)
	var devs []Device
	if _, err := Find("arp-scan"); err == nil && priv {
		args := []string{"--plain", "--ignoredups", "--retry=2", "--interface=" + n.Interface, n.CIDR}
		if s.MaxRate > 0 {
			// arp-scan misura in bit al secondo: un pacchetto ARP ~ 512 bit
			args = append([]string{"--bandwidth=" + strconv.Itoa(s.MaxRate*512)}, args...)
		}
		s.Command = "arp-scan " + strings.Join(args, " ")
		out, err := execTool(ctx, true, nil, "arp-scan", args...)
		if err != nil {
			return nil, err
		}
		devs = ParseArpScan(string(out))
	} else {
		// senza arp-scan (o senza privilegi): nmap -sn riempie la tabella
		// ARP del sistema, che poi si legge
		if !priv && n.Hosts > MaxFallbackHosts {
			return nil, i18n.Errorf("network %s too large without privileges (at most %d addresses)", n.CIDR, MaxFallbackHosts)
		}
		cmd := ""
		if _, err := Find("nmap"); err == nil {
			args := Ritmo([]string{"-sn", "-n", "-T4", "--max-retries", "1"}, s.Timing, s.MaxRate)
			args = append(args, n.CIDR)
			cmd = "nmap " + strings.Join(args, " ") + "; "
			if _, err := execTool(ctx, priv, nil, "nmap", args...); err != nil {
				return nil, err
			}
		} else if priv {
			return nil, i18n.Errorf("%s not installed", "arp-scan / nmap")
		}
		l, tab, err := tabellaARP(ctx, n.Interface, rete)
		s.Command = cmd + tab
		if err != nil {
			return nil, err
		}
		devs = l
	}
	for i := range devs {
		if devs[i].Vendor == "" {
			devs[i].Vendor = Vendor(devs[i].MAC)
		}
		devs[i].Random = randomMAC(devs[i].MAC)
	}
	sort.Slice(devs, func(i, j int) bool { return ipLess(devs[i].IP, devs[j].IP) })
	return devs, nil
}

// ordine numerico degli indirizzi IPv4 (gli altri in fondo, in ordine di testo)
func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		if (x == nil) != (y == nil) {
			return x != nil
		}
		return a < b
	}
	for i := 0; i < 4; i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}
