// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Le parti dell'audit che cambiano da un sistema all'altro: la tabella ARP,
// i socket in ascolto, il firewall, la configurazione di sshd, le notifiche
// e i file che appartengono al sistema o a un pacchetto.
//
//	           ARP          socket                firewall
//	Linux      /proc        ss, /proc/net         firewalld, ufw, nftables, iptables
//	FreeBSD    arp -an      sockstat              pf, ipfw (rc.conf)
//	OpenBSD    arp -an      netstat (fstat)       pf
//	macOS      arp -an      netstat + lsof        firewall delle applicazioni, pf
//	Windows    arp -a       netstat -ano          Windows Defender Firewall

package audit

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// comando: un programma esterno con il contesto (e senza console su Windows).
func comando(ctx context.Context, nome string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, nome, args...)
	nascondiFinestra(c)
	return c
}

// --- tabella ARP -------------------------------------------------------------

// tabellaARP: le voci complete della tabella ARP del sistema dentro la rete
// (iface serve solo su Linux, dove /proc/net/arp la riporta).
func tabellaARP(ctx context.Context, iface string, rete *net.IPNet) ([]Device, string, error) {
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			return nil, "/proc/net/arp", err
		}
		return ParseProcArp(string(b), iface, rete), "/proc/net/arp", nil
	}
	args := []string{"-an"}
	if runtime.GOOS == "windows" {
		args = []string{"-a"}
	}
	out, err := comando(ctx, "arp", args...).Output()
	if err != nil {
		return nil, "arp " + strings.Join(args, " "), err
	}
	return ParseArpTable(string(out), rete), "arp " + strings.Join(args, " "), nil
}

var (
	reIPv4       = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reMACTabella = regexp.MustCompile(`(?i)\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b`)
)

// ParseArpTable legge "arp -an" (BSD, macOS) e "arp -a" (Windows): in ogni
// riga il primo indirizzo IPv4 e il primo MAC. Le voci incomplete, di
// broadcast e multicast si scartano.
func ParseArpTable(out string, rete *net.IPNet) []Device {
	var l []Device
	visti := map[string]bool{}
	for _, r := range strings.Split(out, "\n") {
		ip := reIPv4.FindString(r)
		m := reMACTabella.FindString(r)
		if ip == "" || m == "" {
			continue
		}
		// la riga d'intestazione di Windows ("Interfaccia: 192.168.1.10 --- 0x5") non ha MAC
		mac := NormMAC(m)
		if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" || strings.HasPrefix(mac, "01:00:5e") || strings.HasPrefix(mac, "33:33") {
			continue
		}
		if p := net.ParseIP(ip); p == nil || (rete != nil && !rete.Contains(p)) {
			continue
		}
		if visti[ip] {
			continue
		}
		visti[ip] = true
		l = append(l, Device{IP: ip, MAC: mac})
	}
	return l
}

// NormMAC: minuscolo, due cifre per ottetto, separatore ":" (macOS scrive
// "0:1b:2c:…", Windows "00-1b-2c-…").
func NormMAC(m string) string {
	parti := strings.FieldsFunc(strings.ToLower(m), func(r rune) bool { return r == ':' || r == '-' })
	for i, p := range parti {
		if len(p) == 1 {
			parti[i] = "0" + p
		}
	}
	return strings.Join(parti, ":")
}

// --- socket in ascolto -------------------------------------------------------

// socketSistema: i socket in ascolto nella forma di "ss -H -tuln[p]" (per
// ParseSS) sui sistemi diversi da Linux, e il comando usato. Con priv il
// programma che li elenca gira con i privilegi e vede i processi di tutti.
func socketSistema(ctx context.Context, priv bool) (string, string, error) {
	switch runtime.GOOS {
	case "windows":
		return socketWindows(ctx)
	case "freebsd":
		if _, err := Find("sockstat"); err == nil {
			out, err := uscita(ctx, priv, "sockstat", "-46l")
			if err != nil {
				return "", "sockstat -46l", err
			}
			return ParseSockstat(string(out)), "sockstat -46l", nil
		}
	}
	// macOS, OpenBSD (e FreeBSD senza sockstat): netstat per l'elenco
	out, err := comando(ctx, "netstat", "-an").Output()
	if err != nil {
		return "", "netstat -an", err
	}
	nomi := map[string]processo{}
	cmd := "netstat -an"
	if runtime.GOOS == "darwin" {
		if _, err := Find("lsof"); err == nil {
			cmd += "; lsof -nP -iTCP -sTCP:LISTEN -iUDP"
			if b, err := uscita(ctx, priv, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP"); err == nil {
				nomi = ParseLsof(string(b))
			} else if err == ErrDenied || err == ErrCancelled {
				return "", cmd, err
			}
		}
	}
	return ParseNetstatBSD(string(out), nomi), cmd, nil
}

// uscita: un programma, con i privilegi se richiesti (con la guardia).
func uscita(ctx context.Context, priv bool, prog string, args ...string) ([]byte, error) {
	if priv {
		return execTool(ctx, true, nil, prog, args...)
	}
	p, err := Find(prog)
	if err != nil {
		return nil, err
	}
	return comando(ctx, p, args...).Output()
}

type processo struct {
	nome string
	pid  int
}

// rigaSS: un socket nella forma di "ss -H -tulnp".
func rigaSS(proto, locale string, p processo) string {
	stato := "UNCONN"
	if proto == "tcp" {
		stato = "LISTEN"
	}
	r := fmt.Sprintf("%s %s 0 0 %s *:*", proto, stato, locale)
	if p.nome != "" {
		r += fmt.Sprintf(` users:(("%s",pid=%d,fd=0))`, p.nome, p.pid)
	}
	return r + "\n"
}

// indirizzo e porta scritti alla maniera di ss ("[::1]:25", "*:22")
func localeSS(addr string, porta int) string {
	if strings.Contains(addr, ":") {
		addr = "[" + addr + "]"
	}
	return addr + ":" + strconv.Itoa(porta)
}

// ParseSockstat legge "sockstat -46l" di FreeBSD:
// USER COMMAND PID FD PROTO LOCAL FOREIGN.
func ParseSockstat(out string) string {
	var b strings.Builder
	for _, r := range strings.Split(out, "\n") {
		c := strings.Fields(r)
		if len(c) < 7 || c[0] == "USER" {
			continue
		}
		proto := strings.TrimRight(c[4], "46")
		if proto != "tcp" && proto != "udp" {
			continue
		}
		i := strings.LastIndex(c[5], ":")
		if i < 0 {
			continue
		}
		porta, err := strconv.Atoi(c[5][i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(c[5][:i], "[]")
		pid, _ := strconv.Atoi(c[2])
		nome := c[1]
		if nome == "?" {
			nome, pid = "", 0
		}
		b.WriteString(rigaSS(proto, localeSS(addr, porta), processo{nome, pid}))
	}
	return b.String()
}

// ParseNetstatBSD legge "netstat -an" di macOS e OpenBSD: i socket TCP in
// LISTEN e quelli UDP non connessi; l'indirizzo ha la porta dopo l'ultimo
// punto ("*.22", "127.0.0.1.631", "::1.25", "fe80::1%lo0.123").
func ParseNetstatBSD(out string, nomi map[string]processo) string {
	var b strings.Builder
	for _, r := range strings.Split(out, "\n") {
		c := strings.Fields(r)
		if len(c) < 5 {
			continue
		}
		proto := strings.TrimRight(c[0], "46")
		if proto != "tcp" && proto != "udp" {
			continue
		}
		if proto == "tcp" && (len(c) < 6 || c[5] != "LISTEN") {
			continue
		}
		if proto == "udp" && c[4] != "*.*" {
			continue
		}
		loc := c[3]
		i := strings.LastIndex(loc, ".")
		if i < 0 {
			continue
		}
		porta, err := strconv.Atoi(loc[i+1:])
		if err != nil {
			continue
		}
		addr := loc[:i]
		iface := ""
		if j := strings.IndexByte(addr, '%'); j >= 0 {
			iface = addr[j+1:]
			addr = addr[:j]
		}
		if strings.HasPrefix(iface, "lo") {
			addr = "127.0.0.1"
		}
		b.WriteString(rigaSS(proto, localeSS(addr, porta), nomi[proto+"/"+strconv.Itoa(porta)]))
	}
	return b.String()
}

// ParseLsof legge "lsof -nP -iTCP -sTCP:LISTEN -iUDP" di macOS: il processo
// di ogni porta, per protocollo ("tcp/22").
func ParseLsof(out string) map[string]processo {
	m := map[string]processo{}
	for _, r := range strings.Split(out, "\n") {
		c := strings.Fields(r)
		if len(c) < 9 || c[0] == "COMMAND" {
			continue
		}
		proto := strings.ToLower(c[7])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		nome := c[8]
		if strings.Contains(nome, "->") {
			continue
		}
		i := strings.LastIndex(nome, ":")
		if i < 0 {
			continue
		}
		porta, err := strconv.Atoi(nome[i+1:])
		if err != nil {
			continue
		}
		pid, _ := strconv.Atoi(c[1])
		// lsof scrive i nomi con gli spazi come \x20
		k := proto + "/" + strconv.Itoa(porta)
		if _, gia := m[k]; !gia {
			m[k] = processo{strings.ReplaceAll(c[0], `\x20`, " "), pid}
		}
	}
	return m
}

// socketWindows: "netstat -ano" e i nomi dei processi da "tasklist".
func socketWindows(ctx context.Context) (string, string, error) {
	out, err := comando(ctx, "netstat", "-ano").Output()
	if err != nil {
		return "", "netstat -ano", err
	}
	nomi := map[int]string{}
	if b, err := comando(ctx, "tasklist", "/fo", "csv", "/nh").Output(); err == nil {
		nomi = ParseTasklist(string(b))
	}
	return ParseNetstatWindows(string(out), nomi), "netstat -ano; tasklist", nil
}

// ParseNetstatWindows legge "netstat -ano": le righe TCP in ascolto (la
// colonna dello stato è tradotta, ma in ascolto l'indirizzo remoto ha porta
// 0) e quelle UDP ("*:*").
func ParseNetstatWindows(out string, nomi map[int]string) string {
	var b strings.Builder
	for _, r := range strings.Split(out, "\n") {
		c := strings.Fields(r)
		if len(c) < 4 {
			continue
		}
		proto := strings.ToLower(c[0])
		var pidS string
		switch {
		case proto == "tcp" && len(c) >= 5:
			if !strings.HasSuffix(c[2], ":0") {
				continue
			}
			pidS = c[4]
		case proto == "udp":
			if c[2] != "*:*" {
				continue
			}
			pidS = c[3]
		default:
			continue
		}
		i := strings.LastIndex(c[1], ":")
		if i < 0 {
			continue
		}
		porta, err := strconv.Atoi(c[1][i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(c[1][:i], "[]")
		if j := strings.IndexByte(addr, '%'); j >= 0 {
			addr = addr[:j]
		}
		pid, _ := strconv.Atoi(pidS)
		b.WriteString(rigaSS(proto, localeSS(addr, porta), processo{nomi[pid], pid}))
	}
	return b.String()
}

// ParseTasklist legge "tasklist /fo csv /nh": "nome","PID",…
func ParseTasklist(out string) map[int]string {
	m := map[int]string{}
	for _, r := range strings.Split(out, "\n") {
		c := strings.Split(strings.TrimSpace(r), `","`)
		if len(c) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.Trim(c[1], `"`))
		if err != nil {
			continue
		}
		m[pid] = strings.Trim(c[0], `"`)
	}
	return m
}

// --- firewall ----------------------------------------------------------------

// firewallSistema: il firewall attivo sui sistemi diversi da Linux ("" se
// nessuno). attivo è false se il firewall c'è ma risulta spento.
func firewallSistema(ctx context.Context) (nome string, noto bool) {
	switch runtime.GOOS {
	case "windows":
		// il numero di profili (dominio, privato, pubblico) attivi: il testo
		// di netsh è tradotto, il valore di PowerShell no
		out, err := comando(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"@(Get-NetFirewallProfile | Where-Object { $_.Enabled }).Count").Output()
		if err != nil {
			return "", false
		}
		if n, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && n > 0 {
			return "Windows Defender Firewall", true
		}
		return "", true
	case "darwin":
		out, err := comando(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate").Output()
		if err == nil && (strings.Contains(string(out), "State = 1") || strings.Contains(string(out), "State = 2")) {
			return "macOS Application Firewall", true
		}
		return "", err == nil
	case "freebsd":
		rc := leggiRC("/etc/rc.conf")
		for k, v := range leggiRC("/etc/rc.conf.local") {
			rc[k] = v
		}
		for _, fw := range []string{"pf", "ipfw", "ipfilter"} {
			if strings.EqualFold(rc[fw+"_enable"], "YES") {
				return fw, true
			}
		}
		return "", true
	case "openbsd", "netbsd":
		// pf è attivo di serie su OpenBSD, salvo pf=NO in rc.conf.local
		rc := leggiRC("/etc/rc.conf")
		for k, v := range leggiRC("/etc/rc.conf.local") {
			rc[k] = v
		}
		if runtime.GOOS == "netbsd" && !strings.EqualFold(rc["pf"], "YES") && !strings.EqualFold(rc["npf"], "YES") {
			return "", true
		}
		if strings.EqualFold(rc["pf"], "NO") {
			return "", true
		}
		if runtime.GOOS == "netbsd" && strings.EqualFold(rc["npf"], "YES") {
			return "npf", true
		}
		return "pf", true
	}
	return "", false
}

// leggiRC: le assegnazioni di un file di shell rc ("pf_enable=\"YES\"").
func leggiRC(p string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(p)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		k, v, ok := strings.Cut(l, "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return m
}

// --- sshd --------------------------------------------------------------------

// fileSSHD: la configurazione di sshd di questo sistema ("" se non c'è).
func fileSSHD() string {
	var l []string
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		l = []string{filepath.Join(pd, "ssh", "sshd_config")}
	} else {
		l = []string{"/etc/ssh/sshd_config", "/usr/local/etc/ssh/sshd_config", "/opt/homebrew/etc/ssh/sshd_config"}
	}
	for _, p := range l {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// --- notifiche ---------------------------------------------------------------

// notifica mostra una notifica del sistema (best effort).
func notifica(titolo, testo string, critica bool) {
	switch runtime.GOOS {
	case "darwin":
		script := "display notification " + citaAS(testo) + " with title " + citaAS("Morrigan") + " subtitle " + citaAS(titolo)
		_ = exec.Command("osascript", "-e", script).Run()
	case "windows":
		// notifica toast con l'identità di PowerShell; i testi passano per
		// l'ambiente, non per la riga di comando
		const ps = `[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
$t.Item(0).AppendChild($x.CreateTextNode($env:MORRIGAN_TITOLO)) > $null
$t.Item(1).AppendChild($x.CreateTextNode($env:MORRIGAN_TESTO)) > $null
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))`
		c := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
		c.Env = append(os.Environ(), "MORRIGAN_TITOLO="+titolo, "MORRIGAN_TESTO="+testo)
		nascondiFinestra(c)
		_ = c.Run()
	default:
		if _, err := exec.LookPath("notify-send"); err != nil {
			return
		}
		urg := "normal"
		if critica {
			urg = "critical"
		}
		c := exec.Command("notify-send", "-a", "Morrigan", "-u", urg, "-i", "security-high", titolo, testo)
		// da cron manca l'indirizzo del bus di sessione: quello standard di
		// systemd-logind, se c'è
		if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
			if bus := fmt.Sprintf("/run/user/%d/bus", os.Getuid()); fileEsiste(bus) {
				c.Env = append(os.Environ(), "DBUS_SESSION_BUS_ADDRESS=unix:path="+bus)
			}
		}
		_ = c.Run()
	}
}

// --- file del sistema e dei pacchetti ----------------------------------------

// possedutoSistema: per i sistemi diversi da Linux, se un file SUID è del
// sistema base o di un pacchetto (il secondo valore è false se non si sa).
func possedutoSistema(p string) (bool, bool) {
	base := false
	for _, d := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/System/"} {
		if strings.HasPrefix(p, d) {
			base = true
		}
	}
	switch runtime.GOOS {
	case "darwin":
		// /usr, /bin e /sbin sono protetti da SIP: sono di macOS
		if base {
			return true, true
		}
		return false, false
	case "freebsd":
		if base {
			return true, true
		}
		if pkg, err := exec.LookPath("pkg"); err == nil && strings.HasPrefix(p, "/usr/local/") {
			return exec.Command(pkg, "which", "-q", p).Run() == nil, true
		}
		return false, false
	case "openbsd", "netbsd":
		if base {
			return true, true
		}
		return false, false
	}
	return false, false
}

// Strumenti: i programmi esterni che Morrigan usa su questo sistema e se ci
// sono (per "morrigan tools").
func Strumenti() map[string]bool {
	var l []string
	switch runtime.GOOS {
	case "linux":
		l = []string{"nmap", "arp-scan", "ss", "notify-send"}
	case "freebsd":
		l = []string{"nmap", "arp-scan", "sockstat", "notify-send"}
	case "openbsd", "netbsd":
		l = []string{"nmap", "arp-scan", "netstat", "notify-send"}
	case "darwin":
		l = []string{"nmap", "arp-scan", "lsof", "osascript"}
	case "windows":
		l = []string{"nmap", "netstat", "powershell"}
	default:
		l = []string{"nmap"}
	}
	m := map[string]bool{}
	for _, p := range l {
		_, err := Find(p)
		m[p] = err == nil
	}
	if runtime.GOOS == "windows" {
		m["administrator"] = Amministratore()
	} else if el := Elevation(); el != "" {
		m["privileges:"+el] = true
	} else {
		m["privileges"] = false
	}
	return m
}

func fileEsiste(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
