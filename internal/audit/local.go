// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Audit di questa macchina: socket in ascolto e loro esposizione, firewall,
// configurazione di sshd, account, parametri del kernel, file SUID.
// Senza privilegi si legge quello che un utente può leggere; con pkexec si
// aggiungono (su Linux) le regole del firewall, la configurazione effettiva
// di sshd, le password vuote e i processi di tutti i socket. Sugli altri
// sistemi le parti che cambiano sono in sistema.go.

package audit

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// lo script privilegiato: una sezione per controllo
const scriptLocale = `echo '##ss'; ss -H -tulpn 2>/dev/null
echo '##nft'; command -v nft >/dev/null && nft list ruleset 2>/dev/null | grep -cE '^\s+(ip|ip6|tcp|udp|ct|iif|iifname|oif|meta|counter|drop|reject|accept|jump)'
echo '##iptables'; command -v iptables-save >/dev/null && iptables-save 2>/dev/null | grep -c '^-A'
echo '##sshd'; command -v sshd >/dev/null && sshd -T 2>/dev/null
echo '##shadow'; awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null
echo '##fine'`

// porte di servizi in chiaro o insicuri
var porteInsicure = map[int]string{21: "ftp", 23: "telnet", 69: "tftp", 111: "rpcbind", 512: "rexec", 513: "rlogin", 514: "rsh",
	2049: "nfs", 5900: "vnc", 5901: "vnc", 6000: "x11", 161: "snmp"}

// sezioni dell'uscita privilegiata
func sezioni(out string) map[string]string {
	m := map[string]string{}
	cur := ""
	var b strings.Builder
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "##") {
			if cur != "" {
				m[cur] = b.String()
			}
			cur = strings.TrimPrefix(l, "##")
			b.Reset()
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return m
}

var reProcesso = regexp.MustCompile(`users:\(\("([^"]+)"(?:,pid=(\d+))?`)

// ParseSS legge "ss -H -tuln[p]": protocollo, indirizzo, porta, processo.
func ParseSS(out string) []Socket {
	var l []Socket
	visti := map[string]bool{}
	for _, r := range strings.Split(out, "\n") {
		c := strings.Fields(r)
		if len(c) < 5 {
			continue
		}
		proto := c[0]
		if proto != "tcp" && proto != "udp" {
			continue
		}
		// tcp ascolta (LISTEN); udp è UNCONN
		if proto == "tcp" && c[1] != "LISTEN" {
			continue
		}
		loc := c[4]
		i := strings.LastIndex(loc, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(loc[i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(loc[:i], "[]")
		// "0.0.0.0%eth0", "*%lo": l'interfaccia dopo %
		iface := ""
		if j := strings.IndexByte(addr, '%'); j >= 0 {
			iface = addr[j+1:]
			addr = addr[:j]
		}
		s := Socket{Proto: proto, Address: addr, Port: port}
		if m := reProcesso.FindStringSubmatch(r); m != nil {
			s.Process = m[1]
			s.PID, _ = strconv.Atoi(m[2])
		}
		switch {
		case iface == "lo":
			s.Exposure = "local"
		case addr == "*" || addr == "0.0.0.0" || addr == "::":
			s.Exposure = "all"
		default:
			if ip := net.ParseIP(addr); ip != nil && ip.IsLoopback() {
				s.Exposure = "local"
			} else {
				s.Exposure = "address"
			}
		}
		k := proto + s.Address + strconv.Itoa(port)
		if visti[k] {
			continue
		}
		visti[k] = true
		l = append(l, s)
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].Port != l[j].Port {
			return l[i].Port < l[j].Port
		}
		if l[i].Proto != l[j].Proto {
			return l[i].Proto < l[j].Proto
		}
		return l[i].Address < l[j].Address
	})
	return l
}

// procNet scrive le tabelle /proc/net/{tcp,tcp6,udp,udp6} nella forma di
// "ss -H -tuln" (senza processi), per ParseSS.
func procNet() string {
	var b strings.Builder
	proprietari := proprietariSocket()
	for _, t := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
		dati, err := os.ReadFile("/proc/net/" + t.file)
		if err != nil {
			continue
		}
		b.WriteString(parseProcNet(string(dati), t.proto, proprietari))
	}
	return b.String()
}

// proprietariSocket: inode del socket → processo (PID e nome), dai
// descrittori in /proc/PID/fd che si possono leggere (i propri processi;
// tutti con i privilegi). Senza ss è l'unico modo di sapere chi ascolta.
func proprietariSocket() map[string][2]string {
	out := map[string][2]string{}
	dirs, _ := filepath.Glob("/proc/[0-9]*/fd")
	for _, d := range dirs {
		fds, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		pid := filepath.Base(filepath.Dir(d))
		nome := ""
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join(d, fd.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			if nome == "" {
				b, _ := os.ReadFile(filepath.Join("/proc", pid, "comm"))
				nome = strings.TrimSpace(string(b))
			}
			out[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = [2]string{pid, nome}
		}
	}
	return out
}

// ParseProcNet converte una tabella di /proc/net nel formato di ss.
func ParseProcNet(dati, proto string) string { return parseProcNet(dati, proto, nil) }

func parseProcNet(dati, proto string, proprietari map[string][2]string) string {
	var b strings.Builder
	for i, r := range strings.Split(dati, "\n") {
		c := strings.Fields(r)
		if i == 0 || len(c) < 4 {
			continue
		}
		// tcp: 0A = LISTEN; udp: 07 = UNCONN (socket legato)
		stato := "LISTEN"
		if proto == "tcp" && c[3] != "0A" {
			continue
		}
		if proto == "udp" {
			if c[3] != "07" {
				continue
			}
			stato = "UNCONN"
		}
		hexIP, hexPort, ok := strings.Cut(c[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil {
			continue
		}
		raw := make([]byte, len(hexIP)/2)
		for k := range raw {
			v, err := strconv.ParseUint(hexIP[2*k:2*k+2], 16, 8)
			if err != nil {
				raw = nil
				break
			}
			raw[k] = byte(v)
		}
		var ip net.IP
		switch len(raw) {
		case 4:
			// ordine dei byte della macchina (little endian)
			ip = net.IPv4(raw[3], raw[2], raw[1], raw[0])
		case 16:
			ip = make(net.IP, 16)
			for g := 0; g < 4; g++ {
				for k := 0; k < 4; k++ {
					ip[g*4+k] = raw[g*4+3-k]
				}
			}
		default:
			continue
		}
		a := ip.String()
		if ip.IsUnspecified() {
			a = "0.0.0.0"
			if len(raw) == 16 {
				a = "[::]"
			}
		} else if len(raw) == 16 {
			a = "[" + a + "]"
		}
		utente := ""
		if len(c) > 9 {
			if p, ok := proprietari[c[9]]; ok && p[1] != "" && !strings.ContainsAny(p[1], `"()`) {
				utente = ` users:(("` + p[1] + `",pid=` + p[0] + `,fd=0))`
			}
		}
		b.WriteString(proto + " " + stato + " 0 0 " + a + ":" + strconv.FormatUint(port, 10) + " *:*" + utente + "\n")
	}
	return b.String()
}

// SSHDConfig legge le opzioni globali di sshd_config (con Include),
// con la regola di sshd: vale il primo valore trovato.
func SSHDConfig(path string) map[string]string {
	m := map[string]string{}
	var leggi func(p string, profondita int)
	leggi = func(p string, profondita int) {
		if profondita > 8 {
			return
		}
		f, err := os.Open(p)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "" || l[0] == '#' {
				continue
			}
			k, v, _ := strings.Cut(strings.Join(strings.Fields(l), " "), " ")
			k = strings.ToLower(k)
			if strings.Contains(k, "=") {
				k, v, _ = strings.Cut(l, "=")
				k = strings.ToLower(strings.TrimSpace(k))
			}
			v = strings.TrimSpace(v)
			switch k {
			case "match":
				// le opzioni dopo Match valgono solo per alcuni: qui ci si ferma
				return
			case "include":
				for _, g := range strings.Fields(v) {
					if !filepath.IsAbs(g) {
						g = filepath.Join(filepath.Dir(path), g)
					}
					files, _ := filepath.Glob(g)
					sort.Strings(files)
					for _, x := range files {
						leggi(x, profondita+1)
					}
				}
				continue
			}
			if _, gia := m[k]; !gia {
				m[k] = strings.ToLower(v)
			}
		}
	}
	leggi(path, 0)
	return m
}

// ParseSSHDT legge "sshd -T" (configurazione effettiva, chiavi minuscole).
func ParseSSHDT(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok {
			if _, gia := m[k]; !gia {
				m[k] = strings.ToLower(v)
			}
		}
	}
	return m
}

func sysctl(k string) (string, bool) {
	b, err := os.ReadFile("/proc/sys/" + strings.ReplaceAll(k, ".", "/"))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func attivo(unita string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", unita).Run() == nil
}

// file SUID nelle cartelle dei programmi
func fileSUID() []string {
	var out []string
	visti := map[string]bool{}
	for _, d := range []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin", "/usr/lib", "/usr/libexec", "/opt"} {
		reale, err := filepath.EvalSymlinks(d)
		if err != nil || visti[reale] {
			continue
		}
		visti[reale] = true
		profondita := strings.Count(reale, "/")
		_ = filepath.WalkDir(reale, func(p string, de os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if de.IsDir() {
				// le librerie hanno alberi profondi: tre livelli bastano
				if strings.Count(p, "/")-profondita > 3 {
					return filepath.SkipDir
				}
				return nil
			}
			if de.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, err := de.Info()
			if err == nil && info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 && info.Mode().IsRegular() {
				out = append(out, p)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

// posseduto: se il file appartiene a un pacchetto (il secondo valore è
// false se non c'è un gestore di pacchetti noto)
func posseduto(p string) (bool, bool) {
	if runtime.GOOS != "linux" {
		return possedutoSistema(p)
	}
	prova := func(file, nome string, args ...string) (bool, bool) {
		if _, err := exec.LookPath(nome); err != nil {
			return false, false
		}
		err := exec.Command(nome, append(args, file)...).Run()
		return err == nil, true
	}
	if ok, si := prova(p, "pacman", "-Qqo"); si {
		return ok, true
	}
	if ok, si := prova(p, "dpkg", "-S"); si {
		// /usr/bin ↔ /bin su Debian e Ubuntu con /usr unificato
		if !ok && strings.HasPrefix(p, "/usr/") {
			ok, _ = prova(strings.TrimPrefix(p, "/usr"), "dpkg", "-S")
		}
		return ok, true
	}
	if ok, si := prova(p, "rpm", "-qf"); si {
		return ok, true
	}
	return false, false
}

// auditLocal esegue i controlli su questa macchina.
func auditLocal(ctx context.Context, priv bool, s *Scan) ([]Finding, []Socket, []string, error) {
	var f []Finding
	add := func(check, sev, subject string, args ...string) {
		f = append(f, Finding{Check: check, Severity: sev, Subject: subject, Args: args})
	}
	var sez map[string]string
	switch {
	case runtime.GOOS != "linux":
		// gli altri sistemi: i socket con il programma del sistema (con i
		// privilegi vede i processi di tutti), il resto da file leggibili
		sez = map[string]string{}
		out, cmd, err := socketSistema(ctx, priv)
		if err != nil && (err == ErrDenied || err == ErrCancelled || priv) {
			return nil, nil, nil, err
		}
		sez["ss"] = out
		s.Command = cmd
		if f := fileSSHD(); f != "" {
			s.Command += "; " + f
		}
	case priv:
		s.Command = "pkexec sh -c '<ss -tulpn; nft list ruleset; iptables-save; sshd -T; /etc/shadow>'"
		out, err := execTool(ctx, true, nil, "sh", "-c", scriptLocale)
		if err != nil {
			return nil, nil, nil, err
		}
		sez = sezioni(string(out))
		if _, err := Find("ss"); err != nil {
			sez["ss"] = procNet()
		}
	default:
		s.Command = "ss -H -tulnp; /etc/ssh/sshd_config; /proc/sys; /etc/passwd; SUID"
		sez = map[string]string{}
		if ss, err := Find("ss"); err == nil {
			out, _ := exec.CommandContext(ctx, ss, "-H", "-tulnp").Output()
			sez["ss"] = string(out)
		} else {
			// senza iproute2: le tabelle del kernel, senza i processi
			s.Command = strings.Replace(s.Command, "ss -H -tulnp", "/proc/net/{tcp,udp}", 1)
			sez["ss"] = procNet()
		}
	}
	if ctx.Err() != nil {
		return nil, nil, nil, ErrCancelled
	}

	// --- firewall -----------------------------------------------------------
	fw := ""
	regoleNote := runtime.GOOS == "linux"
	switch {
	case runtime.GOOS != "linux":
		fw, _ = firewallSistema(ctx)
	case attivo("firewalld"):
		fw = "firewalld"
	case attivo("ufw"):
		fw = "ufw"
	case attivo("nftables"):
		fw = "nftables"
	case attivo("iptables"):
		fw = "iptables"
	}
	regole := -1
	if !regoleNote {
		// gli altri sistemi: i loro controlli, e con i privilegi le regole di pf o ipfw
		regole = controlliSistema(ctx, priv, fw, add)
	}
	if priv && regoleNote {
		n1, e1 := strconv.Atoi(strings.TrimSpace(sez["nft"]))
		n2, e2 := strconv.Atoi(strings.TrimSpace(sez["iptables"]))
		if e1 == nil || e2 == nil {
			regole = n1 + n2
		}
		if fw == "" && regole > 0 {
			fw = "nftables"
		}
	}

	// --- socket -------------------------------------------------------------
	socks := ParseSS(sez["ss"])
	esposti := 0
	for _, k := range socks {
		if k.Exposure == "local" {
			continue
		}
		esposti++
		dove := net.JoinHostPort(k.Address, strconv.Itoa(k.Port))
		subj := k.Proto + "/" + dove
		proc := k.Process
		if proc == "" {
			proc = "—"
		}
		if nome, ok := porteInsicure[k.Port]; ok {
			add("insecure_service", Critical, subj, nome, k.Proto, dove, proc)
			continue
		}
		sev := Info
		// i client DHCP ascoltano sempre su tutte le interfacce: non è un servizio
		clientDHCP := k.Proto == "udp" && (k.Port == 68 || k.Port == 546)
		if fw == "" && k.Exposure == "all" && !clientDHCP {
			sev = Warning
		}
		if clientDHCP {
			esposti--
		}
		add("exposed", sev, subj, k.Proto, dove, proc)
	}
	switch {
	case fw == "" && esposti > 0:
		add("firewall_none", Critical, "", strconv.Itoa(esposti))
	case fw == "":
		add("firewall_none_idle", Warning, "")
	case priv && regole == 0:
		add("firewall_empty", Warning, fw, fw)
	default:
		add("firewall_active", OK, fw, fw)
	}

	// --- sshd ---------------------------------------------------------------
	var ssh map[string]string
	if priv && strings.TrimSpace(sez["sshd"]) != "" {
		ssh = ParseSSHDT(sez["sshd"])
	} else if f := fileSSHD(); f != "" {
		ssh = SSHDConfig(f)
	}
	if ssh != nil {
		// i valori di serie di OpenSSH quando l'opzione non c'è
		val := func(k, def string) string {
			if v, ok := ssh[k]; ok {
				return v
			}
			return def
		}
		switch val("permitrootlogin", "prohibit-password") {
		case "yes":
			add("ssh_root_password", Critical, "")
		case "prohibit-password", "without-password", "forced-commands-only":
			add("ssh_root_key", Info, "")
		default:
			add("ssh_root_off", OK, "")
		}
		if val("passwordauthentication", "yes") == "yes" {
			add("ssh_password", Warning, "")
		} else {
			add("ssh_password_off", OK, "")
		}
		if val("permitemptypasswords", "no") == "yes" {
			add("ssh_empty", Critical, "")
		}
		if val("x11forwarding", "no") == "yes" {
			add("ssh_x11", Info, "")
		}
	}

	// --- account ------------------------------------------------------------
	if b, err := os.ReadFile("/etc/passwd"); err == nil && runtime.GOOS != "windows" {
		for _, l := range strings.Split(string(b), "\n") {
			c := strings.Split(l, ":")
			if len(c) > 3 && c[2] == "0" && c[0] != "root" {
				add("uid0", Critical, c[0], c[0])
			}
		}
	}
	if priv {
		for _, u := range strings.Fields(sez["shadow"]) {
			add("empty_password", Critical, u, u)
		}
	}

	// --- kernel -------------------------------------------------------------
	controlli := []struct {
		chiave, buono, check, sev string
	}{
		{"kernel.randomize_va_space", "2", "aslr", Warning},
		{"fs.protected_symlinks", "1", "protected_symlinks", Warning},
		{"fs.protected_hardlinks", "1", "protected_hardlinks", Warning},
		{"net.ipv4.tcp_syncookies", "1", "syncookies", Info},
		{"net.ipv4.conf.all.accept_redirects", "0", "redirects", Info},
		{"net.ipv4.conf.all.send_redirects", "0", "send_redirects", Info},
		{"kernel.kptr_restrict", "", "kptr", Info},
		{"kernel.dmesg_restrict", "1", "dmesg", Info},
	}
	for _, c := range controlli {
		v, ok := sysctl(c.chiave)
		if !ok {
			continue
		}
		male := v != c.buono
		if c.chiave == "kernel.kptr_restrict" {
			male = v == "0"
		}
		if male {
			add("sysctl_"+c.check, c.sev, c.chiave, c.chiave, v)
		}
	}
	if v, ok := sysctl("net.ipv4.ip_forward"); ok && v == "1" {
		add("ip_forward", Info, "net.ipv4.ip_forward")
	}

	// --- file SUID ----------------------------------------------------------
	suid := fileSUID()
	for _, p := range suid {
		if ok, si := posseduto(p); si && !ok {
			add("suid_unowned", Warning, p, p)
		}
	}

	// prima i più gravi
	peso := map[string]int{Critical: 0, Warning: 1, Info: 2, OK: 3}
	sort.SliceStable(f, func(i, j int) bool { return peso[f[i].Severity] < peso[f[j].Severity] })
	return f, socks, suid, nil
}
