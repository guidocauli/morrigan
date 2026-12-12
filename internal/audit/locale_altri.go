// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Audit locale sui sistemi diversi da Linux: parametri di sicurezza del
// kernel dei BSD e di macOS (sysctl), protezioni di macOS (SIP, Gatekeeper,
// FileVault), regole di pf e ipfw con i privilegi, account e configurazione
// di sicurezza di Windows (una sola chiamata a PowerShell, in JSON).

package audit

import (
	"context"
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
)

// aggiungi: la firma di add di auditLocal
type aggiungi func(check, sev, subject string, args ...string)

// controlloSysctl: una chiave, il valore buono e il rilievo se è diverso.
type controlloSysctl struct {
	chiave, buono, check, sev string
	// almeno: il valore è un numero e basta che sia >= buono
	almeno bool
}

var sysctlPerSistema = map[string][]controlloSysctl{
	"freebsd": {
		{"security.bsd.see_other_uids", "0", "sec_see_other_uids", Info, false},
		{"security.bsd.see_other_gids", "0", "sec_see_other_uids", Info, false},
		{"security.bsd.unprivileged_proc_debug", "0", "sec_unpriv_debug", Warning, false},
		{"security.bsd.unprivileged_read_msgbuf", "0", "sec_msgbuf", Info, false},
		{"net.inet.tcp.blackhole", "2", "sec_blackhole", Info, true},
		{"net.inet.udp.blackhole", "1", "sec_blackhole", Info, true},
		{"net.inet.icmp.drop_redirect", "1", "redirects_bsd", Info, false},
		{"kern.securelevel", "1", "sec_securelevel", Info, true},
	},
	"openbsd": {
		{"kern.securelevel", "1", "sec_securelevel", Info, true},
		{"net.inet.ip.redirect", "0", "send_redirects_bsd", Info, false},
	},
	"netbsd": {
		{"kern.securelevel", "1", "sec_securelevel", Info, true},
		{"security.models.extensions.user_set_cpu_affinity", "0", "sec_unpriv_debug", Info, false},
	},
	"darwin": {
		{"net.inet.icmp.drop_redirect", "1", "redirects_bsd", Info, false},
	},
}

// sysctlBSD legge una chiave con il comando sysctl.
func sysctlBSD(ctx context.Context, k string) (string, bool) {
	out, err := comando(ctx, "sysctl", "-n", k).Output()
	if err != nil {
		return "", false
	}
	v := strings.TrimSpace(string(out))
	return v, v != ""
}

// valutaSysctl: i rilievi di un elenco di controlli, con il lettore dato
// (separato per le prove).
func valutaSysctl(l []controlloSysctl, leggi func(string) (string, bool), add aggiungi) {
	for _, c := range l {
		v, ok := leggi(c.chiave)
		if !ok {
			continue
		}
		male := v != c.buono
		if c.almeno {
			n, e1 := strconv.Atoi(v)
			b, e2 := strconv.Atoi(c.buono)
			male = e1 == nil && e2 == nil && n < b
		}
		if male {
			add(c.check, c.sev, c.chiave, c.chiave, v)
		}
	}
	if v, ok := leggi("net.inet.ip.forwarding"); ok && v == "1" {
		add("ip_forward", Info, "net.inet.ip.forwarding")
	}
}

// controlliSistema: i controlli propri del sistema (non Linux).
func controlliSistema(ctx context.Context, priv bool, fw string, add aggiungi) (regole int) {
	regole = -1
	switch runtime.GOOS {
	case "freebsd", "openbsd", "netbsd", "darwin":
		valutaSysctl(sysctlPerSistema[runtime.GOOS], func(k string) (string, bool) { return sysctlBSD(ctx, k) }, add)
		if runtime.GOOS == "darwin" {
			controlliMac(ctx, add)
		}
		if priv {
			regole = regoleFirewall(ctx, fw)
		}
	case "windows":
		controlliWindows(ctx, add)
	}
	return regole
}

// regoleFirewall: quante regole ha pf o ipfw (con i privilegi); -1 se non si sa.
func regoleFirewall(ctx context.Context, fw string) int {
	var out []byte
	var err error
	switch fw {
	case "pf":
		out, err = execTool(ctx, true, nil, "pfctl", "-s", "rules")
	case "ipfw":
		out, err = execTool(ctx, true, nil, "ipfw", "list")
	default:
		return -1
	}
	if err != nil {
		return -1
	}
	return ContaRegole(fw, string(out))
}

// ContaRegole: le regole nell'uscita di «pfctl -s rules» o «ipfw list»
// (ipfw ha sempre la regola 65535 di default, che non conta).
func ContaRegole(fw, out string) int {
	n := 0
	for _, r := range strings.Split(out, "\n") {
		r = strings.TrimSpace(r)
		if r == "" || strings.HasPrefix(r, "#") {
			continue
		}
		if fw == "ipfw" && strings.HasPrefix(r, "65535 ") {
			continue
		}
		n++
	}
	return n
}

// --- macOS --------------------------------------------------------------------------

func controlliMac(ctx context.Context, add aggiungi) {
	if out, err := comando(ctx, "csrutil", "status").Output(); err == nil {
		valutaMac("sip", string(out), add)
	}
	if out, err := comando(ctx, "spctl", "--status").CombinedOutput(); err == nil || len(out) > 0 {
		valutaMac("gatekeeper", string(out), add)
	}
	if out, err := comando(ctx, "fdesetup", "status").Output(); err == nil {
		valutaMac("filevault", string(out), add)
	}
}

// valutaMac: i rilievi dall'uscita di csrutil, spctl e fdesetup.
func valutaMac(cosa, out string, add aggiungi) {
	o := strings.ToLower(out)
	switch cosa {
	case "sip":
		if strings.Contains(o, "disabled") {
			add("mac_sip_off", Critical, "")
		}
	case "gatekeeper":
		if strings.Contains(o, "disabled") {
			add("mac_gatekeeper_off", Warning, "")
		}
	case "filevault":
		switch {
		case strings.Contains(o, "filevault is on"):
			add("mac_filevault_on", OK, "")
		case strings.Contains(o, "filevault is off"):
			add("mac_filevault_off", Warning, "")
		}
	}
}

// --- Windows ------------------------------------------------------------------------

// lo script: un oggetto JSON con quello che serve, ogni parte protetta da
// try (alcune richiedono i diritti di amministratore)
const psSicurezza = `$ErrorActionPreference = 'SilentlyContinue'
$r = [ordered]@{}
$r.users = @(Get-LocalUser | ForEach-Object { [ordered]@{ name = $_.Name; enabled = $_.Enabled; password_required = $_.PasswordRequired; sid = $_.SID.Value } })
$r.admins = @(Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { $_.Name })
$p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$r.uac = if ($p -ne $null -and $p.EnableLUA -ne $null) { [int]$p.EnableLUA } else { -1 }
$t = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$r.rdp = if ($t -ne $null -and $t.fDenyTSConnections -ne $null) { [int](1 - $t.fDenyTSConnections) } else { -1 }
$n = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$r.nla = if ($n -ne $null -and $n.UserAuthentication -ne $null) { [int]$n.UserAuthentication } else { -1 }
$s = Get-SmbServerConfiguration
$r.smb1 = if ($s -ne $null) { [int][bool]$s.EnableSMB1Protocol } else { -1 }
$m = Get-MpComputerStatus
$r.defender = if ($m -ne $null) { [int][bool]$m.RealTimeProtectionEnabled } else { -1 }
$r.fw_rules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow).Count
$r | ConvertTo-Json -Compress -Depth 4`

// SicurezzaWindows: l'uscita dello script (-1: non si sa).
type SicurezzaWindows struct {
	Users []struct {
		Name             string `json:"name"`
		Enabled          bool   `json:"enabled"`
		PasswordRequired bool   `json:"password_required"`
		SID              string `json:"sid"`
	} `json:"users"`
	Admins   []string `json:"admins"`
	UAC      int      `json:"uac"`
	RDP      int      `json:"rdp"`
	NLA      int      `json:"nla"`
	SMB1     int      `json:"smb1"`
	Defender int      `json:"defender"`
	FWRules  int      `json:"fw_rules"`
}

func controlliWindows(ctx context.Context, add aggiungi) {
	out, err := comando(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psSicurezza).Output()
	if err != nil {
		return
	}
	var s SicurezzaWindows
	if json.Unmarshal(out, &s) != nil {
		return
	}
	ValutaWindows(s, add)
}

// ValutaWindows: i rilievi dalla configurazione letta.
func ValutaWindows(s SicurezzaWindows, add aggiungi) {
	for _, u := range s.Users {
		if !u.Enabled {
			continue
		}
		switch {
		case strings.HasSuffix(u.SID, "-501"):
			add("win_guest", Warning, u.Name, u.Name)
		case strings.HasSuffix(u.SID, "-500"):
			add("win_admin", Warning, u.Name, u.Name)
		}
		if !u.PasswordRequired {
			add("win_nopassword", Critical, u.Name, u.Name)
		}
	}
	if len(s.Admins) > 0 {
		add("win_admins", Info, "", strconv.Itoa(len(s.Admins)), strings.Join(s.Admins, ", "))
	}
	if s.UAC == 0 {
		add("win_uac_off", Critical, "")
	}
	if s.RDP == 1 {
		if s.NLA == 0 {
			add("win_rdp_nla", Warning, "")
		} else {
			add("win_rdp", Info, "")
		}
	}
	if s.SMB1 == 1 {
		add("win_smb1", Critical, "")
	}
	if s.Defender == 0 {
		add("win_defender_off", Warning, "")
	}
	if s.FWRules > 0 {
		add("win_fw_rules", Info, "", strconv.Itoa(s.FWRules))
	}
}
