// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il timer che avvia "morrigan run-scheduled" ogni pochi minuti, con il
// meccanismo di ogni sistema:
//
//	Linux con systemd   timer di systemd dell'utente
//	Linux senza, BSD    crontab dell'utente
//	macOS               LaunchAgent (launchd)
//	Windows             Utilità di pianificazione (schtasks)
//
// Il programma degli scan programmati decide da sé quali sono scaduti: il
// timer deve solo svegliarlo spesso.

package timer

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Minuti: ogni quanto il timer sveglia Morrigan.
const Minuti = 5

const (
	nomeSystemd  = "morrigan-scheduled"
	etichettaMac = "io.github.guidocauli.morrigan"
	attivitaWin  = `\Morrigan\RunScheduled`
	segnoCron    = "# morrigan run-scheduled"
)

// Stato del timer.
type Stato struct {
	Mechanism string `json:"mechanism"` // systemd, cron, launchd, schtasks
	Installed bool   `json:"installed"`
	Command   string `json:"command,omitempty"`
	Path      string `json:"path,omitempty"`
}

// Meccanismo: quello che si usa su questo sistema.
func Meccanismo() string {
	switch runtime.GOOS {
	case "windows":
		return "schtasks"
	case "darwin":
		return "launchd"
	case "linux":
		if systemdUtente() {
			return "systemd"
		}
	}
	return "cron"
}

// systemd dell'utente raggiungibile
func systemdUtente() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	out, _ := exec.Command("systemctl", "--user", "is-system-running").Output()
	s := strings.TrimSpace(string(out))
	return s != "" && s != "offline" && !strings.Contains(s, "Failed")
}

// eseguibile: il programma che il timer avvia. Su Windows, se c'è,
// morrigan-gui.exe (programma grafico: non apre una console ogni 5 minuti).
func eseguibile() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	if runtime.GOOS == "windows" {
		if g := filepath.Join(filepath.Dir(exe), "morrigan-gui.exe"); esiste(g) {
			return g, nil
		}
	}
	return exe, nil
}

func esiste(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Installa il timer (o lo aggiorna se c'è già).
func Installa() (Stato, error) {
	exe, err := eseguibile()
	if err != nil {
		return Stato{}, err
	}
	m := Meccanismo()
	st := Stato{Mechanism: m, Command: exe + " run-scheduled"}
	switch m {
	case "systemd":
		dir, err := cartellaSystemd()
		if err != nil {
			return st, err
		}
		servizio := fmt.Sprintf(`# Morrigan — Guido Cauli <guido.cauli@gmail.com>
[Unit]
Description=Morrigan: scan programmati

[Service]
Type=oneshot
ExecStart=%s run-scheduled
Nice=10
`, citaSystemd(exe))
		tmr := fmt.Sprintf(`# Morrigan — Guido Cauli <guido.cauli@gmail.com>
[Unit]
Description=Morrigan: scan programmati ogni %d minuti

[Timer]
OnBootSec=2min
OnUnitActiveSec=%dmin
AccuracySec=30s

[Install]
WantedBy=timers.target
`, Minuti, Minuti)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return st, err
		}
		st.Path = filepath.Join(dir, nomeSystemd+".timer")
		if err := os.WriteFile(filepath.Join(dir, nomeSystemd+".service"), []byte(servizio), 0o644); err != nil {
			return st, err
		}
		if err := os.WriteFile(st.Path, []byte(tmr), 0o644); err != nil {
			return st, err
		}
		if err := esegui("systemctl", "--user", "daemon-reload"); err != nil {
			return st, err
		}
		if err := esegui("systemctl", "--user", "enable", "--now", nomeSystemd+".timer"); err != nil {
			return st, err
		}
	case "launchd":
		p, err := plistMac()
		if err != nil {
			return st, err
		}
		st.Path = p
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Morrigan — Guido Cauli <guido.cauli@gmail.com> -->
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key>
	<array><string>%s</string><string>run-scheduled</string></array>
	<key>StartInterval</key><integer>%d</integer>
	<key>RunAtLoad</key><false/>
	<key>ProcessType</key><string>Background</string>
	<key>LowPriorityIO</key><true/>
</dict>
</plist>
`, etichettaMac, xmlTesto(exe), Minuti*60)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return st, err
		}
		// se c'era, si scarica prima di riscriverlo
		_ = exec.Command("launchctl", "bootout", dominioMac(), p).Run()
		if err := os.WriteFile(p, []byte(plist), 0o644); err != nil {
			return st, err
		}
		if err := esegui("launchctl", "bootstrap", dominioMac(), p); err != nil {
			// macOS vecchi: load
			if err2 := esegui("launchctl", "load", "-w", p); err2 != nil {
				return st, err
			}
		}
	case "schtasks":
		tr := `"` + exe + `" run-scheduled`
		if err := esegui("schtasks", "/Create", "/F", "/SC", "MINUTE", "/MO", strconv.Itoa(Minuti), "/TN", attivitaWin, "/TR", tr); err != nil {
			return st, err
		}
		st.Path = attivitaWin
	case "cron":
		righe, err := leggiCrontab()
		if err != nil {
			return st, err
		}
		righe = append(senzaMorrigan(righe), fmt.Sprintf("*/%d * * * * %s run-scheduled >/dev/null 2>&1 %s", Minuti, citaSh(exe), segnoCron))
		if err := scriviCrontab(righe); err != nil {
			return st, err
		}
		st.Path = "crontab"
	}
	st.Installed = true
	return st, nil
}

// Rimuovi il timer (nessun errore se non c'era).
func Rimuovi() (Stato, error) {
	m := Meccanismo()
	st := Stato{Mechanism: m}
	switch m {
	case "systemd":
		dir, err := cartellaSystemd()
		if err != nil {
			return st, err
		}
		_ = exec.Command("systemctl", "--user", "disable", "--now", nomeSystemd+".timer").Run()
		for _, e := range []string{".timer", ".service"} {
			if err := os.Remove(filepath.Join(dir, nomeSystemd+e)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return st, err
			}
		}
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	case "launchd":
		p, err := plistMac()
		if err != nil {
			return st, err
		}
		if err := exec.Command("launchctl", "bootout", dominioMac(), p).Run(); err != nil {
			_ = exec.Command("launchctl", "unload", "-w", p).Run()
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return st, err
		}
	case "schtasks":
		if Leggi().Installed {
			if err := esegui("schtasks", "/Delete", "/F", "/TN", attivitaWin); err != nil {
				return st, err
			}
		}
	case "cron":
		righe, err := leggiCrontab()
		if err != nil {
			return st, err
		}
		if pulite := senzaMorrigan(righe); len(pulite) != len(righe) {
			if err := scriviCrontab(pulite); err != nil {
				return st, err
			}
		}
	}
	return st, nil
}

// Leggi lo stato del timer.
func Leggi() Stato {
	m := Meccanismo()
	st := Stato{Mechanism: m}
	switch m {
	case "systemd":
		if dir, err := cartellaSystemd(); err == nil {
			st.Path = filepath.Join(dir, nomeSystemd+".timer")
		}
		st.Installed = exec.Command("systemctl", "--user", "is-enabled", "--quiet", nomeSystemd+".timer").Run() == nil
	case "launchd":
		if p, err := plistMac(); err == nil {
			st.Path = p
			st.Installed = esiste(p)
		}
	case "schtasks":
		st.Path = attivitaWin
		c := exec.Command("schtasks", "/Query", "/TN", attivitaWin)
		st.Installed = c.Run() == nil
	case "cron":
		st.Path = "crontab"
		righe, _ := leggiCrontab()
		for _, r := range righe {
			if strings.HasSuffix(r, segnoCron) {
				st.Installed = true
				st.Command = strings.TrimSpace(strings.TrimSuffix(strings.SplitN(r, " ", 6)[5], segnoCron))
			}
		}
	}
	return st
}

// --- aiuti ---------------------------------------------------------------------

func esegui(nome string, args ...string) error {
	out, err := exec.Command(nome, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if i := strings.IndexByte(msg, '\n'); i > 0 {
			msg = msg[:i]
		}
		return errors.New(nome + ": " + msg)
	}
	return nil
}

func cartellaSystemd() (string, error) {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "systemd", "user"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".config", "systemd", "user"), nil
}

func plistMac() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, "Library", "LaunchAgents", etichettaMac+".plist"), nil
}

func dominioMac() string { return "gui/" + strconv.Itoa(os.Getuid()) }

func leggiCrontab() ([]string, error) {
	if _, err := exec.LookPath("crontab"); err != nil {
		return nil, i18n.Errorf("%s not installed", "crontab")
	}
	out, err := exec.Command("crontab", "-l").Output()
	if err != nil {
		// nessuna crontab per l'utente: si parte da vuota
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, nil
		}
		return nil, err
	}
	var l []string
	for _, r := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if r != "" {
			l = append(l, r)
		}
	}
	return l, nil
}

func scriviCrontab(righe []string) error {
	c := exec.Command("crontab", "-")
	c.Stdin = strings.NewReader(strings.Join(righe, "\n") + "\n")
	if out, err := c.CombinedOutput(); err != nil {
		return errors.New("crontab: " + strings.TrimSpace(string(out)))
	}
	return nil
}

func senzaMorrigan(righe []string) []string {
	var l []string
	for _, r := range righe {
		if !strings.HasSuffix(r, segnoCron) {
			l = append(l, r)
		}
	}
	return l
}

func citaSh(a string) string { return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'" }

// systemd: tra virgolette, con \ e " protetti
func citaSystemd(a string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(a, `\`, `\\`), `"`, `\"`) + `"`
}

func xmlTesto(a string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(a)
}
