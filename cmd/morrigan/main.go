// Morrigan — l'auditor di sicurezza: scoperta della LAN, port scan, audit
// della macchina, CVE, storico con i cambiamenti, report, scan programmati.
//
//	morrigan                         l'interfaccia grafica (se c'è uno schermo)
//	morrigan [--json] [--lang CODICE] COMANDO [ARGOMENTI]
//	morrigan gui [--scan B|--arp|--local]   l'interfaccia grafica
//	morrigan version
//
// Un solo comando per tutto: la parte grafica (Fyne, con cgo e le librerie
// grafiche) è un eseguibile a parte, morrigan-gui, che si installa fuori dal
// PATH (lib/morrigan/) e si avvia da qui; così sui server senza grafica la
// riga di comando resta un programma statico che non chiede librerie.
//
// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/deps"
	"github.com/guidocauli/morrigan/internal/engage"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/osint"
	"github.com/guidocauli/morrigan/internal/paths"
	"github.com/guidocauli/morrigan/internal/timer"
)

// version: impostata al build (-ldflags "-X main.version=…")
var version = "dev"

// jsonOut: uscita in JSON compatto, per l'interfaccia grafica e gli script
var jsonOut bool

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	if !jsonOut {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}

func main() {
	lingua := os.Getenv("MORRIGAN_LANG")
	args := os.Args[1:]
	for len(args) > 0 {
		switch args[0] {
		case "--json":
			jsonOut = true
		case "--lang":
			if len(args) > 1 {
				lingua = args[1]
				args = args[1:]
			}
		default:
			goto fatto
		}
		args = args[1:]
	}
fatto:
	if lingua == "" {
		lingua = i18n.FromEnv()
	}
	dir := paths.ConfigDir()
	i18n.Set(lingua, filepath.Join(dir, "lang"))
	paths.ImportFromCoreWM()
	engage.Install()
	blue.Install()
	// senza comando: la finestra, se c'è uno schermo e la parte grafica
	if len(args) == 0 && schermo() && trovaGUI() != "" {
		args = []string{"gui"}
	}
	if err := run(dir, args); err != nil {
		fmt.Fprintln(os.Stderr, "morrigan: "+err.Error())
		os.Exit(1)
	}
}

func init() { osint.Version = version }

func run(dir string, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			if jsonOut {
				return printJSON(map[string]string{"version": version, "os": runtime.GOOS, "arch": runtime.GOARCH})
			}
			fmt.Printf("morrigan %s (%s/%s) — Guido Cauli <guido.cauli@gmail.com>\n", version, runtime.GOOS, runtime.GOARCH)
			return nil
		case "texts":
			// i testi della lingua attiva, per l'interfaccia grafica
			return printJSON(map[string]any{"language": i18n.Activate(), "texts": i18n.All(i18n.Activate())})
		case "paths":
			return printJSON(map[string]string{"config": dir, "data": paths.DataDir(), "cache": paths.CacheDir(), "reports": cartellaReport()})
		case "gui":
			return avviaGUI(args[1:])
		case "deps", "doctor":
			return cmdDeps(args[1:])
		case "timer":
			return cmdTimer(args[1:])
		}
		switch args[0] {
		case "geo":
			return cmdGeo(dir, args)
		case "logs":
			return cmdLogs(args)
		case "engagement", "eng":
			return cmdIncarichi(args)
		case "findings", "finding":
			return cmdRilievi(args)
		case "baseline":
			return cmdBaseline(args)
		case "ioc":
			return cmdIOC(args)
		case "alerts":
			return cmdAlerts(args)
		}
		if comandiOSINT[args[0]] {
			return cmdOSINT(dir, args)
		}
	}
	return cmdAudit(dir, args)
}

// trovaGUI: la parte grafica, accanto a questo eseguibile (pacchetti di
// release, Windows), in ../lib/morrigan o ../libexec/morrigan (installazione
// Unix), altrimenti nel PATH (installazioni vecchie); "" se non c'è.
func trovaGUI() string {
	nome := "morrigan-gui"
	if runtime.GOOS == "windows" {
		nome += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(exe); err == nil {
			exe = r
		}
		d := filepath.Dir(exe)
		for _, q := range []string{
			filepath.Join(d, nome),
			filepath.Join(d, "..", "lib", "morrigan", nome),
			filepath.Join(d, "..", "libexec", "morrigan", nome),
		} {
			if fileEsiste(q) {
				return filepath.Clean(q)
			}
		}
	}
	if p, err := exec.LookPath(nome); err == nil {
		return p
	}
	return ""
}

// schermo: c'è una sessione grafica in cui aprire la finestra (su Windows e
// macOS sempre; altrove serve Wayland o X11).
func schermo() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	}
	return os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
}

// avviaGUI apre l'interfaccia grafica con gli argomenti dati.
func avviaGUI(args []string) error {
	p := trovaGUI()
	if p == "" {
		return i18n.E("cli.no_gui")
	}
	return eseguiGUI(p, args)
}

func fileEsiste(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// cmdTimer: timer [install|remove], il timer di sistema degli scan programmati.
func cmdTimer(args []string) error {
	var st timer.Stato
	var err error
	switch {
	case len(args) == 0 || args[0] == "status":
		st = timer.Leggi()
	case args[0] == "install":
		st, err = timer.Installa()
	case args[0] == "remove":
		st, err = timer.Rimuovi()
	default:
		return i18n.E("cli.form", "timer [status|install|remove]")
	}
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(st)
	}
	stato := i18n.Msg("not installed")
	if st.Installed {
		stato = i18n.Sprintf("every %d minutes", timer.Minuti)
	}
	fmt.Printf("%s: %s\n", st.Mechanism, stato)
	if st.Path != "" {
		fmt.Println(st.Path)
	}
	return nil
}

// printJSONRiga: un oggetto JSON su una riga (eventi di --follow).
func printJSONRiga(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }

// cmdDeps: le dipendenze su questo sistema, con i comandi per installare
// quelle che mancano (--all: anche le facoltative)
func cmdDeps(args []string) error {
	l := deps.Controlla()
	if jsonOut {
		return printJSON(map[string]any{"manager": deps.Gestore(), "dependencies": l})
	}
	fmt.Println(i18n.Sprintf("Morrigan %s — Guido Cauli <guido.cauli@gmail.com>", version))
	g := deps.Gestore()
	if g == "" {
		g = "—"
	}
	fmt.Println(i18n.T("ui.deps_gestore", runtime.GOOS+"/"+runtime.GOARCH, g))
	ruolo := ""
	for _, d := range l {
		if d.Ruolo != ruolo {
			ruolo = d.Ruolo
			fmt.Println("\n" + strings.ToUpper(i18n.T("ui.deps_r_"+ruolo)))
		}
		segno := "✗"
		if d.Presente {
			segno = "✓"
		}
		fmt.Printf("  %s %-26s %s\n", segno, d.Nome, i18n.T("ui."+d.Funzione))
		if d.Presente {
			fmt.Printf("    %s\n", d.Percorso)
		} else {
			if d.Comando != "" {
				fmt.Printf("    %s\n", d.Comando)
			}
			if d.Nota != "" {
				fmt.Printf("    %s\n", i18n.T("ui."+d.Nota))
			}
		}
	}
	finoA := deps.Consigliata
	if len(args) > 0 && args[0] == "--all" {
		finoA = deps.Facoltativa
	}
	if c := deps.Mancanti(l, finoA); len(c) > 0 {
		fmt.Println("\n" + i18n.T("ui.deps_comandi"))
		for _, x := range c {
			fmt.Println("  " + x)
		}
	} else {
		fmt.Println("\n" + i18n.T("ui.deps_tutto"))
	}
	return nil
}
