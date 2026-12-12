// Morrigan — l'auditor di sicurezza: scoperta della LAN, port scan, audit
// della macchina, CVE, storico con i cambiamenti, report, scan programmati.
//
//	morrigan [--json] [--lang CODICE] COMANDO [ARGOMENTI]
//	morrigan gui                     l'interfaccia grafica (morrigan-gui)
//	morrigan version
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
		case "timer":
			return cmdTimer(args[1:])
		}
		switch args[0] {
		case "geo":
			return cmdGeo(dir, args)
		case "logs":
			return cmdLogs(args)
		}
		if comandiOSINT[args[0]] {
			return cmdOSINT(dir, args)
		}
	}
	return cmdAudit(dir, args)
}

// avviaGUI lancia morrigan-gui (accanto a questo eseguibile o nel PATH).
func avviaGUI(args []string) error {
	nome := "morrigan-gui"
	if runtime.GOOS == "windows" {
		nome += ".exe"
	}
	p := nome
	if exe, err := os.Executable(); err == nil {
		if q := filepath.Join(filepath.Dir(exe), nome); fileEsiste(q) {
			p = q
		}
	}
	c := exec.Command(p, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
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
