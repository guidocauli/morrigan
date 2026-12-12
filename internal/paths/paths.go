// Package paths: le cartelle di Morrigan su ogni sistema.
//
//	configurazione  Linux/BSD ~/.config/morrigan · macOS ~/Library/Application Support/Morrigan
//	                Windows %APPDATA%\Morrigan
//	dati (storico)  Linux/BSD ~/.local/state/morrigan · macOS …/Application Support/Morrigan/State
//	                Windows %LOCALAPPDATA%\Morrigan
//	cache           la cache utente del sistema + morrigan
//
// MORRIGAN_CONFIG, MORRIGAN_DATA e MORRIGAN_CACHE le sostituiscono (prove,
// installazioni portatili).
//
// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
package paths

import (
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func home() string {
	h, _ := os.UserHomeDir()
	return h
}

// nome della cartella: maiuscolo dove le app usano nomi da mostrare
func nome() string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return "Morrigan"
	}
	return "morrigan"
}

// ConfigDir: dispositivi noti, scan programmati, chiavi API, perimetri, recipe.
func ConfigDir() string {
	if d := os.Getenv("MORRIGAN_CONFIG"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = filepath.Join(home(), ".config")
	}
	return filepath.Join(d, nome())
}

// DataDir: storico degli scan e stato del pianificatore.
func DataDir() string {
	if d := os.Getenv("MORRIGAN_DATA"); d != "" {
		return d
	}
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "Morrigan")
		}
		return filepath.Join(ConfigDir(), "State")
	case "darwin":
		return filepath.Join(ConfigDir(), "State")
	}
	d := os.Getenv("XDG_STATE_HOME")
	if d == "" {
		d = filepath.Join(home(), ".local", "state")
	}
	return filepath.Join(d, "morrigan")
}

// CacheDir: risposte di NVD e OSV, database scaricati.
func CacheDir() string {
	if d := os.Getenv("MORRIGAN_CACHE"); d != "" {
		return d
	}
	d, err := os.UserCacheDir()
	if err != nil {
		d = filepath.Join(home(), ".cache")
	}
	return filepath.Join(d, nome())
}

// ImportFromCoreWM copia, una volta sola, i dati di quando Morrigan era
// dentro Core:WM (Linux e BSD): storico e configurazione. Non tocca gli
// originali e non sovrascrive niente. Restituisce quanti file ha copiato.
func ImportFromCoreWM() int {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return 0
	}
	segno := filepath.Join(ConfigDir(), ".importato-da-corewm")
	if _, err := os.Stat(segno); err == nil {
		return 0
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(home(), ".config")
	}
	stato := os.Getenv("XDG_STATE_HOME")
	if stato == "" {
		stato = filepath.Join(home(), ".local", "state")
	}
	n := copiaAlbero(filepath.Join(cfg, "corewm", "morrigan"), ConfigDir())
	n += copiaAlbero(filepath.Join(stato, "corewm", "morrigan"), DataDir())
	if os.MkdirAll(ConfigDir(), 0o700) == nil {
		_ = os.WriteFile(segno, nil, 0o600)
	}
	return n
}

// copiaAlbero copia i file di da in a, senza sovrascrivere quelli che ci sono.
func copiaAlbero(da, a string) int {
	n := 0
	_ = filepath.WalkDir(da, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(da, p)
		if err != nil {
			return nil
		}
		dest := filepath.Join(a, rel)
		if d.IsDir() {
			_ = os.MkdirAll(dest, 0o700)
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if _, err := os.Stat(dest); err == nil {
			return nil
		}
		if copia(p, dest) == nil {
			n++
		}
		return nil
	})
	return n
}

func copia(da, a string) error {
	in, err := os.Open(da)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(a, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(a)
		return err
	}
	return out.Close()
}

// ReportDir: dove si scrivono i report. Su Linux e BSD la cartella
// Documenti di XDG, su Windows e macOS Documents; altrimenti la home.
func ReportDir() string {
	h, _ := os.UserHomeDir()
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		if out, err := exec.Command("xdg-user-dir", "DOCUMENTS").Output(); err == nil {
			if d := strings.TrimSpace(string(out)); d != "" && d != h {
				return filepath.Join(d, "Morrigan")
			}
		}
	}
	if d := filepath.Join(h, "Documents"); cartella(d) {
		return filepath.Join(d, "Morrigan")
	}
	return filepath.Join(h, "Morrigan")
}

func cartella(d string) bool {
	fi, err := os.Stat(d)
	return err == nil && fi.IsDir()
}
