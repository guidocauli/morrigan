// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
package i18n

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Ogni chiave inglese ha la sua traduzione italiana e viceversa.
func TestCataloghiAllineati(t *testing.T) {
	en, it := All("en"), All("it")
	if len(en) == 0 || len(it) == 0 {
		t.Fatal("cataloghi vuoti")
	}
	for k := range en {
		if _, ok := it[k]; !ok {
			t.Errorf("manca in it: %s", k)
		}
	}
	for k := range it {
		if _, ok := en[k]; !ok && len(k) > 4 && k[:4] != "msg." {
			t.Errorf("manca in en: %s", k)
		}
	}
}

func TestTraduzione(t *testing.T) {
	Set("it", "")
	if got := T("cli.form", "x"); got != "uso: morrigan x" {
		t.Errorf("cli.form: %q", got)
	}
	if got := Msg("not installed"); got != "non installato" {
		t.Errorf("msg: %q", got)
	}
	// chiave assente: l'inglese, poi la chiave
	if got := T("ui.inesistente"); got != "ui.inesistente" {
		t.Errorf("chiave assente: %q", got)
	}
	Set("en", "")
	if got := Msg("not installed"); got != "not installed" {
		t.Errorf("en msg: %q", got)
	}
}

// Una lingua dell'utente si aggiunge e vince sulle chiavi Default.
func TestLinguaUtente(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "it.toml"), []byte("[cli]\nform = \"sintassi: %s\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	Set("it", d)
	defer Set("en", "")
	if got := T("cli.form", "y"); got != "sintassi: y" {
		t.Errorf("lingua utente: %q", got)
	}
}

func TestAdatta(t *testing.T) {
	if g := fmt.Sprintf("%s e %d · %.1f%%", adatta("%s e %d · %.1f%%", []any{3, 4, 2.5})...); g != "3 e 4 · 2.5%" {
		t.Fatal(g)
	}
	if g := fmt.Sprintf("solo %s", adatta("solo %s", []any{"uno", "due"})...); g != "solo uno" {
		t.Fatal(g)
	}
}
