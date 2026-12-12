// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Le chiavi API delle fonti: variabile d'ambiente MORRIGAN_KEY_<FONTE> o
// file <configurazione>/keys/<fonte> con permessi 600. Non finiscono mai
// nei report, nei pacchetti esportati o nelle risposte dell'API locale.

package osint

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// FonteChiave: una fonte che usa una chiave.
type FonteChiave struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`      // dove si ottiene
	Required bool   `json:"required"` // il modulo non gira senza
	Set      bool   `json:"set"`
	FromEnv  bool   `json:"from_env,omitempty"`
}

// Fonti con chiave.
var FontiChiave = []FonteChiave{
	{ID: "certspotter", Name: "Cert Spotter", URL: "https://sslmate.com/signup?for=ct_search_api"},
	{ID: "censys", Name: "Censys", URL: "https://accounts.censys.io/settings/personal-access-tokens", Required: true},
	{ID: "hibp", Name: "Have I Been Pwned", URL: "https://haveibeenpwned.com/API/Key", Required: true},
}

var reChiave = regexp.MustCompile(`^[A-Za-z0-9._:\-+/=]{8,256}$`)

func fileChiave(dir, id string) string { return filepath.Join(dir, "keys", id) }

func varChiave(id string) string { return "MORRIGAN_KEY_" + strings.ToUpper(id) }

// Key: la chiave di una fonte ("" se non c'è).
func Key(dir, id string) string {
	if k := strings.TrimSpace(os.Getenv(varChiave(id))); k != "" {
		return k
	}
	b, _ := os.ReadFile(fileChiave(dir, id))
	return strings.TrimSpace(string(b))
}

// SetKey salva (o, vuota, toglie) la chiave di una fonte.
func SetKey(dir, id, k string) error {
	trovata := false
	for _, f := range FontiChiave {
		trovata = trovata || f.ID == id
	}
	if !trovata {
		return i18n.Errorf("unknown source: %s", id)
	}
	p := fileChiave(dir, id)
	k = strings.TrimSpace(k)
	if k == "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if !reChiave.MatchString(k) {
		return i18n.Errorf("invalid API key")
	}
	return scriviFile(p, []byte(k+"\n"), 0o600)
}

// Keys: lo stato delle chiavi (mai il loro valore).
func Keys(dir string) []FonteChiave {
	out := make([]FonteChiave, len(FontiChiave))
	for i, f := range FontiChiave {
		f.Set = Key(dir, f.ID) != ""
		f.FromEnv = os.Getenv(varChiave(f.ID)) != ""
		out[i] = f
	}
	return out
}
