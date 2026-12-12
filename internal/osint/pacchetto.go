// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// I pacchetti .morrigan: un archivio tar con perimetri e recipe (e un
// manifesto con la versione del formato), per passare una configurazione a
// un'altra macchina. Le chiavi API non entrano mai. L'importazione prima
// prepara un piano (cosa si aggiunge, cosa si sostituisce), poi lo applica.

package osint

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// SchemaPacchetto: la versione del formato dei pacchetti.
const SchemaPacchetto = 1

// Manifesto del pacchetto.
type Manifesto struct {
	SchemaVersion int       `json:"schema_version"`
	Created       time.Time `json:"created"`
	Morrigan      string    `json:"morrigan"`
	Perimeters    []string  `json:"perimeters"`
	Recipes       []string  `json:"recipes"`
}

// Esporta scrive un pacchetto con i perimetri e le recipe indicati (tutti
// se le liste sono vuote); restituisce quante voci contiene.
func Esporta(dir, file string, perimetri, recipe []string) (int, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	m := Manifesto{SchemaVersion: SchemaPacchetto, Created: time.Now().UTC(), Morrigan: Version}
	scrivi := func(nome string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: nome, Mode: 0o644, Size: int64(len(b)), ModTime: time.Now()}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	tutti := len(perimetri) == 0 && len(recipe) == 0
	var lp []*Perimeter
	if tutti {
		lp = Perimeters(dir)
	} else {
		for _, n := range perimetri {
			p, err := LoadPerimeter(dir, n)
			if err != nil {
				return 0, err
			}
			lp = append(lp, p)
		}
	}
	for _, p := range lp {
		var b bytes.Buffer
		if err := toml.NewEncoder(&b).Encode(p); err != nil {
			return 0, err
		}
		if err := scrivi("perimeters/"+p.Name+".toml", b.Bytes()); err != nil {
			return 0, err
		}
		m.Perimeters = append(m.Perimeters, p.Name)
	}
	var lr []Recipe
	if tutti {
		for _, r := range Recipes(dir) {
			if !r.Builtin {
				lr = append(lr, r)
			}
		}
	} else {
		for _, n := range recipe {
			r, err := LoadRecipe(dir, n)
			if err != nil {
				return 0, err
			}
			lr = append(lr, *r)
		}
	}
	for _, r := range lr {
		var b bytes.Buffer
		if err := toml.NewEncoder(&b).Encode(r); err != nil {
			return 0, err
		}
		if err := scrivi("recipes/"+r.Name+".toml", b.Bytes()); err != nil {
			return 0, err
		}
		m.Recipes = append(m.Recipes, r.Name)
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := scrivi("manifest.json", mb); err != nil {
		return 0, err
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if err := os.WriteFile(file, buf.Bytes(), 0o644); err != nil {
		return 0, err
	}
	return len(m.Perimeters) + len(m.Recipes), nil
}

// VocePiano: una voce dell'importazione.
type VocePiano struct {
	Kind    string `json:"kind"` // perimeter, recipe
	Name    string `json:"name"`
	Replace bool   `json:"replace"` // c'è già e verrà sostituita
	dati    any
}

// Piano: cosa farà l'importazione.
type Piano struct {
	Manifest Manifesto   `json:"manifest"`
	Voci     []VocePiano `json:"items"`
}

// MaxPacchetto: un pacchetto più grande si rifiuta.
const MaxPacchetto = 16 << 20

// PianoImport legge e controlla un pacchetto senza cambiare nulla.
func PianoImport(dir, file string) (*Piano, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return LeggiPacchetto(dir, io.LimitReader(f, MaxPacchetto))
}

// LeggiPacchetto: il piano da un pacchetto (per l'API).
func LeggiPacchetto(dir string, r io.Reader) (*Piano, error) {
	tr := tar.NewReader(r)
	pl := &Piano{}
	manifesto := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, i18n.Errorf("not a Morrigan package: %v", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, err
		}
		nome := path.Clean(h.Name)
		base := strings.TrimSuffix(path.Base(nome), ".toml")
		switch {
		case nome == "manifest.json":
			if err := json.Unmarshal(b, &pl.Manifest); err != nil {
				return nil, i18n.Errorf("not a Morrigan package: %v", err)
			}
			manifesto = true
		case strings.HasPrefix(nome, "perimeters/") && strings.HasSuffix(nome, ".toml"):
			p, err := ParsePerimeter(b, base)
			if err != nil {
				return nil, err
			}
			_, e := LoadPerimeter(dir, p.Name)
			pl.Voci = append(pl.Voci, VocePiano{Kind: "perimeter", Name: p.Name, Replace: e == nil, dati: p})
		case strings.HasPrefix(nome, "recipes/") && strings.HasSuffix(nome, ".toml"):
			rc, err := ParseRecipe(b, base)
			if err != nil {
				return nil, err
			}
			_, e := os.Stat(path.Join(CartellaRecipe(dir), rc.Name+".toml"))
			pl.Voci = append(pl.Voci, VocePiano{Kind: "recipe", Name: rc.Name, Replace: e == nil, dati: rc})
		}
	}
	if !manifesto {
		return nil, i18n.Errorf("not a Morrigan package: %v", "manifest.json")
	}
	if pl.Manifest.SchemaVersion > SchemaPacchetto {
		return nil, i18n.Errorf("%s: format version %d is newer than this Morrigan (%d): update Morrigan", "manifest.json", pl.Manifest.SchemaVersion, SchemaPacchetto)
	}
	return pl, nil
}

// Importa applica un piano.
func Importa(dir string, pl *Piano) error {
	for _, v := range pl.Voci {
		switch x := v.dati.(type) {
		case *Perimeter:
			// la conferma dei moduli attivi non viaggia: va data su questa macchina
			x.ActiveConfirmed = false
			if err := SavePerimeter(dir, x); err != nil {
				return err
			}
		case *Recipe:
			if err := SaveRecipe(dir, x); err != nil {
				return err
			}
		}
	}
	return nil
}
