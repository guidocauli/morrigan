// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Le recipe: uno scan descritto in un file TOML (perimetro e moduli per la
// superficie esterna, fonti e periodo per gli accessi, o uno scan classico)
// con cadenza, notifiche, report e webhook. Quelle con una cadenza le
// esegue «morrigan run-scheduled» dal timer del sistema, come gli scan
// programmati; lo stato delle esecuzioni sta nello stato di Morrigan, non
// nella configurazione (il file della recipe non cambia da solo).

package osint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// SchemaRecipe: la versione del formato delle recipe.
const SchemaRecipe = 1

// Recipe: uno scan ripetibile.
type Recipe struct {
	SchemaVersion int    `toml:"schema_version" json:"schema_version"`
	Name          string `toml:"name" json:"name"`
	Description   string `toml:"description,omitempty" json:"description,omitempty"`
	// Purpose: lo scopo scelto nel wizard (new_domain, mail, exposure,
	// access, custom): decide i moduli suggeriti
	Purpose string `toml:"purpose,omitempty" json:"purpose,omitempty"`
	// Kind: external (default), access, ports, local, arp
	Kind string `toml:"kind,omitempty" json:"kind,omitempty"`
	// superficie esterna
	Perimeter string   `toml:"perimeter,omitempty" json:"perimeter,omitempty"`
	Modules   []string `toml:"modules,omitempty" json:"modules,omitempty"`
	Active    bool     `toml:"active,omitempty" json:"active,omitempty"`
	// accessi: fonti (vuoto: tutte) e giorni da leggere
	Sources []string `toml:"sources,omitempty" json:"sources,omitempty"`
	Days    int      `toml:"days,omitempty" json:"days,omitempty"`
	// scan classici
	Target  string `toml:"target,omitempty" json:"target,omitempty"`
	Profile string `toml:"profile,omitempty" json:"profile,omitempty"`
	Ports   string `toml:"ports,omitempty" json:"ports,omitempty"`
	// Every: minuti tra due esecuzioni (0: solo a mano)
	Every  int  `toml:"every,omitempty" json:"every,omitempty"`
	Notify bool `toml:"notify" json:"notify"`
	// Report: html, json o "" (nessuno) in Documenti/Morrigan a ogni esecuzione
	Report string `toml:"report,omitempty" json:"report,omitempty"`
	// Webhook: URL chiamato con i cambiamenti a fine esecuzione (POST JSON)
	Webhook string `toml:"webhook,omitempty" json:"webhook,omitempty"`
	// Builtin: una recipe predefinita (non sta su disco)
	Builtin bool `toml:"-" json:"builtin,omitempty"`
}

// Cadenze ammesse (come gli scan programmati, più nessuna).
var Cadenze = []int{0, 15, 60, 360, 1440, 10080}

// Predefinite: le recipe pronte (senza perimetro: lo sceglie chi le usa).
func Predefinite() []Recipe {
	return []Recipe{
		{Name: "new-domain", Purpose: "new_domain", Kind: audit.KindExternal, Notify: true, Report: "html", Builtin: true,
			Modules: []string{"subdomains", "dns", "networks", "mail", "exposure", "lookalikes", "breaches"}},
		{Name: "weekly-mail", Purpose: "mail", Kind: audit.KindExternal, Every: 10080, Notify: true, Builtin: true,
			Modules: []string{"dns", "mail"}},
		{Name: "exposure", Purpose: "exposure", Kind: audit.KindExternal, Notify: true, Report: "html", Builtin: true,
			Modules: []string{"subdomains", "dns", "networks", "exposure", "tls"}, Active: true},
		{Name: "ssh-access", Purpose: "access", Kind: audit.KindAccess, Days: 7, Every: 1440, Notify: true, Builtin: true},
	}
}

// ModuliPerScopo: i moduli suggeriti dal wizard per uno scopo.
func ModuliPerScopo(scopo string) []string {
	switch scopo {
	case "new_domain":
		return []string{"subdomains", "dns", "networks", "mail", "exposure", "lookalikes", "breaches"}
	case "mail":
		return []string{"dns", "mail"}
	case "exposure":
		return []string{"subdomains", "dns", "networks", "exposure", "tls"}
	}
	return nil
}

// Normalize controlla una recipe.
func (r *Recipe) Normalize() error {
	if !ValidName(r.Name) {
		return i18n.Errorf("invalid name: %s", r.Name)
	}
	if r.SchemaVersion == 0 {
		r.SchemaVersion = SchemaRecipe
	}
	if r.SchemaVersion > SchemaRecipe {
		return i18n.Errorf("%s: format version %d is newer than this Morrigan (%d): update Morrigan", r.Name, r.SchemaVersion, SchemaRecipe)
	}
	r.SchemaVersion = SchemaRecipe
	if r.Kind == "" {
		r.Kind = audit.KindExternal
	}
	switch r.Kind {
	case audit.KindExternal:
		for _, m := range r.Modules {
			if ModuloPer(m) == nil {
				return i18n.Errorf("unknown module: %s", m)
			}
		}
	case audit.KindAccess:
		if r.Days < 0 || r.Days > 365 {
			return i18n.Errorf("days must be between 1 and 365")
		}
	case audit.KindPorts, audit.KindARP, audit.KindLocal:
	default:
		return i18n.Errorf("unknown scan type: %s (arp, ports, local, external, access)", r.Kind)
	}
	ok := false
	for _, c := range Cadenze {
		ok = ok || c == r.Every
	}
	if !ok {
		return i18n.Errorf("invalid interval: %d minutes (15, 60, 360, 1440, 10080)", r.Every)
	}
	switch r.Report {
	case "", "html", "json":
	default:
		return i18n.Errorf("invalid report format: %s (html, json)", r.Report)
	}
	if r.Webhook != "" {
		u, err := url.Parse(r.Webhook)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return i18n.Errorf("invalid webhook URL: %s", r.Webhook)
		}
	}
	return nil
}

// CartellaRecipe: dove stanno le recipe.
func CartellaRecipe(dir string) string { return filepath.Join(dir, "recipes") }

// LoadRecipe: una recipe salvata o predefinita.
func LoadRecipe(dir, nome string) (*Recipe, error) {
	if !ValidName(nome) {
		return nil, i18n.Errorf("invalid name: %s", nome)
	}
	b, err := os.ReadFile(filepath.Join(CartellaRecipe(dir), nome+".toml"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			for _, r := range Predefinite() {
				if r.Name == nome {
					r := r
					return &r, nil
				}
			}
			return nil, i18n.Errorf("recipe %s not found", nome)
		}
		return nil, err
	}
	return ParseRecipe(b, nome)
}

// ParseRecipe: una recipe da TOML (o JSON).
func ParseRecipe(b []byte, nome string) (*Recipe, error) {
	var r Recipe
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
		if err := json.Unmarshal(t, &r); err != nil {
			return nil, err
		}
	} else if _, err := toml.Decode(string(b), &r); err != nil {
		return nil, fmt.Errorf("%s: %w", nome, err)
	}
	if r.Name == "" {
		r.Name = nome
	}
	if err := r.Normalize(); err != nil {
		return nil, err
	}
	return &r, nil
}

// SaveRecipe scrive una recipe.
func SaveRecipe(dir string, r *Recipe) error {
	if err := r.Normalize(); err != nil {
		return err
	}
	r.Builtin = false
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# Morrigan — recipe %s\n", r.Name)
	if err := toml.NewEncoder(&buf).Encode(r); err != nil {
		return err
	}
	return scriviFile(filepath.Join(CartellaRecipe(dir), r.Name+".toml"), buf.Bytes(), 0o644)
}

// Recipes: le recipe salvate, poi le predefinite non ridefinite.
func Recipes(dir string) []Recipe {
	l, _ := filepath.Glob(filepath.Join(CartellaRecipe(dir), "*.toml"))
	sort.Strings(l)
	var out []Recipe
	nomi := map[string]bool{}
	for _, f := range l {
		n := strings.TrimSuffix(filepath.Base(f), ".toml")
		if r, err := LoadRecipe(dir, n); err == nil {
			out = append(out, *r)
			nomi[n] = true
		}
	}
	for _, r := range Predefinite() {
		if !nomi[r.Name] {
			out = append(out, r)
		}
	}
	return out
}

// DeleteRecipe toglie una recipe salvata.
func DeleteRecipe(dir, nome string) error {
	if !ValidName(nome) {
		return i18n.Errorf("invalid name: %s", nome)
	}
	err := os.Remove(filepath.Join(CartellaRecipe(dir), nome+".toml"))
	if errors.Is(err, os.ErrNotExist) {
		return i18n.Errorf("recipe %s not found", nome)
	}
	return err
}

// --- esecuzione ------------------------------------------------------------------

// StatoRecipe: l'ultima esecuzione di una recipe.
type StatoRecipe struct {
	Last    time.Time `json:"last,omitempty"`
	LastID  string    `json:"last_id,omitempty"`
	LastErr string    `json:"last_error,omitempty"`
}

func fileStato() string { return filepath.Join(paths.DataDir(), "recipes-state.json") }

// StatiRecipe: lo stato di tutte le recipe.
func StatiRecipe() map[string]StatoRecipe {
	m := map[string]StatoRecipe{}
	b, err := os.ReadFile(fileStato())
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func salvaStato(nome string, st StatoRecipe) {
	m := StatiRecipe()
	m[nome] = st
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = scriviFile(fileStato(), b, 0o600)
}

// Opzioni di un'esecuzione (la recipe può chiedere un perimetro).
type OpzioniRecipe struct {
	Perimeter string // per le predefinite senza perimetro
	Scheduled bool
	Progress  func(float64, string)
}

// RunRecipe esegue una recipe: scan, stato, report, notifica e webhook.
func RunRecipe(ctx context.Context, dir, nome string, o OpzioniRecipe) (*audit.Scan, error) {
	r, err := LoadRecipe(dir, nome)
	if err != nil {
		return nil, err
	}
	opz := audit.Options{Kind: r.Kind, Dir: dir, Recipe: r.Name, Scheduled: o.Scheduled, Progress: o.Progress}
	switch r.Kind {
	case audit.KindExternal:
		opz.Target, opz.Modules, opz.Active = r.Perimeter, r.Modules, r.Active
		if o.Perimeter != "" {
			opz.Target = o.Perimeter
		}
		if opz.Target == "" {
			return nil, i18n.Errorf("recipe %s has no perimeter: choose one", r.Name)
		}
	case audit.KindAccess:
		giorni := r.Days
		if giorni <= 0 {
			giorni = 7
		}
		opz.Since = time.Now().AddDate(0, 0, -giorni)
		opz.Modules = r.Sources
	default:
		opz.Target, opz.Profile, opz.Ports = r.Target, r.Profile, r.Ports
	}
	s, err := audit.Run(ctx, opz)
	st := StatoRecipe{Last: time.Now()}
	if s != nil {
		st.LastID = s.ID
	}
	if err != nil {
		st.LastErr = err.Error()
	}
	if !errors.Is(err, audit.ErrCancelled) && ctx.Err() == nil {
		salvaStato(r.Name, st)
	}
	if err != nil || s == nil {
		return s, err
	}
	if r.Report != "" {
		_ = scriviReport(s, r.Report)
	}
	if r.Notify && o.Scheduled {
		audit.NotifyChanges(s)
	}
	if r.Webhook != "" {
		if e := chiamaWebhook(ctx, r, s); e != nil && s.Error == "" {
			st.LastErr = e.Error()
			salvaStato(r.Name, st)
		}
	}
	return s, nil
}

func scriviReport(s *audit.Scan, formato string) error {
	var b []byte
	var err error
	if formato == "json" {
		b, err = audit.ReportJSON(s)
	} else {
		b, err = audit.ReportHTML(s)
	}
	if err != nil {
		return err
	}
	return scriviFile(filepath.Join(paths.ReportDir(), audit.ReportName(s, formato)), b, 0o644)
}

// chiamaWebhook: POST con il riepilogo e i cambiamenti (niente chiavi).
func chiamaWebhook(ctx context.Context, r *Recipe, s *audit.Scan) error {
	corpo := map[string]any{
		"schema_version": 1, "recipe": r.Name, "scan": s.Summarize(), "changes": s.Changes, "findings": s.Findings,
	}
	b, _ := json.Marshal(corpo)
	ctx, annulla := context.WithTimeout(ctx, 20*time.Second)
	defer annulla()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Webhook, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("webhook: HTTP %d", res.StatusCode)
	}
	return nil
}

// RunScheduledRecipes: le recipe con una cadenza scadute (dal timer).
func RunScheduledRecipes(ctx context.Context, dir string) (int, error) {
	stati := StatiRecipe()
	n := 0
	for _, r := range Recipes(dir) {
		if r.Every <= 0 || r.Builtin {
			continue
		}
		if st, ok := stati[r.Name]; ok && time.Since(st.Last) < time.Duration(r.Every)*time.Minute {
			continue
		}
		if _, err := RunRecipe(ctx, dir, r.Name, OpzioniRecipe{Scheduled: true}); err != nil && errors.Is(err, audit.ErrCancelled) {
			return n, err
		}
		n++
	}
	return n, nil
}
