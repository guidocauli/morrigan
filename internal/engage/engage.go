// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Package engage: gli incarichi di lavoro (engagement). Un incarico ha un
// perimetro autorizzato (bersagli ammessi ed esclusi), il riferimento
// dell'autorizzazione e il periodo; finché è attivo ogni scan viene
// controllato contro il perimetro, registrato nel registro delle azioni
// (una catena di impronte SHA-256, così una riga tolta o cambiata si vede) e
// i suoi rilievi entrano nell'elenco dell'incarico con il loro ciclo di vita.
//
// Tutto sta in paths.DataDir()/engagements/<id>/:
//
//	engagement.json  definizione dell'incarico
//	log.jsonl        registro delle azioni, una riga per azione
//	findings.json    rilievi
//
// L'incarico attivo è in paths.ConfigDir()/engagement (solo l'id).
package engage

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// Tipi di incarico.
const (
	KindAudit  = "audit"  // verifica di conformità o di sicurezza
	KindBlue   = "blue"   // difesa: monitoraggio, risposta, rafforzamento
	KindRed    = "red"    // verifica offensiva autorizzata
	KindPurple = "purple" // red e blue insieme
)

// Kinds: i tipi ammessi, nell'ordine in cui si mostrano.
var Kinds = []string{KindAudit, KindBlue, KindRed, KindPurple}

// Stati dell'incarico.
const (
	Open   = "open"
	Paused = "paused" // sospeso: attivo, ma ogni scan viene fermato
	Closed = "closed"
)

// Engagement è un incarico.
type Engagement struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Client string `json:"client,omitempty"`
	// chi ha autorizzato, con quale documento (contratto, ticket, mail)
	AuthorizedBy  string `json:"authorized_by,omitempty"`
	Authorization string `json:"authorization,omitempty"`
	// periodo autorizzato (zero: senza limite da quel lato)
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// perimetro: indirizzi, reti CIDR, intervalli a-b, nomi e domini
	// (un dominio comprende i suoi sottodomini)
	Scope   []string `json:"scope,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// regole di ingaggio: orari, tecniche ammesse, contatti d'emergenza
	Rules string `json:"rules,omitempty"`
	// regole applicate agli scan: giorni (1 lunedì … 7 domenica; vuoto
	// tutti) e ore (09:00-18:00, anche a cavallo della mezzanotte; vuoto
	// sempre), profili del port scan ammessi (vuoto tutti), niente scan con
	// i privilegi, niente moduli attivi della superficie esterna, ritmo di
	// nmap (pacchetti al secondo, modello di tempi 2-4)
	Days          []int     `json:"days,omitempty"`
	Hours         string    `json:"hours,omitempty"`
	Profiles      []string  `json:"profiles,omitempty"`
	NoPrivileged  bool      `json:"no_privileged,omitempty"`
	NoActiveOSINT bool      `json:"no_active_osint,omitempty"`
	MaxRate       int       `json:"max_rate,omitempty"`
	Timing        string    `json:"timing,omitempty"`
	Notes         string    `json:"notes,omitempty"`
	Status        string    `json:"status"`
	Created       time.Time `json:"created"`
	Closed        time.Time `json:"closed,omitzero"`
}

var reID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)

// ValidID controlla l'identificativo (finisce in un nome di cartella).
func ValidID(id string) bool { return reID.MatchString(id) && !strings.Contains(id, "..") }

// Slug ricava un identificativo dal nome.
func Slug(nome string) string {
	var b strings.Builder
	trattino := false
	for _, r := range strings.ToLower(nome) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			trattino = false
		case strings.ContainsRune("àáâä", r):
			b.WriteByte('a')
		case strings.ContainsRune("èéêë", r):
			b.WriteByte('e')
		case strings.ContainsRune("ìíîï", r):
			b.WriteByte('i')
		case strings.ContainsRune("òóôö", r):
			b.WriteByte('o')
		case strings.ContainsRune("ùúûü", r):
			b.WriteByte('u')
		default:
			if b.Len() > 0 && !trattino {
				b.WriteByte('-')
				trattino = true
			}
		}
		if b.Len() >= 40 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "incarico"
	}
	return s
}

// --- cartelle ---------------------------------------------------------------

func baseDir() string { return filepath.Join(paths.DataDir(), "engagements") }

func dir(id string) string { return filepath.Join(baseDir(), id) }

func activePath() string { return filepath.Join(paths.ConfigDir(), "engagement") }

// Dir: la cartella dell'incarico (allegati, report).
func Dir(id string) string { return dir(id) }

// --- utente e macchina ------------------------------------------------------

// Operatore: chi esegue le azioni (utente@macchina).
func Operatore() string {
	n := ""
	if u, err := user.Current(); err == nil {
		n = u.Username
		// Windows: DOMINIO\utente
		if i := strings.LastIndexByte(n, '\\'); i >= 0 {
			n = n[i+1:]
		}
	}
	if n == "" {
		n = os.Getenv("USER")
	}
	h, _ := os.Hostname()
	if h != "" {
		return n + "@" + h
	}
	return n
}

// --- definizione --------------------------------------------------------------

// Validate controlla e ripulisce un incarico.
func Validate(e *Engagement) error {
	e.ID = strings.TrimSpace(e.ID)
	e.Name = strings.TrimSpace(e.Name)
	if e.Name == "" {
		return i18n.Errorf("the engagement needs a name")
	}
	if e.ID == "" {
		e.ID = Slug(e.Name)
	}
	if !ValidID(e.ID) {
		return i18n.Errorf("invalid engagement id: %s (lowercase letters, digits, . _ -)", e.ID)
	}
	if e.Kind == "" {
		e.Kind = KindAudit
	}
	ok := false
	for _, k := range Kinds {
		ok = ok || k == e.Kind
	}
	if !ok {
		return i18n.Errorf("unknown engagement type: %s (audit, blue, red, purple)", e.Kind)
	}
	if !e.From.IsZero() && !e.To.IsZero() && e.To.Before(e.From) {
		return i18n.Errorf("the end of the period comes before the start")
	}
	var err error
	if e.Scope, err = pulisciPerimetro(e.Scope); err != nil {
		return err
	}
	if e.Exclude, err = pulisciPerimetro(e.Exclude); err != nil {
		return err
	}
	if len(e.Scope) == 0 {
		return i18n.Errorf("the scope is empty: add at least one address, network or domain")
	}
	if err := validaRegole(e); err != nil {
		return err
	}
	if e.Status == "" {
		e.Status = Open
	}
	return nil
}

func pulisciPerimetro(l []string) ([]string, error) {
	var out []string
	visti := map[string]bool{}
	for _, v := range l {
		for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';' }) {
			x = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(x), "."))
			if x == "" || visti[x] {
				continue
			}
			if _, err := ParseVoce(x); err != nil {
				return nil, err
			}
			visti[x] = true
			out = append(out, x)
		}
	}
	return out, nil
}

// Save scrive l'incarico (nuovo o modificato) e registra l'azione.
func Save(e *Engagement) error {
	if err := Validate(e); err != nil {
		return err
	}
	prima, errPrima := Load(e.ID)
	nuovo := errPrima != nil
	if nuovo && e.Created.IsZero() {
		e.Created = time.Now()
	}
	if !nuovo {
		e.Created = prima.Created
	}
	if err := os.MkdirAll(dir(e.ID), 0o700); err != nil {
		return err
	}
	if err := scriviJSON(filepath.Join(dir(e.ID), "engagement.json"), e); err != nil {
		return err
	}
	if nuovo {
		return Record(e.ID, Action{Action: ActCreate, Detail: e.Name,
			Data: map[string]string{"kind": e.Kind, "scope": strings.Join(e.Scope, " "), "exclude": strings.Join(e.Exclude, " "), "authorization": e.Authorization}})
	}
	if strings.Join(prima.Scope, " ") != strings.Join(e.Scope, " ") || strings.Join(prima.Exclude, " ") != strings.Join(e.Exclude, " ") {
		if err := Record(e.ID, Action{Action: ActScope,
			Data: map[string]string{"scope": strings.Join(e.Scope, " "), "exclude": strings.Join(e.Exclude, " ")}}); err != nil {
			return err
		}
	}
	if prima.Status != e.Status {
		a := map[string]string{Closed: ActClose, Paused: ActPause}[e.Status]
		if e.Status == Open {
			a = ActReopen
			if prima.Status == Paused {
				a = ActResume
			}
		}
		return Record(e.ID, Action{Action: a})
	}
	if prima.RulesText() != e.RulesText() {
		if err := Record(e.ID, Action{Action: ActEdit, Detail: e.RulesText(), Data: map[string]string{"rules": "changed"}}); err != nil {
			return err
		}
	}
	if prima.Name != e.Name || prima.Rules != e.Rules || prima.Authorization != e.Authorization || prima.AuthorizedBy != e.AuthorizedBy ||
		!prima.From.Equal(e.From) || !prima.To.Equal(e.To) || prima.Client != e.Client || prima.Kind != e.Kind || prima.Notes != e.Notes {
		return Record(e.ID, Action{Action: ActEdit, Detail: e.Name})
	}
	return nil
}

// Load legge un incarico.
func Load(id string) (*Engagement, error) {
	if !ValidID(id) {
		return nil, i18n.Errorf("invalid engagement id: %s (lowercase letters, digits, . _ -)", id)
	}
	b, err := os.ReadFile(filepath.Join(dir(id), "engagement.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, i18n.Errorf("no engagement %s", id)
		}
		return nil, err
	}
	var e Engagement
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// List elenca gli incarichi: aperti prima, poi dal più recente.
func List() []*Engagement {
	m, _ := filepath.Glob(filepath.Join(baseDir(), "*", "engagement.json"))
	var l []*Engagement
	for _, p := range m {
		if e, err := Load(filepath.Base(filepath.Dir(p))); err == nil {
			l = append(l, e)
		}
	}
	sort.SliceStable(l, func(i, j int) bool {
		if (l[i].Status == Closed) != (l[j].Status == Closed) {
			return l[j].Status == Closed
		}
		return l[i].Created.After(l[j].Created)
	})
	return l
}

// Close chiude un incarico (se è quello attivo, nessuno resta attivo).
func Close(id string) error {
	e, err := Load(id)
	if err != nil {
		return err
	}
	if e.Status == Closed {
		return nil
	}
	e.Status, e.Closed = Closed, time.Now()
	if err := Save(e); err != nil {
		return err
	}
	if Active() == id {
		return SetActive("")
	}
	return nil
}

// Reopen riapre un incarico chiuso.
func Reopen(id string) error {
	e, err := Load(id)
	if err != nil {
		return err
	}
	if e.Status != Closed {
		return nil
	}
	e.Status, e.Closed = Open, time.Time{}
	return Save(e)
}

// --- incarico attivo ------------------------------------------------------------

// Active: l'id dell'incarico attivo ("" se nessuno, o se non esiste più o è chiuso).
func Active() string {
	b, err := os.ReadFile(activePath())
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	e, err := Load(id)
	if err != nil || e.Status == Closed {
		return ""
	}
	return id
}

// SetActive rende attivo un incarico ("" per nessuno).
func SetActive(id string) error {
	prima := Active()
	if id == "" {
		err := os.Remove(activePath())
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err == nil && prima != "" {
			_ = Record(prima, Action{Action: ActLeave})
		}
		return err
	}
	e, err := Load(id)
	if err != nil {
		return err
	}
	if e.Status == Closed {
		return i18n.Errorf("the engagement %s is closed", id)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(activePath(), []byte(id+"\n"), 0o600); err != nil {
		return err
	}
	if prima != id {
		if prima != "" {
			_ = Record(prima, Action{Action: ActLeave})
		}
		return Record(id, Action{Action: ActUse})
	}
	return nil
}

// --- file ------------------------------------------------------------------------

func scriviJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
