// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// I moduli dello scan della superficie esterna e la loro esecuzione. Ogni
// modulo dichiara se è passivo (legge solo fonti pubbliche) o attivo (si
// connette agli host, solo a quelli del perimetro), se vuole una chiave o un
// programma esterno; quelli che non possono girare restano spenti con il
// motivo. L'ordine conta: i Sottodomini trovano i nomi, il DNS li risolve,
// le Reti li collocano, gli altri lavorano su nomi e indirizzi.

package osint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/inventory"
)

// Modulo: un modulo dello scan esterno.
type Modulo struct {
	ID     string
	Attivo bool
	// Chiave: la fonte la cui chiave serve (Required in FontiChiave) o
	// arricchisce; Strumento: il programma esterno che serve
	Chiave    string
	Strumento string
	// Default: tra i moduli scelti quando non se ne indica nessuno
	Default bool
	Esegui  func(ctx context.Context, e *Esecuzione) (int, error)
}

// Moduli: nell'ordine in cui girano.
var Moduli = []*Modulo{
	{ID: "subdomains", Default: true, Esegui: moduloSottodomini},
	{ID: "dns", Default: true, Esegui: moduloDNS},
	{ID: "networks", Default: true, Esegui: moduloReti},
	{ID: "mail", Default: true, Esegui: moduloPosta},
	{ID: "exposure", Default: true, Esegui: moduloEsposizione},
	{ID: "tls", Attivo: true, Esegui: moduloTLS},
	{ID: "lookalikes", Strumento: "dnstwist", Default: true, Esegui: moduloDominiSimili},
	{ID: "breaches", Chiave: "hibp", Default: true, Esegui: moduloViolazioni},
}

// ModuloPer: il modulo con quell'ID.
func ModuloPer(id string) *Modulo {
	for _, m := range Moduli {
		if m.ID == id {
			return m
		}
	}
	return nil
}

// StatoModulo: se un modulo può girare (per la pagina e i wizard).
type StatoModulo struct {
	ID      string `json:"id"`
	Active  bool   `json:"active"`
	Default bool   `json:"default"`
	Ready   bool   `json:"ready"`
	// Reason: perché no (chiave, programma, conferma), per i18n: ui.mr_mod_<reason>
	Reason string `json:"reason,omitempty"`
	Arg    string `json:"arg,omitempty"`
}

// StatoModuli: lo stato di tutti i moduli per un perimetro (nil: nessuno).
func StatoModuli(dir string, p *Perimeter) []StatoModulo {
	var out []StatoModulo
	for _, m := range Moduli {
		s := StatoModulo{ID: m.ID, Active: m.Attivo, Default: m.Default, Ready: true}
		switch {
		case m.Chiave != "" && chiaveObbligatoria(m.Chiave) && Key(dir, m.Chiave) == "":
			s.Ready, s.Reason, s.Arg = false, "need_key", m.Chiave
		case m.Strumento != "" && !strumento(m.Strumento):
			s.Ready, s.Reason, s.Arg = false, "need_tool", m.Strumento
		case m.Attivo && (p == nil || !p.ActiveConfirmed):
			s.Ready, s.Reason = false, "need_confirm"
		}
		out = append(out, s)
	}
	return out
}

func chiaveObbligatoria(id string) bool {
	for _, f := range FontiChiave {
		if f.ID == id {
			return f.Required
		}
	}
	return false
}

// strumento: il programma esterno c'è (anche in ~/go/bin e ~/.local/bin).
func strumento(nome string) bool {
	_, err := audit.Find(nome)
	if err == nil {
		return true
	}
	_, err = exec.LookPath(nome)
	return err == nil
}

// Esecuzione: lo stato di uno scan esterno, condiviso tra i moduli.
type Esecuzione struct {
	Dir  string
	Per  *Perimeter
	Rete *Rete
	Scan *audit.Scan
	Ris  *audit.External
	// Attivi: i moduli attivi sono permessi (confermati)
	Attivi bool
	// i nomi trovati, per nome; gli indirizzi risolti; i prefissi degli ASN
	nomi     map[string]*audit.Name
	prefissi []*net.IPNet
	// zone: le zone conosciute (nil se non ce ne sono)
	zone *zoneLette
	inv  *inventory.Inventory
	mu   sync.Mutex
	// avanzamento: il modulo corrente e la sua quota
	progress    func(float64, string)
	base, quota float64
	modulo      string
}

// Rilievo aggiunge un rilievo allo scan.
func (e *Esecuzione) Rilievo(check, sev, subject string, args ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, f := range e.Scan.Findings {
		if f.Check == check && f.Subject == subject {
			return
		}
	}
	e.Scan.Findings = append(e.Scan.Findings, audit.Finding{Check: check, Severity: sev, Subject: subject, Args: args})
}

// Avanza: l'avanzamento dentro il modulo (0..1) con un testo.
func (e *Esecuzione) Avanza(frac float64, testo string) {
	if e.progress == nil {
		return
	}
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	t := T("mr_mod_" + e.modulo)
	if testo != "" {
		t += " · " + testo
	}
	e.progress((e.base+frac*e.quota)*100, t)
}

// Nome: il nome (creato se manca).
func (e *Esecuzione) Nome(n string) *audit.Name {
	e.mu.Lock()
	defer e.mu.Unlock()
	n = strings.ToLower(strings.TrimSuffix(n, "."))
	x, ok := e.nomi[n]
	if !ok {
		x = &audit.Name{Name: n, InPerimeter: e.Per.NameInPerimeter(n)}
		e.nomi[n] = x
	}
	return x
}

// NomiOrdinati: i nomi trovati, in ordine (domini prima dei sottodomini).
func (e *Esecuzione) NomiOrdinati() []*audit.Name {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := make([]*audit.Name, 0, len(e.nomi))
	for _, n := range e.nomi {
		l = append(l, n)
	}
	sort.Slice(l, func(i, j int) bool { return ordineNome(l[i].Name) < ordineNome(l[j].Name) })
	return l
}

// ordineNome: per dominio rovesciato (a.b.example.it → it.example.b.a)
func ordineNome(n string) string {
	p := strings.Split(n, ".")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ".")
}

// Indirizzi: gli IP risolti di un nome.
func (e *Esecuzione) Indirizzi(n *audit.Name) []net.IP {
	var l []net.IP
	for _, s := range append(append([]string{}, n.A...), n.AAAA...) {
		if ip := net.ParseIP(s); ip != nil {
			l = append(l, ip)
		}
	}
	return l
}

// Toccabile: la guardia dei moduli attivi (un solo punto).
func (e *Esecuzione) Toccabile(host string) bool {
	if !e.Attivi {
		return false
	}
	var ip []net.IP
	if net.ParseIP(host) == nil {
		ip = e.Indirizzi(e.Nome(host))
	}
	return e.Per.InPerimeter(host, ip, e.prefissi)
}

// --- esecuzione -------------------------------------------------------------------

func init() {
	audit.EseguiEsterno = Esegui
}

// Esegui: lo scan della superficie esterna (registrato in audit.EseguiEsterno).
// o.Target è il nome del perimetro (o vuoto con o.Recipe).
func Esegui(ctx context.Context, o audit.Options, s *audit.Scan) error {
	nome, moduli, attivi := o.Target, o.Modules, o.Active
	if o.Recipe != "" {
		r, err := LoadRecipe(o.Dir, o.Recipe)
		if err != nil {
			return err
		}
		if nome == "" {
			nome = r.Perimeter
		}
		if len(moduli) == 0 {
			moduli = r.Modules
		}
	}
	if nome == "" {
		return i18n.Errorf("no perimeter: define one first")
	}
	p, err := LoadPerimeter(o.Dir, nome)
	if err != nil {
		return err
	}
	s.Target = p.Name
	if len(moduli) == 0 {
		moduli = p.Modules
	}
	attivi = attivi || p.ActiveConfirmed
	e := &Esecuzione{Dir: o.Dir, Per: p, Rete: NuovaRete(), Scan: s, Attivi: attivi,
		Ris: &audit.External{Perimeter: p.Name, Recipe: o.Recipe}, nomi: map[string]*audit.Name{}, progress: o.Progress}
	e.inv, _ = inventory.Load(o.Dir)
	s.External = e.Ris
	scelti := sceltaModuli(moduli)
	stati := map[string]StatoModulo{}
	for _, st := range StatoModuli(o.Dir, p) {
		stati[st.ID] = st
	}
	if attivi {
		for id, st := range stati {
			if st.Reason == "need_confirm" {
				st.Ready, st.Reason = true, ""
				stati[id] = st
			}
		}
	}
	// i domini del perimetro sono nomi fin dall'inizio
	for _, d := range p.Domains {
		n := e.Nome(d)
		n.Sources = aggiungi(n.Sources, "perimeter")
	}
	// le zone conosciute, per il confronto
	e.zone, _ = leggiZone(ctx, p)
	n := 0
	for _, m := range Moduli {
		if scelti[m.ID] {
			n++
		}
	}
	i := 0
	for _, m := range Moduli {
		if !scelti[m.ID] {
			continue
		}
		e.modulo, e.base, e.quota = m.ID, float64(i)/float64(n), 1/float64(n)
		i++
		run := audit.ModuleRun{ID: m.ID}
		if st := stati[m.ID]; !st.Ready {
			run.State, run.Reason = audit.ModSkipped, motivo(st)
			e.Ris.Modules = append(e.Ris.Modules, run)
			continue
		}
		e.Avanza(0, "")
		t0 := time.Now()
		k, err := m.Esegui(ctx, e)
		run.Items, run.Seconds = k, time.Since(t0).Seconds()
		switch {
		case err == nil:
			run.State = audit.ModOK
		case errors.Is(err, audit.ErrCancelled) || ctx.Err() != nil:
			return audit.ErrCancelled
		default:
			run.State, run.Reason = audit.ModError, err.Error()
		}
		e.Ris.Modules = append(e.Ris.Modules, run)
	}
	correlazioni(e)
	e.Ris.Names = nil
	for _, n := range e.NomiOrdinati() {
		e.Ris.Names = append(e.Ris.Names, *n)
	}
	ordinaRilievi(s)
	return nil
}

// sceltaModuli: gli ID scelti (vuoto: i Default).
func sceltaModuli(ids []string) map[string]bool {
	m := map[string]bool{}
	if len(ids) == 0 {
		for _, x := range Moduli {
			if x.Default {
				m[x.ID] = true
			}
		}
		return m
	}
	for _, id := range ids {
		m[strings.TrimSpace(id)] = true
	}
	// il DNS serve a quasi tutti: con i sottodomini o i moduli che
	// lavorano sugli indirizzi gira anche se non scelto
	if m["subdomains"] || m["networks"] || m["exposure"] || m["tls"] {
		m["dns"] = true
	}
	return m
}

// motivo: il testo del modulo spento.
func motivo(st StatoModulo) string {
	return T("mr_mod_"+st.Reason, st.Arg)
}

func ordinaRilievi(s *audit.Scan) {
	peso := map[string]int{audit.Critical: 0, audit.Warning: 1, audit.Info: 2, audit.OK: 3}
	sort.SliceStable(s.Findings, func(i, j int) bool { return peso[s.Findings[i].Severity] < peso[s.Findings[j].Severity] })
}

func aggiungi(l []string, x string) []string {
	for _, y := range l {
		if y == x {
			return l
		}
	}
	return append(l, x)
}

// T: un testo dell'interfaccia.
func T(k string, args ...any) string { return i18n.T("ui."+k, args...) }

// errore con il nome della fonte
func errFonte(fonte string, err error) error { return fmt.Errorf("%s: %w", fonte, err) }
