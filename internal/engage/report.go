// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il report di un incarico. Prima si raccolgono i dati (Report), poi si
// compone un documento a blocchi (titoli, testi, tabelle, grafici) uguale
// per tutti i formati, e infine ogni formato lo disegna: HTML stampabile,
// PDF, Word (.docx, si apre anche con LibreOffice), Markdown; in più JSON
// con tutti i dati e CSV dei rilievi per i fogli di calcolo.
//
// Due tagli: "full" (tecnico: rilievi in dettaglio e registro delle azioni)
// e "summary" (direzione: sintesi, rilievi aperti più gravi, perimetro).
// Ogni report prodotto va nel registro con la sua impronta SHA-256.

package engage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// Formati del report.
const (
	FmtHTML = "html"
	FmtPDF  = "pdf"
	FmtDOCX = "docx"
	FmtMD   = "md"
	FmtJSON = "json"
	FmtCSV  = "csv"
)

// Formats: i formati, nell'ordine in cui si propongono.
var Formats = []string{FmtPDF, FmtHTML, FmtDOCX, FmtMD, FmtJSON, FmtCSV}

// Tagli del report.
const (
	CutFull    = "full"
	CutSummary = "summary"
)

// ReportOptions: cosa mettere nel report.
type ReportOptions struct {
	Cut string // full (predefinito) o summary
	// Statuses: solo i rilievi in questi stati (vuoto: tutti)
	Statuses []string
	// MinSeverity: solo i rilievi da questa gravità in su (vuoto: tutti)
	MinSeverity string
	// NoLog: senza il registro delle azioni in appendice
	NoLog bool
	// Version: la versione di Morrigan, nel piè di pagina
	Version string
}

// Report: i dati del report di un incarico.
type Report struct {
	Engagement *Engagement `json:"engagement"`
	Generated  time.Time   `json:"generated"`
	Operator   string      `json:"operator"`
	Version    string      `json:"version,omitempty"`
	Cut        string      `json:"cut"`
	Findings   []*Finding  `json:"findings"`
	// tutti i rilievi dell'incarico (per i conteggi), anche quelli filtrati
	Totale     int            `json:"total_findings"`
	BySeverity map[string]int `json:"by_severity"`
	ByStatus   map[string]int `json:"by_status"`
	// OpenBySeverity: rilievi ancora aperti per gravità
	OpenBySeverity map[string]int `json:"open_by_severity"`
	Scans          []Action       `json:"scans"`
	Refused        []Action       `json:"refused"`
	Log            []Action       `json:"log,omitempty"`
	LogActions     int            `json:"log_actions"`
	LogIntact      bool           `json:"log_intact"`
	LogError       string         `json:"log_error,omitempty"`
	LogLastHash    string         `json:"log_last_hash,omitempty"`
	Operators      []string       `json:"operators"`
	Targets        []string       `json:"targets"`
	First, Last    time.Time      `json:"-"`
	tutti          []*Finding
	ISO            []string `json:"iso27001"`
}

// BuildReport raccoglie i dati del report.
func BuildReport(id string, o ReportOptions) (*Report, error) {
	e, err := Load(id)
	if err != nil {
		return nil, err
	}
	tutti, err := Findings(id)
	if err != nil {
		return nil, err
	}
	log, err := Log(id)
	if err != nil {
		return nil, err
	}
	if o.Cut == "" {
		o.Cut = CutFull
	}
	if o.Cut != CutFull && o.Cut != CutSummary {
		return nil, i18n.Errorf("unknown report type: %s (full, summary)", o.Cut)
	}
	if o.MinSeverity != "" && !valido(Severities, o.MinSeverity) {
		return nil, i18n.Errorf("unknown severity: %s (critical, high, medium, low, info)", o.MinSeverity)
	}
	for _, s := range o.Statuses {
		if s != "open" && !valido(Statuses, s) {
			return nil, i18n.Errorf("unknown status: %s", s)
		}
	}
	r := &Report{Engagement: e, Generated: time.Now(), Operator: Operatore(), Version: o.Version, Cut: o.Cut,
		BySeverity: map[string]int{}, ByStatus: map[string]int{}, OpenBySeverity: map[string]int{}, Totale: len(tutti), tutti: tutti}
	for _, f := range tutti {
		r.BySeverity[f.Severity]++
		r.ByStatus[f.Status]++
		if OpenStatus(f.Status) {
			r.OpenBySeverity[f.Severity]++
		}
		if o.MinSeverity != "" && SeverityRank(f.Severity) > SeverityRank(o.MinSeverity) {
			continue
		}
		if len(o.Statuses) > 0 {
			ok := false
			for _, s := range o.Statuses {
				ok = ok || s == f.Status || (s == "open" && OpenStatus(f.Status))
			}
			if !ok {
				continue
			}
		}
		r.Findings = append(r.Findings, f)
	}
	if r.Findings == nil {
		r.Findings = []*Finding{}
	}
	operatori, bersagli, iso := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range log {
		if r.First.IsZero() {
			r.First = a.Time
		}
		r.Last = a.Time
		switch a.Action {
		case ActScan:
			r.Scans = append(r.Scans, a)
			operatori[a.Operator] = true
			if a.Target != "" {
				bersagli[a.Target] = true
			}
			for _, c := range audit.ControlliISO(a.Kind) {
				iso[c] = true
			}
		case ActRefused:
			r.Refused = append(r.Refused, a)
		}
	}
	r.Operators, r.Targets = chiavi(operatori), chiavi(bersagli)
	for c := range iso {
		r.ISO = append(r.ISO, c)
	}
	sort.Slice(r.ISO, func(i, j int) bool { return ordineISO(r.ISO[i]) < ordineISO(r.ISO[j]) })
	n, _, errV := Verify(id)
	r.LogActions, r.LogIntact = n, errV == nil
	if errV != nil {
		r.LogError = errV.Error()
	}
	if len(log) > 0 {
		r.LogLastHash = log[len(log)-1].Hash
	}
	if o.Cut == CutFull && !o.NoLog {
		r.Log = log
	}
	return r, nil
}

func chiavi(m map[string]bool) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// 5.9 prima di 5.18, 8.8 prima di 8.15
func ordineISO(c string) int {
	var a, b int
	fmt.Sscanf(c, "%d.%d", &a, &b)
	return a*100 + b
}

// --- documento ------------------------------------------------------------------------

// Cella: un testo con la sua classe (gravità, stato o tono).
type Cella struct {
	Testo  string
	Classe string // critical high medium low info ok warn dim, o vuoto
}

// Barra di un grafico.
type Barra struct {
	Etichetta string
	Valore    int
	Classe    string
}

// Blocco: un pezzo del documento.
type Blocco struct {
	Tipo       string // titolo, sezione, sottosezione, testo, nota, chiavi, tabella, chip, grafico, salto
	Testo      string
	Classe     string
	Chiavi     [][2]string
	Intest     []string
	Righe      [][]Cella
	Pesi       []float64 // larghezze relative delle colonne
	Chip       []Cella
	Barre      []Barra
	Monospazio bool // tabella con testi tecnici (registro)
}

func t(k string, a ...any) string { return i18n.T("ui."+k, a...) }

func giorno(x time.Time) string {
	if x.IsZero() {
		return "—"
	}
	if x.Hour() == 0 && x.Minute() == 0 && x.Second() == 0 {
		return x.Format("2006-01-02")
	}
	return x.Local().Format("2006-01-02 15:04")
}

// classe di gravità per i documenti
func classeStato(s string) string {
	switch s {
	case StVerified, StResolved:
		return "ok"
	case StReopened:
		return "warn"
	case StAccepted, StFalsePositive:
		return "dim"
	}
	return ""
}

// Documento compone i blocchi del report.
func (r *Report) Documento() []Blocco {
	e := r.Engagement
	var d []Blocco
	add := func(b Blocco) { d = append(d, b) }
	titolo := t("rep_titolo_full")
	if r.Cut == CutSummary {
		titolo = t("rep_titolo_summary")
	}
	add(Blocco{Tipo: "titolo", Testo: e.Name, Classe: titolo})
	kv := [][2]string{{t("eng_tipo"), t("eng_tipo_" + e.Kind)}}
	agg := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			kv = append(kv, [2]string{t(k), v})
		}
	}
	agg("eng_cliente", e.Client)
	agg("eng_autorizzazione", e.Authorization)
	agg("eng_autorizzato_da", e.AuthorizedBy)
	if !e.From.IsZero() || !e.To.IsZero() {
		agg("eng_periodo", giorno(e.From)+" → "+giorno(e.To))
	}
	if !r.First.IsZero() {
		agg("rep_attivita", giorno(r.First)+" → "+giorno(r.Last))
	}
	agg("rep_operatori", strings.Join(r.Operators, ", "))
	agg("eng_stato", t("eng_stato_"+e.Status))
	agg("rep_generato", r.Generated.Format("2006-01-02 15:04")+" · "+r.Operator)
	add(Blocco{Tipo: "chiavi", Chiavi: kv})

	// --- sintesi ---
	add(Blocco{Tipo: "sezione", Testo: t("rep_sintesi")})
	aperti := 0
	for _, n := range r.OpenBySeverity {
		aperti += n
	}
	chiusi := r.ByStatus[StResolved] + r.ByStatus[StVerified]
	add(Blocco{Tipo: "testo", Testo: t("rep_sintesi_testo", len(r.Scans), len(r.Targets), r.Totale, aperti, chiusi,
		r.ByStatus[StAccepted], r.ByStatus[StFalsePositive])})
	if len(r.Refused) > 0 {
		add(Blocco{Tipo: "testo", Testo: t("rep_rifiuti_testo", len(r.Refused))})
	}
	var chip []Cella
	for _, g := range Severities {
		if n := r.OpenBySeverity[g]; n > 0 {
			chip = append(chip, Cella{fmt.Sprintf("%s %d", t("eng_g_"+g), n), g})
		}
	}
	if len(chip) > 0 {
		add(Blocco{Tipo: "nota", Testo: t("rep_aperti_per_gravita")})
		add(Blocco{Tipo: "chip", Chip: chip})
	}
	if r.Totale > 0 {
		// gravità × esito
		righe := [][]Cella{}
		var barre []Barra
		for _, g := range Severities {
			if r.BySeverity[g] == 0 {
				continue
			}
			ap, ri, al := 0, 0, 0
			for _, f := range r.tuttiPerConti(g) {
				switch {
				case OpenStatus(f):
					ap++
				case f == StResolved || f == StVerified:
					ri++
				default:
					al++
				}
			}
			righe = append(righe, []Cella{{t("eng_g_" + g), g}, {fmt.Sprint(ap), ""}, {fmt.Sprint(ri), "ok"}, {fmt.Sprint(al), "dim"}, {fmt.Sprint(r.BySeverity[g]), ""}})
			barre = append(barre, Barra{t("eng_g_" + g), ap, g})
		}
		add(Blocco{Tipo: "grafico", Testo: t("rep_grafico_aperti"), Barre: barre})
		add(Blocco{Tipo: "tabella", Intest: []string{t("eng_f_gravita"), t("rep_aperti"), t("rep_risolti"), t("rep_altri"), t("rep_totale")},
			Righe: righe, Pesi: []float64{3, 1, 1, 1, 1}})
	}
	if !r.LogIntact {
		add(Blocco{Tipo: "testo", Classe: "critical", Testo: t("rep_registro_alterato", r.LogError)})
	}

	// --- rilievi aperti più gravi ---
	var gravi []*Finding
	for _, f := range r.Findings {
		if OpenStatus(f.Status) && SeverityRank(f.Severity) <= SeverityRank(SevHigh) {
			gravi = append(gravi, f)
		}
	}
	if len(gravi) > 0 {
		add(Blocco{Tipo: "sezione", Testo: t("rep_priorita")})
		righe := [][]Cella{}
		for i, f := range gravi {
			if r.Cut == CutSummary && i >= 15 {
				add(Blocco{Tipo: "nota", Testo: t("rep_e_altri", len(gravi)-15)})
				break
			}
			righe = append(righe, []Cella{{f.ID, "dim"}, {t("eng_g_" + f.Severity), f.Severity}, {f.Asset, ""}, {f.Title, ""}, {raccBreve(f), ""}})
		}
		add(Blocco{Tipo: "tabella", Intest: []string{t("eng_f_id"), t("eng_f_gravita"), t("eng_f_risorsa"), t("eng_f_titolo"), t("eng_f_raccomandazione")},
			Righe: righe, Pesi: []float64{1.5, 1.3, 2.4, 4.5, 3.5}})
	}

	// --- perimetro e metodo ---
	add(Blocco{Tipo: "sezione", Testo: t("rep_perimetro_metodo")})
	pk := [][2]string{{t("eng_perimetro"), strings.Join(e.Scope, ", ")}}
	if len(e.Exclude) > 0 {
		pk = append(pk, [2]string{t("eng_esclusi"), strings.Join(e.Exclude, ", ")})
	}
	if e.Rules != "" {
		pk = append(pk, [2]string{t("eng_regole"), e.Rules})
	}
	pk = append(pk, [2]string{t("rep_regole_applicate"), e.RulesText()})
	add(Blocco{Tipo: "chiavi", Chiavi: pk})
	if len(r.Scans) > 0 {
		add(Blocco{Tipo: "sottosezione", Testo: t("rep_scan_eseguiti", len(r.Scans))})
		righe := [][]Cella{}
		for _, a := range r.Scans {
			esito := Cella{t("rep_esito_ok"), "ok"}
			if a.Data["error"] != "" {
				esito = Cella{primaRiga(a.Data["error"]), "critical"}
			} else if a.Detail != "" {
				esito = Cella{a.Detail, "dim"}
			}
			tipo := audit.KindName(a.Kind)
			if pr := a.Data["profile"]; pr != "" {
				tipo += " · " + pr
			}
			righe = append(righe, []Cella{{giorno(a.Time), "dim"}, {tipo, ""}, {a.Target, ""}, {a.Operator, "dim"}, esito})
		}
		add(Blocco{Tipo: "tabella", Intest: []string{t("rep_quando"), t("rep_tipo_scan"), t("rep_bersaglio"), t("rep_operatore"), t("rep_esito")},
			Righe: righe, Pesi: []float64{2.6, 2, 3.5, 2, 2.5}})
	}
	if len(r.Refused) > 0 {
		add(Blocco{Tipo: "sottosezione", Testo: t("rep_rifiutati", len(r.Refused))})
		righe := [][]Cella{}
		for _, a := range r.Refused {
			righe = append(righe, []Cella{{giorno(a.Time), "dim"}, {audit.KindName(a.Kind), ""}, {a.Target, ""}, {a.Detail, "warn"}})
		}
		add(Blocco{Tipo: "tabella", Intest: []string{t("rep_quando"), t("rep_tipo_scan"), t("rep_bersaglio"), t("rep_motivo")},
			Righe: righe, Pesi: []float64{2.6, 2, 3, 5}})
	}

	// --- rilievi in dettaglio ---
	if r.Cut == CutFull {
		add(Blocco{Tipo: "sezione", Testo: t("rep_rilievi", len(r.Findings))})
		if len(r.Findings) == 0 {
			add(Blocco{Tipo: "nota", Testo: t("eng_nessun_rilievo")})
		}
		righe := [][]Cella{}
		for _, f := range r.Findings {
			righe = append(righe, []Cella{{f.ID, "dim"}, {t("eng_g_" + f.Severity), f.Severity}, {t("eng_st_" + f.Status), classeStato(f.Status)}, {f.Asset, ""}, {f.Title, ""}})
		}
		if len(righe) > 0 {
			add(Blocco{Tipo: "tabella", Intest: []string{t("eng_f_id"), t("eng_f_gravita"), t("eng_f_stato"), t("eng_f_risorsa"), t("eng_f_titolo")},
				Righe: righe, Pesi: []float64{1.5, 1.3, 1.8, 2.6, 5.5}})
		}
		for _, f := range r.Findings {
			add(Blocco{Tipo: "sottosezione", Testo: f.ID + " · " + f.Title, Classe: f.Severity})
			fk := [][2]string{{t("eng_f_gravita"), t("eng_g_" + f.Severity)}, {t("eng_f_stato"), t("eng_st_" + f.Status)}}
			a := func(k, v string) {
				if strings.TrimSpace(v) != "" {
					fk = append(fk, [2]string{t(k), v})
				}
			}
			a("eng_f_risorsa", f.Asset)
			if f.CVE != "" && f.Score > 0 {
				a("rep_cvss", fmt.Sprintf("%.1f", f.Score))
			}
			fonte := t("eng_f_manuale")
			if f.Source != "manual" {
				fonte = audit.KindName(f.Source)
			}
			a("eng_f_fonte", fonte)
			if !f.FirstSeen.IsZero() {
				v := giorno(f.FirstSeen) + " → " + giorno(f.LastSeen)
				if f.Absent {
					v += " · " + t("eng_assente")
				}
				a("eng_f_visto", v)
			}
			a("eng_f_responsabile", f.Owner)
			if !f.Due.IsZero() {
				a("eng_f_scadenza", giorno(f.Due))
			}
			a("eng_f_descrizione", f.Description)
			a("eng_f_raccomandazione", f.Recommendation)
			add(Blocco{Tipo: "chiavi", Chiavi: fk})
			if len(f.Evidence) > 0 {
				righe := [][]Cella{}
				for _, p := range f.Evidence {
					testo := p.Text
					if p.File != "" {
						testo += "\n" + p.File + "\nsha256 " + p.SHA256
					}
					righe = append(righe, []Cella{{giorno(p.Time), "dim"}, {p.Scan, "dim"}, {testo, ""}})
				}
				add(Blocco{Tipo: "tabella", Intest: []string{t("eng_f_prove"), t("rep_scan"), ""}, Righe: righe, Pesi: []float64{2.6, 3, 6}, Monospazio: true})
			}
			if len(f.History) > 0 {
				righe := [][]Cella{}
				for _, h := range f.History {
					c := ""
					if h.To != "" {
						c = t("eng_st_" + h.To)
						if h.From != "" {
							c = t("eng_st_"+h.From) + " → " + c
						}
					}
					righe = append(righe, []Cella{{giorno(h.Time), "dim"}, {h.Operator, "dim"}, {c, classeStato(h.To)}, {h.Note, ""}})
				}
				add(Blocco{Tipo: "tabella", Intest: []string{t("eng_f_storia"), "", "", ""}, Righe: righe, Pesi: []float64{2.6, 2, 3, 4}})
			}
		}
	}

	// --- ISO/IEC 27001 ---
	if len(r.ISO) > 0 {
		add(Blocco{Tipo: "sezione", Testo: "ISO/IEC 27001:2022"})
		add(Blocco{Tipo: "nota", Testo: t("rep_iso")})
		righe := [][]Cella{}
		for _, c := range r.ISO {
			righe = append(righe, []Cella{{audit.NomeControlloISO(c), ""}})
		}
		add(Blocco{Tipo: "tabella", Righe: righe, Pesi: []float64{1}})
	}

	// --- integrità e registro ---
	add(Blocco{Tipo: "sezione", Testo: t("rep_integrita")})
	if r.LogIntact {
		add(Blocco{Tipo: "testo", Classe: "ok", Testo: t("rep_integrita_ok", r.LogActions)})
	} else {
		add(Blocco{Tipo: "testo", Classe: "critical", Testo: t("rep_registro_alterato", r.LogError)})
	}
	if r.LogLastHash != "" {
		add(Blocco{Tipo: "chiavi", Chiavi: [][2]string{{t("rep_ultima_impronta"), r.LogLastHash}}})
	}
	add(Blocco{Tipo: "nota", Testo: t("rep_integrita_nota")})
	if len(r.Log) > 0 {
		add(Blocco{Tipo: "salto"})
		add(Blocco{Tipo: "sezione", Testo: t("rep_registro", len(r.Log))})
		righe := [][]Cella{}
		for _, a := range r.Log {
			cl := ""
			switch a.Action {
			case ActRefused:
				cl = "critical"
			case ActScan:
				cl = "medium"
			}
			righe = append(righe, []Cella{{fmt.Sprint(a.Seq), "dim"}, {a.Time.Local().Format("2006-01-02 15:04:05"), "dim"}, {a.Operator, "dim"},
				{t("eng_az_" + a.Action), cl}, {dettaglioAzione(a), ""}})
		}
		add(Blocco{Tipo: "tabella", Intest: []string{"#", t("rep_quando"), t("rep_operatore"), t("rep_azione"), t("rep_dettaglio")},
			Righe: righe, Pesi: []float64{0.8, 3.2, 2, 2, 6}, Monospazio: true})
	}
	return d
}

// gli stati dei rilievi di una gravità (tutti, non solo quelli filtrati)
func (r *Report) tuttiPerConti(g string) []string {
	var out []string
	for _, f := range r.tutti {
		if f.Severity == g {
			out = append(out, f.Status)
		}
	}
	return out
}

func raccBreve(f *Finding) string {
	s := f.Recommendation
	if r := []rune(s); len(r) > 160 {
		s = string(r[:160]) + "…"
	}
	return s
}

func primaRiga(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// il testo di una riga del registro nei documenti
func dettaglioAzione(a Action) string {
	var p []string
	if a.Kind != "" {
		p = append(p, audit.KindName(a.Kind))
	}
	for _, x := range []string{a.Target, a.Scan, a.Finding, a.Detail} {
		if x != "" {
			p = append(p, x)
		}
	}
	if v := a.Data["status"]; v != "" {
		s := t("eng_st_" + v)
		if f := a.Data["from"]; f != "" {
			s = t("eng_st_"+f) + " → " + s
		}
		p = append(p, s)
	}
	if v := a.Data["format"]; v != "" {
		p = append(p, v)
	}
	if v := a.Data["sha256"]; v != "" {
		p = append(p, "sha256 "+v[:16]+"…")
	}
	if v := a.Data["error"]; v != "" {
		p = append(p, primaRiga(v))
	}
	return strings.Join(p, " · ")
}

// --- uscita ------------------------------------------------------------------------------

// Render produce il report nel formato chiesto.
func (r *Report) Render(formato string) ([]byte, error) {
	switch formato {
	case FmtHTML:
		return r.HTML()
	case FmtPDF:
		return r.PDF()
	case FmtDOCX:
		return r.DOCX()
	case FmtMD:
		return r.Markdown(), nil
	case FmtJSON:
		return r.JSON()
	case FmtCSV:
		return r.CSV()
	}
	return nil, i18n.Errorf("unknown report format: %s (pdf, html, docx, md, json, csv)", formato)
}

// FileName: il nome proposto per il file del report.
func (r *Report) FileName(formato string) string {
	cut := ""
	if r.Cut == CutSummary {
		cut = "-sintesi"
	}
	return "morrigan-" + r.Engagement.ID + cut + "-" + r.Generated.Format("20060102-1504") + "." + formato
}

// WriteReport scrive il report in un file (vuoto: nella cartella dei
// report, sotto l'incarico) e lo registra con la sua impronta.
func WriteReport(r *Report, formato, percorso string) (string, error) {
	id := r.Engagement.ID
	b, err := r.Render(formato)
	if err != nil {
		return "", err
	}
	if percorso == "" {
		percorso = filepath.Join(paths.ReportDir(), id, r.FileName(formato))
	}
	if err := os.MkdirAll(filepath.Dir(percorso), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(percorso, b, 0o600); err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return percorso, Record(id, Action{Action: ActReport, Detail: filepath.Base(percorso),
		Data: map[string]string{"format": formato, "cut": r.Cut, "sha256": hex.EncodeToString(h[:]), "findings": fmt.Sprint(len(r.Findings))}})
}
