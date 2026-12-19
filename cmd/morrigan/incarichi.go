// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Riga di comando degli incarichi e dei rilievi:
//
//	morrigan engagement [list]                      incarichi (* l'attivo)
//	morrigan engagement new NOME --scope R[,R] …     nuovo incarico
//	morrigan engagement edit ID [opzioni]            cambia un incarico
//	morrigan engagement show|log|verify [ID]         dettaglio, registro, catena
//	morrigan engagement use ID | leave               incarico attivo
//	morrigan engagement close|reopen ID
//	morrigan engagement check BERSAGLIO [ID]         è nel perimetro?
//	morrigan engagement note TESTO                   nota nel registro
//	morrigan findings [--status S|open] [--engagement ID]
//	morrigan finding show|set|add|import …

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/engage"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

const usoIncarichi = "engagement [list] | new NAME --scope R[,R] [--exclude R] [--kind audit|blue|red|purple] [--client C] [--auth REF] [--by WHO] [--from DATE] [--to DATE] [--rules TEXT] [--days 1-5] [--hours 09:00-18:00] [--profiles P,P] [--max-rate N] [--timing 2|3|4] [--no-privileged|--allow-privileged] [--no-active-osint|--allow-active-osint] [--id ID] [--use] | edit ID [options] | show|log|verify [ID] | use ID | leave | close|reopen|pause|resume ID | check TARGET [ID] | note TEXT | report [ID] [--format pdf|html|docx|md|json|csv] [--summary] [--status S,…|open] [--min-severity S] [--no-log] [-o FILE]"

const usoRilievi = "findings [--status S|open] [--engagement ID] | finding show ID | finding set ID [--status S] [--severity S] [--owner O] [--due DATE] [--title T] [--asset A] [--recommendation R] [--note N] [--evidence T] | finding add --title T [--severity S] [--asset A] [--description D] [--recommendation R] | finding import SCAN | finding verify ID | finding attach ID FILE [--note N]"

// opzioni comuni a new ed edit
type opzioniIncarico struct {
	scope, exclude           []string
	scopeDato, excludeDato   bool
	nome, kind, client, auth *string
	by, rules, notes, id     *string
	from, to                 *time.Time
	usa                      bool
	resto                    []string
	// regole applicate
	giorni, ore, profili, ritmo *string
	maxRate                     *int
	privilegi, osintAttivo      *bool
}

func leggiData(s string) (time.Time, error) {
	if s == "" || s == "-" {
		return time.Time{}, nil
	}
	for _, f := range []string{"2006-01-02", "2006-01-02 15:04", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(f, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, i18n.Errorf("invalid date: %s (YYYY-MM-DD or YYYY-MM-DD HH:MM)", s)
}

func leggiOpzioniIncarico(args []string) (*opzioniIncarico, error) {
	o := &opzioniIncarico{}
	str := func(v string) *string { return &v }
	for i := 0; i < len(args); i++ {
		valore := func() (string, error) {
			if i+1 < len(args) {
				i++
				return args[i], nil
			}
			return "", i18n.Errorf("%s needs a value", args[i])
		}
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			o.resto = append(o.resto, a)
			continue
		}
		if a == "--use" {
			o.usa = true
			continue
		}
		bv := func(v bool) *bool { return &v }
		switch a {
		case "--no-privileged":
			o.privilegi = bv(false)
			continue
		case "--allow-privileged":
			o.privilegi = bv(true)
			continue
		case "--no-active-osint":
			o.osintAttivo = bv(false)
			continue
		case "--allow-active-osint":
			o.osintAttivo = bv(true)
			continue
		}
		v, err := valore()
		if err != nil {
			return nil, err
		}
		switch a {
		case "--scope":
			o.scope, o.scopeDato = append(o.scope, v), true
		case "--exclude":
			o.exclude, o.excludeDato = append(o.exclude, v), true
		case "--name":
			o.nome = str(v)
		case "--kind":
			o.kind = str(v)
		case "--client":
			o.client = str(v)
		case "--auth":
			o.auth = str(v)
		case "--by":
			o.by = str(v)
		case "--rules":
			o.rules = str(v)
		case "--notes":
			o.notes = str(v)
		case "--id":
			o.id = str(v)
		case "--days":
			o.giorni = str(v)
		case "--hours":
			o.ore = str(v)
		case "--profiles":
			o.profili = str(v)
		case "--timing":
			o.ritmo = str(v)
		case "--max-rate":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, i18n.Errorf("invalid number: %s", v)
			}
			o.maxRate = &n
		case "--from", "--to":
			t, err := leggiData(v)
			if err != nil {
				return nil, err
			}
			if a == "--from" {
				o.from = &t
			} else {
				o.to = &t
			}
		default:
			return nil, i18n.Errorf("unknown option: %s", a)
		}
	}
	return o, nil
}

// leggiGiorni: "1-5", "1,3,5", "" (tutti)
func leggiGiorni(s string) ([]int, error) {
	var out []int
	for _, x := range strings.Split(strings.ReplaceAll(s, " ", ""), ",") {
		if x == "" {
			continue
		}
		da, a := x, x
		if i := strings.IndexByte(x, '-'); i > 0 {
			da, a = x[:i], x[i+1:]
		}
		d, e1 := strconv.Atoi(da)
		f, e2 := strconv.Atoi(a)
		if e1 != nil || e2 != nil || d < 1 || f > 7 || d > f {
			return nil, i18n.Errorf("invalid days: %s (1 Monday … 7 Sunday, e.g. 1-5)", s)
		}
		for n := d; n <= f; n++ {
			out = append(out, n)
		}
	}
	return out, nil
}

func (o *opzioniIncarico) applica(e *engage.Engagement) error {
	if o.giorni != nil {
		g, err := leggiGiorni(*o.giorni)
		if err != nil {
			return err
		}
		e.Days = g
	}
	if o.ore != nil {
		e.Hours = strings.TrimSpace(*o.ore)
	}
	if o.profili != nil {
		e.Profiles = nil
		for _, p := range strings.Split(*o.profili, ",") {
			if p = strings.TrimSpace(p); p != "" {
				e.Profiles = append(e.Profiles, p)
			}
		}
	}
	if o.ritmo != nil {
		e.Timing = strings.TrimPrefix(strings.TrimSpace(*o.ritmo), "T")
	}
	if o.maxRate != nil {
		e.MaxRate = *o.maxRate
	}
	if o.privilegi != nil {
		e.NoPrivileged = !*o.privilegi
	}
	if o.osintAttivo != nil {
		e.NoActiveOSINT = !*o.osintAttivo
	}
	o.applicaTesti(e)
	return nil
}

func (o *opzioniIncarico) applicaTesti(e *engage.Engagement) {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&e.Name, o.nome)
	set(&e.Kind, o.kind)
	set(&e.Client, o.client)
	set(&e.Authorization, o.auth)
	set(&e.AuthorizedBy, o.by)
	set(&e.Rules, o.rules)
	set(&e.Notes, o.notes)
	if o.scopeDato {
		e.Scope = o.scope
	}
	if o.excludeDato {
		e.Exclude = o.exclude
	}
	if o.from != nil {
		e.From = *o.from
	}
	if o.to != nil {
		e.To = *o.to
	}
}

// l'incarico indicato o quello attivo
func incaricoDa(args []string) (*engage.Engagement, error) {
	id := ""
	if len(args) > 0 {
		id = args[0]
	} else if id = engage.Active(); id == "" {
		return nil, i18n.Errorf("no active engagement: name one, or make one active with 'morrigan engagement use ID'")
	}
	return engage.Load(id)
}

func cmdIncarichi(args []string) error {
	sub := "list"
	if len(args) > 1 {
		sub = args[1]
	}
	resto := []string{}
	if len(args) > 2 {
		resto = args[2:]
	}
	switch sub {
	case "list", "ls":
		l := engage.List()
		if jsonOut {
			return printJSON(map[string]any{"active": engage.Active(), "engagements": l})
		}
		if len(l) == 0 {
			fmt.Println(i18n.Msg("No engagements: 'morrigan engagement new NAME --scope RANGE' creates one."))
			return nil
		}
		att := engage.Active()
		for _, e := range l {
			segno := " "
			if e.ID == att {
				segno = "*"
			}
			fmt.Printf("%s %-24s %-8s %-7s %s\n", segno, e.ID, e.Kind, i18n.T("ui.eng_stato_"+e.Status), e.Name)
		}
		return nil
	case "new", "add":
		o, err := leggiOpzioniIncarico(resto)
		if err != nil {
			return err
		}
		e := &engage.Engagement{Name: strings.Join(o.resto, " ")}
		if o.id != nil {
			e.ID = *o.id
		}
		if err := o.applica(e); err != nil {
			return err
		}
		if _, err := engage.Load(engage.Slug(e.Name)); err == nil && e.ID == "" {
			return i18n.Errorf("an engagement %s already exists: choose another id with --id", engage.Slug(e.Name))
		}
		if e.ID != "" {
			if _, err := engage.Load(e.ID); err == nil {
				return i18n.Errorf("an engagement %s already exists: choose another id with --id", e.ID)
			}
		}
		if err := engage.Save(e); err != nil {
			return err
		}
		if o.usa {
			if err := engage.SetActive(e.ID); err != nil {
				return err
			}
		}
		if jsonOut {
			return printJSON(e)
		}
		fmt.Println(i18n.Sprintf("Engagement %s created.", e.ID))
		return nil
	case "edit":
		if len(resto) == 0 {
			return i18n.Errorf("usage: morrigan %s", usoIncarichi)
		}
		e, err := engage.Load(resto[0])
		if err != nil {
			return err
		}
		o, err := leggiOpzioniIncarico(resto[1:])
		if err != nil {
			return err
		}
		if err := o.applica(e); err != nil {
			return err
		}
		if err := engage.Save(e); err != nil {
			return err
		}
		if o.usa {
			return engage.SetActive(e.ID)
		}
		return nil
	case "show":
		e, err := incaricoDa(resto)
		if err != nil {
			return err
		}
		f, _ := engage.Findings(e.ID)
		if jsonOut {
			return printJSON(map[string]any{"engagement": e, "active": engage.Active() == e.ID, "findings": f})
		}
		mostraIncarico(e, f)
		return nil
	case "use":
		if len(resto) == 0 {
			return i18n.Errorf("usage: morrigan %s", usoIncarichi)
		}
		return engage.SetActive(resto[0])
	case "leave", "none":
		return engage.SetActive("")
	case "close", "reopen", "pause", "resume":
		if len(resto) == 0 {
			return i18n.Errorf("usage: morrigan %s", usoIncarichi)
		}
		switch sub {
		case "close":
			return engage.Close(resto[0])
		case "pause":
			return engage.Pause(resto[0])
		case "resume":
			return engage.Resume(resto[0])
		}
		return engage.Reopen(resto[0])
	case "log":
		e, err := incaricoDa(resto)
		if err != nil {
			return err
		}
		l, err := engage.Log(e.ID)
		if jsonOut {
			if err != nil {
				return err
			}
			return printJSON(l)
		}
		for _, a := range l {
			fmt.Println(rigaRegistro(a))
		}
		return err
	case "verify":
		e, err := incaricoDa(resto)
		if err != nil {
			return err
		}
		n, rotta, err := engage.Verify(e.ID)
		if jsonOut {
			r := map[string]any{"actions": n, "intact": err == nil}
			if err != nil {
				r["line"], r["error"] = rotta, err.Error()
			}
			return printJSON(r)
		}
		if err != nil {
			return err
		}
		fmt.Println(i18n.Sprintf("Action log intact: %d actions.", n))
		return nil
	case "check":
		if len(resto) == 0 {
			return i18n.Errorf("usage: morrigan %s", usoIncarichi)
		}
		e, err := incaricoDa(resto[1:])
		if err != nil {
			return err
		}
		if err := e.InScope(resto[0]); err != nil {
			return err
		}
		if err := e.InPeriod(time.Now()); err != nil {
			return err
		}
		fmt.Println(i18n.Sprintf("%s is in the scope of %s.", resto[0], e.ID))
		return nil
	case "report":
		return reportIncarico(resto)
	case "note":
		id := engage.Active()
		if id == "" {
			return i18n.Errorf("no active engagement: name one, or make one active with 'morrigan engagement use ID'")
		}
		t := strings.TrimSpace(strings.Join(resto, " "))
		if t == "" {
			return i18n.Errorf("usage: morrigan %s", usoIncarichi)
		}
		return engage.Record(id, engage.Action{Action: engage.ActNote, Detail: t})
	}
	return i18n.Errorf("usage: morrigan %s", usoIncarichi)
}

func data(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	if t.Hour() == 0 && t.Minute() == 0 {
		return t.Local().Format("2006-01-02")
	}
	return t.Local().Format("2006-01-02 15:04")
}

func mostraIncarico(e *engage.Engagement, f []*engage.Finding) {
	riga := func(k, v string) {
		if v != "" {
			fmt.Printf("%-16s %s\n", i18n.T("ui."+k)+":", v)
		}
	}
	riga("eng_nome", e.Name+" ("+e.ID+")")
	riga("eng_tipo", i18n.T("ui.eng_tipo_"+e.Kind))
	riga("eng_stato", i18n.T("ui.eng_stato_"+e.Status))
	riga("eng_cliente", e.Client)
	riga("eng_autorizzazione", e.Authorization)
	riga("eng_autorizzato_da", e.AuthorizedBy)
	if !e.From.IsZero() || !e.To.IsZero() {
		riga("eng_periodo", data(e.From)+" → "+data(e.To))
	}
	riga("eng_perimetro", strings.Join(e.Scope, " "))
	riga("eng_esclusi", strings.Join(e.Exclude, " "))
	riga("eng_regole", e.Rules)
	riga("rep_regole_applicate", e.RulesText())
	riga("eng_note", e.Notes)
	if len(f) == 0 {
		return
	}
	fmt.Println()
	for _, x := range f {
		fmt.Println(rigaRilievo(x))
	}
}

func rigaRilievo(f *engage.Finding) string {
	assente := ""
	if f.Absent {
		assente = " · " + i18n.T("ui.eng_assente")
	}
	return fmt.Sprintf("%s  %-8s %-14s %-24s %s%s", f.ID, i18n.T("ui.eng_g_"+f.Severity), i18n.T("ui.eng_st_"+f.Status), f.Asset, f.Title, assente)
}

func rigaRegistro(a engage.Action) string {
	var p []string
	for _, x := range []string{a.Kind, a.Target, a.Scan, a.Finding, a.Detail} {
		if x != "" {
			p = append(p, x)
		}
	}
	for _, k := range []string{"status", "severity", "error", "new_findings", "reopened", "verified", "format", "sha256"} {
		if v := a.Data[k]; v != "" {
			p = append(p, k+"="+v)
		}
	}
	return fmt.Sprintf("%4d %s %-20s %-9s %s", a.Seq, a.Time.Local().Format("2006-01-02 15:04:05"), a.Operator, a.Action, strings.Join(p, " · "))
}

// --- rilievi -------------------------------------------------------------------

func cmdRilievi(args []string) error {
	id, stato := "", ""
	var resto []string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--engagement", "-e":
			if i+1 < len(args) {
				i++
				id = args[i]
			}
		case "--status":
			// il filtro di findings; per finding set è il nuovo stato
			if args[0] != "findings" {
				resto = append(resto, args[i])
				continue
			}
			if i+1 < len(args) {
				i++
				stato = args[i]
			}
		default:
			resto = append(resto, args[i])
		}
	}
	if id == "" {
		if id = engage.Active(); id == "" {
			return i18n.Errorf("no active engagement: name one, or make one active with 'morrigan engagement use ID'")
		}
	}
	if args[0] == "findings" {
		l, err := engage.Findings(id)
		if err != nil {
			return err
		}
		var out []*engage.Finding
		for _, f := range l {
			if stato == "" || f.Status == stato || (stato == "open" && engage.OpenStatus(f.Status)) {
				out = append(out, f)
			}
		}
		if jsonOut {
			if out == nil {
				out = []*engage.Finding{}
			}
			return printJSON(out)
		}
		for _, f := range out {
			fmt.Println(rigaRilievo(f))
		}
		return nil
	}
	if len(resto) == 0 {
		return i18n.Errorf("usage: morrigan %s", usoRilievi)
	}
	switch resto[0] {
	case "show":
		if len(resto) < 2 {
			return i18n.Errorf("usage: morrigan %s", usoRilievi)
		}
		l, err := engage.Findings(id)
		if err != nil {
			return err
		}
		for _, f := range l {
			if f.ID == resto[1] {
				if jsonOut {
					return printJSON(f)
				}
				mostraRilievo(f)
				return nil
			}
		}
		return i18n.Errorf("no finding %s", resto[1])
	case "set":
		if len(resto) < 2 {
			return i18n.Errorf("usage: morrigan %s", usoRilievi)
		}
		c, err := leggiCambi(resto[2:])
		if err != nil {
			return err
		}
		f, err := engage.UpdateFinding(id, resto[1], c)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(f)
		}
		fmt.Println(rigaRilievo(f))
		return nil
	case "add":
		c, err := leggiCambi(resto[1:])
		if err != nil {
			return err
		}
		v := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		n := engage.Finding{Title: v(c.Title), Severity: v(c.Severity), Status: v(c.Status), Asset: v(c.Asset),
			Description: v(c.Description), Recommendation: v(c.Recommendation), Owner: v(c.Owner)}
		if c.Due != nil {
			n.Due = *c.Due
		}
		if c.Evidence != "" {
			n.Evidence = []engage.Evidence{{Time: time.Now(), Text: c.Evidence}}
		}
		f, err := engage.AddFinding(id, n)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(f)
		}
		fmt.Println(rigaRilievo(f))
		return nil
	case "verify":
		if len(resto) < 2 {
			return i18n.Errorf("usage: morrigan %s", usoRilievi)
		}
		return verificaRilievo(id, resto[1])
	case "attach":
		if len(resto) < 3 {
			return i18n.Errorf("usage: morrigan %s", usoRilievi)
		}
		var nota string
		for i := 3; i+1 < len(resto); i++ {
			if resto[i] == "--note" {
				nota = resto[i+1]
			}
		}
		ev, err := engage.AttachEvidence(id, resto[1], resto[2], nota)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(ev)
		}
		fmt.Println(ev.File + "  sha256 " + ev.SHA256)
		return nil
	case "import":
		if len(resto) < 2 {
			return i18n.Errorf("usage: morrigan %s", usoRilievi)
		}
		s, err := audit.Load(resto[1])
		if err != nil {
			return err
		}
		es, err := engage.ImportScan(id, s)
		if err != nil {
			return err
		}
		_ = engage.Record(id, engage.Action{Action: engage.ActScan, Kind: s.Kind, Target: s.Target, Scan: s.ID,
			Detail: i18n.Msg("imported from the history")})
		if jsonOut {
			return printJSON(es)
		}
		fmt.Println(i18n.Sprintf("%d new, %d seen again, %d reopened, %d no longer present.", es.Nuovi, es.Ritrovati, es.Riaperti, es.Assenti))
		return nil
	}
	return i18n.Errorf("usage: morrigan %s", usoRilievi)
}

func leggiCambi(args []string) (engage.Cambi, error) {
	var c engage.Cambi
	for i := 0; i < len(args); i++ {
		if i+1 >= len(args) {
			return c, i18n.Errorf("%s needs a value", args[i])
		}
		v := args[i+1]
		i++
		switch args[i-1] {
		case "--status":
			c.Status = &v
		case "--severity":
			c.Severity = &v
		case "--title":
			c.Title = &v
		case "--asset":
			c.Asset = &v
		case "--description":
			c.Description = &v
		case "--recommendation":
			c.Recommendation = &v
		case "--owner":
			c.Owner = &v
		case "--due":
			t, err := leggiData(v)
			if err != nil {
				return c, err
			}
			c.Due = &t
		case "--note":
			c.Note = v
		case "--evidence":
			c.Evidence = v
		default:
			return c, i18n.Errorf("unknown option: %s", args[i-1])
		}
	}
	return c, nil
}

func mostraRilievo(f *engage.Finding) {
	riga := func(k, v string) {
		if v != "" {
			fmt.Printf("%-16s %s\n", i18n.T("ui."+k)+":", v)
		}
	}
	riga("eng_f_titolo", f.ID+" — "+f.Title)
	riga("eng_f_gravita", i18n.T("ui.eng_g_"+f.Severity))
	riga("eng_f_stato", i18n.T("ui.eng_st_"+f.Status))
	riga("eng_f_risorsa", f.Asset)
	fonte := i18n.T("ui.mr_tipo_" + f.Source)
	if f.Source == "manual" {
		fonte = i18n.T("ui.eng_f_manuale")
	}
	riga("eng_f_fonte", fonte)
	riga("eng_f_responsabile", f.Owner)
	if !f.Due.IsZero() {
		riga("eng_f_scadenza", data(f.Due))
	}
	if !f.FirstSeen.IsZero() {
		riga("eng_f_visto", data(f.FirstSeen)+" → "+data(f.LastSeen))
	}
	riga("eng_f_descrizione", f.Description)
	riga("eng_f_raccomandazione", f.Recommendation)
	if len(f.Evidence) > 0 {
		fmt.Println(i18n.T("ui.eng_f_prove") + ":")
		for _, e := range f.Evidence {
			fmt.Printf("  %s %s %s\n", data(e.Time), e.Scan, e.Text)
		}
	}
	if len(f.History) > 0 {
		fmt.Println(i18n.T("ui.eng_f_storia") + ":")
		for _, h := range f.History {
			cambio := ""
			if h.To != "" {
				cambio = i18n.T("ui.eng_st_" + h.To)
				if h.From != "" {
					cambio = i18n.T("ui.eng_st_"+h.From) + " → " + cambio
				}
			}
			fmt.Printf("  %s %s %s %s\n", data(h.Time), h.Operator, cambio, h.Note)
		}
	}
}

// reportIncarico: morrigan engagement report [ID] [opzioni]
func reportIncarico(args []string) error {
	o := engage.ReportOptions{Version: version}
	formato, uscita := engage.FmtPDF, ""
	var id []string
	for i := 0; i < len(args); i++ {
		valore := func() (string, error) {
			if i+1 < len(args) {
				i++
				return args[i], nil
			}
			return "", i18n.Errorf("%s needs a value", args[i])
		}
		var err error
		switch a := args[i]; a {
		case "--summary":
			o.Cut = engage.CutSummary
		case "--no-log":
			o.NoLog = true
		case "--format", "-f":
			formato, err = valore()
		case "--status":
			var v string
			v, err = valore()
			o.Statuses = append(o.Statuses, strings.Split(v, ",")...)
		case "--min-severity":
			o.MinSeverity, err = valore()
		case "-o", "--output":
			uscita, err = valore()
		default:
			if strings.HasPrefix(a, "-") {
				return i18n.Errorf("unknown option: %s", a)
			}
			id = append(id, a)
		}
		if err != nil {
			return err
		}
	}
	e, err := incaricoDa(id)
	if err != nil {
		return err
	}
	r, err := engage.BuildReport(e.ID, o)
	if err != nil {
		return err
	}
	if uscita == "-" {
		b, err := r.Render(formato)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	p, err := engage.WriteReport(r, formato, uscita)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(map[string]string{"file": p, "format": formato})
	}
	fmt.Println(p)
	return nil
}

// verificaRilievo: lo scan che verifica il rilievo, dentro l'incarico attivo
func verificaRilievo(id, fid string) error {
	if engage.Active() != id {
		return i18n.Errorf("the engagement %s is not active: verification scans run inside the active engagement", id)
	}
	f, err := engage.FindFinding(id, fid)
	if err != nil {
		return err
	}
	o, err := engage.RetestOptions(f)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o.Dir = paths.ConfigDir()
	if !jsonOut {
		fmt.Fprintln(os.Stderr, i18n.Sprintf("Verifying %s: %s %s %s", fid, audit.KindName(o.Kind), o.Target, o.Ports))
	}
	s, err := audit.Run(ctx, o)
	if err != nil {
		return err
	}
	g, err := engage.FindFinding(id, fid)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(map[string]any{"scan": s.ID, "finding": g})
	}
	esito := i18n.Msg("still present")
	if g.Absent {
		esito = i18n.Msg("no longer found")
	}
	fmt.Println(i18n.Sprintf("%s: %s (scan %s) · %s", fid, esito, s.ID, i18n.T("ui.eng_st_"+g.Status)))
	return nil
}
