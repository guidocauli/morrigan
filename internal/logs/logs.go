// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lettura dei log della macchina locale: il journal di systemd (per
// servizio), i file di testo (syslog, rsyslog, anche .gz) e il registro del
// sistema su macOS (log show) e Windows (registro eventi). Filtri multipli:
// testo incluso ed escluso (anche espressioni regolari), priorità, periodo,
// servizi, programmi, host. Si tengono le ultime Max righe che passano i
// filtri; Segui legge le nuove righe man mano che arrivano.

package logs

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Origini dei log.
const (
	Journal = "journal"
	File    = "file"
	Sistema = "system" // macOS log show, Windows registro eventi
)

// Priorità come syslog: 0 emerg … 7 debug; -1 se non nota.
var NomiPriorita = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

// Voce: una riga di log.
type Voce struct {
	Time     time.Time         `json:"time"`
	Host     string            `json:"host,omitempty"`
	Unit     string            `json:"unit,omitempty"`    // servizio systemd
	Program  string            `json:"program,omitempty"` // identificativo syslog
	PID      int               `json:"pid,omitempty"`
	Priority int               `json:"priority"`
	Message  string            `json:"message"`
	Fields   map[string]string `json:"fields,omitempty"` // tutti i campi (journal, registro eventi)
}

// Filtro: le condizioni, tutte insieme.
type Filtro struct {
	Origine   string    // journal, file, system
	File      []string  // per File: percorsi o glob
	Testo     []string  // ogni termine deve comparire
	Escludi   []string  // nessuno deve comparire
	Regex     bool      // Testo ed Escludi sono espressioni regolari
	Maiusc    bool      // distingue maiuscole e minuscole
	Priorita  int       // mostra fino a questa priorità (0-7); -1 tutte
	Da, A     time.Time // periodo; zero: senza limite
	Servizi   []string  // unità systemd (journal) o nomi di registro (Windows)
	Programmi []string  // identificativi syslog
	Host      string
	Boot      bool   // solo l'avvio attuale (journal)
	Cartella  string // journal raccolti in una cartella (journalctl -D)
	Max       int    // righe tenute (le ultime)
}

// Valuta: il filtro pronto all'uso.
type valuta struct {
	f          Filtro
	inc, esc   []*regexp.Regexp
	incS, escS []string
	serv, prog map[string]bool
}

func (f Filtro) compila() (*valuta, error) {
	v := &valuta{f: f, serv: insieme(f.Servizi), prog: insieme(f.Programmi)}
	pre := ""
	if !f.Maiusc {
		pre = "(?i)"
	}
	for _, t := range f.Testo {
		if f.Regex {
			r, err := regexp.Compile(pre + t)
			if err != nil {
				return nil, fmt.Errorf("regex %q: %w", t, err)
			}
			v.inc = append(v.inc, r)
		} else {
			v.incS = append(v.incS, caso(t, f.Maiusc))
		}
	}
	for _, t := range f.Escludi {
		if f.Regex {
			r, err := regexp.Compile(pre + t)
			if err != nil {
				return nil, fmt.Errorf("regex %q: %w", t, err)
			}
			v.esc = append(v.esc, r)
		} else {
			v.escS = append(v.escS, caso(t, f.Maiusc))
		}
	}
	return v, nil
}

func insieme(l []string) map[string]bool {
	if len(l) == 0 {
		return nil
	}
	m := map[string]bool{}
	for _, x := range l {
		m[strings.ToLower(x)] = true
	}
	return m
}

func caso(s string, maiusc bool) string {
	if maiusc {
		return s
	}
	return strings.ToLower(s)
}

// Passa: la voce soddisfa il filtro.
func (v *valuta) passa(e Voce) bool {
	f := v.f
	if f.Priorita >= 0 && e.Priority > f.Priorita {
		return false
	}
	if !f.Da.IsZero() && !e.Time.IsZero() && e.Time.Before(f.Da) {
		return false
	}
	if !f.A.IsZero() && !e.Time.IsZero() && e.Time.After(f.A) {
		return false
	}
	if v.serv != nil && f.Origine != Journal && !v.serv[strings.ToLower(e.Unit)] {
		return false
	}
	if v.prog != nil && !v.prog[strings.ToLower(e.Program)] {
		return false
	}
	if f.Host != "" && !strings.EqualFold(f.Host, e.Host) {
		return false
	}
	riga := e.Unit + " " + e.Program + " " + e.Host + " " + e.Message
	rc := caso(riga, f.Maiusc)
	for _, s := range v.incS {
		if !strings.Contains(rc, s) {
			return false
		}
	}
	for _, s := range v.escS {
		if strings.Contains(rc, s) {
			return false
		}
	}
	for _, r := range v.inc {
		if !r.MatchString(riga) {
			return false
		}
	}
	for _, r := range v.esc {
		if r.MatchString(riga) {
			return false
		}
	}
	return true
}

// Leggi: le ultime f.Max voci che passano il filtro, dalla più vecchia.
func Leggi(ctx context.Context, f Filtro) ([]Voce, error) {
	v, err := f.compila()
	if err != nil {
		return nil, err
	}
	if f.Max <= 0 {
		f.Max = 5000
	}
	anello := make([]Voce, 0, min(f.Max, 1024))
	inizio := 0
	tieni := func(e Voce) {
		if !v.passa(e) {
			return
		}
		if len(anello) < f.Max {
			anello = append(anello, e)
			return
		}
		anello[inizio] = e
		inizio = (inizio + 1) % f.Max
	}
	switch f.Origine {
	case Journal:
		err = leggiJournal(ctx, f, false, tieni)
	case File:
		err = leggiFile(ctx, f, tieni)
	case Sistema:
		err = leggiSistema(ctx, f, tieni)
	default:
		err = fmt.Errorf("unknown log source: %s", f.Origine)
	}
	out := append(append([]Voce{}, anello[inizio:]...), anello[:inizio]...)
	if f.Origine == File {
		// file diversi: in ordine di tempo (le righe senza ora restano dove sono)
		sort.SliceStable(out, func(i, j int) bool {
			return !out[i].Time.IsZero() && !out[j].Time.IsZero() && out[i].Time.Before(out[j].Time)
		})
	}
	return out, err
}

// Segui: le nuove voci che passano il filtro, fino all'annullamento.
func Segui(ctx context.Context, f Filtro, emetti func(Voce)) error {
	v, err := f.compila()
	if err != nil {
		return err
	}
	tieni := func(e Voce) {
		if v.passa(e) {
			emetti(e)
		}
	}
	switch f.Origine {
	case Journal:
		return leggiJournal(ctx, f, true, tieni)
	case File:
		return seguiFile(ctx, f, tieni)
	}
	return fmt.Errorf("follow is not available for %s", f.Origine)
}

// --- journal ---------------------------------------------------------------------------

func argomentiJournal(f Filtro, segui bool) []string {
	a := []string{"-o", "json", "--no-pager", "-q"}
	if segui {
		a = append(a, "-f", "-n", "0")
	} else {
		if !f.Da.IsZero() {
			a = append(a, "--since", f.Da.Format("2006-01-02 15:04:05"))
		}
		if !f.A.IsZero() {
			a = append(a, "--until", f.A.Format("2006-01-02 15:04:05"))
		}
	}
	if f.Cartella != "" {
		a = append(a, "-D", f.Cartella)
	}
	if f.Boot {
		a = append(a, "-b")
	}
	if f.Priorita >= 0 && f.Priorita < 7 {
		a = append(a, "-p", strconv.Itoa(f.Priorita))
	}
	for _, u := range f.Servizi {
		a = append(a, "-u", u)
	}
	for _, p := range f.Programmi {
		a = append(a, "-t", p)
	}
	return a
}

// voce del journal: i valori sono stringhe o array di byte
func voceJournal(b []byte) (Voce, bool) {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return Voce{}, false
	}
	campi := map[string]string{}
	for k, x := range m {
		switch y := x.(type) {
		case string:
			campi[k] = y
		case []any:
			bs := make([]byte, 0, len(y))
			for _, z := range y {
				if n, ok := z.(float64); ok {
					bs = append(bs, byte(n))
				}
			}
			campi[k] = string(bs)
		case float64:
			campi[k] = strconv.FormatFloat(y, 'f', -1, 64)
		}
	}
	e := Voce{Host: campi["_HOSTNAME"], Unit: campi["_SYSTEMD_UNIT"], Program: campi["SYSLOG_IDENTIFIER"],
		Message: campi["MESSAGE"], Priority: -1, Fields: campi}
	if e.Unit == "" {
		e.Unit = campi["_SYSTEMD_USER_UNIT"]
	}
	if us, err := strconv.ParseInt(campi["__REALTIME_TIMESTAMP"], 10, 64); err == nil {
		e.Time = time.UnixMicro(us)
	}
	if p, err := strconv.Atoi(campi["PRIORITY"]); err == nil {
		e.Priority = p
	}
	e.PID, _ = strconv.Atoi(campi["_PID"])
	// campi interni e cursori: lunghi e inutili da mostrare
	for k := range campi {
		if strings.HasPrefix(k, "__") {
			delete(campi, k)
		}
	}
	return e, true
}

func leggiJournal(ctx context.Context, f Filtro, segui bool, tieni func(Voce)) error {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return errors.New("journalctl not found: the journal is available only with systemd")
	}
	cmd := exec.CommandContext(ctx, "journalctl", argomentiJournal(f, segui)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		if e, ok := voceJournal(sc.Bytes()); ok {
			tieni(e)
		}
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		if s := strings.TrimSpace(errBuf.String()); s != "" {
			return errors.New(s)
		}
		return err
	}
	// senza i permessi journalctl mostra solo le voci dell'utente e lo dice
	if s := strings.TrimSpace(errBuf.String()); s != "" {
		return &Avviso{s}
	}
	return nil
}

// Avviso: la lettura è riuscita, ma qualcosa manca (permessi).
type Avviso struct{ Testo string }

func (a *Avviso) Error() string { return a.Testo }

// Servizi: le unità systemd presenti nel journal (della cartella, se data).
func Servizi(ctx context.Context, cartella string) ([]string, error) {
	a := []string{"-F", "_SYSTEMD_UNIT", "--no-pager"}
	if cartella != "" {
		a = append(a, "-D", cartella)
	}
	b, err := exec.CommandContext(ctx, "journalctl", a...).Output()
	if err != nil {
		return nil, err
	}
	var l []string
	for _, r := range strings.Split(string(b), "\n") {
		if r = strings.TrimSpace(r); r != "" {
			l = append(l, r)
		}
	}
	sort.Strings(l)
	return l, nil
}

// --- file di testo ------------------------------------------------------------------------

var (
	reBSD  = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[ ]+)(?:\[(\d+)\])?: ?(.*)$`)
	reISO  = regexp.MustCompile(`^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?) (\S+) ([^:\[ ]+)(?:\[(\d+)\])?: ?(.*)$`)
	re5424 = regexp.MustCompile(`^<(\d+)>1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|\[.*?\]) ?(.*)$`)
	// righe senza host (log delle applicazioni): solo l'ora all'inizio
	reOra = regexp.MustCompile(`^\[?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\]?\s+(.*)$`)
	// la priorità dal testo, se la riga non la dice
	rePrio = []struct {
		re *regexp.Regexp
		p  int
	}{
		{regexp.MustCompile(`(?i)\b(emerg|panic)\b`), 0},
		{regexp.MustCompile(`(?i)\b(alert)\b`), 1},
		{regexp.MustCompile(`(?i)\b(crit|critical|fatal)\b`), 2},
		{regexp.MustCompile(`(?i)\b(err|error|errore|failed|failure)\b`), 3},
		{regexp.MustCompile(`(?i)\b(warn|warning|attenzione)\b`), 4},
		{regexp.MustCompile(`(?i)\b(notice)\b`), 5},
		{regexp.MustCompile(`(?i)\b(debug|trace)\b`), 7},
	}
)

func prioritaDalTesto(s string) int {
	for _, x := range rePrio {
		if x.re.MatchString(s) {
			return x.p
		}
	}
	return 6
}

func parseOra(s string) time.Time {
	s = strings.Replace(s, ",", ".", 1)
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999"} {
		if t, err := time.ParseInLocation(f, s, time.Local); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ParseRiga: una riga di un file di log in voce (ora: per l'anno delle righe BSD).
func ParseRiga(riga string, ora time.Time) Voce {
	e := Voce{Message: riga, Priority: -1}
	switch {
	case re5424.MatchString(riga):
		m := re5424.FindStringSubmatch(riga)
		pri, _ := strconv.Atoi(m[1])
		e.Priority = pri % 8
		e.Time, e.Host, e.Program, e.Message = parseOra(m[2]), m[3], m[4], m[6]
		e.PID, _ = strconv.Atoi(m[5])
		return e
	case reISO.MatchString(riga):
		m := reISO.FindStringSubmatch(riga)
		e.Time, e.Host, e.Program, e.Message = parseOra(m[1]), m[2], m[3], m[5]
		e.PID, _ = strconv.Atoi(m[4])
	case reBSD.MatchString(riga):
		m := reBSD.FindStringSubmatch(riga)
		t, err := time.ParseInLocation("Jan _2 15:04:05 2006", m[1]+" "+strconv.Itoa(ora.Year()), time.Local)
		if err == nil && t.After(ora.Add(48*time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		e.Time, e.Host, e.Program, e.Message = t, m[2], m[3], m[5]
		e.PID, _ = strconv.Atoi(m[4])
	case reOra.MatchString(riga):
		m := reOra.FindStringSubmatch(riga)
		e.Time, e.Message = parseOra(m[1]), m[2]
	}
	e.Priority = prioritaDalTesto(e.Message)
	return e
}

func apri(p string) (io.ReadCloser, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(p, ".gz") {
		return f, nil
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{z, f}, nil
}

// espandi: i file dei glob, i più vecchi prima.
func espandi(l []string) ([]string, error) {
	var out []string
	visti := map[string]bool{}
	for _, g := range l {
		m, err := filepath.Glob(g)
		if err != nil {
			return nil, err
		}
		if len(m) == 0 {
			return nil, fmt.Errorf("%s: no files", g)
		}
		sort.SliceStable(m, func(i, j int) bool {
			a, _ := os.Stat(m[i])
			b, _ := os.Stat(m[j])
			return a != nil && b != nil && a.ModTime().Before(b.ModTime())
		})
		for _, x := range m {
			if !visti[x] {
				visti[x] = true
				out = append(out, x)
			}
		}
	}
	return out, nil
}

func leggiFile(ctx context.Context, f Filtro, tieni func(Voce)) error {
	l, err := espandi(f.File)
	if err != nil {
		return err
	}
	ora := time.Now()
	var errori []string
	for _, p := range l {
		if fi, err := os.Stat(p); err == nil && !f.Da.IsZero() && fi.ModTime().Before(f.Da) {
			continue // finito prima del periodo
		}
		r, err := apri(p)
		if err != nil {
			errori = append(errori, err.Error())
			continue
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		host, _ := os.Hostname()
		for i := 0; sc.Scan(); i++ {
			if i%8192 == 0 && ctx.Err() != nil {
				r.Close()
				return ctx.Err()
			}
			e := ParseRiga(sc.Text(), ora)
			if e.Host == "" {
				e.Host = host
			}
			if e.Program == "" {
				e.Program = filepath.Base(p)
			}
			e.Unit = p
			tieni(e)
		}
		r.Close()
	}
	if len(errori) > 0 {
		if len(errori) == len(l) {
			return errors.New(strings.Join(errori, "; "))
		}
		return &Avviso{strings.Join(errori, "; ")}
	}
	return nil
}

// seguiFile: le righe aggiunte ai file (controllo ogni secondo; un file
// ruotato si riapre dall'inizio).
func seguiFile(ctx context.Context, f Filtro, tieni func(Voce)) error {
	l, err := espandi(f.File)
	if err != nil {
		return err
	}
	type stato struct {
		pos   int64
		info  fs.FileInfo
		resto string
	}
	st := map[string]*stato{}
	for _, p := range l {
		if strings.HasSuffix(p, ".gz") {
			continue
		}
		if fi, err := os.Stat(p); err == nil {
			st[p] = &stato{pos: fi.Size(), info: fi}
		}
	}
	host, _ := os.Hostname()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		for p, s := range st {
			fi, err := os.Stat(p)
			if err != nil {
				continue
			}
			if !os.SameFile(fi, s.info) || fi.Size() < s.pos {
				s.pos, s.resto = 0, "" // ruotato
			}
			s.info = fi
			if fi.Size() == s.pos {
				continue
			}
			fh, err := os.Open(p)
			if err != nil {
				continue
			}
			_, _ = fh.Seek(s.pos, io.SeekStart)
			b, _ := io.ReadAll(io.LimitReader(fh, 4<<20))
			fh.Close()
			s.pos += int64(len(b))
			testo := s.resto + string(b)
			righe := strings.Split(testo, "\n")
			s.resto = righe[len(righe)-1]
			for _, r := range righe[:len(righe)-1] {
				e := ParseRiga(r, time.Now())
				if e.Host == "" {
					e.Host = host
				}
				if e.Program == "" {
					e.Program = filepath.Base(p)
				}
				e.Unit = p
				tieni(e)
			}
		}
	}
}

// FileDisponibili: i file di log del sistema (fino a due livelli sotto le
// cartelle solite), con il segno di quelli leggibili.
type FileLog struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Readable bool      `json:"readable"`
}

func FileDisponibili() []FileLog {
	var basi []string
	switch runtime.GOOS {
	case "windows":
		basi = []string{filepath.Join(os.Getenv("ProgramData"), "Logs")}
	case "darwin":
		basi = []string{"/var/log", "/Library/Logs", filepath.Join(os.Getenv("HOME"), "Library/Logs")}
	default:
		basi = []string{"/var/log"}
	}
	var out []FileLog
	for _, b := range basi {
		radice := strings.Count(filepath.Clean(b), string(os.PathSeparator))
		_ = filepath.WalkDir(b, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if strings.Count(p, string(os.PathSeparator))-radice >= 2 || d.Name() == "journal" {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || binario(d.Name()) {
				return nil
			}
			fi, err := d.Info()
			if err != nil || fi.Size() == 0 {
				return nil
			}
			fl := FileLog{Path: p, Size: fi.Size(), Modified: fi.ModTime()}
			if fh, err := os.Open(p); err == nil {
				fl.Readable = true
				fh.Close()
			}
			out = append(out, fl)
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// file che non sono testo (wtmp, lastlog, database)
func binario(n string) bool {
	for _, x := range []string{"wtmp", "btmp", "lastlog", "faillog", "utmp", ".db", ".journal", ".xz", ".zst", ".bz2", ".tdb", ".dat"} {
		if strings.Contains(n, x) {
			return true
		}
	}
	return false
}

// --- registro del sistema (macOS, Windows) ---------------------------------------------------

const psEventi = `$ErrorActionPreference='Stop'
$h=@{LogName=($env:MORRIGAN_LOGS -split ',')}
if($env:MORRIGAN_DA){$h.StartTime=[datetime]::Parse($env:MORRIGAN_DA)}
$l=Get-WinEvent -FilterHashtable $h -MaxEvents ([int]$env:MORRIGAN_MAX) -ErrorAction SilentlyContinue | ForEach-Object {
 [pscustomobject]@{t=$_.TimeCreated.ToUniversalTime().ToString('o');l=$_.Level;log=$_.LogName;p=$_.ProviderName;id=$_.Id;pid=$_.ProcessId;h=$_.MachineName;m=$_.Message}}
ConvertTo-Json -Compress -InputObject @($l)`

// livelli di Windows (1 critico … 5 dettagliato) in priorità syslog
var livelloWin = map[int]int{1: 2, 2: 3, 3: 4, 4: 6, 0: 6, 5: 7}

// ParseEventiWindows: l'uscita di psEventi.
func ParseEventiWindows(b []byte) ([]Voce, error) {
	var l []struct {
		T   string `json:"t"`
		L   int    `json:"l"`
		Log string `json:"log"`
		P   string `json:"p"`
		ID  int    `json:"id"`
		PID int    `json:"pid"`
		H   string `json:"h"`
		M   string `json:"m"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	out := make([]Voce, 0, len(l))
	for i := len(l) - 1; i >= 0; i-- { // Get-WinEvent: dal più nuovo
		x := l[i]
		t, _ := time.Parse(time.RFC3339Nano, x.T)
		out = append(out, Voce{Time: t, Host: x.H, Unit: x.Log, Program: x.P, PID: x.PID, Priority: livelloWin[x.L],
			Message: strings.TrimSpace(x.M), Fields: map[string]string{"EventID": strconv.Itoa(x.ID), "Log": x.Log, "Provider": x.P}})
	}
	return out, nil
}

// voce di log show --style ndjson (macOS)
type voceMac struct {
	Time    string `json:"timestamp"`
	Type    string `json:"messageType"`
	Proc    string `json:"processImagePath"`
	PID     int    `json:"processID"`
	Sub     string `json:"subsystem"`
	Cat     string `json:"category"`
	Message string `json:"eventMessage"`
}

var tipoMac = map[string]int{"Fault": 2, "Error": 3, "Default": 5, "Info": 6, "Debug": 7}

// ParseMac: una riga di log show --style ndjson.
func ParseMac(b []byte) (Voce, bool) {
	var v voceMac
	if json.Unmarshal(b, &v) != nil || v.Message == "" {
		return Voce{}, false
	}
	t, _ := time.ParseInLocation("2006-01-02 15:04:05.000000-0700", v.Time, time.Local)
	p, ok := tipoMac[v.Type]
	if !ok {
		p = 6
	}
	return Voce{Time: t, Unit: v.Sub, Program: filepath.Base(v.Proc), PID: v.PID, Priority: p, Message: v.Message,
		Fields: map[string]string{"subsystem": v.Sub, "category": v.Cat, "process": v.Proc}}, true
}

func leggiSistema(ctx context.Context, f Filtro, tieni func(Voce)) error {
	switch runtime.GOOS {
	case "windows":
		logs := f.Servizi
		if len(logs) == 0 {
			logs = []string{"System", "Application"}
		}
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psEventi)
		env := append(os.Environ(), "MORRIGAN_LOGS="+strings.Join(logs, ","), "MORRIGAN_MAX="+strconv.Itoa(max(f.Max, 100)))
		if !f.Da.IsZero() {
			env = append(env, "MORRIGAN_DA="+f.Da.Format(time.RFC3339))
		}
		cmd.Env = env
		b, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("event log: %w", err)
		}
		l, err := ParseEventiWindows(b)
		if err != nil {
			return err
		}
		for _, e := range l {
			tieni(e)
		}
		return nil
	case "darwin":
		a := []string{"show", "--style", "ndjson", "--info"}
		if f.Priorita == 7 {
			a = append(a, "--debug")
		}
		if !f.Da.IsZero() {
			a = append(a, "--start", f.Da.Format("2006-01-02 15:04:05"))
		} else {
			a = append(a, "--last", "1h")
		}
		cmd := exec.CommandContext(ctx, "log", a...)
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			if e, ok := ParseMac(sc.Bytes()); ok {
				tieni(e)
			}
		}
		_ = cmd.Wait()
		return nil
	}
	return errors.New("the system log is available on macOS and Windows; on Linux use the journal or the files")
}

// OrigineDefault: la prima origine disponibile sul sistema.
func OrigineDefault() string {
	switch runtime.GOOS {
	case "windows", "darwin":
		return Sistema
	}
	if _, err := exec.LookPath("journalctl"); err == nil {
		return Journal
	}
	return File
}
