// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Indicatori di compromissione: indirizzi, reti e domini noti come ostili.
// Due fonti: la lista propria (paths.ConfigDir()/ioc.txt, una voce per riga
// con un commento dopo #) e le liste pubbliche scelte (ioc-feeds.json),
// scaricate quando si chiede o prima degli scan programmati e tenute nella
// cache. L'analisi degli scan non usa la rete: confronta con le copie.
//
// Dove si cerca: dispositivi della LAN, host del port scan, indirizzi degli
// accessi (critico se l'accesso è riuscito), nomi e indirizzi della
// superficie esterna.

package blue

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/osint"
	"github.com/guidocauli/morrigan/internal/paths"
)

// Feed: una lista pubblica di indicatori.
type Feed struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
	// Every: ore fra un aggiornamento e l'altro (0: 24)
	Every int    `json:"every,omitempty"`
	Note  string `json:"note,omitempty"`
}

// StatoFeed: l'ultimo aggiornamento di una lista.
type StatoFeed struct {
	Updated time.Time `json:"updated,omitzero"`
	Count   int       `json:"count"`
	Error   string    `json:"error,omitempty"`
	Tried   time.Time `json:"tried,omitzero"`
}

// FeedPredefinite: liste pubbliche note, spente finché non si accendono.
var FeedPredefinite = []Feed{
	{Name: "feodotracker", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", Note: "abuse.ch Feodo Tracker: botnet C2"},
	{Name: "spamhaus-drop", URL: "https://www.spamhaus.org/drop/drop.txt", Note: "Spamhaus DROP: reti dirottate o criminali"},
	{Name: "blocklist-de", URL: "https://lists.blocklist.de/lists/all.txt", Note: "blocklist.de: attacchi a SSH, posta, web"},
	{Name: "urlhaus-hosts", URL: "https://urlhaus.abuse.ch/downloads/hostfile/", Note: "abuse.ch URLhaus: domini che distribuiscono malware"},
}

func listaPropria() string { return filepath.Join(paths.ConfigDir(), "ioc.txt") }
func feedPath() string     { return filepath.Join(paths.ConfigDir(), "ioc-feeds.json") }
func cacheDir() string     { return filepath.Join(paths.CacheDir(), "ioc") }
func statoPath() string    { return filepath.Join(cacheDir(), "stato.json") }

func copiaFeed(nome string) string { return filepath.Join(cacheDir(), nome+".txt") }

// Feeds: le liste pubbliche (le predefinite se non si è scelto niente).
func Feeds() []Feed {
	b, err := os.ReadFile(feedPath())
	if err != nil {
		return append([]Feed(nil), FeedPredefinite...)
	}
	var l []Feed
	if json.Unmarshal(b, &l) != nil {
		return append([]Feed(nil), FeedPredefinite...)
	}
	return l
}

// SaveFeeds salva le liste pubbliche.
func SaveFeeds(l []Feed) error {
	visti := map[string]bool{}
	for i := range l {
		l[i].Name = strings.TrimSpace(l[i].Name)
		l[i].URL = strings.TrimSpace(l[i].URL)
		if !nomeFeed(l[i].Name) {
			return i18n.Errorf("invalid list name: %s (letters, digits, - and _)", l[i].Name)
		}
		if visti[l[i].Name] {
			return i18n.Errorf("list %s twice", l[i].Name)
		}
		visti[l[i].Name] = true
		if !strings.HasPrefix(l[i].URL, "https://") && !strings.HasPrefix(l[i].URL, "http://") {
			return i18n.Errorf("list %s: the address must start with https://", l[i].Name)
		}
	}
	return scriviJSON(feedPath(), l)
}

func nomeFeed(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// StatiFeed: l'ultimo aggiornamento di ogni lista.
func StatiFeed() map[string]StatoFeed {
	m := map[string]StatoFeed{}
	if b, err := os.ReadFile(statoPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// --- voci --------------------------------------------------------------------------------

// Voce: un indicatore.
type Voce struct {
	Valore string `json:"value"`
	Nota   string `json:"note,omitempty"`
}

// normalizza un indicatore: indirizzo, rete o dominio ("" se non lo è)
func normalizza(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.Trim(v, "[]\"'")
	v = strings.TrimSuffix(v, ".")
	// difesa dei link: hxxp://, [.]
	v = strings.ReplaceAll(v, "[.]", ".")
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
		if j := strings.IndexAny(v, "/:?"); j >= 0 {
			v = v[:j]
		}
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Unmap().String()
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked().String()
	}
	if dominio(v) {
		return v
	}
	return ""
}

func dominio(s string) bool {
	if len(s) < 4 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	ult := s[strings.LastIndexByte(s, '.')+1:]
	if strings.Trim(ult, "0123456789") == "" {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if p == "" || len(p) > 63 {
			return false
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// leggiVoci: una voce per riga; commenti dopo # o ; ; formati host
// (0.0.0.0 dominio), CSV (primo campo), elenchi con più colonne
func leggiVoci(b []byte) []Voce {
	var out []Voce
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		riga := strings.TrimSpace(sc.Text())
		if riga == "" || riga[0] == '#' || riga[0] == ';' || strings.HasPrefix(riga, "//") {
			continue
		}
		nota := ""
		for _, sep := range []string{" #", "\t#", " ;", "\t;"} {
			if i := strings.Index(riga, sep); i >= 0 {
				nota = strings.TrimSpace(riga[i+len(sep):])
				riga = strings.TrimSpace(riga[:i])
			}
		}
		campi := strings.FieldsFunc(riga, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' })
		if len(campi) == 0 {
			continue
		}
		v := campi[0]
		if (v == "0.0.0.0" || v == "127.0.0.1") && len(campi) > 1 {
			v = campi[1]
		}
		if n := normalizza(v); n != "" && n != "localhost" {
			out = append(out, Voce{n, nota})
		}
	}
	return out
}

// Own: la lista propria.
func Own() []Voce {
	b, err := os.ReadFile(listaPropria())
	if err != nil {
		return nil
	}
	return leggiVoci(b)
}

func scriviPropria(l []Voce) error {
	var b strings.Builder
	b.WriteString("# Morrigan: indicatori di compromissione (indirizzo, rete CIDR o dominio, # nota)\n")
	for _, v := range l {
		b.WriteString(v.Valore)
		if v.Nota != "" {
			b.WriteString(" # " + strings.ReplaceAll(v.Nota, "\n", " "))
		}
		b.WriteByte('\n')
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(listaPropria(), []byte(b.String()), 0o600)
}

// AddOwn aggiunge indicatori alla lista propria (quelli già presenti
// cambiano nota); dà quanti erano validi.
func AddOwn(valori []string, nota string) (int, error) {
	l := Own()
	idx := map[string]int{}
	for i, v := range l {
		idx[v.Valore] = i
	}
	n := 0
	for _, x := range valori {
		v := normalizza(x)
		if v == "" {
			return n, i18n.Errorf("not an address, network or domain: %s", x)
		}
		n++
		if i, ok := idx[v]; ok {
			if nota != "" {
				l[i].Nota = nota
			}
			continue
		}
		idx[v] = len(l)
		l = append(l, Voce{v, strings.TrimSpace(nota)})
	}
	return n, scriviPropria(l)
}

// ImportOwn aggiunge gli indicatori di un file di testo.
func ImportOwn(p string) (int, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	l := Own()
	idx := map[string]bool{}
	for _, v := range l {
		idx[v.Valore] = true
	}
	n := 0
	for _, v := range leggiVoci(b) {
		if !idx[v.Valore] {
			idx[v.Valore] = true
			l = append(l, v)
			n++
		}
	}
	return n, scriviPropria(l)
}

// RemoveOwn toglie un indicatore dalla lista propria.
func RemoveOwn(valore string) error {
	v := normalizza(valore)
	l := Own()
	var out []Voce
	for _, x := range l {
		if x.Valore != v {
			out = append(out, x)
		}
	}
	if len(out) == len(l) {
		return i18n.Errorf("no indicator %s", valore)
	}
	return scriviPropria(out)
}

// --- aggiornamento delle liste pubbliche -------------------------------------------------------

var muFeed sync.Mutex

// UpdateFeeds scarica le liste accese scadute (tutte con forza); dà quante
// ha aggiornato e il primo errore.
func UpdateFeeds(ctx context.Context, forza bool) (int, error) {
	muFeed.Lock()
	defer muFeed.Unlock()
	stati := StatiFeed()
	rete := osint.NuovaRete()
	n := 0
	var primo error
	for _, f := range Feeds() {
		if !f.Enabled {
			continue
		}
		ogni := time.Duration(f.Every) * time.Hour
		if ogni <= 0 {
			ogni = 24 * time.Hour
		}
		st := stati[f.Name]
		if !forza && !st.Tried.IsZero() && time.Since(st.Tried) < ogni {
			continue
		}
		st.Tried = time.Now()
		b, err := rete.Grezzo(ctx, osint.Richiesta{Fonte: "ioc", URL: f.URL, NoCache: true})
		if err != nil {
			if errors.Is(err, audit.ErrCancelled) {
				return n, err
			}
			st.Error = err.Error()
			if primo == nil {
				primo = fmt.Errorf("%s: %w", f.Name, err)
			}
			stati[f.Name] = st
			continue
		}
		voci := leggiVoci(b)
		var out strings.Builder
		for _, v := range voci {
			out.WriteString(v.Valore + "\n")
		}
		if err := os.MkdirAll(cacheDir(), 0o700); err != nil {
			return n, err
		}
		if err := os.WriteFile(copiaFeed(f.Name), []byte(out.String()), 0o600); err != nil {
			return n, err
		}
		st.Updated, st.Count, st.Error = time.Now(), len(voci), ""
		stati[f.Name] = st
		n++
	}
	if err := scriviJSON(statoPath(), stati); err != nil {
		return n, err
	}
	indiceCache.Lock()
	indiceCache.firma = ""
	indiceCache.Unlock()
	return n, primo
}

// --- indice e ricerca --------------------------------------------------------------------------

// Hit: un indicatore trovato.
type Hit struct {
	Valore     string // il valore cercato
	Indicatore string // la voce della lista (anche una rete o un dominio padre)
	Fonte      string // "own" o il nome della lista
	Nota       string
}

type rete struct {
	p     netip.Prefix
	fonte string
	nota  string
}

// Indice: gli indicatori pronti per la ricerca.
type Indice struct {
	ip      map[netip.Addr]Voce
	ipFonte map[netip.Addr]string
	reti    []rete
	domini  map[string]Voce
	dFonte  map[string]string
	N       int
}

func nuovoIndice() *Indice {
	return &Indice{ip: map[netip.Addr]Voce{}, ipFonte: map[netip.Addr]string{}, domini: map[string]Voce{}, dFonte: map[string]string{}}
}

func (x *Indice) aggiungi(v Voce, fonte string) {
	x.N++
	if a, err := netip.ParseAddr(v.Valore); err == nil {
		if _, c := x.ip[a]; !c || fonte == "own" {
			x.ip[a], x.ipFonte[a] = v, fonte
		}
		return
	}
	if p, err := netip.ParsePrefix(v.Valore); err == nil {
		x.reti = append(x.reti, rete{p, fonte, v.Nota})
		return
	}
	if _, c := x.domini[v.Valore]; !c || fonte == "own" {
		x.domini[v.Valore], x.dFonte[v.Valore] = v, fonte
	}
}

// Cerca un indirizzo o un nome.
func (x *Indice) Cerca(valore string) (Hit, bool) {
	v := normalizza(valore)
	if v == "" {
		return Hit{}, false
	}
	if a, err := netip.ParseAddr(v); err == nil {
		if voce, ok := x.ip[a]; ok {
			return Hit{v, voce.Valore, x.ipFonte[a], voce.Nota}, true
		}
		for _, r := range x.reti {
			if r.p.Contains(a) {
				return Hit{v, r.p.String(), r.fonte, r.nota}, true
			}
		}
		return Hit{}, false
	}
	if strings.Contains(v, "/") {
		return Hit{}, false
	}
	// il nome e i domini che lo contengono
	for n := v; strings.Contains(n, "."); n = n[strings.IndexByte(n, '.')+1:] {
		if voce, ok := x.domini[n]; ok {
			return Hit{v, voce.Valore, x.dFonte[n], voce.Nota}, true
		}
	}
	return Hit{}, false
}

// l'indice si rilegge solo se le liste cambiano
var indiceCache struct {
	sync.Mutex
	firma string
	x     *Indice
}

func firmaListe() string {
	h := sha256.New()
	for _, p := range append([]string{listaPropria(), feedPath()}, feedAccese()...) {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(h, "%s %d %d\n", p, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func feedAccese() []string {
	var l []string
	for _, f := range Feeds() {
		if f.Enabled {
			l = append(l, copiaFeed(f.Name))
		}
	}
	return l
}

// Index: la lista propria e le copie delle liste accese.
func Index() *Indice {
	indiceCache.Lock()
	defer indiceCache.Unlock()
	f := firmaListe()
	if indiceCache.x != nil && indiceCache.firma == f {
		return indiceCache.x
	}
	x := nuovoIndice()
	for _, v := range Own() {
		x.aggiungi(v, "own")
	}
	for _, fd := range Feeds() {
		if !fd.Enabled {
			continue
		}
		if b, err := os.ReadFile(copiaFeed(fd.Name)); err == nil {
			for _, v := range leggiVoci(b) {
				x.aggiungi(v, fd.Name)
			}
		}
	}
	sort.Slice(x.reti, func(i, j int) bool { return x.reti[i].p.Bits() > x.reti[j].p.Bits() })
	indiceCache.firma, indiceCache.x = f, x
	return x
}

// --- analisi degli scan ----------------------------------------------------------------------

func fonteTesto(h Hit) string {
	f := h.Fonte
	if f == "own" {
		f = i18n.T("ui.blue_lista_propria")
	}
	if h.Nota != "" {
		f += " (" + h.Nota + ")"
	}
	if h.Indicatore != h.Valore {
		f = h.Indicatore + " · " + f
	}
	return f
}

func analizzaIOC(s *audit.Scan) {
	x := Index()
	if x.N == 0 {
		return
	}
	add := func(check, sev, subject string, args ...string) {
		for _, f := range s.Findings {
			if f.Check == check && f.Subject == subject {
				return
			}
		}
		s.Findings = append(s.Findings, audit.Finding{Check: check, Severity: sev, Subject: subject, Args: args})
	}
	cerca := func(valore, dove string) {
		if h, ok := x.Cerca(valore); ok {
			add("i_hit", audit.Critical, h.Valore+"|"+dove, h.Valore, dove, fonteTesto(h))
		}
	}
	switch s.Kind {
	case audit.KindARP:
		for _, d := range s.Devices {
			cerca(d.IP, i18n.T("ui.mr_tipo_arp"))
		}
	case audit.KindPorts:
		for _, h := range s.Hosts {
			if h.Status != "up" {
				continue
			}
			cerca(h.Address, i18n.T("ui.mr_tipo_ports"))
			if h.Hostname != "" {
				cerca(h.Hostname, i18n.T("ui.mr_tipo_ports"))
			}
		}
	case audit.KindExternal:
		if e := s.External; e != nil {
			for _, n := range e.Names {
				cerca(n.Name, i18n.T("ui.mr_tipo_external"))
				if n.CNAME != "" {
					cerca(n.CNAME, n.Name)
				}
				for _, a := range append(append([]string{}, n.A...), n.AAAA...) {
					cerca(a, n.Name)
				}
			}
			for _, ni := range e.Networks {
				cerca(ni.IP, i18n.T("ui.mr_tipo_external"))
			}
		}
	case audit.KindAccess:
		if a := s.Access; a != nil {
			falliti := map[string]int{}
			for _, ev := range a.Events {
				h, ok := x.Cerca(ev.IP)
				if !ok {
					continue
				}
				if ev.OK {
					add("i_access_ok", audit.Critical, h.Valore+"|"+ev.User+"@"+ev.Host, ev.User+"@"+ev.Host, h.Valore,
						ev.Time.Local().Format("2006-01-02 15:04"), fonteTesto(h))
				} else {
					falliti[ev.IP]++
				}
			}
			for ip, n := range falliti {
				h, _ := x.Cerca(ip)
				add("i_access_fail", audit.Warning, h.Valore, h.Valore, fmt.Sprint(n), fonteTesto(h))
			}
		}
	}
}

// Check cerca un valore negli indicatori.
func Check(valore string) (Hit, bool) { return Index().Cerca(valore) }
