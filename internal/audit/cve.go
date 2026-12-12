// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Bollettini CVE dei servizi trovati dal port scan. Per ogni prodotto con
// la versione (il CPE di nmap) si chiede a NVD (API 2.0 del NIST, ricerca
// per CPE con virtualMatchString, che tiene conto degli intervalli di
// versioni); per i pacchetti di Debian e Ubuntu riconoscibili dal banner
// (oggi OpenSSH, l'unico che dichiara la revisione del pacchetto) si chiede
// anche a OSV quali CVE riguardano ancora quella revisione: le correzioni
// che la distribuzione ha riportato sulla versione vecchia non contano più.
// Le risposte restano in cache per un giorno. Senza chiave NVD accetta 5
// richieste ogni 30 secondi, con la chiave (gratuita) 50.

package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// CVE è un bollettino che riguarda un servizio trovato.
type CVE struct {
	ID        string   `json:"id"`
	Score     float64  `json:"score,omitempty"`
	Severity  string   `json:"severity,omitempty"` // critical, high, medium, low
	Vector    string   `json:"vector,omitempty"`
	Published string   `json:"published,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Refs      []string `json:"refs,omitempty"`
	Sources   []string `json:"sources"` // nvd, osv
	// Distro: la distribuzione del pacchetto, quando il banner la dice
	// ("Debian 12"); Fixed: la revisione installata ha la correzione (OSV
	// non la elenca più tra quelle colpite)
	Distro string `json:"distro,omitempty"`
	Fixed  bool   `json:"fixed,omitempty"`
}

// CVEOptions configura la ricerca dei CVE.
type CVEOptions struct {
	Dir      string // configurazione di Core:WM (per la chiave NVD)
	Refresh  bool   // ignora la cache
	Progress func(percent float64, task string)
	// per le prove
	Client   *http.Client
	NVDURL   string
	OSVURL   string
	CacheDir string        // vuota: la cache dell'utente
	Pause    time.Duration // attesa tra due richieste NVD (0: dalla chiave)
}

const (
	nvdURL       = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	osvURL       = "https://api.osv.dev/v1/query"
	durataCache  = 24 * time.Hour
	maxRisultati = 2000
)

// NVDKey: la chiave dell'API NVD (variabile NVD_API_KEY o file nvd-key
// nella configurazione di Morrigan).
func NVDKey(dir string) string {
	if k := strings.TrimSpace(os.Getenv("NVD_API_KEY")); k != "" {
		return k
	}
	b, _ := os.ReadFile(filepath.Join(configDir(dir), "nvd-key"))
	return strings.TrimSpace(string(b))
}

var reChiaveNVD = regexp.MustCompile(`^[A-Za-z0-9-]{20,64}$`)

// SetNVDKey salva (o, vuota, toglie) la chiave dell'API NVD.
func SetNVDKey(dir, key string) error {
	p := filepath.Join(configDir(dir), "nvd-key")
	key = strings.TrimSpace(key)
	if key == "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if !reChiaveNVD.MatchString(key) {
		return i18n.Errorf("invalid NVD API key")
	}
	if err := os.MkdirAll(configDir(dir), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(key+"\n"), 0o600)
}

// --- prodotti da cercare ------------------------------------------------------

// domanda: un prodotto da cercare (stessa domanda per più porte)
type domanda struct {
	CPE    []string // CPE 2.3 da provare, nell'ordine
	Distro *pacchettoDistro
	Nome   string // per l'avanzamento
}

type pacchettoDistro struct {
	Nome       string // pacchetto sorgente (openssh)
	Ecosistema string // Debian:12, Ubuntu:22.04:LTS
	Versione   string // 1:9.2p1-2+deb12u3
	Etichetta  string // Debian 12
}

func (d domanda) chiave() string {
	b, _ := json.Marshal(d)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

var (
	reVersioneCPE  = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]+\d*)$`)
	reBannerDistro = regexp.MustCompile(`^(\S+) (Debian|Ubuntu) (\S+)`)
	reDebRelease   = regexp.MustCompile(`[+~]deb(\d+)`)
	// pacchetti riconoscibili: prodotto di nmap → pacchetto sorgente ed epoca
	pacchetti = map[string][2]string{"OpenSSH": {"openssh", "1:"}}
	// rilasci dalla versione di OpenSSH, quando la revisione non li dice
	debianDaOpenSSH = map[string]string{"7.4p1": "9", "7.9p1": "10", "8.4p1": "11", "9.2p1": "12", "10.0p1": "13"}
	ubuntuDaOpenSSH = map[string]string{"7.6p1": "18.04:LTS", "8.2p1": "20.04:LTS", "8.9p1": "22.04:LTS", "9.6p1": "24.04:LTS",
		"9.7p1": "24.10", "9.9p1": "25.04", "10.0p1": "25.10"}
)

// cpe23: da cpe:/a:vendor:product:versione (nmap) a cpe:2.3:a:vendor:product:versione
// (e, per versioni come 9.2p1, anche la forma di NVD 9.2:p1); niente se
// manca la versione.
func cpe23(c, versione string) []string {
	if !strings.HasPrefix(c, "cpe:/") {
		return nil
	}
	f := strings.Split(strings.TrimPrefix(c, "cpe:/"), ":")
	if len(f) < 3 || (f[0] != "a" && f[0] != "o" && f[0] != "h") {
		return nil
	}
	if len(f) < 4 || f[3] == "" {
		// CPE senza versione: quella del servizio, se è un numero (solo per
		// l'applicazione: un sistema operativo senza versione resta fuori)
		if f[0] != "a" || versione == "" {
			return nil
		}
		v := strings.Fields(versione)
		if len(v) == 0 || v[0] == "" || v[0][0] < '0' || v[0][0] > '9' {
			return nil
		}
		f = append(f[:3], strings.ToLower(v[0]))
	}
	out := []string{"cpe:2.3:" + strings.Join(f, ":")}
	if len(f) == 4 {
		if m := reVersioneCPE.FindStringSubmatch(f[3]); m != nil {
			out = append(out, "cpe:2.3:"+strings.Join(f[:3], ":")+":"+m[1]+":"+m[2])
		}
	}
	return out
}

// distroDaBanner: il pacchetto della distribuzione dal banner del servizio
// ("OpenSSH 9.2p1 Debian 2+deb12u3").
func distroDaBanner(p Port) *pacchettoDistro {
	pk, ok := pacchetti[p.Product]
	if !ok {
		return nil
	}
	m := reBannerDistro.FindStringSubmatch(p.Version)
	if m == nil {
		return nil
	}
	upstream, distro, rev := m[1], m[2], m[3]
	d := &pacchettoDistro{Nome: pk[0], Versione: pk[1] + upstream + "-" + rev}
	switch distro {
	case "Debian":
		r := ""
		if x := reDebRelease.FindStringSubmatch(rev); x != nil {
			r = x[1]
		} else {
			r = debianDaOpenSSH[upstream]
		}
		if r == "" {
			return nil
		}
		d.Ecosistema, d.Etichetta = "Debian:"+r, "Debian "+r
	case "Ubuntu":
		r := ubuntuDaOpenSSH[upstream]
		if r == "" {
			return nil
		}
		d.Ecosistema, d.Etichetta = "Ubuntu:"+r, "Ubuntu "+strings.TrimSuffix(r, ":LTS")
	}
	return d
}

func domandaPorta(p Port) (domanda, bool) {
	var d domanda
	// la versione del servizio vale per il primo CPE di applicazione
	versione := p.Version
	for _, c := range p.CPE {
		d.CPE = append(d.CPE, cpe23(c, versione)...)
		if strings.HasPrefix(c, "cpe:/a:") {
			versione = ""
		}
	}
	if len(d.CPE) == 0 {
		return d, false
	}
	d.Distro = distroDaBanner(p)
	d.Nome = p.Product
	if v := strings.Fields(p.Version); len(v) > 0 {
		d.Nome = strings.TrimSpace(p.Product + " " + v[0])
	}
	return d, true
}

// --- ricerca --------------------------------------------------------------------

type cercatore struct {
	o      CVEOptions
	chiave string
	client *http.Client
	ultima time.Time
	pausa  time.Duration
	cache  string
}

// LookupCVE cerca i CVE di tutte le porte aperte dello scan con un prodotto
// riconosciuto e li scrive nelle porte. Un errore di rete non toglie i CVE
// già trovati: torna insieme ai risultati parziali.
func LookupCVE(ctx context.Context, s *Scan, o CVEOptions) error {
	c := nuovoCercatore(o)
	// domande distinte
	domande := map[string]domanda{}
	var ordine []string
	for _, h := range s.Hosts {
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			if d, ok := domandaPorta(p); ok {
				k := d.chiave()
				if _, gia := domande[k]; !gia {
					domande[k] = d
					ordine = append(ordine, k)
				}
			}
		}
	}
	return c.tutte(ctx, s, domande, ordine)
}

func nuovoCercatore(o CVEOptions) *cercatore {
	c := &cercatore{o: o, chiave: NVDKey(o.Dir), client: o.Client, cache: o.CacheDir}
	if c.client == nil {
		c.client = &http.Client{Timeout: 60 * time.Second}
	}
	c.pausa = o.Pause
	if c.pausa == 0 {
		// NVD: 5 richieste in 30 s senza chiave, 50 con la chiave
		c.pausa = 6500 * time.Millisecond
		if c.chiave != "" {
			c.pausa = 700 * time.Millisecond
		}
	}
	if c.cache == "" {
		c.cache = filepath.Join(paths.CacheDir(), "cve")
	}
	return c
}

// tutte: le domande del port scan, poi i CVE nelle porte.
func (c *cercatore) tutte(ctx context.Context, s *Scan, domande map[string]domanda, ordine []string) error {
	o := c.o
	risposte := map[string][]CVE{}
	var primoErr error
	for i, k := range ordine {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		d := domande[k]
		if o.Progress != nil {
			o.Progress(100*float64(i)/float64(len(ordine)), "CVE "+d.Nome)
		}
		l, err := c.cerca(ctx, k, d)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return err
			}
			if primoErr == nil {
				primoErr = err
			}
			continue
		}
		risposte[k] = l
	}
	for hi := range s.Hosts {
		for pi := range s.Hosts[hi].Ports {
			p := &s.Hosts[hi].Ports[pi]
			d, ok := domandaPorta(*p)
			if p.State != "open" || !ok {
				p.CVEs = nil
				continue
			}
			// una domanda fallita lascia i CVE trovati prima (aggiornamento senza rete)
			if l, trovata := risposte[d.chiave()]; trovata {
				p.CVEs = l
			}
		}
	}
	if o.Progress != nil {
		o.Progress(100, "CVE")
	}
	return primoErr
}

type voceCache struct {
	Quando time.Time `json:"when"`
	CVEs   []CVE     `json:"cves"`
}

func (c *cercatore) cerca(ctx context.Context, k string, d domanda) ([]CVE, error) {
	file := ""
	if c.cache != "" {
		file = filepath.Join(c.cache, k+".json")
		if !c.o.Refresh {
			if b, err := os.ReadFile(file); err == nil {
				var v voceCache
				if json.Unmarshal(b, &v) == nil && time.Since(v.Quando) < durataCache {
					return v.CVEs, nil
				}
			}
		}
	}
	// NVD: il primo CPE che dà risultati
	var nvd []CVE
	var err error
	for _, cpe := range d.CPE {
		nvd, err = c.nvd(ctx, cpe)
		if err != nil {
			return nil, err
		}
		if len(nvd) > 0 {
			break
		}
	}
	out := nvd
	if d.Distro != nil {
		if osv, err := c.osv(ctx, d.Distro); err == nil {
			out = unisci(nvd, osv, d.Distro.Etichetta)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Fixed != out[j].Fixed {
			return !out[i].Fixed
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID > out[j].ID
	})
	if file != "" {
		if b, err := json.Marshal(voceCache{Quando: time.Now(), CVEs: out}); err == nil {
			_ = os.MkdirAll(c.cache, 0o700)
			_ = os.WriteFile(file, b, 0o600)
		}
	}
	return out, nil
}

// unisci: i CVE di NVD con quelli che OSV dà ancora per la revisione del
// pacchetto; quelli che OSV non elenca sono corretti nella distribuzione.
func unisci(nvd, osv []CVE, distro string) []CVE {
	perID := map[string]CVE{}
	for _, x := range osv {
		perID[x.ID] = x
	}
	out := make([]CVE, 0, len(nvd)+len(osv))
	visti := map[string]bool{}
	for _, x := range nvd {
		x.Distro = distro
		if o, ok := perID[x.ID]; ok {
			x.Sources = append(x.Sources, "osv")
			if x.Summary == "" {
				x.Summary = o.Summary
			}
		} else {
			x.Fixed = true
		}
		visti[x.ID] = true
		out = append(out, x)
	}
	for _, x := range osv {
		if !visti[x.ID] {
			x.Distro = distro
			out = append(out, x)
		}
	}
	return out
}

// attesa tra le richieste NVD, interrompibile
func (c *cercatore) aspetta(ctx context.Context) error {
	if c.ultima.IsZero() {
		return nil
	}
	resta := c.pausa - time.Since(c.ultima)
	if resta <= 0 {
		return nil
	}
	t := time.NewTimer(resta)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ErrCancelled
	case <-t.C:
		return nil
	}
}

type rispostaNVD struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics    map[string][]metricaNVD `json:"metrics"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type metricaNVD struct {
	Type     string `json:"type"`
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // CVSS 2
}

func (c *cercatore) nvd(ctx context.Context, cpe string) ([]CVE, error) {
	if err := c.aspetta(ctx); err != nil {
		return nil, err
	}
	base := c.o.NVDURL
	if base == "" {
		base = nvdURL
	}
	q := url.Values{"virtualMatchString": {cpe}, "resultsPerPage": {fmt.Sprint(maxRisultati)}}
	req, err := http.NewRequestWithContext(ctx, "GET", base+"?"+q.Encode()+"&noRejected", nil)
	if err != nil {
		return nil, err
	}
	if c.chiave != "" {
		req.Header.Set("apiKey", c.chiave)
	}
	risp, err := c.client.Do(req)
	c.ultima = time.Now()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, i18n.Errorf("NVD not reachable: %v", err)
	}
	defer risp.Body.Close()
	corpo, _ := io.ReadAll(io.LimitReader(risp.Body, 64<<20))
	switch {
	case risp.StatusCode == http.StatusNotFound:
		return nil, nil // CPE sconosciuto
	case risp.StatusCode == http.StatusForbidden || risp.StatusCode == http.StatusTooManyRequests:
		return nil, i18n.Errorf("NVD refused the request (rate limit or invalid API key)")
	case risp.StatusCode != http.StatusOK:
		return nil, i18n.Errorf("NVD: HTTP %d", risp.StatusCode)
	}
	var r rispostaNVD
	if err := json.Unmarshal(corpo, &r); err != nil {
		return nil, i18n.Errorf("NVD: unreadable answer")
	}
	out := make([]CVE, 0, len(r.Vulnerabilities))
	for _, v := range r.Vulnerabilities {
		x := CVE{ID: v.CVE.ID, Published: dataBreve(v.CVE.Published), Sources: []string{"nvd"}}
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				x.Summary = d.Value
			}
		}
		// la metrica più recente, preferendo quella del NIST (Primary)
		for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
			l := v.CVE.Metrics[k]
			if len(l) == 0 {
				continue
			}
			m := l[0]
			for _, y := range l {
				if y.Type == "Primary" {
					m = y
				}
			}
			x.Score = m.CvssData.BaseScore
			x.Vector = m.CvssData.VectorString
			x.Severity = strings.ToLower(m.CvssData.BaseSeverity)
			if x.Severity == "" {
				x.Severity = strings.ToLower(m.BaseSeverity)
			}
			if x.Severity == "" {
				x.Severity = gravitaDaPunteggio(x.Score)
			}
			break
		}
		for i, ref := range v.CVE.References {
			if i >= 8 {
				break
			}
			x.Refs = aggiungiRif(x.Refs, ref.URL)
		}
		out = append(out, x)
	}
	return out, nil
}

type rispostaOSV struct {
	Vulns []struct {
		ID        string   `json:"id"`
		Aliases   []string `json:"aliases"`
		Upstream  []string `json:"upstream"`
		Summary   string   `json:"summary"`
		Details   string   `json:"details"`
		Published string   `json:"published"`
		Severity  []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"vulns"`
}

var reIDCVE = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)

func (c *cercatore) osv(ctx context.Context, d *pacchettoDistro) ([]CVE, error) {
	base := c.o.OSVURL
	if base == "" {
		base = osvURL
	}
	corpo, _ := json.Marshal(map[string]any{"version": d.Versione, "package": map[string]string{"name": d.Nome, "ecosystem": d.Ecosistema}})
	req, err := http.NewRequestWithContext(ctx, "POST", base, bytes.NewReader(corpo))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	risp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer risp.Body.Close()
	if risp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV: HTTP %d", risp.StatusCode)
	}
	var r rispostaOSV
	if err := json.NewDecoder(io.LimitReader(risp.Body, 64<<20)).Decode(&r); err != nil {
		return nil, err
	}
	perID := map[string]CVE{}
	for _, v := range r.Vulns {
		ids := reIDCVE.FindAllString(strings.Join(append(append([]string{v.ID}, v.Aliases...), v.Upstream...), " "), -1)
		for _, id := range ids {
			x := perID[id]
			x.ID = id
			x.Sources = []string{"osv"}
			if x.Summary == "" {
				x.Summary = primaRiga(v.Summary)
				if x.Summary == "" {
					x.Summary = primaRiga(v.Details)
				}
			}
			if x.Published == "" {
				x.Published = dataBreve(v.Published)
			}
			for _, s := range v.Severity {
				switch {
				case strings.HasPrefix(s.Type, "CVSS_V3") && x.Score == 0:
					// punteggio dal vettore CVSS 3
					x.Vector = s.Score
					if p := punteggioCVSS3(s.Score); p > 0 {
						x.Score = p
						x.Severity = gravitaDaPunteggio(p)
					}
				case strings.HasPrefix(s.Type, "CVSS") && x.Vector == "":
					x.Vector = s.Score
				case s.Type == "Ubuntu" && x.Severity == "":
					// priorità di Ubuntu: negligible, low, medium, high, critical
					if g := strings.ToLower(s.Score); g == "low" || g == "medium" || g == "high" || g == "critical" {
						x.Severity = g
					}
				}
			}
			// più record OSV dello stesso CVE (Ubuntu, Debian, il CVE stesso)
			// portano spesso gli stessi riferimenti
			for i, ref := range v.References {
				if i >= 4 || len(x.Refs) >= 8 {
					break
				}
				x.Refs = aggiungiRif(x.Refs, ref.URL)
			}
			perID[id] = x
		}
	}
	out := make([]CVE, 0, len(perID))
	for _, x := range perID {
		out = append(out, x)
	}
	return out, nil
}

func gravitaDaPunteggio(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return ""
}

func dataBreve(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func primaRiga(s string) string {
	// alcuni bollettini (Ubuntu) hanno gli a capo scritti come testo "\r\n"
	s = strings.NewReplacer(`\r\n`, " ", `\n`, " ", `\r`, "", "\r", "").Replace(s)
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

// punteggioCVSS3: il punteggio di base di un vettore CVSS 3.0/3.1
// ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" → 9.8); 0 se illeggibile.
func punteggioCVSS3(v string) float64 {
	if !strings.HasPrefix(v, "CVSS:3.") {
		return 0
	}
	m := map[string]string{}
	for _, p := range strings.Split(v, "/")[1:] {
		if k, x, ok := strings.Cut(p, ":"); ok {
			m[k] = x
		}
	}
	tab := func(k string, t map[string]float64) (float64, bool) { x, ok := t[m[k]]; return x, ok }
	av, ok1 := tab("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := tab("AC", map[string]float64{"L": 0.77, "H": 0.44})
	ui, ok3 := tab("UI", map[string]float64{"N": 0.85, "R": 0.62})
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok4 := tab("C", cia)
	i, ok5 := tab("I", cia)
	a, ok6 := tab("A", cia)
	cambio := m["S"] == "C"
	prT := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if cambio {
		prT = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok7 := tab("PR", prT)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (m["S"] != "U" && m["S"] != "C") {
		return 0
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impatto float64
	if cambio {
		impatto = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impatto = 6.42 * iss
	}
	if impatto <= 0 {
		return 0
	}
	sfrutt := 8.22 * av * ac * pr * ui
	var base float64
	if cambio {
		base = math.Min(1.08*(impatto+sfrutt), 10)
	} else {
		base = math.Min(impatto+sfrutt, 10)
	}
	// arrotondamento per eccesso alla prima cifra (CVSS 3.1)
	n := int(math.Round(base * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}

// aggiungiRif: un riferimento, se non c'è già.
func aggiungiRif(l []string, u string) []string {
	for _, x := range l {
		if x == u {
			return l
		}
	}
	return append(l, u)
}
