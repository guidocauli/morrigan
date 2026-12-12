// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// I due tipi di scan OSINT: Superficie esterna (kind "external": quello che
// vede di un'organizzazione chi parte dai suoi domini, reti e ASN) e
// Accessi (kind "access": accessi e tentativi dai log, con la posizione
// degli indirizzi). Qui solo i dati: il lavoro lo fa il pacchetto osint,
// che si registra in EseguiEsterno ed EseguiAccessi (niente dipendenze
// circolari).

package audit

import (
	"context"
	"time"
)

// Tipi di scan OSINT.
const (
	KindExternal = "external"
	KindAccess   = "access"
)

// EseguiEsterno ed EseguiAccessi: impostati dal pacchetto osint.
var (
	EseguiEsterno func(ctx context.Context, o Options, s *Scan) error
	EseguiAccessi func(ctx context.Context, o Options, s *Scan) error
)

// External: i risultati di uno scan della superficie esterna.
type External struct {
	// Perimeter: il nome del perimetro; Recipe: la recipe che l'ha lanciato
	Perimeter string `json:"perimeter"`
	Recipe    string `json:"recipe,omitempty"`
	// Modules: come è andato ogni modulo
	Modules    []ModuleRun `json:"modules"`
	Names      []Name      `json:"names,omitempty"`
	Networks   []NetInfo   `json:"networks,omitempty"`
	Prefixes   []Prefix    `json:"prefixes,omitempty"`
	Mail       []MailInfo  `json:"mail,omitempty"`
	Exposed    []Exposed   `json:"exposed,omitempty"`
	TLS        []TLSInfo   `json:"tls,omitempty"`
	Lookalikes []Lookalike `json:"lookalikes,omitempty"`
	Breaches   []Breach    `json:"breaches,omitempty"`
}

// ModuleRun: un modulo eseguito, saltato o fallito.
type ModuleRun struct {
	ID      string  `json:"id"`
	State   string  `json:"state"` // ok, skipped, error
	Reason  string  `json:"reason,omitempty"`
	Items   int     `json:"items"`
	Seconds float64 `json:"seconds"`
}

// Stati dei moduli.
const (
	ModOK      = "ok"
	ModSkipped = "skipped"
	ModError   = "error"
)

// Name: un nome DNS trovato (dominio o sottodominio).
type Name struct {
	Name        string   `json:"name"`
	Sources     []string `json:"sources,omitempty"` // ct, subfinder, zone, perimeter
	A           []string `json:"a,omitempty"`
	AAAA        []string `json:"aaaa,omitempty"`
	CNAME       string   `json:"cname,omitempty"`
	NXDomain    bool     `json:"nxdomain,omitempty"`
	InPerimeter bool     `json:"in_perimeter"`
	// InZone: il nome è nelle zone conosciute (DNSDesk o file); nil se non
	// ci sono zone da confrontare
	InZone *bool `json:"in_zone,omitempty"`
	// dai certificati: emittenti e scadenza più lontana
	Issuers  []string  `json:"issuers,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
}

// NetInfo: un indirizzo IP dei nomi trovati, con la rete che lo annuncia.
type NetInfo struct {
	IP          string   `json:"ip"`
	Prefix      string   `json:"prefix,omitempty"`
	ASN         int      `json:"asn,omitempty"`
	Holder      string   `json:"holder,omitempty"`
	Country     string   `json:"country,omitempty"`
	Names       []string `json:"names,omitempty"`
	InPerimeter bool     `json:"in_perimeter"`
}

// Prefix: un prefisso annunciato da un ASN del perimetro.
type Prefix struct {
	Prefix   string `json:"prefix"`
	ASN      int    `json:"asn"`
	Declared bool   `json:"declared"` // è nelle reti del perimetro
}

// MailInfo: la posta di un dominio.
type MailInfo struct {
	Domain     string   `json:"domain"`
	MX         []string `json:"mx,omitempty"`
	SPF        string   `json:"spf,omitempty"`
	DMARC      string   `json:"dmarc,omitempty"`
	DKIM       []string `json:"dkim,omitempty"` // selettori trovati
	MTASTS     string   `json:"mta_sts,omitempty"`
	TLSRPT     string   `json:"tls_rpt,omitempty"`
	BIMI       string   `json:"bimi,omitempty"`
	Blacklists []string `json:"blacklists,omitempty"` // "IP lista"
}

// Exposed: un indirizzo come lo vedono InternetDB e Censys.
type Exposed struct {
	IP        string   `json:"ip"`
	Names     []string `json:"names,omitempty"`
	Ports     []int    `json:"ports,omitempty"`
	CPEs      []string `json:"cpes,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Vulns     []string `json:"vulns,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	Sources   []string `json:"sources"` // internetdb, censys
	// Services: da Censys, porta/protocollo → servizio
	Services map[string]string `json:"services,omitempty"`
}

// TLSInfo: un servizio TLS o web controllato direttamente.
type TLSInfo struct {
	Host      string            `json:"host"`
	Port      int               `json:"port"`
	IP        string            `json:"ip,omitempty"`
	Subject   string            `json:"subject,omitempty"`
	Issuer    string            `json:"issuer,omitempty"`
	NotAfter  time.Time         `json:"not_after,omitempty"`
	DNSNames  []string          `json:"dns_names,omitempty"`
	Versions  []string          `json:"versions,omitempty"` // accettate
	Weak      []string          `json:"weak,omitempty"`     // cifrari deboli accettati
	Status    int               `json:"status,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"` // intestazioni di sicurezza trovate
	Redirects string            `json:"redirects,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// Lookalike: un dominio simile registrato da altri.
type Lookalike struct {
	Domain string   `json:"domain"`
	Fuzzer string   `json:"fuzzer,omitempty"`
	A      []string `json:"a,omitempty"`
	MX     []string `json:"mx,omitempty"`
	NS     []string `json:"ns,omitempty"`
}

// Breach: le caselle del dominio in una violazione nota (solo conteggi e
// caselle del dominio, niente dati delle persone).
type Breach struct {
	Name     string    `json:"name"`
	Date     string    `json:"date,omitempty"`
	Accounts []string  `json:"accounts,omitempty"`
	Classes  []string  `json:"classes,omitempty"`
	Added    time.Time `json:"added,omitempty"`
}

// --- accessi ---------------------------------------------------------------------

// Access: i risultati dello scan degli accessi.
type Access struct {
	From    time.Time     `json:"from"`
	To      time.Time     `json:"to"`
	Sources []SourceRun   `json:"sources"`
	Events  []AccessEvent `json:"events,omitempty"`
	// Stats: conteggi pronti per la pagina e il report
	ByCountry map[string]int `json:"by_country,omitempty"`
	ByHour    []int          `json:"by_hour,omitempty"` // 24 ore, solo tentativi falliti
	ByDay     []DayCount     `json:"by_day,omitempty"`
	GeoDB     string         `json:"geodb,omitempty"`
}

// SourceRun: una fonte di log letta.
type SourceRun struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // journal, syslog, opnsense, wazuh
	Path   string `json:"path,omitempty"`
	Events int    `json:"events"`
	Error  string `json:"error,omitempty"`
}

// AccessEvent: un accesso o un tentativo, uniforme per tutte le fonti.
type AccessEvent struct {
	Time    time.Time `json:"time"`
	Host    string    `json:"host"`
	Service string    `json:"service"` // sshd, …
	Port    int       `json:"port,omitempty"`
	User    string    `json:"user,omitempty"`
	IP      string    `json:"ip"`
	OK      bool      `json:"ok"`
	Method  string    `json:"method,omitempty"` // password, publickey, …
	// dalla geolocalizzazione
	Country string  `json:"country,omitempty"`
	City    string  `json:"city,omitempty"`
	Lat     float64 `json:"lat,omitempty"`
	Lon     float64 `json:"lon,omitempty"`
	// KnownUser: l'utente esiste in FreeIPA (nil se non si sa)
	KnownUser *bool  `json:"known_user,omitempty"`
	Source    string `json:"source"`
}

// DayCount: accessi e tentativi di un giorno.
type DayCount struct {
	Day    string `json:"day"`
	OK     int    `json:"ok"`
	Failed int    `json:"failed"`
}
