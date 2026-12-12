// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il perimetro: domini, reti e ASN dell'organizzazione, con le esclusioni.
// Ogni scan esterno parte da un perimetro salvato; i moduli attivi toccano
// solo host dentro il perimetro (InPerimeter, un solo punto per la regola).
//
// File TOML in <configurazione>/perimeters/NOME.toml, con schema_version:
// una versione più vecchia si aggiorna al caricamento, una più nuova si
// rifiuta.

package osint

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// SchemaPerimetro: la versione del formato dei perimetri.
const SchemaPerimetro = 1

// Perimeter: un perimetro.
type Perimeter struct {
	SchemaVersion int    `toml:"schema_version" json:"schema_version"`
	Name          string `toml:"name" json:"name"`
	Description   string `toml:"description,omitempty" json:"description,omitempty"`
	// Domains: domini dell'organizzazione (con tutti i sottodomini)
	Domains []string `toml:"domains" json:"domains"`
	// Networks: blocchi IP (CIDR o indirizzi singoli)
	Networks []string `toml:"networks,omitempty" json:"networks,omitempty"`
	// ASNs: sistemi autonomi (numeri, senza "AS")
	ASNs []int `toml:"asns,omitempty" json:"asns,omitempty"`
	// Exclude: domini, sottodomini, reti o indirizzi da non toccare
	Exclude []string `toml:"exclude,omitempty" json:"exclude,omitempty"`
	// ExpectedCAs: emittenti di certificati attesi (parte del nome, per
	// esempio "Let's Encrypt", "Sectigo"); vuoto: nessun controllo
	ExpectedCAs []string `toml:"expected_cas,omitempty" json:"expected_cas,omitempty"`
	// Zone da confrontare: server di DNSDesk (dnsadm; "auto" li cerca tutti)
	// e file di zona
	DNSDesk   string   `toml:"dnsdesk,omitempty" json:"dnsdesk,omitempty"`
	ZoneFiles []string `toml:"zone_files,omitempty" json:"zone_files,omitempty"`
	// Modules: i moduli di default di questo perimetro (vuoto: i passivi)
	Modules []string `toml:"modules,omitempty" json:"modules,omitempty"`
	// ActiveConfirmed: l'utente ha confermato una volta i moduli attivi
	// sugli host del perimetro
	ActiveConfirmed bool `toml:"active_confirmed,omitempty" json:"active_confirmed,omitempty"`

	reti   []*net.IPNet
	escluR []*net.IPNet
	escluD []string
}

var reNome = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName: un nome di perimetro o di recipe usabile come file.
func ValidName(n string) bool { return reNome.MatchString(n) && !strings.Contains(n, "..") }

var reDominio = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// Normalize controlla e mette in forma il perimetro (minuscole, CIDR,
// niente doppioni).
func (p *Perimeter) Normalize() error {
	if !ValidName(p.Name) {
		return i18n.Errorf("invalid name: %s", p.Name)
	}
	if p.SchemaVersion == 0 {
		p.SchemaVersion = SchemaPerimetro
	}
	if p.SchemaVersion > SchemaPerimetro {
		return i18n.Errorf("%s: format version %d is newer than this Morrigan (%d): update Morrigan", p.Name, p.SchemaVersion, SchemaPerimetro)
	}
	p.SchemaVersion = SchemaPerimetro
	var dom []string
	for _, d := range p.Domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		d = strings.TrimPrefix(d, "*.")
		if d == "" {
			continue
		}
		if !reDominio.MatchString(d) {
			return i18n.Errorf("invalid domain: %s", d)
		}
		dom = append(dom, d)
	}
	p.Domains = unici(dom)
	var reti []string
	p.reti = nil
	for _, r := range p.Networks {
		n, err := rete(r)
		if err != nil {
			return err
		}
		reti = append(reti, n.String())
		p.reti = append(p.reti, n)
	}
	p.Networks = unici(reti)
	var asn []int
	visti := map[int]bool{}
	for _, a := range p.ASNs {
		if a <= 0 || a > 4294967295 {
			return i18n.Errorf("invalid ASN: %d", a)
		}
		if !visti[a] {
			visti[a] = true
			asn = append(asn, a)
		}
	}
	sort.Ints(asn)
	p.ASNs = asn
	p.escluR, p.escluD = nil, nil
	var esc []string
	for _, e := range p.Exclude {
		e = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e), "."))
		if e == "" {
			continue
		}
		if n, err := rete(e); err == nil {
			p.escluR = append(p.escluR, n)
			esc = append(esc, n.String())
			continue
		}
		if !reDominio.MatchString(e) {
			return i18n.Errorf("invalid exclusion: %s", e)
		}
		p.escluD = append(p.escluD, e)
		esc = append(esc, e)
	}
	p.Exclude = unici(esc)
	if len(p.Domains) == 0 && len(p.Networks) == 0 && len(p.ASNs) == 0 {
		return i18n.Errorf("the perimeter %s is empty: add a domain, a network or an ASN", p.Name)
	}
	return nil
}

// rete: "10.0.0.0/24" o un indirizzo singolo.
func rete(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, i18n.Errorf("invalid network: %s", s)
		}
		bit := 128
		if ip.To4() != nil {
			ip, bit = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bit, bit)}, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, i18n.Errorf("invalid network: %s", s)
	}
	return n, nil
}

func unici(l []string) []string {
	m := map[string]bool{}
	var out []string
	for _, x := range l {
		if !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// dominioDi: il nome è il dominio d o un suo sottodominio.
func dominioDi(nome, d string) bool { return nome == d || strings.HasSuffix(nome, "."+d) }

// Escluso: il nome o l'indirizzo è tra le esclusioni.
func (p *Perimeter) Escluso(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range p.escluR {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, e := range p.escluD {
		if dominioDi(host, e) {
			return true
		}
	}
	return false
}

// NameInPerimeter: un nome DNS sotto uno dei domini (e non escluso).
func (p *Perimeter) NameInPerimeter(nome string) bool {
	nome = strings.ToLower(strings.TrimSuffix(nome, "."))
	if p.Escluso(nome) {
		return false
	}
	for _, d := range p.Domains {
		if dominioDi(nome, d) {
			return true
		}
	}
	return false
}

// IPInPerimeter: un indirizzo nelle reti dichiarate (o nei prefissi degli
// ASN, se dati) e non escluso.
func (p *Perimeter) IPInPerimeter(ip net.IP, prefissiASN []*net.IPNet) bool {
	if ip == nil || p.Escluso(ip.String()) {
		return false
	}
	for _, n := range p.reti {
		if n.Contains(ip) {
			return true
		}
	}
	for _, n := range prefissiASN {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// InPerimeter: la regola dei moduli attivi. Un host si può toccare se è un
// indirizzo del perimetro, oppure un nome del perimetro che risolve solo su
// indirizzi del perimetro (un sottodominio che punta a un servizio esterno
// non si tocca).
func (p *Perimeter) InPerimeter(host string, indirizzi []net.IP, prefissiASN []*net.IPNet) bool {
	if ip := net.ParseIP(host); ip != nil {
		return p.IPInPerimeter(ip, prefissiASN)
	}
	if !p.NameInPerimeter(host) {
		return false
	}
	if len(indirizzi) == 0 {
		return false
	}
	// senza reti né ASN dichiarati basta il nome
	if len(p.reti) == 0 && len(prefissiASN) == 0 {
		return true
	}
	for _, ip := range indirizzi {
		if !p.IPInPerimeter(ip, prefissiASN) {
			return false
		}
	}
	return true
}

// --- archivio --------------------------------------------------------------------

// CartellaPerimetri: dove stanno i perimetri.
func CartellaPerimetri(dir string) string { return filepath.Join(dir, "perimeters") }

// LoadPerimeter legge un perimetro per nome.
func LoadPerimeter(dir, nome string) (*Perimeter, error) {
	if !ValidName(nome) {
		return nil, i18n.Errorf("invalid name: %s", nome)
	}
	b, err := os.ReadFile(filepath.Join(CartellaPerimetri(dir), nome+".toml"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, i18n.Errorf("perimeter %s not found", nome)
		}
		return nil, err
	}
	return ParsePerimeter(b, nome)
}

// ParsePerimeter legge un perimetro da TOML (o JSON, se comincia con «{»).
func ParsePerimeter(b []byte, nome string) (*Perimeter, error) {
	var p Perimeter
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
		if err := jsonDecode(t, &p); err != nil {
			return nil, err
		}
	} else if _, err := toml.Decode(string(b), &p); err != nil {
		return nil, fmt.Errorf("%s: %w", nome, err)
	}
	if p.Name == "" {
		p.Name = nome
	}
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	return &p, nil
}

// SavePerimeter scrive un perimetro (lo controlla prima).
func SavePerimeter(dir string, p *Perimeter) error {
	if err := p.Normalize(); err != nil {
		return err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# Morrigan — perimetro %s\n", p.Name)
	if err := toml.NewEncoder(&buf).Encode(p); err != nil {
		return err
	}
	return scriviFile(filepath.Join(CartellaPerimetri(dir), p.Name+".toml"), buf.Bytes(), 0o644)
}

// Perimeters: i perimetri salvati, per nome.
func Perimeters(dir string) []*Perimeter {
	l, _ := filepath.Glob(filepath.Join(CartellaPerimetri(dir), "*.toml"))
	sort.Strings(l)
	var out []*Perimeter
	for _, f := range l {
		n := strings.TrimSuffix(filepath.Base(f), ".toml")
		if p, err := LoadPerimeter(dir, n); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// DeletePerimeter toglie un perimetro.
func DeletePerimeter(dir, nome string) error {
	if !ValidName(nome) {
		return i18n.Errorf("invalid name: %s", nome)
	}
	err := os.Remove(filepath.Join(CartellaPerimetri(dir), nome+".toml"))
	if errors.Is(err, os.ErrNotExist) {
		return i18n.Errorf("perimeter %s not found", nome)
	}
	return err
}

// scriviFile: scrittura atomica (file temporaneo e rinomina).
func scriviFile(p string, b []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, b, perm); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
