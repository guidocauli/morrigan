// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il perimetro di un incarico: voci (indirizzo, rete CIDR, intervallo,
// nome, dominio) e il controllo di un bersaglio. Un bersaglio è nel
// perimetro se TUTTI i suoi indirizzi stanno in una voce ammessa e NESSUNO
// in una voce esclusa: una rete in parte fuori viene rifiutata intera.

package engage

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Voce è una voce del perimetro: un intervallo di indirizzi o un nome.
type Voce struct {
	Testo string
	Da, A netip.Addr // intervallo (compresi gli estremi)
	Nome  string     // nome o dominio (con i sottodomini)
	Jolly bool       // *.dominio: solo i sottodomini
}

func nomeValido(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	// l'ultima parte non è mai solo cifre (300.1.1.1, 10.0.0.20-10 non sono nomi)
	ult := s[strings.LastIndexByte(s, '.')+1:]
	if strings.Trim(ult, "0123456789-") == "" {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if p == "" || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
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

// ParseVoce legge una voce: 10.0.0.5, 10.0.0.0/24, 10.0.0.10-10.0.0.20,
// 10.0.0.10-20 (come nmap), host.esempio.it, esempio.it, *.esempio.it.
func ParseVoce(s string) (Voce, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	v := Voce{Testo: s}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		v.Da, v.A = a, a
		return v, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		v.Da = p.Addr().Unmap()
		v.A = ultimo(p)
		return v, nil
	}
	if i := strings.IndexByte(s, '-'); i > 0 {
		if da, err := netip.ParseAddr(s[:i]); err == nil {
			resto := s[i+1:]
			a, err := netip.ParseAddr(resto)
			if err != nil && da.Is4() {
				// 10.0.0.10-20: l'ultimo ottetto
				if n, e := strconv.Atoi(resto); e == nil && n >= 0 && n <= 255 {
					b := da.As4()
					b[3] = byte(n)
					a, err = netip.AddrFrom4(b), nil
				}
			}
			if err == nil && da.Is4() == a.Is4() && da.Compare(a) <= 0 {
				v.Da, v.A = da.Unmap(), a.Unmap()
				return v, nil
			}
		}
	}
	nome := s
	if strings.HasPrefix(nome, "*.") {
		v.Jolly = true
		nome = nome[2:]
	}
	if !nomeValido(nome) {
		return v, i18n.Errorf("invalid scope entry: %s", s)
	}
	v.Nome = nome
	return v, nil
}

// l'ultimo indirizzo di una rete
func ultimo(p netip.Prefix) netip.Addr {
	b := p.Addr().Unmap().AsSlice()
	bit := p.Bits()
	if p.Addr().Is4In6() {
		bit -= 96
	}
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bit {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func (v Voce) intervallo() bool { return v.Da.IsValid() }

// contiene l'intervallo [da, a]
func (v Voce) contiene(da, a netip.Addr) bool {
	return v.intervallo() && da.Is4() == v.Da.Is4() && v.Da.Compare(da) <= 0 && a.Compare(v.A) <= 0
}

// tocca l'intervallo [da, a] (anche in parte)
func (v Voce) tocca(da, a netip.Addr) bool {
	return v.intervallo() && da.Is4() == v.Da.Is4() && !(a.Compare(v.Da) < 0 || da.Compare(v.A) > 0)
}

// comprende il nome
func (v Voce) nome(n string) bool {
	if v.Nome == "" {
		return false
	}
	if n == v.Nome {
		return !v.Jolly
	}
	return strings.HasSuffix(n, "."+v.Nome)
}

// Risolvi trova gli indirizzi di un nome (sostituibile nelle prove).
var Risolvi = func(nome string) []netip.Addr {
	ctx, annulla := context.WithTimeout(context.Background(), 3*time.Second)
	defer annulla()
	l, err := net.DefaultResolver.LookupNetIP(ctx, "ip", nome)
	if err != nil {
		return nil
	}
	for i := range l {
		l[i] = l[i].Unmap()
	}
	return l
}

// Fuori è l'errore di un bersaglio fuori dal perimetro.
type Fuori struct {
	Target, Motivo string
}

func (f *Fuori) Error() string {
	return i18n.Sprintf("%s is outside the scope of the engagement: %s", f.Target, f.Motivo)
}

// InScope controlla un bersaglio (indirizzo, rete, intervallo o nome).
func (e *Engagement) InScope(target string) error {
	t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	ammesse, escluse := voci(e.Scope), voci(e.Exclude)
	v, err := ParseVoce(t)
	if err != nil {
		return &Fuori{target, i18n.Msg("not an address, network or name")}
	}
	if v.intervallo() {
		return controllaIntervallo(target, v.Da, v.A, ammesse, escluse)
	}
	// un nome: escluso per nome, ammesso per nome o per i suoi indirizzi
	for _, x := range escluse {
		if x.nome(v.Nome) {
			return &Fuori{target, i18n.Sprintf("excluded (%s)", x.Testo)}
		}
	}
	perNome := false
	for _, x := range ammesse {
		perNome = perNome || x.nome(v.Nome)
	}
	ind := Risolvi(v.Nome)
	if !perNome && len(ind) == 0 {
		return &Fuori{target, i18n.Msg("the name is not in the scope and does not resolve")}
	}
	for _, a := range ind {
		// un nome ammesso può puntare ovunque, ma non a un indirizzo escluso
		for _, x := range escluse {
			if x.tocca(a, a) {
				return &Fuori{target, i18n.Sprintf("%s is excluded (%s)", a, x.Testo)}
			}
		}
		if !perNome {
			if err := controllaIntervallo(target, a, a, ammesse, nil); err != nil {
				return &Fuori{target, i18n.Sprintf("%s is not in the scope", a)}
			}
		}
	}
	return nil
}

func controllaIntervallo(target string, da, a netip.Addr, ammesse, escluse []Voce) error {
	for _, x := range escluse {
		if x.tocca(da, a) {
			return &Fuori{target, i18n.Sprintf("excluded (%s)", x.Testo)}
		}
	}
	for _, x := range ammesse {
		if x.contiene(da, a) {
			return nil
		}
	}
	// coperto da più voci contigue? (10.0.0.0/25 e 10.0.0.128/25)
	if coperto(da, a, ammesse) {
		return nil
	}
	return &Fuori{target, i18n.Msg("not in the scope")}
}

// coperto: l'intervallo è coperto dall'unione delle voci
func coperto(da, a netip.Addr, l []Voce) bool {
	cur := da
	for giri := 0; giri <= len(l); giri++ {
		avanzato := false
		for _, x := range l {
			if x.contiene(cur, cur) {
				if x.A.Compare(a) >= 0 {
					return true
				}
				n := x.A.Next()
				if !n.IsValid() {
					return true
				}
				cur, avanzato = n, true
			}
		}
		if !avanzato {
			return false
		}
	}
	return false
}

func voci(l []string) []Voce {
	var out []Voce
	for _, s := range l {
		if v, err := ParseVoce(s); err == nil {
			out = append(out, v)
		}
	}
	return out
}

// InPeriod: l'incarico vale nel momento t (periodo autorizzato). Una fine
// a mezzanotte vale come data: il giorno è compreso.
func (e *Engagement) InPeriod(t time.Time) error {
	if !e.From.IsZero() && t.Before(e.From) {
		return i18n.Errorf("the authorized period of the engagement starts on %s", e.From.Format("2006-01-02"))
	}
	if e.To.IsZero() {
		return nil
	}
	fine := e.To
	if fine.Hour() == 0 && fine.Minute() == 0 && fine.Second() == 0 {
		fine = fine.AddDate(0, 0, 1)
	}
	if !t.Before(fine) {
		return i18n.Errorf("the authorized period of the engagement ended on %s", e.To.Format("2006-01-02"))
	}
	return nil
}
