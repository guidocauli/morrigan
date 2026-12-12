// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Modulo Sottodomini (passivo): i nomi dei domini del perimetro presenti
// nei certificati (Certificate Transparency: Cert Spotter, o crt.sh se Cert
// Spotter non risponde) e, se installato, nelle fonti passive di
// subfinder. Dai certificati vengono anche emittenti e scadenze: un
// emittente non atteso è un rilievo.

package osint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

// un certificato, comune alle due fonti
type certificato struct {
	nomi      []string
	emittente string
	scadenza  time.Time
	revocato  bool
}

func moduloSottodomini(ctx context.Context, e *Esecuzione) (int, error) {
	var errori []string
	trovati := 0
	for i, d := range e.Per.Domains {
		e.Avanza(float64(i)/float64(len(e.Per.Domains)), d)
		certs, err := certSpotter(ctx, e, d)
		if err != nil && !errors.Is(err, audit.ErrCancelled) {
			// seconda fonte
			c2, err2 := crtSh(ctx, e, d)
			if err2 == nil {
				certs, err = c2, nil
			} else {
				errori = append(errori, err.Error(), err2.Error())
			}
		}
		if errors.Is(err, audit.ErrCancelled) {
			return trovati, err
		}
		for _, c := range certs {
			for _, nome := range c.nomi {
				nome = strings.ToLower(strings.TrimPrefix(nome, "*."))
				if !reDominio.MatchString(nome) {
					continue
				}
				n := e.Nome(nome)
				n.Sources = aggiungi(n.Sources, "ct")
				if c.emittente != "" && c.scadenza.After(time.Now()) && !c.revocato {
					n.Issuers = aggiungi(n.Issuers, c.emittente)
				}
				if c.scadenza.After(n.NotAfter) && !c.revocato {
					n.NotAfter = c.scadenza
				}
			}
			trovati++
		}
		// subfinder, se c'è
		if strumento("subfinder") {
			for _, nome := range subfinder(ctx, d) {
				n := e.Nome(nome)
				n.Sources = aggiungi(n.Sources, "subfinder")
			}
		}
	}
	// emittenti non attesi (solo certificati validi di nomi del perimetro)
	if len(e.Per.ExpectedCAs) > 0 {
		for _, n := range e.NomiOrdinati() {
			if !n.InPerimeter {
				continue
			}
			for _, iss := range n.Issuers {
				if !caAttesa(iss, e.Per.ExpectedCAs) {
					e.Rilievo("x_ca_unexpected", audit.Warning, n.Name+"|"+iss, n.Name, iss)
				}
			}
		}
	}
	if len(errori) > 0 && trovati == 0 {
		return 0, errors.New(strings.Join(errori, "; "))
	}
	return len(e.NomiOrdinati()), nil
}

func caAttesa(emittente string, attese []string) bool {
	for _, a := range attese {
		if strings.Contains(strings.ToLower(emittente), strings.ToLower(strings.TrimSpace(a))) {
			return true
		}
	}
	return false
}

// certSpotter: le emissioni del dominio e dei sottodomini (a pagine).
func certSpotter(ctx context.Context, e *Esecuzione, dominio string) ([]certificato, error) {
	h := map[string]string{}
	if k := Key(e.Dir, "certspotter"); k != "" {
		h["Authorization"] = "Bearer " + k
	}
	var out []certificato
	dopo := ""
	for pagina := 0; pagina < 40; pagina++ {
		u := Basi["certspotter"] + "/v1/issuances?domain=" + Q(dominio) +
			"&include_subdomains=true&expand=dns_names&expand=issuer&expand=issuer.friendly_name"
		if dopo != "" {
			u += "&after=" + Q(dopo)
		}
		var l []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
			Issuer   struct {
				FriendlyName string `json:"friendly_name"`
				Name         string `json:"name"`
			} `json:"issuer"`
			NotAfter time.Time `json:"not_after"`
			Revoked  bool      `json:"revoked"`
		}
		if err := e.Rete.JSON(ctx, Richiesta{Fonte: "certspotter", URL: u, Header: h}, &l); err != nil {
			if errors.Is(err, ErrNonTrovato) {
				return out, nil
			}
			return out, err
		}
		for _, c := range l {
			iss := c.Issuer.FriendlyName
			if iss == "" {
				iss = c.Issuer.Name
			}
			out = append(out, certificato{nomi: c.DNSNames, emittente: iss, scadenza: c.NotAfter, revocato: c.Revoked})
		}
		if len(l) == 0 {
			break
		}
		dopo = l[len(l)-1].ID
	}
	return out, nil
}

// crtSh: la seconda fonte (più lenta, senza chiave).
func crtSh(ctx context.Context, e *Esecuzione, dominio string) ([]certificato, error) {
	var l []struct {
		IssuerName string `json:"issuer_name"`
		NameValue  string `json:"name_value"`
		NotAfter   string `json:"not_after"`
	}
	u := Basi["crtsh"] + "/?q=" + Q("%."+dominio) + "&output=json&exclude=expired"
	if err := e.Rete.JSON(ctx, Richiesta{Fonte: "crtsh", URL: u}, &l); err != nil {
		return nil, err
	}
	var out []certificato
	for _, c := range l {
		t, _ := time.Parse("2006-01-02T15:04:05", c.NotAfter)
		out = append(out, certificato{nomi: strings.Split(c.NameValue, "\n"), emittente: emittenteBreve(c.IssuerName), scadenza: t})
	}
	return out, nil
}

// emittenteBreve: l'organizzazione dal DN ("C=US, O=Let's Encrypt, CN=R11").
func emittenteBreve(dn string) string {
	for _, p := range strings.Split(dn, ",") {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "O=") {
			return strings.Trim(strings.TrimPrefix(p, "O="), `"`)
		}
	}
	return dn
}

// subfinder: i nomi dalle fonti passive di subfinder (JSON Lines).
func subfinder(ctx context.Context, dominio string) []string {
	p, err := audit.Find("subfinder")
	if err != nil {
		if p, err = exec.LookPath("subfinder"); err != nil {
			return nil
		}
	}
	ctx, annulla := context.WithTimeout(ctx, 5*time.Minute)
	defer annulla()
	out, err := exec.CommandContext(ctx, p, "-d", dominio, "-silent", "-oJ", "-all").Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	var l []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		var r struct {
			Host string `json:"host"`
		}
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Host != "" {
			l = append(l, strings.ToLower(r.Host))
		}
	}
	return l
}
