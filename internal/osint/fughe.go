// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Modulo Domini simili (passivo, dnstwist: interroga solo i DNS pubblici):
// varianti dei domini del perimetro registrate da altri, con MX (pronte a
// ricevere posta di chi sbaglia a scrivere) e indirizzi.
//
// Modulo Violazioni (passivo, Have I Been Pwned con abbonamento e dominio
// verificato): le caselle del dominio comparse in violazioni note. Solo le
// caselle del dominio e i conteggi, per la sicurezza dell'organizzazione:
// niente profili di persone.

package osint

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

// MaxSimili: domini simili tenuti per dominio (i più pericolosi prima).
const MaxSimili = 300

func moduloDominiSimili(ctx context.Context, e *Esecuzione) (int, error) {
	p, err := audit.Find("dnstwist")
	if err != nil {
		if p, err = exec.LookPath("dnstwist"); err != nil {
			return 0, errFonte("dnstwist", err)
		}
	}
	for i, d := range e.Per.Domains {
		e.Avanza(float64(i)/float64(len(e.Per.Domains)), d)
		c, annulla := context.WithTimeout(ctx, 15*time.Minute)
		out, err := exec.CommandContext(c, p, "--registered", "--format", "json", d).Output()
		annulla()
		if ctx.Err() != nil {
			return len(e.Ris.Lookalikes), audit.ErrCancelled
		}
		if err != nil && len(out) == 0 {
			return len(e.Ris.Lookalikes), errFonte("dnstwist", err)
		}
		l, err := LeggiDnstwist(out, d)
		if err != nil {
			return len(e.Ris.Lookalikes), errFonte("dnstwist", err)
		}
		for _, x := range l {
			e.Ris.Lookalikes = append(e.Ris.Lookalikes, x)
			sev := audit.Info
			if len(x.MX) > 0 {
				sev = audit.Warning
			}
			e.Rilievo("x_lookalike", sev, x.Domain, x.Domain, d, x.Fuzzer)
		}
	}
	return len(e.Ris.Lookalikes), nil
}

// LeggiDnstwist: l'uscita JSON di dnstwist (senza il dominio originale),
// prima quelli con MX.
func LeggiDnstwist(out []byte, originale string) ([]audit.Lookalike, error) {
	var l []struct {
		Fuzzer string   `json:"fuzzer"`
		Domain string   `json:"domain"`
		A      []string `json:"dns_a"`
		AAAA   []string `json:"dns_aaaa"`
		MX     []string `json:"dns_mx"`
		NS     []string `json:"dns_ns"`
	}
	if err := json.Unmarshal(out, &l); err != nil {
		return nil, err
	}
	var r []audit.Lookalike
	for _, x := range l {
		dom := strings.ToLower(strings.TrimSuffix(x.Domain, "."))
		if dom == originale || x.Fuzzer == "*original" || len(x.A)+len(x.AAAA)+len(x.MX)+len(x.NS) == 0 {
			continue
		}
		r = append(r, audit.Lookalike{Domain: dom, Fuzzer: x.Fuzzer, A: append(x.A, x.AAAA...), MX: pulisci(x.MX), NS: pulisci(x.NS)})
	}
	sort.SliceStable(r, func(i, j int) bool { return len(r[i].MX) > 0 && len(r[j].MX) == 0 })
	if len(r) > MaxSimili {
		r = r[:MaxSimili]
	}
	return r, nil
}

// dnstwist scrive "!ServFail" e simili tra i valori
func pulisci(l []string) []string {
	var out []string
	for _, x := range l {
		if x != "" && !strings.HasPrefix(x, "!") {
			out = append(out, strings.TrimSuffix(x, "."))
		}
	}
	return out
}

// --- violazioni -------------------------------------------------------------------

type infoViolazione struct {
	Name        string   `json:"Name"`
	BreachDate  string   `json:"BreachDate"`
	AddedDate   string   `json:"AddedDate"`
	DataClasses []string `json:"DataClasses"`
}

func moduloViolazioni(ctx context.Context, e *Esecuzione) (int, error) {
	chiave := Key(e.Dir, "hibp")
	if chiave == "" {
		return 0, errFonte("hibp", ErrChiave)
	}
	h := map[string]string{"hibp-api-key": chiave}
	// i dettagli di tutte le violazioni (pubblici, senza chiave)
	var tutte []infoViolazione
	_ = e.Rete.JSON(ctx, Richiesta{Fonte: "hibp", URL: Basi["hibp"] + "/api/v3/breaches"}, &tutte)
	dettagli := map[string]infoViolazione{}
	for _, b := range tutte {
		dettagli[b.Name] = b
	}
	perNome := map[string]*audit.Breach{}
	for i, d := range e.Per.Domains {
		e.Avanza(float64(i)/float64(len(e.Per.Domains)), d)
		var m map[string][]string // casella → violazioni
		err := e.Rete.JSON(ctx, Richiesta{Fonte: "hibp", URL: Basi["hibp"] + "/api/v3/breacheddomain/" + Q(d), Header: h, NoCache: true}, &m)
		switch {
		case errors.Is(err, ErrNonTrovato):
			continue
		case err != nil:
			return 0, err
		}
		for casella, viol := range m {
			for _, v := range viol {
				b, ok := perNome[v]
				if !ok {
					b = &audit.Breach{Name: v}
					if x, ok := dettagli[v]; ok {
						b.Date, b.Classes = x.BreachDate, x.DataClasses
						b.Added, _ = time.Parse(time.RFC3339, x.AddedDate)
					}
					perNome[v] = b
				}
				b.Accounts = aggiungi(b.Accounts, casella+"@"+d)
			}
		}
	}
	for _, b := range perNome {
		sort.Strings(b.Accounts)
		e.Ris.Breaches = append(e.Ris.Breaches, *b)
		sev := audit.Warning
		for _, c := range b.Classes {
			if c == "Passwords" {
				sev = audit.Critical
			}
		}
		e.Rilievo("x_breach", sev, b.Name, b.Name, strconv.Itoa(len(b.Accounts)), b.Date)
	}
	sort.Slice(e.Ris.Breaches, func(i, j int) bool { return e.Ris.Breaches[i].Date > e.Ris.Breaches[j].Date })
	return len(e.Ris.Breaches), nil
}
