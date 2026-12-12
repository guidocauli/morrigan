// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// La correlazione tra ciò che si vede da fuori e ciò che l'organizzazione
// crede di avere: nomi pubblici assenti dalle zone gestite (host ombra o
// zona non aggiornata), valori pubblici diversi da quelli delle zone,
// indirizzi del perimetro che non sono nell'inventario. Il confronto con
// il port scan interno e con i CVE sta nel modulo Esposizione.

package osint

import (
	"net"
	"sort"
	"strings"

	"github.com/guidocauli/morrigan/internal/audit"
)

func correlazioni(e *Esecuzione) {
	correlaZone(e)
	correlaInventario(e)
}

// correlaZone: i nomi del perimetro confrontati con le zone conosciute.
func correlaZone(e *Esecuzione) {
	if e.zone == nil {
		return
	}
	for _, n := range e.NomiOrdinati() {
		if !n.InPerimeter || !e.zone.copre(n.Name) {
			continue
		}
		valori, c := e.zone.nomi[n.Name]
		in := c
		n.InZone = &in
		if !c {
			// un nome che non risolve più è già "non più in uso"
			if !n.NXDomain && (len(n.A)+len(n.AAAA) > 0 || n.CNAME != "") {
				e.Rilievo("x_shadow_host", audit.Warning, n.Name, n.Name, strings.Join(n.Sources, ", "))
			}
			continue
		}
		if len(valori) == 0 {
			continue
		}
		pubblici := append(append([]string{}, n.A...), n.AAAA...)
		if n.CNAME != "" {
			pubblici = []string{n.CNAME}
		}
		if len(pubblici) > 0 && !stessiValori(pubblici, valori) {
			e.Rilievo("x_dns_mismatch", audit.Info, n.Name, n.Name, strings.Join(pubblici, " "), strings.Join(valori, " "))
		}
	}
}

func stessiValori(a, b []string) bool {
	x := append([]string{}, a...)
	y := append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, " ") == strings.Join(y, " ")
}

// correlaInventario: indirizzi del perimetro senza host in inventario.
func correlaInventario(e *Esecuzione) {
	if e.inv == nil || len(e.inv.List()) == 0 {
		return
	}
	noti := map[string]bool{}
	for _, h := range e.inv.List() {
		a, _ := h.Destination()
		noti[strings.ToLower(a)] = true
		noti[strings.ToLower(h.Name)] = true
	}
	esposti := map[string]int{}
	for _, x := range e.Ris.Exposed {
		esposti[x.IP] = len(x.Ports)
	}
	for _, ni := range e.Ris.Networks {
		if !ni.InPerimeter {
			continue
		}
		if ip := net.ParseIP(ni.IP); ip == nil || ip.IsPrivate() {
			continue
		}
		if noti[ni.IP] {
			continue
		}
		trovato := false
		for _, n := range ni.Names {
			trovato = trovato || noti[n] || noti[strings.SplitN(n, ".", 2)[0]]
		}
		if trovato {
			continue
		}
		sev := audit.Info
		if esposti[ni.IP] > 0 {
			sev = audit.Warning
		}
		e.Rilievo("x_not_in_inventory", sev, ni.IP, ni.IP, strings.Join(ni.Names, ", "))
	}
}
