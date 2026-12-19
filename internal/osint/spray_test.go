// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package osint

import (
	"fmt"
	"testing"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

func TestSprayEDistribuito(t *testing.T) {
	c := &ConfigAccessi{}
	c.Normalize()
	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	var ev []audit.AccessEvent
	// spraying: un indirizzo, 12 utenti, un tentativo ciascuno
	for i := 0; i < 12; i++ {
		ev = append(ev, audit.AccessEvent{Time: t0, IP: "198.51.100.9", User: fmt.Sprintf("u%d", i), Host: "h"})
	}
	// distribuito: un utente, 11 indirizzi
	for i := 0; i < 11; i++ {
		ev = append(ev, audit.AccessEvent{Time: t0, IP: fmt.Sprintf("203.0.113.%d", i+1), User: "admin", Host: "h"})
	}
	// tanti tentativi su pochi utenti: non è spraying
	for i := 0; i < 40; i++ {
		ev = append(ev, audit.AccessEvent{Time: t0, IP: "192.0.2.5", User: fmt.Sprintf("x%d", i%11), Host: "h"})
	}
	trovati := map[string]string{}
	ValutaAccessi(c, ev, nil, func(check, sev, subject string, args ...string) {
		if check == "a_spray" || check == "a_distributed" {
			trovati[check+" "+subject] = sev
		}
	})
	if trovati["a_spray 198.51.100.9"] != audit.Warning || trovati["a_distributed admin"] != audit.Warning || len(trovati) != 2 {
		t.Errorf("%v", trovati)
	}
}
