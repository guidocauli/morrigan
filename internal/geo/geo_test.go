// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0

package geo

import "testing"

func TestPaesi(t *testing.T) {
	if n := len(Paesi()); n < 200 {
		t.Fatalf("paesi: %d", n)
	}
	it := Cerca("it")
	if it == nil || it.Min.Lon < 6 || it.Max.Lon > 19 || it.Min.Lat < 35 || it.Max.Lat > 48 {
		t.Fatalf("Italia: %+v", it)
	}
	if Nome("IT", "it") != "Italia" || Nome("DE", "en") != "Germany" || Nome("ZZ", "it") != "ZZ" {
		t.Error("nomi")
	}
}
