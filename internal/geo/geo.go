// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Confini dei paesi (Natural Earth 1:50m, pubblico dominio, da world-atlas,
// semplificati) e nomi dei paesi (i18n-iso-countries, MIT) per le mappe.
// I dati si rigenerano con tools/geodati.py.

package geo

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"io"
	"strings"
	"sync"
)

//go:embed paesi.bin.gz
var paesiGz []byte

// Punto: longitudine e latitudine in gradi.
type Punto struct{ Lon, Lat float32 }

// Paese: codice ISO 3166-1 alpha-2 ("--" se non ne ha uno) e anelli dei poligoni.
type Paese struct {
	ISO    string
	Anelli [][]Punto
	// rettangolo che lo contiene
	Min, Max Punto
	// Centro: il centro dell'anello più grande (per le etichette)
	Centro Punto
}

var (
	una    sync.Once
	paesi  []Paese
	perISO map[string]*Paese
)

func carica() {
	z, err := gzip.NewReader(bytes.NewReader(paesiGz))
	if err != nil {
		return
	}
	b, err := io.ReadAll(z)
	if err != nil {
		return
	}
	perISO = map[string]*Paese{}
	r := bytes.NewReader(b)
	leggi16 := func() int16 { var v int16; _ = binary.Read(r, binary.LittleEndian, &v); return v }
	leggiU16 := func() int { var v uint16; _ = binary.Read(r, binary.LittleEndian, &v); return int(v) }
	for r.Len() > 0 {
		iso := make([]byte, 2)
		if _, err := io.ReadFull(r, iso); err != nil {
			break
		}
		p := Paese{ISO: string(iso), Min: Punto{180, 90}, Max: Punto{-180, -90}}
		nA := leggiU16()
		maxPunti := 0
		for i := 0; i < nA; i++ {
			n := leggiU16()
			an := make([]Punto, n)
			var sx, sy float32
			for j := range an {
				an[j] = Punto{float32(leggi16()) / 100, float32(leggi16()) / 100}
				// anelli che attraversano l'antimeridiano: longitudini continue
				// (oltre ±180), così non si disegnano strisce attraverso la mappa
				if j > 0 {
					for an[j].Lon-an[j-1].Lon > 180 {
						an[j].Lon -= 360
					}
					for an[j-1].Lon-an[j].Lon > 180 {
						an[j].Lon += 360
					}
				}
				sx += an[j].Lon
				sy += an[j].Lat
				p.Min.Lon, p.Min.Lat = min(p.Min.Lon, an[j].Lon), min(p.Min.Lat, an[j].Lat)
				p.Max.Lon, p.Max.Lat = max(p.Max.Lon, an[j].Lon), max(p.Max.Lat, an[j].Lat)
			}
			if n > maxPunti {
				maxPunti = n
				p.Centro = Punto{sx / float32(n), sy / float32(n)}
			}
			p.Anelli = append(p.Anelli, an)
		}
		paesi = append(paesi, p)
	}
	for i := range paesi {
		if paesi[i].ISO != "--" {
			perISO[paesi[i].ISO] = &paesi[i]
		}
	}
}

// Paesi: tutti i paesi (caricati una volta).
func Paesi() []Paese {
	una.Do(carica)
	return paesi
}

// Cerca: il paese con il codice ISO dato (nil se non c'è sulla mappa).
func Cerca(iso string) *Paese {
	una.Do(carica)
	return perISO[strings.ToUpper(iso)]
}

// Nome: il nome del paese nella lingua ("it" o altre: inglese); il codice
// se non è noto.
func Nome(iso, lingua string) string {
	n, ok := nomi[strings.ToUpper(iso)]
	if !ok {
		return iso
	}
	if lingua == "it" {
		return n[0]
	}
	return n[1]
}
