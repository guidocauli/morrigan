// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Report in Word (.docx, Office Open XML): si apre con Word, LibreOffice e
// gli altri programmi di videoscrittura, e si può modificare. Stili veri
// (Titolo, Titolo 1-3) per l'indice e la navigazione; pagina A4.

package engage

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// colori delle classi nei documenti stampati
var coloreStampa = map[string]string{
	SevCritical: "B0007A", SevHigh: "A35A00", SevMedium: "035F86", SevLow: "555555", SevInfo: "777777",
	"ok": "00702A", "warn": "A35A00", "dim": "666666",
}

// larghezza utile della pagina A4 con margini di 2 cm, in ventesimi di punto
const larghezzaDocx = 9638

func xmlEsc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// una corsa di testo, con gli a capo
func corsa(testo, colore string, grassetto, piccolo bool) string {
	var pr strings.Builder
	if grassetto {
		pr.WriteString("<w:b/>")
	}
	if colore != "" {
		fmt.Fprintf(&pr, `<w:color w:val="%s"/>`, colore)
	}
	if piccolo {
		pr.WriteString(`<w:sz w:val="17"/><w:szCs w:val="17"/>`)
	}
	rpr := ""
	if pr.Len() > 0 {
		rpr = "<w:rPr>" + pr.String() + "</w:rPr>"
	}
	var b strings.Builder
	b.WriteString("<w:r>" + rpr)
	for i, riga := range strings.Split(strings.ReplaceAll(testo, "\r", ""), "\n") {
		if i > 0 {
			b.WriteString("<w:br/>")
		}
		fmt.Fprintf(&b, `<w:t xml:space="preserve">%s</w:t>`, xmlEsc(riga))
	}
	b.WriteString("</w:r>")
	return b.String()
}

func paragrafoDocx(stile, testo, colore string, grassetto bool) string {
	ppr := ""
	if stile != "" {
		ppr = fmt.Sprintf(`<w:pPr><w:pStyle w:val="%s"/></w:pPr>`, stile)
	}
	return "<w:p>" + ppr + corsa(testo, colore, grassetto, false) + "</w:p>"
}

func tabellaDocx(pesi []float64, intest []string, righe [][]Cella, piccolo bool) string {
	tot := 0.0
	for _, p := range pesi {
		tot += p
	}
	larg := make([]int, len(pesi))
	for i, p := range pesi {
		larg[i] = int(p / tot * larghezzaDocx)
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblStyle w:val="Griglia"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>`)
	for _, l := range larg {
		fmt.Fprintf(&b, `<w:gridCol w:w="%d"/>`, l)
	}
	b.WriteString("</w:tblGrid>")
	cella := func(i int, testo, colore string, testa, grassetto bool) {
		fmt.Fprintf(&b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, larg[min(i, len(larg)-1)])
		if testa {
			b.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="E6ECF0"/>`)
		}
		b.WriteString("</w:tcPr><w:p><w:pPr><w:spacing w:before=\"20\" w:after=\"20\"/></w:pPr>" + corsa(testo, colore, testa || grassetto, piccolo) + "</w:p></w:tc>")
	}
	if strings.Join(intest, "") != "" {
		b.WriteString(`<w:tr><w:trPr><w:tblHeader/></w:trPr>`)
		for i, h := range intest {
			cella(i, h, "", true, true)
		}
		b.WriteString("</w:tr>")
	}
	for _, r := range righe {
		b.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for i, c := range r {
			cella(i, c.Testo, coloreStampa[c.Classe], false, c.Classe == SevCritical)
		}
		b.WriteString("</w:tr>")
	}
	b.WriteString("</w:tbl><w:p/>")
	return b.String()
}

const stiliDocx = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Liberation Sans" w:hAnsi="Liberation Sans" w:eastAsia="Liberation Sans" w:cs="Liberation Sans"/><w:sz w:val="20"/><w:szCs w:val="20"/><w:lang w:val="%s"/></w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:after="100" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="200"/></w:pPr><w:rPr><w:b/><w:color w:val="003366"/><w:sz w:val="40"/><w:szCs w:val="40"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:rPr><w:caps/><w:color w:val="666666"/><w:spacing w:val="20"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="360" w:after="120"/><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="2" w:color="AABBC8"/></w:pBdr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:caps/><w:color w:val="003366"/><w:sz w:val="26"/><w:szCs w:val="26"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="240" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Nota"><w:name w:val="Nota"/><w:basedOn w:val="Normal"/><w:rPr><w:i/><w:color w:val="666666"/></w:rPr></w:style>
<w:style w:type="table" w:styleId="Griglia"><w:name w:val="Griglia"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="C8D2DA"/><w:bottom w:val="single" w:sz="4" w:color="C8D2DA"/><w:insideH w:val="single" w:sz="4" w:color="C8D2DA"/></w:tblBorders><w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>
</w:styles>`

// DOCX: il report in Word.
func (r *Report) DOCX() ([]byte, error) {
	var d strings.Builder
	d.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	for _, x := range r.Documento() {
		switch x.Tipo {
		case "titolo":
			d.WriteString(paragrafoDocx("Subtitle", "Morrigan · "+x.Classe, "", false))
			d.WriteString(paragrafoDocx("Title", x.Testo, "", false))
		case "sezione":
			d.WriteString(paragrafoDocx("Heading1", x.Testo, "", false))
		case "sottosezione":
			d.WriteString(paragrafoDocx("Heading2", x.Testo, coloreStampa[x.Classe], false))
		case "testo":
			d.WriteString(paragrafoDocx("", x.Testo, coloreStampa[x.Classe], x.Classe == SevCritical))
		case "nota":
			d.WriteString(paragrafoDocx("Nota", x.Testo, "", false))
		case "chiavi":
			righe := make([][]Cella, len(x.Chiavi))
			for i, kv := range x.Chiavi {
				righe[i] = []Cella{{kv[0], "dim"}, {kv[1], ""}}
			}
			d.WriteString(tabellaDocx([]float64{1, 3}, nil, righe, false))
		case "chip":
			d.WriteString("<w:p>")
			for i, c := range x.Chip {
				if i > 0 {
					d.WriteString(corsa("   ", "", false, false))
				}
				d.WriteString(corsa(c.Testo, coloreStampa[c.Classe], true, false))
			}
			d.WriteString("</w:p>")
		case "tabella":
			d.WriteString(tabellaDocx(x.Pesi, x.Intest, x.Righe, x.Monospazio))
		case "grafico":
			mx := 1
			for _, v := range x.Barre {
				mx = max(mx, v.Valore)
			}
			righe := make([][]Cella, len(x.Barre))
			for i, v := range x.Barre {
				righe[i] = []Cella{{v.Etichetta, ""}, {strings.Repeat("█", max(v.Valore*40/mx, min(v.Valore, 1))) + " " + fmt.Sprint(v.Valore), v.Classe}}
			}
			d.WriteString(paragrafoDocx("Nota", x.Testo, "", false))
			d.WriteString(tabellaDocx([]float64{1, 4}, nil, righe, false))
		case "salto":
			d.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
		}
	}
	d.WriteString(paragrafoDocx("Nota", "Morrigan "+r.Version+" — Guido Cauli · "+r.Generated.Format("2006-01-02 15:04"), "", false))
	d.WriteString(`<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr></w:body></w:document>`)

	lingua := "it-IT"
	if i18n.Activate() != "it" {
		lingua = "en-GB"
	}
	core := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>%s</dc:title><dc:creator>%s</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created></cp:coreProperties>`,
		xmlEsc("Morrigan · "+r.Engagement.Name), xmlEsc(r.Operator), r.Generated.UTC().Format(time.RFC3339))
	file := []struct{ nome, testo string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`},
		{"word/_rels/document.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`},
		{"word/styles.xml", fmt.Sprintf(stiliDocx, lingua)},
		{"word/document.xml", d.String()},
		{"docProps/core.xml", core},
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range file {
		w, err := z.Create(f.nome)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f.testo)); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
