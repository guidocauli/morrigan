// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Report: HTML (un file a sé, stile Next a schermo, chiaro in stampa),
// Markdown, JSON e CSV.

package engage

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/guidocauli/morrigan/internal/i18n"
)

const cssReport = `:root{--bg:#06080e;--sup:#0a1018;--linea:#1f3242;--testo:#d8f6ff;--fioco:#7f97ab;--acc:#19f0ff;--crit:#ff2bd6;--alto:#ffb020;--medio:#19f0ff;--ok:#39ff88}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--testo);font:14px/1.5 "CoreHack Mono",ui-monospace,monospace}
main{max-width:1100px;margin:0 auto;padding:32px 24px}
.tipo{color:var(--fioco);letter-spacing:3px;text-transform:uppercase;font-size:12px}
h1{font-size:24px;letter-spacing:3px;color:var(--acc);margin:4px 0 16px}
h2{font-size:15px;letter-spacing:3px;color:var(--acc);border-bottom:1px solid var(--linea);padding-bottom:4px;margin:32px 0 10px;text-transform:uppercase}
h3{font-size:14px;margin:22px 0 6px}
table{width:100%;border-collapse:collapse;margin:6px 0 12px;table-layout:fixed}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--linea);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--fioco);font-weight:normal;letter-spacing:1px}
table.kv{table-layout:auto}table.kv th{width:200px;white-space:nowrap}table.kv td{white-space:pre-wrap}
table.mono td{font-size:12px}
.nota{color:var(--fioco)}
.chip{display:inline-block;padding:2px 10px;margin:0 6px 6px 0;border:1px solid var(--linea)}
.critical{color:var(--crit)}.high{color:var(--alto)}.medium{color:var(--medio)}.low,.info,.dim{color:var(--fioco)}.ok{color:var(--ok)}.warn{color:var(--alto)}
svg text{fill:var(--testo);font:12px ui-monospace,monospace}
footer{margin-top:40px;color:var(--fioco);font-size:12px}
.salto{break-before:page}
@media print{:root{--bg:#fff;--sup:#fff;--testo:#111;--fioco:#555;--linea:#ccc;--acc:#036;--crit:#b0007a;--alto:#a35a00;--medio:#035f86;--ok:#00702a}
main{max-width:none;padding:0}h2{break-after:avoid}h3{break-after:avoid}tr{break-inside:avoid}}
`

// colori dei grafici (gli stessi del CSS, a schermo)
var coloreSVG = map[string]string{SevCritical: "#ff2bd6", SevHigh: "#ffb020", SevMedium: "#19f0ff", SevLow: "#7f97ab", SevInfo: "#4d6070"}

func esc(s string) string { return html.EscapeString(s) }

// HTML: il report in un file HTML a sé.
func (r *Report) HTML() ([]byte, error) {
	var b bytes.Buffer
	e := r.Engagement
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html lang=\"%s\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Morrigan · %s</title>\n<style>%s</style></head><body><main>\n",
		esc(i18n.Activate()), esc(e.Name), cssReport)
	for _, x := range r.Documento() {
		switch x.Tipo {
		case "titolo":
			fmt.Fprintf(&b, "<div class=\"tipo\">Morrigan · %s</div><h1>%s</h1>\n", esc(x.Classe), esc(x.Testo))
		case "sezione":
			fmt.Fprintf(&b, "<h2>%s</h2>\n", esc(x.Testo))
		case "sottosezione":
			fmt.Fprintf(&b, "<h3 class=\"%s\">%s</h3>\n", esc(x.Classe), esc(x.Testo))
		case "testo":
			fmt.Fprintf(&b, "<p class=\"%s\">%s</p>\n", esc(x.Classe), esc(x.Testo))
		case "nota":
			fmt.Fprintf(&b, "<p class=\"nota\">%s</p>\n", esc(x.Testo))
		case "chiavi":
			b.WriteString("<table class=\"kv\">")
			for _, kv := range x.Chiavi {
				fmt.Fprintf(&b, "<tr><th>%s</th><td>%s</td></tr>", esc(kv[0]), esc(kv[1]))
			}
			b.WriteString("</table>\n")
		case "chip":
			b.WriteString("<div>")
			for _, c := range x.Chip {
				fmt.Fprintf(&b, "<span class=\"chip %s\">%s</span>", esc(c.Classe), esc(c.Testo))
			}
			b.WriteString("</div>\n")
		case "tabella":
			cl := ""
			if x.Monospazio {
				cl = " class=\"mono\""
			}
			fmt.Fprintf(&b, "<table%s><colgroup>", cl)
			tot := 0.0
			for _, p := range x.Pesi {
				tot += p
			}
			for _, p := range x.Pesi {
				fmt.Fprintf(&b, "<col style=\"width:%.1f%%\">", p/tot*100)
			}
			b.WriteString("</colgroup>")
			if len(x.Intest) > 0 && strings.Join(x.Intest, "") != "" {
				b.WriteString("<tr>")
				for _, h := range x.Intest {
					fmt.Fprintf(&b, "<th>%s</th>", esc(h))
				}
				b.WriteString("</tr>")
			}
			for _, riga := range x.Righe {
				b.WriteString("<tr>")
				for _, c := range riga {
					fmt.Fprintf(&b, "<td class=\"%s\">%s</td>", esc(c.Classe), esc(c.Testo))
				}
				b.WriteString("</tr>")
			}
			b.WriteString("</table>\n")
		case "grafico":
			b.WriteString(svgBarre(x))
		case "salto":
			b.WriteString("<div class=\"salto\"></div>\n")
		}
	}
	fmt.Fprintf(&b, "<footer>Morrigan %s — Guido Cauli · %s</footer>\n</main></body></html>\n", esc(r.Version), esc(r.Generated.Format("2006-01-02 15:04")))
	return b.Bytes(), nil
}

// barre orizzontali in SVG
func svgBarre(x Blocco) string {
	if len(x.Barre) == 0 {
		return ""
	}
	mx := 1
	for _, v := range x.Barre {
		mx = max(mx, v.Valore)
	}
	h := 26*len(x.Barre) + 30
	var b strings.Builder
	fmt.Fprintf(&b, "<p class=\"nota\">%s</p><svg viewBox=\"0 0 700 %d\" width=\"100%%\" style=\"max-width:700px\" role=\"img\">", esc(x.Testo), h)
	for i, v := range x.Barre {
		y := 10 + i*26
		w := float64(v.Valore) / float64(mx) * 460
		fmt.Fprintf(&b, "<text x=\"0\" y=\"%d\">%s</text><rect x=\"150\" y=\"%d\" width=\"%.1f\" height=\"16\" fill=\"%s\"/><text x=\"%.1f\" y=\"%d\">%d</text>",
			y+13, esc(v.Etichetta), y+2, w, coloreSVG[v.Classe], 158+w, y+13, v.Valore)
	}
	b.WriteString("</svg>\n")
	return b.String()
}

// --- Markdown ----------------------------------------------------------------------------

func mdCella(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "<br>")
}

// Markdown: il report in Markdown (tabelle GitHub).
func (r *Report) Markdown() []byte {
	var b strings.Builder
	for _, x := range r.Documento() {
		switch x.Tipo {
		case "titolo":
			fmt.Fprintf(&b, "# %s\n\n*Morrigan · %s*\n\n", x.Testo, x.Classe)
		case "sezione":
			fmt.Fprintf(&b, "## %s\n\n", x.Testo)
		case "sottosezione":
			fmt.Fprintf(&b, "### %s\n\n", x.Testo)
		case "testo":
			if x.Classe == "critical" {
				fmt.Fprintf(&b, "**%s**\n\n", x.Testo)
			} else {
				fmt.Fprintf(&b, "%s\n\n", x.Testo)
			}
		case "nota":
			fmt.Fprintf(&b, "*%s*\n\n", x.Testo)
		case "chiavi":
			b.WriteString("| | |\n|---|---|\n")
			for _, kv := range x.Chiavi {
				fmt.Fprintf(&b, "| **%s** | %s |\n", mdCella(kv[0]), mdCella(kv[1]))
			}
			b.WriteString("\n")
		case "chip":
			var p []string
			for _, c := range x.Chip {
				p = append(p, "`"+c.Testo+"`")
			}
			b.WriteString(strings.Join(p, " ") + "\n\n")
		case "tabella":
			n := len(x.Pesi)
			intest := x.Intest
			if len(intest) == 0 {
				intest = make([]string, n)
			}
			b.WriteString("|")
			for _, h := range intest {
				b.WriteString(" " + mdCella(h) + " |")
			}
			b.WriteString("\n|" + strings.Repeat("---|", len(intest)) + "\n")
			for _, riga := range x.Righe {
				b.WriteString("|")
				for _, c := range riga {
					v := mdCella(c.Testo)
					if c.Classe == SevCritical && v != "" {
						v = "**" + v + "**"
					}
					b.WriteString(" " + v + " |")
				}
				b.WriteString("\n")
			}
			b.WriteString("\n")
		case "grafico":
			// il grafico in Markdown: barre di caratteri
			mx := 1
			for _, v := range x.Barre {
				mx = max(mx, v.Valore)
			}
			fmt.Fprintf(&b, "*%s*\n\n```\n", x.Testo)
			for _, v := range x.Barre {
				fmt.Fprintf(&b, "%-14s %s %d\n", v.Etichetta, strings.Repeat("█", v.Valore*30/mx), v.Valore)
			}
			b.WriteString("```\n\n")
		}
	}
	fmt.Fprintf(&b, "---\n\n*Morrigan %s — Guido Cauli · %s*\n", r.Version, r.Generated.Format("2006-01-02 15:04"))
	return []byte(b.String())
}

// --- dati ------------------------------------------------------------------------------------

// JSON: tutti i dati del report.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// CSV: i rilievi, una riga ciascuno (per i fogli di calcolo).
func (r *Report) CSV() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("\ufeff") // per Excel: UTF-8
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"id", "severity", "status", "asset", "title", "cve", "cvss", "source", "owner", "due",
		"first_seen", "last_seen", "absent", "description", "recommendation"})
	for _, f := range r.Findings {
		cvss := ""
		if f.Score > 0 {
			cvss = fmt.Sprintf("%.1f", f.Score)
		}
		d := func(x interface{ IsZero() bool }, s string) string {
			if x.IsZero() {
				return ""
			}
			return s
		}
		_ = w.Write([]string{f.ID, f.Severity, f.Status, f.Asset, f.Title, f.CVE, cvss, f.Source, f.Owner,
			d(f.Due, f.Due.Format("2006-01-02")), d(f.FirstSeen, f.FirstSeen.Format("2006-01-02 15:04")),
			d(f.LastSeen, f.LastSeen.Format("2006-01-02 15:04")), fmt.Sprint(f.Absent), f.Description, f.Recommendation})
	}
	w.Flush()
	return b.Bytes(), w.Error()
}
