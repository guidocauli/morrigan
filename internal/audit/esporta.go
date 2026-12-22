// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Esportazione dell'elenco dei dispositivi (scoperta della rete) e degli host
// (scan delle porte) in testo, Markdown, CSV, TSV, JSON e HTML, e per
// Remmina, Monarch e RexDesk (connessioni.go). Le
// intestazioni e i tipi di dispositivo seguono la lingua di Morrigan; il
// JSON usa i nomi dei campi (per altri programmi).

package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// FormatiEsportazione: le estensioni accettate, nell'ordine dei menu
var FormatiEsportazione = []string{"txt", "md", "csv", "tsv", "json", "html", "remmina", "monarch", "rexdesk"}

// EstensioneFormato: l'estensione del file di un formato (Remmina: un
// archivio di profili; Monarch: voci di hosts.toml; RexDesk: .rexdesk.json)
func EstensioneFormato(f string) string {
	switch f {
	case "remmina":
		return ".zip"
	case "monarch":
		return ".toml"
	case "rexdesk":
		return ".rexdesk.json"
	}
	return "." + f
}

// FormatoDa: il formato dall'estensione di un file ("" se non è tra quelli noti)
func FormatoDa(percorso string) string {
	l := strings.ToLower(percorso)
	switch {
	case strings.HasSuffix(l, ".rexdesk.json"):
		return "rexdesk"
	case strings.HasSuffix(l, ".toml"):
		return "monarch"
	case strings.HasSuffix(l, ".remmina.zip") || strings.HasSuffix(l, ".zip"):
		return "remmina"
	}
	e := strings.ToLower(strings.TrimPrefix(filepath.Ext(percorso), "."))
	switch e {
	case "markdown":
		e = "md"
	case "htm":
		e = "html"
	case "text":
		e = "txt"
	}
	for _, f := range FormatiEsportazione {
		if f == e && f != "remmina" && f != "monarch" && f != "rexdesk" {
			return e
		}
	}
	return ""
}

// NomeTipo: il nome del tipo di dispositivo nella lingua di Morrigan
func NomeTipo(t string) string {
	if t == "" {
		return ""
	}
	k := "ui.mr_tipo_" + t
	if v := i18n.T(k); v != k {
		return v
	}
	return t
}

// tabella: intestazioni, righe e i dati per il JSON
type tabella struct {
	titolo string
	testa  []string
	righe  [][]string
	json   any
}

func tabellaDispositivi(s *Scan) tabella {
	t := tabella{
		titolo: i18n.T("ui.mr_esp_titolo_rete", s.Target),
		testa: []string{"IP", "MAC", i18n.T("ui.mr_esp_casuale"), i18n.T("ui.mr_esp_nome"), i18n.T("ui.mr_esp_hostname"), i18n.T("ui.mr_esp_tipo"),
			i18n.T("ui.mr_esp_marca"), i18n.T("ui.mr_esp_modello"), i18n.T("ui.mr_esp_so"), i18n.T("ui.mr_esp_produttore"),
			i18n.T("ui.mr_esp_servizi"), i18n.T("ui.mr_esp_fonti")},
		json: s.Devices,
	}
	for _, d := range s.Devices {
		casuale := ""
		if d.Random {
			casuale = i18n.T("ui.mr_esp_si")
		}
		t.righe = append(t.righe, []string{d.IP, d.MAC, casuale, d.Name, d.Hostname, NomeTipo(d.Type), d.Brand, d.Model, d.OS, d.Vendor,
			strings.Join(d.Services, " "), strings.Join(d.Via, " ")})
	}
	if t.json == nil {
		t.json = []Device{}
	}
	return t
}

func tabellaHost(s *Scan) tabella {
	t := tabella{
		titolo: i18n.T("ui.mr_esp_titolo_host", s.Target),
		testa: []string{i18n.T("ui.mr_esp_indirizzo"), i18n.T("ui.mr_esp_nome"), i18n.T("ui.mr_esp_hostname"), i18n.T("ui.mr_esp_tipo"),
			i18n.T("ui.mr_esp_so"), i18n.T("ui.mr_esp_marca"), "MAC", i18n.T("ui.mr_esp_produttore"), i18n.T("ui.mr_esp_porte")},
		json: s.Hosts,
	}
	for _, h := range s.Hosts {
		var porte []string
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			x := strconv.Itoa(p.Port) + "/" + p.Proto
			if p.Service != "" {
				x += " " + p.Service
			}
			porte = append(porte, x)
		}
		t.righe = append(t.righe, []string{h.Address, h.Name, h.Hostname, NomeTipo(h.Type), h.OS, h.OSVendor, h.MAC, h.Vendor,
			strings.Join(porte, ", ")})
	}
	if t.json == nil {
		t.json = []Host{}
	}
	return t
}

// Esporta: l'elenco dello scan (dispositivi o host) nel formato dato.
func Esporta(s *Scan, formato string) ([]byte, error) {
	var t tabella
	switch s.Kind {
	case KindARP:
		t = tabellaDispositivi(s)
	case KindPorts:
		t = tabellaHost(s)
	default:
		return nil, i18n.Errorf("nothing to export in a %s scan", s.Kind)
	}
	switch formato {
	case "remmina":
		return zipRemmina(s)
	case "monarch":
		return esportaMonarch(s), nil
	case "rexdesk":
		return esportaRexDesk(s)
	}
	sotto := i18n.T("ui.mr_esp_sotto", s.Started.Format("2006-01-02 15:04"), s.Machine, len(t.righe))
	switch formato {
	case "txt":
		return esportaTesto(t, sotto), nil
	case "md":
		return esportaMarkdown(t, sotto), nil
	case "csv", "tsv":
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		if formato == "tsv" {
			w.Comma = '\t'
		}
		w.Write(t.testa)
		for _, r := range t.righe {
			if formato == "tsv" {
				// un tab dentro un campo spezzerebbe le colonne
				for i := range r {
					r[i] = strings.NewReplacer("\t", " ", "\n", " ").Replace(r[i])
				}
			} else {
				for i := range r {
					r[i] = sicuroCSV(r[i])
				}
			}
			w.Write(r)
		}
		w.Flush()
		return b.Bytes(), w.Error()
	case "json":
		return json.MarshalIndent(map[string]any{"scan": s.ID, "kind": s.Kind, "target": s.Target, "machine": s.Machine,
			"started": s.Started, "items": t.json}, "", "  ")
	case "html":
		return esportaHTML(t, sotto), nil
	}
	return nil, i18n.Errorf("unknown export format: %s (%s)", formato, strings.Join(FormatiEsportazione, ", "))
}

// sicuroCSV: un campo che comincia con = + - @ diventerebbe una formula nei
// fogli di calcolo (nomi e modelli vengono dalla rete, non ci si fida)
func sicuroCSV(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// colonne vuote in tutte le righe: nel testo e nel Markdown si tolgono
func colonnePiene(t tabella) []int {
	var l []int
	if len(t.righe) == 0 {
		for i := range t.testa {
			l = append(l, i)
		}
		return l
	}
	for i := range t.testa {
		for _, r := range t.righe {
			if strings.TrimSpace(r[i]) != "" {
				l = append(l, i)
				break
			}
		}
	}
	return l
}

func esportaTesto(t tabella, sotto string) []byte {
	var b bytes.Buffer
	b.WriteString(t.titolo + "\n" + sotto + "\n\n")
	cols := colonnePiene(t)
	larg := map[int]int{}
	for _, i := range cols {
		larg[i] = utf8.RuneCountInString(t.testa[i])
		for _, r := range t.righe {
			larg[i] = max(larg[i], min(utf8.RuneCountInString(r[i]), 48))
		}
	}
	riga := func(v []string) {
		var parti []string
		for k, i := range cols {
			x := v[i]
			if utf8.RuneCountInString(x) > 48 {
				x = string([]rune(x)[:47]) + "…"
			}
			if k < len(cols)-1 {
				x += strings.Repeat(" ", larg[i]-utf8.RuneCountInString(x))
			}
			parti = append(parti, x)
		}
		b.WriteString(strings.TrimRight(strings.Join(parti, "  "), " ") + "\n")
	}
	riga(t.testa)
	sep := make([]string, len(t.testa))
	for _, i := range cols {
		sep[i] = strings.Repeat("-", larg[i])
	}
	riga(sep)
	for _, r := range t.righe {
		riga(r)
	}
	return b.Bytes()
}

func esportaMarkdown(t tabella, sotto string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s\n\n%s\n\n", t.titolo, sotto)
	cols := colonnePiene(t)
	cella := func(v string) string {
		return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(v)
	}
	var h, s []string
	for _, i := range cols {
		h = append(h, cella(t.testa[i]))
		s = append(s, "---")
	}
	b.WriteString("| " + strings.Join(h, " | ") + " |\n| " + strings.Join(s, " | ") + " |\n")
	for _, r := range t.righe {
		var v []string
		for _, i := range cols {
			v = append(v, cella(r[i]))
		}
		b.WriteString("| " + strings.Join(v, " | ") + " |\n")
	}
	return b.Bytes()
}

func esportaHTML(t tabella, sotto string) []byte {
	var b bytes.Buffer
	e := html.EscapeString
	b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>" + e(t.titolo) + "</title>\n<style>" +
		"body{font-family:system-ui,sans-serif;margin:24px;color:#1b1f24}h1{font-size:20px}p{color:#57606a}" +
		"table{border-collapse:collapse;font-size:13px}th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top}" +
		"th{background:#f6f8fa}tr:nth-child(even) td{background:#fbfcfd}</style></head><body>\n")
	b.WriteString("<h1>" + e(t.titolo) + "</h1>\n<p>" + e(sotto) + " · Morrigan — Guido Cauli &lt;guido.cauli@gmail.com&gt;</p>\n<table><thead><tr>")
	cols := colonnePiene(t)
	for _, i := range cols {
		b.WriteString("<th>" + e(t.testa[i]) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>\n")
	for _, r := range t.righe {
		b.WriteString("<tr>")
		for _, i := range cols {
			b.WriteString("<td>" + e(r[i]) + "</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody></table></body></html>\n")
	return b.Bytes()
}
