// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Report di uno scan: HTML a sé (stile di Core:WM, stampabile) o JSON.

package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// ReportJSON: lo scan completo.
func ReportJSON(s *Scan) ([]byte, error) { return json.MarshalIndent(s, "", "  ") }

const modello = `<!DOCTYPE html>
<html lang="{{.Lingua}}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Morrigan · {{.Tipo}} · {{.S.Target}}</title>
<style>
:root{--bg:#06080e;--sup:#0a1018;--pan:#0f2a36;--linea:#1f3242;--testo:#d8f6ff;--fioco:#7f97ab;--acc:#19f0ff;--crit:#ff2bd6;--avv:#ffb020;--ok:#39ff88}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--testo);font:14px/1.5 "CoreHack Mono",ui-monospace,monospace}
main{max-width:1100px;margin:0 auto;padding:32px 24px}
h1{font-size:22px;letter-spacing:4px;color:var(--acc);margin:0 0 4px;text-transform:uppercase}
h2{font-size:15px;letter-spacing:3px;color:var(--acc);border-bottom:1px solid var(--linea);padding-bottom:4px;margin:28px 0 10px;text-transform:uppercase}
.sotto{color:var(--fioco)}
table.meta{width:auto;margin:16px 0}table.meta th{padding-right:24px;border:0}table.meta td{border:0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--linea);vertical-align:top}
th{color:var(--fioco);font-weight:normal;letter-spacing:1px}
.chip{display:inline-block;padding:2px 10px;margin:0 6px 6px 0;border:1px solid var(--linea);clip-path:polygon(6px 0,100% 0,100% 100%,0 100%,0 6px)}
.critical{color:var(--crit)}.warning{color:var(--avv)}.info{color:var(--fioco)}.ok{color:var(--ok)}
.nuovo{color:var(--crit);font-weight:bold}.code{color:var(--fioco);font-size:12px;word-break:break-all}
pre{white-space:pre-wrap;margin:0;color:var(--fioco);font-size:12px}
footer{margin-top:40px;color:var(--fioco);font-size:12px}
@media print{:root{--bg:#fff;--sup:#fff;--testo:#111;--fioco:#555;--linea:#ccc;--acc:#036;--crit:#b0007a;--avv:#a36000;--ok:#00702a}}
</style></head><body><main>
<h1>Morrigan · {{.Tipo}}</h1>
<div class="sotto">Core:WM · {{T "mr_report_sottotitolo"}}</div>
<table class="meta">
<tr><th>{{T "mr_bersaglio_report"}}</th><td>{{.S.Target}}{{if .S.Profile}} · {{.Profilo}}{{end}}{{if .S.Ports}} · {{T "mr_porte"}} {{.S.Ports}}{{end}}</td></tr>
<tr><th>{{T "mr_macchina"}}</th><td>{{.S.Machine}}</td></tr>
<tr><th>{{T "mr_inizio"}}</th><td>{{.Inizio}} ({{.Durata}})</td></tr>
<tr><th>{{T "mr_privilegi"}}</th><td>{{if .S.Privileged}}{{T "mr_privilegiato"}}{{else}}{{T "mr_non_privilegiato"}}{{end}}{{if .S.Scheduled}} · {{T "mr_programmato"}}{{end}}</td></tr>
{{if .S.Command}}<tr><th>{{T "mr_comando"}}</th><td class="code">{{.S.Command}}</td></tr>{{end}}
{{if .S.Error}}<tr><th>{{T "mr_errore"}}</th><td class="critical">{{.S.Error}}</td></tr>{{end}}
</table>

{{if .Cambi}}<h2>{{T "mr_cambiamenti"}}</h2>
<div class="sotto">{{T "mr_rispetto_a"}} {{.Precedente}}</div>
<table>{{range .Cambi}}<tr><td class="{{.Classe}}">{{.Segno}}</td><td>{{.Testo}}</td></tr>{{end}}</table>{{end}}

{{if eq .S.Kind "arp"}}<h2>{{T "mr_dispositivi"}} ({{len .S.Devices}})</h2>
<table><tr><th>IP</th><th>MAC</th><th>{{T "mr_produttore"}}</th><th>{{T "mr_nome"}}</th><th></th></tr>
{{range .S.Devices}}<tr><td>{{.IP}}</td><td>{{.MAC}}</td><td>{{.Vendor}}{{if .Random}} <span class="sotto">({{T "mr_mac_casuale"}})</span>{{end}}</td><td>{{.Name}}</td><td>{{if not .Known}}<span class="warning">{{T "mr_sconosciuto"}}</span>{{end}}</td></tr>{{end}}
</table>{{end}}

{{if eq .S.Kind "ports"}}<h2>{{T "mr_host"}} ({{len .S.Hosts}})</h2>
{{range .S.Hosts}}<h3>{{.Address}}{{if .Hostname}} · {{.Hostname}}{{end}}{{if .Name}} · {{.Name}}{{end}} <span class="sotto">{{.Status}}</span></h3>
<div class="sotto">{{if .MAC}}{{.MAC}} {{.Vendor}}{{end}}{{if .OS}} · {{.OS}}{{end}}</div>
{{range .Notes}}<div class="{{.Severity}}">▲ {{Nota .}}</div>{{end}}
{{if .Ports}}<table><tr><th>{{T "mr_porta"}}</th><th>{{T "mr_stato"}}</th><th>{{T "mr_servizio"}}</th><th>{{T "mr_versione"}}</th></tr>
{{range .Ports}}<tr><td>{{.Port}}/{{.Proto}}</td><td class="{{if eq .State "open"}}ok{{else}}info{{end}}">{{.State}}</td><td>{{.Service}}</td><td>{{.Product}} {{.Version}}
{{range .Notes}}<div class="{{.Severity}}">▲ {{Nota .}}</div>{{end}}
{{if .CVEs}}<table>{{range .CVEs}}<tr><td class="{{ClasseCVE .}}">{{.ID}}</td><td class="{{ClasseCVE .}}">{{if .Score}}{{printf "%.1f" .Score}}{{end}}</td><td>{{if .Fixed}}<span class="ok">{{T "mr_cve_corretto_breve"}} {{.Distro}}</span>{{else}}{{Breve .Summary}}{{end}}</td></tr>{{end}}</table>{{end}}
{{range $k, $v := .Scripts}}<pre>{{$k}}: {{$v}}</pre>{{end}}</td></tr>{{end}}
</table>{{else}}<div class="sotto">{{T "mr_nessuna_porta"}}</div>{{end}}{{end}}
{{if .S.CVEError}}<div class="critical">{{.S.CVEError}}</div>{{end}}{{end}}

{{if eq .S.Kind "local"}}<h2>{{T "mr_riepilogo"}}</h2>
<div>{{range .Conti}}<span class="chip {{.Classe}}">{{.Testo}}</span>{{end}}</div>
<h2>{{T "mr_risultati"}}</h2>
<table>{{range .Risultati}}<tr><td class="{{.Classe}}">{{.Gravita}}</td><td>{{.Testo}}</td></tr>{{end}}</table>
<h2>{{T "mr_socket"}} ({{len .S.Sockets}})</h2>
<table><tr><th>{{T "mr_porta"}}</th><th>{{T "mr_indirizzo"}}</th><th>{{T "mr_processo"}}</th><th>{{T "mr_esposizione"}}</th></tr>
{{range .S.Sockets}}<tr><td>{{.Port}}/{{.Proto}}</td><td>{{.Address}}</td><td>{{.Process}}</td><td class="{{if eq .Exposure "all"}}warning{{else}}info{{end}}">{{T (printf "mr_esp_%s" .Exposure)}}</td></tr>{{end}}
</table>
{{if .S.Packages}}<h2>{{T "mr_pacchetti"}} ({{len .S.Packages}})</h2>
<table><tr><th>{{T "mr_pacchetto"}}</th><th>{{T "mr_versione"}}</th><th>{{T "mr_programmi"}}</th><th>CVE</th></tr>
{{range .S.Packages}}<tr><td>{{.Name}}</td><td>{{.Version}}</td><td>{{range .Programs}}{{.}} {{end}}<div class="sotto">{{range .Sockets}}{{.}}<br>{{end}}</div></td>
<td>{{if .CVEs}}<table>{{range .CVEs}}<tr><td class="{{ClasseCVE .}}">{{.ID}}</td><td class="{{ClasseCVE .}}">{{if .Score}}{{printf "%.1f" .Score}}{{end}}</td><td>{{if .Fixed}}<span class="ok">{{T "mr_cve_corretto_breve"}} {{.Distro}}</span>{{else}}{{Breve .Summary}}{{end}}</td></tr>{{end}}</table>{{end}}</td></tr>{{end}}
</table>{{if .S.CVEError}}<div class="critical">{{.S.CVEError}}</div>{{end}}{{end}}
{{if .S.Suid}}<h2>{{T "mr_suid"}} ({{len .S.Suid}})</h2><pre>{{range .S.Suid}}{{.}}
{{end}}</pre>{{end}}{{end}}

<footer>Morrigan · Core:WM · {{.Generato}}</footer>
</main></body></html>`

type rigaReport struct{ Classe, Segno, Testo, Gravita string }

// ReportHTML: il report HTML nella lingua attiva.
func ReportHTML(s *Scan) ([]byte, error) {
	T := func(k string, a ...any) string { return i18n.T("ui."+k, a...) }
	tpl, err := template.New("r").Funcs(template.FuncMap{
		"T":    func(k string) string { return T(k) },
		"Nota": FindingText,
		"ClasseCVE": func(c CVE) string {
			switch {
			case c.Fixed:
				return "ok"
			case c.Severity == "critical":
				return "critical"
			case c.Severity == "high":
				return "warning"
			}
			return "info"
		},
		"Breve": func(t string) string {
			if r := []rune(t); len(r) > 220 {
				return string(r[:220]) + "…"
			}
			return t
		},
	}).Parse(modello)
	if err != nil {
		return nil, err
	}
	d := map[string]any{
		"S": s, "Lingua": i18n.Activate(), "Tipo": KindName(s.Kind),
		"Profilo":  T("mr_profilo_" + s.Profile),
		"Inizio":   s.Started.Format("2006-01-02 15:04:05"),
		"Durata":   s.Finished.Sub(s.Started).Round(time.Second).String(),
		"Generato": time.Now().Format("2006-01-02 15:04"),
	}
	if c := s.Changes; !c.Empty() {
		d["Precedente"] = c.Previous
		var r []rigaReport
		for _, x := range c.NewDevices {
			r = append(r, rigaReport{Classe: "critical", Segno: "+", Testo: T("mr_c_nuovo_disp", x.IP, x.MAC, x.Vendor)})
		}
		for _, x := range c.GoneDevices {
			r = append(r, rigaReport{Classe: "info", Segno: "−", Testo: T("mr_c_disp_sparito", x.IP, x.MAC)})
		}
		for _, x := range c.MovedIP {
			r = append(r, rigaReport{Classe: "warning", Segno: "~", Testo: T("mr_c_disp_ip", x.MAC, x.IP)})
		}
		for _, x := range c.NewHosts {
			r = append(r, rigaReport{Classe: "critical", Segno: "+", Testo: T("mr_c_nuovo_host", x)})
		}
		for _, x := range c.GoneHosts {
			r = append(r, rigaReport{Classe: "info", Segno: "−", Testo: T("mr_c_host_sparito", x)})
		}
		for _, x := range c.OpenedPorts {
			r = append(r, rigaReport{Classe: "critical", Segno: "+", Testo: T("mr_c_porta_aperta", x.Host, fmt.Sprintf("%d/%s", x.Port, x.Proto), x.Service)})
		}
		for _, x := range c.ClosedPorts {
			r = append(r, rigaReport{Classe: "ok", Segno: "−", Testo: T("mr_c_porta_chiusa", x.Host, fmt.Sprintf("%d/%s", x.Port, x.Proto), x.Service)})
		}
		for _, x := range c.NewFindings {
			r = append(r, rigaReport{Classe: x.Severity, Segno: "+", Testo: FindingText(x)})
		}
		for _, x := range c.Resolved {
			r = append(r, rigaReport{Classe: "ok", Segno: "✓", Testo: FindingText(x)})
		}
		for _, x := range c.NewNotes {
			r = append(r, rigaReport{Classe: x.Note.Severity, Segno: "+", Testo: x.Host + " · " + FindingText(x.Note)})
		}
		for _, x := range c.NewCVEs {
			cl := "info"
			if x.Severity == "critical" {
				cl = "critical"
			} else if x.Severity == "high" {
				cl = "warning"
			}
			dove, cosa := x.Host, fmt.Sprintf("%d/%s", x.Port, x.Proto)
			if x.Package != "" {
				dove, cosa = x.Package, x.Version
			}
			r = append(r, rigaReport{Classe: cl, Segno: "+", Testo: T("mr_notif_cve", x.ID, fmt.Sprintf("%.1f", x.Score), dove, cosa)})
		}
		d["Cambi"] = r
	}
	if s.Kind == KindLocal {
		conti := map[string]int{}
		var r []rigaReport
		for _, f := range s.Findings {
			conti[f.Severity]++
			r = append(r, rigaReport{Classe: f.Severity, Gravita: T("mr_grav_" + f.Severity), Testo: FindingText(f)})
		}
		var c []rigaReport
		for _, g := range []string{Critical, Warning, Info, OK} {
			c = append(c, rigaReport{Classe: g, Testo: fmt.Sprintf("%s: %d", T("mr_grav_"+g), conti[g])})
		}
		d["Risultati"], d["Conti"] = r, c
	}
	var b bytes.Buffer
	if err := tpl.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// ReportName: nome di file proposto per il report.
func ReportName(s *Scan, ext string) string {
	t := strings.NewReplacer("/", "_", " ", "_", ":", "_").Replace(s.Target)
	if len(t) > 40 {
		t = t[:40]
	}
	return "morrigan-" + s.Kind + "-" + t + "-" + s.Started.Format("20060102-1504") + "." + ext
}
