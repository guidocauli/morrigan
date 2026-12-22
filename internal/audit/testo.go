// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Lo scan delle porte in testo semplice, nella lingua attiva: tutto lo scan,
// un host o una porta (con i suoi rilievi, i CVE e l'uscita degli script
// NSE). È quello che l'interfaccia copia negli appunti.

package audit

import (
	"fmt"
	"sort"
	"strings"

	"github.com/guidocauli/morrigan/internal/i18n"
)

var gravitaSegno = map[string]string{"critical": "!!", "warning": "! ", "info": "· ", "ok": "✓ "}

// FindingLine: un rilievo su una riga, con la gravità davanti.
func FindingLine(f Finding) string {
	s := gravitaSegno[f.Severity]
	if s == "" {
		s = "· "
	}
	return s + " " + FindingText(f)
}

// scriptsText: l'uscita degli script NSE, rientrata.
func scriptsText(m map[string]string, rientro string) string {
	if len(m) == 0 {
		return ""
	}
	nomi := make([]string, 0, len(m))
	for k := range m {
		nomi = append(nomi, k)
	}
	sort.Strings(nomi)
	var b strings.Builder
	for _, k := range nomi {
		b.WriteString(rientro + k + ":\n")
		for _, l := range strings.Split(strings.TrimSpace(m[k]), "\n") {
			b.WriteString(rientro + "  " + strings.TrimRight(l, " \t\r") + "\n")
		}
	}
	return b.String()
}

// PortHeader: la riga di una porta (porta, stato, servizio, versione).
func PortHeader(p Port) string {
	serv := p.Service
	if p.Tunnel != "" {
		serv = p.Tunnel + "/" + serv
	}
	t := fmt.Sprintf("%-11s %-9s %-14s %s", fmt.Sprintf("%d/%s", p.Port, p.Proto), p.State, serv, strings.TrimSpace(p.Product+" "+p.Version))
	return strings.TrimRight(t, " ")
}

// portBody: rilievi, CVE e script di una porta, rientrati.
func portBody(p Port, rientro string) string {
	var b strings.Builder
	for _, n := range p.Notes {
		b.WriteString(rientro + FindingLine(n) + "\n")
	}
	if len(p.CPE) > 0 {
		b.WriteString(rientro + "CPE: " + strings.Join(p.CPE, " ") + "\n")
	}
	cves := append([]CVE(nil), p.CVEs...)
	sort.SliceStable(cves, func(i, j int) bool { return cves[i].Score > cves[j].Score })
	for _, c := range cves {
		riga := rientro + c.ID
		if c.Score > 0 {
			riga += fmt.Sprintf(" %.1f", c.Score)
		}
		if c.Severity != "" {
			riga += " " + c.Severity
		}
		if c.Fixed {
			riga += " — " + strings.TrimSpace(i18n.T("ui.mr_cve_corretto_breve")+" "+c.Distro)
		} else if c.Summary != "" {
			riga += " — " + strings.Join(strings.Fields(c.Summary), " ")
		}
		b.WriteString(riga + "\n")
	}
	b.WriteString(scriptsText(p.Scripts, rientro))
	return b.String()
}

// PortText: una porta con tutto quello che si sa (per copiarla).
func PortText(h Host, p Port) string {
	return strings.TrimRight(h.Address+"  "+PortHeader(p)+"\n"+portBody(p, "  "), "\n")
}

// HostText: un host con le sue porte.
func HostText(h Host) string {
	var b strings.Builder
	tit := h.Address
	if h.Hostname != "" {
		tit += "  " + h.Hostname
	}
	if h.Name != "" {
		tit += "  « " + h.Name + " »"
	}
	if h.Status != "" {
		tit += "  (" + h.Status + ")"
	}
	b.WriteString(tit + "\n")
	var det []string
	if h.MAC != "" {
		det = append(det, strings.TrimSpace(h.MAC+" "+h.Vendor))
	}
	if t := NomeTipo(h.Type); t != "" {
		det = append(det, t)
	}
	if h.OS != "" {
		det = append(det, h.OS)
	}
	if len(det) > 0 {
		b.WriteString("  " + strings.Join(det, " · ") + "\n")
	}
	for _, n := range h.Notes {
		b.WriteString("  " + FindingLine(n) + "\n")
	}
	b.WriteString(scriptsText(h.Scripts, "  "))
	if len(h.Ports) == 0 {
		b.WriteString("  " + i18n.T("ui.mr_nessuna_porta") + "\n")
	}
	for _, p := range h.Ports {
		b.WriteString("  " + PortHeader(p) + "\n")
		b.WriteString(portBody(p, "      "))
	}
	return strings.TrimRight(b.String(), "\n")
}

// ReportText: tutto lo scan delle porte (intestazione e host).
func ReportText(s *Scan) string {
	var b strings.Builder
	b.WriteString("Morrigan · " + KindName(s.Kind) + " · " + s.Target + "\n")
	meta := []string{s.Started.Format("2006-01-02 15:04")}
	if s.Profile != "" {
		meta = append(meta, i18n.T("ui.mr_profilo_"+s.Profile))
	}
	if s.Ports != "" {
		meta = append(meta, i18n.T("ui.mr_porte")+" "+s.Ports)
	}
	if s.Machine != "" {
		meta = append(meta, s.Machine)
	}
	b.WriteString(strings.Join(meta, " · ") + "\n")
	if s.Command != "" {
		b.WriteString("$ " + s.Command + "\n")
	}
	if s.Error != "" {
		b.WriteString("!! " + s.Error + "\n")
	}
	if s.CVEError != "" {
		b.WriteString("!! " + s.CVEError + "\n")
	}
	for _, h := range s.Hosts {
		b.WriteString("\n" + HostText(h) + "\n")
	}
	return b.String()
}
