// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// I comandi di Morrigan: ARP, port scan, audit locale, CVE, storico,
// report, dispositivi noti, scan programmati.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/osint"
	"github.com/guidocauli/morrigan/internal/paths"
)

const auditForm = "networks|tools | deps [--all] | " + usoIncarichi + " | " + usoRilievi + " | " + usoDifesa + " | arp [NETWORK] [--no-identify] [--deep] | scan TARGET... [--profile discovery|quick|full|footprint|vuln] [--ports P] [--no-cve] | local | [--priv] [--follow] | cve ID [--refresh] [--follow] | cve-key [KEY|--remove] | history | show ID | delete ID | report ID [--html|--json-report] [-o FILE] | list ID [--format txt|md|csv|tsv|json|html|remmina|monarch|rexdesk] [-o FILE|DIR] | known [MAC NAME|--remove MAC] | schedules | schedule-add KIND TARGET --every MIN [--profile P] [--ports P] [--no-notify] | schedule-set ID enabled|notify true|false | schedule-del ID | run-scheduled [ID] | timer [status|install|remove]"

func cmdAudit(dir string, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help":
			fmt.Println(i18n.Sprintf("Morrigan %s — Guido Cauli <guido.cauli@gmail.com>", version))
			fmt.Println(i18n.T("cli.form", auditForm))
			fmt.Println(i18n.T("cli.form", osintForm))
			fmt.Println(i18n.T("cli.form", geoForm))
			return nil
		}
	}
	if len(args) == 0 {
		return i18n.E("cli.form", i18n.Msg(auditForm))
	}
	// opzioni comuni
	var resto []string
	priv, follow, formato, uscita, profilo, porte, ogni, notifica, rimuovi := false, false, "html", "", "", "", 0, true, false
	noCVE, rifai, noIdent, profondo, formatoEsp := false, false, false, false, ""
	for i := 1; i < len(args); i++ {
		a := args[i]
		valore := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a {
		case "--priv", "--privileged":
			priv = true
		case "--follow", "-f":
			follow = true
		case "--html":
			formato = "html"
		case "--json-report":
			formato = "json"
		case "-o", "--output":
			uscita = valore()
		case "--profile":
			profilo = valore()
		case "--ports":
			porte = valore()
		case "--every":
			ogni, _ = strconv.Atoi(valore())
		case "--no-notify":
			notifica = false
		case "--remove":
			rimuovi = true
		case "--no-cve":
			noCVE = true
		case "--refresh":
			rifai = true
		case "--no-identify":
			noIdent = true
		case "--deep":
			profondo = true
		case "--format":
			formatoEsp = valore()
		default:
			resto = append(resto, a)
		}
	}
	switch args[0] {
	case "networks":
		return printJSON(audit.Networks())
	case "tools":
		t := audit.Strumenti()
		t["nvd_key"] = audit.NVDKey(dir) != ""
		return printJSON(t)
	case "arp", "scan", "local":
		kind := map[string]string{"arp": audit.KindARP, "scan": audit.KindPorts, "local": audit.KindLocal}[args[0]]
		if kind == audit.KindPorts && len(resto) == 0 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		return auditRun(audit.Options{Kind: kind, Target: strings.Join(resto, " "), Profile: profilo, Ports: porte, Privileged: priv, NoCVE: noCVE,
			NoIdentify: noIdent, DeepIdentify: profondo, Dir: dir}, follow)
	case "cve":
		if len(resto) != 1 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		return auditCVE(dir, resto[0], rifai, follow)
	case "cve-key":
		if rimuovi {
			return audit.SetNVDKey(dir, "")
		}
		if len(resto) == 0 {
			return printJSON(map[string]bool{"set": audit.NVDKey(dir) != ""})
		}
		return audit.SetNVDKey(dir, resto[0])
	case "history":
		h, err := audit.History()
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(h)
		}
		for _, s := range h {
			fmt.Printf("%s  %-6s %-24s %s\n", s.ID, s.Kind, s.Target, auditSintesi(s))
		}
		return nil
	case "show":
		if len(resto) != 1 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		s, err := audit.Load(resto[0])
		if err != nil {
			return err
		}
		return printJSON(s)
	case "delete":
		if len(resto) == 0 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		for _, id := range resto {
			if err := audit.Delete(id); err != nil {
				return err
			}
		}
		return nil
	case "report":
		if len(resto) != 1 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		s, err := audit.Load(resto[0])
		if err != nil {
			return err
		}
		var b []byte
		if formato == "json" {
			b, err = audit.ReportJSON(s)
		} else {
			b, err = audit.ReportHTML(s)
		}
		if err != nil {
			return err
		}
		if uscita == "-" {
			_, err = os.Stdout.Write(b)
			return err
		}
		if uscita == "" {
			uscita = filepath.Join(cartellaReport(), audit.ReportName(s, formato))
		}
		if err := os.MkdirAll(filepath.Dir(uscita), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(uscita, b, 0o644); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(map[string]string{"path": uscita})
		}
		fmt.Println(uscita)
		return nil
	case "list":
		// l'elenco di uno scan (dispositivi o host): il formato da --format o
		// dall'estensione di -o (senza: testo, sullo standard output)
		if len(resto) != 1 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		s, err := audit.Load(resto[0])
		if err != nil {
			return err
		}
		f := formatoEsp
		if f == "" && uscita != "" && uscita != "-" {
			f = audit.FormatoDa(uscita)
		}
		if f == "" {
			f = "txt"
		}
		// Remmina in una cartella: i profili uno per file (in quella di
		// Remmina compaiono subito)
		if strings.EqualFold(f, "remmina") && uscita != "" && uscita != "-" {
			if st, err := os.Stat(uscita); err == nil && st.IsDir() {
				n, err := audit.ScriviRemmina(s, uscita)
				if err != nil {
					return err
				}
				fmt.Println(i18n.T("ui.mr_esp_remmina_scritti", n, uscita))
				return nil
			}
		}
		b, err := audit.Esporta(s, strings.ToLower(f))
		if err != nil {
			return err
		}
		if uscita == "" || uscita == "-" {
			_, err = os.Stdout.Write(b)
			return err
		}
		return os.WriteFile(uscita, b, 0o600)
	case "known":
		if len(resto) == 0 {
			return printJSON(audit.Known(dir))
		}
		nome := ""
		if len(resto) > 1 {
			nome = strings.Join(resto[1:], " ")
		}
		return audit.SetKnown(dir, resto[0], nome, rimuovi)
	case "schedules":
		return printJSON(audit.Schedules(dir))
	case "schedule-add":
		if len(resto) < 1 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		kind := map[string]string{"arp": audit.KindARP, "scan": audit.KindPorts, "ports": audit.KindPorts, "local": audit.KindLocal}[resto[0]]
		s, err := audit.SetSchedule(dir, audit.Schedule{Kind: kind, Target: strings.Join(resto[1:], " "), Profile: profilo, Ports: porte,
			Every: ogni, Enabled: true, Notify: notifica})
		if err != nil {
			return err
		}
		return printJSON(s)
	case "schedule-set":
		if len(resto) != 3 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		for _, s := range audit.Schedules(dir) {
			if s.ID != resto[0] {
				continue
			}
			v := resto[2] == "true"
			switch resto[1] {
			case "enabled":
				s.Enabled = v
			case "notify":
				s.Notify = v
			default:
				return i18n.E("cli.form", i18n.Msg(auditForm))
			}
			_, err := audit.SetSchedule(dir, s)
			return err
		}
		return i18n.Errorf("scheduled scan %s not found", resto[0])
	case "schedule-del":
		if len(resto) != 1 {
			return i18n.E("cli.form", i18n.Msg(auditForm))
		}
		return audit.DeleteSchedule(dir, resto[0])
	case "run-scheduled":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		id := ""
		if len(resto) > 0 {
			id = resto[0]
		}
		// le liste degli indicatori scadute, prima degli scan
		_, _ = blue.UpdateFeeds(ctx, false)
		n, err := audit.RunScheduled(ctx, dir, id)
		if err != nil {
			return err
		}
		// le recipe con una cadenza (solo nel giro completo)
		if id == "" {
			k, err := osint.RunScheduledRecipes(ctx, dir)
			n += k
			if err != nil {
				return err
			}
		}
		if jsonOut {
			return printJSON(map[string]int{"run": n})
		}
		return nil
	}
	return i18n.E("cli.form", i18n.Msg(auditForm))
}

// auditCVE rifà la ricerca dei CVE di uno scan salvato; con --follow
// scrive gli eventi come auditRun.
func auditCVE(dir, id string, rifai, follow bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	enc := json.NewEncoder(os.Stdout)
	o := audit.CVEOptions{Dir: dir, Refresh: rifai}
	if follow {
		o.Progress = func(p float64, task string) {
			_ = enc.Encode(map[string]any{"event": "progress", "percent": p, "task": task})
		}
		_ = enc.Encode(map[string]any{"event": "start", "kind": audit.KindPorts})
	}
	s, err := audit.RefreshCVE(ctx, id, o)
	if follow {
		if err != nil {
			_ = enc.Encode(map[string]any{"event": "error", "error": err.Error()})
			return nil
		}
		return enc.Encode(map[string]any{"event": "done", "scan": s})
	}
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(s)
	}
	riga := func(dove string, c audit.CVE) {
		stato := ""
		if c.Fixed {
			stato = " (" + i18n.Msg("fixed in") + " " + c.Distro + ")"
		}
		fmt.Printf("%s  %-16s %4.1f %-8s%s\n", dove, c.ID, c.Score, c.Severity, stato)
	}
	for _, h := range s.Hosts {
		for _, p := range h.Ports {
			for _, c := range p.CVEs {
				riga(fmt.Sprintf("%s %d/%s", h.Address, p.Port, p.Proto), c)
			}
		}
	}
	for _, p := range s.Packages {
		for _, c := range p.CVEs {
			riga(p.Name+" "+p.Version, c)
		}
	}
	if s.CVEError != "" {
		return errors.New(s.CVEError)
	}
	return nil
}

// auditRun esegue uno scan; con --follow scrive eventi JSON (una riga per
// evento: progress, done, error), altrimenti il risultato alla fine.
func auditRun(o audit.Options, follow bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	enc := json.NewEncoder(os.Stdout)
	if follow {
		o.Progress = func(p float64, task string) {
			_ = enc.Encode(map[string]any{"event": "progress", "percent": p, "task": task})
		}
		_ = enc.Encode(map[string]any{"event": "start", "kind": o.Kind})
	}
	s, err := audit.Run(ctx, o)
	if follow {
		if err != nil {
			e := map[string]any{"event": "error", "error": err.Error()}
			if s != nil {
				e["id"] = s.ID
			}
			_ = enc.Encode(e)
			return nil
		}
		return enc.Encode(map[string]any{"event": "done", "scan": s})
	}
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(s)
	}
	fmt.Printf("%s  %s\n", s.ID, auditSintesi(s.Summarize()))
	return nil
}

func auditSintesi(s audit.Summary) string {
	if s.Error != "" {
		return i18n.Msg("error") + ": " + s.Error
	}
	switch s.Kind {
	case audit.KindARP:
		return i18n.Sprintf("%d devices, %d changes", s.Devices, s.Changes)
	case audit.KindPorts:
		return i18n.Sprintf("%d hosts up, %d open ports, %d changes", s.Hosts, s.OpenPorts, s.Changes)
	case audit.KindExternal:
		return i18n.Sprintf("%d names, %d critical, %d warnings, %d changes", s.Names, s.Critical, s.Warning, s.Changes)
	case audit.KindAccess:
		return i18n.Sprintf("%d events, %d critical, %d warnings, %d changes", s.Events, s.Critical, s.Warning, s.Changes)
	}
	return i18n.Sprintf("%d critical, %d warnings, %d changes", s.Critical, s.Warning, s.Changes)
}

// i report vanno in Documenti/Morrigan (xdg-user-dir), altrimenti nella home
func cartellaReport() string { return paths.ReportDir() }
