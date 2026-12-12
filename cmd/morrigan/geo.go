// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// morrigan geo: posizione, rete e ASN di indirizzi (argomenti, stdin o uno
// scan). morrigan logs: i log della macchina con i filtri della finestra.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/logs"
	"github.com/guidocauli/morrigan/internal/osint"
)

const geoForm = "geo [IP…|-] [--scan ID] | logs [journal|file|system] [--unit U…] [--file PATH…] [--program P…] [--host H] " +
	"[--priority 0-7] [--since DURATION|DATE] [--grep TEXT…] [--exclude TEXT…] [--regex] [--case] [--boot] [--dir DIR] [--max N] [--follow]"

func cmdGeo(dir string, args []string) error {
	forma := func() error { return i18n.E("cli.form", i18n.Msg(geoForm)) }
	var ips []string
	scan := ""
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--scan" && i+1 < len(args):
			i++
			scan = args[i]
		case a == "-":
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
			if err != nil {
				return err
			}
			ips = append(ips, osint.IndirizziDaTesto(string(b))...)
		case strings.HasPrefix(a, "-"):
			return forma()
		default:
			ips = append(ips, osint.IndirizziDaTesto(a)...)
		}
	}
	var l []osint.GeoIP
	if scan != "" {
		s, err := audit.Load(scan)
		if err != nil {
			return err
		}
		l = osint.IndirizziDaScan(s)
	}
	for _, ip := range ips {
		l = append(l, osint.GeoIP{IP: ip, Count: 1})
	}
	if len(l) == 0 {
		return forma()
	}
	ctx, annulla := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer annulla()
	fonti, err := osint.Geolocalizza(ctx, dir, l, nil)
	if jsonOut {
		return printJSON(map[string]any{"sources": fonti, "addresses": l, "error": errore(err)})
	}
	for _, x := range l {
		luogo := strings.Trim(x.City+", "+x.Country, ", ")
		if x.Private {
			luogo = i18n.Sprintf("private")
		}
		as := ""
		if x.ASN > 0 {
			as = "AS" + strconv.Itoa(x.ASN) + " " + x.Holder
		}
		pos := ""
		if x.Lat != 0 || x.Lon != 0 {
			pos = fmt.Sprintf("%.4f,%.4f", x.Lat, x.Lon)
		}
		fmt.Printf("%-39s %-28s %-19s %-18s %s\n", x.IP, luogo, pos, x.Prefix, as)
	}
	fmt.Fprintln(os.Stderr, i18n.Sprintf("sources: %s", fonti))
	return err
}

func errore(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// durata o data per --since: 30m, 2h, 3d, 2026-12-01, 2026-12-01T10:00
func parseDa(s string) (time.Time, error) {
	if strings.HasSuffix(s, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil {
			return time.Now().AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d), nil
	}
	for _, f := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(f, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, i18n.Errorf("invalid time: %s", s)
}

func cmdLogs(args []string) error {
	forma := func() error { return i18n.E("cli.form", i18n.Msg(geoForm)) }
	f := logs.Filtro{Origine: logs.OrigineDefault(), Priorita: -1, Max: 1000}
	segui := false
	for i := 1; i < len(args); i++ {
		valore := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a := args[i]; a {
		case logs.Journal, logs.File, logs.Sistema:
			f.Origine = a
		case "--unit", "-u":
			f.Servizi = append(f.Servizi, valore())
		case "--file":
			f.File = append(f.File, valore())
			f.Origine = logs.File
		case "--program", "-t":
			f.Programmi = append(f.Programmi, valore())
		case "--host":
			f.Host = valore()
		case "--priority", "-p":
			v := valore()
			n, err := strconv.Atoi(v)
			if err != nil {
				n = -1
				for k, x := range logs.NomiPriorita {
					if x == v {
						n = k
					}
				}
				if n < 0 {
					return i18n.Errorf("invalid priority: %s", v)
				}
			}
			f.Priorita = n
		case "--since":
			t, err := parseDa(valore())
			if err != nil {
				return err
			}
			f.Da = t
		case "--grep", "-g":
			f.Testo = append(f.Testo, valore())
		case "--exclude":
			f.Escludi = append(f.Escludi, valore())
		case "--regex":
			f.Regex = true
		case "--case":
			f.Maiusc = true
		case "--boot", "-b":
			f.Boot = true
		case "--dir", "-D":
			f.Cartella = valore()
		case "--max", "-n":
			n, err := strconv.Atoi(valore())
			if err != nil || n <= 0 {
				return forma()
			}
			f.Max = n
		case "--follow", "-f":
			segui = true
		default:
			return forma()
		}
	}
	ctx, annulla := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer annulla()
	stampa := func(e logs.Voce) {
		if jsonOut {
			_ = printJSONRiga(e)
			return
		}
		ora := ""
		if !e.Time.IsZero() {
			ora = e.Time.Local().Format("2006-01-02 15:04:05")
		}
		chi := e.Program
		if e.Unit != "" && f.Origine != logs.File {
			chi = e.Unit
		}
		p := ""
		if e.Priority >= 0 {
			p = logs.NomiPriorita[e.Priority]
		}
		fmt.Printf("%s %s %s %-7s %s\n", ora, e.Host, chi, p, e.Message)
	}
	if segui {
		return logs.Segui(ctx, f, stampa)
	}
	l, err := logs.Leggi(ctx, f)
	for _, e := range l {
		stampa(e)
	}
	var avv *logs.Avviso
	if errors.As(err, &avv) {
		fmt.Fprintln(os.Stderr, avv.Testo)
		return nil
	}
	return err
}
