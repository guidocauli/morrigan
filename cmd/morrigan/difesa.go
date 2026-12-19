// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Riga di comando della difesa: linee di base, indicatori di compromissione,
// avvisi.
//
//	morrigan baseline [list] | set SCAN [--note N] | remove CHIAVE|SCAN | diff SCAN
//	morrigan ioc [list] | add VALORE… [--note N] | remove VALORE | import FILE
//	             | check VALORE… | update [--force] | feeds
//	             | feed enable|disable|remove NOME | feed add NOME URL [--every ORE]
//	morrigan alerts [show] | save FILE | test

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/blue"
	"github.com/guidocauli/morrigan/internal/i18n"
)

const usoDifesa = "baseline [list] | baseline set SCAN [--note N] | baseline remove KEY|SCAN | baseline diff SCAN | ioc [list] | ioc add VALUE… [--note N] | ioc remove VALUE | ioc import FILE | ioc check VALUE… | ioc update [--force] | ioc feeds | ioc feed enable|disable|remove NAME | ioc feed add NAME URL [--every HOURS] | alerts [show] | alerts save FILE | alerts test"

func usoD() error { return i18n.Errorf("usage: morrigan %s", usoDifesa) }

// --note N tra gli argomenti
func togliNota(args []string) ([]string, string) {
	var out []string
	nota := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--note" && i+1 < len(args) {
			nota = args[i+1]
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out, nota
}

func cmdBaseline(args []string) error {
	sub := "list"
	if len(args) > 1 {
		sub = args[1]
	}
	resto, nota := togliNota(args[min(2, len(args)):])
	switch sub {
	case "list", "ls":
		l := blue.Baselines()
		if jsonOut {
			if l == nil {
				l = []blue.Baseline{}
			}
			return printJSON(l)
		}
		if len(l) == 0 {
			fmt.Println(i18n.Msg("No baselines: 'morrigan baseline set SCAN' approves a scan from the history."))
		}
		for _, b := range l {
			fmt.Printf("%-8s %-32s %s  %s  %s\n", b.Kind, b.Target, b.Scan, b.Set.Local().Format("2006-01-02 15:04"), b.Note)
		}
		return nil
	case "set":
		if len(resto) == 0 {
			return usoD()
		}
		b, err := blue.SetBaseline(resto[0], nota)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(b)
		}
		fmt.Println(i18n.Sprintf("Baseline of %s %s: scan %s.", audit.KindName(b.Kind), b.Target, b.Scan))
		return nil
	case "remove", "delete":
		if len(resto) == 0 {
			return usoD()
		}
		return blue.RemoveBaseline(resto[0])
	case "diff":
		if len(resto) == 0 {
			return usoD()
		}
		b, l, err := blue.DriftOf(resto[0])
		if err != nil {
			return err
		}
		if jsonOut {
			if l == nil {
				l = []audit.Finding{}
			}
			return printJSON(map[string]any{"baseline": b, "deviations": l})
		}
		if len(l) == 0 {
			fmt.Println(i18n.Sprintf("No deviations from the baseline (scan %s).", b.Scan))
		}
		for _, f := range l {
			fmt.Printf("%-8s %s\n", f.Severity, audit.FindingText(f))
		}
		return nil
	}
	return usoD()
}

func cmdIOC(args []string) error {
	sub := "list"
	if len(args) > 1 {
		sub = args[1]
	}
	resto, nota := togliNota(args[min(2, len(args)):])
	switch sub {
	case "list", "ls":
		l := blue.Own()
		if jsonOut {
			if l == nil {
				l = []blue.Voce{}
			}
			return printJSON(map[string]any{"own": l, "feeds": blue.Feeds(), "state": blue.StatiFeed()})
		}
		for _, v := range l {
			if v.Nota != "" {
				fmt.Printf("%-40s # %s\n", v.Valore, v.Nota)
			} else {
				fmt.Println(v.Valore)
			}
		}
		fmt.Println()
		return mostraFeed()
	case "feeds":
		if jsonOut {
			return printJSON(map[string]any{"feeds": blue.Feeds(), "state": blue.StatiFeed()})
		}
		return mostraFeed()
	case "add":
		if len(resto) == 0 {
			return usoD()
		}
		n, err := blue.AddOwn(resto, nota)
		if err != nil {
			return err
		}
		fmt.Println(i18n.Sprintf("%d indicators in the list.", n))
		return nil
	case "remove", "delete":
		if len(resto) == 0 {
			return usoD()
		}
		return blue.RemoveOwn(resto[0])
	case "import":
		if len(resto) == 0 {
			return usoD()
		}
		n, err := blue.ImportOwn(resto[0])
		if err != nil {
			return err
		}
		fmt.Println(i18n.Sprintf("%d new indicators.", n))
		return nil
	case "check":
		if len(resto) == 0 {
			return usoD()
		}
		trovati := 0
		var out []map[string]string
		for _, v := range resto {
			h, ok := blue.Check(v)
			if ok {
				trovati++
				out = append(out, map[string]string{"value": h.Valore, "indicator": h.Indicatore, "source": h.Fonte, "note": h.Nota})
				if !jsonOut {
					fmt.Printf("%s  %s  %s %s\n", h.Valore, h.Indicatore, h.Fonte, h.Nota)
				}
			} else if !jsonOut {
				fmt.Println(i18n.Sprintf("%s: not in the indicators", v))
			}
		}
		if jsonOut {
			if out == nil {
				out = []map[string]string{}
			}
			return printJSON(out)
		}
		if trovati > 0 {
			os.Exit(2)
		}
		return nil
	case "update":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		forza := len(resto) > 0 && resto[0] == "--force"
		n, err := blue.UpdateFeeds(ctx, forza)
		fmt.Println(i18n.Sprintf("%d lists updated.", n))
		return err
	case "feed":
		if len(resto) < 2 {
			return usoD()
		}
		l := blue.Feeds()
		nome := resto[1]
		trova := func() int {
			for i, f := range l {
				if f.Name == nome {
					return i
				}
			}
			return -1
		}
		switch resto[0] {
		case "enable", "disable":
			i := trova()
			if i < 0 {
				return i18n.Errorf("no list %s", nome)
			}
			l[i].Enabled = resto[0] == "enable"
		case "remove":
			i := trova()
			if i < 0 {
				return i18n.Errorf("no list %s", nome)
			}
			l = append(l[:i], l[i+1:]...)
		case "add":
			if len(resto) < 3 {
				return usoD()
			}
			f := blue.Feed{Name: nome, URL: resto[2], Enabled: true, Note: nota}
			for j := 3; j+1 < len(resto); j++ {
				if resto[j] == "--every" {
					f.Every, _ = strconv.Atoi(resto[j+1])
				}
			}
			if i := trova(); i >= 0 {
				l[i] = f
			} else {
				l = append(l, f)
			}
		default:
			return usoD()
		}
		return blue.SaveFeeds(l)
	}
	return usoD()
}

func mostraFeed() error {
	stati := blue.StatiFeed()
	for _, f := range blue.Feeds() {
		acceso := " "
		if f.Enabled {
			acceso = "*"
		}
		s := stati[f.Name]
		info := "—"
		if !s.Updated.IsZero() {
			info = i18n.Sprintf("%d entries, %s", s.Count, s.Updated.Local().Format("2006-01-02 15:04"))
		}
		if s.Error != "" {
			info += " · " + s.Error
		}
		fmt.Printf("%s %-16s %s\n  %s\n", acceso, f.Name, info, f.URL)
	}
	return nil
}

func cmdAlerts(args []string) error {
	sub := "show"
	if len(args) > 1 {
		sub = args[1]
	}
	switch sub {
	case "show":
		a := blue.LoadAlerts()
		if a.Email.Password != "" {
			a.Email.Password = "********"
		}
		if err := printJSON(map[string]any{"alerts": a, "last": blue.AlertState()}); err != nil {
			return err
		}
		return nil
	case "save":
		if len(args) < 3 {
			return usoD()
		}
		b, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		var a blue.Alerts
		d := json.NewDecoder(strings.NewReader(string(b)))
		d.DisallowUnknownFields()
		if err := d.Decode(&a); err != nil {
			return err
		}
		if a.Email.Password == "********" {
			a.Email.Password = blue.LoadAlerts().Email.Password
		}
		return blue.SaveAlerts(a)
	case "test":
		if err := blue.TestAlert(context.Background()); err != nil {
			return err
		}
		fmt.Println(i18n.Msg("Test alert sent."))
		return nil
	}
	return usoD()
}
