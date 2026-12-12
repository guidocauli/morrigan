// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// I comandi OSINT: scan della superficie esterna e degli accessi,
// perimetri, recipe, chiavi delle fonti, stato dei moduli, pacchetti
// .morrigan, schemi JSON e API locale.

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/BurntSushi/toml"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/osint"
)

const osintForm = "external PERIMETER [--modules M,…] [--active] [--follow] | access [SOURCE] [--days N] [--follow] | access-config show|save FILE | " +
	"perimeter list|show NAME|save FILE|add NAME --domain D… [--network N…] [--asn N…]|delete NAME | " +
	"recipe list|show NAME|save FILE|delete NAME|run NAME [--perimeter P] [--follow] | modules [PERIMETER] | " +
	"keys | key set SOURCE KEY | key remove SOURCE | export FILE [--perimeter P…] [--recipe R…] | import FILE [--yes] | " +
	"schemas DIR | serve [--socket PATH] [--tcp ADDR --cert FILE --key FILE] [--web]"

var comandiOSINT = map[string]bool{"external": true, "access": true, "perimeter": true, "recipe": true, "modules": true,
	"keys": true, "key": true, "access-config": true, "export": true, "import": true, "schemas": true, "serve": true}

func cmdOSINT(dir string, args []string) error {
	var resto, moduli, domini, reti, perimetri, recipe []string
	var asn []int
	follow, attivi, si, web := false, false, false, false
	giorni := 0
	per, socket, tcp, cert, chiave := "", "", "", "", ""
	for i := 1; i < len(args); i++ {
		valore := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a := args[i]; a {
		case "--follow", "-f":
			follow = true
		case "--active":
			attivi = true
		case "--yes", "-y":
			si = true
		case "--web":
			web = true
		case "--modules", "--sources":
			moduli = append(moduli, strings.Split(valore(), ",")...)
		case "--domain":
			domini = append(domini, valore())
		case "--network":
			reti = append(reti, valore())
		case "--asn":
			n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(valore()), "AS"))
			if err != nil {
				return i18n.Errorf("invalid ASN: %s", args[i])
			}
			asn = append(asn, n)
		case "--days":
			giorni, _ = strconv.Atoi(valore())
		case "--perimeter":
			v := valore()
			per = v
			perimetri = append(perimetri, v)
		case "--recipe":
			recipe = append(recipe, valore())
		case "--socket":
			socket = valore()
		case "--tcp":
			tcp = valore()
		case "--cert":
			cert = valore()
		case "--key":
			chiave = valore()
		default:
			resto = append(resto, a)
		}
	}
	forma := func() error { return i18n.E("cli.form", i18n.Msg(osintForm)) }
	switch args[0] {
	case "external":
		if len(resto) != 1 {
			return forma()
		}
		return auditRun(audit.Options{Kind: audit.KindExternal, Target: resto[0], Modules: pulisciLista(moduli), Active: attivi, Dir: dir}, follow)
	case "access":
		o := audit.Options{Kind: audit.KindAccess, Dir: dir}
		if len(resto) > 1 {
			return forma()
		}
		if len(resto) == 1 {
			o.Target = resto[0]
		}
		if giorni > 0 {
			o.Since = time.Now().AddDate(0, 0, -giorni)
		}
		return auditRun(o, follow)
	case "access-config":
		switch {
		case len(resto) == 1 && resto[0] == "show":
			c, err := osint.LoadAccessConfig(dir)
			if err != nil {
				return err
			}
			if len(c.Sources) == 0 {
				c.Sources = osint.FontiDefault()
			}
			if db := osint.TrovaGeoDB(c); db != "" && c.GeoDB == "" {
				c.GeoDB = db
			}
			return printJSON(c)
		case len(resto) == 2 && resto[0] == "save":
			b, err := os.ReadFile(resto[1])
			if err != nil {
				return err
			}
			var c osint.ConfigAccessi
			if err := json.Unmarshal(b, &c); err != nil {
				if _, err2 := toml.Decode(string(b), &c); err2 != nil {
					return err
				}
			}
			return osint.SaveAccessConfig(dir, &c)
		}
		return forma()
	case "modules":
		var p *osint.Perimeter
		if len(resto) > 0 {
			var err error
			if p, err = osint.LoadPerimeter(dir, resto[0]); err != nil {
				return err
			}
		}
		st := osint.StatoModuli(dir, p)
		if jsonOut {
			return printJSON(st)
		}
		for _, m := range st {
			tipo := i18n.T("ui.mr_mod_passivo")
			if m.Active {
				tipo = i18n.T("ui.mr_mod_attivo")
			}
			stato := "ok"
			if !m.Ready {
				stato = i18n.T("ui.mr_mod_"+m.Reason, m.Arg)
			}
			fmt.Printf("%-12s %-20s %-8s %s\n", m.ID, i18n.T("ui.mr_mod_"+m.ID), tipo, stato)
		}
		return nil
	case "perimeter":
		return cmdPerimetro(dir, resto, domini, reti, asn)
	case "recipe":
		if len(resto) == 0 {
			return forma()
		}
		switch resto[0] {
		case "list":
			l := osint.Recipes(dir)
			if jsonOut {
				return printJSON(map[string]any{"recipes": l, "state": osint.StatiRecipe()})
			}
			for _, r := range l {
				fmt.Printf("%-20s %-9s %-16s %s\n", r.Name, r.Kind, r.Perimeter, strings.Join(r.Modules, ","))
			}
			return nil
		case "show":
			if len(resto) != 2 {
				return forma()
			}
			r, err := osint.LoadRecipe(dir, resto[1])
			if err != nil {
				return err
			}
			return printJSON(r)
		case "save":
			if len(resto) != 2 {
				return forma()
			}
			b, err := os.ReadFile(resto[1])
			if err != nil {
				return err
			}
			r, err := osint.ParseRecipe(b, strings.TrimSuffix(baseNome(resto[1]), ".toml"))
			if err != nil {
				return err
			}
			return osint.SaveRecipe(dir, r)
		case "delete":
			if len(resto) != 2 {
				return forma()
			}
			return osint.DeleteRecipe(dir, resto[1])
		case "run":
			if len(resto) != 2 {
				return forma()
			}
			return recipeRun(dir, resto[1], per, follow)
		}
		return forma()
	case "keys":
		return printJSON(osint.Keys(dir))
	case "key":
		switch {
		case len(resto) == 3 && resto[0] == "set":
			return osint.SetKey(dir, resto[1], resto[2])
		case len(resto) == 2 && resto[0] == "remove":
			return osint.SetKey(dir, resto[1], "")
		}
		return forma()
	case "export":
		if len(resto) != 1 {
			return forma()
		}
		n, err := osint.Esporta(dir, resto[0], perimetri, recipe)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(map[string]any{"path": resto[0], "items": n})
		}
		i18n.Printf("%d items exported to %s\n", n, resto[0])
		return nil
	case "import":
		if len(resto) != 1 {
			return forma()
		}
		piano, err := osint.PianoImport(dir, resto[0])
		if err != nil {
			return err
		}
		if jsonOut && !si {
			return printJSON(piano)
		}
		for _, v := range piano.Voci {
			azione := i18n.Msg("new")
			if v.Replace {
				azione = i18n.Msg("replaces")
			}
			fmt.Printf("%-10s %-24s %s\n", v.Kind, v.Name, azione)
		}
		if !si {
			i18n.Println("Run again with --yes to import.")
			return nil
		}
		return osint.Importa(dir, piano)
	case "schemas":
		if len(resto) != 1 {
			return forma()
		}
		return osint.ScriviSchemi(resto[0])
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return osint.Servi(ctx, osint.OpzioniServer{Dir: dir, Socket: socket, TCP: tcp, Cert: cert, Key: chiave, Web: web})
	}
	return forma()
}

func cmdPerimetro(dir string, resto, domini, reti []string, asn []int) error {
	forma := func() error { return i18n.E("cli.form", i18n.Msg(osintForm)) }
	if len(resto) == 0 {
		return forma()
	}
	switch resto[0] {
	case "list":
		l := osint.Perimeters(dir)
		if jsonOut {
			return printJSON(l)
		}
		for _, p := range l {
			fmt.Printf("%-20s %s\n", p.Name, strings.Join(append(append(p.Domains, p.Networks...), asnTesto(p.ASNs)...), " "))
		}
		return nil
	case "show":
		if len(resto) != 2 {
			return forma()
		}
		p, err := osint.LoadPerimeter(dir, resto[1])
		if err != nil {
			return err
		}
		return printJSON(p)
	case "save":
		if len(resto) != 2 {
			return forma()
		}
		b, err := os.ReadFile(resto[1])
		if err != nil {
			return err
		}
		p, err := osint.ParsePerimeter(b, strings.TrimSuffix(baseNome(resto[1]), ".toml"))
		if err != nil {
			return err
		}
		return osint.SavePerimeter(dir, p)
	case "add":
		if len(resto) != 2 {
			return forma()
		}
		p := &osint.Perimeter{Name: resto[1], Domains: domini, Networks: reti, ASNs: asn}
		if old, err := osint.LoadPerimeter(dir, resto[1]); err == nil {
			p = old
			p.Domains = append(p.Domains, domini...)
			p.Networks = append(p.Networks, reti...)
			p.ASNs = append(p.ASNs, asn...)
		}
		return osint.SavePerimeter(dir, p)
	case "delete":
		if len(resto) != 2 {
			return forma()
		}
		return osint.DeletePerimeter(dir, resto[1])
	}
	return forma()
}

func recipeRun(dir, nome, per string, follow bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := osint.OpzioniRecipe{Perimeter: per}
	if follow {
		o.Progress = func(p float64, task string) {
			_ = printJSONRiga(map[string]any{"event": "progress", "percent": p, "task": task})
		}
	}
	s, err := osint.RunRecipe(ctx, dir, nome, o)
	if follow {
		if err != nil {
			return printJSONRiga(map[string]any{"event": "error", "error": err.Error()})
		}
		return printJSONRiga(map[string]any{"event": "done", "scan": s})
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

func pulisciLista(l []string) []string {
	var out []string
	for _, x := range l {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func asnTesto(l []int) []string {
	var out []string
	for _, a := range l {
		out = append(out, "AS"+strconv.Itoa(a))
	}
	sort.Strings(out)
	return out
}

func baseNome(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
