// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Esecuzione di uno scan: bersaglio, strumento, nomi dall'inventario e dai
// dispositivi noti, salvataggio nello storico con il confronto.

package audit

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/inventory"
)

// Options descrive uno scan.
type Options struct {
	Kind       string
	Target     string // arp: interfaccia o rete; ports: bersagli; local: ignorato
	Profile    string
	Ports      string
	Privileged bool
	Scheduled  bool
	NoCVE      bool   // niente ricerca dei CVE (profili footprint e vuln)
	Dir        string // cartella della configurazione di Morrigan
	Progress   func(percent float64, task string)
	// OSINT: moduli scelti (vuoto: quelli del perimetro o della recipe),
	// recipe che ha lanciato lo scan, conferma dei moduli attivi
	Modules []string
	Recipe  string
	Active  bool
	// Accessi: da quando leggere i log (zero: gli ultimi 7 giorni)
	Since time.Time
	// Rete: niente identificazione dei dispositivi (mDNS, UPnP, NetBIOS,
	// DNS); DeepIdentify: anche nmap -O (privilegi)
	NoIdentify   bool
	DeepIdentify bool
}

// Incarico: il controllo e la registrazione degli scan fatti dentro un
// incarico (li installa il package engage). ControllaIncarico riceve il tipo
// e i bersagli veri (nil per gli scan che non toccano la rete altrui) e dà
// l'incarico attivo, o l'errore che ferma lo scan; RegistraIncarico riceve
// lo scan salvato.
var (
	ControllaIncarico func(s *Scan, o Options, targets []string) (string, error)
	RegistraIncarico  func(s *Scan) error
)

// Analizzatori: le analisi che aggiungono rilievi a uno scan riuscito prima
// che si salvi (linea di base, indicatori di compromissione: package blue).
// DopoScan: chi riceve lo scan salvato (avvisi), dopo l'incarico.
var (
	Analizzatori []func(s *Scan)
	DopoScan     []func(s *Scan) error
)

func analizza(s *Scan) {
	if s.Error != "" {
		return
	}
	for _, f := range Analizzatori {
		f(s)
	}
}

func dopoScan(s *Scan) error {
	var primo error
	if e := registraIncarico(s); e != nil {
		primo = e
	}
	for _, f := range DopoScan {
		if e := f(s); e != nil && primo == nil {
			primo = e
		}
	}
	return primo
}

func controllaIncarico(s *Scan, o Options, targets []string) (string, error) {
	if ControllaIncarico == nil {
		return "", nil
	}
	return ControllaIncarico(s, o, targets)
}

func registraIncarico(s *Scan) error {
	if RegistraIncarico == nil || s.Engagement == "" {
		return nil
	}
	return RegistraIncarico(s)
}

// Run esegue lo scan e lo salva nello storico (anche se fallisce, tranne
// quando è annullato o l'autorizzazione è negata).
func Run(ctx context.Context, o Options) (*Scan, error) {
	machine, _ := os.Hostname()
	s := &Scan{Kind: o.Kind, Target: strings.TrimSpace(o.Target), Profile: o.Profile, Ports: o.Ports,
		Privileged: o.Privileged, Scheduled: o.Scheduled, Machine: machine, Started: time.Now()}
	inv, _ := inventory.Load(o.Dir)
	var err error
	switch o.Kind {
	case KindARP:
		if s.Target == "" {
			// la prima rete della macchina
			if n := Networks(); len(n) > 0 {
				s.Target = n[0].CIDR
			}
		}
		s.Profile, s.Ports = "", ""
		if s.Engagement, err = controllaIncarico(s, o, []string{s.Target}); err != nil {
			return nil, err
		}
		s.Devices, err = scanARP(ctx, s.Target, o.Privileged, s)
		if err == nil && !o.NoIdentify && ctx.Err() == nil {
			if n, ok := networkFor(s.Target); ok {
				_, rete, _ := net.ParseCIDR(n.CIDR)
				Identify(ctx, s.Devices, IdentifyOptions{Local: n.Address, Rete: rete, Deep: o.DeepIdentify && o.Privileged,
					Priv: o.Privileged, Progress: o.Progress}, s)
				s.Identified = true
			}
		}
		if err == nil {
			nameDevices(s.Devices, Known(o.Dir), inv)
		}
	case KindPorts:
		var targets []string
		targets, err = SplitTargets(s.Target)
		if err == nil {
			if s.Profile == "" {
				s.Profile = ProfileQuick
			}
			s.Target = strings.Join(targets, " ")
			// un nome dell'inventario diventa il suo indirizzo
			reali := make([]string, len(targets))
			for i, t := range targets {
				reali[i] = t
				if inv != nil {
					for _, h := range inv.List() {
						if h.Name == t && h.Address != "" {
							a, _ := h.Destination()
							if a != "" && reBersaglio.MatchString(a) {
								reali[i] = a
							}
						}
					}
				}
			}
			if s.Engagement, err = controllaIncarico(s, o, reali); err != nil {
				return nil, err
			}
			s.Hosts, err = scanPorts(ctx, reali, s.Profile, s.Ports, o.Privileged, o.Progress, s)
			if err == nil {
				nameHosts(s.Hosts, inv)
				AnalyzePorts(s.Hosts, time.Now())
				s.Analyzed = true
				if WithCVE(s.Profile) && !o.NoCVE {
					// la ricerca dei CVE non fa fallire lo scan: l'errore resta a
					// parte, e lo scan non conta come "CVE cercati" (il confronto
					// col prossimo darebbe tutti i CVE per nuovi)
					if e := LookupCVE(ctx, s, CVEOptions{Dir: o.Dir, Progress: o.Progress}); e != nil {
						if errors.Is(e, ErrCancelled) {
							err = e
						} else {
							s.CVEError = e.Error()
						}
					} else {
						s.CVEChecked = time.Now()
					}
				}
			}
		}
	case KindLocal:
		s.Target, s.Profile, s.Ports = machine, "", ""
		if s.Engagement, err = controllaIncarico(s, o, nil); err != nil {
			return nil, err
		}
		s.Findings, s.Sockets, s.Suid, err = auditLocal(ctx, o.Privileged, s)
		if err == nil {
			// i pacchetti dei programmi in ascolto e i loro CVE
			s.Packages = LocalPackages(ctx, s.Sockets)
			s.Analyzed = true
			if !o.NoCVE && len(s.Packages) > 0 {
				if e := LookupLocalCVE(ctx, s, CVEOptions{Dir: o.Dir, Progress: o.Progress}); e != nil {
					if errors.Is(e, ErrCancelled) {
						err = e
					} else {
						s.CVEError = e.Error()
					}
				} else {
					s.CVEChecked = time.Now()
				}
			}
		}
	case KindExternal, KindAccess:
		s.Profile, s.Ports = "", ""
		if s.Engagement, err = controllaIncarico(s, o, nil); err != nil {
			return nil, err
		}
		f := EseguiEsterno
		if o.Kind == KindAccess {
			f = EseguiAccessi
		}
		if f == nil {
			return nil, i18n.Errorf("unknown scan type: %s (arp, ports, local, external, access)", o.Kind)
		}
		err = f(ctx, o, s)
	default:
		return nil, i18n.Errorf("unknown scan type: %s (arp, ports, local, external, access)", o.Kind)
	}
	s.Finished = time.Now()
	if err != nil {
		if errors.Is(err, ErrCancelled) || errors.Is(err, ErrDenied) {
			return nil, translated(err)
		}
		s.Error = err.Error()
	}
	analizza(s)
	if e := Save(s); e != nil {
		return s, e
	}
	if e := dopoScan(s); e != nil && err == nil {
		err = e
	}
	if err != nil {
		return s, err
	}
	return s, nil
}

func translated(err error) error {
	return errors.New(i18n.Msg(err.Error()))
}

// nameDevices dà i nomi: dispositivi noti (per MAC), poi inventario (per IP).
func nameDevices(l []Device, known map[string]string, inv *inventory.Inventory) {
	perIP := map[string]string{}
	if inv != nil {
		for _, h := range inv.List() {
			if a, _ := h.Destination(); a != "" {
				perIP[a] = h.Name
			}
		}
	}
	for i := range l {
		if n, ok := known[strings.ToLower(l[i].MAC)]; ok {
			l[i].Known = true
			l[i].Name = n
		}
		if n, ok := perIP[l[i].IP]; ok {
			l[i].Known = true
			if l[i].Name == "" {
				l[i].Name = n
			}
		}
	}
}

func nameHosts(l []Host, inv *inventory.Inventory) {
	if inv == nil {
		return
	}
	perIP := map[string]string{}
	for _, h := range inv.List() {
		if a, _ := h.Destination(); a != "" {
			perIP[a] = h.Name
		}
	}
	for i := range l {
		if n, ok := perIP[l[i].Address]; ok {
			l[i].Name = n
		} else if n, ok := perIP[l[i].Hostname]; ok {
			l[i].Name = n
		}
	}
}

// RefreshCVE rifà l'analisi delle porte e la ricerca dei CVE di uno scan
// salvato (anche di profili che non la fanno da soli) e lo salva.
func RefreshCVE(ctx context.Context, id string, o CVEOptions) (*Scan, error) {
	s, err := Load(id)
	if err != nil {
		return nil, err
	}
	var cerca func(context.Context, *Scan, CVEOptions) error
	switch s.Kind {
	case KindPorts:
		AnalyzePorts(s.Hosts, time.Now())
		cerca = LookupCVE
	case KindLocal:
		// gli scan locali di prima non hanno i pacchetti: si ricavano ora
		if len(s.Packages) == 0 {
			s.Packages = LocalPackages(ctx, s.Sockets)
		}
		cerca = LookupLocalCVE
	default:
		return nil, i18n.Errorf("scan %s is not a port scan or a local audit", id)
	}
	s.Analyzed = true
	s.CVEError = ""
	if e := cerca(ctx, s, o); e != nil {
		if errors.Is(e, ErrCancelled) {
			return nil, translated(e)
		}
		s.CVEError = e.Error()
	} else {
		s.CVEChecked = time.Now()
	}
	if err := Save(s); err != nil {
		return s, err
	}
	return s, dopoScan(s)
}
