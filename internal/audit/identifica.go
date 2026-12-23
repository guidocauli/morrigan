// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Identificazione dei dispositivi scoperti nella rete: marca, modello, sistema
// operativo e tipo di dispositivo. Usa solo i protocolli con cui i
// dispositivi si presentano da sé (nessun accesso, nessuna credenziale):
//
//   - mDNS/DNS-SD (Bonjour, Avahi, Chromecast, stampanti, HomeKit…): servizi,
//     nome .local e i campi TXT con modello e produttore;
//   - SSDP/UPnP: la descrizione del dispositivo (produttore, modello, tipo);
//   - NetBIOS (NBSTAT): nome del computer e gruppo di lavoro (Windows, Samba);
//   - DNS inverso;
//   - nmap -O e la versione dei servizi più comuni, se richiesto (con i
//     privilegi): più lento, ma dà il sistema operativo anche ai dispositivi
//     che non si presentano.
//
// Le risposte valgono solo dagli indirizzi della rete scansionata. Il tipo
// si ricava da tutto questo, poi dal nome e dal produttore della scheda di
// rete (OUI); Via dice da dove viene ciascuna informazione.

package audit

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Tipi di dispositivo (le chiavi dei testi ui.mr_tipo_<tipo>)
const (
	TipoRouter    = "router"
	TipoAP        = "access_point"
	TipoSwitch    = "switch"
	TipoFirewall  = "firewall"
	TipoPrinter   = "printer"
	TipoPhone     = "phone"
	TipoTablet    = "tablet"
	TipoComputer  = "computer"
	TipoServer    = "server"
	TipoNAS       = "nas"
	TipoTV        = "tv"
	TipoMedia     = "media_player"
	TipoSpeaker   = "speaker"
	TipoCamera    = "camera"
	TipoConsole   = "game_console"
	TipoSmartHome = "smart_home"
	TipoVM        = "vm"
	TipoSBC       = "sbc"
	TipoVoIP      = "voip"
	TipoWearable  = "wearable"
	TipoMobile    = "mobile" // MAC privato, nient'altro: telefono, tablet o portatile
)

// TipiDispositivo: tutti i tipi, nell'ordine dei filtri e delle classifiche
var TipiDispositivo = []string{TipoRouter, TipoFirewall, TipoAP, TipoSwitch, TipoServer, TipoNAS, TipoVM, TipoComputer,
	TipoSBC, TipoPhone, TipoTablet, TipoMobile, TipoWearable, TipoPrinter, TipoTV, TipoMedia, TipoSpeaker, TipoCamera,
	TipoConsole, TipoSmartHome, TipoVoIP}

// IdentifyOptions: come identificare i dispositivi
type IdentifyOptions struct {
	// Local: l'indirizzo di questa macchina nella rete (le richieste
	// multicast partono dalla sua interfaccia)
	Local string
	// Rete: solo le risposte da qui
	Rete *net.IPNet
	// Deep: anche nmap -O e la versione dei servizi (privilegi)
	Deep bool
	Priv bool
	// Attesa per mDNS, SSDP e NetBIOS (0: 3 s)
	Attesa   time.Duration
	Progress func(float64, string)
}

// prova: quello che si sa di un indirizzo, da tutte le fonti
type prova struct {
	nomi     []string          // nomi trovati (mDNS, NetBIOS, DNS), in ordine di fonte
	servizi  map[string]bool   // servizi mDNS (_ipp._tcp…)
	txt      map[string]string // campi TXT mDNS (chiavi in minuscolo)
	upnp     []upnpDevice      // descrizioni UPnP
	server   string            // intestazione SERVER di SSDP
	netbios  bool
	gruppo   string // gruppo di lavoro NetBIOS
	nmapOS   string
	nmapTipo string
	nmapMarc string
	nmapFam  string
	via      map[string]bool
}

func nuovaProva() *prova {
	return &prova{servizi: map[string]bool{}, txt: map[string]string{}, via: map[string]bool{}}
}

type raccolta struct {
	mu sync.Mutex
	p  map[string]*prova
}

func (r *raccolta) di(ip string) *prova {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.p[ip]
	if p == nil {
		p = nuovaProva()
		r.p[ip] = p
	}
	return p
}

func (r *raccolta) fai(ip string, f func(p *prova)) {
	p := r.di(ip)
	r.mu.Lock()
	defer r.mu.Unlock()
	f(p)
}

// Identify completa i dispositivi: Hostname, Brand, Model, OS, Type, Services, Via.
func Identify(ctx context.Context, devs []Device, o IdentifyOptions, s *Scan) {
	if len(devs) == 0 {
		return
	}
	if o.Attesa <= 0 {
		o.Attesa = 3 * time.Second
	}
	ips := make([]string, 0, len(devs))
	dentro := map[string]bool{}
	for _, d := range devs {
		ips = append(ips, d.IP)
		dentro[d.IP] = true
	}
	// una risposta vale se viene da un dispositivo scoperto (o almeno dalla rete)
	valido := func(ip string) bool {
		if dentro[ip] {
			return true
		}
		x := net.ParseIP(ip)
		return x != nil && o.Rete != nil && o.Rete.Contains(x)
	}
	r := &raccolta{p: map[string]*prova{}}
	var wg sync.WaitGroup
	if o.Progress != nil {
		o.Progress(0, "identify")
	}
	for _, f := range []func(){
		func() { sondaMDNS(ctx, o, ips, valido, r) },
		func() { sondaSSDP(ctx, o, valido, r) },
		func() { sondaNetBIOS(ctx, o, ips, r) },
		func() { sondaDNS(ctx, ips, r) },
	} {
		wg.Add(1)
		go func(f func()) { defer wg.Done(); f() }(f)
	}
	wg.Wait()
	if o.Deep && ctx.Err() == nil {
		if o.Progress != nil {
			o.Progress(50, "nmap -O")
		}
		sondaNmap(ctx, o, ips, r, s)
	}
	gw := defaultGateway()
	for i := range devs {
		d := &devs[i]
		p := r.p[d.IP]
		if p == nil {
			p = nuovaProva()
		}
		classifica(d, p, d.IP == gw)
	}
	if o.Progress != nil {
		o.Progress(100, "identify")
	}
}

// --- mDNS / DNS-SD -----------------------------------------------------------

// i servizi che dicono di più sul dispositivo (si chiedono sempre)
var serviziNoti = []string{"_device-info._tcp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_companion-link._tcp",
	"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_scanner._tcp",
	"_hap._tcp", "_homekit._tcp", "_hue._tcp", "_matter._tcp", "_esphomelib._tcp", "_miio._udp", "_shelly._tcp",
	"_sonos._tcp", "_spotify-connect._tcp", "_smb._tcp", "_afpovertcp._tcp", "_workstation._tcp", "_ssh._tcp",
	"_sftp-ssh._tcp", "_rfb._tcp", "_http._tcp", "_amzn-wplay._tcp", "_androidtvremote2._tcp", "_sleep-proxy._udp",
	"_nvstream._tcp", "_adisk._tcp", "_daap._tcp", "_touch-able._tcp", "_mediaremotetv._tcp"}

func sondaMDNS(ctx context.Context, o IdentifyOptions, ips []string, valido func(string) bool, r *raccolta) {
	loc := &net.UDPAddr{}
	if a := net.ParseIP(o.Local); a != nil {
		// legata all'indirizzo della rete: il multicast esce dalla sua interfaccia
		loc.IP = a
	}
	c, err := net.ListenUDP("udp4", loc)
	if err != nil {
		return
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	// domande con il bit QU: le risposte tornano a questa porta
	manda := func(domande []dns.Question) {
		for len(domande) > 0 {
			n := min(len(domande), 12)
			m := new(dns.Msg)
			m.Id = 0
			m.Question = domande[:n]
			domande = domande[n:]
			if b, err := m.Pack(); err == nil {
				c.WriteToUDP(b, dst)
			}
		}
	}
	q := func(nome string, tipo uint16) dns.Question {
		return dns.Question{Name: dns.Fqdn(nome), Qtype: tipo, Qclass: dns.ClassINET | 1<<15}
	}
	giro1 := []dns.Question{q("_services._dns-sd._udp.local", dns.TypePTR)}
	for _, sv := range serviziNoti {
		giro1 = append(giro1, q(sv+".local", dns.TypePTR))
	}
	// i nomi .local per indirizzo: al massimo 1024 (reti grandi)
	for _, ip := range ips[:min(len(ips), 1024)] {
		if rev, err := dns.ReverseAddr(ip); err == nil {
			giro1 = append(giro1, q(rev, dns.TypePTR))
		}
	}
	nuoviTipi := map[string]bool{}
	var muTipi sync.Mutex
	fine := time.Now().Add(o.Attesa)
	if dl, ok := ctx.Deadline(); ok && dl.Before(fine) {
		fine = dl
	}
	c.SetReadDeadline(fine)
	go func() {
		manda(giro1)
		// un secondo giro, per chi perde il primo e per i tipi di servizio
		// scoperti nel frattempo
		time.Sleep(o.Attesa / 3)
		muTipi.Lock()
		var giro2 []dns.Question
		for t := range nuoviTipi {
			giro2 = append(giro2, q(t, dns.TypePTR))
		}
		muTipi.Unlock()
		manda(append(giro1[:1:1], giro2...))
	}()
	buf := make([]byte, 9000)
	for ctx.Err() == nil {
		n, da, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		ip := da.IP.String()
		if !valido(ip) {
			continue
		}
		m := new(dns.Msg)
		if m.Unpack(buf[:n]) != nil {
			continue
		}
		rr := append(append([]dns.RR{}, m.Answer...), m.Extra...)
		r.fai(ip, func(p *prova) {
			leggiMDNS(p, ip, rr, func(t string) {
				muTipi.Lock()
				if len(nuoviTipi) < 40 {
					nuoviTipi[t] = true
				}
				muTipi.Unlock()
			})
		})
	}
}

// leggiMDNS: i record di una risposta mDNS di ip (tipo: un tipo di servizio
// annunciato, da chiedere al secondo giro)
func leggiMDNS(p *prova, ip string, rr []dns.RR, tipo func(string)) {
	p.via["mdns"] = true
	for _, x := range rr {
		nome := strings.ToLower(strings.TrimSuffix(x.Header().Name, "."))
		switch v := x.(type) {
		case *dns.PTR:
			dest := strings.TrimSuffix(v.Ptr, ".")
			switch {
			case nome == "_services._dns-sd._udp.local":
				t := strings.ToLower(dest)
				p.servizi[strings.TrimSuffix(t, ".local")] = true
				if tipo != nil {
					tipo(t)
				}
			case strings.HasSuffix(nome, ".in-addr.arpa"):
				aggiungiNome(p, dest)
			case strings.HasSuffix(nome, ".local") && strings.HasPrefix(nome, "_"):
				p.servizi[strings.TrimSuffix(nome, ".local")] = true
				// "Nome del dispositivo._servizio._tcp.local": il nome leggibile
				if i := strings.Index(dest, "._"); i > 0 && p.txt["_istanza"] == "" {
					p.txt["_istanza"] = dnsDecode(dest[:i])
				}
			}
		case *dns.SRV:
			aggiungiNome(p, strings.TrimSuffix(v.Target, "."))
		case *dns.A:
			// nome.local dell'indirizzo che risponde
			if v.A.String() == ip {
				aggiungiNome(p, nome)
			}
		case *dns.TXT:
			for _, kv := range v.Txt {
				k, val, ok := strings.Cut(kv, "=")
				k = strings.ToLower(strings.TrimSpace(k))
				if ok && k != "" && val != "" && len(val) < 200 {
					if _, gia := p.txt[k]; !gia {
						p.txt[k] = strings.TrimSpace(val)
					}
				}
			}
		}
	}
}

// \032 e simili nelle etichette DNS
func dnsDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			n := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
			if n < 256 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func aggiungiNome(p *prova, n string) {
	n = strings.TrimSuffix(strings.TrimSpace(n), ".")
	if n == "" || len(n) > 120 {
		return
	}
	for _, x := range p.nomi {
		if strings.EqualFold(x, n) {
			return
		}
	}
	p.nomi = append(p.nomi, n)
}

// --- SSDP / UPnP -------------------------------------------------------------

type upnpDevice struct {
	Type         string `xml:"deviceType"`
	FriendlyName string `xml:"friendlyName"`
	Manufacturer string `xml:"manufacturer"`
	ModelName    string `xml:"modelName"`
	ModelNumber  string `xml:"modelNumber"`
	ModelDesc    string `xml:"modelDescription"`
}

func sondaSSDP(ctx context.Context, o IdentifyOptions, valido func(string) bool, r *raccolta) {
	loc := &net.UDPAddr{}
	if a := net.ParseIP(o.Local); a != nil {
		loc.IP = a
	}
	c, err := net.ListenUDP("udp4", loc)
	if err != nil {
		return
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	richiesta := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
	go func() {
		c.WriteToUDP([]byte(richiesta), dst)
		time.Sleep(o.Attesa / 3)
		c.WriteToUDP([]byte(richiesta), dst)
	}()
	fine := time.Now().Add(o.Attesa)
	c.SetReadDeadline(fine)
	luoghi := map[string]string{} // url → ip
	buf := make([]byte, 4096)
	for ctx.Err() == nil {
		n, da, err := c.ReadFromUDP(buf)
		if err != nil {
			break
		}
		ip := da.IP.String()
		if !valido(ip) {
			continue
		}
		for _, l := range strings.Split(string(buf[:n]), "\r\n") {
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "location":
				// solo descrizioni servite dallo stesso dispositivo
				if u, err := url.Parse(v); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() == ip && len(luoghi) < 256 {
					luoghi[v] = ip
				}
			case "server":
				r.fai(ip, func(p *prova) {
					p.via["ssdp"] = true
					if p.server == "" {
						p.server = v
					}
				})
			}
		}
	}
	// le descrizioni: in parallelo, poche alla volta, piccole
	cl := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for u, ip := range luoghi {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(u, ip string) {
			defer func() { <-sem; wg.Done() }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return
			}
			res, err := cl.Do(req)
			if err != nil {
				return
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(res.Body, 512<<10))
			for _, d := range leggiUPnP(b) {
				r.fai(ip, func(p *prova) {
					p.via["upnp"] = true
					if len(p.upnp) < 8 {
						p.upnp = append(p.upnp, d)
					}
				})
			}
		}(u, ip)
	}
	wg.Wait()
}

// leggiUPnP: il dispositivo principale e quelli annidati di una descrizione
func leggiUPnP(b []byte) []upnpDevice {
	var doc struct {
		Device struct {
			upnpDevice
			Sub []upnpDevice `xml:"deviceList>device"`
		} `xml:"device"`
	}
	if xml.Unmarshal(b, &doc) != nil {
		return nil
	}
	var l []upnpDevice
	if doc.Device.Type != "" || doc.Device.Manufacturer != "" || doc.Device.ModelName != "" {
		l = append(l, doc.Device.upnpDevice)
	}
	l = append(l, doc.Device.Sub...)
	for i := range l {
		for _, f := range []*string{&l[i].Type, &l[i].FriendlyName, &l[i].Manufacturer, &l[i].ModelName, &l[i].ModelNumber, &l[i].ModelDesc} {
			*f = strings.TrimSpace(*f)
			if len(*f) > 120 {
				*f = strings.ToValidUTF8((*f)[:120], "") // non a metà di un carattere
			}
		}
	}
	return l
}

// --- NetBIOS (NBSTAT) -----------------------------------------------------------

// nbstatQuery: la richiesta NBSTAT del nome "*"
func nbstatQuery(id uint16) []byte {
	b := make([]byte, 0, 50)
	b = binary.BigEndian.AppendUint16(b, id)
	b = append(b, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	nome := make([]byte, 16)
	nome[0] = '*'
	b = append(b, 32)
	for _, c := range nome {
		b = append(b, 'A'+c>>4, 'A'+c&0x0f)
	}
	b = append(b, 0, 0, 0x21, 0, 1)
	return b
}

// leggiNBSTAT: nome del computer e gruppo di lavoro da una risposta
func leggiNBSTAT(b []byte) (nome, gruppo string, ok bool) {
	// intestazione (12) + nome codificato (34) + tipo, classe, TTL, lunghezza (10)
	if len(b) < 57 {
		return "", "", false
	}
	n := int(b[56])
	off := 57
	for i := 0; i < n && off+18 <= len(b); i++ {
		voce := b[off : off+18]
		off += 18
		nm := strings.TrimRight(string(voce[:15]), " \x00")
		suff := voce[15]
		gruppoFlag := voce[16]&0x80 != 0
		if suff != 0x00 || nm == "" {
			continue
		}
		if gruppoFlag {
			if gruppo == "" {
				gruppo = nm
			}
		} else if nome == "" {
			nome = nm
		}
	}
	return nome, gruppo, nome != "" || gruppo != ""
}

func sondaNetBIOS(ctx context.Context, o IdentifyOptions, ips []string, r *raccolta) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return
	}
	defer c.Close()
	go func() {
		for i, ip := range ips {
			if ctx.Err() != nil {
				return
			}
			if a := net.ParseIP(ip).To4(); a != nil {
				c.WriteToUDP(nbstatQuery(uint16(0x4d00+i)), &net.UDPAddr{IP: a, Port: 137})
				// niente raffiche: poche centinaia di pacchetti al secondo
				if i%32 == 31 {
					time.Sleep(20 * time.Millisecond)
				}
			}
		}
	}()
	c.SetReadDeadline(time.Now().Add(o.Attesa))
	dentro := map[string]bool{}
	for _, ip := range ips {
		dentro[ip] = true
	}
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, da, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		ip := da.IP.String()
		if !dentro[ip] {
			continue
		}
		if nome, gruppo, ok := leggiNBSTAT(buf[:n]); ok {
			r.fai(ip, func(p *prova) {
				p.via["netbios"] = true
				p.netbios = true
				p.gruppo = gruppo
				if nome != "" {
					aggiungiNome(p, nome)
				}
			})
		}
	}
}

// --- DNS inverso -------------------------------------------------------------------

func sondaDNS(ctx context.Context, ips []string, r *raccolta) {
	// in tutto al massimo 10 s, anche con molti dispositivi e un DNS lento
	ctx, annullaTutto := context.WithTimeout(ctx, 10*time.Second)
	defer annullaTutto()
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer func() { <-sem; wg.Done() }()
			c, annulla := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer annulla()
			nomi, err := net.DefaultResolver.LookupAddr(c, ip)
			if err != nil || len(nomi) == 0 {
				return
			}
			r.fai(ip, func(p *prova) {
				p.via["dns"] = true
				aggiungiNome(p, nomi[0])
			})
		}(ip)
	}
	wg.Wait()
}

// --- nmap -O (approfondito) ---------------------------------------------------------

func sondaNmap(ctx context.Context, o IdentifyOptions, ips []string, r *raccolta, s *Scan) {
	if _, err := Find("nmap"); err != nil || !o.Priv {
		return
	}
	args := []string{"-O", "--osscan-guess", "--max-os-tries", "1", "-sV", "--version-light", "-F", "-n",
		"--script", "nbstat,smb-os-discovery,upnp-info", "-oX", "-"}
	timing := ""
	maxRate := 0
	if s != nil {
		timing, maxRate = s.Timing, s.MaxRate
	}
	args = Ritmo(args, timing, maxRate)
	args = append(args, ips...)
	if s != nil {
		s.Command += "; nmap " + strings.Join(args[:len(args)-len(ips)], " ") + " …"
	}
	out, err := execTool(ctx, true, nil, "nmap", args...)
	if err != nil {
		return
	}
	hosts, err := ParseNmapXML(out)
	if err != nil {
		return
	}
	for _, h := range hosts {
		r.fai(h.Address, func(p *prova) {
			p.via["nmap"] = true
			p.nmapOS = h.OS
			p.nmapTipo, p.nmapMarc, p.nmapFam = h.OSType, h.OSVendor, h.OSFamily
			if h.Hostname != "" {
				aggiungiNome(p, h.Hostname)
			}
			// smb-os-discovery: il sistema esatto dei Windows e dei Samba
			if sm := h.Scripts["smb-os-discovery"]; sm != "" {
				for _, l := range strings.Split(sm, "\n") {
					if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && strings.TrimSpace(k) == "OS" {
						p.nmapOS = strings.TrimSpace(v)
					}
				}
			}
		})
	}
}

// --- gateway predefinito -------------------------------------------------------------

// defaultGateway: il gateway della rotta predefinita (solo Linux; "" altrove)
func defaultGateway() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	return gatewayDaRoute(string(b))
}

func gatewayDaRoute(t string) string {
	for _, l := range strings.Split(t, "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		g, err := hex.DecodeString(f[2])
		if err != nil || len(g) != 4 || (g[0]|g[1]|g[2]|g[3]) == 0 {
			continue
		}
		// /proc/net/route è little-endian
		return net.IPv4(g[3], g[2], g[1], g[0]).String()
	}
	return ""
}

// --- classificazione ------------------------------------------------------------------

var (
	reSpazi     = regexp.MustCompile(`\s+`)
	reSuffissi  = regexp.MustCompile(`(?i)[\s,.]+(inc|incorporated|ltd|limited|llc|co|corp|corporation|gmbh|ag|s\.?p\.?a|s\.?r\.?l|b\.?v|oy|ab|sa|plc|technologies|technology|electronics|international|holdings|group)\.?$`)
	reAppleMod  = regexp.MustCompile(`^(iPhone|iPad|iPod|Watch|AppleTV|AudioAccessory|MacBookPro|MacBookAir|MacBook|Macmini|MacPro|iMac|Mac)\d+,\d+$`)
	reWindowsPC = regexp.MustCompile(`(?i)^(desktop|laptop)-[a-z0-9]{6,8}$`)
)

// pulisciMarca: "Hon Hai Precision Ind. Co.,Ltd." → "Hon Hai Precision Ind."
func pulisciMarca(v string) string {
	v = strings.TrimSpace(reSpazi.ReplaceAllString(v, " "))
	for i := 0; i < 3; i++ {
		w := strings.TrimSpace(reSuffissi.ReplaceAllString(v, ""))
		w = strings.TrimRight(w, " ,.")
		if w == v || w == "" {
			break
		}
		v = w
	}
	return v
}

// marca dai nomi di produttore più comuni (OUI e UPnP spesso hanno la ragione sociale)
var marcheNote = []struct{ chiave, marca string }{
	{"apple", "Apple"}, {"samsung", "Samsung"}, {"google", "Google"}, {"amazon", "Amazon"}, {"sonos", "Sonos"},
	{"hewlett", "HP"}, {"hp inc", "HP"}, {"brother", "Brother"}, {"canon", "Canon"}, {"seiko epson", "Epson"}, {"epson", "Epson"},
	{"lexmark", "Lexmark"}, {"kyocera", "Kyocera"}, {"ricoh", "Ricoh"}, {"xerox", "Xerox"}, {"synology", "Synology"},
	{"qnap", "QNAP"}, {"ubiquiti", "Ubiquiti"}, {"mikrotik", "MikroTik"}, {"routerboard", "MikroTik"}, {"tp-link", "TP-Link"},
	{"avm", "AVM (FRITZ!)"}, {"netgear", "Netgear"}, {"asustek", "ASUS"}, {"cisco", "Cisco"}, {"juniper", "Juniper"},
	{"aruba", "Aruba"}, {"fortinet", "Fortinet"}, {"palo alto", "Palo Alto Networks"}, {"hikvision", "Hikvision"},
	{"dahua", "Dahua"}, {"axis communications", "Axis"}, {"reolink", "Reolink"}, {"raspberry pi", "Raspberry Pi"},
	{"espressif", "Espressif"}, {"shelly", "Shelly"}, {"allterco", "Shelly"}, {"signify", "Philips Hue"},
	{"philips lighting", "Philips Hue"}, {"tuya", "Tuya"}, {"xiaomi", "Xiaomi"}, {"huawei", "Huawei"}, {"lg electronics", "LG"},
	{"sony interactive", "Sony PlayStation"}, {"sony", "Sony"}, {"nintendo", "Nintendo"}, {"microsoft", "Microsoft"},
	{"roku", "Roku"}, {"vmware", "VMware"}, {"proxmox", "Proxmox"}, {"pcs systemtechnik", "VirtualBox"},
	{"qemu", "QEMU"}, {"xensource", "Xen"}, {"dell", "Dell"}, {"lenovo", "Lenovo"}, {"intel", "Intel"},
	{"realtek", "Realtek"}, {"yealink", "Yealink"}, {"polycom", "Poly"}, {"grandstream", "Grandstream"}, {"snom", "Snom"},
	{"zyxel", "Zyxel"}, {"d-link", "D-Link"}, {"tenda", "Tenda"}, {"oneplus", "OnePlus"}, {"motorola", "Motorola"},
	{"oppo", "OPPO"}, {"vivo mobile", "vivo"}, {"nokia", "Nokia"}, {"western digital", "Western Digital"},
	{"buffalo", "Buffalo"}, {"zte", "ZTE"}, {"technicolor", "Technicolor"}, {"sagemcom", "Sagemcom"}, {"arcadyan", "Arcadyan"},
}

func marcaDa(v string) string {
	l := strings.ToLower(v)
	for _, m := range marcheNote {
		if strings.Contains(l, m.chiave) {
			return m.marca
		}
	}
	return pulisciMarca(v)
}

// tipo dal produttore della scheda di rete, quando nient'altro lo dice
var tipiDaProduttore = []struct{ chiave, tipo string }{
	{"vmware", TipoVM}, {"proxmox", TipoVM}, {"pcs systemtechnik", TipoVM}, {"qemu", TipoVM}, {"xensource", TipoVM},
	{"parallels", TipoVM}, {"raspberry pi", TipoSBC}, {"hikvision", TipoCamera}, {"dahua", TipoCamera},
	{"axis communications", TipoCamera}, {"reolink", TipoCamera}, {"brother", TipoPrinter}, {"seiko epson", TipoPrinter},
	{"lexmark", TipoPrinter}, {"kyocera", TipoPrinter}, {"ricoh", TipoPrinter}, {"xerox", TipoPrinter}, {"canon", TipoPrinter},
	{"synology", TipoNAS}, {"qnap", TipoNAS}, {"sonos", TipoSpeaker}, {"roku", TipoMedia}, {"nintendo", TipoConsole},
	{"sony interactive", TipoConsole}, {"espressif", TipoSmartHome}, {"shelly", TipoSmartHome}, {"allterco", TipoSmartHome},
	{"signify", TipoSmartHome}, {"philips lighting", TipoSmartHome}, {"tuya", TipoSmartHome}, {"yealink", TipoVoIP},
	{"polycom", TipoVoIP}, {"grandstream", TipoVoIP}, {"snom", TipoVoIP}, {"mikrotik", TipoRouter}, {"routerboard", TipoRouter},
	{"avm", TipoRouter}, {"ubiquiti", TipoAP}, {"fortinet", TipoFirewall}, {"palo alto", TipoFirewall},
}

// tipo dal nome del dispositivo
var tipiDaNome = []struct {
	re   *regexp.Regexp
	tipo string
}{
	{regexp.MustCompile(`(?i)iphone`), TipoPhone},
	{regexp.MustCompile(`(?i)ipad`), TipoTablet},
	{regexp.MustCompile(`(?i)apple-?watch`), TipoWearable},
	{regexp.MustCompile(`(?i)^(android|galaxy|pixel|redmi|oneplus|xiaomi|huawei|oppo|moto)[-_ ]`), TipoPhone},
	{regexp.MustCompile(`(?i)(macbook|imac|mac-?mini|mac-?pro|^mbp)`), TipoComputer},
	{regexp.MustCompile(`(?i)^(desktop|laptop)-[a-z0-9]{6,8}$`), TipoComputer},
	{regexp.MustCompile(`(?i)raspberrypi|^rpi[0-9-]`), TipoSBC},
	{regexp.MustCompile(`(?i)(printer|^brn[0-9a-f]{6}|^epson|^hp[0-9a-f]{6}|laserjet|officejet|deskjet|^npi[0-9a-f]{6})`), TipoPrinter},
	{regexp.MustCompile(`(?i)(synology|diskstation|^nas[-_0-9]|qnap|truenas)`), TipoNAS},
	{regexp.MustCompile(`(?i)(^cam[-_0-9]|camera|^ipc[-_]|^ipcam)`), TipoCamera},
	{regexp.MustCompile(`(?i)(bravia|^tv[-_]|[-_]tv$|smarttv|webos|tizen|roku)`), TipoTV},
	{regexp.MustCompile(`(?i)(chromecast|firetv|fire-tv|appletv|apple-tv|shield)`), TipoMedia},
	{regexp.MustCompile(`(?i)(xbox|playstation|^ps[345]|nintendo|switch-[0-9a-f]+)`), TipoConsole},
	{regexp.MustCompile(`(?i)(^esp[-_]|^esp32|shelly|tasmota|tuya|^hue-|^wled)`), TipoSmartHome},
	{regexp.MustCompile(`(?i)(fritz\.?box|router|gateway|^gw[-_.0-9])`), TipoRouter},
	{regexp.MustCompile(`(?i)(^ap[-_0-9]|unifi|access-?point)`), TipoAP},
	{regexp.MustCompile(`(?i)(^sw[-_0-9]|switch)`), TipoSwitch},
	{regexp.MustCompile(`(?i)(^pve|proxmox|^esxi|hypervisor|^srv[-_0-9]|server)`), TipoServer},
}

// tipo dalla classe di nmap (osclass type)
var tipiNmap = map[string]string{
	"router": TipoRouter, "broadband router": TipoRouter, "wap": TipoAP, "switch": TipoSwitch, "firewall": TipoFirewall,
	"printer": TipoPrinter, "print server": TipoPrinter, "phone": TipoPhone, "media device": TipoMedia, "webcam": TipoCamera,
	"game console": TipoConsole, "storage-misc": TipoNAS, "voip phone": TipoVoIP, "voip adapter": TipoVoIP,
	"general purpose": TipoComputer, "specialized": "", "load balancer": TipoRouter, "power-device": TipoSmartHome,
	"security-misc": TipoFirewall, "pda": TipoPhone, "terminal": TipoComputer, "bridge": TipoAP, "hub": TipoSwitch,
}

// classifica mette insieme le prove in Hostname, Brand, Model, OS, Type, Services, Via.
func classifica(d *Device, p *prova, gateway bool) {
	via := map[string]bool{}
	for k := range p.via {
		via[k] = true
	}
	// nome: mDNS (.local), NetBIOS, DNS; senza il dominio .local
	for _, n := range p.nomi {
		if d.Hostname == "" {
			d.Hostname = strings.TrimSuffix(n, ".local")
		}
	}
	if d.Hostname == "" && p.txt["_istanza"] != "" {
		d.Hostname = p.txt["_istanza"]
	}
	for s := range p.servizi {
		d.Services = append(d.Services, s)
	}
	sort.Strings(d.Services)
	ha := func(s ...string) bool {
		for _, x := range s {
			if p.servizi[x] {
				return true
			}
		}
		return false
	}
	tipo, marca, modello, so := "", "", "", ""
	imposta := func(t string) {
		if tipo == "" && t != "" {
			tipo = t
		}
	}
	modelloSe := func(m string) {
		m = strings.TrimSpace(m)
		if modello == "" && m != "" {
			modello = m
		}
	}
	// --- mDNS: i campi TXT dicono spesso il modello
	t := p.txt
	if m := firstNonEmpty(t["rpmd"], t["am"], t["model"]); reAppleMod.MatchString(m) {
		marca = "Apple"
		modello = m
		switch {
		case strings.HasPrefix(m, "iPhone"):
			imposta(TipoPhone)
			so = "iOS"
		case strings.HasPrefix(m, "iPad"):
			imposta(TipoTablet)
			so = "iPadOS"
		case strings.HasPrefix(m, "Watch"):
			imposta(TipoWearable)
			so = "watchOS"
		case strings.HasPrefix(m, "AppleTV"):
			imposta(TipoMedia)
			so = "tvOS"
		case strings.HasPrefix(m, "AudioAccessory"):
			imposta(TipoSpeaker)
			so = "audioOS (HomePod)"
		default:
			imposta(TipoComputer)
			so = "macOS"
		}
	}
	if ha("_googlecast._tcp") {
		if marca == "" {
			marca = "Google"
			if mf := firstNonEmpty(t["mf"], t["manufacturer"]); mf != "" {
				marca = marcaDa(mf)
			}
		}
		modelloSe(t["md"])
		md := strings.ToLower(t["md"])
		switch {
		case strings.Contains(md, "hub") || strings.Contains(md, "display"):
			imposta(TipoSmartHome)
		case strings.Contains(md, "mini") || strings.Contains(md, "audio") || strings.Contains(md, "home") || strings.Contains(md, "speaker"):
			imposta(TipoSpeaker)
		case strings.Contains(md, "tv") || strings.Contains(md, "bravia"):
			imposta(TipoTV)
		default:
			imposta(TipoMedia)
		}
		if so == "" {
			so = "Google Cast"
		}
	}
	if ha("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_scanner._tcp") {
		imposta(TipoPrinter)
		// "ty": produttore e modello; usb_MFG / usb_MDL; "product": (modello)
		if ty := t["ty"]; ty != "" {
			modelloSe(ty)
		} else if mdl := t["usb_mdl"]; mdl != "" {
			modelloSe(strings.TrimSpace(t["usb_mfg"] + " " + mdl))
		} else {
			modelloSe(strings.Trim(t["product"], "()"))
		}
		if mfg := t["usb_mfg"]; mfg != "" && marca == "" {
			marca = marcaDa(mfg)
		}
	}
	if ha("_hap._tcp", "_homekit._tcp", "_hue._tcp", "_matter._tcp", "_esphomelib._tcp", "_miio._udp", "_shelly._tcp") {
		imposta(TipoSmartHome)
		modelloSe(firstNonEmpty(t["md"], t["modelid"]))
	}
	if ha("_amzn-wplay._tcp") {
		imposta(TipoMedia)
		if marca == "" {
			marca = "Amazon"
		}
		if so == "" {
			so = "Fire OS"
		}
	}
	if ha("_androidtvremote2._tcp") {
		imposta(TipoTV)
		if so == "" {
			so = "Android TV"
		}
	}
	if ha("_sonos._tcp") {
		imposta(TipoSpeaker)
		if marca == "" {
			marca = "Sonos"
		}
	}
	if ha("_airplay._tcp", "_raop._tcp", "_sleep-proxy._udp", "_mediaremotetv._tcp") && tipo == "" {
		if ha("_airplay._tcp", "_mediaremotetv._tcp") {
			imposta(TipoMedia)
		} else {
			imposta(TipoSpeaker)
		}
	}
	modelloSe(t["model"])
	// --- UPnP: produttore, modello e tipo dichiarati
	for _, u := range p.upnp {
		if marca == "" && u.Manufacturer != "" {
			marca = marcaDa(u.Manufacturer)
		}
		if modello == "" && u.ModelName != "" {
			m := u.ModelName
			if u.ModelNumber != "" && !strings.Contains(strings.ToLower(m), strings.ToLower(u.ModelNumber)) {
				m += " " + u.ModelNumber
			}
			modello = m
		}
		if d.Hostname == "" && u.FriendlyName != "" {
			d.Hostname = u.FriendlyName
		}
		dt := strings.ToLower(u.Type)
		switch {
		case strings.Contains(dt, "internetgatewaydevice") || strings.Contains(dt, "wandevice"):
			imposta(TipoRouter)
		case strings.Contains(dt, "printer"):
			imposta(TipoPrinter)
		case strings.Contains(dt, "zoneplayer"):
			imposta(TipoSpeaker)
		case strings.Contains(dt, "mediarenderer") || strings.Contains(dt, "dial"):
			if strings.Contains(strings.ToLower(u.ModelName+" "+u.ModelDesc+" "+u.FriendlyName), "tv") {
				imposta(TipoTV)
			}
		case strings.Contains(dt, "mediaserver"):
			// un server multimediale: spesso un NAS (o un PC con DLNA)
			if strings.Contains(strings.ToLower(u.Manufacturer), "synology") || strings.Contains(strings.ToLower(u.Manufacturer), "qnap") {
				imposta(TipoNAS)
			}
		case strings.Contains(dt, "digitalsecuritycamera"):
			imposta(TipoCamera)
		}
	}
	// --- nmap: sistema e classe
	if p.nmapOS != "" {
		so = firstNonEmpty(so, p.nmapOS)
	}
	if tt, ok := tipiNmap[strings.ToLower(p.nmapTipo)]; ok {
		imposta(tt)
	}
	if marca == "" && p.nmapMarc != "" && !strings.EqualFold(p.nmapTipo, "general purpose") {
		marca = marcaDa(p.nmapMarc)
	}
	// --- il gateway della rotta predefinita
	if gateway {
		if tipo != TipoFirewall {
			tipo = ""
		}
		imposta(TipoRouter)
		via["gateway"] = true
	}
	// --- servizi generici, poi il nome, poi il produttore della scheda
	if ha("_adisk._tcp", "_afpovertcp._tcp") && tipo == "" && strings.Contains(strings.ToLower(d.Vendor), "synology") {
		imposta(TipoNAS)
	}
	for _, n := range append([]string{d.Hostname}, p.nomi...) {
		for _, x := range tipiDaNome {
			if n != "" && x.re.MatchString(n) {
				imposta(x.tipo)
				via["nome"] = true
				break
			}
		}
	}
	vend := strings.ToLower(d.Vendor)
	if tipo == "" {
		for _, x := range tipiDaProduttore {
			if strings.Contains(vend, x.chiave) {
				imposta(x.tipo)
				via["oui"] = true
				break
			}
		}
	}
	if tipo == "" && ha("_workstation._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_rfb._tcp", "_smb._tcp", "_nvstream._tcp") {
		imposta(TipoComputer)
	}
	if tipo == "" && p.netbios {
		imposta(TipoComputer)
	}
	if tipo == "" && d.Random {
		imposta(TipoMobile)
	}
	// --- sistema operativo dalle altre fonti
	if so == "" {
		h := strings.ToLower(d.Hostname)
		switch {
		case reWindowsPC.MatchString(d.Hostname):
			so = "Windows"
		case strings.HasPrefix(h, "android-") || strings.HasPrefix(h, "galaxy-") || strings.HasPrefix(h, "pixel-"):
			so = "Android"
		case ha("_workstation._tcp"):
			so = "Linux"
		case p.netbios:
			so = "Windows / Samba"
		case p.server != "":
			so = osDaServer(p.server)
		case tipo == TipoSBC:
			so = "Linux"
		}
	}
	if so == "" && marca == "Apple" && tipo == TipoComputer {
		so = "macOS"
	}
	// --- marca dal produttore della scheda, se manca (non per i MAC casuali)
	if marca == "" && d.Vendor != "" {
		marca = marcaDa(d.Vendor)
		via["oui"] = true
	}
	if p.gruppo != "" && !strings.EqualFold(p.gruppo, "WORKGROUP") {
		d.Workgroup = p.gruppo
	}
	d.Type, d.Brand, d.Model, d.OS = tipo, marca, strings.TrimSpace(modello), so
	d.Via = nil
	for k := range via {
		d.Via = append(d.Via, k)
	}
	sort.Strings(d.Via)
}

// osDaServer: "Linux/4.9 UPnP/1.0 …", "Microsoft-Windows/10.0 UPnP/1.0" → il sistema
func osDaServer(s string) string {
	for _, tok := range strings.Fields(s) {
		n, v, _ := strings.Cut(tok, "/")
		l := strings.ToLower(n)
		switch {
		case strings.Contains(l, "windows"):
			return strings.TrimSpace("Windows " + v)
		case l == "linux":
			return strings.TrimSpace("Linux " + v)
		case strings.Contains(l, "darwin") || strings.Contains(l, "macos"):
			return "macOS"
		case strings.Contains(l, "android"):
			return strings.TrimSpace("Android " + v)
		case strings.Contains(l, "freebsd"):
			return strings.TrimSpace("FreeBSD " + v)
		case strings.Contains(l, "tizen"):
			return "Tizen"
		case strings.Contains(l, "webos"):
			return "webOS"
		}
	}
	return ""
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if strings.TrimSpace(x) != "" {
			return strings.TrimSpace(x)
		}
	}
	return ""
}
