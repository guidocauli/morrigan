// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// L'API locale (morrigan serve): REST in JSON sopra un socket Unix (solo
// l'utente: permessi 600, senza token) e, a richiesta, su una porta TCP con
// un token; fuori da 127.0.0.1 la porta TCP vuole TLS. Le stesse regole
// della finestra: perimetro obbligatorio, moduli attivi solo dentro il
// perimetro, chiavi API mai restituite. Con --web serve anche
// l'interfaccia web (opzionale) che usa questa stessa API.
//
//	GET  /v1/perimeters            POST /v1/perimeters
//	GET  /v1/perimeters/NOME       PUT, DELETE /v1/perimeters/NOME
//	GET  /v1/recipes               POST /v1/recipes
//	GET  /v1/recipes/NOME          PUT, DELETE /v1/recipes/NOME
//	POST /v1/runs                  {"recipe":…} o {"kind":…,"perimeter":…,"modules":[…],"active":…}
//	GET  /v1/runs                  GET /v1/runs/ID   DELETE /v1/runs/ID (annulla)
//	GET  /v1/scans?kind=&since=    GET /v1/scans/ID  GET /v1/scans/ID/report?format=html|json
//	GET  /v1/findings?severity=critical,warning&since=2026-12-01&kind=external
//	GET  /v1/modules?perimeter=    GET /v1/keys      GET /v1/schemas/NOME
//	GET  /v1/export                POST /v1/import (?apply=true per applicare)

package osint

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

//go:embed web
var fileWeb embed.FS

// OpzioniServer: dove ascoltare.
type OpzioniServer struct {
	Dir    string
	Socket string // "" : <stato>/morrigan.sock
	TCP    string // "" : niente porta TCP
	Cert   string
	Key    string
	Web    bool
	// Pronto: chiamata quando il server ascolta (prove)
	Pronto func(socket, tcp string)
}

// esecuzione in corso o finita
type corsa struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Recipe   string    `json:"recipe,omitempty"`
	Target   string    `json:"target,omitempty"`
	State    string    `json:"state"` // running, done, error, cancelled
	Percent  float64   `json:"percent"`
	Task     string    `json:"task,omitempty"`
	ScanID   string    `json:"scan_id,omitempty"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	annulla  context.CancelFunc
}

type server struct {
	dir   string
	token string
	mu    sync.Mutex
	corse map[string]*corsa
	web   bool
}

// FileToken: il token dell'API TCP.
func FileToken(dir string) string { return filepath.Join(dir, "api-token") }

// Token legge (o crea) il token dell'API TCP.
func Token(dir string) (string, error) {
	if b, err := os.ReadFile(FileToken(dir)); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
		return strings.TrimSpace(string(b)), nil
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	t := hex.EncodeToString(b)
	return t, scriviFile(FileToken(dir), []byte(t+"\n"), 0o600)
}

// Servi: l'API fino all'annullamento del contesto.
func Servi(ctx context.Context, o OpzioniServer) error {
	s := &server{dir: o.Dir, corse: map[string]*corsa{}, web: o.Web}
	mux := http.NewServeMux()
	s.rotte(mux)
	var servers []*http.Server
	errc := make(chan error, 2)
	// socket Unix
	sock := o.Socket
	if sock == "" {
		sock = filepath.Join(paths.DataDir(), "morrigan.sock")
	}
	if sock != "-" {
		if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
			return err
		}
		_ = os.Remove(sock)
		l, err := net.Listen("unix", sock)
		if err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(sock, 0o600)
		}
		hs := &http.Server{Handler: s.locale(mux), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, hs)
		go func() { errc <- hs.Serve(l) }()
		defer os.Remove(sock)
	}
	// porta TCP: token sempre, TLS fuori da 127.0.0.1
	indirizzoTCP := ""
	if o.TCP != "" {
		host, _, err := net.SplitHostPort(o.TCP)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
		if !loopback && (o.Cert == "" || o.Key == "") {
			return i18n.Errorf("a TCP port outside 127.0.0.1 needs TLS: --cert and --key")
		}
		tok, err := Token(o.Dir)
		if err != nil {
			return err
		}
		s.token = tok
		l, err := net.Listen("tcp", o.TCP)
		if err != nil {
			return err
		}
		indirizzoTCP = l.Addr().String()
		hs := &http.Server{Handler: s.conToken(mux), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, hs)
		go func() {
			if o.Cert != "" {
				errc <- hs.ServeTLS(l, o.Cert, o.Key)
			} else {
				errc <- hs.Serve(l)
			}
		}()
		fmt.Fprintln(os.Stderr, i18n.Sprintf("API on %s (token in %s)", indirizzoTCP, FileToken(o.Dir)))
	}
	if sock != "-" {
		fmt.Fprintln(os.Stderr, i18n.Sprintf("API on %s", sock))
	}
	if o.Pronto != nil {
		o.Pronto(sock, indirizzoTCP)
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	// si annullano le esecuzioni e si chiude
	s.mu.Lock()
	for _, c := range s.corse {
		if c.annulla != nil {
			c.annulla()
		}
	}
	s.mu.Unlock()
	fine, annulla := context.WithTimeout(context.Background(), 5*time.Second)
	defer annulla()
	for _, hs := range servers {
		_ = hs.Shutdown(fine)
	}
	return nil
}

// locale: sul socket Unix non serve il token.
func (s *server) locale(h http.Handler) http.Handler { return h }

// conToken: Authorization: Bearer TOKEN per tutto /v1/.
func (s *server) conToken(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// il token serve per l'API; la pagina web (statica, senza dati) no
		if !strings.HasPrefix(r.URL.Path, "/v1/") {
			h.ServeHTTP(w, r)
			return
		}
		t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			scriviErrore(w, http.StatusUnauthorized, i18n.Errorf("missing or wrong token"))
			return
		}
		h.ServeHTTP(w, r)
	})
}

func scriviJSON(w http.ResponseWriter, stato int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(stato)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func scriviErrore(w http.ResponseWriter, stato int, err error) {
	scriviJSON(w, stato, map[string]string{"error": err.Error()})
}

func leggiJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func (s *server) rotte(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/perimeters", func(w http.ResponseWriter, r *http.Request) {
		scriviJSON(w, 200, Perimeters(s.dir))
	})
	salvaPer := func(w http.ResponseWriter, r *http.Request, nome string) {
		var p Perimeter
		if err := leggiJSON(r, &p); err != nil {
			scriviErrore(w, 400, err)
			return
		}
		if nome != "" {
			p.Name = nome
		}
		// la conferma dei moduli attivi si dà nella finestra o da riga di
		// comando, non dall'API: resta quella che c'era
		p.ActiveConfirmed = false
		if old, err := LoadPerimeter(s.dir, p.Name); err == nil {
			p.ActiveConfirmed = old.ActiveConfirmed
		}
		if err := SavePerimeter(s.dir, &p); err != nil {
			scriviErrore(w, 400, err)
			return
		}
		scriviJSON(w, 200, p)
	}
	mux.HandleFunc("POST /v1/perimeters", func(w http.ResponseWriter, r *http.Request) { salvaPer(w, r, "") })
	mux.HandleFunc("PUT /v1/perimeters/{nome}", func(w http.ResponseWriter, r *http.Request) { salvaPer(w, r, r.PathValue("nome")) })
	mux.HandleFunc("GET /v1/perimeters/{nome}", func(w http.ResponseWriter, r *http.Request) {
		p, err := LoadPerimeter(s.dir, r.PathValue("nome"))
		if err != nil {
			scriviErrore(w, 404, err)
			return
		}
		scriviJSON(w, 200, p)
	})
	mux.HandleFunc("DELETE /v1/perimeters/{nome}", func(w http.ResponseWriter, r *http.Request) {
		if err := DeletePerimeter(s.dir, r.PathValue("nome")); err != nil {
			scriviErrore(w, 404, err)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /v1/recipes", func(w http.ResponseWriter, r *http.Request) {
		scriviJSON(w, 200, map[string]any{"recipes": Recipes(s.dir), "state": StatiRecipe()})
	})
	salvaRec := func(w http.ResponseWriter, r *http.Request, nome string) {
		var rc Recipe
		if err := leggiJSON(r, &rc); err != nil {
			scriviErrore(w, 400, err)
			return
		}
		if nome != "" {
			rc.Name = nome
		}
		if err := SaveRecipe(s.dir, &rc); err != nil {
			scriviErrore(w, 400, err)
			return
		}
		scriviJSON(w, 200, rc)
	}
	mux.HandleFunc("POST /v1/recipes", func(w http.ResponseWriter, r *http.Request) { salvaRec(w, r, "") })
	mux.HandleFunc("PUT /v1/recipes/{nome}", func(w http.ResponseWriter, r *http.Request) { salvaRec(w, r, r.PathValue("nome")) })
	mux.HandleFunc("GET /v1/recipes/{nome}", func(w http.ResponseWriter, r *http.Request) {
		rc, err := LoadRecipe(s.dir, r.PathValue("nome"))
		if err != nil {
			scriviErrore(w, 404, err)
			return
		}
		scriviJSON(w, 200, rc)
	})
	mux.HandleFunc("DELETE /v1/recipes/{nome}", func(w http.ResponseWriter, r *http.Request) {
		if err := DeleteRecipe(s.dir, r.PathValue("nome")); err != nil {
			scriviErrore(w, 404, err)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /v1/runs", s.avvia)
	mux.HandleFunc("GET /v1/runs", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		l := make([]corsa, 0, len(s.corse))
		for _, c := range s.corse {
			l = append(l, *c)
		}
		s.mu.Unlock()
		sort.Slice(l, func(i, j int) bool { return l[i].Started.After(l[j].Started) })
		scriviJSON(w, 200, l)
	})
	mux.HandleFunc("GET /v1/runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		c, ok := s.corse[r.PathValue("id")]
		var x corsa
		if ok {
			x = *c
		}
		s.mu.Unlock()
		if !ok {
			scriviErrore(w, 404, i18n.Errorf("run %s not found", r.PathValue("id")))
			return
		}
		scriviJSON(w, 200, x)
	})
	mux.HandleFunc("DELETE /v1/runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		c, ok := s.corse[r.PathValue("id")]
		if ok && c.annulla != nil {
			c.annulla()
		}
		s.mu.Unlock()
		if !ok {
			scriviErrore(w, 404, i18n.Errorf("run %s not found", r.PathValue("id")))
			return
		}
		w.WriteHeader(202)
	})
	mux.HandleFunc("GET /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		h, err := audit.History()
		if err != nil {
			scriviErrore(w, 500, err)
			return
		}
		kind, da := r.URL.Query().Get("kind"), dataDa(r)
		out := []audit.Summary{}
		for _, x := range h {
			if (kind == "" || x.Kind == kind) && !x.Started.Before(da) {
				out = append(out, x)
			}
		}
		scriviJSON(w, 200, out)
	})
	mux.HandleFunc("GET /v1/scans/{id}", func(w http.ResponseWriter, r *http.Request) {
		x, err := audit.Load(r.PathValue("id"))
		if err != nil {
			scriviErrore(w, 404, err)
			return
		}
		scriviJSON(w, 200, x)
	})
	mux.HandleFunc("GET /v1/scans/{id}/report", func(w http.ResponseWriter, r *http.Request) {
		x, err := audit.Load(r.PathValue("id"))
		if err != nil {
			scriviErrore(w, 404, err)
			return
		}
		if r.URL.Query().Get("format") == "json" {
			b, _ := audit.ReportJSON(x)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
			return
		}
		b, err := audit.ReportHTML(x)
		if err != nil {
			scriviErrore(w, 500, err)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /v1/findings", s.rilievi)
	mux.HandleFunc("GET /v1/modules", func(w http.ResponseWriter, r *http.Request) {
		var p *Perimeter
		if n := r.URL.Query().Get("perimeter"); n != "" {
			var err error
			if p, err = LoadPerimeter(s.dir, n); err != nil {
				scriviErrore(w, 404, err)
				return
			}
		}
		scriviJSON(w, 200, StatoModuli(s.dir, p))
	})
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, r *http.Request) { scriviJSON(w, 200, Keys(s.dir)) })
	mux.HandleFunc("GET /v1/schemas/{nome}", func(w http.ResponseWriter, r *http.Request) {
		sc, ok := Schemi()[strings.TrimSuffix(r.PathValue("nome"), ".json")]
		if !ok {
			scriviErrore(w, 404, i18n.Errorf("schema %s not found", r.PathValue("nome")))
			return
		}
		w.Header().Set("Content-Type", "application/schema+json")
		_ = json.NewEncoder(w).Encode(sc)
	})
	mux.HandleFunc("GET /v1/export", func(w http.ResponseWriter, r *http.Request) {
		f, err := os.CreateTemp("", "morrigan-*.morrigan")
		if err != nil {
			scriviErrore(w, 500, err)
			return
		}
		f.Close()
		defer os.Remove(f.Name())
		if _, err := Esporta(s.dir, f.Name(), r.URL.Query()["perimeter"], r.URL.Query()["recipe"]); err != nil {
			scriviErrore(w, 400, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Content-Disposition", `attachment; filename="morrigan.morrigan"`)
		http.ServeFile(w, r, f.Name())
	})
	mux.HandleFunc("POST /v1/import", func(w http.ResponseWriter, r *http.Request) {
		pl, err := LeggiPacchetto(s.dir, io.LimitReader(r.Body, MaxPacchetto))
		if err != nil {
			scriviErrore(w, 400, err)
			return
		}
		if r.URL.Query().Get("apply") == "true" {
			if err := Importa(s.dir, pl); err != nil {
				scriviErrore(w, 400, err)
				return
			}
		}
		scriviJSON(w, 200, pl)
	})
	if s.web {
		sotto, _ := fs.Sub(fileWeb, "web")
		mux.Handle("GET /", http.FileServer(http.FS(sotto)))
	}
}

func dataDa(r *http.Request) time.Time {
	if v := r.URL.Query().Get("since"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			return t
		}
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
	}
	return time.Time{}
}

// richiesta di esecuzione
type richiestaCorsa struct {
	Recipe    string   `json:"recipe"`
	Kind      string   `json:"kind"`
	Perimeter string   `json:"perimeter"`
	Target    string   `json:"target"`
	Modules   []string `json:"modules"`
	Active    bool     `json:"active"`
	Days      int      `json:"days"`
}

func (s *server) avvia(w http.ResponseWriter, r *http.Request) {
	var q richiestaCorsa
	if err := leggiJSON(r, &q); err != nil {
		scriviErrore(w, 400, err)
		return
	}
	// controlli prima di partire: perimetro, recipe, tipo
	switch {
	case q.Recipe != "":
		rc, err := LoadRecipe(s.dir, q.Recipe)
		if err != nil {
			scriviErrore(w, 404, err)
			return
		}
		if rc.Kind == audit.KindExternal && rc.Perimeter == "" && q.Perimeter == "" {
			scriviErrore(w, 400, i18n.Errorf("recipe %s has no perimeter: choose one", rc.Name))
			return
		}
		q.Kind = rc.Kind
	case q.Kind == audit.KindExternal:
		if _, err := LoadPerimeter(s.dir, q.Perimeter); err != nil {
			scriviErrore(w, 400, err)
			return
		}
	case q.Kind == audit.KindAccess:
	default:
		// dall'API solo superficie esterna (nel perimetro), accessi e recipe:
		// niente port scan su bersagli qualsiasi
		scriviErrore(w, 400, i18n.Errorf("the API runs only external, access and recipes (kind %s)", q.Kind))
		return
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	ctx, annulla := context.WithCancel(context.Background())
	c := &corsa{ID: hex.EncodeToString(b), Kind: q.Kind, Recipe: q.Recipe, Target: q.Perimeter + q.Target, State: "running", Started: time.Now(), annulla: annulla}
	s.mu.Lock()
	s.corse[c.ID] = c
	// si tengono le ultime 100 esecuzioni finite
	if len(s.corse) > 100 {
		var vecchia *corsa
		for _, x := range s.corse {
			if x.State != "running" && (vecchia == nil || x.Started.Before(vecchia.Started)) {
				vecchia = x
			}
		}
		if vecchia != nil {
			delete(s.corse, vecchia.ID)
		}
	}
	s.mu.Unlock()
	avanza := func(p float64, t string) {
		s.mu.Lock()
		c.Percent, c.Task = p, t
		s.mu.Unlock()
	}
	go func() {
		var sc *audit.Scan
		var err error
		if q.Recipe != "" {
			sc, err = RunRecipe(ctx, s.dir, q.Recipe, OpzioniRecipe{Perimeter: q.Perimeter, Progress: avanza})
		} else {
			o := audit.Options{Kind: q.Kind, Target: q.Perimeter + q.Target, Modules: q.Modules, Active: q.Active, Dir: s.dir, Progress: avanza}
			if q.Days > 0 {
				o.Since = time.Now().AddDate(0, 0, -q.Days)
			}
			sc, err = audit.Run(ctx, o)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		c.Finished, c.annulla = time.Now(), nil
		if sc != nil {
			c.ScanID = sc.ID
		}
		switch {
		case ctx.Err() != nil:
			c.State = "cancelled"
		case err != nil:
			c.State, c.Error = "error", err.Error()
		default:
			c.State, c.Percent = "done", 100
		}
	}()
	scriviJSON(w, 202, c)
}

// un rilievo con lo scan da cui viene e il testo nella lingua attiva
type rilievoAPI struct {
	ScanID   string        `json:"scan_id"`
	Kind     string        `json:"kind"`
	Target   string        `json:"target"`
	Time     time.Time     `json:"time"`
	Finding  audit.Finding `json:"finding"`
	Text     string        `json:"text"`
	Fix      string        `json:"fix,omitempty"`
	Severity string        `json:"severity"`
}

// rilievi: quelli dell'ultimo scan di ogni serie (filtri: severity, since, kind).
func (s *server) rilievi(w http.ResponseWriter, r *http.Request) {
	h, err := audit.History()
	if err != nil {
		scriviErrore(w, 500, err)
		return
	}
	gravi := map[string]bool{}
	for _, g := range strings.Split(r.URL.Query().Get("severity"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			gravi[g] = true
		}
	}
	kind, da := r.URL.Query().Get("kind"), dataDa(r)
	// l'ultimo di ogni serie (tipo e bersaglio): lo storico è dal più nuovo
	ultimo := map[string]audit.Summary{}
	for _, x := range h {
		if x.Error != "" || (kind != "" && x.Kind != kind) || x.Started.Before(da) {
			continue
		}
		if _, c := ultimo[x.Kind+"|"+x.Target]; !c {
			ultimo[x.Kind+"|"+x.Target] = x
		}
	}
	out := []rilievoAPI{}
	for _, x := range ultimo {
		sc, err := audit.Load(x.ID)
		if err != nil {
			continue
		}
		for _, f := range sc.Findings {
			if len(gravi) > 0 && !gravi[f.Severity] {
				continue
			}
			fix := i18n.T("ui.mr_fix_" + f.Check)
			if strings.HasPrefix(fix, "ui.") {
				fix = ""
			}
			out = append(out, rilievoAPI{ScanID: sc.ID, Kind: sc.Kind, Target: sc.Target, Time: sc.Started, Finding: f,
				Text: audit.FindingText(f), Fix: fix, Severity: f.Severity})
		}
	}
	peso := map[string]int{audit.Critical: 0, audit.Warning: 1, audit.Info: 2, audit.OK: 3}
	sort.SliceStable(out, func(i, j int) bool {
		if peso[out[i].Severity] != peso[out[j].Severity] {
			return peso[out[i].Severity] < peso[out[j].Severity]
		}
		return out[i].Time.After(out[j].Time)
	})
	scriviJSON(w, 200, out)
}
