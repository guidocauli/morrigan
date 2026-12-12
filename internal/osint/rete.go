// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Le richieste alle fonti pubbliche: un client HTTP con cache su disco
// (una risposta resta valida un giorno, come per NVD), una pausa minima per
// fonte (i limiti dei piani gratuiti) e un nuovo tentativo dopo un 429.
// Le basi degli indirizzi si possono cambiare per le prove.

package osint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/paths"
)

// Basi delle fonti (le prove le puntano a un server locale).
var Basi = map[string]string{
	"certspotter": "https://api.certspotter.com",
	"crtsh":       "https://crt.sh",
	"ripestat":    "https://stat.ripe.net",
	"internetdb":  "https://internetdb.shodan.io",
	"censys":      "https://api.platform.censys.io",
	"hibp":        "https://haveibeenpwned.com",
}

// pausa minima tra due richieste alla stessa fonte
var pause = map[string]time.Duration{
	"certspotter": 1500 * time.Millisecond,
	"crtsh":       2 * time.Second,
	"ripestat":    200 * time.Millisecond,
	"internetdb":  500 * time.Millisecond,
	"censys":      1 * time.Second,
	"hibp":        6500 * time.Millisecond, // piano base: 10 richieste al minuto
}

// ErrNonTrovato: la fonte risponde 404 (per InternetDB: nessun dato sull'IP).
var ErrNonTrovato = errors.New("not found")

// ErrChiave: la fonte rifiuta la chiave (o ne vuole una).
var ErrChiave = errors.New("API key refused or missing")

// Version: la versione di Morrigan, per l'agente HTTP.
var Version = "dev"

// Rete: il client delle fonti.
type Rete struct {
	Client   *http.Client
	CacheDir string
	TTL      time.Duration
	Refresh  bool // ignora la cache
	mu       sync.Mutex
	ultima   map[string]time.Time
}

// NuovaRete: il client con i valori di default.
func NuovaRete() *Rete {
	return &Rete{
		Client:   &http.Client{Timeout: 40 * time.Second},
		CacheDir: filepath.Join(paths.CacheDir(), "osint"),
		TTL:      24 * time.Hour,
		ultima:   map[string]time.Time{},
	}
}

// aspetta la pausa della fonte
func (r *Rete) aspetta(ctx context.Context, fonte string) error {
	r.mu.Lock()
	p := pause[fonte]
	if r.ultima == nil {
		r.ultima = map[string]time.Time{}
	}
	t := r.ultima[fonte].Add(p)
	ora := time.Now()
	if t.Before(ora) {
		t = ora
	}
	r.ultima[fonte] = t
	r.mu.Unlock()
	select {
	case <-ctx.Done():
		return audit.ErrCancelled
	case <-time.After(time.Until(t)):
		return nil
	}
}

func (r *Rete) fileCache(chiave string) string {
	h := sha256.Sum256([]byte(chiave))
	return filepath.Join(r.CacheDir, hex.EncodeToString(h[:16])+".json")
}

// Richiesta: una GET o una POST JSON a una fonte.
type Richiesta struct {
	Fonte  string
	URL    string
	Header map[string]string // le chiavi API stanno qui, mai nella cache
	Body   any               // POST JSON se non nil
	// NoCache: risposte che non si salvano
	NoCache bool
}

// JSON esegue la richiesta e decodifica la risposta in out (con la cache).
func (r *Rete) JSON(ctx context.Context, q Richiesta, out any) error {
	b, err := r.Grezzo(ctx, q)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: %w", q.Fonte, err)
	}
	return nil
}

// Grezzo: il corpo della risposta.
func (r *Rete) Grezzo(ctx context.Context, q Richiesta) ([]byte, error) {
	chiave := q.URL
	if q.Body != nil {
		b, _ := json.Marshal(q.Body)
		chiave += "\n" + string(b)
	}
	fc := r.fileCache(chiave)
	if !r.Refresh && !q.NoCache && r.TTL > 0 {
		if fi, err := os.Stat(fc); err == nil && time.Since(fi.ModTime()) < r.TTL {
			if b, err := os.ReadFile(fc); err == nil {
				if bytes.Equal(b, []byte("404")) {
					return nil, ErrNonTrovato
				}
				return b, nil
			}
		}
	}
	salva := func(b []byte) {
		if !q.NoCache && r.TTL > 0 {
			_ = os.MkdirAll(r.CacheDir, 0o700)
			_ = os.WriteFile(fc, b, 0o600)
		}
	}
	for tentativo := 0; ; tentativo++ {
		if err := r.aspetta(ctx, q.Fonte); err != nil {
			return nil, err
		}
		b, stato, dopo, err := r.una(ctx, q)
		if err != nil {
			if ctx.Err() != nil {
				return nil, audit.ErrCancelled
			}
			return nil, fmt.Errorf("%s: %w", q.Fonte, err)
		}
		switch {
		case stato == http.StatusOK:
			salva(b)
			return b, nil
		case stato == http.StatusNotFound:
			salva([]byte("404"))
			return nil, ErrNonTrovato
		case (stato == http.StatusTooManyRequests || stato >= 500) && tentativo < 2:
			if dopo <= 0 || dopo > 60*time.Second {
				dopo = 10 * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, audit.ErrCancelled
			case <-time.After(dopo):
			}
		case stato == http.StatusUnauthorized || stato == http.StatusForbidden:
			return nil, fmt.Errorf("%s: %w (HTTP %d)", q.Fonte, ErrChiave, stato)
		default:
			msg := string(b)
			if len(msg) > 160 {
				msg = msg[:160]
			}
			return nil, fmt.Errorf("%s: HTTP %d %s", q.Fonte, stato, msg)
		}
	}
}

func (r *Rete) una(ctx context.Context, q Richiesta) ([]byte, int, time.Duration, error) {
	metodo := http.MethodGet
	var corpo io.Reader
	if q.Body != nil {
		b, err := json.Marshal(q.Body)
		if err != nil {
			return nil, 0, 0, err
		}
		metodo, corpo = http.MethodPost, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, q.URL, corpo)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("User-Agent", "Morrigan/"+Version+" (+https://github.com/guidocauli/morrigan)")
	req.Header.Set("Accept", "application/json")
	if q.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range q.Header {
		req.Header.Set(k, v)
	}
	res, err := r.Client.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, 0, 0, err
	}
	var dopo time.Duration
	if s := res.Header.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			dopo = time.Duration(n) * time.Second
		}
	}
	return b, res.StatusCode, dopo, nil
}

// Q: un parametro di query sicuro.
func Q(s string) string { return url.QueryEscape(s) }

func jsonDecode(b []byte, out any) error { return json.Unmarshal(b, out) }
