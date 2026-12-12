// Package i18n: testi di Morrigan per chiave, un file TOML per lingua.
//
// I cataloghi Default sono incorporati (lang/*.toml). Un utente può
// aggiungere o correggere una lingua in <configurazione>/lang/<codice>.toml:
// le sue chiavi vincono su quelle di serie. Se una chiave manca nella lingua
// scelta si usa l'inglese, poi la chiave stessa.
//
// Morrigan — Guido Cauli <guido.cauli@gmail.com>
// Licenza GPL-3.0
package i18n

import (
	"embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

//go:embed lang/*.toml
var builtin embed.FS

// Riserva è la lingua usata quando una chiave manca.
const Fallback = "en"

var (
	mu       sync.RWMutex
	language = Fallback
	catalogs = map[string]map[string]string{}
	userDir  string
)

// appiattisci trasforma tabelle annidate in chiavi puntate: [ui] a = "x" -> "ui.a".
func flatten(prefix string, m map[string]any, out map[string]string) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch t := v.(type) {
		case string:
			out[key] = t
		case map[string]any:
			flatten(key, t, out)
		}
	}
}

func decode(text string) (map[string]string, error) {
	var m map[string]any
	if _, err := toml.Decode(text, &m); err != nil {
		return nil, err
	}
	out := map[string]string{}
	flatten("", m, out)
	return out, nil
}

func validCode(c string) bool {
	if len(c) < 2 || len(c) > 8 {
		return false
	}
	for _, r := range c {
		if !(r >= 'a' && r <= 'z' || r == '_') {
			return false
		}
	}
	return true
}

// catalogo carica (una volta) la lingua indicata, unendo serie e utente.
func catalog(code string) map[string]string {
	mu.RLock()
	c, ok := catalogs[code]
	mu.RUnlock()
	if ok {
		return c
	}
	c = map[string]string{}
	if b, err := builtin.ReadFile("lang/" + code + ".toml"); err == nil {
		if m, err := decode(string(b)); err == nil {
			for k, v := range m {
				c[k] = v
			}
		}
	}
	if userDir != "" && validCode(code) {
		if b, err := os.ReadFile(filepath.Join(userDir, code+".toml")); err == nil {
			if m, err := decode(string(b)); err == nil {
				for k, v := range m {
					c[k] = v
				}
			}
		}
	}
	mu.Lock()
	catalogs[code] = c
	mu.Unlock()
	return c
}

// DaAmbiente ricava il codice lingua da LC_ALL, LC_MESSAGES o LANG
// (es. "it_IT.UTF-8" -> "it").
func FromEnv() string {
	for _, v := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		s := os.Getenv(v)
		if s == "" || s == "C" || s == "POSIX" {
			continue
		}
		s = strings.ToLower(s)
		if i := strings.IndexAny(s, "_.@"); i > 0 {
			s = s[:i]
		}
		if validCode(s) {
			return s
		}
	}
	return Fallback
}

// Imposta sceglie la lingua attiva e la cartella delle lingue utente.
// Se la lingua non esiste si usa la riserva.
func Set(code, userLangDir string) {
	mu.Lock()
	userDir = userLangDir
	catalogs = map[string]map[string]string{}
	mu.Unlock()
	if !Exists(code) {
		code = Fallback
	}
	mu.Lock()
	language = code
	mu.Unlock()
}

// Attiva restituisce il codice della lingua in uso.
func Activate() string {
	mu.RLock()
	defer mu.RUnlock()
	return language
}

// Esiste dice se per il codice c'è almeno un catalogo.
func Exists(code string) bool {
	if !validCode(code) {
		return false
	}
	return len(catalog(code)) > 0
}

// Disponibili elenca le lingue di serie e dell'utente.
func Available() []string {
	set := map[string]bool{}
	entries, _ := fs.ReadDir(builtin, "lang")
	for _, v := range entries {
		set[strings.TrimSuffix(v.Name(), ".toml")] = true
	}
	mu.RLock()
	d := userDir
	mu.RUnlock()
	if d != "" {
		m, _ := filepath.Glob(filepath.Join(d, "*.toml"))
		for _, p := range m {
			c := strings.TrimSuffix(filepath.Base(p), ".toml")
			if validCode(c) {
				set[c] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// T restituisce il testo della chiave nella lingua attiva, con i segnaposto
// riempiti da args.
func T(key string, args ...any) string {
	text, ok := catalog(Activate())[key]
	if !ok {
		text, ok = catalog(Fallback)[key]
	}
	if !ok {
		text = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(text, adatta(text, args)...)
	}
	return text
}

// adatta: i testi dei cataloghi usano %s anche per i numeri (li scrivono
// così le interfacce in QML): dove il verbo è %s un numero diventa testo.
func adatta(text string, args []any) []any {
	var out []any
	n := 0
	for i := 0; i < len(text) && n < len(args); i++ {
		if text[i] != '%' {
			continue
		}
		j := i + 1
		for j < len(text) && strings.IndexByte("+-# 0123456789.", text[j]) >= 0 {
			j++
		}
		if j >= len(text) {
			break
		}
		if text[j] == '%' {
			i = j
			continue
		}
		if text[j] == 's' {
			switch args[n].(type) {
			case int, int64, int32, uint, uint64, float64, float32:
				if out == nil {
					out = append([]any(nil), args...)
				}
				out[n] = fmt.Sprint(args[n])
			}
		}
		n++
		i = j
	}
	if out == nil {
		out = args
	}
	// argomenti in più di quanti il testo ne usa: si lasciano (niente %!(EXTRA))
	if n < len(out) && strings.Contains(text, "%") {
		out = out[:n]
	}
	return out
}

// E è T che restituisce un errore.
func E(key string, args ...any) error {
	return fmt.Errorf("%s", T(key, args...))
}

// Tutti restituisce il catalogo completo di una lingua, con le chiavi mancanti
// riempite dalla riserva: è quello che la shell carica all'avvio.
func All(code string) map[string]string {
	out := map[string]string{}
	for k, v := range catalog(Fallback) {
		out[k] = v
	}
	for k, v := range catalog(code) {
		out[k] = v
	}
	return out
}

// Nome restituisce il nome di una lingua scritto in quella lingua
// (chiave lingua.nome del suo catalogo), oppure il codice.
func Name(code string) string {
	if n, ok := catalog(code)["language.name"]; ok {
		return n
	}
	return code
}

// Msg traduce un messaggio scritto in inglese: il testo è la chiave nella
// sezione [msg] del catalogo; senza traduzione resta in inglese.
func Msg(text string) string {
	if t, ok := catalog(Activate())["msg."+text]; ok && t != "" {
		return t
	}
	return text
}

// Errorf è fmt.Errorf con il formato (inglese) tradotto.
func Errorf(format string, args ...any) error { return fmt.Errorf(Msg(format), args...) }

// Sprintf è fmt.Sprintf con il formato (inglese) tradotto.
func Sprintf(format string, args ...any) string { return fmt.Sprintf(Msg(format), args...) }

// Printf è fmt.Printf con il formato (inglese) tradotto.
func Printf(format string, args ...any) { fmt.Printf(Msg(format), args...) }

// Fprintf è fmt.Fprintf con il formato (inglese) tradotto.
func Fprintf(w io.Writer, format string, args ...any) { fmt.Fprintf(w, Msg(format), args...) }

// trPrimo traduce il primo argomento se è un testo.
func trPrimo(a []any) []any {
	if len(a) > 0 {
		if s, ok := a[0].(string); ok {
			a[0] = Msg(s)
		}
	}
	return a
}

// Println è fmt.Println con il primo argomento (inglese) tradotto.
func Println(a ...any) { fmt.Println(trPrimo(a)...) }

// Fprintln è fmt.Fprintln con il primo argomento (inglese) tradotto.
func Fprintln(w io.Writer, a ...any) { fmt.Fprintln(w, trPrimo(a)...) }

// Print è fmt.Print con il primo argomento (inglese) tradotto.
func Print(a ...any) { fmt.Print(trPrimo(a)...) }

// Fprint è fmt.Fprint con il primo argomento (inglese) tradotto.
func Fprint(w io.Writer, a ...any) { fmt.Fprint(w, trPrimo(a)...) }
