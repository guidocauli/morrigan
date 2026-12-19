// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Verifica dei rilievi e prove allegate. La verifica rifà lo scan che ha
// trovato il rilievo, stretto sulla sua porta quando è una porta: dentro
// l'incarico attivo passa per perimetro e regole, e il suo esito aggiorna il
// rilievo (ritrovato: prova in più, o riaperto se era risolto; non più
// trovato: assente, e verificato se era risolto). Solo controlli: gli
// script di nmap restano quelli sicuri dei profili footprint e vuln.

package engage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
)

var rePortaRisorsa = regexp.MustCompile(`^(.+):(\d{1,5})/(tcp|udp|sctp)$`)

// RetestOptions: lo scan che verifica un rilievo.
func RetestOptions(f *Finding) (audit.Options, error) {
	var o audit.Options
	// lo scan dell'ultima prova, se c'è ancora
	for i := len(f.Evidence) - 1; i >= 0; i-- {
		if f.Evidence[i].Scan == "" {
			continue
		}
		if sc, err := audit.Load(f.Evidence[i].Scan); err == nil {
			o = audit.Options{Kind: sc.Kind, Target: sc.Target, Profile: sc.Profile, Ports: sc.Ports, Privileged: sc.Privileged}
			break
		}
	}
	host := f.Asset
	if m := rePortaRisorsa.FindStringSubmatch(f.Asset); m != nil {
		// una porta: lo scan di quella porta
		host = strings.Trim(m[1], "[]")
		pr := map[string]string{"tcp": "T:", "udp": "U:", "sctp": "S:"}[m[3]]
		o.Kind, o.Target, o.Ports = audit.KindPorts, host, pr+m[2]
		if o.Profile == "" || o.Profile == audit.ProfileDiscovery || o.Profile == audit.ProfileQuick {
			o.Profile = audit.ProfileFootprint
		}
		if f.Check == "p_vuln" {
			o.Profile = audit.ProfileVuln
		}
		return o, nil
	}
	if o.Kind == "" {
		// un rilievo scritto a mano su un host: footprint dell'host
		if h := strings.TrimSpace(host); h != "" && !strings.ContainsAny(h, " |") && (f.Source == "manual" || f.Source == audit.KindPorts) {
			return audit.Options{Kind: audit.KindPorts, Target: h, Profile: audit.ProfileFootprint}, nil
		}
		return o, i18n.Errorf("the finding %s cannot be verified by a scan: verify it by hand and add the evidence", f.ID)
	}
	if o.Kind == audit.KindPorts && f.Asset != "" && !strings.ContainsAny(f.Asset, " |") {
		// le note dell'host: lo scan dell'host
		o.Target = f.Asset
	}
	return o, nil
}

// FindFinding: un rilievo per numero.
func FindFinding(id, fid string) (*Finding, error) {
	l, err := Findings(id)
	if err != nil {
		return nil, err
	}
	for _, f := range l {
		if f.ID == fid {
			return f, nil
		}
	}
	return nil, i18n.Errorf("no finding %s", fid)
}

// MaxAllegato: la dimensione massima di un file allegato.
const MaxAllegato = 200 << 20

// AttachEvidence allega un file a un rilievo: lo copia nella cartella
// dell'incarico (evidence/F-0001/) e ne registra l'impronta.
func AttachEvidence(id, fid, percorso, nota string) (*Evidence, error) {
	if _, err := FindFinding(id, fid); err != nil {
		return nil, err
	}
	in, err := os.Open(percorso)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, i18n.Errorf("%s is not a regular file", percorso)
	}
	if fi.Size() > MaxAllegato {
		return nil, i18n.Errorf("%s is too large (at most %d MB)", percorso, MaxAllegato>>20)
	}
	ora := time.Now()
	nome := ora.Format("20060102-150405") + "-" + pulisciNome(filepath.Base(percorso))
	rel := filepath.Join("evidence", fid, nome)
	dest := filepath.Join(dir(id), rel)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return nil, err
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if e := out.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(dest)
		return nil, err
	}
	ev := Evidence{Time: ora, Text: strings.TrimSpace(nota), File: filepath.ToSlash(rel), SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}
	if ev.Text == "" {
		ev.Text = filepath.Base(percorso)
	}
	err = modifica(id, func(l []*Finding) ([]*Finding, error) {
		for _, f := range l {
			if f.ID == fid {
				f.Evidence = append(f.Evidence, ev)
				f.Updated = ora
			}
		}
		return l, registra(id, Action{Action: ActEvidence, Finding: fid, Detail: ev.Text,
			Data: map[string]string{"file": ev.File, "sha256": ev.SHA256, "size": fmt.Sprint(n)}})
	})
	if err != nil {
		_ = os.Remove(dest)
		return nil, err
	}
	return &ev, nil
}

// EvidencePath: il percorso di un file allegato.
func EvidencePath(id string, e Evidence) string {
	return filepath.Join(dir(id), filepath.FromSlash(e.File))
}

// VerifyEvidence ricalcola l'impronta di un allegato.
func VerifyEvidence(id string, e Evidence) error {
	f, err := os.Open(EvidencePath(id, e))
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		return i18n.Errorf("the attached file %s has changed: its fingerprint does not match", e.File)
	}
	return nil
}

func pulisciNome(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '/' || r == '\\' || r == ':' || r < 32 {
			b.WriteRune('_')
		} else {
			b.WriteRune(r)
		}
	}
	n := b.String()
	if len([]rune(n)) > 80 {
		n = string([]rune(n)[:80])
	}
	if n == "" || n == "." || n == ".." {
		n = "file"
	}
	return n
}
