// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Il registro delle azioni di un incarico: una riga JSON per azione, in
// sola aggiunta. Ogni riga porta l'impronta SHA-256 della precedente e la
// sua, così Verify trova una riga tolta, cambiata o spostata. Non è una
// firma: chi può scrivere il file può anche ricalcolare la catena, ma una
// modifica fatta a mano o da un programma che non la conosce si vede.

package engage

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// Azioni del registro.
const (
	ActCreate   = "create"   // incarico creato
	ActEdit     = "edit"     // incarico modificato
	ActScope    = "scope"    // perimetro cambiato
	ActUse      = "use"      // incarico reso attivo
	ActLeave    = "leave"    // incarico non più attivo
	ActClose    = "close"    // incarico chiuso
	ActReopen   = "reopen"   // incarico riaperto
	ActPause    = "pause"    // incarico sospeso: scan fermati
	ActResume   = "resume"   // incarico ripreso
	ActScan     = "scan"     // scan eseguito
	ActRefused  = "refused"  // scan rifiutato (fuori perimetro o periodo)
	ActFinding  = "finding"  // rilievo creato o cambiato
	ActNote     = "note"     // nota dell'operatore
	ActReport   = "report"   // report prodotto
	ActEvidence = "evidence" // prova allegata
)

// Action è una riga del registro.
type Action struct {
	Seq      int               `json:"seq"`
	Time     time.Time         `json:"time"`
	Operator string            `json:"operator"`
	Action   string            `json:"action"`
	Kind     string            `json:"kind,omitempty"` // tipo di scan
	Target   string            `json:"target,omitempty"`
	Scan     string            `json:"scan,omitempty"`
	Finding  string            `json:"finding,omitempty"`
	Detail   string            `json:"detail,omitempty"`
	Data     map[string]string `json:"data,omitempty"`
	Prev     string            `json:"prev"`
	Hash     string            `json:"hash"`
}

func logPath(id string) string { return filepath.Join(dir(id), "log.jsonl") }

// impronta della riga: il JSON della riga senza il campo hash
func impronta(a Action) (string, error) {
	a.Hash = ""
	b, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// Record aggiunge un'azione al registro dell'incarico.
func Record(id string, a Action) error {
	if !ValidID(id) {
		return i18n.Errorf("invalid engagement id: %s (lowercase letters, digits, . _ -)", id)
	}
	if err := os.MkdirAll(dir(id), 0o700); err != nil {
		return err
	}
	return conLucchetto(id, func() error { return registra(id, a) })
}

// registra scrive l'azione; chi chiama tiene già il lucchetto
func registra(id string, a Action) error {
	ultima, err := ultimaAzione(id)
	if err != nil {
		return err
	}
	a.Seq = ultima.Seq + 1
	a.Prev = ultima.Hash
	if a.Time.IsZero() {
		a.Time = time.Now()
	}
	a.Time = a.Time.UTC().Truncate(time.Millisecond)
	if a.Operator == "" {
		a.Operator = Operatore()
	}
	if a.Hash, err = impronta(a); err != nil {
		return err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(logPath(id), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// l'ultima riga del registro (vuota se non ce ne sono)
func ultimaAzione(id string) (Action, error) {
	b, err := os.ReadFile(logPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return Action{}, nil
	}
	if err != nil {
		return Action{}, err
	}
	b = bytes.TrimRight(b, "\n")
	if len(b) == 0 {
		return Action{}, nil
	}
	if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
		b = b[i+1:]
	}
	var a Action
	if err := json.Unmarshal(b, &a); err != nil {
		return Action{}, i18n.Errorf("the action log of %s is damaged at the end: %v", id, err)
	}
	return a, nil
}

// Log legge il registro, dalla prima azione.
func Log(id string) ([]Action, error) {
	f, err := os.Open(logPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var l []Action
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var a Action
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			return l, i18n.Errorf("line %d of the action log cannot be read: %v", len(l)+1, err)
		}
		l = append(l, a)
	}
	return l, sc.Err()
}

// Verify controlla la catena del registro: il numero di azioni e la prima
// riga che non torna (0 se è tutto a posto).
func Verify(id string) (n int, rotta int, err error) {
	l, err := Log(id)
	if err != nil {
		return len(l), len(l) + 1, err
	}
	prev := ""
	for i, a := range l {
		h, e := impronta(a)
		switch {
		case e != nil:
			return len(l), i + 1, e
		case a.Seq != i+1:
			return len(l), i + 1, i18n.Errorf("line %d: sequence number %d instead of %d (a line was removed or moved)", i+1, a.Seq, i+1)
		case a.Prev != prev:
			return len(l), i + 1, i18n.Errorf("line %d: it does not follow the previous one (a line was removed, added or changed)", i+1)
		case a.Hash != h:
			return len(l), i + 1, i18n.Errorf("line %d: the content does not match its fingerprint (the line was changed)", i+1)
		}
		prev = a.Hash
	}
	return len(l), 0, nil
}
