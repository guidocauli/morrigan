// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Esecuzione degli strumenti di scan (nmap, arp-scan): con pkexec quando
// servono i privilegi di rete, sempre attraverso una guardia in bash che li
// ferma quando chi li ha avviati chiude lo stdin (annullamento o uscita).
// Un processo avviato con pkexec gira come root e non si può fermare con un
// segnale dall'utente: per questo la guardia.

package audit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// la guardia: il programma parte con stdin vuoto; un ciclo legge lo stdin
// della guardia e, alla sua chiusura, ferma il programma
// (lo stdin passa per il descrittore 3: un comando in sottofondo avrebbe
// /dev/null come stdin)
const guardia = `exec 3<&0
"$@" </dev/null 3<&- & p=$!
( while kill -0 "$p" 2>/dev/null; do
    read -r -t 1 _ <&3; s=$?
    if [ "$s" -ge 1 ] && [ "$s" -le 128 ]; then kill "$p" 2>/dev/null; break; fi
  done ) >/dev/null 2>&1 &
wait "$p"`

// ErrDenied: autorizzazione di pkexec negata o annullata.
var ErrDenied = errors.New("authorization denied or cancelled")

// ErrCancelled: scan annullato.
var ErrCancelled = errors.New("scan cancelled")

// Find trova un programma nel PATH e, per gli utenti che non le hanno nel
// PATH (Debian), nelle cartelle sbin (arp-scan sta in /usr/sbin).
func Find(prog string) (string, error) {
	if p, err := exec.LookPath(prog); err == nil {
		return p, nil
	}
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		p := d + "/" + prog
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// HavePkexec dice se si possono chiedere i privilegi.
func HavePkexec() bool {
	_, err := exec.LookPath("pkexec")
	return err == nil
}

// execTool esegue prog con args (prog trovato nel PATH), riga per riga su
// onLine, e restituisce l'uscita completa.
func execTool(ctx context.Context, priv bool, onLine func(string), prog string, args ...string) ([]byte, error) {
	path, err := Find(prog)
	if err != nil {
		return nil, i18n.Errorf("%s not installed", prog)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		return nil, i18n.Errorf("%s not installed", "bash")
	}
	argv := append([]string{"-c", guardia, "bash", path}, args...)
	var cmd *exec.Cmd
	if priv {
		pk, err := exec.LookPath("pkexec")
		if err != nil {
			return nil, i18n.Errorf("%s not installed", "pkexec")
		}
		cmd = exec.Command(pk, append([]string{bash}, argv...)...)
	} else {
		cmd = exec.Command(bash, argv...)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var once sync.Once
	chiudi := func() { once.Do(func() { stdin.Close() }) }
	fine := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			chiudi()
		case <-fine:
		}
	}()
	var buf bytes.Buffer
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		l := sc.Text()
		buf.WriteString(l)
		buf.WriteByte('\n')
		if onLine != nil {
			onLine(l)
		}
	}
	err = cmd.Wait()
	close(fine)
	chiudi()
	if ctx.Err() != nil {
		return buf.Bytes(), ErrCancelled
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && priv && (ee.ExitCode() == 126 || ee.ExitCode() == 127) && !strings.Contains(errBuf.String(), prog) {
			return buf.Bytes(), ErrDenied
		}
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		// la prima riga utile basta
		if i := strings.IndexByte(msg, '\n'); i > 0 {
			msg = msg[:i]
		}
		return buf.Bytes(), errors.New(prog + ": " + msg)
	}
	return buf.Bytes(), nil
}
