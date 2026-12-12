// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Esecuzione degli strumenti di scan (nmap, arp-scan). Senza privilegi si
// lanciano direttamente. Con i privilegi: su Linux e BSD con pkexec (o doas,
// sudo) attraverso una guardia in sh che li ferma quando chi li ha avviati
// chiude lo stdin (un processo di root non si ferma con un segnale
// dell'utente); su macOS con la finestra della password di osascript; su
// Windows con i diritti con cui gira Morrigan.

package audit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/guidocauli/morrigan/internal/i18n"
)

// la guardia (sh POSIX: bash, dash, sh di FreeBSD, ksh di OpenBSD): il
// programma parte con stdin vuoto; un sottoprocesso resta in lettura sullo
// stdin della guardia e, alla sua chiusura, ferma il programma
// (lo stdin passa per il descrittore 3: un comando in sottofondo avrebbe
// /dev/null come stdin)
const guardia = `exec 3<&0
"$@" </dev/null 3<&- & p=$!
( read -r _ <&3; kill "$p" 2>/dev/null ) >/dev/null 2>&1 &
w=$!
wait "$p"; s=$?
kill "$w" 2>/dev/null
exit "$s"`

// ErrDenied: autorizzazione di pkexec negata o annullata.
var ErrDenied = errors.New("authorization denied or cancelled")

// ErrCancelled: scan annullato.
var ErrCancelled = errors.New("scan cancelled")

// Find trova un programma nel PATH e nelle cartelle dove si installa di
// solito anche se non sono nel PATH: sbin (arp-scan su Debian), /usr/local
// e /opt/homebrew (BSD, macOS), Program Files (nmap su Windows).
func Find(prog string) (string, error) {
	if p, err := exec.LookPath(prog); err == nil {
		return p, nil
	}
	if runtime.GOOS == "windows" {
		for _, d := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
			if d == "" {
				continue
			}
			p := filepath.Join(d, strings.ToUpper(prog[:1])+prog[1:], prog+".exe")
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, nil
			}
		}
		return "", exec.ErrNotFound
	}
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/homebrew/sbin", "/opt/local/bin", "/opt/local/sbin"} {
		p := d + "/" + prog
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// Elevation: il programma che chiede i privilegi su questo sistema ("" se
// non c'è un modo: su Windows Morrigan va avviato come amministratore).
//
//	Linux, BSD  pkexec (finestra della password), poi doas, poi sudo
//	macOS       osascript (finestra della password di sistema)
func Elevation() string {
	switch runtime.GOOS {
	case "windows":
		return ""
	case "darwin":
		if _, err := exec.LookPath("osascript"); err == nil {
			return "osascript"
		}
		return ""
	}
	for _, p := range []string{"pkexec", "doas", "sudo"} {
		if _, err := Find(p); err == nil {
			return p
		}
	}
	return ""
}

// HavePkexec dice se si possono chiedere i privilegi.
func HavePkexec() bool { return Elevation() != "" }

// execTool esegue prog con args (prog trovato nel PATH), riga per riga su
// onLine, e restituisce l'uscita completa.
func execTool(ctx context.Context, priv bool, onLine func(string), prog string, args ...string) ([]byte, error) {
	path, err := Find(prog)
	if err != nil {
		return nil, i18n.Errorf("%s not installed", prog)
	}
	if priv && runtime.GOOS == "windows" && !Amministratore() {
		return nil, i18n.Errorf("privileged scans need Morrigan running as administrator")
	}
	if !priv || runtime.GOOS == "windows" {
		// senza privilegi (o su Windows, dove contano quelli con cui gira
		// Morrigan) il programma si ferma da qui
		return execDiretto(ctx, onLine, prog, path, args...)
	}
	if Amministratore() {
		return execDiretto(ctx, onLine, prog, path, args...)
	}
	el := Elevation()
	if el == "" {
		return nil, i18n.Errorf("no way to request privileges on this system (install pkexec, doas or sudo)")
	}
	if el == "osascript" {
		return execOsascript(ctx, onLine, prog, path, args...)
	}
	// Linux e BSD: la guardia gira come root e ferma il programma quando
	// Morrigan chiude il suo stdin
	shell, err := exec.LookPath("bash")
	if err != nil {
		if shell, err = exec.LookPath("sh"); err != nil {
			return nil, i18n.Errorf("%s not installed", "sh")
		}
	}
	argv := append([]string{"-c", guardia, "guardia", path}, args...)
	elp, _ := Find(el)
	var cmd *exec.Cmd
	switch el {
	case "sudo":
		// la password: dal programma di SUDO_ASKPASS (GUI) o dal terminale
		pre := []string{}
		if os.Getenv("SUDO_ASKPASS") != "" {
			pre = append(pre, "-A")
		}
		cmd = exec.Command(elp, append(append(pre, shell), argv...)...)
	default:
		cmd = exec.Command(elp, append([]string{shell}, argv...)...)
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

// execDiretto: il programma senza guardia, fermato dal contesto.
func execDiretto(ctx context.Context, onLine func(string), prog, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	nascondiFinestra(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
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
	if ctx.Err() != nil {
		return buf.Bytes(), ErrCancelled
	}
	if err != nil {
		return buf.Bytes(), erroreProgramma(prog, errBuf.String(), err)
	}
	return buf.Bytes(), nil
}

// execOsascript: macOS, il programma come amministratore con la finestra
// della password di sistema. L'uscita arriva tutta alla fine.
func execOsascript(ctx context.Context, onLine func(string), prog, path string, args ...string) ([]byte, error) {
	riga := citaSh(path)
	for _, a := range args {
		riga += " " + citaSh(a)
	}
	script := "do shell script " + citaAS(riga) + " with administrator privileges"
	cmd := exec.CommandContext(ctx, "osascript", "-e", script)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return out, ErrCancelled
	}
	if err != nil {
		// -128: l'utente ha annullato la finestra della password
		if strings.Contains(errBuf.String(), "-128") {
			return out, ErrDenied
		}
		return out, erroreProgramma(prog, errBuf.String(), err)
	}
	// osascript separa le righe con \r
	testo := strings.ReplaceAll(string(out), "\r", "\n")
	if onLine != nil {
		for _, l := range strings.Split(testo, "\n") {
			onLine(l)
		}
	}
	return []byte(testo), nil
}

func erroreProgramma(prog, stderr string, err error) error {
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = err.Error()
	}
	if i := strings.IndexByte(msg, '\n'); i > 0 {
		msg = msg[:i]
	}
	return errors.New(prog + ": " + msg)
}

// citaSh: un argomento per sh tra apici singoli.
func citaSh(a string) string { return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'" }

// citaAS: una stringa AppleScript tra virgolette.
func citaAS(a string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(a, `\`, `\\`), `"`, `\"`) + `"`
}
