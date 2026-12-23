// Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
//
// Avvisi: i cambiamenti che contano di uno scan (gli stessi delle notifiche
// del desktop: dispositivi e host nuovi, porte aperte, rilievi nuovi, CVE
// critici, deviazioni dalla linea di base, indicatori trovati) mandati per
// posta (SMTP con STARTTLS o TLS) e a un webhook (JSON generico, Slack e
// Mattermost, Microsoft Teams). Per gli scan programmati, o per tutti.
// Configurazione in paths.ConfigDir()/alerts.json (file privato: contiene
// la password della posta, che si può dare anche con MORRIGAN_SMTP_PASSWORD).

package blue

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
	"github.com/guidocauli/morrigan/internal/i18n"
	"github.com/guidocauli/morrigan/internal/paths"
)

// Email: la posta degli avvisi.
type Email struct {
	Enabled  bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port,omitempty"`     // 587 (starttls), 465 (tls), 25
	Security string   `json:"security,omitempty"` // starttls (predefinito), tls, none
	User     string   `json:"user,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// Webhook: l'indirizzo che riceve gli avvisi.
type Webhook struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	Format  string `json:"format,omitempty"` // json (predefinito), slack, teams
}

// Alerts: la configurazione degli avvisi.
type Alerts struct {
	// MinSeverity: warning (ogni cambiamento che conta) o critical
	MinSeverity string `json:"min_severity,omitempty"`
	// AllScans: anche gli scan lanciati a mano (altrimenti solo i programmati)
	AllScans bool `json:"all_scans,omitempty"`
	// Errors: anche gli scan programmati falliti
	Errors  bool    `json:"errors,omitempty"`
	Email   Email   `json:"email"`
	Webhook Webhook `json:"webhook"`
}

// StatoAvvisi: l'ultimo invio.
type StatoAvvisi struct {
	Last  time.Time `json:"last,omitzero"`
	Scan  string    `json:"scan,omitempty"`
	Error string    `json:"error,omitempty"`
}

func alertsPath() string      { return filepath.Join(paths.ConfigDir(), "alerts.json") }
func statoAvvisiPath() string { return filepath.Join(paths.DataDir(), "alerts-state.json") }

// LoadAlerts legge la configurazione (vuota se manca).
func LoadAlerts() Alerts {
	var a Alerts
	if b, err := os.ReadFile(alertsPath()); err == nil {
		_ = json.Unmarshal(b, &a)
	}
	if a.MinSeverity == "" {
		a.MinSeverity = audit.Warning
	}
	return a
}

// SaveAlerts controlla e salva la configurazione.
func SaveAlerts(a Alerts) error {
	if a.MinSeverity != audit.Warning && a.MinSeverity != audit.Critical {
		return i18n.Errorf("minimum severity: warning or critical")
	}
	e := &a.Email
	e.Host, e.From = strings.TrimSpace(e.Host), strings.TrimSpace(e.From)
	var to []string
	for _, x := range e.To {
		for _, y := range strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
			to = append(to, y)
		}
	}
	e.To = to
	if e.Security == "" {
		e.Security = "starttls"
	}
	if e.Security != "starttls" && e.Security != "tls" && e.Security != "none" {
		return i18n.Errorf("mail security: starttls, tls or none")
	}
	if e.Enabled {
		if e.Host == "" || e.From == "" || len(e.To) == 0 {
			return i18n.Errorf("mail alerts need server, sender and at least one recipient")
		}
		for _, x := range append([]string{e.From}, e.To...) {
			if !strings.Contains(x, "@") || strings.ContainsAny(x, "\r\n<>") {
				return i18n.Errorf("invalid mail address: %s", x)
			}
		}
	}
	w := &a.Webhook
	w.URL = strings.TrimSpace(w.URL)
	if w.Format == "" {
		w.Format = "json"
	}
	if w.Format != "json" && w.Format != "slack" && w.Format != "teams" {
		return i18n.Errorf("webhook format: json, slack or teams")
	}
	if w.Enabled && !strings.HasPrefix(w.URL, "https://") && !strings.HasPrefix(w.URL, "http://") {
		return i18n.Errorf("the webhook address must start with https://")
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return err
	}
	return scriviJSON(alertsPath(), a)
}

// AlertState: l'ultimo invio.
func AlertState() StatoAvvisi {
	var s StatoAvvisi
	if b, err := os.ReadFile(statoAvvisiPath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// Messaggio: un avviso pronto da mandare.
type Messaggio struct {
	Titolo  string    `json:"title"`
	Righe   []string  `json:"lines"`
	Critico bool      `json:"critical"`
	Scan    string    `json:"scan,omitempty"`
	Kind    string    `json:"kind,omitempty"`
	Target  string    `json:"target,omitempty"`
	Machine string    `json:"machine,omitempty"`
	Time    time.Time `json:"time"`
}

// MessaggioScan: l'avviso di uno scan, se ce n'è uno da mandare.
func MessaggioScan(a Alerts, s *audit.Scan) (*Messaggio, bool) {
	if !a.AllScans && !s.Scheduled {
		return nil, false
	}
	m := &Messaggio{Scan: s.ID, Kind: s.Kind, Target: s.Target, Machine: s.Machine, Time: s.Finished}
	if s.Error != "" {
		if !a.Errors || !s.Scheduled {
			return nil, false
		}
		m.Titolo = i18n.T("ui.blue_avviso_errore", audit.KindName(s.Kind), s.Target)
		m.Righe = []string{s.Error}
		return m, true
	}
	righe, critica := audit.ChangeLines(s)
	if s.Changes == nil {
		// il primo scan della serie non ha cambiamenti: contano i rilievi
		for _, f := range s.Findings {
			if f.Severity == audit.Critical || f.Severity == audit.Warning {
				critica = critica || f.Severity == audit.Critical
				righe = append(righe, audit.FindingText(f))
			}
		}
	}
	if len(righe) == 0 || (a.MinSeverity == audit.Critical && !critica) {
		return nil, false
	}
	m.Titolo = i18n.T("ui.mr_notif_titolo", audit.KindName(s.Kind), s.Target)
	m.Righe, m.Critico = righe, critica
	return m, true
}

// Invia manda l'avviso a tutti i canali accesi.
func Invia(ctx context.Context, a Alerts, m *Messaggio) error {
	var errs []string
	if a.Email.Enabled {
		if err := inviaPosta(a.Email, m); err != nil {
			errs = append(errs, "mail: "+err.Error())
		}
	}
	if a.Webhook.Enabled {
		if err := inviaWebhook(ctx, a.Webhook, m); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func testoMessaggio(m *Messaggio) string {
	var b strings.Builder
	b.WriteString(m.Titolo + "\n\n")
	for _, r := range m.Righe {
		b.WriteString("• " + r + "\n")
	}
	b.WriteString("\n")
	if m.Machine != "" {
		b.WriteString(i18n.T("ui.mr_macchina") + ": " + m.Machine + "\n")
	}
	if m.Scan != "" {
		b.WriteString("Scan: " + m.Scan + "\n")
	}
	b.WriteString("— Morrigan\n")
	return b.String()
}

// intestazione sicura (niente a capo, UTF-8 codificato)
func intestazione(s string) string {
	return mime.BEncoding.Encode("UTF-8", strings.NewReplacer("\r", " ", "\n", " ").Replace(s))
}

func inviaPosta(e Email, m *Messaggio) error {
	porta := e.Port
	if porta == 0 {
		switch e.Security {
		case "tls":
			porta = 465
		case "none":
			porta = 25
		default:
			porta = 587
		}
	}
	pw := e.Password
	if v := os.Getenv("MORRIGAN_SMTP_PASSWORD"); v != "" {
		pw = v
	}
	ind := net.JoinHostPort(e.Host, strconv.Itoa(porta))
	cfg := &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	d := &net.Dialer{Timeout: 20 * time.Second}
	if e.Security == "tls" {
		conn, err = tls.DialWithDialer(d, "tcp", ind, cfg)
	} else {
		conn, err = d.Dial("tcp", ind)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if e.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New(i18n.Msg("the server does not offer STARTTLS"))
		}
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	}
	if e.User != "" {
		if err := c.Auth(smtp.PlainAuth("", e.User, pw, e.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, t := range e.To {
		if err := c.Rcpt(t); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	prio := ""
	if m.Critico {
		prio = "X-Priority: 1\r\nImportance: high\r\n"
	}
	corpo := strings.ReplaceAll(testoMessaggio(m), "\n", "\r\n")
	msg := "From: " + e.From + "\r\nTo: " + strings.Join(e.To, ", ") + "\r\nSubject: " + intestazione(conMorrigan(m.Titolo)) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n" +
		prio + "\r\n" + corpo
	if _, err := io.WriteString(w, msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func inviaWebhook(ctx context.Context, w Webhook, m *Messaggio) error {
	var corpo any
	switch w.Format {
	case "slack":
		corpo = map[string]string{"text": testoMessaggio(m)}
	case "teams":
		corpo = map[string]any{"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": m.Titolo,
			"themeColor": map[bool]string{true: "FF2BD6", false: "19F0FF"}[m.Critico], "title": conMorrigan(m.Titolo),
			"text": strings.Join(m.Righe, "<br>")}
	default:
		corpo = m
	}
	b, err := json.Marshal(corpo)
	if err != nil {
		return err
	}
	ctx, annulla := context.WithTimeout(ctx, 30*time.Second)
	defer annulla()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// l'errore di net/http riporta l'indirizzo, che nei webhook è un
		// segreto: finirebbe nello stato degli avvisi e nel journal
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("%s: %w", req.URL.Host, ue.Err)
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// TestAlert manda un avviso di prova.
func TestAlert(ctx context.Context) error {
	a := LoadAlerts()
	if !a.Email.Enabled && !a.Webhook.Enabled {
		return i18n.Errorf("no alert channel enabled")
	}
	h, _ := os.Hostname()
	m := &Messaggio{Titolo: i18n.T("ui.blue_avviso_prova"), Righe: []string{i18n.T("ui.blue_avviso_prova_riga")}, Machine: h, Time: time.Now()}
	return Invia(ctx, a, m)
}

// avvisaScan: dopo il salvataggio di uno scan
func avvisaScan(s *audit.Scan) error {
	a := LoadAlerts()
	if !a.Email.Enabled && !a.Webhook.Enabled {
		return nil
	}
	m, ok := MessaggioScan(a, s)
	if !ok {
		return nil
	}
	err := Invia(context.Background(), a, m)
	st := StatoAvvisi{Last: time.Now(), Scan: s.ID}
	if err != nil {
		st.Error = err.Error()
	}
	_ = scriviJSON(statoAvvisiPath(), st)
	if err != nil {
		// lo scan è salvato: l'errore degli avvisi non lo fa fallire
		fmt.Fprintln(os.Stderr, "morrigan: "+i18n.Sprintf("alert not sent: %v", err))
	}
	return nil
}

// il titolo con "Morrigan ·" davanti una volta sola
func conMorrigan(t string) string {
	if strings.HasPrefix(t, "Morrigan") {
		return t
	}
	return "Morrigan · " + t
}
