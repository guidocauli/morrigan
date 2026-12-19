// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0

package engage

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guidocauli/morrigan/internal/audit"
)

// un incarico con scan, rilievi di ogni tipo e testi scomodi
func incaricoPieno(t *testing.T) *Engagement {
	t.Helper()
	ambiente(t)
	e := &Engagement{Name: "Verifica <rete> & \"lab\"", Kind: KindRed, Client: "IBIOM", Scope: []string{"10.0.0.0/24"},
		Exclude: []string{"10.0.0.1"}, Authorization: "Ordine 42/2026", Rules: "solo dalle 9 alle 18\nniente DoS"}
	if err := Save(e); err != nil {
		t.Fatal(err)
	}
	_ = SetActive(e.ID)
	Install()
	_, _ = controlla(&audit.Scan{Kind: audit.KindPorts}, audit.Options{}, []string{"8.8.8.8"})
	s := scanPorte("20261219-100000-000-ports", time.Now(), true, "")
	s.Engagement = e.ID
	if err := registraScan(s); err != nil {
		t.Fatal(err)
	}
	lungo := strings.Repeat("Testo molto lungo con àccenti, simboli → ✓ e | barre. ", 60)
	_, _ = AddFinding(e.ID, Finding{Title: "Password di default | admin", Severity: SevCritical, Asset: "10.0.0.7",
		Description: lungo, Recommendation: "Cambiare la password.\nAbilitare il blocco.", Evidence: []Evidence{{Time: time.Now(), Text: "admin/admin"}}})
	res := StResolved
	_, _ = UpdateFinding(e.ID, "F-0001", Cambi{Status: &res, Note: "corretto"})
	for i := 0; i < 60; i++ {
		_ = Record(e.ID, Action{Action: ActNote, Detail: "nota di riempimento per avere più pagine"})
	}
	return e
}

func TestReportFormati(t *testing.T) {
	e := incaricoPieno(t)
	r, err := BuildReport(e.ID, ReportOptions{Version: "prova"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Totale != 3 || len(r.Scans) != 1 || len(r.Refused) != 1 || !r.LogIntact || len(r.Log) == 0 || len(r.ISO) == 0 {
		t.Fatalf("dati: tot %d scan %d rif %d integro %v log %d iso %v", r.Totale, len(r.Scans), len(r.Refused), r.LogIntact, len(r.Log), r.ISO)
	}
	for _, f := range Formats {
		b, err := r.Render(f)
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v", f, err)
		}
		switch f {
		case FmtHTML:
			s := string(b)
			if !strings.Contains(s, "Verifica &lt;rete&gt; &amp; &#34;lab&#34;") || !strings.Contains(s, "F-0003") || strings.Contains(s, "<rete>") {
				t.Error("html: nome o rilievi")
			}
		case FmtMD:
			if !strings.Contains(string(b), `Password di default \| admin`) {
				t.Error("md: barra non protetta")
			}
		case FmtPDF:
			if !bytes.HasPrefix(b, []byte("%PDF-")) || bytes.Count(b, []byte("/Type /Page\n")) < 3 {
				t.Errorf("pdf: %d pagine", bytes.Count(b, []byte("/Type /Page\n")))
			}
		case FmtDOCX:
			z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			for _, zf := range z.File {
				rc, _ := zf.Open()
				d := xml.NewDecoder(rc)
				for {
					if _, err := d.Token(); err == io.EOF {
						break
					} else if err != nil {
						t.Fatalf("docx %s: %v", zf.Name, err)
					}
				}
				rc.Close()
			}
			if len(z.File) != 6 {
				t.Errorf("docx: %d parti", len(z.File))
			}
		case FmtJSON:
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil || m["log_intact"] != true {
				t.Errorf("json: %v", err)
			}
		case FmtCSV:
			l, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff")))).ReadAll()
			if err != nil || len(l) != 4 {
				t.Errorf("csv: %d righe %v", len(l), err)
			}
		}
	}
	// sintesi: niente registro né dettaglio, i rilievi gravi sì
	s, _ := BuildReport(e.ID, ReportOptions{Cut: CutSummary})
	h, _ := s.HTML()
	if len(s.Log) != 0 || strings.Contains(string(h), "riempimento") || !strings.Contains(string(h), "F-0003") {
		t.Error("sintesi")
	}
	// filtri
	f, _ := BuildReport(e.ID, ReportOptions{Statuses: []string{"open"}, MinSeverity: SevCritical})
	if len(f.Findings) != 1 || f.Findings[0].ID != "F-0003" || f.Totale != 3 {
		t.Errorf("filtri: %d", len(f.Findings))
	}
	if _, err := BuildReport(e.ID, ReportOptions{Cut: "x"}); err == nil {
		t.Error("taglio sconosciuto")
	}
	if _, err := r.Render("odt"); err == nil {
		t.Error("formato sconosciuto")
	}
}

func TestReportRegistrato(t *testing.T) {
	e := incaricoPieno(t)
	r, _ := BuildReport(e.ID, ReportOptions{})
	p := filepath.Join(t.TempDir(), "r.pdf")
	got, err := WriteReport(r, FmtPDF, p)
	if err != nil || got != p {
		t.Fatal(got, err)
	}
	b, _ := os.ReadFile(p)
	h := sha256.Sum256(b)
	l, _ := Log(e.ID)
	ult := l[len(l)-1]
	if ult.Action != ActReport || ult.Data["sha256"] != hex.EncodeToString(h[:]) || ult.Data["format"] != FmtPDF {
		t.Errorf("%+v", ult)
	}
	if _, rotta, _ := Verify(e.ID); rotta != 0 {
		t.Error("catena")
	}
	// predefinito: la cartella dei report
	t.Setenv("HOME", t.TempDir())
	got, err = WriteReport(r, FmtMD, "")
	if err != nil || !strings.Contains(got, e.ID) {
		t.Error(got, err)
	}
}
