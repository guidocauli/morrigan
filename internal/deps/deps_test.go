// Morrigan — Guido Cauli <guido.cauli@gmail.com> — test delle dipendenze

package deps

import (
	"runtime"
	"strings"
	"testing"
)

func TestComandi(t *testing.T) {
	casi := map[string]string{
		"apt":     "sudo apt install nmap arp-scan",
		"pacman":  "sudo pacman -S --needed nmap arp-scan",
		"pkg_add": "doas pkg_add nmap arp-scan",
		"brew":    "brew install nmap arp-scan",
	}
	for g, atteso := range casi {
		if c := ComandoInstalla(g, []string{"nmap", "arp-scan"}); c != atteso {
			t.Errorf("%s: %q", g, c)
		}
	}
	if c := ComandoInstalla("winget", []string{"Insecure.Nmap", "Insecure.Npcap"}); c != "winget install -e --id Insecure.Nmap; winget install -e --id Insecure.Npcap" {
		t.Error(c)
	}
	if ComandoInstalla("boh", []string{"x"}) != "" || ComandoInstalla("apt", nil) != "" {
		t.Error("comando per un gestore sconosciuto o senza pacchetti")
	}
}

func TestMancanti(t *testing.T) {
	l := []Dipendenza{
		{ID: "nmap", Ruolo: Necessaria, Pacchetto: "nmap"},
		{ID: "a", Ruolo: Consigliata, Presente: true, Pacchetto: "a"},
		{ID: "b", Ruolo: Facoltativa, Pacchetto: "b"},
		{ID: "c", Ruolo: Facoltativa, Comando: "pipx install c"},
	}
	g := Gestore()
	m := Mancanti(l, Consigliata)
	if g != "" && (len(m) != 1 || !strings.Contains(m[0], "nmap") || strings.Contains(m[0], " b")) {
		t.Fatal(m)
	}
	m = Mancanti(l, Facoltativa)
	if m[len(m)-1] != "pipx install c" {
		t.Fatal(m)
	}
}

func TestControlla(t *testing.T) {
	l := Controlla()
	if len(l) == 0 || l[0].ID != "nmap" {
		t.Fatalf("%+v", l)
	}
	visti := map[string]bool{}
	ruolo := 0
	ordine := map[string]int{Necessaria: 0, Consigliata: 1, Facoltativa: 2}
	for _, d := range l {
		if visti[d.ID] {
			t.Error("doppione", d.ID)
		}
		visti[d.ID] = true
		if ordine[d.Ruolo] < ruolo {
			t.Error("ordine dei ruoli")
		}
		ruolo = ordine[d.Ruolo]
		if d.Presente != (d.Percorso != "") {
			t.Error("presente senza percorso", d.ID)
		}
	}
	if visti["npcap"] != (runtime.GOOS == "windows") || visti["arp-scan"] == (runtime.GOOS == "windows") {
		t.Error("dipendenze di un altro sistema")
	}
}
