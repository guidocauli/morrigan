// Package inventory: i nomi degli host per indirizzo, per dare un nome a
// dispositivi e host trovati dagli scan.
//
// Le fonti, in ordine (la prima che dà un nome vince):
//   - hosts.toml nella configurazione di Morrigan;
//   - l'inventario di Core:WM (~/.config/corewm/hosts.toml e hosts.local.toml),
//     se c'è.
//
// Formato (lo stesso di Core:WM; i campi diversi da address si ignorano):
//
//	[host.ldap01]
//	address = "ldap01.example.lan"
//
// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
package inventory

import (
	"net/url"
	"os"
	"path/filepath"
	"sort"

	"github.com/BurntSushi/toml"
)

type voce struct {
	Address string `toml:"address"`
}

type file struct {
	Host map[string]voce `toml:"host"`
}

// Host: un nome e il suo indirizzo (IP o nome DNS).
type Host struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// Inventory: gli host conosciuti.
type Inventory struct {
	hosts []Host
}

// CoreWMDir è la configurazione di Core:WM, se esiste.
func CoreWMDir() string {
	d := os.Getenv("XDG_CONFIG_HOME")
	if d == "" {
		h, _ := os.UserHomeDir()
		d = filepath.Join(h, ".config")
	}
	return filepath.Join(d, "corewm")
}

// Load legge l'inventario di Morrigan (in dir) e quello di Core:WM. I file
// mancanti o illeggibili si saltano.
func Load(dir string) (*Inventory, error) {
	inv := &Inventory{}
	visti := map[string]bool{}
	for _, p := range []string{
		filepath.Join(dir, "hosts.toml"),
		filepath.Join(CoreWMDir(), "hosts.local.toml"),
		filepath.Join(CoreWMDir(), "hosts.toml"),
	} {
		var f file
		if _, err := toml.DecodeFile(p, &f); err != nil {
			continue
		}
		nomi := make([]string, 0, len(f.Host))
		for n := range f.Host {
			nomi = append(nomi, n)
		}
		sort.Strings(nomi)
		for _, n := range nomi {
			if visti[n] {
				continue
			}
			visti[n] = true
			inv.hosts = append(inv.hosts, Host{Name: n, Address: f.Host[n].Address})
		}
	}
	return inv, nil
}

// List: gli host conosciuti.
func (inv *Inventory) List() []Host { return inv.hosts }

// Destination: l'indirizzo dell'host (il nome se manca; l'host di un URL).
func (h Host) Destination() (string, int) {
	d := h.Address
	if d == "" {
		d = h.Name
	}
	if u, err := url.Parse(d); err == nil && u.Host != "" {
		d = u.Hostname()
	}
	return d, 0
}
