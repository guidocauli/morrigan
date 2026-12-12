// Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
//
// Gli schemi JSON (draft 2020-12) dei formati di Morrigan: perimetri,
// recipe, manifesto dei pacchetti, scan. Servono a chi scrive un file a mano
// o da un altro programma per controllarlo prima di caricarlo; si scrivono
// con «morrigan schemas DIR» e l'API li serve in /v1/schemas/NOME.

package osint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

const baseSchemi = "https://github.com/guidocauli/morrigan/schemas/"

func stringhe() map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
}

// Schemi: nome → schema.
func Schemi() map[string]map[string]any {
	moduli := []any{}
	for _, m := range Moduli {
		moduli = append(moduli, m.ID)
	}
	return map[string]map[string]any{
		"perimeter": {
			"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": baseSchemi + "perimeter.json",
			"title": "Morrigan perimeter", "type": "object", "required": []string{"name"},
			"anyOf": []any{map[string]any{"required": []string{"domains"}}, map[string]any{"required": []string{"networks"}}, map[string]any{"required": []string{"asns"}}},
			"properties": map[string]any{
				"schema_version":   map[string]any{"type": "integer", "minimum": 1, "maximum": SchemaPerimetro},
				"name":             map[string]any{"type": "string", "pattern": reNome.String()},
				"description":      map[string]any{"type": "string"},
				"domains":          map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "hostname"}},
				"networks":         map[string]any{"type": "array", "items": map[string]any{"type": "string", "description": "CIDR or single address"}},
				"asns":             map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295}},
				"exclude":          stringhe(),
				"expected_cas":     stringhe(),
				"dnsdesk":          map[string]any{"type": "string", "description": "DNSDesk server, \"auto\" (all) or \"off\""},
				"zone_files":       stringhe(),
				"modules":          map[string]any{"type": "array", "items": map[string]any{"enum": moduli}},
				"active_confirmed": map[string]any{"type": "boolean"},
			},
			"additionalProperties": false,
		},
		"recipe": {
			"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": baseSchemi + "recipe.json",
			"title": "Morrigan recipe", "type": "object", "required": []string{"name"},
			"properties": map[string]any{
				"schema_version": map[string]any{"type": "integer", "minimum": 1, "maximum": SchemaRecipe},
				"name":           map[string]any{"type": "string", "pattern": reNome.String()},
				"description":    map[string]any{"type": "string"},
				"purpose":        map[string]any{"enum": []string{"new_domain", "mail", "exposure", "access", "custom"}},
				"kind":           map[string]any{"enum": []string{"external", "access", "ports", "local", "arp"}},
				"perimeter":      map[string]any{"type": "string"},
				"modules":        map[string]any{"type": "array", "items": map[string]any{"enum": moduli}},
				"active":         map[string]any{"type": "boolean"},
				"sources":        stringhe(),
				"days":           map[string]any{"type": "integer", "minimum": 0, "maximum": 365},
				"target":         map[string]any{"type": "string"},
				"profile":        map[string]any{"enum": []string{"", "discovery", "quick", "full", "footprint", "vuln"}},
				"ports":          map[string]any{"type": "string"},
				"every":          map[string]any{"enum": Cadenze},
				"notify":         map[string]any{"type": "boolean"},
				"report":         map[string]any{"enum": []string{"", "html", "json"}},
				"webhook":        map[string]any{"type": "string", "format": "uri"},
			},
			"additionalProperties": false,
		},
		"manifest": {
			"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": baseSchemi + "manifest.json",
			"title": "Morrigan package manifest", "type": "object", "required": []string{"schema_version"},
			"properties": map[string]any{
				"schema_version": map[string]any{"type": "integer", "minimum": 1, "maximum": SchemaPacchetto},
				"created":        map[string]any{"type": "string", "format": "date-time"},
				"morrigan":       map[string]any{"type": "string"},
				"perimeters":     stringhe(),
				"recipes":        stringhe(),
			},
		},
		"scan": {
			"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": baseSchemi + "scan.json",
			"title": "Morrigan scan", "type": "object", "required": []string{"id", "kind", "started"},
			"properties": map[string]any{
				"id":       map[string]any{"type": "string", "pattern": "^[0-9]{8}-[0-9]{6}-[0-9]{3}-(arp|ports|local|external|access)$"},
				"kind":     map[string]any{"enum": []string{"arp", "ports", "local", "external", "access"}},
				"target":   map[string]any{"type": "string"},
				"started":  map[string]any{"type": "string", "format": "date-time"},
				"finished": map[string]any{"type": "string", "format": "date-time"},
				"error":    map[string]any{"type": "string"},
				"findings": map[string]any{"type": "array", "items": map[string]any{
					"type": "object", "required": []string{"check", "severity"},
					"properties": map[string]any{
						"check":    map[string]any{"type": "string"},
						"severity": map[string]any{"enum": []string{"critical", "warning", "info", "ok"}},
						"subject":  map[string]any{"type": "string"},
						"args":     stringhe(),
					}}},
				"external": map[string]any{"type": "object"},
				"access":   map[string]any{"type": "object"},
				"changes":  map[string]any{"type": "object"},
			},
		},
	}
}

// NomiSchemi: i nomi in ordine.
func NomiSchemi() []string {
	var l []string
	for k := range Schemi() {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// ScriviSchemi scrive gli schemi in dir (NOME.schema.json).
func ScriviSchemi(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for nome, s := range Schemi() {
		b, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, nome+".schema.json"), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}
