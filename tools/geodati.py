#!/usr/bin/env python3
# Uso: tools/geodati.py internal/geo WORLD-ATLAS/package I18N-ISO-COUNTRIES/package
# Genera internal/geo/paesi.bin.gz (confini semplificati, Natural Earth 1:50m
# da world-atlas) e internal/geo/nomi.go (nomi it/en da i18n-iso-countries).
import json, gzip, struct, sys
W = sys.argv[2] + "/countries-50m.json"  # world-atlas/package
C = sys.argv[3] + "/"  # i18n-iso-countries/package
OUT = sys.argv[1]
topo = json.load(open(W))
sc, tr = topo['transform']['scale'], topo['transform']['translate']
arcs = []
for a in topo['arcs']:
    x = y = 0; pts = []
    for dx, dy in a:
        x += dx; y += dy
        pts.append((x * sc[0] + tr[0], y * sc[1] + tr[1]))
    arcs.append(pts)
def arco(i):
    return arcs[i] if i >= 0 else arcs[~i][::-1]
def anello(ids):
    pts = []
    for i in ids:
        p = arco(i)
        pts.extend(p if not pts else p[1:])
    return pts
def dp(pts, tol):
    if len(pts) < 4: return pts
    import math
    keep = [False]*len(pts); keep[0] = keep[-1] = True
    stack = [(0, len(pts)-1)]
    while stack:
        a, b = stack.pop()
        (x1,y1),(x2,y2) = pts[a], pts[b]
        dx, dy = x2-x1, y2-y1; n = math.hypot(dx,dy)
        best, bi = 0, -1
        for i in range(a+1, b):
            x,y = pts[i]
            d = abs(dy*x - dx*y + x2*y1 - y2*x1)/n if n else math.hypot(x-x1,y-y1)
            if d > best: best, bi = d, i
        if best > tol and bi > 0:
            keep[bi] = True; stack += [(a,bi),(bi,b)]
    return [p for p,k in zip(pts,keep) if k]
codes = {int(c[2]): c[0] for c in json.load(open(C+'codes.json'))}
out = bytearray(); n = 0; pts_tot = 0
for g in topo['objects']['countries']['geometries']:
    iso = codes.get(int(g['id']), '--') if g.get('id') not in (None, '') else '--'
    if g['type'] == 'Polygon': polys = [g['arcs']]
    elif g['type'] == 'MultiPolygon': polys = g['arcs']
    else: continue
    anelli = []
    for poly in polys:
        for ring in poly:
            r = dp(anello(ring), 0.04)
            if len(r) >= 4:
                anelli.append(r)
    if not anelli: continue
    n += 1
    out += iso.encode()[:2].ljust(2, b'-') + struct.pack('<H', len(anelli))
    for r in anelli:
        out += struct.pack('<H', len(r)); pts_tot += len(r)
        for x, y in r:
            out += struct.pack('<hh', round(x*100), round(y*100))
open(OUT+'/paesi.bin.gz','wb').write(gzip.compress(bytes(out), 9))
def primo(v): return v[0] if isinstance(v, list) else v
it = json.load(open(C+'langs/it.json'))['countries']; en = json.load(open(C+'langs/en.json'))['countries']
corti = {'US': ('Stati Uniti', 'United States'), 'GB': ('Regno Unito', 'United Kingdom'), 'RU': ('Russia', 'Russia'),
         'KR': ('Corea del Sud', 'South Korea'), 'KP': ('Corea del Nord', 'North Korea'), 'IR': ('Iran', 'Iran'),
         'VN': ('Vietnam', 'Vietnam'), 'TW': ('Taiwan', 'Taiwan'), 'SY': ('Siria', 'Syria'), 'BO': ('Bolivia', 'Bolivia'),
         'VE': ('Venezuela', 'Venezuela'), 'TZ': ('Tanzania', 'Tanzania'), 'MD': ('Moldavia', 'Moldova'), 'LA': ('Laos', 'Laos'),
         'CZ': ('Cechia', 'Czechia'), 'NL': ('Paesi Bassi', 'Netherlands'), 'CD': ('RD del Congo', 'DR Congo')}
g = ['// Generato da tools/geodati.py da i18n-iso-countries (MIT). Non modificare.', '', 'package geo', '',
     '// nomi: ISO 3166-1 alpha-2 → nome italiano e inglese.', 'var nomi = map[string][2]string{']
for k in sorted(en):
    a, b = corti.get(k, (primo(it.get(k, en[k])), primo(en[k])))
    g.append(f'\t"{k}": {{{json.dumps(a, ensure_ascii=False)}, {json.dumps(b, ensure_ascii=False)}}},')
g.append('}')
open(OUT+'/nomi.go','w').write('\n'.join(g)+'\n')
print(n, 'paesi', pts_tot, 'punti', len(out), 'byte')
