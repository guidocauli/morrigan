#!/bin/sh
# Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
#
# I pacchetti Linux delle distribuzioni da due programmi già compilati:
#   morrigan      la riga di comando (dipende da nmap)
#   morrigan-gui  l'interfaccia grafica (dipende da morrigan e dalle
#                 librerie di OpenGL, X11 e Wayland)
# in .deb (Debian, Ubuntu), .rpm (Fedora, RHEL, openSUSE) e .pkg.tar.zst
# (Arch). Le dipendenze per famiglia stanno in packaging/nfpm/*.yaml.
#
#   packaging/pacchetti.sh VERSIONE ARCH MORRIGAN MORRIGAN-GUI [USCITA]
# Serve nfpm (go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest).
set -eu
cd "$(dirname "$0")/.."
VERSIONE=$1 ARCH=$2 CLI=$3 GUI=$4 OUT=${5:-dist/pacchetti}
NFPM=${NFPM:-$(command -v nfpm || echo "$(go env GOPATH)/bin/nfpm")}
rm -rf dist/nfpm
mkdir -p dist/nfpm "$OUT"
cp "$CLI" dist/nfpm/morrigan
cp "$GUI" dist/nfpm/morrigan-gui
# la glibc più nuova che la GUI chiede (la riga di comando non usa cgo)
GLIBC=$(objdump -T dist/nfpm/morrigan-gui 2>/dev/null | sed -n 's/.*GLIBC_\([0-9.]*\).*/\1/p' | sort -t. -k1,1n -k2,2n | tail -n1)
[ -n "$GLIBC" ] || GLIBC=2.31
export VERSIONE ARCH GLIBC
for p in morrigan morrigan-gui; do
	for f in deb rpm archlinux; do
		"$NFPM" package --config "packaging/nfpm/$p.yaml" --packager "$f" --target "$OUT/" >/dev/null
	done
done
rm -rf dist/nfpm
ls -1 "$OUT"
