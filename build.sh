#!/bin/sh
# Morrigan — Guido Cauli <guido.cauli@gmail.com> — Licenza GPL-3.0
#
# Compila Morrigan in dist/:
#   la riga di comando (morrigan) per tutti i sistemi, senza cgo;
#   l'interfaccia grafica (morrigan-gui, Fyne, con cgo) per il sistema
#   corrente e, se c'è mingw-w64, per Windows amd64.
# macOS e i BSD compilano la loro GUI in nativo (vedi README e il workflow
# .github/workflows/build.yml).
#
#   ./build.sh [VERSIONE]
set -e
cd "$(dirname "$0")"
V=${1:-$(git describe --tags --always 2>/dev/null || sed -n 's/^Version = "\(.*\)"/\1/p' FyneApp.toml)}
[ -n "$V" ] || V=dev
L="-s -w -X main.version=$V"
rm -rf dist && mkdir -p dist

# icona e versione degli eseguibili Windows: con go-winres (go install
# github.com/tc-hib/go-winres@latest) le risorse si rigenerano con la versione
# di una release; altrimenti restano quelle nel repository
W=$(command -v go-winres || echo "$(go env GOPATH)/bin/go-winres")
NV=$(echo "$V" | sed 's/^v//')
if [ -x "$W" ] && echo "$NV" | grep -Eq '^[0-9]+(\.[0-9]+){1,3}$'; then
	for d in morrigan morrigan-gui; do
		(cd "cmd/$d" && "$W" make --in winres/winres.json --arch amd64,arm64 --out rsrc --product-version "$NV" --file-version "$NV")
	done
fi

for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 \
         freebsd/amd64 freebsd/arm64 openbsd/amd64 openbsd/arm64 netbsd/amd64; do
	os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe
	mkdir -p "dist/$os-$arch"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$L" -o "dist/$os-$arch/morrigan$ext" ./cmd/morrigan
	echo "morrigan      $os/$arch"
done

# testo nitido alle scale frazionarie: due file di Fyne modificati per la
# compilazione (tools/nitido)
O=$(go run ./tools/nitido)

# GUI del sistema corrente
os=$(go env GOOS); arch=$(go env GOARCH); ext=; [ "$os" = windows ] && ext=.exe
G="$L"; [ "$os" = windows ] && G="$G -H windowsgui"
mkdir -p "dist/$os-$arch"
go build -trimpath -overlay "$O" -ldflags "$G" -o "dist/$os-$arch/morrigan-gui$ext" ./cmd/morrigan-gui
echo "morrigan-gui  $os/$arch"

# GUI per Windows da Linux con mingw-w64
if [ "$os" != windows ] && command -v x86_64-w64-mingw32-gcc >/dev/null; then
	CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc \
		go build -trimpath -overlay "$O" -ldflags "$L -H windowsgui" -o dist/windows-amd64/morrigan-gui.exe ./cmd/morrigan-gui
	echo "morrigan-gui  windows/amd64"
fi

# pacchetti: un archivio per sistema e architettura, senza versione nel nome
cp packaging/io.github.guidocauli.morrigan.desktop packaging/morrigan.svg packaging/morrigan.png dist/linux-amd64/ 2>/dev/null || true
cd dist
for d in */; do
	d=${d%/}
	cp ../LICENSE ../README.md "$d/"
	case $d in
	windows-*|darwin-*) (cd "$d" && zip -qr "../morrigan-$d.zip" .) ;;
	*) tar -czf "morrigan-$d.tar.gz" -C "$d" . ;;
	esac
done
echo "dist/: $(ls *.zip *.tar.gz | tr '\n' ' ')"
