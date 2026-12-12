#!/bin/sh
# Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
#
# Crea Morrigan.app da un morrigan-gui già compilato (macOS).
#
#   packaging/mac-app.sh MORRIGAN-GUI VERSIONE CARTELLA
#
# Il pacchetto finisce in CARTELLA/Morrigan.app.
set -eu
[ $# -eq 3 ] || { echo "uso: $0 MORRIGAN-GUI VERSIONE CARTELLA" >&2; exit 2; }
BIN=$1
VER=$2
APP=$3/Morrigan.app
QUI=$(cd "$(dirname "$0")" && pwd)
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/morrigan-gui"
chmod 755 "$APP/Contents/MacOS/morrigan-gui"
cp "$QUI/morrigan.icns" "$APP/Contents/Resources/morrigan.icns"
cat >"$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key><string>Morrigan</string>
	<key>CFBundleDisplayName</key><string>Morrigan</string>
	<key>CFBundleIdentifier</key><string>io.github.guidocauli.morrigan</string>
	<key>CFBundleExecutable</key><string>morrigan-gui</string>
	<key>CFBundleIconFile</key><string>morrigan</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>$VER</string>
	<key>CFBundleVersion</key><string>$VER</string>
	<key>LSMinimumSystemVersion</key><string>11.0</string>
	<key>NSHighResolutionCapable</key><true/>
	<key>NSHumanReadableCopyright</key><string>Guido Cauli — GPL-3.0</string>
</dict>
</plist>
EOF
echo "$APP"
