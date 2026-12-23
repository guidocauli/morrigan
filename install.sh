#!/bin/sh
# Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
#
# Installazione completa su Linux, FreeBSD, OpenBSD, NetBSD e macOS:
# dipendenze (con il gestore di pacchetti del sistema), Go se manca o è
# troppo vecchio, compilazione di morrigan e morrigan-gui, installazione con
# voce di menu e icona, timer degli scan programmati (facoltativo).
# Per Windows: install.ps1.
#
#   ./install.sh [opzioni]          (anche fuori dal repository: lo scarica)
#
# Scritto in sh POSIX: sui BSD bash non c'è di base.

set -eu

REPO=https://github.com/guidocauli/morrigan
GO_MIN=21 # Go 1.21 basta: scarica da sé la versione chiesta da go.mod

PREFIX=""
UTENTE=0
DIPENDENZE=1
COMPILA=1
GUI=1
TIMER=0
SI=0
PROVA=0
RIMUOVI=0
LINGUA=""
OSREL=${MORRIGAN_OS_RELEASE:-/etc/os-release}

# --- testi --------------------------------------------------------------------

t_it() {
	case $1 in
	titolo) echo 'Morrigan — installazione' ;;
	crediti) echo 'Guido Cauli — github.com/guidocauli/morrigan' ;;
	uso) echo 'uso: install.sh [--user | --prefix DIR] [--runtime-only] [--no-deps] [--no-gui]
                  [--timer] [--uninstall] [--yes] [--dry-run] [--lang it|en]

  --user          installa per questo utente (~/.local), senza privilegi
  --prefix DIR    dove installare (default /usr/local)
  --runtime-only  solo le dipendenze per usare Morrigan, niente compilazione
  --no-deps       non installa dipendenze, compila e installa soltanto
  --no-gui        solo la riga di comando (niente cgo, niente librerie grafiche)
  --timer         installa il timer degli scan programmati
  --uninstall     toglie Morrigan (i dati dell'\''utente restano)
  --yes           non chiede conferme
  --dry-run       mostra cosa farebbe' ;;
	sistema) echo 'Sistema: %s (%s), gestore dei pacchetti: %s' ;;
	no_gestore) echo 'Nessun gestore di pacchetti riconosciuto: installa a mano le dipendenze (README) e usa --no-deps' ;;
	no_privilegi) echo 'Servono i privilegi di amministratore: installa sudo o doas, oppure usa --user' ;;
	no_brew) echo 'Su macOS serve Homebrew (https://brew.sh)' ;;
	no_xcode) echo 'Mancano gli strumenti da riga di comando di Xcode: si apre l'\''installazione, poi rilancia questo script' ;;
	dip_run) echo 'Dipendenze per usare Morrigan' ;;
	dip_build) echo 'Dipendenze per compilarlo' ;;
	dip_gui) echo 'Librerie per l'\''interfaccia grafica' ;;
	precompilato) echo 'Programmi già compilati in %s: niente Go né compilatore' ;;
	precompilato_arch) echo 'I programmi di questo pacchetto sono per %s, questo sistema è %s: scarica il pacchetto giusto' ;;
	presente) echo 'già presente' ;;
	installo) echo 'installo %s' ;;
	non_disp) echo '%s non disponibile in questo sistema (facoltativo)' ;;
	manca_obbl) echo '%s non installato: serve per continuare' ;;
	epel) echo 'arp-scan su questa distribuzione sta in EPEL: lo abilito' ;;
	go_ok) echo 'Go %s' ;;
	go_vecchio) echo 'Go assente o troppo vecchio (%s): installo la versione ufficiale %s in %s' ;;
	go_no) echo 'Non trovo una versione ufficiale di Go per %s/%s: installala a mano' ;;
	scarico) echo 'scarico %s' ;;
	sorgente) echo 'Sorgente: %s' ;;
	clono) echo 'Sorgente non trovato qui: scarico %s' ;;
	compilo) echo 'Compilo %s (versione %s)' ;;
	installa_in) echo 'Installo in %s' ;;
	app_mac) echo 'App: %s' ;;
	timer) echo 'Timer degli scan programmati' ;;
	timer_root) echo 'Il timer è per utente: lancia «morrigan timer install» come utente normale' ;;
	fatto) echo 'Fatto. Avvia «morrigan» o cerca Morrigan nel menu delle applicazioni.' ;;
	fatto_cli) echo 'Fatto. Prova «morrigan help».' ;;
	fatto_run) echo 'Dipendenze installate.' ;;
	path) echo 'Aggiungi %s al PATH per usare i comandi da terminale' ;;
	rimuovo) echo 'Tolgo Morrigan da %s' ;;
	rimosso) echo 'Morrigan rimosso; storico e configurazione restano nelle cartelle dell'\''utente.' ;;
	conferma) echo 'Procedo? [S/n] ' ;;
	annullato) echo 'Annullato.' ;;
	opzione) echo 'opzione sconosciuta: %s' ;;
	esac
}

t_en() {
	case $1 in
	titolo) echo 'Morrigan — installation' ;;
	crediti) echo 'Guido Cauli — github.com/guidocauli/morrigan' ;;
	uso) echo 'usage: install.sh [--user | --prefix DIR] [--runtime-only] [--no-deps] [--no-gui]
                  [--timer] [--uninstall] [--yes] [--dry-run] [--lang it|en]

  --user          install for this user (~/.local), no privileges needed
  --prefix DIR    where to install (default /usr/local)
  --runtime-only  only the dependencies to use Morrigan, no build
  --no-deps       install no dependencies, only build and install
  --no-gui        command line only (no cgo, no graphics libraries)
  --timer         install the scheduled scans timer
  --uninstall     remove Morrigan (user data is kept)
  --yes           do not ask for confirmation
  --dry-run       show what would be done' ;;
	sistema) echo 'System: %s (%s), package manager: %s' ;;
	no_gestore) echo 'No known package manager: install the dependencies by hand (README) and use --no-deps' ;;
	no_privilegi) echo 'Administrator privileges are needed: install sudo or doas, or use --user' ;;
	no_brew) echo 'macOS needs Homebrew (https://brew.sh)' ;;
	no_xcode) echo 'Xcode command line tools are missing: the installer opens, then run this script again' ;;
	dip_run) echo 'Dependencies to use Morrigan' ;;
	dip_build) echo 'Dependencies to build it' ;;
	dip_gui) echo 'Libraries for the graphical interface' ;;
	precompilato) echo 'Programs already built in %s: no Go or compiler needed' ;;
	precompilato_arch) echo 'The programs in this package are for %s, this system is %s: download the right package' ;;
	presente) echo 'already present' ;;
	installo) echo 'installing %s' ;;
	non_disp) echo '%s not available on this system (optional)' ;;
	manca_obbl) echo '%s not installed: needed to continue' ;;
	epel) echo 'on this distribution arp-scan is in EPEL: enabling it' ;;
	go_ok) echo 'Go %s' ;;
	go_vecchio) echo 'Go missing or too old (%s): installing the official %s in %s' ;;
	go_no) echo 'No official Go release for %s/%s: install it by hand' ;;
	scarico) echo 'downloading %s' ;;
	sorgente) echo 'Source: %s' ;;
	clono) echo 'Source not found here: downloading %s' ;;
	compilo) echo 'Building %s (version %s)' ;;
	installa_in) echo 'Installing in %s' ;;
	app_mac) echo 'App: %s' ;;
	timer) echo 'Scheduled scans timer' ;;
	timer_root) echo 'The timer is per user: run "morrigan timer install" as a normal user' ;;
	fatto) echo 'Done. Start "morrigan" or look for Morrigan in the applications menu.' ;;
	fatto_cli) echo 'Done. Try "morrigan help".' ;;
	fatto_run) echo 'Dependencies installed.' ;;
	path) echo 'Add %s to PATH to use the commands from a terminal' ;;
	rimuovo) echo 'Removing Morrigan from %s' ;;
	rimosso) echo 'Morrigan removed; history and configuration stay in the user folders.' ;;
	conferma) echo 'Proceed? [Y/n] ' ;;
	annullato) echo 'Cancelled.' ;;
	opzione) echo 'unknown option: %s' ;;
	esac
}

t() {
	k=$1
	shift
	if [ "$LINGUA" = it ]; then f=$(t_it "$k"); else f=$(t_en "$k"); fi
	# shellcheck disable=SC2059
	printf -- "$f" "$@"
}

if [ -t 1 ]; then
	C_ACC=$(printf '\033[36m') C_OK=$(printf '\033[32m') C_AVV=$(printf '\033[33m') C_ERR=$(printf '\033[35m') C_DIM=$(printf '\033[90m') C_0=$(printf '\033[0m')
else
	C_ACC='' C_OK='' C_AVV='' C_ERR='' C_DIM='' C_0=''
fi
passo() { printf '\n%s⬢ %s%s\n' "$C_ACC" "$(t "$@")" "$C_0"; }
info() { printf '  %s\n' "$(t "$@")"; }
ok() { printf '  %s✓%s %s\n' "$C_OK" "$C_0" "$(t "$@")"; }
avviso() { printf '  %s!%s %s\n' "$C_AVV" "$C_0" "$(t "$@")"; }
errore() { printf '  %s✗ %s%s\n' "$C_ERR" "$(t "$@")" "$C_0" >&2; }
fine() {
	errore "$@"
	exit 1
}

# esegue un comando (o lo mostra con --dry-run)
esegui() {
	printf '  %s+ %s%s\n' "$C_DIM" "$*" "$C_0"
	[ "$PROVA" = 1 ] && return 0
	"$@"
}

# come esegui, con i privilegi di amministratore se servono
come_root() {
	if [ "$(id -u)" = 0 ] || [ -z "$SU" ]; then esegui "$@"; else esegui $SU "$@"; fi
}

# --- opzioni ------------------------------------------------------------------

lingua_ambiente() {
	l=${LC_ALL:-${LC_MESSAGES:-${LANG:-en}}}
	case $l in it*) echo it ;; *) echo en ;; esac
}

# --lang prima di tutto: vale anche per --help e per gli errori sulle opzioni
prec=""
for a in "$@"; do
	[ "$prec" = --lang ] && LINGUA=$a
	prec=$a
done
case $LINGUA in it | en) ;; *) LINGUA=$(lingua_ambiente) ;; esac

while [ $# -gt 0 ]; do
	case $1 in
	--user) UTENTE=1 ;;
	--prefix)
		PREFIX=${2:-}
		shift
		;;
	--runtime-only) COMPILA=0 ;;
	--no-deps) DIPENDENZE=0 ;;
	--no-gui) GUI=0 ;;
	--timer) TIMER=1 ;;
	--uninstall) RIMUOVI=1 ;;
	--yes | -y) SI=1 ;;
	--dry-run) PROVA=1 ;;
	--lang) shift ;;
	--help | -h)
		t titolo
		echo
		t crediti
		printf '\n\n'
		t uso
		echo
		exit 0
		;;
	*)
		errore opzione "$1"
		echo
		t uso
		echo
		exit 2
		;;
	esac
	shift
done
if [ -z "$PREFIX" ]; then
	if [ "$UTENTE" = 1 ]; then PREFIX=$HOME/.local; else PREFIX=/usr/local; fi
fi

printf '%s' "$C_ACC"
t titolo
printf '%s\n%s' "$C_0" "$C_DIM"
t crediti
printf '%s\n' "$C_0"

# --- sistema --------------------------------------------------------------------

OS=$(uname -s)
case $(uname -m) in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
armv6* | armv7*) ARCH=armv6l ;;
i386 | i686) ARCH=386 ;;
*) ARCH=$(uname -m) ;;
esac
DISTRO="" DISTRO_SIMILI="" PM=""
case $OS in
Linux)
	GOOS=linux
	if [ -r "$OSREL" ]; then
		DISTRO=$(sed -n 's/^ID=//p' "$OSREL" | tr -d '"')
		DISTRO_SIMILI=$(sed -n 's/^ID_LIKE=//p' "$OSREL" | tr -d '"')
	fi
	for p in apt-get dnf yum pacman zypper apk xbps-install; do
		if command -v "$p" >/dev/null 2>&1; then
			PM=$p
			break
		fi
	done
	;;
FreeBSD)
	GOOS=freebsd PM=pkg DISTRO=freebsd
	;;
OpenBSD)
	GOOS=openbsd PM=pkg_add DISTRO=openbsd
	;;
NetBSD)
	GOOS=netbsd PM=pkgin DISTRO=netbsd
	;;
Darwin)
	GOOS=darwin PM=brew DISTRO=macos
	;;
*)
	GOOS=$(echo "$OS" | tr '[:upper:]' '[:lower:]')
	;;
esac
# pacchetto di una release: i programmi già compilati accanto a questo
# script (e niente sorgente): non servono Go né il compilatore
QUI=$(cd "$(dirname "$0")" && pwd)
PRECOMPILATO=0
if [ -x "$QUI/morrigan" ] && [ ! -f "$QUI/go.mod" ]; then
	PRECOMPILATO=1
	# la GUI: accanto, o dentro Morrigan.app su macOS
	if [ ! -x "$QUI/morrigan-gui" ] && [ ! -x "$QUI/Morrigan.app/Contents/MacOS/morrigan-gui" ]; then GUI=0; fi
fi

# il gestore di pacchetti di sistema dichiarato in MORRIGAN_PM vince (prove)
PM=${MORRIGAN_PM:-$PM}
info sistema "$OS/$ARCH" "${DISTRO:-?}" "${PM:-—}"

# privilegi: sudo o doas (Homebrew invece non va mai come root)
SU=""
if [ "$(id -u)" != 0 ]; then
	if command -v sudo >/dev/null 2>&1; then
		SU=sudo
	elif command -v doas >/dev/null 2>&1; then
		SU=doas
	fi
fi
serve_root() {
	if [ "$(id -u)" != 0 ] && [ -z "$SU" ]; then fine no_privilegi; fi
}

# il prefisso è scrivibile senza privilegi?
prefisso_mio() {
	d=$PREFIX
	while [ ! -d "$d" ]; do d=$(dirname "$d"); done
	[ -w "$d" ]
}
in_prefisso() {
	if prefisso_mio; then esegui "$@"; else
		serve_root
		come_root "$@"
	fi
}

conferma() {
	[ "$SI" = 1 ] && return 0
	[ "$PROVA" = 1 ] && return 0
	printf '\n  %s' "$(t conferma)"
	# da terminale anche con «curl … | sh» (lo stdin è lo script stesso)
	r=n
	if (: </dev/tty) 2>/dev/null; then
		read -r r </dev/tty || r=n
	else
		read -r r || r=n
	fi
	case $r in "" | s | S | y | Y | si | sì | yes) return 0 ;; esac
	t annullato
	echo
	exit 1
}

# --- disinstallazione -----------------------------------------------------------------

disinstalla() {
	passo rimuovo "$PREFIX"
	conferma
	if [ "$(id -u)" != 0 ] && [ -x "$PREFIX/bin/morrigan" ]; then
		esegui "$PREFIX/bin/morrigan" timer remove || true
	fi
	for f in bin/morrigan bin/morrigan-gui lib/morrigan/morrigan-gui share/applications/io.github.guidocauli.morrigan.desktop share/applications/morrigan.desktop \
		share/icons/hicolor/scalable/apps/morrigan.svg share/icons/hicolor/scalable/apps/io.github.guidocauli.morrigan.svg share/icons/hicolor/256x256/apps/io.github.guidocauli.morrigan.png; do
		[ -e "$PREFIX/$f" ] && in_prefisso rm -f "$PREFIX/$f"
	done
	[ -d "$PREFIX/lib/morrigan" ] && in_prefisso rmdir "$PREFIX/lib/morrigan" 2>/dev/null || true
	if [ "$GOOS" = darwin ]; then
		for a in "$HOME/Applications/Morrigan.app" /Applications/Morrigan.app; do
			[ -d "$a" ] && { esegui rm -rf "$a" 2>/dev/null || come_root rm -rf "$a"; }
		done
	fi
	ok rimosso
	exit 0
}
[ "$RIMUOVI" = 1 ] && disinstalla

# --- dipendenze ------------------------------------------------------------------------

# Elenchi per gestore: "a|b" = il primo che c'è; "?x" = facoltativo.
# Esecuzione: nmap, arp-scan, privilegi (pkexec/polkit), ss, notifiche,
# cartelle XDG. Compilazione: Go, git, compilatore C, librerie di
# OpenGL e X11 per Fyne.
pacchetti_run() {
	case $PM in
	apt-get) echo "nmap ?arp-scan pkexec|policykit-1 iproute2 ?libnotify-bin ?xdg-user-dirs" ;;
	dnf | yum) echo "nmap ?arp-scan polkit iproute ?libnotify ?xdg-user-dirs" ;;
	pacman) echo "nmap ?arp-scan polkit iproute2 ?libnotify ?xdg-user-dirs" ;;
	zypper) echo "nmap ?arp-scan polkit iproute2 ?libnotify-tools ?xdg-user-dirs" ;;
	apk) echo "nmap ?arp-scan ?polkit iproute2 ?libnotify ?xdg-user-dirs" ;;
	xbps-install) echo "nmap ?arp-scan polkit iproute2 ?libnotify ?xdg-user-dirs" ;;
	pkg) echo "nmap ?arp-scan ?libnotify ?xdg-user-dirs" ;;
	pkg_add) echo "nmap ?arp-scan ?libnotify ?xdg-user-dirs" ;;
	pkgin) echo "nmap ?arp-scan ?libnotify ?xdg-user-dirs" ;;
	brew) echo "nmap ?arp-scan" ;;
	esac
}

# librerie per usare la GUI già compilata (Fyne: OpenGL, X11, Wayland)
pacchetti_gui_run() {
	case $PM in
	apt-get) echo "libgl1 libx11-6 libxcursor1 libxrandr2 libxinerama1 libxi6 libxxf86vm1 libxkbcommon0 libwayland-client0 ?libwayland-cursor0 ?libwayland-egl1" ;;
	dnf | yum) echo "mesa-libGL libX11 libXcursor libXrandr libXinerama libXi libXxf86vm libxkbcommon libwayland-client ?libwayland-cursor ?libwayland-egl" ;;
	pacman) echo "libglvnd mesa libx11 libxcursor libxrandr libxinerama libxi libxxf86vm libxkbcommon wayland" ;;
	zypper) echo "Mesa-libGL1 libX11-6 libXcursor1 libXrandr2 libXinerama1 libXi6 libXxf86vm1 libxkbcommon0 libwayland-client0" ;;
	apk) echo "mesa-gl libx11 libxcursor libxrandr libxinerama libxi libxxf86vm libxkbcommon wayland-libs-client" ;;
	xbps-install) echo "libGL libX11 libXcursor libXrandr libXinerama libXi libXxf86vm libxkbcommon wayland" ;;
	esac
}

pacchetti_build() {
	g=$GUI
	case $PM in
	apt-get)
		echo "golang-go git gcc"
		[ "$g" = 1 ] && echo "pkg-config libgl1-mesa-dev xorg-dev libxkbcommon-dev libwayland-dev"
		;;
	dnf | yum)
		echo "golang git gcc"
		[ "$g" = 1 ] && echo "pkgconf-pkg-config libX11-devel libXcursor-devel libXrandr-devel libXinerama-devel mesa-libGL-devel libXi-devel libXxf86vm-devel libxkbcommon-devel wayland-devel"
		;;
	pacman)
		echo "go git gcc"
		[ "$g" = 1 ] && echo "pkgconf libglvnd mesa libx11 libxcursor libxrandr libxinerama libxi libxxf86vm libxkbcommon wayland"
		;;
	zypper)
		echo "go git gcc"
		[ "$g" = 1 ] && echo "pkg-config libX11-devel libXcursor-devel libXrandr-devel libXinerama-devel Mesa-libGL-devel libXi-devel libXxf86vm-devel libxkbcommon-devel wayland-devel"
		;;
	apk)
		echo "go git gcc musl-dev"
		[ "$g" = 1 ] && echo "pkgconf libx11-dev libxcursor-dev libxrandr-dev libxinerama-dev mesa-dev libxi-dev libxxf86vm-dev libxkbcommon-dev wayland-dev"
		;;
	xbps-install)
		echo "go git gcc"
		[ "$g" = 1 ] && echo "pkg-config libX11-devel libXcursor-devel libXrandr-devel libXinerama-devel MesaLib-devel libXi-devel libXxf86vm-devel libxkbcommon-devel wayland-devel"
		;;
	pkg)
		echo "go git"
		[ "$g" = 1 ] && echo "pkgconf xorgproto libX11 libXcursor libXrandr libXinerama libXi libXxf86vm mesa-libs libglvnd ?wayland"
		;;
	pkg_add) echo "go git" ;; # X11 e mesa sono nel sistema base (xbase, xshare)
	pkgin)
		echo "go git"
		[ "$g" = 1 ] && echo "pkgconf"
		;;
	brew) echo "go git" ;;
	esac
}

# c'è già il pacchetto?
installato() {
	case $PM in
	apt-get) dpkg-query -W -f '${Status}' "$1" 2>/dev/null | grep -q 'install ok installed' ;;
	dnf | yum | zypper) rpm -q --whatprovides "$1" >/dev/null 2>&1 ;;
	pacman) pacman -Q "$1" >/dev/null 2>&1 ;;
	apk) apk info -e "$1" >/dev/null 2>&1 ;;
	xbps-install) xbps-query "$1" >/dev/null 2>&1 ;;
	pkg) pkg info -e "$1" >/dev/null 2>&1 ;;
	pkg_add) pkg_info -e "$1-*" >/dev/null 2>&1 || pkg_info -q "$1" >/dev/null 2>&1 ;;
	pkgin) pkg_info -e "$1" >/dev/null 2>&1 ;;
	brew) brew list --formula "$1" >/dev/null 2>&1 ;;
	*) return 1 ;;
	esac
}

# esiste nei repository?
disponibile() {
	case $PM in
	apt-get) apt-cache show "$1" >/dev/null 2>&1 ;;
	dnf) dnf -q list --available "$1" >/dev/null 2>&1 || dnf -q list --installed "$1" >/dev/null 2>&1 ;;
	yum) yum -q list available "$1" >/dev/null 2>&1 ;;
	pacman) pacman -Si "$1" >/dev/null 2>&1 ;;
	zypper) zypper -q info "$1" 2>/dev/null | grep -q "^Name *: *$1\$" ;;
	apk) [ -n "$(apk search -x "$1" 2>/dev/null)" ] ;;
	xbps-install) xbps-query -R "$1" >/dev/null 2>&1 ;;
	pkg) pkg rquery '%n' "$1" 2>/dev/null | grep -q . ;;
	pkgin) pkgin search "^$1\$" >/dev/null 2>&1 ;;
	brew) brew info --formula "$1" >/dev/null 2>&1 ;;
	*) return 0 ;; # pkg_add: si prova
	esac
}

installa_pacchetti() {
	[ $# -gt 0 ] || return 0
	case $PM in
	apt-get) come_root env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
	dnf) come_root dnf install -y "$@" ;;
	yum) come_root yum install -y "$@" ;;
	pacman) come_root pacman -S --needed --noconfirm "$@" ;;
	zypper) come_root zypper --non-interactive install "$@" ;;
	apk) come_root apk add "$@" ;;
	xbps-install) come_root xbps-install -Sy "$@" ;;
	pkg) come_root env ASSUME_ALWAYS_YES=yes pkg install "$@" ;;
	pkg_add) come_root pkg_add -I "$@" ;;
	pkgin) come_root pkgin -y install "$@" ;;
	brew) esegui brew install "$@" ;;
	esac
}

aggiorna_indice() {
	case $PM in
	apt-get) come_root apt-get update -qq ;;
	pacman) come_root pacman -Sy --noconfirm ;;
	apk) come_root apk update -q ;;
	pkgin) come_root pkgin -y update ;;
	esac
}

# RHEL, AlmaLinux, Rocky, CentOS: arp-scan sta in EPEL
abilita_epel() {
	case " $DISTRO $DISTRO_SIMILI " in
	*" rhel "* | *" centos "*) ;;
	*) return 0 ;;
	esac
	[ "$DISTRO" = fedora ] && return 0
	installato epel-release && return 0
	disponibile arp-scan && return 0
	info epel
	installa_pacchetti epel-release || true
}

# installa un elenco: per ogni voce il primo nome disponibile
dipendenze() {
	da_installare=""
	for voce in "$@"; do
		facoltativo=0
		case $voce in "?"*)
			facoltativo=1
			voce=${voce#\?}
			;;
		esac
		scelto=""
		gia=0
		vecchioIFS=$IFS
		IFS='|'
		# shellcheck disable=SC2086
		set -- $voce
		IFS=$vecchioIFS
		for nome in "$@"; do
			if installato "$nome"; then
				scelto=$nome
				gia=1
				break
			fi
		done
		if [ "$gia" = 0 ]; then
			for nome in "$@"; do
				if disponibile "$nome"; then
					scelto=$nome
					break
				fi
			done
		fi
		if [ "$gia" = 1 ]; then
			printf '  %s✓%s %-24s %s%s%s\n' "$C_OK" "$C_0" "$scelto" "$C_DIM" "$(t presente)" "$C_0"
		elif [ -n "$scelto" ]; then
			da_installare="$da_installare $scelto"
		elif [ "$facoltativo" = 1 ]; then
			avviso non_disp "$voce"
		else
			# nessun nome trovato nei repository: si prova il primo
			da_installare="$da_installare ${voce%%|*}"
		fi
	done
	if [ -n "$da_installare" ]; then
		info installo "$da_installare"
		# shellcheck disable=SC2086
		installa_pacchetti $da_installare
	fi
}

if [ "$DIPENDENZE" = 1 ]; then
	if [ -z "$PM" ]; then
		avviso no_gestore
	else
		if [ "$PM" = brew ]; then
			command -v brew >/dev/null 2>&1 || fine no_brew
			if ! xcode-select -p >/dev/null 2>&1; then
				esegui xcode-select --install || true
				fine no_xcode
			fi
		else
			serve_root
		fi
		conferma
		aggiorna_indice || true
		[ "$PM" = dnf ] || [ "$PM" = yum ] && abilita_epel
		passo dip_run
		# shellcheck disable=SC2046
		dipendenze $(pacchetti_run)
		if [ "$PRECOMPILATO" = 1 ] && [ "$GUI" = 1 ] && [ "$GOOS" = linux ]; then
			passo dip_gui
			# shellcheck disable=SC2046
			dipendenze $(pacchetti_gui_run)
		elif [ "$COMPILA" = 1 ] && [ "$PRECOMPILATO" = 0 ]; then
			passo dip_build
			# shellcheck disable=SC2046
			dipendenze $(pacchetti_build)
		fi
	fi
fi

if [ "$COMPILA" = 0 ]; then
	echo
	ok fatto_run
	exit 0
fi

if [ "$PRECOMPILATO" = 1 ]; then
	info precompilato "$QUI"
	# i programmi devono essere di questo sistema
	if ! "$QUI/morrigan" version >/dev/null 2>&1; then
		fine precompilato_arch "$(file -b "$QUI/morrigan" 2>/dev/null | cut -d, -f1-2)" "$GOOS/$ARCH"
	fi
	SRC=$QUI
	OUT=$(mktemp -d)
	cp "$QUI/morrigan" "$OUT/morrigan"
	if [ "$GUI" = 1 ]; then
		if [ -x "$QUI/morrigan-gui" ]; then cp "$QUI/morrigan-gui" "$OUT/morrigan-gui"; else cp "$QUI/Morrigan.app/Contents/MacOS/morrigan-gui" "$OUT/morrigan-gui"; fi
	fi
	VERSIONE=$("$QUI/morrigan" --json version 2>/dev/null | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
	[ -n "$VERSIONE" ] || VERSIONE=dev
else
# --- Go ------------------------------------------------------------------------------

scarica() { # URL FILE
	info scarico "$1"
	[ "$PROVA" = 1 ] && return 0
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	elif command -v fetch >/dev/null 2>&1; then
		fetch -q -o "$2" "$1"
	else
		ftp -o "$2" "$1" # OpenBSD
	fi
}

# minore di Go 1.x installato (0 se manca)
minore_go() {
	command -v go >/dev/null 2>&1 || {
		echo 0
		return
	}
	go env GOVERSION 2>/dev/null | sed -n 's/^go1\.\([0-9]*\).*/\1/p' | grep . || echo 0
}

PATH_GO=""
for d in /usr/local/go/bin "$HOME/.local/go/bin" "$HOME/go/bin"; do
	[ -x "$d/go" ] && PATH_GO="$PATH_GO:$d"
done
PATH="$PATH$PATH_GO"
export PATH

m=$(minore_go)
if [ "$m" -ge "$GO_MIN" ]; then
	ok go_ok "$(go env GOVERSION)"
else
	ultima=${MORRIGAN_GO_VERSION:-}
	[ -n "$ultima" ] || ultima=$(
		if command -v curl >/dev/null 2>&1; then curl -fsSL 'https://go.dev/VERSION?m=text'; else wget -qO- 'https://go.dev/VERSION?m=text'; fi 2>/dev/null | head -n1
	) || ultima=""
	[ -n "$ultima" ] || ultima=go1.24.7
	if [ "$UTENTE" = 1 ] || [ "$(id -u)" != 0 ] && [ -z "$SU" ]; then dest=$HOME/.local; else dest=/usr/local; fi
	avviso go_vecchio "go1.$m" "$ultima" "$dest/go"
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	scarica "https://go.dev/dl/$ultima.$GOOS-$ARCH.tar.gz" "$tmp/go.tgz" || fine go_no "$GOOS" "$ARCH"
	if [ "$dest" = /usr/local ]; then
		come_root rm -rf /usr/local/go
		come_root tar -C /usr/local -xzf "$tmp/go.tgz"
	else
		esegui mkdir -p "$dest"
		esegui rm -rf "$dest/go"
		esegui tar -C "$dest" -xzf "$tmp/go.tgz"
	fi
	PATH="$dest/go/bin:$PATH"
	export PATH
	[ "$PROVA" = 1 ] || ok go_ok "$(go env GOVERSION)"
fi
# go.mod può chiedere una versione più nuova: Go la scarica da sé
GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
export GOTOOLCHAIN

# --- sorgente e compilazione -----------------------------------------------------------

if [ -f "$QUI/go.mod" ] && grep -q '^module github.com/guidocauli/morrigan' "$QUI/go.mod"; then
	SRC=$QUI
else
	info clono "$REPO"
	SRC=$(mktemp -d)/morrigan
	esegui git clone --depth 1 "$REPO" "$SRC"
fi
info sorgente "$SRC"

# versione: MORRIGAN_BUILD_VERSION, poi il tag git, poi FyneApp.toml (sorgenti
# da un archivio, senza git)
VERSIONE=${MORRIGAN_BUILD_VERSION:-$(git -C "$SRC" describe --tags --always 2>/dev/null || sed -n 's/^Version = "\(.*\)"/\1/p' "$SRC/FyneApp.toml" 2>/dev/null)}
[ -n "$VERSIONE" ] || VERSIONE=dev
OUT=$(mktemp -d)
LDF="-s -w -X main.version=$VERSIONE"
passo compilo morrigan "$VERSIONE"
(cd "$SRC" && CGO_ENABLED=0 esegui go build -trimpath -ldflags "$LDF" -o "$OUT/morrigan" ./cmd/morrigan)
if [ "$GUI" = 1 ]; then
	passo compilo morrigan-gui "$VERSIONE"
	# OpenBSD e NetBSD: il compilatore C del sistema è cc
	if ! command -v gcc >/dev/null 2>&1 && [ -z "${CC:-}" ]; then
		CC=cc
		export CC
	fi
	# testo nitido alle scale frazionarie: due file di Fyne modificati solo
	# per la compilazione; se non si può, resta il testo normale
	NITIDO=
	[ "$PROVA" = 1 ] || NITIDO=$(cd "$SRC" && go run ./tools/nitido 2>/dev/null) || NITIDO=
	(cd "$SRC" && CGO_ENABLED=1 esegui go build -trimpath ${NITIDO:+-overlay "$NITIDO"} -ldflags "$LDF" -o "$OUT/morrigan-gui" ./cmd/morrigan-gui)
fi

fi

# --- installazione ---------------------------------------------------------------------

# icona e voce di menu: in packaging/ nel sorgente, accanto nel pacchetto
RIS=$SRC/packaging
[ -d "$RIS" ] || RIS=$SRC
ICNS=$RIS/morrigan.icns
[ -f "$ICNS" ] || ICNS=$SRC/Morrigan.app/Contents/Resources/morrigan.icns

passo installa_in "$PREFIX"
in_prefisso mkdir -p "$PREFIX/bin"
in_prefisso install -m 755 "$OUT/morrigan" "$PREFIX/bin/morrigan"
if [ "$GUI" = 1 ]; then
	# la parte grafica fuori dal PATH: si avvia con «morrigan» (o «morrigan gui»)
	in_prefisso mkdir -p "$PREFIX/lib/morrigan"
	in_prefisso install -m 755 "$OUT/morrigan-gui" "$PREFIX/lib/morrigan/morrigan-gui"
	# le installazioni vecchie la mettevano in bin/, con la sua icona
	for f in bin/morrigan-gui share/icons/hicolor/scalable/apps/morrigan.svg; do
		[ -e "$PREFIX/$f" ] && in_prefisso rm -f "$PREFIX/$f"
	done
	if [ "$GOOS" = darwin ]; then
		# un pacchetto .app minimo che lancia morrigan-gui
		if [ "$UTENTE" = 1 ] || [ ! -w /Applications ]; then app=$HOME/Applications/Morrigan.app; else app=/Applications/Morrigan.app; fi
		esegui mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
		esegui install -m 755 "$OUT/morrigan-gui" "$app/Contents/MacOS/morrigan-gui"
		esegui install -m 644 "$ICNS" "$app/Contents/Resources/morrigan.icns"
		if [ "$PROVA" = 0 ]; then
			cat >"$app/Contents/Info.plist" <<EOF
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
	<key>CFBundleShortVersionString</key><string>$VERSIONE</string>
	<key>NSHighResolutionCapable</key><true/>
	<key>LSMinimumSystemVersion</key><string>11.0</string>
</dict>
</plist>
EOF
		fi
		ok app_mac "$app"
	else
		# voce di menu e icona (freedesktop)
		desk=$(mktemp)
		sed "s|^Exec=morrigan |Exec=$PREFIX/bin/morrigan |; s|^TryExec=morrigan$|TryExec=$PREFIX/bin/morrigan|" \
			"$RIS/io.github.guidocauli.morrigan.desktop" >"$desk"
		# l'icona con il nome dell'app (io.github.guidocauli.morrigan), come
		# vuole freedesktop: nessun tema di icone la copre con una sua
		ICO=share/icons/hicolor
		in_prefisso mkdir -p "$PREFIX/share/applications" "$PREFIX/$ICO/scalable/apps" "$PREFIX/$ICO/256x256/apps"
		in_prefisso install -m 644 "$desk" "$PREFIX/share/applications/io.github.guidocauli.morrigan.desktop"
		in_prefisso install -m 644 "$RIS/morrigan.svg" "$PREFIX/$ICO/scalable/apps/io.github.guidocauli.morrigan.svg"
		[ -f "$RIS/morrigan.png" ] && in_prefisso install -m 644 "$RIS/morrigan.png" "$PREFIX/$ICO/256x256/apps/io.github.guidocauli.morrigan.png"
		rm -f "$desk"
		if command -v update-desktop-database >/dev/null 2>&1; then
			in_prefisso update-desktop-database -q "$PREFIX/share/applications" 2>/dev/null || true
		fi
		if command -v gtk-update-icon-cache >/dev/null 2>&1; then
			in_prefisso gtk-update-icon-cache -q -t "$PREFIX/share/icons/hicolor" 2>/dev/null || true
		fi
	fi
fi
rm -rf "$OUT"

case ":$PATH:" in *":$PREFIX/bin:"*) ;; *) avviso path "$PREFIX/bin" ;; esac

if [ "$TIMER" = 1 ]; then
	passo timer
	if [ "$(id -u)" = 0 ]; then avviso timer_root; else esegui "$PREFIX/bin/morrigan" timer install; fi
fi

echo
if [ "$GUI" = 1 ]; then ok fatto; else ok fatto_cli; fi
