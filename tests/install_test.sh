#!/bin/sh
# Morrigan — Guido Cauli — Licenza GPL-3.0
#
# Prove dell'installatore install.sh, senza toccare il sistema: i gestori di
# pacchetti sono finti (registrano le chiamate in un file), la distribuzione
# si simula con MORRIGAN_OS_RELEASE e MORRIGAN_PM; una prova compila e
# installa davvero in una cartella temporanea e poi disinstalla.
#
#   sh tests/install_test.sh [--no-build]
#
# Gira con sh POSIX (dash, sh dei BSD, bash in modalità sh).

set -u
cd "$(dirname "$0")/.." || exit 1
INST=$PWD/install.sh
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FALLITE=0
PROVE=0
COSTRUISCI=1
[ "${1:-}" = --no-build ] && COSTRUISCI=0

passa() { PROVE=$((PROVE + 1)); printf '  ok   %s\n' "$1"; }
fallisce() {
	PROVE=$((PROVE + 1))
	FALLITE=$((FALLITE + 1))
	printf '  FAIL %s\n' "$1"
	[ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/       /' | tail -n 15
}
# contiene FILE TESTO DESCRIZIONE
contiene() { if grep -qF -- "$2" "$1"; then passa "$3"; else fallisce "$3" "$(cat "$1")"; fi; }
# righe del registro che installano (non le interrogazioni)
installazioni() { grep -E '(^| )(install|add|-S) ' "$1" >"$1.ins" || :; }
manca() { if grep -qF -- "$2" "$1"; then fallisce "$3" "$(cat "$1")"; else passa "$3"; fi; }

# --- gestori di pacchetti finti ------------------------------------------------
# FINTI_INSTALLATI: pacchetti già installati; FINTI_ASSENTI: non nei repository.
FINTI=$T/bin
mkdir -p "$FINTI"
cat >"$FINTI/_finto" <<'EOF'
#!/bin/sh
n=$(basename "$0")
echo "$n $*" >>"$REGISTRO"
c() { for p in $1; do [ "$p" = "$2" ] && return 0; done; return 1; }
ultimo() { eval "printf '%s' \"\${$#}\""; }
case $n in
dpkg-query)
	p=$(ultimo "$@"); c "$FINTI_INSTALLATI" "$p" && printf 'install ok installed' && exit 0; exit 1 ;;
apt-cache)
	p=$(ultimo "$@"); c "$FINTI_ASSENTI" "$p" && exit 1; exit 0 ;;
rpm | pkg_info)
	p=$(ultimo "$@"); p=${p%-\*}; c "$FINTI_INSTALLATI" "$p" && exit 0; exit 1 ;;
dnf | yum)
	case $* in *list*) p=$(ultimo "$@"); c "$FINTI_ASSENTI" "$p" && exit 1; exit 0 ;; esac ;;
pacman)
	case $1 in
	-Q) c "$FINTI_INSTALLATI" "$2" && exit 0; exit 1 ;;
	-Si) c "$FINTI_ASSENTI" "$2" && exit 1; exit 0 ;;
	esac ;;
pkg)
	case $1 in
	info) c "$FINTI_INSTALLATI" "$3" && exit 0; exit 1 ;;
	rquery) c "$FINTI_ASSENTI" "$3" && exit 1; echo "$3"; exit 0 ;;
	esac ;;
brew)
	case $1 in
	list) c "$FINTI_INSTALLATI" "$3" && exit 0; exit 1 ;;
	info) c "$FINTI_ASSENTI" "$3" && exit 1; exit 0 ;;
	esac ;;
xcode-select) exit 0 ;;
esac
exit 0
EOF
chmod +x "$FINTI/_finto"
for n in apt-get apt-cache dpkg-query dnf yum rpm pacman pkg pkg_info pkg_add brew xcode-select; do
	ln -s _finto "$FINTI/$n"
done
# sudo e doas finti: eseguono il comando con il PATH dei finti (il sudo vero
# lo azzererebbe e chiamerebbe il gestore di pacchetti vero)
for n in sudo doas; do
	printf '#!/bin/sh\nexec "$@"\n' >"$FINTI/$n"
	chmod +x "$FINTI/$n"
done

# go finto e vecchio (per la prova dell'installazione di Go)
mkdir -p "$T/govecchio"
cat >"$T/govecchio/go" <<'EOF'
#!/bin/sh
[ "$1 $2" = "env GOVERSION" ] && echo go1.19.8 && exit 0
exit 0
EOF
chmod +x "$T/govecchio/go"

osrel() { # FILE ID ID_LIKE
	printf 'ID=%s\nID_LIKE="%s"\n' "$2" "$3" >"$1"
}

# esegue l'installatore con i finti davanti nel PATH
installa() { # USCITA REGISTRO PM OS_RELEASE INSTALLATI ASSENTI ARGOMENTI...
	u=$1 r=$2 pm=$3 os=$4 si=$5 no=$6
	shift 6
	: >"$r"
	REGISTRO=$r FINTI_INSTALLATI=$si FINTI_ASSENTI=$no MORRIGAN_PM=$pm MORRIGAN_OS_RELEASE=$os \
		MORRIGAN_GO_VERSION=go1.25.0 PATH="$FINTI:$PATH" \
		sh "$INST" --yes --lang en "$@" >"$u" 2>&1
}

echo "Morrigan · prove dell'installatore"

# --- opzioni -----------------------------------------------------------------------
sh "$INST" --help --lang it >"$T/h" 2>&1
contiene "$T/h" "--runtime-only" "--help elenca le opzioni"
contiene "$T/h" "installa per questo utente" "--help in italiano"
sh "$INST" --help --lang en >"$T/h" 2>&1
contiene "$T/h" "install for this user" "--help in inglese"
sh "$INST" --boh --lang en >"$T/h" 2>&1
s=$?
if [ "$s" = 2 ]; then passa "opzione sconosciuta: uscita 2"; else fallisce "opzione sconosciuta: uscita 2 (è $s)"; fi
contiene "$T/h" "unknown option: --boh" "opzione sconosciuta: messaggio"

# --- conferma: «n» annulla e non installa nulla (solo senza terminale) ---------
if ! (: </dev/tty) 2>/dev/null; then
	osrel "$T/debian" debian ""
	: >"$T/r"
	printf 'n\n' | REGISTRO=$T/r FINTI_INSTALLATI="" FINTI_ASSENTI="" MORRIGAN_PM=apt-get MORRIGAN_OS_RELEASE=$T/debian \
		PATH="$FINTI:$PATH" sh "$INST" --lang en --runtime-only >"$T/u" 2>&1
	contiene "$T/u" "Cancelled." "conferma: no annulla"
	manca "$T/r" "apt-get" "conferma: no non tocca i pacchetti"
fi

# --- Debian/Ubuntu ---------------------------------------------------------------------
osrel "$T/debian" debian ""
installa "$T/u" "$T/r" apt-get "$T/debian" "nmap iproute2" "policykit-1" --runtime-only
contiene "$T/r" "apt-get update" "apt: aggiorna l'indice"
contiene "$T/r" "apt-get install -y arp-scan pkexec libnotify-bin xdg-user-dirs" "apt: installa solo ciò che manca"
manca "$T/r" "install -y nmap" "apt: non reinstalla nmap"
contiene "$T/u" "Dependencies installed." "apt: --runtime-only si ferma alle dipendenze"
manca "$T/u" "go build" "apt: --runtime-only non compila"

# pkexec assente nei repository (Debian vecchie): l'alternativa policykit-1
installa "$T/u" "$T/r" apt-get "$T/debian" "" "pkexec" --runtime-only
contiene "$T/r" "policykit-1" "apt: alternativa pkexec|policykit-1"

# facoltativo assente: avviso, niente errore
installa "$T/u" "$T/r" apt-get "$T/debian" "" "arp-scan libnotify-bin" --runtime-only
contiene "$T/u" "arp-scan not available on this system (optional)" "apt: arp-scan facoltativo"
installazioni "$T/r"
manca "$T/r.ins" "arp-scan" "apt: non prova a installare il facoltativo assente"

# dipendenze di compilazione (a secco: niente compilazione vera)
installa "$T/u" "$T/r" apt-get "$T/debian" "" "" --dry-run
contiene "$T/u" "libgl1-mesa-dev xorg-dev libxkbcommon-dev" "apt: librerie per Fyne"
contiene "$T/u" "go build -trimpath" "a secco: mostra la compilazione"
manca "$T/r" "apt-get install" "a secco: non installa nulla"

installa "$T/u" "$T/r" apt-get "$T/debian" "" "" --dry-run --no-gui
manca "$T/u" "xorg-dev" "--no-gui: niente librerie grafiche"
manca "$T/u" "morrigan-gui" "--no-gui: niente GUI"

# --- famiglia RHEL: EPEL per arp-scan ------------------------------------------------------
osrel "$T/alma" almalinux "rhel centos fedora"
installa "$T/u" "$T/r" dnf "$T/alma" "" "arp-scan" --runtime-only
contiene "$T/r" "dnf install -y epel-release" "AlmaLinux: abilita EPEL"
osrel "$T/fedora" fedora ""
installa "$T/u" "$T/r" dnf "$T/fedora" "" "" --runtime-only
manca "$T/r" "epel-release" "Fedora: niente EPEL"
contiene "$T/r" "dnf install -y nmap arp-scan polkit iproute libnotify xdg-user-dirs" "Fedora: pacchetti"

# --- Arch ------------------------------------------------------------------------------
osrel "$T/arch" arch ""
installa "$T/u" "$T/r" pacman "$T/arch" "nmap polkit" "" --dry-run
contiene "$T/u" "pacman -S --needed --noconfirm arp-scan iproute2 libnotify xdg-user-dirs" "Arch: pacchetti"
contiene "$T/u" "libxkbcommon" "Arch: librerie per Fyne"

# --- FreeBSD e macOS (solo gli elenchi) ------------------------------------------------------
installa "$T/u" "$T/r" pkg "$T/arch" "" "" --runtime-only
contiene "$T/r" "pkg install nmap arp-scan libnotify xdg-user-dirs" "FreeBSD: pacchetti"
installa "$T/u" "$T/r" brew "$T/arch" "nmap" "" --runtime-only
contiene "$T/r" "brew install arp-scan" "macOS: Homebrew"

# --- Go troppo vecchio -------------------------------------------------------------------
: >"$T/r"
REGISTRO=$T/r FINTI_INSTALLATI="" FINTI_ASSENTI="" MORRIGAN_GO_VERSION=go1.25.0 \
	PATH="$T/govecchio:$FINTI:/usr/bin:/bin" HOME=$T/casa \
	sh "$INST" --yes --lang en --no-deps --dry-run --user >"$T/u" 2>&1
contiene "$T/u" "Go missing or too old (go1.19)" "Go vecchio: riconosciuto"
contiene "$T/u" "https://go.dev/dl/go1.25.0.linux-" "Go vecchio: scarica la versione ufficiale"

# --- pacchetto di una release: programmi già compilati, niente Go --------------------------
PK=$T/pacchetto
mkdir -p "$PK"
cp "$INST" "$PK/install.sh"
cp packaging/io.github.guidocauli.morrigan.desktop packaging/morrigan.svg packaging/morrigan.png "$PK/"
# programmi finti di questo sistema (rispondono a version)
for b in morrigan morrigan-gui; do
	printf '#!/bin/sh\necho "{\\"version\\":\\"9.9.9\\"}"\n' >"$PK/$b"
	chmod 755 "$PK/$b"
done
osrel "$T/osrel-deb" debian ""
: >"$T/r"
REGISTRO=$T/r FINTI_INSTALLATI="" FINTI_ASSENTI="" MORRIGAN_PM=apt-get MORRIGAN_OS_RELEASE=$T/osrel-deb \
	PATH="$FINTI:/usr/bin:/bin" HOME=$T/casa sh "$PK/install.sh" --yes --lang en --user >"$T/u" 2>&1
contiene "$T/u" "Programs already built" "pacchetto: usa i programmi già compilati"
manca "$T/u" "go.dev/dl" "pacchetto: niente Go"
installazioni "$T/r"
contiene "$T/r.ins" "libxkbcommon0" "pacchetto: librerie della GUI (apt)"
manca "$T/r.ins" "golang-go" "pacchetto: niente dipendenze di compilazione"
if [ -x "$T/casa/.local/bin/morrigan" ] && [ -x "$T/casa/.local/lib/morrigan/morrigan-gui" ] && [ ! -e "$T/casa/.local/bin/morrigan-gui" ] \
	&& [ -f "$T/casa/.local/share/applications/io.github.guidocauli.morrigan.desktop" ] \
	&& [ -f "$T/casa/.local/share/icons/hicolor/256x256/apps/io.github.guidocauli.morrigan.png" ]; then
	passa "pacchetto: installati programmi e voce di menu"
else
	fallisce "pacchetto: installati programmi e voce di menu" "$(cat "$T/u")"
fi
# programmi di un altro sistema: si ferma con un messaggio chiaro
printf '\177ELF finto' >"$PK/morrigan"
chmod 755 "$PK/morrigan"
REGISTRO=$T/r PATH="$FINTI:/usr/bin:/bin" HOME=$T/casa2 sh "$PK/install.sh" --yes --lang en --user --no-deps >"$T/u" 2>&1
contiene "$T/u" "download the right package" "pacchetto: architettura sbagliata riconosciuta"

# --- compilazione e installazione vere --------------------------------------------------------
if [ "$COSTRUISCI" = 1 ]; then
	P=$T/prefisso
	# la cache dei moduli di Go già presente: niente scaricamenti e niente
	# file in sola lettura nella cartella temporanea
	GOMODCACHE=$(go env GOMODCACHE) GOCACHE=$(go env GOCACHE) HOME=$T/casa \
		sh "$INST" --yes --lang en --no-deps --prefix "$P" --timer >"$T/u" 2>&1
	s=$?
	if [ "$s" = 0 ]; then passa "installazione: uscita 0"; else fallisce "installazione: uscita $s" "$(cat "$T/u")"; fi
	for f in bin/morrigan lib/morrigan/morrigan-gui share/applications/io.github.guidocauli.morrigan.desktop share/icons/hicolor/scalable/apps/io.github.guidocauli.morrigan.svg share/icons/hicolor/256x256/apps/io.github.guidocauli.morrigan.png; do
		if [ -e "$P/$f" ]; then passa "installato $f"; else fallisce "installato $f" "$(cat "$T/u")"; fi
	done
	contiene "$P/share/applications/io.github.guidocauli.morrigan.desktop" "Exec=$P/bin/morrigan gui" ".desktop: Exec con il percorso installato"
	contiene "$P/share/applications/io.github.guidocauli.morrigan.desktop" "Icon=io.github.guidocauli.morrigan" ".desktop: icona con il nome dell'app"
	if grep -qxF "TryExec=$P/bin/morrigan" "$P/share/applications/io.github.guidocauli.morrigan.desktop"; then passa ".desktop: TryExec sul comando installato"
	else fallisce ".desktop: TryExec sul comando installato" "$(cat "$P/share/applications/io.github.guidocauli.morrigan.desktop")"; fi
	if [ -e "$P/bin/morrigan-gui" ]; then fallisce "un solo comando nel PATH" "$(ls "$P/bin")"; else passa "un solo comando nel PATH"; fi
	"$P/bin/morrigan" version >"$T/v" 2>&1
	contiene "$T/v" "morrigan " "il binario installato parte"
	if [ "$(id -u)" = 0 ]; then
		contiene "$T/u" "The timer is per user" "--timer da root: avviso"
	else
		contiene "$T/u" "timer install" "--timer: installa il timer"
	fi
	HOME=$T/casa sh "$INST" --yes --lang en --prefix "$P" --uninstall >"$T/u" 2>&1
	for f in bin/morrigan lib/morrigan share/applications/io.github.guidocauli.morrigan.desktop share/icons/hicolor/scalable/apps/io.github.guidocauli.morrigan.svg; do
		if [ -e "$P/$f" ]; then fallisce "disinstallato $f" "$(cat "$T/u")"; else passa "disinstallato $f"; fi
	done
	contiene "$T/u" "Morrigan removed" "disinstallazione: messaggio"
fi

echo
if [ "$FALLITE" = 0 ]; then
	echo "$PROVE prove, tutte superate"
else
	echo "$FALLITE prove fallite su $PROVE"
	exit 1
fi
