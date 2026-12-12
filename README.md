# Morrigan

Morrigan — Guido Cauli <guido.cauli@gmail.com>

Auditor di sicurezza: scoperta della LAN, port scan, audit della macchina,
CVE dei servizi (NVD e OSV), storico con i cambiamenti, report HTML e JSON,
scan programmati. Nato dentro Core:WM, ora è un programma indipendente.

## Interfaccia grafica

    morrigan-gui [--lang it|en] [--scan BERSAGLIO | --arp | --local]
    morrigan gui                (la stessa, dalla riga di comando)

Sezioni: Rete (dispositivi della LAN, dispositivi noti), Porte (port scan con
profili, note dell'analisi, CVE di ogni servizio), CVE (filtro e dettaglio),
Questa macchina (audit locale), Storico (apertura, report HTML e JSON),
Programmati (scan ripetuti e timer del sistema). Tema Next, font CoreHack Mono.

## Installazione

Linux, FreeBSD, OpenBSD, NetBSD, macOS:

    ./install.sh                dipendenze, compilazione, installazione in /usr/local
    ./install.sh --user         per questo utente (~/.local), senza privilegi
    ./install.sh --timer        anche il timer degli scan programmati
    ./install.sh --help         tutte le opzioni (--runtime-only, --no-deps, --no-gui,
                                --uninstall, --dry-run…)

Riconosce apt, dnf/yum (con EPEL per arp-scan su RHEL, AlmaLinux e Rocky),
pacman, zypper, apk, xbps, pkg, pkg_add, pkgin e Homebrew; installa Go
ufficiale se quello del sistema è più vecchio di 1.21. Funziona anche fuori
dal repository (scarica il sorgente). Sui BSD è scritto in sh, non serve bash.

Windows (PowerShell):

    powershell -ExecutionPolicy Bypass -File install.ps1 [-Timer] [-NoGui] [-Uninstall]

Usa winget per nmap, Npcap, Go, Git e gcc (WinLibs); installa in
`%LOCALAPPDATA%\Programs\Morrigan`, con il collegamento nel menu Start.

Prove dell'installatore: `sh tests/install_test.sh` (gestori di pacchetti
finti, più un'installazione vera in una cartella temporanea).

## Compilazione

    ./build.sh                  riga di comando per tutti i sistemi, GUI per
                                questo sistema (e per Windows, con mingw-w64)
    go build ./cmd/morrigan     solo la riga di comando (senza cgo)
    go build ./cmd/morrigan-gui la GUI (Fyne, serve cgo)

Per la GUI servono un compilatore C e le librerie di OpenGL e X11:

    Debian/Ubuntu   apt install gcc libgl1-mesa-dev xorg-dev libxkbcommon-dev libwayland-dev
    RedHat/Fedora   dnf install gcc libX11-devel libXcursor-devel libXrandr-devel libXinerama-devel mesa-libGL-devel libXi-devel libXxf86vm-devel libxkbcommon-devel wayland-devel
    Arch            pacman -S gcc libgl libx11 libxcursor libxrandr libxinerama libxi libxkbcommon wayland
    FreeBSD         pkg install go gcc pkgconf xorgproto libX11 libXcursor libXrandr libXinerama libXi libXxf86vm mesa-libs
    OpenBSD         pkg_add go (X11 è nel sistema base)
    macOS           xcode-select --install
    Windows         gcc di MSYS2 (mingw-w64)

Il workflow `.github/workflows/build.yml` compila e prova tutto su Linux,
Windows e macOS.

## Comandi

    morrigan [--json] [--lang CODICE] COMANDO

    networks | tools            reti della macchina, strumenti disponibili
    arp [RETE]                  dispositivi della LAN
    scan BERSAGLIO… [--profile discovery|quick|full|footprint|vuln] [--ports P]
    local                       audit di questa macchina
    cve ID [--refresh]          CVE di uno scan
    history | show ID | delete ID | report ID [--html|--json-report] [-o FILE]
    known [MAC NOME|--remove MAC]
    schedules | schedule-add … | schedule-set … | schedule-del ID | run-scheduled [ID]
    gui                         l'interfaccia grafica
    version

## Cartelle

| | Linux e BSD | macOS | Windows |
| --- | --- | --- | --- |
| Configurazione | `~/.config/morrigan` | `~/Library/Application Support/Morrigan` | `%APPDATA%\Morrigan` |
| Storico | `~/.local/state/morrigan` | `…/Morrigan/State` | `%LOCALAPPDATA%\Morrigan` |

Al primo avvio su Linux e BSD Morrigan copia storico e configurazione di
Core:WM (`~/.local/state/corewm/morrigan`, `~/.config/corewm/morrigan`),
senza toccare gli originali.

## Scan programmati

    morrigan timer install      installa il timer del sistema (ogni 5 minuti)
    morrigan timer remove       lo rimuove
    morrigan timer              stato

Il timer avvia `morrigan run-scheduled`, che esegue gli scan scaduti. Usa
il timer di systemd dell'utente su Linux, la crontab dell'utente su BSD (e
su Linux senza systemd), un LaunchAgent su macOS e l'Utilità di
pianificazione su Windows (con `morrigan-gui.exe`, che non apre una console).

## Sistemi

Morrigan gira su Linux, FreeBSD, OpenBSD, NetBSD, macOS e Windows (amd64 e
arm64). Lo scan delle porte usa nmap; il resto cambia da un sistema all'altro:

| | Dispositivi della LAN | Socket in ascolto | Firewall | Privilegi | Notifiche |
| --- | --- | --- | --- | --- | --- |
| Linux | arp-scan, oppure nmap + `/proc/net/arp` | ss, `/proc/net` | firewalld, ufw, nftables, iptables | pkexec, doas, sudo | notify-send |
| FreeBSD | arp-scan, oppure nmap + `arp -an` | sockstat | pf, ipfw, ipfilter (`rc.conf`) | pkexec, doas, sudo | notify-send |
| OpenBSD, NetBSD | arp-scan, oppure nmap + `arp -an` | netstat | pf, npf | doas, sudo | notify-send |
| macOS | arp-scan, oppure nmap + `arp -an` | netstat + lsof | firewall delle applicazioni | finestra della password di sistema | Centro notifiche |
| Windows | nmap (con Npcap) + `arp -a` | netstat + tasklist | Windows Defender Firewall | Morrigan avviato come amministratore | notifiche di Windows |

I controlli del kernel (sysctl) e le regole del firewall sono per ora solo
su Linux; i file SUID si confrontano con i pacchetti su Linux e FreeBSD e
con il sistema base su macOS, OpenBSD e NetBSD.

### Pacchetti

    Debian/Ubuntu   apt install nmap arp-scan libnotify-bin
    RedHat/Fedora   dnf install nmap arp-scan libnotify
    Arch            pacman -S nmap arp-scan libnotify
    FreeBSD         pkg install nmap arp-scan
    OpenBSD         pkg_add nmap arp-scan
    macOS           brew install nmap arp-scan
    Windows         nmap da nmap.org (con Npcap)

## Licenza

GPL-3.0
