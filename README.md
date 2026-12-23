# Morrigan

Morrigan — Guido Cauli <guido.cauli@gmail.com>

Auditor di sicurezza e OSINT: scoperta della LAN, port scan, audit della
macchina, CVE dei servizi (NVD e OSV), superficie esterna dell'organizzazione
(sottodomini, DNS, reti, posta, esposizione, TLS, domini simili, violazioni),
accessi abusivi dai log, storico con i cambiamenti, report HTML e JSON con le
evidenze ISO/IEC 27001, recipe e scan programmati, API locale. Nato dentro
Core:WM, ora è un programma indipendente.

## Interfaccia grafica

    morrigan                    apre la finestra (in una sessione grafica)
    morrigan gui [--lang it|en] [--scan BERSAGLIO | --arp | --local]

Un solo comando, `morrigan`: senza argomenti apre l'interfaccia grafica, con
un comando lavora dalla riga di comando. La parte grafica è un eseguibile a
sé (`morrigan-gui`, installato fuori dal PATH in `lib/morrigan/`), così sui
server senza grafica `morrigan` resta un programma statico che non chiede
librerie grafiche.

Le sezioni sono in sei gruppi:

- Lavoro: Incarichi (perimetro, rilievi, registro, report) e Difesa (linee
  di base, indicatori di compromissione, avvisi).
- Rete locale: Rete (dispositivi della LAN con tipo, marca, modello e
  sistema, nuovi e spariti, tipi, produttori; elenco esportabile),
  Porte (port scan con profili; host, servizi, cambiamenti, statistiche), CVE.
- Questa macchina: audit locale (rilievi, socket, pacchetti con i CVE, SUID,
  statistiche) e Log.
- OSINT: Esterno (superficie esterna del perimetro), Accessi (accessi e
  tentativi dai log) e Mappa IP.
- Archivio: Storico (elenco, ricerca, andamento) e Programmati (scan ripetuti,
  recipe, timer del sistema).
- Sistema: Dipendenze.

**Navigazione.** In testa al contenuto il percorso Gruppo › Sezione › Scheda ›
Dettaglio, ogni pezzo cliccabile, con indietro e avanti (Alt+← e Alt+→). I
dettagli (un rilievo, una riga di log, un indirizzo, le deviazioni) si aprono
dentro la pagina; Esc li chiude. Ctrl+K apre «Vai a…»: sezioni, schede,
incarichi, rilievi, scan recenti e linee di base, con la ricerca per parole.
Le sezioni sono collegate: da un rilievo allo scan che l'ha trovato, al port
scan dell'host, alla Mappa IP, agli indicatori e alla scheda NVD del CVE; dal
registro dell'incarico ai suoi scan e rilievi; dallo storico alla linea di
base e all'incarico attivo; da host e dispositivi al menu ⋯ con le stesse
azioni.

**File e cartelle** si scelgono con il dialogo del sistema: il portale XDG
sotto Core:WM e negli altri desktop Linux (il selettore del desktop, con i
suoi segnalibri), zenity se non c'è il portale, i dialoghi nativi su Windows e
macOS; quello di Fyne solo come ultima scelta (`MORRIGAN_DIALOGHI=fyne` o
`zenity` per forzarli). Ogni percorso si scrive anche a mano, con «Sfoglia…».

Ogni pagina ha in alto le tessere di sintesi e i risultati in schede, con
classifiche e grafici. Tema Next, font CoreHack Mono. Procedure guidate per
il primo perimetro (reti e ASN proposti dal dominio), le chiavi API (con la
prova), le recipe, le fonti degli accessi e la conferma dei moduli attivi.

**Mappe**: paesi colorati per quantità e un punto per indirizzo (zoom con la
rotella, trascinamento, nome e valore al passaggio del puntatore, dettaglio
al clic). Confini Natural Earth 1:50m (pubblico dominio, da world-atlas) e
nomi dei paesi da i18n-iso-countries (MIT), incorporati nel programma.
**Mappa IP** localizza gli indirizzi di un elenco, di un file o di uno scan
(accessi, superficie esterna, port scan, storico): posizione, rete, ASN e
intestatario, con un database mmdb locale (GeoLite2 o DB-IP Lite City e ASN)
o con RIPEstat; statistiche per paese, rete e intestatario, esportazione CSV.

**Log**: journal di systemd per servizio (anche journal raccolti in una
cartella), file di testo (anche `.gz`, con la data dalle righe syslog,
RFC 3339 e RFC 5424), registro di sistema su macOS (`log show`) e Windows
(registro eventi). Filtri insieme: servizi, programma, host, priorità,
periodo, testo incluso ed escluso (anche espressioni regolari, con o senza
maiuscole). Segui mostra le nuove righe man mano; statistiche per servizio,
priorità e ora; esportazione in testo.

## OSINT

Morrigan analizza solo ciò che è dichiarato in un **perimetro**: domini, reti,
ASN, esclusioni, CA attese, zone DNS da confrontare (DNSDesk/`dnsadm` o file
di zona). I moduli **passivi** interrogano solo fonti pubbliche; quelli
**attivi** (TLS e web, trasferimento di zona) si connettono agli host del
perimetro e vanno confermati una volta per perimetro. Niente indagini sulle
persone: delle violazioni si vedono solo le caselle del dominio e i conteggi.

| Modulo | Fonti | Cosa cerca |
| --- | --- | --- |
| Sottodomini | Cert Spotter, crt.sh, subfinder | nomi nei certificati, CA non attese |
| DNS | risolutore del sistema | CNAME orfani (takeover), nomi spariti, IP privati pubblicati, CAA, DNSSEC, jolly, AXFR (attivo) |
| Reti e ASN | RIPEstat | prefissi annunciati e non dichiarati, nomi ospitati fuori dalle reti |
| Posta | DNS, HTTPS | SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, liste nere |
| Esposizione | Shodan InternetDB, Censys (chiave) | porte, servizi, CVE, confronto con il port scan interno |
| TLS e web (attivo) | connessione diretta | certificati, versioni e cifrari, HSTS, intestazioni |
| Domini simili | dnstwist | varianti registrate, con server di posta |
| Violazioni | Have I Been Pwned (chiave) | caselle del dominio in violazioni note |

Ogni rilievo ha il suo «cosa fare»; i nomi trovati si confrontano con le zone
gestite (host ombra, DNS non allineato) e con l'inventario.

**Accessi**: accessi riusciti e tentativi da journal, file syslog/rsyslog
(anche `.gz`), OPNsense, Wazuh (`alerts.json`) e registro Sicurezza di
Windows; posizione degli indirizzi da un database mmdb (GeoLite2 o DB-IP Lite
City, cercato nei posti soliti) o da RIPEstat; utenti confrontati con FreeIPA
(`ipa user-find`) o con un file. Regole: raffiche di tentativi, tentativi
seguiti da un accesso, utenti sconosciuti, accessi diretti dell'amministratore,
paesi e ore insolite, spostamenti impossibili.

**Recipe**: scan ripetibili (scopo, perimetro, moduli, frequenza, notifica,
report, webhook); le predefinite sono `new-domain`, `weekly-mail`, `exposure`
e `ssh-access`. Perimetri e recipe si esportano e importano in un pacchetto
`.morrigan` (le chiavi API non ne fanno mai parte); gli schemi JSON dei
formati si scrivono con `morrigan schemas CARTELLA`.

**API locale** (`morrigan serve`): REST su un socket Unix dell'utente e, a
richiesta, su una porta TCP con un token (`api-token` nella configurazione;
TLS obbligatorio fuori da 127.0.0.1). Con `--web` serve anche un'interfaccia
web. Percorsi: `/v1/perimeters`, `/v1/recipes`, `/v1/runs`, `/v1/scans`
(`/report`), `/v1/findings`, `/v1/modules`, `/v1/keys` (solo lo stato),
`/v1/schemas/NOME`, `/v1/export`, `/v1/import`.

## Identificazione dei dispositivi

Dopo la scoperta della rete Morrigan chiede a ogni dispositivo chi è, solo
con i protocolli con cui i dispositivi si presentano da sé, senza accessi né
credenziali:

- **mDNS / DNS-SD** (Bonjour, Avahi, Chromecast, AirPlay, stampanti IPP,
  HomeKit, Matter…): servizi, nome `.local`, modello dai campi TXT
  (`rpMd`, `am`, `md`, `ty`, `usb_MDL`, `model`);
- **SSDP / UPnP**: la descrizione del dispositivo (produttore, modello, tipo),
  letta solo dall'indirizzo che risponde;
- **NetBIOS** (NBSTAT): nome del computer e gruppo di lavoro;
- **DNS inverso**;
- con i privilegi e l'opzione *Rileva il sistema con nmap*, anche `nmap -O`
  e la versione dei servizi più comuni (più lento).

Il tipo (router, access point, stampante, telefono, computer, NAS, TV,
telecamera, domotica, macchina virtuale…) si ricava da queste fonti, poi
dal gateway predefinito, dal nome e dal produttore della scheda di rete; un
dispositivo che dice solo il suo MAC privato è un «dispositivo mobile».
Ogni dispositivo dice da quali fonti vengono le sue informazioni. Le
risposte valgono solo dagli indirizzi della rete scansionata; il giro dura
circa 3 secondi.

L'elenco dei dispositivi (Rete) e quello degli host (Porte) si esportano con
*Esporta…* (un menu sceglie il formato) o `morrigan list ID --format F
[-o FILE]` in testo, Markdown, CSV, TSV, JSON e HTML, e come connessioni:

- **Remmina**: un profilo `.remmina` per connessione SSH, RDP o VNC, nel
  gruppo Morrigan › rete; *Esporta…* chiede la cartella e propone quella di
  Remmina (`~/.local/share/remmina`, anche Flatpak e Snap), dove i profili
  compaiono subito. `morrigan list ID --format remmina -o CARTELLA` li scrive
  lì, con un file `.zip` li mette in un archivio. Esportare di nuovo aggiorna
  gli stessi profili.
- **Monarch / Core:WM**: voci `[host."nome"]` di `hosts.toml` per tutti i
  dispositivi, con indirizzo, protocollo (ssh, https, http, ftp) e porta,
  tipo, gruppo `morrigan` e note (marca, modello, sistema, MAC, servizi
  trovati), da aggiungere a `~/.config/corewm/hosts.toml`.
- **RexDesk**: un file `.rexdesk.json` nel formato di esportazione di
  RexDesk (*Importa*), con le connessioni SSH, RDP e VNC nel gruppo
  Morrigan › rete. RexDesk importa anche la cartella dei profili di Remmina.

Le connessioni vengono dai servizi trovati (porte aperte dello scan delle
porte, servizi annunciati via mDNS); senza servizi noti dal tipo e dal
sistema (Windows: RDP; computer, server, router, NAS, Linux: SSH). Utenti e
password non ci sono: li chiedono i client. Nel CSV i campi che
comincerebbero con `=`, `+`, `-` o `@` hanno un apostrofo davanti (niente
formule nei fogli di calcolo da nomi che vengono dalla rete).

## Dipendenze

Morrigan è un programma a sé: la riga di comando è un solo eseguibile senza
librerie (Go senza cgo), la GUI chiede solo le librerie grafiche del sistema.
Il resto sono programmi esterni che Morrigan usa se ci sono:

| Programma | Serve a | |
|---|---|---|
| nmap | scoperta della LAN, porte, servizi, sistemi operativi | necessario |
| Npcap (Windows) | scoperta della LAN e SYN scan di nmap | necessario |
| arp-scan | scoperta della LAN più rapida e completa | consigliato |
| pkexec / sudo | scan con privilegi (SYN, sistemi operativi) | consigliato |
| notify-send | notifiche degli scan programmati | facoltativo |
| journalctl | log di accesso da systemd | facoltativo |
| dnstwist | domini somiglianti (OSINT) | facoltativo |
| subfinder | sottodomini da fonti passive (OSINT) | facoltativo |
| ipa | utenti e host di FreeIPA | facoltativo |
| dnsadm | zone DNS di DNSDesk | facoltativo |
| GeoLite2 (mmdb) | geolocalizzazione degli IP senza rete | facoltativo |

`morrigan deps` (o la pagina Sistema → Dipendenze della GUI) mostra cosa c'è,
cosa manca e il comando per installarlo con il gestore di pacchetti del
sistema; `morrigan deps --all` include i facoltativi, `--json` per gli script.

Librerie della GUI su Linux, se non si usano i pacchetti .deb/.rpm/Arch:

    Debian/Ubuntu   apt install libgl1 libx11-6 libxcursor1 libxrandr2 libxinerama1 libxi6 libxxf86vm1 libxkbcommon0 libwayland-client0
    RedHat/Fedora   dnf install mesa-libGL libX11 libXcursor libXrandr libXinerama libXi libXxf86vm libxkbcommon libwayland-client
    Arch            pacman -S libglvnd libx11 libxcursor libxrandr libxinerama libxi libxxf86vm libxkbcommon wayland

## Installazione

Dai pacchetti di una release (github.com/guidocauli/morrigan/releases):

    Debian/Ubuntu   apt install ./morrigan_*.deb ./morrigan-gui_*.deb
    RedHat/Fedora   dnf install ./morrigan-*.rpm      (arp-scan: EPEL su RHEL/Alma/Rocky)
    Arch            pacman -U morrigan-*.pkg.tar.zst
    altri sistemi   estrai l'archivio del sistema e lancia l'installatore che contiene

I pacchetti delle distribuzioni portano con sé le dipendenze: `morrigan`
dipende da nmap e consiglia arp-scan, polkit e libnotify; il pacchetto
`morrigan-gui` aggiunge la parte grafica (in /usr/lib/morrigan) e dipende da
`morrigan` e dalle librerie grafiche. Negli archivi .tar.gz e .zip
l'installatore trova i programmi già compilati accanto a sé: installa solo
le dipendenze per usarli, niente Go né compilatore.

Su macOS i programmi non sono firmati da Apple: al primo avvio aprire
Morrigan.app con clic destro → Apri (oppure
`xattr -dr com.apple.quarantine Morrigan.app`).

Dal sorgente, Linux, FreeBSD, OpenBSD, NetBSD, macOS:

    ./install.sh                dipendenze, compilazione, installazione in /usr/local
    ./install.sh --user         per questo utente (~/.local), senza privilegi
    ./install.sh --timer        anche il timer degli scan programmati
    ./install.sh --help         tutte le opzioni (--runtime-only, --no-deps, --no-gui,
                                --uninstall, --dry-run…)

Riconosce apt, dnf/yum (con EPEL per arp-scan su RHEL, AlmaLinux e Rocky),
pacman, zypper, apk, xbps, pkg, pkg_add, pkgin e Homebrew; installa Go
ufficiale se quello del sistema è più vecchio di 1.21. Funziona anche fuori
dal repository (scarica il sorgente). Sui BSD è scritto in sh, non serve bash.

Windows (PowerShell, dal sorgente o dall'archivio .zip della release):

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

Con le scale frazionarie dello schermo (125%, 150%) il testo della GUI è
nitido se si compila con due file di Fyne modificati, come fanno `build.sh`,
gli installatori e le release:

    go build -overlay "$(go run ./tools/nitido)" ./cmd/morrigan-gui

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
    arp [RETE] [--no-identify] [--deep]
                                dispositivi della LAN, identificati (--deep: anche nmap -O)
    scan BERSAGLIO… [--profile discovery|quick|full|footprint|vuln] [--ports P]
    local                       audit di questa macchina
    cve ID [--refresh]          CVE di uno scan
    history | show ID | delete ID | report ID [--html|--json-report] [-o FILE]
    list ID [--format txt|md|csv|tsv|json|html] [-o FILE]
                                l'elenco dei dispositivi o degli host di uno scan
                                (formato da --format o dall'estensione di -o)
    known [MAC NOME|--remove MAC]
    schedules | schedule-add … | schedule-set … | schedule-del ID | run-scheduled [ID]
    geo [IP…|-] [--scan ID]     posizione, rete e ASN degli indirizzi
    logs [journal|file|system] [--unit U] [--file PERCORSO] [--program P] [--host H]
         [--priority 0-7|nome] [--since 2h|3d|DATA] [--grep T] [--exclude T]
         [--regex] [--case] [--boot] [--dir CARTELLA] [--max N] [--follow]
    external PERIMETRO [--modules M,…] [--active]   superficie esterna
    access [FONTE] [--days N]   accessi dai log
    access-config show|save FILE
    perimeter list|show|save FILE|add NOME --domain D [--network N] [--asn N]|delete
    recipe list|show|save FILE|delete|run NOME [--perimeter P]
    modules [PERIMETRO] | keys | key set FONTE CHIAVE | key remove FONTE
    export FILE [--perimeter P] [--recipe R] | import FILE [--yes] | schemas CARTELLA
    serve [--socket PERCORSO] [--tcp INDIRIZZO --cert FILE --key FILE] [--web]
    engagement [list] | new NOME --scope R[,R] [--exclude R] [--kind audit|blue|red|purple]
               [--client C] [--auth RIF] [--by CHI] [--from DATA] [--to DATA] [--rules T] [--use]
    engagement edit ID … | show|log|verify [ID] | use ID | leave | close|reopen ID
    engagement check BERSAGLIO [ID] | note TESTO
    engagement pause|resume ID  sospende (ogni scan fermato) e riprende
    finding verify ID | attach ID FILE [--note N]
    engagement report [ID] [--format pdf|html|docx|md|json|csv] [--summary]
               [--status S,…|open] [--min-severity S] [--no-log] [-o FILE|-]
    findings [--status STATO|open] [--engagement ID]
    finding show ID | set ID [--status S] [--severity S] [--owner O] [--due DATA] [--note N] [--evidence T]
    finding add --title T [--severity S] [--asset A] | finding import SCAN
    baseline [list] | set SCAN [--note N] | remove CHIAVE|SCAN | diff SCAN
    ioc [list] | add VALORE… [--note N] | remove VALORE | import FILE | check VALORE…
        | update [--force] | feeds | feed enable|disable|remove NOME | feed add NOME URL
    alerts [show] | save FILE | test
    deps [--all]                dipendenze: cosa c'è, cosa manca, come installarlo
    gui                         l'interfaccia grafica
    version

Le chiavi API si possono dare anche con le variabili `MORRIGAN_KEY_CENSYS`,
`MORRIGAN_KEY_HIBP` e `MORRIGAN_KEY_CERTSPOTTER`.

## Difesa

- **Linee di base.** Uno scan dello storico approvato come stato atteso di
  una rete, di un insieme di host, di questa macchina o della superficie
  esterna. Ogni scan successivo della stessa serie viene confrontato con lui:
  dispositivi, host, porte, servizi cambiati, socket in ascolto, file SUID,
  nomi e porte esposte che non c'erano sono deviazioni, finché non si
  correggono o non si approva un nuovo stato.
- **Indicatori di compromissione.** Indirizzi, reti e domini ostili: una
  lista propria (`ioc.txt` nella cartella della configurazione) e liste
  pubbliche da accendere (abuse.ch Feodo Tracker e URLhaus, Spamhaus DROP,
  blocklist.de, o altre). Si cercano in dispositivi della LAN, host del
  port scan, accessi (critico se l'accesso è riuscito) e superficie esterna,
  sulle copie locali: gli scan non usano la rete per questo. Le liste si
  aggiornano con `morrigan ioc update` e prima degli scan programmati.
- **Accessi.** Oltre alle regole di prima: password spraying (molti utenti
  da un indirizzo) e attacchi distribuiti (molti indirizzi su un utente).
- **Avvisi.** I cambiamenti che contano degli scan programmati (o di tutti)
  per posta (SMTP con STARTTLS o TLS) e a un webhook (JSON, Slack e
  Mattermost, Microsoft Teams). `morrigan alerts test` manda una prova.

Deviazioni e indicatori diventano rilievi come gli altri: pagine (scheda
Difesa di Rete e Porte), cambiamenti, notifiche, incarichi e report.

## Incarichi

Un incarico è il lavoro autorizzato: nome, tipo (verifica, blue, red,
purple), committente, estremi dell'autorizzazione, periodo e perimetro
(indirizzi, reti, intervalli, nomi e domini, con le esclusioni). Con un
incarico attivo:

- gli scan con bersagli fuori dal perimetro, o fuori dal periodo, vengono
  fermati prima di partire e il rifiuto resta nel registro; un bersaglio che
  tocca un indirizzo escluso viene rifiutato intero;
- ogni azione (scan, rifiuti, rilievi, cambi di stato, note, perimetro) va
  nel registro delle azioni, in sola aggiunta, con una catena di impronte
  SHA-256: `morrigan engagement verify` trova una riga tolta, cambiata o
  spostata;
- i rilievi degli scan (audit locale, analisi delle porte, CVE, superficie
  esterna) entrano nell'elenco dell'incarico: lo stesso problema visto in
  più scan resta un rilievo solo, con le prove di ciascuno. Il ciclo di vita
  è nuovo → confermato → in correzione → risolto → verificato, oppure rischio
  accettato o falso positivo; un rilievo risolto che uno scan non trova più
  diventa verificato, uno che riappare viene riaperto.

Il report dell'incarico (`morrigan engagement report` o il pulsante Report)
raccoglie autorizzazione, perimetro e regole, scan eseguiti e fermati,
rilievi con prove e storia, i controlli ISO/IEC 27001 di cui gli scan sono
evidenza e l'ultima impronta del registro. Due tagli: tecnico (rilievi in
dettaglio e registro in appendice) e sintesi per la direzione. Formati: PDF,
HTML stampabile, Word (.docx, si apre anche con LibreOffice), Markdown, JSON
con tutti i dati, CSV dei rilievi. I report vanno nella cartella dei report,
sotto l'incarico; ognuno resta nel registro con la sua impronta SHA-256.

**Regole di ingaggio applicate.** Oltre al testo delle regole, l'incarico
ha regole che Morrigan fa rispettare a ogni scan: giorni e ore ammessi (anche
a cavallo della mezzanotte), profili del port scan ammessi (per esempio
niente `vuln`), niente scan con i privilegi, niente moduli attivi sulla
superficie esterna, ritmo di nmap e arp-scan (pacchetti al secondo, tempi
T2-T4). Uno scan fuori regola viene fermato prima di partire e resta nel
registro. **Sospendi** ferma subito lo scan in corso e ogni scan successivo
finché l'incarico non riprende.

**Verifica e prove.** Dal rilievo, «Verifica ora» (o `morrigan finding
verify`) rifà lo scan che l'ha trovato, stretto sulla sua porta: dentro
l'incarico attivo, con perimetro e regole. Se il rilievo non c'è più ed era
risolto diventa verificato; se c'è ancora la verifica è una prova in più (e
un rilievo risolto viene riaperto). Le verifiche usano solo gli script sicuri
dei profili footprint e vuln di nmap: niente forza bruta, niente exploit,
niente DoS. I file allegati a un rilievo (schermate, output, documenti) si
copiano nella cartella dell'incarico con la loro impronta SHA-256, registrata
nel registro e nel report; l'impronta si ricontrolla dal rilievo. La scheda
**Risorse** raccoglie i rilievi per host, i più gravi in cima.

I dati stanno nella cartella dei dati, in `engagements/ID/`
(`engagement.json`, `log.jsonl`, `findings.json`, `evidence/`).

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

I controlli del kernel (sysctl) valgono su Linux, sui BSD e su macOS; su
macOS anche SIP, Gatekeeper e FileVault; su Windows account, UAC, desktop
remoto, SMBv1, Defender e firewall. I file SUID si confrontano con i
pacchetti su Linux e FreeBSD e con il sistema base su macOS, OpenBSD e NetBSD.

### Pacchetti

    Debian/Ubuntu   apt install nmap arp-scan libnotify-bin
    RedHat/Fedora   dnf install nmap arp-scan libnotify
    Arch            pacman -S nmap arp-scan libnotify
    FreeBSD         pkg install nmap arp-scan
    OpenBSD         pkg_add nmap arp-scan
    macOS           brew install nmap arp-scan
    Windows         nmap da nmap.org (con Npcap)

Facoltativi per l'OSINT: `dnstwist` (domini simili, `pipx install dnstwist`),
`subfinder` (sottodomini), un database mmdb GeoLite2 o DB-IP Lite City
(posizione degli accessi; senza, si usa RIPEstat).

### Icona degli eseguibili Windows

Le risorse (icona, versione, manifest) sono in `cmd/*/winres/` e già
compilate nei file `rsrc_windows_*.syso`, che `go build` include da solo.
Con `go-winres` (`go install github.com/tc-hib/go-winres@latest`) `build.sh`
e il workflow della release le rigenerano con la versione della release.

### Rilasci

Le release su GitHub hanno un pacchetto per sistema: Linux amd64 e arm64
(programmi, voce di menu e icona), macOS universale (`Morrigan.app` e la riga
di comando), Windows amd64, e la sola riga di comando per FreeBSD, OpenBSD e
NetBSD. Le crea il workflow `.github/workflows/release.yml` al push di un tag
`v*`; `SHA256SUMS` ha le impronte di tutti i file.

## Licenza

GPL-3.0. Il PDF dei report usa go-pdf/fpdf (MIT) e i caratteri Go
(licenza BSD, incorporati nel file PDF).
