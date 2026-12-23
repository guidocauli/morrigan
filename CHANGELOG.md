# Morrigan — modifiche

## 2026.12.3

### Testo nitido alle scale frazionarie
- Al 125%, 150%, 175% e oltre il testo dell'interfaccia non è più sfocato:
  CoreHack Mono ha una versione disegnata sui pixel per ogni misura, ogni
  lettera cade su un pixel intero, e il testo non viene più allungato di un
  pixel in altezza. I corpi seguono la scala della finestra (a 150% il testo
  è un paio di punti percentuali più largo). A scala 100% non cambia niente.

### Pacchetti
- Le release contengono solo i pacchetti per Linux (amd64 e arm64: archivio,
  .deb, .rpm, Arch). Su Windows, macOS e BSD Morrigan si installa dal
  sorgente con gli stessi installatori.

### Correzioni
- In una tessera molto stretta le parti della finestra non si sovrappongono
  più: quello che non ci sta esce dal bordo.

## 2026.12.2

### Correzioni
- Avvisi: se un webhook non risponde, il messaggio d'errore (stato degli
  avvisi, journal) riporta solo il nome del server, non l'indirizzo completo
  con il suo segreto.
- Rete: i nomi UPnP lunghi non si tagliano più a metà di un carattere.

### Misura giusta fin dall'avvio
- All'avvio in un window manager tiling (Core:WM, Sway…) Fyne riceveva la
  misura della tessera dopo aver disposto il contenuto alla sua: testi a
  capo e righe adattive si sovrapponevano finché non si ridimensionava la
  finestra. Ora, poco dopo ogni cambio di misura, il contenuto si dispone di
  nuovo con la larghezza giusta (una volta per raffica, niente lavoro a
  misura ferma).

### Esportazione per Remmina, Monarch e RexDesk
- *Esporta…* (Rete, Porte) apre un menu dei formati; oltre a testo,
  Markdown, CSV, TSV, JSON e HTML: profili di Remmina (nella cartella di
  Remmina o in un .zip), voci di hosts.toml per l'inventario di Monarch e
  Core:WM, esportazione di RexDesk (.rexdesk.json). Anche
  `morrigan list ID --format remmina|monarch|rexdesk`.
- Connessioni dalle porte aperte e dai servizi mDNS; senza, dal tipo e dal
  sistema. Gruppi Morrigan › rete; nomi ripetuti resi unici.

### Un solo comando, `morrigan`
- `morrigan` senza argomenti apre l'interfaccia grafica (in una sessione
  grafica), con un comando lavora dalla riga di comando; `morrigan gui`
  resta. La parte grafica va in `lib/morrigan/morrigan-gui`, fuori dal
  PATH: l'installazione toglie la vecchia `bin/morrigan-gui`.
- Voce di menu e icona con il nome dell'app (`io.github.guidocauli.morrigan`,
  vettoriale e 256×256): nessun tema di icone la copre.
- Rete: la scelta della rete su una riga a sé e le opzioni una per riga, il
  testo non si sovrappone più nelle finestre strette.

### Rete: dispositivi identificati, elenco esportabile
- Dopo la scoperta, ogni dispositivo viene identificato da mDNS/DNS-SD,
  SSDP/UPnP, NetBIOS e DNS inverso (e con i privilegi, a scelta, da
  nmap -O): tipo, marca, modello, sistema operativo, nome annunciato, gruppo
  di lavoro, servizi e fonti. Sotto ogni dispositivo una riga con tipo,
  marca e modello, sistema e nome; nuova scheda Tipi.
- Porte: il tipo di dispositivo dalla classe del sistema di nmap.
- *Esporta…* (Rete e Porte) e `morrigan list ID`: testo, Markdown, CSV,
  TSV, JSON, HTML; CSV protetto dalle formule.

### Finestre strette (window manager tiling)
- Testo e pulsanti non escono più dalla finestra: file di pulsanti e opzioni
  vanno a capo, i campi in colonne diventano righe, le tessere dei conti si
  dispongono su più righe, le righe delle tabelle si stringono (testo con i
  puntini), i profili e le frequenze sono a tendina, nomi, dettagli,
  percorsi e uscite dei comandi vanno a capo; errori lunghi in basso con i
  puntini. Ogni pagina sta in 520 px (prova automatica, anche con risultati).
- Porte: con i risultati la spiegazione del profilo si toglie per lasciare
  posto alla tabella (torna cambiando profilo); il profilo è un campo della
  prima riga.
- Questa macchina: file SUID a capo e copiabili.

### Risultati dello scan delle porte: leggibili e copiabili
- «Copia tutto» copia lo scan in testo (intestazione, comando, host, porte,
  rilievi, CVE in ordine di gravità, uscita degli script NSE); «Copia host»
  e il pulsante su ogni porta, ogni rilievo e ogni script copiano solo quel
  risultato.
- Uscita degli script NSE a capo, senza scorrimento orizzontale (prima si
  prendeva la rotella e la pagina non scorreva); anche gli script dell'host
  (smb-os-discovery…), che prima non si vedevano.
- Versioni lunghe di nmap intere sotto la riga della porta.

### Verifiche autorizzate (Red)
- Regole di ingaggio applicate a ogni scan dell'incarico attivo: giorni e
  ore, profili ammessi, privilegi, moduli attivi della superficie esterna,
  ritmo di nmap e arp-scan (--max-rate, -T2/-T3/-T4). Scan fuori regola
  fermati e registrati.
- Incarico sospeso (Sospendi/Riprendi, `engagement pause|resume`): ferma lo
  scan in corso e ogni scan successivo.
- Verifica di un rilievo (`finding verify`, «Verifica ora»): lo scan che
  l'ha trovato, stretto sulla sua porta; esito nel ciclo di vita.
- Copertura per porta: una verifica mirata non segna assenti i rilievi delle
  porte che non ha guardato.
- Allegati ai rilievi con impronta SHA-256 (`finding attach`, «Allega
  file…»), controllo dell'impronta, nel registro e nel report.
- Scheda Risorse: rilievi per host; ricerca nei rilievi.
- Report: regole applicate, profilo di ogni scan, allegati con impronta.

### Interfaccia: navigazione, collegamenti, scelta dei file
- Percorso in testa (Gruppo › Sezione › Scheda › Dettaglio) cliccabile, con
  indietro e avanti (Alt+←, Alt+→) e cronologia di sezioni, schede e dettagli.
- Dettagli dentro la pagina al posto dei dialoghi: rilievo, deviazioni, riga
  di log, indirizzo degli accessi e della Mappa IP; Esc li chiude.
- «Vai a…» (Ctrl+K): sezioni, schede, incarichi, rilievi, scan, linee di base.
- Collegamenti fra le sezioni: rilievo → scan, port scan dell'host, Mappa IP,
  indicatori, NVD; registro → scan e rilievi; CVE → host e rilievo
  dell'incarico; storico → linea di base, incarico attivo, deviazioni; menu ⋯
  su host e dispositivi; righe di log → indirizzi.
- File e cartelle con i dialoghi del sistema (portale XDG, zenity, nativi su
  Windows e macOS); campo percorso comune con «Sfoglia…» per log, file degli
  utenti, database GeoIP, cartella dei journal; «Salva come…» per i report.

### Difesa
- Linee di base: uno scan approvato come stato atteso; deviazioni (dispositivi,
  host, porte, servizi cambiati, socket in ascolto, file SUID, nomi e porte
  esposte) come rilievi. `morrigan baseline`, pagina Difesa.
- Indicatori di compromissione: lista propria e liste pubbliche (abuse.ch,
  Spamhaus DROP, blocklist.de), cercati in LAN, port scan, accessi e
  superficie esterna. `morrigan ioc`.
- Accessi: password spraying e attacchi distribuiti su un utente.
- Avvisi per posta (SMTP, STARTTLS o TLS) e webhook (JSON, Slack/Mattermost,
  Teams). `morrigan alerts`.
- Rete e Porte: scheda Difesa; il report di uno scan mostra anche i suoi
  rilievi di difesa.

### Report degli incarichi
- Report tecnico o di sintesi per la direzione: autorizzazione, perimetro,
  scan eseguiti e fermati, rilievi per gravità e stato, priorità, rilievi con
  prove e storia, controlli ISO/IEC 27001, integrità del registro.
- Formati: PDF (scritto da Morrigan, senza programmi esterni), HTML
  stampabile, Word .docx (anche LibreOffice), Markdown, JSON, CSV dei rilievi.
- Ogni report prodotto va nel registro delle azioni con la sua impronta.

### Incarichi, registro delle azioni, rilievi
- Incarichi: perimetro autorizzato (indirizzi, reti, intervalli, nomi,
  domini, esclusioni), autorizzazione, periodo, regole di ingaggio. Pagina
  Incarichi e comandi `morrigan engagement` e `morrigan finding(s)`.
- Con un incarico attivo gli scan fuori perimetro o fuori periodo vengono
  fermati; scan e rifiuti vanno nel registro delle azioni, con la catena di
  impronte SHA-256 verificabile.
- Rilievi con ciclo di vita (nuovo, confermato, in correzione, risolto,
  verificato, rischio accettato, falso positivo, riaperto), prove, storia,
  responsabile e scadenza; quelli degli scan si correlano fra uno scan e
  l'altro e si verificano da soli quando spariscono.

### Installazione e dipendenze
- `morrigan deps` e pagina Sistema → Dipendenze: cosa serve, cosa c'è, cosa
  manca, con il comando di installazione per il gestore di pacchetti del
  sistema (apt, dnf, pacman, zypper, apk, xbps, pkg, Homebrew, winget…).
- Pacchetti .deb, .rpm e Arch (amd64, arm64) nella release: `morrigan` (riga
  di comando, dipende da nmap) e `morrigan-gui` (dipende da `morrigan` e dalle
  librerie grafiche).
- L'installatore negli archivi della release usa i programmi già compilati:
  installa solo le dipendenze per usarli, senza Go né compilatore.
- README: tabella delle dipendenze necessarie, consigliate e facoltative.

### Interfaccia
- Menu in gruppi (rete locale, questa macchina, OSINT, archivio); ogni pagina
  con le tessere di sintesi in alto e i risultati in schede.
- Rete: cambiamenti e produttori. Porte: servizi raggruppati, cambiamenti,
  statistiche. Questa macchina: rilievi, socket, pacchetti, SUID e statistiche
  in schede. Esterno: statistiche e mappa degli indirizzi. Accessi: mappa e
  statistiche (utenti, indirizzi, paesi, servizi, host). Storico: ricerca,
  tutti i tipi di scan, andamento dei rilievi e delle dimensioni.

### Mappe e geolocalizzazione
- Mappa del mondo con i confini dei paesi, paesi colorati per quantità, punti
  per indirizzo, zoom, trascinamento, fumetto e dettaglio.
- Pagina Mappa IP e comando `morrigan geo`: posizione, rete, ASN e
  intestatario da mmdb locale o RIPEstat, statistiche, CSV.
- Mappa più leggera: durante il trascinamento la vista è un ritaglio di
  un'immagine più grande già disegnata (circa 40 volte meno lavoro per
  fotogramma), al massimo 30 fotogrammi al secondo, nessun ridisegno quando la
  vista non cambia; il fumetto si sposta solo quando cambia il contenuto o il
  puntatore si allontana.

### Log
- Pagina Log e comando `morrigan logs`: journal per servizio, file di testo,
  registro di macOS e Windows, filtri multipli, Segui, statistiche.

## 2026.12.1

Prima release di Morrigan come programma indipendente da Core:WM.

### Programma indipendente e multipiattaforma
- Riga di comando (`morrigan`) e interfaccia grafica Fyne (`morrigan-gui`) per
  Linux, FreeBSD, OpenBSD, NetBSD, macOS e Windows.
- Installatori con le dipendenze: `install.sh` (apt, dnf/yum con EPEL, pacman,
  zypper, apk, xbps, pkg, pkg_add, pkgin, Homebrew; Go ufficiale se serve) e
  `install.ps1` (winget); prove automatiche su Linux, macOS e Windows.
- Timer degli scan programmati: systemd, cron, launchd, Utilità di pianificazione.
- Privilegi per sistema: pkexec, doas, sudo, finestra della password di macOS,
  amministratore su Windows.
- Audit locale anche su BSD, macOS (SIP, Gatekeeper, FileVault) e Windows (UAC,
  RDP, SMBv1, Defender, firewall, account).
- Icona dell'app su macOS, voce di menu con l'app_id giusto su Wayland.

### OSINT
- Perimetri (domini, reti, ASN, esclusioni, CA attese, zone da DNSDesk o file).
- Superficie esterna: sottodomini (Certificate Transparency, subfinder), DNS
  (CNAME orfani, CAA, DNSSEC, jolly, AXFR), reti e ASN (RIPEstat), posta (SPF,
  DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, liste nere), esposizione (InternetDB,
  Censys), TLS e web, domini simili (dnstwist), violazioni (Have I Been Pwned).
- Confronto con le zone gestite e con l'inventario; ogni rilievo con «cosa fare».
- Accessi dai log (journal, syslog, OPNsense, Wazuh, Windows) con posizione,
  utenti di FreeIPA e regole contro gli accessi abusivi.
- Recipe ripetibili e programmabili, con notifica, report e webhook.
- Esportazione e importazione `.morrigan`, schemi JSON dei formati.
- API locale REST (socket Unix o TCP con token e TLS) e interfaccia web.
- Report HTML con andamento dei rilievi, grafici e controlli ISO/IEC 27001.

### Correzioni
- Riferimenti dei CVE senza doppioni; CVE di Ubuntu corretti a monte esclusi
  con l'aggiornamento dei dati.
- Interfaccia: colonne, paragrafi vuoti, testi con numeri, pulsanti che
  restavano spenti.
