# Morrigan

Morrigan — Guido Cauli <guido.cauli@gmail.com>

Auditor di sicurezza: scoperta della LAN, port scan, audit della macchina,
CVE dei servizi (NVD e OSV), storico con i cambiamenti, report HTML e JSON,
scan programmati. Nato dentro Core:WM, ora è un programma indipendente.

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

## Licenza

GPL-3.0
