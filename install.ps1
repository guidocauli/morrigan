# Morrigan — Guido Cauli — github.com/guidocauli/morrigan — Licenza GPL-3.0
#
# Installazione completa su Windows 10/11: dipendenze con winget (nmap con
# Npcap, Go, Git, gcc di WinLibs per la GUI), compilazione di morrigan.exe e
# morrigan-gui.exe, installazione in %LOCALAPPDATA%\Programs\Morrigan con il
# collegamento nel menu Start e la cartella nel PATH dell'utente, timer
# degli scan programmati (facoltativo). Per Linux, BSD e macOS: install.sh.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1 [opzioni]
#
#   -RuntimeOnly   solo le dipendenze per usare Morrigan (nmap, Npcap)
#   -NoDeps        niente dipendenze: compila e installa soltanto
#   -NoGui         solo la riga di comando (niente gcc)
#   -Timer         installa il timer degli scan programmati
#   -Uninstall     toglie Morrigan (i dati dell'utente restano)
#   -Yes           non chiede conferme
#   -DryRun        mostra cosa farebbe
#   -Lang it|en
#
# Dal pacchetto di una release (morrigan.exe accanto a questo script) usa i
# programmi già compilati: servono solo nmap e Npcap.

[CmdletBinding()]
param(
    [switch]$RuntimeOnly,
    [switch]$NoDeps,
    [switch]$NoGui,
    [switch]$Timer,
    [switch]$Uninstall,
    [switch]$Yes,
    [switch]$DryRun,
    [ValidateSet('it', 'en')][string]$Lang
)

$ErrorActionPreference = 'Stop'
$Repo = 'https://github.com/guidocauli/morrigan'
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\Morrigan'
$Start = Join-Path ([Environment]::GetFolderPath('Programs')) 'Morrigan.lnk'

# --- testi ------------------------------------------------------------------------

if (-not $Lang) {
    $Lang = if ((Get-UICulture).TwoLetterISOLanguageName -eq 'it') { 'it' } else { 'en' }
}
$Testi = @{
    it = @{
        titolo      = 'Morrigan — installazione'
        crediti     = 'Guido Cauli — github.com/guidocauli/morrigan'
        no_winget   = 'Manca winget (App Installer dal Microsoft Store): installa a mano le dipendenze (README) e usa -NoDeps'
        dip_run     = 'Dipendenze per usare Morrigan'
        dip_build   = 'Dipendenze per compilarlo'
        precompilato = 'Programmi già compilati in {0}: niente Go né compilatore'
        presente    = '{0}: già presente'
        installo    = 'installo {0}'
        npcap       = 'Npcap serve a nmap per la scoperta della LAN e il SYN scan: se non c''è, il suo installatore chiede conferma'
        no_go       = 'Go non trovato dopo l''installazione: apri un nuovo terminale e rilancia lo script'
        no_gcc      = 'gcc non trovato: la GUI non si può compilare (usa -NoGui per la sola riga di comando)'
        sorgente    = 'Sorgente: {0}'
        clono       = 'Sorgente non trovato qui: scarico {0}'
        compilo     = 'Compilo {0} (versione {1})'
        installa_in = 'Installo in {0}'
        path        = 'Aggiunta {0} al PATH dell''utente (vale nei terminali nuovi)'
        timer       = 'Timer degli scan programmati'
        fatto       = 'Fatto. Avvia Morrigan dal menu Start.'
        fatto_cli   = 'Fatto. In un terminale nuovo prova «morrigan help».'
        fatto_run   = 'Dipendenze installate.'
        rimuovo     = 'Tolgo Morrigan da {0}'
        rimosso     = 'Morrigan rimosso; storico e configurazione restano nelle cartelle dell''utente.'
        conferma    = 'Procedo? [S/n]'
        annullato   = 'Annullato.'
    }
    en = @{
        titolo      = 'Morrigan — installation'
        crediti     = 'Guido Cauli — github.com/guidocauli/morrigan'
        no_winget   = 'winget is missing (App Installer from the Microsoft Store): install the dependencies by hand (README) and use -NoDeps'
        dip_run     = 'Dependencies to use Morrigan'
        dip_build   = 'Dependencies to build it'
        precompilato = 'Programs already built in {0}: no Go or compiler needed'
        presente    = '{0}: already present'
        installo    = 'installing {0}'
        npcap       = 'nmap needs Npcap for LAN discovery and SYN scans: if missing, its installer asks for confirmation'
        no_go       = 'Go not found after installing it: open a new terminal and run the script again'
        no_gcc      = 'gcc not found: the GUI cannot be built (use -NoGui for the command line only)'
        sorgente    = 'Source: {0}'
        clono       = 'Source not found here: downloading {0}'
        compilo     = 'Building {0} (version {1})'
        installa_in = 'Installing in {0}'
        path        = 'Added {0} to the user PATH (new terminals see it)'
        timer       = 'Scheduled scans timer'
        fatto       = 'Done. Start Morrigan from the Start menu.'
        fatto_cli   = 'Done. In a new terminal try "morrigan help".'
        fatto_run   = 'Dependencies installed.'
        rimuovo     = 'Removing Morrigan from {0}'
        rimosso     = 'Morrigan removed; history and configuration stay in the user folders.'
        conferma    = 'Proceed? [Y/n]'
        annullato   = 'Cancelled.'
    }
}
function T([string]$k) { $f = $Testi[$Lang][$k]; if ($args.Count) { $f -f $args } else { $f } }
function Passo([string]$k) { Write-Host ''; Write-Host ('⬢ ' + (T $k @args)) -ForegroundColor Cyan }
function Info([string]$k) { Write-Host ('  ' + (T $k @args)) }
function Ok([string]$k) { Write-Host '  ✓ ' -ForegroundColor Green -NoNewline; Write-Host (T $k @args) }
function Avviso([string]$k) { Write-Host '  ! ' -ForegroundColor Yellow -NoNewline; Write-Host (T $k @args) }
function Fine([string]$k) { Write-Host ('  ✗ ' + (T $k @args)) -ForegroundColor Magenta; exit 1 }

# esegue un programma (o lo mostra con -DryRun) e si ferma se fallisce
function Esegui([string]$exe) {
    Write-Host ('  + ' + $exe + ' ' + ($args -join ' ')) -ForegroundColor DarkGray
    if ($DryRun) { return }
    & $exe @args
    if ($LASTEXITCODE -ne 0) { throw "$exe exit $LASTEXITCODE" }
}

function Conferma {
    if ($Yes -or $DryRun) { return }
    $r = Read-Host ('  ' + (T conferma))
    if ($r -and $r -notmatch '^(s|si|sì|y|yes)$') { Write-Host (T annullato); exit 1 }
}

# il PATH della sessione dal registro (dopo le installazioni di winget)
function Aggiorna-Path {
    $m = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $u = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = ($m, $u | Where-Object { $_ }) -join ';'
}

function C-e([string]$cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }

Write-Host (T titolo) -ForegroundColor Cyan
Write-Host (T crediti) -ForegroundColor DarkGray

# --- disinstallazione -------------------------------------------------------------

if ($Uninstall) {
    Passo rimuovo $Dest
    Conferma
    $cli = Join-Path $Dest 'morrigan.exe'
    if (Test-Path $cli) { try { Esegui $cli timer remove } catch {} }
    if (-not $DryRun) {
        Remove-Item -Recurse -Force $Dest -ErrorAction SilentlyContinue
        Remove-Item -Force $Start -ErrorAction SilentlyContinue
        $u = [Environment]::GetEnvironmentVariable('Path', 'User')
        if ($u) {
            $n = ($u -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $Dest.TrimEnd('\') }) -join ';'
            [Environment]::SetEnvironmentVariable('Path', $n, 'User')
        }
    }
    Ok rimosso
    exit 0
}

# --- dipendenze ---------------------------------------------------------------------

# un pacchetto winget, se il comando che fornisce non c'è già (la funzione
# non si chiama Winget: in PowerShell nasconderebbe winget.exe)
function Pacchetto([string]$id, [string]$cmd) {
    if ($cmd -and (C-e $cmd)) { Ok presente $cmd; return }
    $l = winget list --id $id -e --accept-source-agreements 2>$null | Out-String
    if ($l -match [regex]::Escape($id)) { Ok presente $id; return }
    Info installo $id
    Esegui winget install --id $id -e --accept-package-agreements --accept-source-agreements --silent
}

# pacchetto di una release: morrigan.exe accanto allo script, senza sorgente
$Precompilato = (Test-Path (Join-Path $PSScriptRoot 'morrigan.exe')) -and -not (Test-Path (Join-Path $PSScriptRoot 'go.mod'))
if ($Precompilato -and -not (Test-Path (Join-Path $PSScriptRoot 'morrigan-gui.exe'))) { $NoGui = $true }

if (-not $NoDeps) {
    if (-not (C-e winget)) { Fine no_winget }
    Conferma
    Passo dip_run
    Pacchetto 'Insecure.Nmap' 'nmap'
    # nmap cerca Npcap per la scoperta della LAN e il SYN scan
    if (-not (Test-Path (Join-Path $env:SystemRoot 'System32\Npcap'))) {
        Avviso npcap
        try { Esegui winget install --id Insecure.Npcap -e --accept-package-agreements --accept-source-agreements } catch { Write-Host "  $_" }
    }
    if (-not $RuntimeOnly -and -not $Precompilato) {
        Passo dip_build
        Pacchetto 'GoLang.Go' 'go'
        Pacchetto 'Git.Git' 'git'
        if (-not $NoGui) { Pacchetto 'BrechtSanders.WinLibs.POSIX.UCRT' 'gcc' }
    }
    Aggiorna-Path
}

if ($RuntimeOnly) { Write-Host ''; Ok fatto_run; exit 0 }

# --- sorgente e compilazione ----------------------------------------------------------

if ($Precompilato) {
    Info precompilato $PSScriptRoot
    $Src = $PSScriptRoot
    $Out = Join-Path ([IO.Path]::GetTempPath()) ('morrigan-out-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $Out | Out-Null
    Copy-Item (Join-Path $Src 'morrigan.exe') $Out
    if (-not $NoGui) { Copy-Item (Join-Path $Src 'morrigan-gui.exe') $Out }
} else {
    if (-not (C-e go) -and -not $DryRun) { Fine no_go }
    if (-not $NoGui -and -not (C-e gcc) -and -not $DryRun) { Fine no_gcc }
    $env:GOTOOLCHAIN = if ($env:GOTOOLCHAIN) { $env:GOTOOLCHAIN } else { 'auto' }

    $Src = $PSScriptRoot
    $mod = Join-Path $Src 'go.mod'
    if (-not ((Test-Path $mod) -and (Select-String -Quiet -Path $mod -Pattern '^module github.com/guidocauli/morrigan'))) {
        Info clono $Repo
        $Src = Join-Path ([IO.Path]::GetTempPath()) ('morrigan-' + [guid]::NewGuid())
        Esegui git clone --depth 1 $Repo $Src
    }
    Info sorgente $Src

    $Versione = 'dev'
    try { $v = git -C $Src describe --tags --always 2>$null; if ($LASTEXITCODE -eq 0 -and $v) { $Versione = $v.Trim() } } catch {}
    $Out = Join-Path ([IO.Path]::GetTempPath()) ('morrigan-out-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $Out | Out-Null
    $Ldf = "-s -w -X main.version=$Versione"

    Push-Location $Src
    try {
        Passo compilo 'morrigan' $Versione
        $env:CGO_ENABLED = '0'
        Esegui go build -trimpath -ldflags $Ldf -o (Join-Path $Out 'morrigan.exe') ./cmd/morrigan
        if (-not $NoGui) {
            Passo compilo 'morrigan-gui' $Versione
            $env:CGO_ENABLED = '1'
            # programma grafico: niente console
            # testo nitido alle scale frazionarie: due file di Fyne modificati
            # solo per la compilazione; se non si può, resta il testo normale
            $Nitido = @()
            if (-not $DryRun) {
                $env:CGO_ENABLED = '0'
                try { $n = go run ./tools/nitido 2>$null; if ($LASTEXITCODE -eq 0 -and $n) { $Nitido = @('-overlay', "$n".Trim()) } } catch {}
                $env:CGO_ENABLED = '1'
            }
            Esegui go build -trimpath @Nitido -ldflags "$Ldf -H windowsgui" -o (Join-Path $Out 'morrigan-gui.exe') ./cmd/morrigan-gui
        }
    } finally {
        Pop-Location
        Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    }
}

# --- installazione ---------------------------------------------------------------------

Passo installa_in $Dest
if (-not $DryRun) {
    New-Item -ItemType Directory -Force $Dest | Out-Null
    Copy-Item -Force (Join-Path $Out '*.exe') $Dest
    foreach ($f in 'README.md', 'LICENSE') {
        if (Test-Path (Join-Path $Src $f)) { Copy-Item -Force (Join-Path $Src $f) $Dest }
    }
    Remove-Item -Recurse -Force $Out -ErrorAction SilentlyContinue

    # cartella nel PATH dell'utente
    $u = [Environment]::GetEnvironmentVariable('Path', 'User')
    $voci = @($u -split ';' | Where-Object { $_ })
    if (-not ($voci | Where-Object { $_.TrimEnd('\') -eq $Dest.TrimEnd('\') })) {
        [Environment]::SetEnvironmentVariable('Path', (($voci + $Dest) -join ';'), 'User')
        Info path $Dest
    }
    $env:Path = "$env:Path;$Dest"

    # collegamento nel menu Start
    if (-not $NoGui) {
        $w = New-Object -ComObject WScript.Shell
        $l = $w.CreateShortcut($Start)
        $l.TargetPath = Join-Path $Dest 'morrigan-gui.exe'
        $l.WorkingDirectory = $Dest
        $l.Description = 'Morrigan'
        $l.Save()
    }
}

if ($Timer) {
    Passo timer
    Esegui (Join-Path $Dest 'morrigan.exe') timer install
}

Write-Host ''
if ($NoGui) { Ok fatto_cli } else { Ok fatto }
