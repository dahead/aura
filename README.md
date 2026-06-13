# aura

`aura` ist ein Kommandozeilen-Tool, das Archlinux-**AUR-PKGBUILDs** auf
Sicherheitsprobleme prüft. PKGBUILDs sind Community-eingereichte Bash-Skripte,
die beim Bauen — und über `.install`-Hooks teils als root — ausgeführt werden.
`aura` kombiniert **echtes Bash-Parsing** (tree-sitter) mit einem
**heuristischen Regelwerk** und liefert einen Bericht mit Schweregrad,
Zeilenangabe und Exit-Code.

## Bauen

```sh
cargo build --release
# Binary: target/release/aura
```

## Verwendung

```sh
aura PKGBUILD                 # lokale Datei
aura ./pfad/zum/paket/        # Verzeichnis (sucht darin PKGBUILD + *.install)
aura --pkg google-chrome      # PKGBUILD aus dem AUR laden
cat PKGBUILD | aura -          # von stdin

aura --list-rules             # alle aktiven Regeln auflisten
```

### Optionen

| Option | Beschreibung |
| --- | --- |
| `--pkg <NAME>` | PKGBUILD per Paketname aus dem AUR laden |
| `--format human\|json` | Ausgabeformat (Standard: `human` am Terminal, sonst `json`) |
| `--min-severity <STUFE>` | Funde unterhalb der Stufe ausblenden (`info`/`low`/`medium`/`high`/`critical`) |
| `--no-color` | Farbausgabe deaktivieren |
| `--list-rules` | Regelkatalog ausgeben und beenden |

### Exit-Codes

| Code | Bedeutung |
| --- | --- |
| `0` | sauber (höchstens `low`) |
| `1` | Warnungen (`medium`) |
| `2` | kritisch (`high`/`critical`) |
| `10` | operativer Fehler (Laden/Parsen fehlgeschlagen) |

## Regelkatalog

- **Remote-Code-Ausführung** – `curl|sh`, `eval`, dekodierte Payloads in eine
  Shell gepiped, Reverse-Shell-Muster (`/dev/tcp`, `nc -e`, …).
- **Quell-Integrität** – unverschlüsselte `source[]`-URLs, `SKIP`-Prüfsummen für
  heruntergeladene Quellen, nicht fixierte VCS-Quellen.
- **Privilegien & Systemmanipulation** – `sudo`/`su` in Build-Funktionen,
  Schreibzugriff außerhalb `$pkgdir`/`$srcdir`, Manipulation kritischer Dateien
  (`/etc/sudoers`, `authorized_keys`, cron, …), setuid-Bit, `.install`-Hooks.
- **Netzwerk & Exfiltration** – Netzwerkzugriff in `package()`, Senden von
  Umgebung/Geheimnissen an entfernte Hosts.

`aura --list-rules` zeigt die vollständige Liste mit IDs.

## Architektur

```
input/     Quellen: lokal, AUR-Download (ureq), stdin
parser/    tree-sitter-bash → PkgModel (Variablen, Funktionen, Kommandos)
analysis/  Rule-Trait + Regelkatalog + Engine + Schweregrade
report/    human (farbig) und json
```

Regeln implementieren entweder AST-basiert (präzise) über das `PkgModel` oder
heuristisch über den Rohtext. Neue Regeln werden in `src/analysis/rules/`
ergänzt und in `all_rules()` registriert.

## Tests

```sh
cargo test
```

Die Integrationstests (`tests/integration.rs`) führen das Binary gegen
Fixture-PKGBUILDs in `tests/fixtures/` aus (ein sauberes sowie je eines pro
Angriffskategorie) und prüfen erwartete Regel-IDs und Exit-Codes.

## Nicht im Funktionsumfang (v1)

LLM-basierte semantische Bewertung und externe Reputationsdaten. Die
Architektur (`Rule`-Trait, AUR-RPC-Anbindung) ist auf beides erweiterbar
angelegt.
