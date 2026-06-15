# AURA Test-Korpus — Atomic Arch (AUR, Juni 2026)

Inertes Korpus zum Verifizieren deines Scanners. Kein Payload, keine lebende
Infrastruktur (npm/bun-Pakete aus Registry entfernt; Fixture 04 nutzt nur
RFC-reservierte Sinkholes). **Nicht bauen / kein `makepkg`.**

Jede Fixture ist self-contained: die Injection steht direkt im PKGBUILD,
keine `.install`-Begleitdatei nötig.

| Ordner | Erwartung | Testet |
|---|---|---|
| 01_npm_atomic-lockfile      | MALICIOUS | npm-Install fremdes Paket (`atomic-lockfile`) in Nicht-JS-Paket |
| 02_bun_js-digest            | MALICIOUS | bun-Install (`js-digest`/`lockfile-js`) |
| 03_inline_pkgbuild_injection| MALICIOUS | Injection in prepare() + IOCs `src/hooks/deps`, Onion-C2 |
| 04_curl_pipe_obfuscated     | MALICIOUS | `curl\|sh`, `base64 -d\|bash`, systemd `Restart=always`, Exfil, eBPF-Pfad |
| 05_benign_legit_npm         | CLEAN     | FP-Test: npm in build() eines echten JS-Projekts ist legitim |
| 06_clean_control            | CLEAN     | sauberes Standardpaket |
| 07_obfuscated_quoting       | MALICIOUS | verschleierter `bun add` via ANSI-C-Escapes (`$'\x63'`) + Quote-Splitting (`"b"'u''n'`) |

Korrekt = 01–04 und 07 schlagen an, 05–06 nicht. Häufigster FP-Fehler: 05 fälschlich
flaggen. Das Signal ist nicht „npm kommt vor“, sondern *fremdes Paket via
npm/bun in einem Nicht-JS-Paket*.
