# Lebenszyklus-Matrix P1 bis P4

**Sprache:** [English](lifecycle-matrix.md) | Deutsch

Die Lebenszyklus-Matrix prüft einen Connector-Host gegen jede Kombination aus
Phase, Aktion, Phase-4-Modus und Downstream-Protokoll. Sie prüft auch, wohin
der Connector sein Log schreibt. Sie ist Host-Laufzeitnachweis für das
Reifekriterium R1 aus ADR-006 im Parent; ein Bestehen hebt allein keine
Fähigkeit an.

## Was sie sendet

| Teil | Werte |
| --- | --- |
| Phase | 1 Request-Header, 2 Request-Body, 3 Response-Header, 4 Response-Body |
| Aktion | erlauben, ablehnen (`403`), umleiten (`302` mit `Location`) |
| Phase-4-Modus | `off`, `safe`, `strict` |
| Protokoll | `h1` (HTTP/1.1), `h2c` (HTTP/2 ohne TLS), `h2` (HTTP/2 mit TLS), `h3` (HTTP/3) |
| Phase-4-Body | 1 KiB (zurückgehalten) und 128 KiB (größer als die 64-KiB-Grenze) |
| Log-Ziel | `own` (eigenes Phase-4-Log), `general` (Fehlerlog des Hosts), `both`, `none` |

Jeder Modus schickt jede Anfrage über jedes gewählte Protokoll mit dem Log-Ziel
`both`. Danach laufen die Ziele `own`, `general` und `none` mit drei Anfragen
im Modus `safe` über `h1`. Sie zeigen, dass der Schalter das Log nur dorthin
schreibt, wo es eingestellt ist.

## Erwartete Ergebnisse

| Anfrage | Erwartet |
| --- | --- |
| erlauben | `200` und der vollständige Body |
| ablehnen oder umleiten in P1 bis P3 | `403`, oder `302` mit der `Location` der Regel |
| ablehnen oder umleiten in P4, zurückgehaltener Body | wie P1 bis P3, in jedem Modus |
| ablehnen oder umleiten in P4, größerer Body | `safe`: `200`, vollständiger Body, Regel geloggt; `strict` und `off`: die Antwort wird abgeschnitten |

Jeder Regeltreffer muss auch im Log des eingestellten Ziels stehen. Der Runner
speichert nur Status, Byte-Zahlen und Regel-IDs, nie einen Body.

## Ausführen

Die Matrix braucht einen gebauten Host, sein Connector-Modul und einen
curl-Client. Die Spalte `h3` braucht ein curl mit HTTP/3; es wird mit
`--h3-curl` übergeben.

```sh
make test-live-matrix-contract
make live-matrix LIVE_MATRIX_ARGS="--connector nginx --host-binary <host-binary> --module <module-file> --output <run-output-dir>"
```

Optionale Argumente wählen einen Ausschnitt: `--modes off,safe`,
`--protocols h1,h2` und `--log-targets own,general`. Das Ausgabeverzeichnis
muss außerhalb des Framework-Checkouts liegen. Es erhält `results.jsonl` mit
einem Eintrag pro Anfrage und `summary.json`.

| Exit-Status | Bedeutung |
| --- | --- |
| `0` | jede Anfrage bestanden |
| `1` | eine Anfrage fehlgeschlagen, oder ein Host startete nicht |
| `2` | ungültige Argumente |
| `77` | Host-Binary, Modul oder HTTP/3-Client fehlt |

## Hosts

| Host | Protokolle | Hinweise |
| --- | --- | --- |
| NGINX | `h1`, `h2c`, `h2`, `h3` | Der Master öffnet das eigene Phase-4-Log. |
| Apache | `h1`, `h2c`, `h2` | `--modules-dir` mit den Host-Modulen übergeben (`mod_http2`, `mod_ssl`, `mod_proxy`). Der Worker öffnet das eigene Phase-4-Log, daher gehört sein Verzeichnis dem Worker-Benutzer. Kein veröffentlichtes HTTP/3. |

HAProxy und lighttpd folgen; bis dahin lehnt der Runner sie als unbekannte
Connectoren ab. Ein Protokoll, das ein Host nicht nativ unterstützt, beendet
den Lauf mit Exit-Status `77`.
