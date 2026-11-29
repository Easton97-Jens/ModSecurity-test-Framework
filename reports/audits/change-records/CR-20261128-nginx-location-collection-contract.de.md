# Change Record: CR-20261128-nginx-location-collection-contract

**Sprache:** [English](CR-20261128-nginx-location-collection-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261128-nginx-location-collection-contract |
| Datum (UTC) | 2026-11-28 |
| Basis-Revision | `853ee5486f8dfde6252499510426f8dd3d0b0020` |

## Motivation und Problemstellung

Der Parent-NGINX-Connector übernimmt den Upstream-PR #423 von
ModSecurity-nginx (Head `44522ef29ac7489f8074f9c46f01e70cbc5376ef`). Die
terminalen Header-Filter von NGINX machen nach dem Connector aus einem
relativen `Location` eine absolute URL, daher sahen die Regeln den relativen
Wert. Der Parent-Fix übergibt libModSecurity den absoluten Wert, den NGINX
sendet, ohne NGINX' eigenen Header zu verändern.

`check-nginx-common-adoption.py` legt die genaue Form von
`ngx_http_modsecurity_add_response_headers()` fest: Jeder verkettete Header
muss unverändert übergeben werden. Die #423-Schleife verletzt deshalb zwei
Verträge („reviewed validated wrapper surface“ und „reviewed synthetic and
chained traversal“). Der Parent führt diesen Check über `make lint` aus; die
Parent-Änderung kann daher erst bestehen, wenn das Framework die geprüfte
#423-Form akzeptiert.

## Betroffene Komponenten und Sicherheitsgrenzen

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`

Grenze: die validierte Common-Senke für Response-Header. Jeder verkettete
NGINX-Header muss libModSecurity genau einmal über
`ngx_http_modsecurity_add_n_response_header()` erreichen, und der Connector
darf die Response-Header von NGINX nicht verändern.

## Akzeptanzkriterien

- Der Checker akzeptiert die bestehende Sammlung vor #423 unverändert.
- Der Checker akzeptiert die geprüfte #423-Sammlung: dieselbe synthetische
  Schleife, dieselbe verkettete Traversierung und ein einziger validierter
  Wrapper-Aufruf; nur `headers_out.location` läuft über
  `ngx_http_modsecurity_location()`; der Name wird nur bei geändertem Wert zu
  `Location`; ein Fehler der Hilfsfunktion liefert `NGX_ERROR`.
- Die Location-Hilfsfunktion ist als nur lesend festgelegt: Sie startet mit
  dem Wert von NGINX, lässt nicht relative Werte und `absolute_redirect off`
  unverändert, alloziert aus `r->pool`, wird genau einmal aufgerufen, nutzt
  kein `goto`/`switch` und schreibt nie in `r->headers_out.location` oder
  dessen Member.
- Eine Mischung beider Formen, eine unbewachte Ersetzung, ein ignorierter
  Fehler der Hilfsfunktion, eine bedingungslose Umbenennung, ein veralteter
  Sanity-Eintrag, ein zusätzlicher inaktiver Aufruf der Hilfsfunktion und
  jedes Schreiben in NGINX' Header werden abgewiesen.
- Die Zahl der Wrapper-Aufrufe
  (`EXPECTED_HEADER_VALIDATED_RESPONSE_HEADER_WRAPPER_CALLS = 10`) bleibt
  unverändert.

## Untersuchte Alternativen

- Den Vertrag vor #423 nur durch den #423-Vertrag ersetzen: verworfen. Der
  Parent pinnt das Framework, daher würde jede Parent-Revision ohne den
  #423-Source nach einem Framework-Pin-Update scheitern. Werden beide geprüften
  Formen akzeptiert, bleibt die Merge-Reihenfolge unabhängig.
- Die Upstream-Hilfsfunktion ohne `else if` umbauen, damit der allgemeine
  Detektor für strukturierten Kontrollfluss greift: verworfen, um den
  Parent-Source nah an Upstream zu halten. Die Hilfsfunktion verbietet
  stattdessen nichtlinearen Kontrollfluss und jedes Schreiben in NGINX' Header.

## Implementierungsentscheidung

Der Checker erhält Location-spiegelnde Varianten der Verträge für Prolog,
verkettete Traversierung, Wrapper und Sanity-Block, einen Vertrag für die nur
lesende Location-Hilfsfunktion und ein explizites Muster für Schreibzugriffe
auf den Host-Header. Der Traversal-Vertrag besteht, wenn genau eine der beiden
vollständig festgelegten Varianten gilt; der Wrapper-Flächen-Vertrag verlangt
genau einen Wrapper-Treffer einer der Varianten und die unveränderte
Aufrufzahl. Kommentare und String-Literale bleiben außerhalb des Vertrags für
aktiven Code; der Literalname `"Location"` und die Fragmente der
Hilfsfunktion werden in der literalerhaltenden Sicht geprüft.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`:
  `test_direct_and_location_mirroring_collections_are_accepted` und
  `test_location_mirroring_collection_rejects_unsafe_variants` (11
  abgewiesene Varianten), mit Fixture-Umwandlungen in beide Richtungen,
  sodass die Tests für einen Parent-Baum beider Formen gelten.
- `reports/audits/change-records/CR-20261128-nginx-location-collection-contract.md`
  und `.de.md`.
- `connector_suite/reports/testing/test-selection-archive.generated.json`,
  mit `connector_suite/modsecurity_connector_ci/tools/update-test-archive.py`
  in einem Folge-Commit neu erzeugt, nachdem der `scaffold-lint`-Check des PR
  das veraltete Archiv gemeldet hatte: Es trägt die beiden neuen Tests als
  On-Demand-Definitionen ein (8517 → 8519) samt neuem Quell-Digest. Kein
  aktiver Default-Fall kommt hinzu.

## Befehle und Ergebnisse

Verwendet wurde die vom Parent bereitgestellte Framework-Lock-Umgebung
`venvs/framework` unterhalb des externen Codex-State-Roots (Python 3.15.2),
weil der in `.codex/context/python-policy.md` genannte Pfad auf diesem Host
nicht existiert.

| Befehl | Parent-Baum | Ergebnis |
| --- | --- | --- |
| `check-nginx-common-adoption.py` | Parent-Branch `claude/nginx-upstream-sync-20261128` (#423-Form) | 77 PASS, 0 FAIL |
| `check-nginx-common-adoption.py` | Parent `48c4672dc07458411288570515bb8357f1e9e581` (Form vor #423) | 77 PASS, 0 FAIL |
| `python -m unittest` (7 ausgewählte Sammlungstests) | beide Bäume | OK, je 7 Tests |
| `ON_DEMAND_TESTS=1 python -m unittest modsecurity_connector_tests.test_nginx_common_adoption` | beide Bäume | OK: je 122 Tests pro Baum (1639 s mit dem #423-Baum, 1591 s mit dem Baum vor #423); lief beim ersten Commit noch |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | n/a | Inventar bestanden; Archiv bis zur Neuerzeugung fehlgeschlagen, danach bestanden |
| `make check-change-records`, `make check-bilingual-docs`, `make check-doc-links` | n/a | bestanden |
| `python -m py_compile` für beide geänderten Dateien, `make test-change-record-contract` | n/a | bestanden |

## Sicherheitsauswirkung

Der Vertrag bleibt fail-closed: Ein Header erreicht libModSecurity nur über
den validierten Wrapper, und die einzige akzeptierte Abweichung ist der
absolute Location-Wert, den NGINX selbst sendet. Schreibzugriffe auf den
Location-Header von NGINX werden abgewiesen; der Check schützt damit auch vor
einem Connector, der die Response umschreibt, die er inspiziert.

## Dokumentation und Runtime-Evidenz

Keine leserorientierte Framework-Dokumentation beschreibt diese internen
Vertragsmuster. Die Runtime-Evidenz für die Parent-Änderung (NGINX 1.31.8, H1
und H2/TLS, Vorher/Nachher) steht im Parent-Change-Record
`CR-20261128-nginx-upstream-access-and-response-headers`; sie ist eine externe
Abhängigkeit, keine Framework-Evidenz.

## Nicht ausgeführte Prüfungen

- Kein Framework-Runtime- oder Matrix-Lauf: Die Änderung betrifft nur einen
  statischen Source-Vertrag und seine Tests.
- Pull-Request-CI und SonarCloud-Quality-Gate werden am PR-Head bewertet und im Pull Request festgehalten, nicht in diesem Record.

## Einschränkungen und Restrisiko

- Die Form vor #423 bleibt akzeptiert, bis sie in einer späteren Änderung
  zurückgezogen wird.
- Der Vertrag der Hilfsfunktion legt die geprüften Upstream-Fragmente fest;
  eine spätere Upstream-Revision von #423 braucht eine passende
  Vertragsanpassung.
- `test_nginx_common_adoption.py` ist ein archiviertes Modul, das nur mit
  `ON_DEMAND_TESTS=1` läuft.

## Finaler Diff- und Review-Status

Der finale Diff umfasst den Checker, sein Testmodul, das neu erzeugte
Spezialarchiv und dieses Change-Record-Paar und wurde vor jedem Commit
geprüft. Die fokussierten Prüfungen oben haben bestanden, und das
vollständige archivierte Testmodul hat mit 122 Tests gegen beide
Parent-Bäume bestanden. Ein Framework-Merge aktualisiert den
Parent-Gitlink nicht; das ist ein separater Parent-Schritt.
