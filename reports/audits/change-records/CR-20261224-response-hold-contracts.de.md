# Tests für Antworten, die auf Phase 4 warten

**Sprache:** [English](CR-20261224-response-hold-contracts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261224-response-hold-contracts |
| Datum (UTC) | 2026-12-24 |
| Basis-Revision | d72d769a6d8edfbb1663ec96ee65b1a4bc3f5653 |

## Motivation und Problemstellung

Die Connectoren für NGINX, Apache und lighttpd sollen den Anfang einer Antwort bis 64 KiB
zurückhalten, bis Phase 4 entschieden hat. In `safe` und `strict` kann eine Regel eine
solche Antwort dann noch durch ihren eigenen Status ersetzen. In `strict` halten sie auch
das Ende einer längeren Antwort zurück. Mehrere Framework-Prüfungen vergleichen den
Produktquelltext mit genau einer geprüften Form und lehnen jede andere ab. Sie würden die
neuen Connectoren also ablehnen.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Quelltextverträge, Extraktionsrezepte, C-Fixtures, Tests, die
Beschreibung der Apache-Option `modsecurity_phase4_mode` und das generierte Testinventar.
Produktcode, Berechtigungen und Vertrauensgrenzen ändern sich nicht.

## Akzeptanzkriterien

- Die Prüfungen akzeptieren den aktuellen Connector-Stand und den Stand mit Rückhalt.
- Ein veränderter Schritt des Rückhalts oder eine Mischung beider Formen wird abgelehnt.
- Neue Tests prüfen die Grenze des Rückhalts, das Ende längerer Antworten in `strict`,
  Ereignisströme und die Kapazität des lighttpd-Sidecars.

## Untersuchte Alternativen

Lockerere Muster würden beide Formen mit weniger Text akzeptieren. Sie würden aber auch
einen Rückhalt ohne Grenze oder mit verlorenen Bytes akzeptieren. Das wurde verworfen.

## Implementierungsentscheidung

- Die NGINX-Prüfung hat einen zweiten vollständigen Vertrag. Er umfasst die neun
  Funktionen des Rückhalts, die Entscheidung bei den Headern und die gemeinsame Grenze in
  `phase4_hold.h`.
- Die Apache-Prüfung ersetzt das Verbot von `ap_save_brigade` durch
  `phase4_hold_contract`. Sie akzeptiert keinen Rückhalt oder genau den geprüften.
- Die Optionsreferenz wählt ihre Beschreibung anhand des vollständigen Ausgabepfads von
  Apache.
- Das lighttpd-Rezept extrahiert die Hilfsfunktionen des Rückhalts, wenn das Produkt sie
  definiert.
- Die lighttpd-Tests erkennen, welche Form der gebundene Connector hat.
- Zwei NGINX-Mutationstests verwenden wieder den Quelltext des aktuellen Connectors.
- Der geprüfte AST-Digest der Apache-Prüfung war seit der Importbereinigung in #286
  veraltet. Er ist jetzt aktuell. Ohne diese Änderung hat die Prüfung genau den Digest der
  Basisrevision, es hat sich also kein anderes Prädikat geändert.

## Geänderte Dateien und Tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/adapters/lighttpd/tests/`: Sidecar-Vertrag, leere Antwort,
  I09-Rückgabewerte, Ersetzen der Antwort
- `connector_suite/modsecurity_connector_ci/`: Prüfungen für NGINX und Apache,
  Optionsreferenz, Diagnosequelle für lighttpd
- `connector_suite/modsecurity_connector_tests/`: NGINX, Apache, lighttpd,
  Optionsreferenz und gemeldete Regressionen, dazu zwei C-Fixtures
- Generiert: `active-cases.json` und `test-selection-archive.generated.json`

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| NGINX-Common-Adoption (135 Tests) auf dem aktuellen Connector und auf dem Stand mit Rückhalt | 0 | Bestehen auf beiden. Zwei Mutationstests scheiterten auf der Basisrevision, weil ihr Text nicht mehr zum aktuellen Connector passte |
| Apache-Module für Adoption, nativen Code und Phase-4-Verdrahtung auf beiden Connector-Ständen | 0 | Bestehen auf beiden. Der Test des AST-Digests scheiterte auf der Basisrevision |
| `test_lighttpd_i10_adapter_errors` und `test_tech_delivery_commit` auf beiden Ständen | 0 | Bestehen auf beiden. Der Test des Rückhalts wird beim aktuellen Connector übersprungen |
| `test_connector_config_reference` und `test_nginx_context_accounting` auf beiden Ständen | 0 | Bestehen auf beiden |
| Aktives Inventar, 17 Gruppen, auf beiden Ständen | gemischt | Auf beiden dasselbe Ergebnis: 14 Gruppen bestehen. Drei bestehen auf keinem Stand, wegen des Framework-Pins des Connectors, des lokalen Laufordners und eines Zeitlimits |
| Suiten `ci_security` (459 Tests) und `contract_api` (35 Tests) | 0 | Bestehen |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Die Prüfungen werden für die neue Form strenger und bleiben für die aktuelle unverändert.
Keine Prüfung wird schwächer.

## Dokumentation und Runtime-Evidenz

Die Optionsreferenz ändert sich nur zusammen mit einem Connector, der den Rückhalt hat.
Alle Server liefen auf 127.0.0.1, und es wird keine Runtime-Evidenz beansprucht.

## Nicht ausgeführte Prüfungen

Host- und Runtime-Kampagnen liefen nicht. `gitleaks` hat die Commits anstelle des lokalen
Sonar-Secrets-Scans geprüft. `build-migration-map.py` braucht eine historische
Connector-Revision, die nicht mehr verfügbar ist, wie bei früheren Änderungen.

## Einschränkungen und Restrisiko

Die meisten geänderten Tests sind archiviert und laufen auf Abruf, weil sie libModSecurity
oder einen Host brauchen. Die Quelltextverträge belegen die geprüfte Form, nicht ihr
Verhalten. Das Verhalten mit echten Hosts hält die Connector-Änderung fest.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
