# Wählbares Ereignisprotokoll und `Include` in Beispielregeln annehmen

**Sprache:** [English](CR-20261225-event-log-choice.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261225-event-log-choice |
| Datum (UTC) | 2026-12-25 |
| Basis-Revision | 6e59c96982bc70762449f26f5a32d9731c0d2843 |

## Motivation und Problemstellung

Mit der nächsten Connector-Revision wählt der Betreiber das Log für Treffer und
Entscheidungen: eine eigene Datei, das allgemeine Log des Hosts oder kein Log. Die
NGINX-Prüfung vergleicht die beiden Ereignisschreiber mit einem geprüften Text und lehnte
den zusätzlichen Zweig ab. Die generierte Konfigurationsreferenz beschrieb nur einen
Dateipfad.

Die Regeldateien der Beispiele verwenden `IncludeOptional`, das libModSecurity 3 nicht
kennt. Der Referenzgenerator nahm nur diese Form an, daher ließen sich die Beispiele nicht
korrigieren.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft eine Quelltextprüfung, den Generator der Konfigurationsreferenz, ihre
Tests und das generierte Testarchiv. Produktcode, Berechtigungen und Vertrauensgrenzen
ändern sich nicht.

## Akzeptanzkriterien

- Die NGINX-Prüfung nimmt die aktuellen Schreiber und genau eine weitere Form an.
- Sie lehnt für beide Schreiber eine umgekehrte Bedingung, einen anderen Schreiber im
  allgemeinen Zweig sowie eine fehlende Kopie oder Verwendung des Ereignisses mit
  Zeitstempel ab.
- Die generierte Referenz des aktuellen Connectors ändert sich nicht.
- Die Referenz nennt die drei Werte, sobald der Connector beide reservierten Wörter definiert.
- Beispielregeln dürfen `Include`, `IncludeOptional` oder beide verwenden, aber keine andere
  Form.

## Untersuchte Alternativen

Ein lockerer Vergleich der Schreiber würde die Prüfung schwächen. Ein neuer Referenztext
ohne Bedingung würde die generierten Dateien des aktuellen Connectors veralten lassen.

## Implementierungsentscheidung

- `c_event_jsonl_pipeline` verlangt die zusätzlichen Deklarationen und den zusätzlichen
  Zweig, wenn der Quelltext `STDERR_FILENO` enthält, sonst den bisherigen Text.
- Der Generator liest `common/include/msconnector/event_jsonl.h`. Definiert der Header
  `MSCONNECTOR_EVENT_LOG_GENERAL` und `MSCONNECTOR_EVENT_LOG_OFF`, erhalten die drei
  Log-Einstellungen die neue Beschreibung. Ein Wort ohne das andere ist ein Fehler.
- Die Tabelle der Engine-Direktiven enthält `Include`. Mindestens eine der beiden Formen muss
  in den Beispielen vorkommen.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`
- Generiert: `test-selection-archive.generated.json`

## Befehle und Ergebnisse

„Beide Stände“ sind die aktuelle Connector-Revision `5136ac3` und die vorbereitete nächste
Revision.

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| `test_nginx_common_adoption` (136 Tests) auf beiden Ständen | 0 | Bestehen, ein Test übersprungen |
| `test_connector_config_reference` (21 Tests) auf beiden Ständen | 0 | Bestehen |
| Gruppen `inventory`, `nginx` und `common` auf beiden Ständen | 0 | Bestehen |
| Suiten `ci_security` (459 Tests), `contract_api` (35) und `makefile_contract` (3) | 0 | Bestehen |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Die Prüfung bleibt exakt: Sie kennt zwei vollständige Texte, und jede andere Änderung
schlägt weiterhin fehl.

## Dokumentation und Runtime-Evidenz

Die Connector-Änderung dokumentiert die Einstellung. Die Prüfungen lesen nur Quelltext und
sind keine Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

Es wurde kein Host gestartet, weil diese Änderung keinen Produktcode enthält. RTK und der
lokale Sonar-Scan sind in dieser Umgebung nicht verfügbar.

## Einschränkungen und Restrisiko

Die bisherige Form der Schreiber und `IncludeOptional` bleiben erlaubt, bis die
Connector-Änderung gemergt ist. Danach können sie entfallen.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
