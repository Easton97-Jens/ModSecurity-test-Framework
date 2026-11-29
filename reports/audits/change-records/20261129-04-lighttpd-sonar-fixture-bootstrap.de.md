# Private Sonar-Aktion für die Lighttpd-Produktfixture vorbereiten

**Sprache:** Deutsch | [English](20261129-04-lighttpd-sonar-fixture-bootstrap.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-04-lighttpd-sonar-fixture-bootstrap |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | e69e60b36fd754f64388b8c631f6492853a19dbe |
| Issue oder Pull Request | Für die Lighttpd-Kandidatenlieferung vorbereitet; PR-Zuordnung nach Veröffentlichung |

## Motivation und Problemstellung

Die folgenden nativen Lighttpd-Framework-Fixtures benötigen die neuen Produkt-Hilfsfunktionen für H1-Abbruch und Close-delimited-Empfang. Die private Sonar-Aktion akzeptiert genau eine unveränderliche externe Produktfixture. Ihre Quelle wird für Produktkandidat `ad4b6b62073a647a1d9497525224836b8f06affa` vorbereitet, bevor ein späterer PR diese geprüfte Aktionsrevision auswählt.

## Betroffene Komponenten und Sicherheitsgrenzen

Die private Aktion, ihre Offline-Regression und der eingefrorene lokale Quelldigest ändern sich. Die CI mit Token wählt weiterhin die vorhandene Remote-Aktion `9ae8ecc4f686e9cc70413e5494bc098a24eb18d7` mit ihrer vorhandenen Produktfixture. Workflow, kanonischer Aktionslock, native Rezepte und Produkt-Gitlink bleiben in diesem Bootstrap unverändert.

## Akzeptanzkriterien

Die spätere Aktion akzeptiert genau die unveränderliche Kandidatenfixture und lehnt die frühere Fixture, einen beweglichen Branch und eine fremde SHA ab. Offline-Diagnostik, Workflow-Sicherheitsverträge, zweisprachige Dokumentation und Whitespace-Prüfung bestehen. Die lokale Validierung verwendet keinen Scanner und keine Zugangsdaten.

## Untersuchte Alternativen

Die direkte Auswahl einer ungemergten Aktion in der CI mit Token würde die Vertrauensgrenze vorzeitig verschieben. Ein lokaler Aktionsersatz würde diese Grenze ändern. Dieser minimale Quell-Bootstrap ermöglicht unabhängige Prüfung und Merge vor der anschließenden nativen Pin-Synchronisierung.

## Implementierungsentscheidung

Nur die exakte Fixture-Konstante der Aktion ersetzen, die positive Offline-Fixture aktualisieren und Ablehnungsprüfungen ergänzen; danach die geänderte Aktions-SHA-256 im lokalen Validator einfrieren. Der aktive Ausführungspin bleibt auf seiner vorhandenen geprüften Revision.

## Geänderte Dateien und Tests

Geändert sind `.github/actions/sonar-private/main.cjs`, `modsecurity_test_framework/sonar_diagnostics_contract.py` und `tests/security_regression/sonar-private-diagnostics.test.cjs` sowie dieser englisch/deutsche Bericht. Die vorhandenen begrenzten Logaufzeichnung-, Redaktions-, Umgebungsisolations-, Projektbindungs- und exakten Argumentkontrollen bleiben unverändert.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `rtk bypass env SONAR_DIAGNOSTIC_TEST_ROOT=<external-runtime> node --test tests/security_regression/sonar-private-diagnostics.test.cjs` | 0 | 44 Tests bestanden | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass <Framework Python> ci/checks/security/check-github-actions-workflows.py --check all` | 0 | 23 Workflows bestanden | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass <Framework Python> -m unittest discover -s tests/security_regression -p test_workflow_security_contract.py -v` | 0 | Bestanden | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass <Framework Python> -m unittest discover -s tests/security_regression -p test_sonar_analysis_contract.py -v` | 0 | Bestanden | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass make check-documentation` | 0 | Bestanden | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass git diff --cached --check` | 0 | Bestanden | lighttpd-delivery-20261129/bootstrap |

## Sicherheitsauswirkung

Diese Änderung wählt eine einzelne unveränderliche externe Eingabe für eine spätere Aktionsrevision. Sie erweitert weder erlaubte Argumente noch ändert sie Rechte, Tokenbehandlung, Redaktion oder die aktuell ausgeführte Aktion. Die negativen Offline-Fälle lehnen veraltete, bewegliche und fremde Fixture-Auswahl ab.

## Dokumentation und Runtime-Evidenz

Dieser Bericht dokumentiert den Framework-Vertrauensübergang in beiden Sprachen. Für diesen Bootstrap lief kein Connector-Host, Lifecycle oder kanonischer Abnahmelauf. Produktkandidatenlieferung und ihre Runtime-Einschränkungen bleiben getrennt zugeordnet.

## Nicht ausgeführte Prüfungen

Lokales Sonar und sein Hook sind durch den Nutzer ausgesetzt. GitHub-CI und SonarCloud-PR-Rücklesen am aktuellen Head folgen nach Veröffentlichung und sind vor dem Merge erforderlich. Erste Node-Aufrufe ohne erforderliche temporäre Diagnostikroot-Variable stoppten vor der Testausführung; der korrigierte Aufruf bestand.

## Einschränkungen und Restrisiko

Die geänderte Aktionsquelle kann erst durch ein unabhängiges folgendes Pin-Update ausgewählt werden, das ihre geprüfte gemergte unveränderliche Revision und passende Produktfixture verwendet. Dieser Bootstrap belegt keine kanonische Lighttpd-Abnahme.

## Finaler Diff- und Review-Status

Der Koordinator prüfte den minimalen Quelldiff. Staging-Diff, Whitespace und zweisprachige Dokumentationsprüfungen bestanden vor dem Commit. Keine Secrets, rohen Scannerlogs oder Runtime-Payloads sind enthalten. Keine Parent- oder MRTS-Quelle wird geändert.
