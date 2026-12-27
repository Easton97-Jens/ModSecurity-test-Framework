# Change Record: CR-20261212-apache-h2-post-proof

**Sprache:** [English](CR-20261212-apache-h2-post-proof.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-apache-h2-post-proof |
| Datum (UTC) | 2026-12-12 |
| Framework-Basis-Revision | `0ff3e5009a37325411abf36de3a971588c437e60` |

## Motivation und Problemstellung

Der vollständige originale Apache-H2-Lauf auf dem Quellstand von Parent-PR #543 und dem integrierten Framework-Master bestand 14 von 15 Fällen. `phase2_allow` scheiterte korrekt am unveränderten Upstream-POST-Orakel: Der Client sendete POST und der Upstream erfasste den richtigen Body-Hash, doch die Belegzeile meldete GET mit null Bytes. Der Basis-HTTP-Handler hatte die gemessene POST-Entität bereits übernommen und den temporären Zustand gelöscht; danach überschrieb der Apache-Antwortschreiber Methode und Bytezahl mit einem GET-Fallback.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft nur den Framework-eigenen Apache-H2-Adapter, seinen Unit-Test und dieses englisch/deutsche Change Record. Host-Anfragepfad, ursprünglicher Bundle-Validator, POST-Orakel, Parent-Connector-Quelltext und MRTS bleiben unverändert.

## Akzeptanzkriterien

Der Antwortschreiber muss die gemessene Upstream-POST-Methode, Bytezahl, Hash und Stream-Ende erhalten, nachdem der Basis-Handler den temporären Entitätszustand verbraucht hat. Eine spätere GET-Anfrage muss ihren unabhängigen GET-Beleg behalten. Alle 15 originalen H2-Fälle und ihre unabhängigen Bundle-Prüfungen müssen auf sauberen exakten Quellrevisionen bestehen. Vor dem Merge sind CI sowie eine abgeschlossene SonarQube-Cloud-PR-Analyse mit null neuen Issues und grünem Quality Gate erforderlich.

## Untersuchte Alternativen

Eine Änderung des POST-Orakels würde widersprüchliche Belege zulassen. Eine zweite Erfassung im Antwortschreiber würde den Zustand duplizieren, nachdem ihn der Basis-Handler absichtlich verbraucht hat. Der bereits gemessene Beleg des Basis-Handlers erhält die ursprüngliche Prüfung.

## Implementierungsentscheidung

Das redundante Update im Apache-Schreiber entfällt. Der Basis-Handler kopiert die gemessene Entität bereits in die Belegzeile und löscht das temporäre Handler-Attribut vor dem Antwortschreiben, damit eine spätere Anfrage auf derselben Verbindung keine alten Werte erbt. Erwartungswert und Validator bleiben unverändert.

## Geänderte Dateien und Tests

Das bestehende Apache-H2-Testmodul enthält nun eine Regression, die gemessene POST- und GET-Zeilen nach Verbrauch des temporären Zustands durch die echte Antwortschreiber-Methode führt. Sie prüft unveränderte Zeilen und die Delegation an den ursprünglichen Basis-Schreiber.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Ergebnis |
| --- | --- | --- |
| `python -m unittest modsecurity_connector_tests.test_apache_h2_acceptance -v` mit exaktem Quellkontext und freigegebenem externem Speicher | 0 | Alle 19 Tests bestanden |

Den ersten beiden lokalen Aufrufen fehlte ein vollständiger Testkontext: zunächst die exakten Quellrevisionen und danach der freigegebene Speicherort für einen vorhandenen Integritätstest. Der vollständige Aufruf oben bestand ohne Änderung dieses Tests.

## Sicherheitsauswirkung

Die Korrektur bewahrt tatsächlich gemessene Upstream-Anfragedaten, statt sie durch ein künstliches GET zu ersetzen. Zulassung, Cleanup, Quellbindung und Abnahmekriterien werden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Der fehlgeschlagene 15-Fall-Hostlauf und sein originaler `phase2_allow`-Beleg zeigen den Defekt. Ein neuer vollständiger Hostlauf auf committeten exakten Heads muss den Fix nachweisen. Dieses Record hat ein englisches Gegenstück.

## Nicht ausgeführte Prüfungen

Der vollständige Hostlauf, Framework-CI und die Cloud-Prüfung des exakten Heads benötigen den committeten PR-Stand und stehen bei Erstellung dieses Records noch aus.

## Einschränkungen und Restrisiko

Die gezielte Unit-Regression prüft den Belegschreiber. Vollständige Live-H2-Auswahl und Parent-Master-Integration bleiben separate Pflichtprüfungen.

## Finaler Diff- und Review-Status

Die gezielten Quelltext- und Teständerungen wurden geprüft. PR-Prüfungen und finale Integration stehen noch aus.
