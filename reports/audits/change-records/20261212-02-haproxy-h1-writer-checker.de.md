# Change Record

**Sprache:** [English](20261212-02-haproxy-h1-writer-checker.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-02-haproxy-h1-writer-checker |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `c2c142e1bebf742e643c366353887a6b90c9e9f1` |
| Zugehörige Auslieferung | Der Parent-H1-PR #532 benötigt diese Framework-Prüfung. |

## Motivation und Problemstellung

Der HAProxy-Common-Adoption-Checker erkennt nur die bisherige
`decision_log_write`-Implementierung mit fünf Argumenten. H1 ergänzt einen
Writer für native P2-Beobachtungen und einen Request-Complete-Wrapper. Deshalb
scheitert der Checker an gültigem H1-Code, einschließlich der Prüfungen für
den Metadaten-Renderer, sicheren Reason-Code und unbeobachtete Hostwirkung vor
dem ACK. Diese Fehler blockieren weitere Parent-CI-Jobs.

## Betroffene Komponenten und Sicherheitsgrenzen

Geändert werden nur der statische HAProxy-Common-Adoption-Checker des Frameworks
und dieses zweisprachige Protokoll. Der Checker schützt die Validierung von
Decision-JSONL-Metadaten, nativer P2-Zuordnung, Ausschluss sensibler Payload-Daten und Aussagen
zur Hostwirkung. Der Connector-Laufzeitcode gehört zum Parent-Repository.

## Akzeptanzkriterien

Der Checker akzeptiert den bisherigen Writer mit fünf Argumenten und die
H1-Variante mit Beobachtungs-Writer. Er verlangt weiterhin den Common-Event-
Writer, einen begrenzten Reason-Code, unbeobachtete tatsächliche Hostaktion
und Transportwirkung sowie den Ausschluss von Payload-Feldern. Für H1
verlangt er zusätzlich die Prüfung des ursprünglichen Transaction-Owners und
des Integration-Mode vor der atomaren Metadatenzeile. Der Wegfall dieser
Sicherungen muss den Checker scheitern lassen.

## Untersuchte Alternativen

Eine pauschale Gleichsetzung aller Writer-Formen verlöre die
P2-Ownership-Grenze. Das Entfernen der drei fehlschlagenden Assertions würde
die bisherige Prüfung abschwächen. Die gewählte geschlossene Prüfung zweier
Formen erhält den bisherigen Pfad und erkennt H1 mit zusätzlichen P2-Pflichten.

## Implementierungsentscheidung

Den aktiven Produzenten aus zwei bekannten Writer-Formen bestimmen und
dessen Aufrufe von Metadaten-Renderer und Common-Event-Writer prüfen. Den
vollständigen H1-Wrapper auswerten, Transaction-ID und Integration-Mode mit
einem fehlschließenden Fehlerpfad verlangen sowie Staging und anschließenden
physischen Schreibvorgang prüfen. Schwärzung und Aussagen zur Hostwirkung
über Wrapper, Produzenten und Renderer gemeinsam prüfen.

## Geänderte Dateien und Tests

`check-haproxy-common-adoption.py` erkennt nun beide Writer-Formen und
prüft den H1-P2-Guard. Sechs isolierte negative Mutationen des H1-Quelltexts
wurden geprüft: Owner-Vergleich, Rückgabe im Fehlerpfad, Renderer-Aufruf,
Common-Event-Aufruf, Payload-Feld und Projektion einer tatsächlichen
Hostaktion. Alle sechs wurden zurückgewiesen; das Test-Checkout wurde
wiederhergestellt. Der Checker bestand zudem gegen den H1-Kandidaten und
die aktuelle Parent-Basis.

## Befehle und Ergebnisse

| Prüfung | Ergebnis |
| --- | --- |
| Eigenständiger Checker, Parent-H1 `bc5479ad3471c1eed388a5c48494310792780cab` | Exit 0 |
| Eigenständiger Checker, Parent-Basis `9edd9f413408cf36de384a46cf91d21527e7cbf0` | Exit 0 |
| Sechs isolierte negative Mutationen | Jede löste eine fehlschlagende Assertion aus; Test-Checkout danach sauber |
| `git diff --check` | Bestanden |

## Sicherheitsauswirkung

Die Änderung erhält die Prüfungen für Schwärzung und Beobachtbarkeit vor dem
ACK und verlangt, dass das native P2-Ereignis zur aktuellen Transaktion gehört.
Statische Quelltextprüfungen schützen CI; sie belegen kein Hostverhalten.

## Dokumentation und Runtime-Evidenz

Dieser Record beschreibt die Validierungsänderung. Der externe Parent-H1-Lauf
`h1-dec12-v4-02` bestand sieben Original- und acht kanonische Fälle mit
seinem exakten Quellpaar. Der Parent-Delivery-Pfad verwaltet diesen Hostbeleg;
die reine Framework-Änderung erzeugt ihn nicht erneut.

## Nicht ausgeführte Prüfungen

Framework-CI und SonarQubeCloud-Gates der aktuellen Revision stehen bis zum
Push des PR-Heads aus. Diese Änderung wiederholt die Parent-Hostkampagne
nicht selbst.

## Einschränkungen und Restrisiko

Der Checker erkennt absichtlich zwei bekannte Quellformen. Ein späteres
Refactoring erfordert eine ausdrückliche Checker-Prüfung. Runtime- und
kanonische Evidenz benötigen weiterhin die separaten Parent- und
Framework-Delivery-Gates.

## Finaler Diff- und Review-Status

Checker-Diff und sechs negative Mutationen wurden vor der Auslieferung geprüft.
Das Gate für zweisprachige Dokumentation bestand. CI-Ergebnisse des
aktuellen Heads werden am PR geprüft. Rohlogs, Bodies, Zugangsdaten und sensible Inhalte werden
nicht versioniert.
