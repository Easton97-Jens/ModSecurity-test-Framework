# Änderungsprotokoll

**Sprache:** Deutsch | [English](20261230-05-apache-empty-p4.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261230-05-apache-empty-p4 |
| UTC-Datum | 2026-12-30 |
| Framework-Basisrevision | `d9ece1676ca8766dd72dc4cec9593259ff8a6095` |
| Issue oder Pull Request | Funktionale Apache-Migrationsfortsetzung; separate Parent-Responseänderung. |

## Motivation und Problemstellung

Der nativen Lane fehlte ein expliziter GET mit leerer Antwort, der Response-Body-
EOS vor dem Header-Commit erreicht. HEAD hat eine andere Host-Commitsemantik.
Der neue Spezialist erhält die bestehenden Prüfungen und beobachtet diesen GET.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework besitzt `connector_native_tests/apache_native.py`, dessen Lanetests und
generierte Quellmetadaten. Die separate Parent-Änderung besitzt das Verhalten des
Apache-Ausgabefilters. Hier ändern sich kein Parent-Gitlink, Produktionspin oder
MRTS-Quelltext.

## Akzeptanzkriterien

Alle 47 Standard-Laneprüfungen erhalten. Explizites `--empty-p4-precommit` ergänzt
genau einen GET und verlangt echtes HTTP 403, null gesehene/inspizierte Bytes,
EOS, drei falsche Commitflags, eine native Transaktion und eine bestätigte
ausgeführte Ablehnung. Exakte Client-/Access-/Worker-/Cleanup- und
Eventintegritätsprüfungen bleiben wirksam.

## Untersuchte Alternativen

HEAD würde das ausgewählte GET-Verhalten vor Commit nicht beobachten. Ein
Regelmatch als vollständige Ablehnung würde Host-/Clientergebnis auslassen. Der
explizite Spezialist liefert beide Beobachtungen ohne Änderung des Originalkatalogs.

## Implementierungsentscheidung

Nur der native Parser bietet das Flag an. Die Materialisierung erzeugt die
ausgewählte leere Fixture und Regel 992006; die Ausführung ergänzt eine Anfrage.
Die Finalisierung prüft die tatsächliche Response-Body-Entscheidung, ausgeführte
Aktion und Client-Transaktionszuordnung. Alle ursprünglichen nativen Tests und
Katalogassertionen bleiben erhalten.

## Geänderte Dateien und Tests

Nativer Aufrufer und Testmodul erhalten die bestehende Fortsetzung. Sieben neue
Tests prüfen Auswahl, Materialisierung, Parsertrennung, Nullbyte-Annahme vor
Commit sowie Ablehnung geänderter Phase/Commit/Aktion, zusätzlicher Transaktionen
und abweichender Client-/Access-Beobachtungen. Kanonische Metadaten werden nur
durch ihre bestehenden Autoren aktualisiert. Kein automatischer Inventarfall kommt hinzu.

## Befehle und Ergebnisse

| Befehl oder Prüfung | Exit-Code | Ergebnis | Evidenz |
| --- | --- | --- | --- |
| Ausgewählte neue Ausführungsregression gegen alten Aufrufer | 1 | Assertionfehler: 47 != 48; kein Setup-/Importfehler. | `finish-nine-profiles-20261230/apache-current-red.log` |
| Native und Katalog-Unitmodule | 0 | Alle 51 Tests PASS: 23 native, 28 Katalog. | Aktuelle Aufgabenausführung |
| Ruff für beide geänderten Pythondateien | 0 | PASS. | Aktuelle Aufgabenausführung |

## Sicherheitsauswirkung

Dies ist funktionale Host-Beobachtungsabdeckung. Bestehende Limits, Phasen-/
Aktionsprüfungen, Isolation und Cleanup-Anforderungen bleiben wirksam. Keine
vertiefte Connectorbewertung oder C-Befunde gehören zu dieser Änderung.

## Dokumentation und Runtime-Evidenz

Dieses Record-Paar beschreibt die Framework-Schicht. Quell- und Unitergebnisse
belegen kein Apache-Hostergebnis. Passende Parent-/Framework-Revisionen,
Toolchain, SDK, Host und tatsächlicher Lauf müssen durch die native Lane gebunden sein.

## Nicht ausgeführte Prüfungen

Neue Apache-Hostausführung auf aktuellem Quellpaar, gehostete CI und finale
Metadaten-/Dokumentationsprüfungen sind an diesem Quellcheckpoint NOT_RUN. Kein
Coverage-Prozentsatz oder vollständige Profilabnahme wird behauptet.

## Einschränkungen und Restrisiko

Das echte Leere-Antwort-Verhalten benötigt weiterhin den separaten Parent-
Responsefix und einen tatsächlichen nativen Lauf. Original-P3, weitere MPMs/
Compiler und übrige Profilkriterien bleiben getrennt. Historische Hostresultate
behalten ihren ursprünglichen Geltungsbereich.

## Finaler Diff- und Review-Status

Der Port erhält alten Katalog und ursprüngliche Testmethoden. Die zusätzliche
Unitregression scheiterte beobachtet vor der Aufruferänderung und bestand danach.
Finale native Validierung und Lieferung laufen weiter.
