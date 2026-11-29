# Apache-H1-Auswahlvertrag

**Sprache:** [English](20261129-apache-h1-selection.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | `20261129-apache-h1-selection` |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e90637851d5bc8a93f37dd914ea0d25bac2f0857` |
| Issue oder Pull Request | Apache-Hostabnahme, Framework-PR #209 |

## Motivation und Problemstellung

Der native Apache-H1-Einstieg wählte den breiten Katalog mit H2- und Fällen ohne H1-Treiber. Seine tatsächlichen Hostbelege konnten daher kein vollständiges Auswahlergebnis herstellen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Katalogauswahl, Lifecycle-Einstieg und Evidenzidentität. Die vorhandenen nativen, Event-, Provenienz- und First-Byte-Prüfer gelten weiterhin.

## Akzeptanzkriterien

Die feste 24-Fälle-Auswahl `apache_h1_v1` umfasst alle bestehenden H1-Hostfälle und Kernaliase einschließlich Off/Safe/Strict und First Byte. HTTP/1 und Profilidentität sind explizit und werden über die kanonischen Artefakte geprüft. Fehlende Evidenz bleibt `NOT_EXECUTED`.

## Untersuchte Alternativen

Beliebige Umgebungsfalllisten und nachträgliche Plankürzung besitzen keinen stabilen Abnahmevertrag. Das versionierte Profil definiert vor der Ausführung einen prüfbaren festen Umfang.

## Implementierungsentscheidung

Das Apache-Lifecycle-Make-Ziel setzt das benannte Profil. Select/init verlangen Apache Full Lifecycle über HTTP/1. Der Vergleich mit einer frischen Auswahl weist veränderte Fallmengen zurück. Plan, Manifest, Inventar und Ergebnis speichern das Profil; Finalisierung und erneutes Lesen weisen ungleiche Identitäten zurück. Die generische Auswahl behält den vollständigen Katalog.

## Geänderte Dateien und Tests

Katalogselektor, Lifecycle-Runner/Make-Ziel, drei Artefaktschemata, zweisprachige Test-/Variablendokumentation und fokussierte Profiltests. Tests behandeln falschen Connector/Protokoll/Stage, fehlende Pflichten, geändertes Profil, Init-/Finalize-Abweichung und fehlenden First-Byte-Beleg.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis |
| --- | --- | --- |
| Fokussierte Profiltests | 0 | Zehn positive und negative Tests bestanden |
| Profil-, bestehende No-CRS- und Kernabschluss-Unit-Tests | 0 | 102 Tests auf eingefrorener Quelle bestanden |
| Protokoll-/NGINX-Auswahl- und Katalogwartbarkeitsregressionen | 0 | 21 Tests bestanden |
| Katalog-, EN/DE-Doku-, Change-Record-, Shellsyntax- und Diffprüfungen | 0 | Alle bestanden; 502 Sprachpaare geprüft |

## Sicherheitsauswirkung

Die Evidenzauswahl ist fest und wird vor der Ausführung geprüft. Es wurde keine Security-Remediation durchgeführt; die vorhandenen PASS-Prüfer gelten weiterhin.

## Dokumentation und Runtime-Evidenz

Test- und Variablendokumentation auf Englisch/Deutsch aktualisiert. Native Runtime-Evidenz erhebt der koordinierende Apache-Task auf dem integrierten Commit.

## Nicht ausgeführte Prüfungen

Hosted CI und Cloudanalyse folgen dem gebündelten PR-Update. Lokale Sonarprüfungen sind auf Nutzeranweisung ausgesetzt.

Der optionale Parent-Gatetest `test_strict_phase4_targets_invoke_parent_identity_checks` scheitert, weil dem gepinnten externen Parent `RUN_PARENT_FULL_LIFECYCLE_EVIDENCE_CHECK` fehlt; derselbe Fehler wurde auf der unveränderten Framework-Basis reproduziert. Er ist vom grünen Wiederholungslauf dieses Umfangs ausgenommen. Ein erster Quellinspektionstest war durch Änderungen während des geladenen Moduls betroffen; seine Wiederholung und die vollständige eingefrorene Suite bestanden.

## Einschränkungen und Restrisiko

Das Profil belegt ausschließlich seinen benannten H1-Umfang. H2 und breitere Katalogfälle benötigen eigene Ausführung und Evidenz.

## Finaler Diff- und Review-Status

Isolierter Diff und Whitespace wurden geprüft. Unabhängige Manipulationsprüfungen wiesen Profilentfernung/-abstufung, gekürzte oder duplizierte Fallmengen und veränderte Auswahlzustände zurück. Parent-Gitlink und MRTS gehören nicht zu dieser Änderung.
