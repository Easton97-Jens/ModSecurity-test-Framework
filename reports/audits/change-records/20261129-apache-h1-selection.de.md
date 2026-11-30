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

Die feste 21-Fälle-Auswahl `apache_h1_v1` umfasst bestehende H1-Request-/Headerfälle und progressive P4-Kernaliase einschließlich Off/Safe/Strict und First Byte. Das echte native Apache-Fähigkeitsmanifest wählt alle 21 aus, ohne vollständige Antwortpufferung zu behaupten. HTTP/1 und Profilidentität sind explizit und werden über die kanonischen Artefakte geprüft. Fehlende Evidenz bleibt `NOT_EXECUTED`.

## Untersuchte Alternativen

Beliebige Umgebungsfalllisten und nachträgliche Plankürzung besitzen keinen stabilen Abnahmevertrag. Das versionierte Profil definiert vor der Ausführung einen prüfbaren festen Umfang.

## Implementierungsentscheidung

Das Apache-Lifecycle-Make-Ziel setzt das benannte Profil. Select/init verlangen Apache Full Lifecycle über HTTP/1. Der Vergleich mit einer frischen Auswahl weist veränderte Fallmengen zurück. Plan, Manifest, Inventar und Ergebnis speichern das Profil; Finalisierung und erneutes Lesen weisen ungleiche Identitäten zurück. Die generische Auswahl behält den vollständigen Katalog.

Drei generische gepufferte P4-Behauptungen gehören nicht zum benannten Profil. Ihre ursprünglichen späten Host-Fixtures speisen weiterhin progressive Safe-/Strict-Aliase; ihre Quellartefakte bleiben erhalten. Nur erfolgreiche Diagnosedatensätze werden nach Normalisierung und Aliasableitung von der kanonischen Promotion ausgenommen. Ungültige, fehlgeschlagene oder blockierte Diagnosen und Quellfehler behalten ihren Fehlervorrang. Benannte Zusammenfassungsflags folgen validierten progressiven Aliasen. Das benannte Acht-Fälle-Kerngate ersetzt gepufferte Regelbeobachtung durch die strengere native Strict-Abbruch-/EOS-Pflicht; Safe, First Byte und balancierte Lifecycle-Prüfungen bleiben erhalten. Generische Katalogvoraussetzungen bleiben unverändert.

## Geänderte Dateien und Tests

Katalogselektor, Lifecycle-Runner/Make-Ziel, drei Artefaktschemata, zweisprachige Test-/Variablendokumentation und fokussierte Profiltests. Tests behandeln falschen Connector/Protokoll/Stage, fehlende Pflichten, geändertes Profil, Init-/Finalize-Abweichung und fehlenden First-Byte-Beleg.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis |
| --- | --- | --- |
| Fokussierte Profiltests | 0 | Zehn positive und negative Tests bestanden |
| Überarbeitete Real-Capability-Profil- und Kerntests | 0 | 19 Tests bestanden; echte Apache-Fähigkeiten wählen 21/21, keine Pufferbehauptung |
| Profil-, bestehende No-CRS- und Kernabschluss-Unit-Tests | 0 | 109 Tests auf eingefrorener überarbeiteter Quelle bestanden |
| Protokoll-/NGINX-Auswahl- und Katalogwartbarkeitsregressionen | 0 | 21 Tests bestanden |
| Katalog-, EN/DE-Doku-, Change-Record-, Shellsyntax- und Diffprüfungen | 0 | Alle bestanden; 504 Sprachpaare geprüft |

## Sicherheitsauswirkung

Die Evidenzauswahl ist fest und wird vor der Ausführung geprüft. Es wurde keine Security-Remediation durchgeführt; die vorhandenen PASS-Prüfer gelten weiterhin.

## Dokumentation und Runtime-Evidenz

Test- und Variablendokumentation auf Englisch/Deutsch aktualisiert. Native Runtime-Evidenz erhebt der koordinierende Apache-Task auf dem integrierten Commit.

## Nicht ausgeführte Prüfungen

Hosted CI und Cloudanalyse folgen dem gebündelten PR-Update. Lokale Sonarprüfungen sind auf Nutzeranweisung ausgesetzt.

Der optionale Parent-Gatetest `test_strict_phase4_targets_invoke_parent_identity_checks` scheitert, weil dem gepinnten externen Parent `RUN_PARENT_FULL_LIFECYCLE_EVIDENCE_CHECK` fehlt; derselbe Fehler wurde auf der unveränderten Framework-Basis reproduziert. Er ist vom grünen Wiederholungslauf dieses Umfangs ausgenommen. Ein erster Quellinspektionstest war durch Änderungen während des geladenen Moduls betroffen; seine Wiederholung und die vollständige eingefrorene Suite bestanden.

## Einschränkungen und Restrisiko

Das Profil belegt ausschließlich seinen benannten H1-Umfang. H2 und breitere Katalogfälle benötigen eigene Ausführung und Evidenz. Der erste Entwurf mit 24 Zeilen enthielt irrtümlich drei Pflichten für vollständige Pufferung; die Prüfung mit echten Fähigkeiten deckte dies vor der Lieferung auf. Überarbeitete Auswahl und Diagnoseprojektion erhalten den progressiven Produktvertrag ohne Änderung der Fähigkeitsdeklarationen.

## Finaler Diff- und Review-Status

Isolierter Diff und Whitespace wurden geprüft. Unabhängige Manipulationsprüfungen wiesen Profilentfernung/-abstufung, gekürzte oder duplizierte Fallmengen und veränderte Auswahlzustände zurück. Parent-Gitlink und MRTS gehören nicht zu dieser Änderung.
