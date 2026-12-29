# Change Record: Regressionen für native gehaltene Antworten

**Sprache:** [English](CR-20261228-native-held-regressions.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261228-native-held-regressions |
| Datum (UTC) | 2026-12-28 |
| Basis-Revision | `5b5f996a1d69e474e567ed52c6f7645d87bec4f1` |

## Motivation und Problemstellung

Die nativen Held-Änderungen benötigen tatsächliche Abhängigkeitsextraktion,
enge Hostheader-Zulassung und quellgebundene Cleanup-/Serialisierungstests.
Frühere Fixtures ließen eine neue Abhängigkeit aus oder erwarteten vor dem
Commit stets den nativen Status vor der gewünschten Safe-/Strict-Policy.

## Betroffene Komponenten und Sicherheitsgrenzen

Frameworkeigene kompilierte Fixtures, NGINX-Quellzulassung, generiertes
Inventar/Archiv und gepaarte Dokumentation. Native Implementierung und
Hostabnahme bleiben Parent-eigen. MRTS bleibt unverändert und nur lesbar.

## Akzeptanzkriterien

Strenge Compilerwarnungen, genaue Quellzulassung, Shadow-/Symlink-Negativtests,
native Fehler und Standardauswahl erhalten. Echtes JSONL, gesunde Held-Safe-
sowie verbindliche große/ausgenommene Kontrollen, NGINX-Dispatcher-Reihenfolge,
genau einmaliges Logging und belegten Transportabbruch ausführen.

## Untersuchte Alternativen

Abschalten von Unused-function-Warnungen würde Extraktionsfehler verdecken.
Jeden frühen Disconnect als Erfolg zu zählen würde Phasenfehler verdecken.
Alle Spezialtests in Standard-Discovery aufzunehmen würde das aktive Budget
ändern. Diese Ansätze werden nicht verwendet.

## Implementierungsentscheidung

Den echten Held-Helper nur extrahieren, wenn eine ausgewählte Funktion ihn
aufruft. Genau die zusätzlichen Host-Protokollheader zulassen; lokale Shadows
und Symlinks weiterhin abweisen. Echtes Stdio-JSONL des Emitters erfassen.
Eine NGINX-Abbruch-Fixture mit echter gemeinsamer FSM und unabhängigen
Transportbelegen hinzufügen. Frühere echte Fehler und unvollständige
Negativkontrollen bleiben erhalten.

## Geänderte Dateien und Tests

NGINX-Zulassungsprüfer und Regression; gemeinsame Sink-/Response-Policy-
Fixtures; NGINX-Native-Logging-/Interventionsketten-Fixtures; neues
Response-Transport-Cancel-Modul; generiertes aktives Inventar und
Spezialtestarchiv; Sprachpaare der Connector-Testsuite und zentralen
Variablenreferenz sowie dieses Record-Paar.
Hinzu kommen der frameworkeigene optionale Held-H1/H2-Runner, der gemeinsame
physische Verbindungsbeleg, der native HTX-Request-Spool-Runner und quellgebundene
Negativkontrollen. Alle sechzehn Methoden mit vierzig Funktionsvarianten werden
über das gemeinsame autoritative Inventar ausgewählt. Alle bisherigen
Standardselektoren/Fälle bleiben; insgesamt sechsundsechzig Ausführungen/einhundert
Fälle am unveränderten Hundert-Fälle-Limit.

## Befehle und Ergebnisse

Zwölf Transportstatus- und vier Dispatcher-Unterfälle scheiterten vor den
zugehörigen Parent-Korrekturen. Die gezielten kompilierten Auswahlen bestanden
sechzig Runtime-/NGINX-Logging- und sechsundzwanzig Interventions-/Redirecttests
mit Warnungen als Fehlern. Inventarbindungen und neu generiertes
Spezialtestarchiv bestanden. Die finale kombinierte gezielte Auswahl besteht
mit allen siebenundachtzig Methoden; Kandidaten-Quick-Check und drei normale
sowie drei gemeinsame ASan/UBSan-Common-Ausführungen bestehen gegen die private
Paarung. Die gepflegte Held-H1/H2-Route besteht je acht Kontrollen auf Apache,
NGINX und HAProxy; die HTX-Spool-Route alle siebenunddreißig Kapazitäts-,
Framing-, Gate-, Cleanup- und Engine-Ereigniskontrollen. Die früheren zehn Negativmethoden bestanden, bevor der unabhängige Review
weitere Orakelschwächen fand. Der finale Inventarlauf mit sechzehn Methoden/
vierzig Varianten und verschärfte Hostrouten bestehen. Der vollständige
Kandidaten-Quick-Check besteht mit der kanonischen Auswahl von sechsundsechzig
Ausführungen/einhundert Fällen. Der erste Versuch mit fehlendem finalem Konfigurations-LF und der
zweite mit falscher Hostaktionserwartung an ein reines Engine-Ereignis bleiben
fehlgeschlagene Runner-Versuche. Finale Metadaten und Quellscans bleiben eigene
Lieferprüfungen.

## Sicherheitsauswirkung

Privater Reviewkandidat zu vertraulichen Parent-Befunden. Quellzulassung,
Compilerwarnungen, Namespace-Anforderungen und Ereignisfehlererwartungen werden
nicht abgeschwächt. Ein fehlendes erfolgreiches Ereignis gilt nie als
erfolgreiches Logging. Veröffentlichung erfordert die konkrete
Maintainerfreigabe dieses Folgestands.

## Dokumentation und Runtime-Evidenz

Der gepaarte Testguide nennt Spezialrouten und Grenzen. Kompilierte Fixtures
belegen ausgewählte Funktionsaufrufe. Die getrennten Loopback-Routen belegen
die gemessenen H1/H2-Verbindungs- und Request-Spool-Kontrollen an übergebenen
nativen Artefakten. Sie belegen weder HTTP/3 noch Dauerlast oder Vier-Host-
Produktionsreife; diese benötigen eigene Hostnachweise.

## Nicht ausgeführte Prüfungen

Finale veröffentlichte Framework-Head-CI und abhängige native Pinübernahme
erfordern getrennte Lieferung und Integrationsfreigabe. Der blockierte
lighttpd-Namespace wird nicht umgangen; Hostbuild gilt nicht als Verkehrsabnahme.

## Einschränkungen und Restrisiko

Das aktive Inventar wächst von fünfzig/sechzig auf sechsundsechzig Ausführungen
und einhundert expandierte Fälle. Bisherige Standardabdeckung und das harte
Hundert-Limit bleiben erhalten. Die neuen Zeugenprüfungen verwenden die gemeinsame
kanonische Auswahl; andere Spezialtests benötigen ausdrückliche On-demand-Auswahl. Der Parent-
Framework-Gitlink bleibt unverändert; die Pinlieferung erfolgt weiterhin nur
über den offiziellen Aktualisierungsworkflow.

## Finaler Diff- und Review-Status

Das ursprüngliche private Quell-/Testdelta und die zusätzlichen gepflegten
Wire-Runner wurden unabhängig geprüft. Der finale Nonce-Fence und alle
sechzehn ausgewählten Methodendefinitionen wurden erneut geprüft. Finale Lint-,
Metadaten-, Sprachpaar- und Kandidatenprüfungen werden für die tatsächlich
gelieferte Revision berichtet. Kein Merge und keine Produktionsfreigabe folgt
automatisch daraus.
