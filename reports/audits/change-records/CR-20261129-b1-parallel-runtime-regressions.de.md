# Change Record: CR-20261129-b1-parallel-runtime-regressions

**Sprache:** [English](CR-20261129-b1-parallel-runtime-regressions.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261129-b1-parallel-runtime-regressions |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue oder Pull Request | Eigenständiger Framework-Begleiter zum Parent-PR für B1-Parallelität; PR-Verweise werden bei der Auslieferung festgehalten. |

## Motivation und Problemstellung

Die externe Parent-Änderung B1 lässt unabhängige Common-Runtime-Transaktionen parallel auswerten. Die Framework-Extraktionsfixtures setzten eine globale native Operationssperre voraus, und die spezialisierten Envoy-Tests warteten auf diese entfernte Sperre. Dauerhafte Regressionen müssen unabhängigen Fortschritt bei erhaltenem Transaktionsbesitz, Ereignisintegrität und Response-Companion-Leases nachweisen. Der Framework-Begleiter muss auch gegen die bisherige Parent-Basis laufen, solange beide PRs getrennt sind.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt die C-/Python-Regressionsfixtures, Envoy-Go-Tests und generierten Testauswahlansichten. Der ausgewählte Parent-Checkout liefert die Produktlaufzeit über ein explizites `CONNECTOR_ROOT`; seine B1-Implementierung ist eine externe Abhängigkeit dieser Tests. Diese Framework-Änderung verändert weder Parent-Produktquellen noch dessen Framework-Gitlink. MRTS bleibt schreibgeschützt behandelt.

## Akzeptanzkriterien

Der native Test auf Abruf weist nach, dass eine zweite Transaktion abschließt, während der erste native Callback pausiert. Er prüft Allow-/Block-Lebenszyklen, eindeutige parallele Ersatz-IDs, lückenlose JSONL-Integritätsverknüpfungen und den Erhalt einer verwendbaren nativen Transaktion nach einem abgelaufenen doppelten CLAIM. Bestehende Extraktionsfixtures wählen den Sperrvertrag aus den tatsächlichen Parent-Quellen und bestehen gegen Basis und B1-Kandidat. Envoy-Tests prüfen beim B1-Kandidaten Transaktionssperre und unabhängigen Stream-Fortschritt; auf der Basis erhalten sie die Prüfung des Engine-Mutex. Ergebnisse müssen ihre beobachtete Ebene wiedergeben, ohne Connector-Host-Unterstützung daraus abzuleiten.

## Untersuchte Alternativen

Ein ausschließlich externer Probe als Aufgabenevidence hinterließe keine gepflegte Regression. Wiederverwendbare Tests im Parent widersprächen der Testzuständigkeit. Der Framework-Test kompiliert die tatsächlich ausgewählten Produktquellen und nutzt ein begrenztes Callback-Rendezvous. Damit vermeidet er Durchsatzschwellen, die von der Host-Planung abhängen.

## Implementierungsentscheidung

Ein Python-Test auf Abruf mit C-Fixture bindet die ausgewählte Common-Laufzeit ein und verknüpft echte libModSecurity. Das Fixture pausiert einen nativen Callback und verlangt, dass eine unabhängige Transaktion vor dessen Freigabe abschließt. Es führt außerdem 96 parallele blockierte Transaktionen aus und prüft Response-Companion-Lease-Besitz mit einem aktiven nativen Zeiger. Python prüft nach Abschluss der Threads die Kontinuität der Ereignisverknüpfungen. Bestehende Extraktionshelfer wählen anhand der tatsächlichen Quelle den Ereignis-Mutex oder die bisherige Operationssperre; Assertions und Negativkontrollen bleiben erhalten. Envoy-Tests nutzen bei Verfügbarkeit eine testlokale Transaktionssperren-Schnittstelle, sonst den bisherigen Engine-Mutex. Nur der neue Überlappungstest wird für die ältere Bridge übersprungen.

Das geschlossene native Compile-Inventar enthält außerdem den neuen C-Probe. Sein Erfassungsbefehl definiert `RUNTIME_SOURCE` aus dem zugelassenen Parent-Checkout. Die exakte Gleichheit der Quellmenge, ein echtes Objekt je Quelle und der bestehende Warnungsvertrag bleiben erhalten. Ein Offline-Test der Befehlsweitergabe prüft diese ausgewählte Einbindung und den Framework-Quelloperanden.

Der Probe prüft das Ergebnis jeder nativen Phase und deren aktualisierte disruptive Entscheidung in einem eigenen bedingten Schritt. Ein eigener Helfer vergleicht jede erzeugte ID mit allen vorherigen IDs und erhält dieselbe Eindeutigkeitsabdeckung bei begrenzter Verschachtelung. Gemeinsamer Zustand und Thread-Handles verwenden einzelne Deklarationen.

Die neuen B1-Überlappungs- und Lease-Erwartungen benötigen die Parent-B1-Laufzeit und müssen mit ihrem begleitenden PR geprüft werden. Bestehende Framework-Tests bleiben mit der bisherigen Parent-Basis kompatibel. Der Parent-Framework-Pin bleibt unverändert; der Merge eines PRs integriert den anderen nicht automatisch.

## Geänderte Dateien und Tests

- Neu: `connector_suite/modsecurity_connector_tests/test_runtime_parallel_transactions.py` und `runtime_parallel_transactions_probe.c`.
- Angepasst: `test_runtime_event_sink_failures.py`, `test_runtime_response_observation_policy.py`, `test_runtime_rule_delivery_failure.py`, `test_runtime_trusted_provenance.py` und `test_i09_common_routes.py` im selben Verzeichnis.
- Angepasst: `connector_suite/adapters/envoy/ext_proc/internal/processor/common_runtime_engine_test.go`.
- Durch native Generatoren aktualisierte Bindungen in `connector_suite/config/testing/active-cases.json` und `connector_suite/reports/testing/test-selection-archive.generated.json`.
- Angepasst: `ci/checks/analysis/native-cfamily-recipes.py`, `prepare-sonar-cfamily.py` und `tests/security_regression/test_sonar_analysis_contract.py` für die neue native Einheit.
- Dieses englisch-deutsche Change-Record-Paar.

## Befehle und Ergebnisse

Die fokussierten Tests verwendeten explizite Werte für `TEST_ROOT`, `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `PYTHONPATH`, `ON_DEMAND_TESTS=1` sowie externe Ausgabe- und Cacheverzeichnisse. Die Aufgabe verwendete eine Python-Virtual-Environment nur mit Standardbibliothek unter dem beschreibbaren externen Aufgabenverzeichnis, weil die konfigurierte Framework-Umgebung fehlte und ihr üblicher Pfad außerhalb der beschreibbaren Sandbox lag.

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `python -P -m unittest -v modsecurity_connector_tests.test_runtime_parallel_transactions` mit dem oben beschriebenen expliziten Kontext | 0 | 1 Test in 18,599 Sekunden bestanden; tatsächliche native Quellen mit Warnungen als Fehler kompiliert | Externer B1-Aufgabenausgabepfad |
| Fünf angepasste C-Fixture-Module, saubere Parent-Basis `252991a5` | 0 | 43 Tests in 76,394 Sekunden bestanden | Externer B1-Aufgabenausgabepfad |
| Fünf angepasste C-Fixture-Module, B1-Kandidat | 0 | 43 Tests in 59,720 Sekunden bestanden; letzte Korrektur des nativen Hilfsmoduls bestand 5 Tests in 5,408 Sekunden | Externer B1-Aufgabenausgabepfad |
| Spezialisierte Envoy-Tests `TestCommonRuntime`, Basis und Kandidat | 0 | Beide bestanden; nur der neue Test zur unabhängigen Transaktionssperre wurde auf der Basis übersprungen | Externer B1-Build-/Cachepfad |
| Fokussierter Envoy-`-race`-Lauf des Kandidaten | 0 | Bestanden; C/libModSecurity liegt außerhalb der Go-Race-Instrumentierung | Externer B1-Build-/Cachepfad |
| Ausgewählte `common`-Inventargruppe gegen saubere Parent-Basis und B1-Kandidat | 0 | Jeweils 7/7 Ausführungen bestanden | Externer B1-Aufgabenausgabepfad |
| Inventarbindungen und Archivgenerator `--check` nach Neuerzeugung | 0 | Beide bestanden; Standardauswahl weiterhin 100 Fälle / 80 Ausführungen | Framework-Aufgabenworktree |
| `make check-documentation` | 0 | Links, zweisprachige Variablendokumentation, Repository-Pfade und Change Records bestanden | Framework-Aufgabenworktree |
| `git diff --check` für die Teständerungen | 0 | Keine Whitespace-Fehler | Framework-Aufgabenworktree |

Die nachfolgende Prüfung der nativen Compile-Erfassung bestand alle 10 `NativeAnalysisBoundaryTests` und kompilierte den tatsächlichen Probe gegen die ausgewählte Parent-B1-Quelle mit C17 und `-Wall -Wextra -Werror`. Das vollständige Offline-Vertragsmodul führte 21 Tests aus: 14 bestanden; sieben YAML-Tests konnten wegen fehlendem PyYAML in der Aufgaben-Testumgebung nicht ausgeführt werden. Ein lokaler Sonar-Scanner oder Vorbereitungslauf wurde nicht ausgeführt. Die entfernte CI-Erfassung und das Cloud-Gate müssen am nachfolgenden Head beobachtet werden.

Nach der Kontrollflussbereinigung des Probes bestand der native Test auf Abruf erneut in 6,554 Sekunden gegen den ausgewählten Parent-B1-Kandidaten. Sein tatsächlicher C17-Build verwendete `-Wall -Wextra -Werror`; Überlappung, alle parallelen IDs, Ereignisverknüpfungen und Erhalt der aktiven Lease mit anschließender Freigabe blieben geprüft. Eine neue entfernte Analyse muss die Auflösung der Cloud-Befunde bestätigen.

Die Verantwortlichen der Teständerungen haben diese Ergebnisse beobachtet und während der koordinierten Aufgabe berichtet. Sechs Inventar-Wartungstests bestanden ebenfalls nach der Neuerzeugung.

## Sicherheitsauswirkung

Dieser PR ergänzt Regressionen für Transaktionsisolation, Ereignisserialisierung und aktiven Lease-Besitz. Die Produktkorrektur gehört zum externen Parent-B1-PR. Der Test mit aktivem Zeiger prüft, dass eine geleaste Transaktion nach einem abgelaufenen doppelten CLAIM verwendbar bleibt, und anschließend den legitimen Ablauf ohne Lease. Authentifizierung, Isolation, Validierung und Fehlerpolitik werden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieses gekoppelte Change-Record-Paar dokumentiert den Framework-Vertrag und die externe Abhängigkeit. Der native Probe prüft tatsächliche Common Runtime und libModSecurity im Testprozess; er startet keine Envoy- oder Traefik-Hosts. Die Kontinuität vorheriger Ereignis-Hashes wird geprüft, die Hashes werden jedoch nicht unabhängig neu berechnet. Aussagen zu CRS-Kapazität, Host-Latenz oder produktiven Timeouts werden nicht getroffen.

## Nicht ausgeführte Prüfungen

Lokale Sonar-Arbeiten sind auf Nutzeranweisung ausgesetzt. Host-Qualifizierung und CRS-Lasttests liegen außerhalb dieser Framework-Teständerung. Der unabhängige Migration-Map-Checker fand einen historischen Parent-Basis-Blob nicht (`ec18f9e9` unter `connectors/envoy/ext_proc/internal/composite/cleanup_bounds_test.go`); sein Generator und seine Ausgaben wurden durch B1 nicht verändert. Die CI des aktuellen PR-Heads muss nach Veröffentlichung noch beobachtet werden.

## Einschränkungen und Restrisiko

Der native Test benötigt C-/C++-Compiler und libModSecurity und läuft daher auf Abruf. Er prüft einen Prozess und ausgewählte Produktquellen. Go-Race-Erkennung beweist nicht die Abwesenheit nativer Bibliotheksrennen. Der B1-spezifische Überlappungstest behauptet keine Kompatibilität der älteren Laufzeit, nur weil bisherige Tests dort kompilieren und bestehen.

## Finaler Diff- und Review-Status

Die beiden Dokumentationsdateien folgen der Framework-Vorlage und enthalten gegenseitige Sprachverweise. Die Implementierungsbereiche bleiben unabhängig zugeordnet und werden bei der Auslieferung geprüft. Dieser Record behauptet vorliegende Commit-, PR-, aktuelle CI- oder lokale Sonar-Ergebnisse erst, wenn diese existieren. Parent-Gitlink-Disposition: `unchanged`. MRTS-Auswirkung: `default_read_only`.
