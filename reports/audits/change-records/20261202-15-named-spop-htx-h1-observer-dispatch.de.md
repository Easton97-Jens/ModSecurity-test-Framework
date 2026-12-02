# Einen benannten On-demand-SPOP/HTX-H1-Observerlauf auslösen

**Sprache:** Deutsch | [English](20261202-15-named-spop-htx-h1-observer-dispatch.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-15-named-spop-htx-h1-observer-dispatch |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `3989c36b` |
| Issue oder Pull Request | Folgearbeit zu Framework-PR #220 |

## Motivation und Problemstellung

Für den aufbewahrten originalen H1-Observerbeleg fehlte ein benannter Repository-Einstieg, der seinen eigenen Hostpfad auswählt und die Collector-/Finalizer-/Wiederprüfungskette abschließt. Generischer HAProxy-Full-Lifecycle-Dispatch wählt natives HTX und muss diese Identität erhalten.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Make, zwei Shellrouter, gewählter Capability-Resolver, geschlossener NoCRS-Profil-/Schemavertrag und eigener Observerrunner. Parent-Quelle/Gitlink und MRTS bleiben unverändert; native Build-/Cacheverantwortung bleibt außerhalb dieser Änderung.

## Akzeptanzkriterien

Nur ausdrückliches ON_DEMAND_TESTS=1 und haproxy_spop_h1_observer_v1 über generic/http1 mit spop-htx-h1-test-observer werden aufgenommen. Genaue vorbereitete Manifeste sind vor Hostausführung erforderlich. Originale Observerausgabe durchläuft echte Aufnahme, Aufbewahrung und validate --check all mit null kanonischen PASS und Gesamtstatus NOT_EXECUTED.

## Untersuchte Alternativen

Ein Native-HTX-Alias würde die SPOP-Requestverantwortung falsch ausweisen. Ein full_lifecycle-Artefaktalias würde einen Artefaktvertrag nahelegen, den dieser begrenzte Observer nicht liefert. Stille native Provisionierung oder Request-only-Fallback würde fehlende Vorbereitung oder Responsebelege verdecken.

## Implementierungsentscheidung

on-demand-haproxy-spop-htx-h1 und eine geschlossene frühe Route in beiden Shelldispatchern werden ergänzt. Der eigene Runner prüft vorbereitete native Identität, initialisiert seine eigene generische NoCRS-Auswahl, ruft den originalen Observer mit dessen Ressourcenverantwortung im selben Prozess auf und nimmt Receipts danach auf, bewahrt sie und prüft sie erneut. Eine eigene konservative Verfügbarkeits-Overlay setzt nie verified. Acht bestehende H1-Verpflichtungen bleiben unerfüllt; Off bleibt ausdrücklich im Receipt offen, weil kein generischer Off-Fall existiert.

## Geänderte Dateien und Tests

Neuer Runner und fokussierte Dispatch-/Auswahl-/Negativ-/Round-Trip-Tests; Observerproduktion wird ohne Änderung seiner CLI nach produce_run herausgezogen; Collector-main akzeptiert ausdrückliche argv für denselben Aufnahmepfad. Profil-Enums, Quellbindungen/Archiv und gepaarte Leserdokumentation/Eintrag werden aktualisiert. Der ältere Gate-Wiring-Test las den dünnen Parent-Makefile, obwohl seine Makros in Framework-connector.mk liegen; er prüft jetzt den wirklichen Makroeigentümer und die Parent-Delegation unter Erhalt sämtlicher Identity-Gate-Assertions. Der alte Fehler wurde auf unverändertem Framework74b reproduziert.

## Befehle und Ergebnisse

Die finale gezielte Dispatch-/Profil-/Gate-Wiring-Auswahl bestand14Tests. Ein früherer220-Test-Lauf hatte einen auf unverändertem74b reproduzierten Fehler wegen des veralteten Eigentümerpfads im Gatetest und drei bestehende Kontext-Skips. Nach Korrektur dieses Tests und Ergänzung des genauen Capability-Modus-Guards bestand die vollständige220-Test-Regression (217 bestanden, drei bestehende Kontext-Skips), Exit0 in251.440s. Inventar-/Archivgenerierung und Prüfungen, vollständige Dokumentation mit Framework-Interpreter sowie Shell-/Diffchecks bestanden.

## Sicherheitsauswirkung

Unbekannte oder widersprüchliche Auswahlen und fremde/fehlende native Manifeste fallen nicht auf einen Kompatibilitätshost zurück. Das benannte Profil akzeptiert keine kanonischen Fallresultate vom Aufrufer und behauptet kein PASS. Native Owner-/Cleanup- und Originalvalidatoren bleiben maßgeblich.

## Dokumentation und Runtime-Evidenz

Der EN/DE-Leitfaden dokumentiert ausdrückliche Manifeste, frische Raw-/Canonical-/Log-/Socketwurzeln und das NOT_EXECUTED-Ergebnis. Tests mocken kompilierte/native Hostausführung und prüfen realistisch geformte Originalbelegbytes. Sie erzeugen keine neue Hostabnahme.

## Nicht ausgeführte Prüfungen

Für diesen Meilenstein wurden kein nativer Builder, tatsächlicher Host, gemeinsamer Cache, vollständiger aktiver Satz oder Cloud-Analyse aufgerufen. Lokale manuelle Sonar-Prüfung/Hook bleiben ausgenommen; spätere CI- und Cloud-Gates bleiben erforderlich.

## Einschränkungen und Restrisiko

Dieser Pfad bleibt test_only_observer mit nicht abgebildeten kanonischen Verpflichtungen. Getrennte P1/P2-Deny-Kontrollen, Strict/Off/Reject und FirstByte bleiben NOT_EXECUTED. Revisionsgleiche native Observer-Builds und ein frischer benannter Host-/Retained-Round-Trip sind vor Runtime-Qualifikation erforderlich. Die aktive Auswahl bleibt 80 Ausführungen/100 Fälle.

## Finaler Diff- und Review-Status

Der unabhängige frühe Quellreview fand keine materielle Abschwächung und bestätigte eigenes Profil, fehlenden Buildfallback und Null-PASS-Grenze. Finaler unveränderlicher Diff, Regressionen und Generator-/Dokumentationsgates bleiben erforderlich.
