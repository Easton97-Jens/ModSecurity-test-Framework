# Change Record

**Sprache:** [English](20261211-01-haproxy-spop-h1-admission.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-01-haproxy-spop-h1-admission |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue oder Pull Request | Framework-PR #247 (Draft). |

## Motivation und Problemstellung

SPOP-H1 benötigt eine Evidenzzulassung für den vollständigen ursprünglichen
Hostfallsatz und dessen aufbewahrten Replay. Das Framework muss bestandene
Protokolltests von einem zugelassenen Hostergebnis unterscheiden. Ein
fehlender, unvollständiger oder widersprüchlicher Beleg begründet kein
kanonisches PASS.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind der kombinierte SPOP/HTX-H1-Observer, Zulassung und Dispatch,
Retention-Validierung, kanonische Pflichtendeskriptoren, Ausgabeschemas und
deren Tests. Die Evidenzgrenze verbindet ursprüngliche Beobachtungen,
aufbewahrte Artefakte und Quell-/Laufidentitäten. Die Implementierung der
Connector-Laufzeit bleibt im Eigentum des Parent-Repositorys.

## Akzeptanzkriterien

Der Observer beschreibt sieben Originalfälle einschließlich Strict und Reject;
die Zulassung berücksichtigt acht kanonische Pflichten. Positive Belege und
legitimes Folgeverhalten müssen auf den erforderlichen Beobachtungen beruhen.
Fehlendes, unpassendes und widersprüchliches Material muss die Zulassung
verfehlen. Original- und Retention-Artefakte müssen die erforderlichen Quell-
und Laufidentitäten erhalten. Gezielte Protokoll- und Cleanup-Regressionen
müssen bestehen. Hostqualifikation und kanonische Übernahme bleiben bis zur
Zulassung tatsächlicher Evidenz offen.

## Untersuchte Alternativen

Das Ersetzen eines nicht ausgeführten Status durch PASS würde die
Evidenzgrenze aufheben. Eine Zulassung nur des früheren Fünffallsatzes würde
erforderliche Strict-/Reject-Abdeckung auslassen. Der gewählte Ansatz
erweitert Originalfall- und kanonische Verträge und erhält ausdrückliche
Ergebnisse bei fehlender Evidenz.

## Implementierungsentscheidung

Beobachtung, Dispatch und Zulassung auf den vollständigen H1-Satz erweitern.
Original-, Quell-, Host- und Clientfakten gemeinsam mit aufbewahrtem Material
validieren. Allow ausschließlich seiner legitimen P1-POST-Folgepflicht
zuordnen. Negative und teilweise Ergebnisse bei fehlendem Nachweis erhalten.
MRC1-v3-C-Fixtures und ausführbare HTX-/Native-Owner-Tests für typisierten
Reject, widersprüchliche Metadaten, terminales Cleanup und native P2-Zähler
erweitern.

## Geänderte Dateien und Tests

Die Änderungen betreffen H1-Observer, Lifecycle-Dispatcher und
Zulassungs-/Retention-Logik, Pflichtenkatalog, drei Schemas und die zweisprachige
H1-Dokumentation. Gezielte Python-Tests decken Observer, Zulassung, Dispatch
und Retention ab. Zusätzliche Regressionen prüfen terminales HTX-Cleanup,
Native-Owner-Konvertierung und P2-Ereignisse.
`response_companion_client_test.c` und `response_companion_transport_test.c`
prüfen die Protokollgrenze einschließlich Reject und doppelter oder
widersprüchlicher Outcomes. Die Transport-Fixture verwendet eine explizite,
begrenzte `uint16_t`-Konvertierung für ihre Headeranzahl null oder eins.
Die neuen v3-Client- und Transport-Mutationsaustausche werden nur gegen
Parent-MRC1-v3 kompiliert; die vorhandenen v2-Tests bleiben für Framework-CI
gegen den Parent-Master aktiv.
Der Versionsprüfer des benannten Lifecycles initialisiert nun eine
ModSecurity-Instanz, fragt sie über die deklarierte C-API ab und gibt sie
immer wieder frei.

Der echte P1-Hostlauf `h1-dec11-02` zeigte vor der Zulassung zwei native
Cleanup-Zeilen: Ziel mit leerer ID und Folgeanfrage mit gebundener ID. Die
Zulassung verlangt jetzt genau diese zwei Cleanup-/Detach-Paare in Reihenfolge
und verwirft fehlende, zusätzliche oder widersprüchliche Ereignisse. Dieser
fehlgeschlagene Lauf wird nicht als PASS gezählt. Inventar-Digests, verkleinerte
Unused-Imports-Baseline und das generierte Testarchiv wurden durch ihre
Repository-Werkzeuge an die geänderten Framework-Quellen angepasst.
Der anschließende Hostlauf `h1-dec11-03` erreichte Reject und deckte eine
erfundene Common-BODY_LIMIT-JSON-Erwartung auf. Der saubere terminale Pfad
liefert ein gebundenes P4/403-Owner-EOS und einen typisierten nativen
Host-Abort ohne OUTCOME-Zeile. Die Zulassung prüft nun diese Originalbelege
und projiziert P2-Request-Zähler nicht als P4-Response-Ereignisse. Dieser
fehlgeschlagene Lauf zählt nicht als PASS.

Der frische Lauf `h1-dec11-04` schloss alle sieben Original-Hostfälle mit
jeweils PASS ab. Die direkte Originalzulassung lieferte acht kanonische Fakten
ohne offene Pflichten. Der benannte Lifecycle endete danach vor der
kanonischen Initialisierung mit Exit 139, weil der Versionsprüfer
`msc_who_am_i` ohne die erforderliche ModSecurity-Instanz aufrief. Eine
isolierte korrigierte Probe lieferte v3.0.17 und schloss das Cleanup ab.
Der vollständige benannte Lauf muss nach dem Fix wiederholt werden.

## Befehle und Ergebnisse

Der Hauptagent führte diese Befehle im isolierten Kandidatenkontext mit
Python 3.15.2, expliziten Parent-/Framework-Wurzeln und einem kurzen externen
`TMPDIR` aus. Die zulässige Task-Evidenzwurzel ist
`chat05-continuation-20261211`.

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `python3 -m unittest modsecurity_connector_tests.test_haproxy_spop_h1_observer modsecurity_connector_tests.test_haproxy_spop_h1_admission modsecurity_connector_tests.test_haproxy_spop_h1_dispatch modsecurity_connector_tests.test_haproxy_spop_h1_retention` | 0 | 70 Tests nach den Cleanup-, Reject-Provenienz- und nativen Versionsprüfer-Regressionen bestanden. | `chat05-continuation-20261211` |
| `python3 -P -m unittest -q connector_suite.modsecurity_connector_tests.test_haproxy_htx_filter_security_contract connector_suite.modsecurity_connector_tests.test_haproxy_native_companion_events` | 0 | 19 Tests nach Anpassung dreier veralteter Quellform-Prüfungen bestanden. | `chat05-continuation-20261211` |
| `response_companion_client_test_v2` und `_v3` | 0 | Client-Protokolltests gegen Parent-v2 und Kandidat-v3 bestanden; C17 mit `-Wall -Wextra -Werror -Wconversion`. | `chat05-continuation-20261211/c-tests` |
| `response_companion_transport_test` | 0 | Transport-Protokolltest vor dem Versionsguard bestanden; die geschützte Quelle besteht strenge C17-Syntaxprüfungen gegen Parent-v2 und -v3. | `chat05-continuation-20261211/c-tests` |
| `msc_init → msc_who_am_i(instance) → msc_cleanup` | 0 | Exakte manifestgebundene native Bibliothek lieferte ModSecurity v3.0.17 und gab die Instanz frei. | `h1-dec11-04` |

| `update-inventory-bindings.py --apply` und `--check` | 0 | Vier geänderte Quelldigests aktualisiert; anschließender Check verifiziert. | `chat05-continuation-20261211` |
| `update-test-archive.py` und `--check` | 0 | Generiertes Spezialistenarchiv aktualisiert und verifiziert. | `chat05-continuation-20261211` |
| `check-unused-imports.py --update` und anschließender Check mit Ruff 0.17.4 | 0 | Baseline nur verkleinert; keine neuen ungenutzten Importe. | `chat05-continuation-20261211` |

## Sicherheitsauswirkung

Die Evidenzzulassung weist fehlende oder widersprüchliche Nachweise ab,
bevor sie ein bestandenes Ergebnis vergibt. Regressionen prüfen fehlerhafte
terminale Metadaten und alternative Zulassungspfade. Dieser Zwischenstand
behauptet keine Connector-Sicherheitsbehebung oder Produktionslaufzeitwirkung.

## Dokumentation und Runtime-Evidenz

Die englischen/deutschen H1-Observer-Dokumente beschreiben sieben
Originalfälle, acht kanonische Pflichten, Strict/Reject und
Zulassungsvoraussetzungen. Sie stellen klar, dass bestandene Unit-Tests und
native Kompilierung keinen Hostbeleg zulassen. Für diesen Framework-Kandidaten
lieferten die Hostversuche `h1-dec11-02` und `h1-dec11-03` diagnostische
Originale, bestanden aber die Zulassung nicht. Lauf `h1-dec11-04` bestand
sieben Originalfälle und die direkte Zulassung, stoppte aber vor der
kanonischen Initialisierung am Versionsprüfer. Ein vollständiger benannter
Lifecycle oder Retention-Receipt wurde noch nicht übernommen.

## Nicht ausgeführte Prüfungen

Das vollständige Repository-Dokumentations-/Linkgate bestand. CI der aktuellen Revision und SonarQubeCloud-Quality-Gates stehen aus. Ein frischer benannter Hostlauf und die Zulassung der aufbewahrten Originale benötigen committete passende Artefakte. Die fokussierten EN/DE-Paar- und Staged-Whitespace-Prüfungen bestanden; der Secrets-Scan des Hauptagenten bestand vor dem Recordreview.

## Einschränkungen und Restrisiko

Die gezielten Tests belegen die geprüften Framework-Verträge. Sie beweisen
keine physische Clientwirkung, kein Host-Cleanup und keine Streamisolation in
einem tatsächlichen HAProxy-Lauf. Die Auslieferung hängt von echten
Hostbelegen und den erforderlichen CI-/Review-Gates der aktuellen Revision ab.
Keine fehlende Runtime-Pflicht wird als abgeschlossen bezeichnet.

## Finaler Diff- und Review-Status

Der unabhängige lesende Review fand keinen konkreten False-PASS-Defekt im geänderten Framework-H1-Zulassungspfad. Staged-Diff-Whitespace-, fokussierte EN/DE-Paar- und Change-Record-Strukturprüfungen bestanden. Dieser Record deckt Komponentenevidenz ab; native Host- und kanonische Qualifikation, CI der aktuellen Revision und Delivery-Gates werden getrennt verfolgt. Es werden keine Rohlogs, Bodies, Zugangsdaten oder sensiblen Inhalte dokumentiert.
