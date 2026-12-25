# Change Record

**Sprache:** [English](20261225-02-optional-response-companion.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-02-optional-response-companion |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `b0f171ec4ca784dabfc04c66a24264815a11b188` |
| Issue oder Pull Request | Der Pull Request, der diesen Record enthält |

## Motivation und Problemstellung

Der Connector wird seinen Response-Companion entfernen: einen Socket-Pfad zu
einem externen Agenten, den es nicht mehr gibt. Mehrere Framework-Tests binden
dessen Header ein oder rufen dessen Funktionen auf. Gegen einen Connector ohne
diesen Pfad ließen sie sich nicht übersetzen.

Einige dieser Tests schlugen schon vorher fehl, weil sie Connector-Profile
verwendeten, die der Connector früher entfernt hat.

## Betroffene Komponenten und Sicherheitsgrenzen

Connector-Tests, ihre C-Testprogramme und die Quellzuordnung der nativen
Sicherheitsanalyse für HAProxy. Kein Runner, kein Workflow und kein
Produktcode ändert sich.

## Akzeptanzkriterien

- Die geänderten Tests lassen sich mit dem heutigen Connector und mit einem
  Connector ohne Response-Companion übersetzen.
- Mit dem heutigen Connector wird durch diese Änderung kein Test übersprungen.
- `quick-check` besteht mit beiden Connector-Ständen.

## Untersuchte Alternativen

Würden die Companion-Tests jetzt gelöscht, hätte der `master` des Connectors
Code ohne Tests. Sie werden gelöscht, sobald der Connector den Pfad entfernt
hat.

## Implementierungsentscheidung

- `has_response_companion()` und `parent_features.h` erkennen den Pfad im
  Connector. Tests, die nur diesen Pfad prüfen, werden übersprungen, wenn er
  fehlt.
- Tests mit entfernten Profilen verwenden jetzt die vier unterstützten Profile.
- `build-target.py` ordnet die Companion-Dateien nur dann zu, wenn der
  HAProxy-Overlay-Build sie bereitstellt.

## Geänderte Dateien und Tests

- Erkennung: `c_source_contract.py`, `parent_features.h`.
- Ohne Companion übersprungen: die ganzen Module `test_i10_service_callers` und
  `test_response_companion_counters` sowie einzelne Tests in
  `test_haproxy_mrc1_overlay_build_contract`,
  `test_haproxy_htx_filter_security_contract`,
  `test_haproxy_native_companion_events` und `test_i09_common_routes`.
- Repariert, mit allen unterstützten Profilen:

| Modul | Vorher, heutiger Connector | Nachher, beide Connector-Stände |
| --- | --- | --- |
| `test_i09_common_routes` | 64 Fehlschläge | Bestanden |
| `test_runtime_response_observation_policy` | 31 Fehlschläge | Bestanden |
| `test_haproxy_redirect_contract` | 6 Fehlschläge | Bestanden |
| `test_haproxy_native_companion_events` | 13 Fehlschläge | 1 Fehlschlag mit dem heutigen Connector, siehe unten |
| `test_haproxy_i10_binding_callers` | 5 Fehlschläge, 11 Fehler | Nur die 11 Tests des entfernten SPOP-Agenten schlagen noch fehl |

- Entfernt: `test_terminal_decision_outcome_negative_control`. Seine Mutation
  ist nur über das entfernte Profil `haproxy-spoe-spop` erreichbar. Der Test
  bestand nur, weil das Programm vor der Mutation abbrach.
- Aus demselben Grund entfernt: die Companion-Varianten in
  `haproxy_i10_binding_caller_test.c`, `test_haproxy_redirect_contract`,
  `test_i09_common_routes` und `test_runtime_response_observation_policy`.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Lauf-ID oder freigegebener Nachweispfad |
| --- | --- | --- | --- |
| Jedes geänderte Testmodul mit Connector `0a2b9afb` | Siehe Tabelle | Wie oben aufgeführt | lokal |
| Jedes geänderte Testmodul mit dem Branch von Connector-Pull-Request #607 | Siehe Tabelle | Wie oben aufgeführt | lokal |
| Jedes geänderte Testmodul mit einem Connector ohne Companion | Siehe Tabelle | Wie oben aufgeführt | lokal |
| `make quick-check` mit beiden Connector-Ständen | 0 | Bestanden | lokal |

## Sicherheitsauswirkung

Keine. Die Tests der nativen Entscheidungen, Grenzen und des Aufräumens
behalten ihre Prüfungen und laufen jetzt wieder.

## Dokumentation und Runtime-Evidenz

Dieser Record liegt auf Englisch und Deutsch vor. Runtime-Evidenz wurde nicht
erhoben.

## Nicht ausgeführte Prüfungen

- Die native Sicherheitsanalyse für HAProxy lief nicht lokal. Sie läuft im
  Connector-Pull-Request.

## Einschränkungen und Restrisiko

- Tests des entfernten SPOP-Agenten schlagen weiterhin fehl. Ein eigener Pull
  Request löscht sie.
- `test_real_native_outcome_event_bytes` schlägt mit dem heutigen Connector
  weiterhin fehl, weil er über das entfernte SPOP-Profil startet.

## Finaler Diff- und Review-Status

Diff, Leerraum und vorgemerkte Dateien wurden vor dem Commit geprüft.
