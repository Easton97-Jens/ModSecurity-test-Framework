# Change Record

**Sprache:** [English](20261225-06-remove-retired-product-tests.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-06-remove-retired-product-tests |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `7ee7c6a21662d9d98d9d44c1d6ef9b76bc2e7396` |
| Issue oder Pull Request | Der Pull Request, der diesen Record enthält |

## Motivation und Problemstellung

Der Connector hat den HAProxy-SPOP-Agenten und den lighttpd-Sidecar mit seinem
Pull Request #602 entfernt, den Response-Companion mit #615. Das Framework
enthielt noch deren Runner, Fixtures und Tests. Sie lassen sich nicht mehr
übersetzen oder ausführen.

Der Wegfall des Companions hat außerdem Tests von Produkten beschädigt, die es
noch gibt. Der HAProxy-Binding-Selbsttest und der Lifecycle-Beobachter ließen
sich nicht mehr übersetzen.

## Betroffene Komponenten und Sicherheitsgrenzen

Connector-Tests, ihre C-Fixtures und Runner, die Rezepte der nativen Analyse und
der Sonar-Workflow. Produktcode ändert sich nicht.

## Akzeptanzkriterien

- Ein Test wird nur gelöscht, wenn das geprüfte Produkt auf dem
  Connector-`master` nicht mehr existiert.
- Tests vorhandener Produkte behalten ihre Prüfungen und lassen sich gegen
  Connector `e35695dd` übersetzen.
- Alle nativen Framework-Quellen lassen sich in der Sonar-Analyse übersetzen.
- `quick-check` besteht.

## Untersuchte Alternativen

Die Dateien als Historie behalten: Der Archiv-Branch `master_archiv_20261224`
bewahrt sie bereits auf.

## Implementierungsentscheidung

- Gelöscht: die SPOP-H1- und -H2-Runner mit Beobachter, Schemas und Tests; der
  Runner, die Build-Helfer und die Tests des lighttpd-Sidecars; die Fixtures und
  Tests des Response-Companions.
- An den HAProxy-Filter im Prozess angepasst: der Binding-Selbsttest, der
  Host-Aufrufer-Test, die Ereignistests und die Quellverträge. Der
  Host-Aufrufer-Test prüft jetzt auch das Zurückhalten, Freigeben und Abbrechen
  einer Antwort.
- Der Lifecycle-Beobachter beobachtet keine Companion-Funktionen mehr.
- Der Sonar-Workflow analysiert die nativen Quellen gegen Connector `e35695dd`
  und ruft die private Action mit dem Commit auf, der diesen Stand akzeptiert.
- `h2_evidence.py` erhält den Evidenzleser der HAProxy-HTTP/2-Abnahme. Er
  gehörte zum Envoy-Adapter, der früher gelöscht wurde.

## Geänderte Dateien und Tests

39 Dateien sind gelöscht, 72 geändert und 7 hinzugefügt; drei der neuen Dateien
ersetzen gelöschte unter neuem Namen. Rund 25.000 Zeilen entfallen.

| Test | Ergebnis mit Connector `e35695dd` vorher | Jetzt |
| --- | --- | --- |
| HAProxy-Binding-Selbsttest | Nicht übersetzbar | Besteht |
| `test_haproxy_i10_host_callers` | Fehlgeschlagen: Companion-Funktionen fehlen | Besteht, mit Mutationsprüfungen für Weiterleitung, Zurückhalten und Abbruch |
| `test_native_lifecycle_observer` | Nicht übersetzbar | Besteht |
| `test_engine_response_limits` | Drei Programme nicht übersetzbar | Besteht |

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| `make quick-check` mit Connector `e35695dd` | 0 | Bestanden | lokal |
| Alle nativen Quellen wie im Sonar-Workflow übersetzen | 0 | 48 von 48 | lokal |
| HAProxy-Binding-Selbsttest mit libModSecurity 3.0.18 | 0 | Bestanden | lokal |
| `test_haproxy_i10_host_callers` mit Sanitizern und den Headern von HAProxy 3.2.28 | 0 | Bestanden | lokal |
| Die geänderten Testmodule | 0 | Bestanden, außer den unter Einschränkungen genannten | lokal |

## Sicherheitsauswirkung

Keine auf das Produkt. Der Sonar-Workflow behält seine Vertrauensgrenze: ein
geprüfter Commit der Action und ein geprüfter Connector-Stand.

## Dokumentation und Runtime-Evidenz

Dieser Record liegt auf Englisch und Deutsch vor. Die Dokumentation verweist
nicht mehr auf gelöschte Dateien. Die SPOP-Kapitel des HAProxy-Harness sind als
historisch gekennzeichnet. Runtime-Evidenz wird nicht beansprucht.

## Nicht ausgeführte Prüfungen

- Kein Live-Lauf mit einem Host. Der Connector-Pull-Request #615 nennt seine
  Live-Ergebnisse.

## Einschränkungen und Restrisiko

Diese On-Demand-Module schlugen schon vorher fehl und schlagen weiterhin fehl,
weil sie entfernte Produkte oder einen veralteten Stand beschreiben:

- `test_haproxy_h2_acceptance`, `test_haproxy_h2_bundle`,
  `test_haproxy_h2_p4_modes`
- `test_sonar_reliability_contract`, `test_nginx_exact_head_gate_contract`
- `test_sonar_analysis_contract`

`run_haproxy_smoke.sh` und einige Kapitel der Dokumentation beschreiben noch den
SPOP-Weg.

## Finaler Diff- und Review-Status

Diff, Whitespace und vorgemerkte Dateien wurden vor dem Commit geprüft.
