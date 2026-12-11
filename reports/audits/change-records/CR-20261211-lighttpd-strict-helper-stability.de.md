# Lighttpd-Strict-Fixture-Barriere stabilisieren

**Sprache:** [English](CR-20261211-lighttpd-strict-helper-stability.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-lighttpd-strict-helper-stability |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `2dd0f9498c9bcd31431f84bd4a6e7d180d317527` |
| Issue oder Pull Request | Lighttpd-H1-Abnahme; separater Framework-PR |

## Motivation und Problemstellung

Die Offline-Strict-Helper-Suite verlor gelegentlich den Response-Tail. Im fünften Lauf mit frischem Interpreter erhielt der Client nur den Prefix. Der Test gab dem Backend-Fixture zwei Sekunden für Bereitschaft, atomare Dateiveröffentlichungen, Bestätigung, Tail und Folgeanfrage. Seine Body-Assertion verdeckte den Fehler des Backend-Threads. Der frühere Erfolg in 20 Läufen reichte damit nicht mehr als Stabilitätsbeleg.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur `connector_suite/adapters/lighttpd/harness/test_patched_strict_probe.py` ändert sich. Der produktive Strict-Probe, der gepatchte Connector, Host-Runner, No-CRS-Guard und Ergebnis-Writer bleiben unverändert. Dieser Test prüft ein lokales Socket-Fixture und kann keinen gepatchten Host abnehmen.

## Akzeptanzkriterien

- Die No-Tail-Assertion läuft nach der Veröffentlichung des Pausezustands und vor der Client-Bestätigung.
- Der vorhandene produktive Bestätigungshelfer validiert die Pause und gibt den Tail frei.
- Exakte Prefix-, Tail-, Längen-, Folgeanfrage- und Backend-Receipt-Prüfungen bleiben wirksam.
- Der Fixture-Thread endet bei Erfolg oder Fehler innerhalb einer begrenzten Frist; sein Fehler ist sichtbar.
- Ein gezielter Test und 20 frische vollständige Helper-Suiten bestehen ohne Fehler oder Skip.

## Untersuchte Alternativen

Das Entfernen der No-Tail-Prüfung würde den Barrierevertrag schwächen. Nur einen Socket-Timeout zu erhöhen ließe die gemeinsame Zwei-Sekunden-Backendfrist und die Veröffentlichungsrace bestehen. Die gewählte reine Teständerung gibt dem gesamten Fixture ein begrenztes Zehn-Sekunden-Budget und prüft die Pause vor dem negativen Leseversuch.

## Implementierungsentscheidung

Der Test verwendet eine gemeinsame Zehn-Sekunden-Frist für Bereitschaft und beide Austausche, wartet auf `paused.json`, prüft den noch zurückgehaltenen Tail und ruft dann `acknowledge_prefix()` auf. Er verwendet die begrenzten Body-Reader des Probes, zeigt Backend-Fehler vor dem Vergleich eines unvollständigen Bodys und wartet im `finally` begrenzt auf den Fixture-Thread. Eine aktive Protokollausnahme bleibt primär; spätere Backend-Fehler werden als Hinweise angehängt. Host-Timeout und Produktverhalten bleiben unverändert.

## Geänderte Dateien und Tests

- `connector_suite/adapters/lighttpd/harness/test_patched_strict_probe.py`: begrenzter Handshake und Cleanup in einem vorhandenen Test.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: Spezialisten-Quelldigest ohne zusätzliche Testauswahl aktualisiert.
- Dieses englische/deutsche Record-Paar und die zugehörigen Indexlinks.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Belegpfad |
| --- | --- | --- | --- |
| Wiederholungsschleife mit Ziel von zwanzig frischen Läufen von `unittest -q adapters.lighttpd.harness.test_patched_strict_probe` mit altem Test | 1 | Nach Fehler in Lauf 5 beendet: Prefix gesehen, Tail fehlte; vier frühere Läufe bestanden | `lighttpd-h1-20261211/tests/strict-helper-master-b83/strict-20-runs.log` |
| Gezielter Barrieretest nach letzter Änderung | 0 | 1/1 bestanden | `lighttpd-h1-20261211/tests/strict-helper-fix-final/targeted.log` |
| Zwanzig frische vollständige Helper-Suiten nach letzter Änderung | 0 | 200/200 bestanden, null Fehler und Skips | `lighttpd-h1-20261211/tests/strict-helper-fix-final/suite-1.log` bis `suite-20.log` |
| `update-inventory-bindings.py --check` und `update-test-archive.py --check` nach Regeneration | 0 | Aktive Bindungen unverändert; Spezialistenarchiv stimmt mit geändertem Helper-Test überein | lokale Generatorprüfungen |

## Sicherheitsauswirkung

Es gab keinen produktiven Sicherheitsfix und keinen Validierungsbypass. Der Test beobachtet nun die Pausegrenze, bevor er den zurückgehaltenen Tail behauptet. Der frühere Fehler bleibt ein ausdrücklicher Diagnosebeleg und kein Host-Abnahmeergebnis.

## Dokumentation und Runtime-Evidenz

Dieses zweisprachige Record-Paar beschreibt ein Offline-Socket-Fixture. Weder ein gepatchtes Host-Runtime-Receipt noch eine Live-No-CRS-Provenienz wurde erhoben.

## Nicht ausgeführte Prüfungen

Der geschützte gepatchte Full-Lifecycle-Hostlauf kann hier ohne zulässigen privaten Namespace und unabhängige Live-No-CRS-Provenienz nicht starten. PR-CI und SonarCloud werden auf dem finalen PR-Head vor dem Merge geprüft.

## Einschränkungen und Restrisiko

Zwanzig grüne frische Läufe erhöhen die Zuversicht in den Helper, beweisen aber nicht, dass das Fixture bei extremer Speicher- oder Scheduler-Verzögerung nie auslaufen kann. Die Zehn-Sekunden-Frist bleibt endlich. Kanonische P1–P4- und Strict-Hostbelege fehlen weiterhin.

## Finaler Diff- und Review-Status

Der fokussierte Test-Diff, die Ausgabelogs, das Record-Paar, der Whitespace- und der Secrets-Befund werden vor dem Commit geprüft. Finale PR-Checks und Reviewstatus werden vor dem Merge verifiziert.
