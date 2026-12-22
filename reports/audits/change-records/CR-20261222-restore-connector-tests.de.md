# Aktive Tests für alle Connectoren wiederhergestellt

**Sprache:** [English](CR-20261222-restore-connector-tests.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-restore-connector-tests |
| Datum (UTC) | 2026-12-22 |
| Basis-Revision | 8564b6e23dfbdbd52e884ad2061a2a77e48d946d |

## Motivation und Problemstellung

`master2` versorgt den Connector-Branch `ModSecurity-conectoren`, der alle
Connectoren behält. PR #306 begrenzte die aktiven Tests auf vier native
Integrationen und entfernte 21 von 77 aktiven Ausführungen, darunter alle für
Envoy und Traefik. Die Connector-Jobs dieser Integrationen brechen seitdem mit
`ACTIVE_INVENTORY_REJECTED` ab, und die Prüfung der Konfigurationsreferenz
erwartet, dass die Dokumentation der entfernten Integrationen verschwindet.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft das aktive Inventar, das generierte Archiv, die nativen
Selbsttests, die Connector-Prüfungen, die Runtime-Runner und sieben
Integrations-Actions mit ihren geprüften Digests. Sie kehrt zu Action-Quellen und
Digests zurück, die vor PR #306 geprüft waren. Keine Berechtigung und keine
Vertrauensgrenze wird gelockert.

## Akzeptanzkriterien

- Das aktive Inventar enthält dieselben 77 Ausführungen wie `42f34b33`.
- Die Versionsaktualisierung aus PR #308 bleibt vollständig erhalten.
- Die Connector-Prüfungen akzeptieren den Connector-Stand, ohne Dokumentation zu
  löschen.
- Die Testsuiten melden keinen Fehler, den die Basis-Revision nicht meldet.

## Untersuchte Alternativen

Den Connector-Branch auf `42f34b33` festzulegen, würde die Tests ebenfalls
zurückbringen, aber die Versionsaktualisierung verlieren. Den Connector-Stand auf
vier Integrationen anzupassen, wurde verworfen, weil dieser Branch alle Connectoren
behält.

## Implementierungsentscheidung

`git revert` von `412e200b`. Zwei Dateien standen im Konflikt mit PR #308:

- `active-cases.json` kehrt zum Inventar von `42f34b33` zurück. Neu sind nur die
  Digests von `ci/lib/common.sh`, `connector_native_tests/run.py` und
  `test_compiler_guides.py`.
- `test-selection-archive.generated.json` wurde mit
  `ci/tools/sync-maintenance-test-views.py` neu erzeugt.

Zwei Teile aus PR #306 bleiben:

- Der native Linker übergibt den Pfad der Laufzeitbibliothek als getrennte
  Argumente. Diese Korrektur ist vom Testumfang unabhängig und gilt jetzt für alle
  wiederhergestellten Ziele.
- Der Change Record von PR #306 bleibt als Historie erhalten. Dieser Record ersetzt
  dessen Umfangsentscheidung auf `master2`.

Eine Korrektur gehört zu PR #308: `test_compiler_guides.py` erwartete ModSecurity
3.0.18, obwohl der kanonische Pin 3.0.19 ist. Ein Connector-Branch mit dieser Revision
hat Anleitungen mit 3.0.19, deshalb schlug seine Prüfung der Versionsübergabe fehl.

SonarQube Cloud meldete ein wiederholtes Literal in der wiederhergestellten Prüfung der
Beispielmatrix. Es ist jetzt eine Konstante; die Prüfung selbst ist unverändert.

## Geänderte Dateien und Tests

- Wiederhergestellt: `connector_native_tests/`, `connector_suite/connector.mk`,
  Connector- und Dokumentationsprüfungen, Runner des Runtime-Lebenszyklus,
  CFamily-Rezepte, sieben Integrations-Actions und
  `ci/checks/security/connector_action_pins.py`
- Generiert: `test-selection-archive.generated.json`
- Wiederhergestellte Ausführungen: Envoy, Traefik, lighttpd ohne Patch, die
  Companion-Beobachtung für HAProxy sowie die Runtime-Fälle ohne und mit CRS für
  Envoy und Traefik

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| `sync-maintenance-test-views.py --check` | 0 | Inventar und Archiv stimmen überein |
| `make` für 14 Prüfungen von Dokumentation, Pins, Locks und Workflows | 0 | Alle bestanden |
| `unittest discover` für `makefile_contract`, `contract_api`, `ci_security` | 0 | 492 Tests bestanden |
| `unittest discover` für `no_crs` | 1 | 710 Tests, 19 fehlgeschlagene Fälle; die Basis-Revision meldet dieselben 19 |
| `unittest discover` für `security_regression` | 1 | 593 Tests, 33 fehlgeschlagene Fälle; die Basis-Revision meldet dieselben 33 und einen weiteren |
| `run-active-tests.py --check`; Gruppen für Envoy, Traefik und lighttpd; vier Go-Module | 0 | Alle bestanden mit libModSecurity 3.0.19 |
| Sieben native Selbsttests | 0 | Alle bestanden mit den geänderten Linker-Argumenten und libModSecurity 3.0.19 |
| 44 Connector-Prüfskripte | gemischt | 37 bestanden, 4 fehlgeschlagen, 3 blockiert, wie mit `42f34b33`; beide durch PR #306 entstandenen Fehler sind weg |
| Lokale Connector-Kopie mit Pin auf diese Änderung: Versionsübergabe, Konfigurationsreferenz, Python-Versionsvertrag, Sonar-Umfang, Capabilities | 0 | Alle bestanden; mit `8564b6e2` schlägt jede davon fehl |

## Sicherheitsauswirkung

Die wiederhergestellten Tests decken für Traefik erneut fremde Gegenstellen,
ungültige Frames und Abbrüche ab, für Envoy abgelehnte Wiederholungen. Produktcode
ändert sich nicht.

## Dokumentation und Runtime-Evidenz

Die Anleitung der nativen Tests beschreibt alle wiederhergestellten Ziele in beiden
Sprachen. Es wurde keine Host-Runtime gestartet und keine Runtime-Evidenz
beansprucht.

## Nicht ausgeführte Prüfungen

Die Host-Kampagne hinter `ON_DEMAND_TESTS=1` lief nicht, weil sie eine eigene
Freigabe braucht. Die aktive Gruppe `workflow-fixtures` braucht ein
prüfsummengebundenes `zizmor`, das lokal fehlt; die Basis-Revision stoppt an derselben
Stelle. Der lokale Sonar-Secrets-Scan erreichte seinen Host nicht; der
Diff wurde von Hand auf Zugangsdaten geprüft.

## Einschränkungen und Restrisiko

- Der Framework-`master` behält den Umfang von vier Connectoren und hat die Envoy- und
  Traefik-Pfade inzwischen entfernt. Ein späterer Merge von `master` nach `master2`
  würde sie erneut entfernen.
- Der Connector-Branch nutzt diese Tests erst, wenn sein Framework-Pin auf diese
  Revision wechselt.

## Finaler Diff- und Review-Status

Der Stand wurde mit `42f34b33` verglichen: Abgesehen von PR #308 unterscheiden sich
nur die Linker-Korrektur, die ModSecurity-Version in `test_compiler_guides.py`, eine
Konstante in der Prüfung der Beispielmatrix, die Digests, das Archiv und die Change Records. Die Änderung
wird als Draft-Pull-Request geliefert.
