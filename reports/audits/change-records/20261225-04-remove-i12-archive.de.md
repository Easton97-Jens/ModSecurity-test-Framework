# Change Record

**Sprache:** [English](20261225-04-remove-i12-archive.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-04-remove-i12-archive |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `0cfd1963e859ff87f77a71a4abb4535464927abe` |
| Issue oder Pull Request | Der Pull Request, der diesen Record enthält |

## Motivation und Problemstellung

Das I12-Archiv enthält Quellen, Runner und Ergebnisse einer Aufzeichnung vom
Oktober 2026. Es betrifft Apache, NGINX, HAProxy und lighttpd von damals und
auch Produkte, die es nicht mehr gibt: den SPOP-Agenten für HAProxy, den
Response-Companion und den Zusatzdienst für lighttpd. Die Eigentümerseite hat
das Entfernen am 2026-12-25 für jede Datei freigegeben, die nichts braucht.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Verzeichnisse `lifecycle/i12` und `lifecycle/apache-i12`, die I12-Runner
der HAProxy-Testumgebung, drei Report-Generatoren und die zugehörigen Tests.
Kein Produktcode und kein Runner der aktuellen Nachweisziele ändert sich.

## Akzeptanzkriterien

- Kein Build, kein Test, kein Workflow und keine Lizenz braucht eine entfernte
  Datei.
- Jede I12-Datei, die noch verwendet wird, bleibt.
- `quick-check`, die Dokumentationsprüfungen und die angepassten Tests
  bestehen.

## Untersuchte Alternativen

Das ganze Archiv zu behalten schied aus: Kein Build, kein Test und kein
Workflow kann die Aufzeichnungen mit dem aktuellen Connector verwenden. Alle
I12-Dateien zu entfernen schied auch aus, weil fünf davon noch in Gebrauch
sind.

## Implementierungsentscheidung

### Warum nichts die Dateien braucht

- Jede Aufzeichnung ist an die Prüfsummen der Quelldateien gebunden, die sie
  instrumentiert. Die sieben Profile nennen 40 solche Dateien. Beim aktuellen
  Connector weichen 36 ab, drei gibt es nicht mehr und eine stimmt. Kein
  Profil passt vollständig, deshalb lässt sich keines mehr anwenden.
- Die entfernten Tests prüfen die Aufzeichnungsprogramme, deren Overlays und
  die festgehaltenen Ergebnisse, nicht die aktuellen Connectoren.
- Die übrigen Aufrufer sind in dieser Änderung angepasst, siehe unten.
- Keine Lizenz verlangt, sie zu behalten. Drei Datendateien enthielten alte
  Kopien von Quellen des NGINX-Connectors; die aktuellen Quellen und ihre
  Lizenz liegen im Connector-Repository.
- Der Branch `master_archiv_20261224` bewahrt sie auf.

### Dateien, die bleiben

| Datei | Grund |
| --- | --- |
| `lib/i12_path_safety.py`, `config/testing/i12/apache-native-oracle-overrides.json`, `test_i12_path_safety.py` | `run_apache_smoke.sh` verwendet sie über `apache_oracle_overrides.py` |
| `test_apache_i12_mapper.py`, `apache_i12_mapper_probe.c` | Sie übersetzen den aktuellen Request-Mapper von Apache |

### Angepasste Aufrufer

- `test_tls_protocol_floor.py` prüfte zwei TLS-Clients des Archivs. Der Test
  prüft jetzt den TLS-Client des HAProxy-HTX-Smoke-Tests mit denselben Fällen:
  TLS 1.0 und 1.1 abgelehnt, TLS 1.2 und 1.3 angenommen, falscher Hostname und
  unbekanntes Zertifikat abgelehnt.
- `ci-findings-regressions.yml` führt den Prozesstest des entfernten
  Companion-Clients nicht mehr aus.
- `test_native_sonar_null_guards.py` behält die sechs lighttpd-Fälle. Die zwei
  entfernten Fälle prüften eine Fehlerbibliothek des Archivs.
- `check-repository-path-references.py` verliert die Ausnahme für zwei
  archivierte Datendateien. Die Prüfung hat jetzt weniger Ausnahmen.
- `test_native_assert_ndebug_contract.py` überspringt keine Dateien mit `i12`
  im Namen mehr.
- `test_sonar_path_boundaries.py` ist entfernt. Die Datei ließ sich seit dem
  Entfernen der Traefik-Clients nicht mehr importieren, und ihr letzter
  anderer Prüfgegenstand war ein Programm des Archivs.
- Die Einträge in `.gitleaks.toml` bleiben, weil der Vollscan die Historie
  liest.

## Geänderte Dateien und Tests

- Entfernt: 279 Dateien mit rund 128.000 Zeilen, darunter 65 Testmodule mit
  1003 Testmethoden
- Angepasst: die oben genannten Aufrufer, `ci-findings-regressions.yml`,
  `native-cfamily-recipes.py`, `run-on-demand-triage.py`,
  `active_test_inventory.py` und zwei Dokumente
- Aufgefrischt: `active-cases.json`, `source-map.json`, `test-map.tsv` und das
  generierte Testarchiv. Die Standardauswahl hat 60 statt 63 Fälle: Die zwei
  Fälle der Fehlerbibliothek und ein Fall eines archivierten Verzeichnisses
  entfallen.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder genehmigter Evidence-Pfad |
| --- | --- | --- | --- |
| Die angepassten und die behaltenen Testmodule | 0 | 76 bestanden | lokal |
| `make quick-check` mit Connector-`master` `c3fce4f2` | 0 | Bestanden | lokal |
| Prüfungen für Change Record, Links, Pfade und Variablen | 0 | Bestanden | lokal |

## Sicherheitsauswirkung

Keine auf das Produkt. Die TLS-Prüfungen behalten ihre Fälle mit einem Client,
der noch verwendet wird, und eine Ausnahme der Pfadprüfung ist weg.

## Dokumentation und Runtime-Evidenz

Dieser Record liegt auf Englisch und Deutsch vor. Die entfernten Ergebnisse
beschreiben Revisionen vom Oktober 2026 und belegen nichts über die aktuellen
Connectoren.

## Nicht ausgeführte Prüfungen

- Kein Live-Lauf auf einem Host. Kein Produkt und kein aktueller Runner ändert
  sich.

## Einschränkungen und Restrisiko

- Reports im Connector-Repository, die I12-Dateien nennen, sind Historie. Sie
  zeigen auf Dateien, die nur noch der Archivbranch enthält.

## Finaler Diff- und Review-Status

Diff, Leerraum und vorgemerkte Dateien wurden vor dem Commit geprüft.
