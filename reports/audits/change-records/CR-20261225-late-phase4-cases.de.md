# Späte Phase-4-Fälle, die über den Antwort-Rückhalt hinausgehen

**Sprache:** [English](CR-20261225-late-phase4-cases.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261225-late-phase4-cases |
| Datum (UTC) | 2026-12-25 |
| Basis-Revision | 1108696afd4303826873952ae8d9538e48dd834b |

## Motivation und Problemstellung

Die nächsten Connectoren halten bis zu 64 KiB einer Antwort zurück, bis Phase 4
entschieden hat. Eine kurze Antwort wird dann durch den Status der Regel ersetzt. Sechs
Fälle für NGINX und Apache prüfen die umgekehrte Lage: Die Regel greift erst nach dem
Beginn der Antwort. Sie wird dann nur protokolliert, oder die Verbindung wird abgebrochen.
Ihre Antworten hatten höchstens 27 Bytes. Die Entscheidung kam also nicht mehr zu spät,
und der gehostete NGINX-Job meldete 403 statt 200.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft den Case-Runner, sechs Testfälle, einen Test, die Falldokumentation
und das generierte Testinventar. Produktcode, Berechtigungen und Vertrauensgrenzen ändern
sich nicht.

## Akzeptanzkriterien

- Die sechs Fälle senden mehr als 64 KiB vor der Markierung, auf die die Regel anspricht.
- Sie liefern mit dem aktuellen Connector und mit dem Stand mit Rückhalt dasselbe Ergebnis.
- Fälle ohne Füllbytes senden genau denselben Body wie bisher.

## Untersuchte Alternativen

Es wäre kürzer gewesen, in diesen Fällen 200 oder 403 zu akzeptieren. Dann würde aber kein
Fall mehr die späte Entscheidung prüfen. Füllbytes direkt in den YAML-Dateien wurden
verworfen, weil sie die Markierung verdecken und die Dateien schwer prüfbar machen.

## Implementierungsentscheidung

- `response.padding_bytes` setzt Füllbytes vor `response.body`. Der Runner akzeptiert ganze
  Zahlen von 0 bis 262144 und lehnt alles andere ab.
- Die sechs Fälle verwenden 67584 Bytes, also 2 KiB mehr als den Rückhalt.
- `test_late_phase4_case_contract` prüft die Länge, die Lage der Markierung, das
  unveränderte Standardverhalten und die Grenzen.

## Geänderte Dateien und Tests

- `tests/runners/runner_core.py`
- `tests/cases/connector-specific/apache/`: zwei Fälle
- `tests/cases/connector-specific/nginx/`: vier Fälle
- `tests/security_regression/test_late_phase4_case_contract.py`
- `docs/catalog-and-cases.de.md` und die englische Fassung
- Generiert: `active-cases.json` und `test-selection-archive.generated.json`

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| Gehosteter NGINX-Phase-4-Job, `modsecurity_use_error_log` an und aus, mit dem aktuellen Connector | 0 | Besteht, Status 200 und eine protokollierte späte Entscheidung |
| Dasselbe mit dem Connector-Stand mit Rückhalt | 0 | Besteht mit demselben Ergebnis. Ohne Füllbytes scheiterte dieser Fall in der CI der Connector-Änderung mit 403 |
| `test_late_phase4_case_contract` (3 Tests) | 0 | Besteht |
| Neun verwandte Runner- und Fallmodule | gemischt | Dasselbe Ergebnis wie auf der Basisrevision: Sieben bestehen; `test_nginx_functional_materialization_layout` und `test_nginx_phase4_runner_wiring` scheitern in denselben je zwei Fällen |
| Prüfung des aktiven Inventars und die Gruppen `apache`, `nginx`, `common`, auf beiden Connector-Ständen | 0 | Besteht |
| Suiten `ci_security` (459 Tests), `contract_api` (35), `makefile_contract` (3) | 0 | Bestehen |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Die späte Entscheidung bleibt geprüft. Der zulässige Bereich begrenzt, wie viele Füllbytes
eine Falldatei anfordern kann.

## Dokumentation und Runtime-Evidenz

Die Falldokumentation beschreibt das neue Feld. Die NGINX-Läufe verwendeten einen lokalen
Build der gepinnten NGINX-Version auf 127.0.0.1. Sie prüfen die Änderung und werden nicht
als Runtime-Evidenz veröffentlicht.

## Nicht ausgeführte Prüfungen

Die beiden Apache-Fälle und die NGINX-Fälle außerhalb des gehosteten Jobs laufen auf Abruf
und wurden nicht gestartet. `gitleaks` hat den Commit anstelle des lokalen
Sonar-Secrets-Scans geprüft. `build-migration-map.py` braucht eine historische
Connector-Revision, die nicht mehr verfügbar ist, wie bei früheren Änderungen.

## Einschränkungen und Restrisiko

Die Fälle gehen von einem Rückhalt von 64 KiB aus. Ein Connector mit einer größeren Grenze
bräuchte mehr Füllbytes.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
