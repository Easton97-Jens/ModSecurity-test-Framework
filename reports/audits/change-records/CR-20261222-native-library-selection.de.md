# Native Selbsttests lehnen ein unvollständiges Bibliotheksverzeichnis ab

**Sprache:** [English](CR-20261222-native-library-selection.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-native-library-selection |
| Datum (UTC) | 2026-12-22 |
| Basis-Revision | 534acc1e607c948067ba9bbdbeae6393bc1ac015 |

## Motivation und Problemstellung

Nannte `--modsecurity-lib` oder `MODSECURITY_LIB_DIR` ein vorhandenes Verzeichnis ohne
libModSecurity, wich der Linker auf die Systembibliothek aus. Der native Selbsttest
bestand dann, obwohl er eine andere als die ausgewählte Version geprüft hatte.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft nur die Bibliotheksauswahl des nativen Testrunners und macht die
Prüfung strenger. Produktcode, Berechtigungen und Vertrauensgrenzen ändern sich nicht.

## Akzeptanzkriterien

- Ein leeres oder unvollständiges Bibliotheksverzeichnis beendet den Lauf mit
  `NATIVE_TEST_REJECTED`.
- Ein vollständiges Verzeichnis ergibt denselben Linker-Aufruf wie bisher.
- Ziele ohne libModSecurity sind nicht betroffen.

## Untersuchte Alternativen

Die fertige Binärdatei mit `ldd` zu prüfen, würde die falsche Bibliothek ebenfalls
finden, aber erst nach dem Build und abhängig von der Umgebung des Loaders.

## Implementierungsentscheidung

`_modsecurity_library_root` verlangt `libmodsecurity.so` zusammen mit
`libmodsecurity.so.3` oder `libmodsecurity.a`. Der zweite Name ist nötig, weil der
Loader ihn zur Laufzeit sucht und sonst auf dieselbe Weise ausweichen würde. Ein Lauf
ohne ausdrückliches Verzeichnis nutzt weiterhin die Systembibliothek.

## Geänderte Dateien und Tests

- `connector_native_tests/run.py` und beide Sprachfassungen der zugehörigen README
- `tests/contract_api/test_native_library_selection.py`: leere, unvollständige, ins
  Leere zeigende, dynamische und statische Fälle sowie ein Ziel ohne die Bibliothek
- Generiert: Digest in `active-cases.json` und `test-selection-archive.generated.json`

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| `unittest discover -s tests/contract_api` | 0 | 35 Tests bestanden |
| Neue Testdatei ohne die Korrektur | 1 | Die Ablehnungsfälle schlagen fehl |
| Zwei native Ziele mit leerem Bibliotheksverzeichnis | 2 | Mit der neuen Meldung abgelehnt |
| Sieben native Selbsttests mit libModSecurity 3.0.19 | 0 | Alle bestanden |
| `sync-maintenance-test-views.py --check` | 0 | Inventar und Archiv stimmen überein |

## Sicherheitsauswirkung

Es wird keine Schwachstelle behoben. Die Änderung verhindert, dass ein Testergebnis der
falschen Bibliotheksversion zugeschrieben wird.

## Dokumentation und Runtime-Evidenz

Die README der nativen Tests beschreibt die Anforderung in beiden Sprachen. Es wurde
keine Host-Runtime gestartet und keine Runtime-Evidenz beansprucht.

## Nicht ausgeführte Prüfungen

Die Host-Kampagne hinter `ON_DEMAND_TESTS=1` lief nicht, weil sie eine eigene Freigabe
braucht. Der lokale Sonar-Secrets-Scan erreichte seinen Host nicht; der Diff wurde von
Hand auf Zugangsdaten geprüft.

## Einschränkungen und Restrisiko

`LD_LIBRARY_PATH` kann den Loader weiterhin auf eine andere Bibliothek lenken, weil es
Vorrang vor dem eingebetteten Laufzeitpfad hat.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
