# Lighttpd H1 abort fixture

[English](20261129-lighttpd-h1-abort-fixture.md)

## Identität

| Change-ID | 20261129-lighttpd-h1-abort-fixture |

Framework; lokaler uncommitteter Kandidat auf Basis 3ee3ac86.

## Motivation und Problemstellung

Der extrahierten nativen Lighttpd-C17-Fixture fehlte die H1-Abbruchnaht; sie erwartete bei Strict weiterhin eine Weitergabe.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Fixture, native Extraktionsregel und Regressionstests. Externe Abhängigkeit: neuer Parent-Lighttpd-Abbruchhelper. Parent-Gitlink unverändert; MRTS read-only.

## Akzeptanzkriterien

Produktive Definitionen kompilieren und Strict-Erfolg, nativen Reject und Abort-/Ack-Fehler ohne zweite Statusauswahl prüfen.

## Untersuchte Alternativen

Die alte Unsupported-Erwartung würde das neue Hostverhalten verdecken; Compilerwarnungen wurden nicht abgeschwächt.

## Implementierungsentscheidung

Gemeinsamen Abbruchhelper extrahieren; Hostnaht injizieren und Aufruf sowie Rückgabebehandlung prüfen. Die Fehler 11 und 15 erreichen nach erfolgreicher nativer Finalisierung die Ack-/Abort-Naht nach der Entscheidung; ein früher nativer Fehler darf diese Injektionen nicht verbrauchen.

## Geänderte Dateien und Tests

lighttpd_i10_native.c, test_lighttpd_i10_adapter_errors.py, native-cfamily-recipes.py.

## Befehle und Ergebnisse

Fokussierter `python -P -m unittest -v modsecurity_connector_tests.test_lighttpd_i10_adapter_errors`: alle 11 Tests gegen den geänderten Parent-Kandidaten in 48,461 Sekunden bestanden, einschließlich Abort-/Ack-Fehlerinjektion, nativem Reject, Wiedereintritt und Mutationsassertionen. Evidenz: externes Taskroot `i10-full-final.log`.

`make check-bilingual-docs check-doc-links check-change-records PYTHON=<Framework-Umgebung>/bin/python PYTHON_ENV_AUTO=0`: bestanden. `git diff --check`: bestanden.

## Sicherheitsauswirkung

Fehler bleiben terminal; nativer Reject darf nicht zur Safe-Regelherabstufung werden. Die Fixture beweist Callbackverhalten, keinen echten Socketabort.

## Dokumentation und Runtime-Evidenz

Dieses Berichtspaar dokumentiert die Testintegration. Connector-eigene Runtime-Evidenz bleibt extern.

## Nicht ausgeführte Prüfungen

Kanonischer Strict-Hostlauf und vollständige Framework-CI wurden für diese Fixture nicht ausgeführt. Sonar gemäß aktueller ausdrücklicher Nutzeranweisung ausgelassen.

## Einschränkungen und Restrisiko

Kanonische Strict-Runner-Erweiterung ist separat zugeordnet. Fixture-PASS promoviert keine Connectorfähigkeit.

## Finaler Diff- und Review-Status

Finalen Fixture-/Rezept-/Test-Diff geprüft; nur lokale Änderungen, ohne Commit, Push, PR oder Merge. Parent-Gitlink unverändert; MRTS unverändert.



Der aktuelle Delivery-Kandidat extrahiert zusätzlich `sidecar_recv_some_or_eof` und setzt in den CL-basierten I10-Sidecar-Fixtures `has_content_length=1`. Dadurch bleibt der getestete Ein-Byte-CL-Austausch vom neu unterstützten Close-delimited-Pfad getrennt; Produktdefinitionen werden weiterhin unverändert extrahiert.

Aktuelle Prüfung auf der neuen Basis: I10 11/11 bestanden in 36,087 Sekunden (`framework-i10.log`); die extrahierten Produktfunktionen bleiben C17 mit `-Wall -Wextra -Werror` kompiliert.
