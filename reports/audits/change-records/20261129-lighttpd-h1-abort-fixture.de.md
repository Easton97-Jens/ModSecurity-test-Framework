# Lighttpd H1 abort fixture

[English](20261129-lighttpd-h1-abort-fixture.md)

## Identität

| Change-ID | 20261129-lighttpd-h1-abort-fixture |

Framework-Delivery-Branch `codex/lighttpd-h1-framing-strict-20261129`, auf `ed2de63098effb27933506a043cc7c55b7620568` übertragen.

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

Reviewstand vor Veröffentlichung: Der Fixture-/Rezept-/Test-Kandidat ist lokal committet und auf den vertrauenswürdigen Framework-Master `ed2de63098effb27933506a043cc7c55b7620568` übertragen; die Integrationsfolgekorrektur ist lokal validiert. Veröffentlichung, aktuelle PR-Prüfungen und Merge sind durch diesen Record nicht belegt. Parent-Gitlink und MRTS sind unverändert.



Der aktuelle Delivery-Kandidat extrahiert zusätzlich `sidecar_recv_some_or_eof` und setzt in den CL-basierten I10-Sidecar-Fixtures `has_content_length=1`. Dadurch bleibt der getestete Ein-Byte-CL-Austausch vom neu unterstützten Close-delimited-Pfad getrennt; Produktdefinitionen werden weiterhin unverändert extrahiert.

Historische Prüfung vor dem Rebase: I10 11/11 bestanden in 36,087 Sekunden (`framework-i10.log`); die extrahierten Produktfunktionen bleiben C17 mit `-Wall -Wextra -Werror` kompiliert.

Der extrahierte Reader unterstützt außerdem den additiven Produkt-Helper `sidecar_receive_response_chunk`: Er wird nur bei vorhandener exakter Definition vor dem Reader aufgenommen. Der fest gepinnte Hosted-Eingang ohne diesen Helper bleibt unverändert extrahiert; Aufruf oder Prototyp ohne Definition wird abgelehnt. Der fokussierte Regressionstest prüft den unveränderlichen Parent `ad4b6b62073a647a1d9497525224836b8f06affa` und den ausgewählten refaktorierten Produktstand.

Letzte I10-Prüfung: 13/13 bestanden in 56,114 Sekunden. Der ausgewählte Produktstand wird immer geprüft; nur der getrennte Vergleich mit dem historischen Hosted-Eingang darf bei fehlendem Git-Objekt in einem flachen Checkout als Skip erscheinen. Beide Quellstände waren lokal vorhanden und wurden geprüft.
