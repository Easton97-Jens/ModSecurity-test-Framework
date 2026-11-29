# Change Record: 20261129-04-traefik-mrc1-common-api-harness

[English](20261129-04-traefik-mrc1-common-api-harness.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-04-traefik-mrc1-common-api-harness |
| Datum (UTC) | 2026-11-29 |
| Basis-Revision | `8ab5c458d85ed8747b23c9dff3c37b544a538d29` |

## Motivation und Problemstellung

Der externe Parent-Common-Autorisierungseinstieg initialisiert Runtime/Integration/Profil nun vor seinem Config-Check-Zweig und übergibt die zugelassene Runtime an `serve_authorization`. Der MRC1-Admission-C-Harness stellte noch den früheren Stub mit zwei Argumenten bereit und enthielt keinen Integration-Setter. Er scheiterte deshalb vor den Admission-Assertions beim Kompilieren.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur die wiederverwendbare Framework-MRC1-Admission-Fixture, ihre generierte Archivbindung und dieses Record-Paar ändern sich. Externer Parent-Eingang ist `c0b10f2c8a62a4f87fb7ca4e337648ca25bfe6b0` mit Parent-master `708fe91b9f2ae0a46ad7a21a8909432602a46025`. Parent-Produktquellen und Gitlink werden durch diese Framework-Änderung nicht verändert. MRTS bleibt lesend.

## Akzeptanzkriterien

Die extrahierten aktuellen Common-/Traefik-Funktionen müssen unter C17 mit `-Wall -Wextra -Werror` kompilieren. Off/Safe müssen zugelassen, Strict vor Listenern abgewiesen, die Strict-Fähigkeit der gemeinsamen Registry erhalten und Runtime-Cleanup ausgeführt werden. Ungültige Konfiguration muss die feste erwartete stderr-Ausgabe behalten. Der Service-Stub muss die zugelassene Runtime mit einmaligem Integrationssetup übernehmen.

## Untersuchte Alternativen

Die veraltete C-Signatur verhindert jede Runtime-Assertion. Kompilieren ohne Warnungen oder Entfernen des Common-Einstiegs würde die Abdeckung reduzieren. Die Fixture wird an die aktuelle API angepasst; Produktionsfunktionsextraktion und Admission-Assertions bleiben erhalten.

## Implementierungsentscheidung

Der Integration-Mode-Stub erhält Runtime-/Mode-Assertions und einen Setupzähler. `serve_authorization` übernimmt die bereits zugelassene Runtime, prüft genau ein Integrationssetup und gibt diese Runtime frei. Der Invalid-Config-Stub wird für den NULL-Diagnosepuffer des Produktionseinstiegs abgesichert. Alle ursprünglichen Listener-, Profil-, Registry-, Cleanup- und stderr-Prüfungen bleiben erhalten. Der Setupzähler erlaubt Strict-Abweisung in der Routenvorprüfung oder in der Common-Profilzulassung und verlangt für erfolgreiche Modi genau ein Setup.

## Geänderte Dateien und Tests

`connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py`; `reports/audits/change-records/20261129-04-traefik-mrc1-common-api-harness.md` und `reports/audits/change-records/20261129-04-traefik-mrc1-common-api-harness.de.md`. `connector_suite/reports/testing/test-selection-archive.generated.json` wurde durch `connector_suite/modsecurity_connector_ci/tools/update-test-archive.py` erneuert: Nur der Quellhash der geänderten Fixture wird aktualisiert. Inventarauswahl, Fallanzahl und Hostrunner bleiben gleich.

## Befehle und Ergebnisse

Die Befehle liefen über RTK mit dem bestehenden task-eigenen Framework-Interpreter, explizitem `PYTHONPATH`, `TEST_ROOT`, `CONNECTOR_ROOT`, Revisionen, `ON_DEMAND_TESTS=1` und privatem externem `TMPDIR`. Der Admissiontest bestand (12 Mode-/Serve-/Provenance-Kombinationen plus ungültige Konfiguration). Die 17 Common-Security-/Worker-Tests bestanden. Die unveränderte Basisfixture war beim C-Kompilieren gescheitert; zwei reine Entwicklungsannahmen zum Zähler wurden für die bestehenden alternativen Strict-Abweisungspfade vor dem endgültigen PASS korrigiert. Archivprüfung meldet Übereinstimmung mit Inventar und Quellendefinitionen; Inventarprüfung meldet `INVENTORY_BINDINGS_VERIFIED`. Der fokussierte Harness bestand erneut auf externem Parent `dfe1f1de8923e189725ba79929c29b16559bd9df`. Record-Struktur, nativer Framework-EN/DE-Checker (508 versionierte Paare), Links, Repository-Pfade und Diffprüfungen bestanden. Ein erster Aufruf des Parent-spezifischen EN/DE-Checkers auf dem Framework-Root erzeugte fremde Vertragskonflikte; maßgeblich sind die nativen Framework-Prüfungen.

```sh
python -B connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py
python -B -m unittest modsecurity_connector_tests.test_http_authorization_service_security_contract modsecurity_connector_tests.test_http_authorization_service_worker_contract -v
python -B connector_suite/modsecurity_connector_ci/tools/update-test-archive.py
python -B connector_suite/modsecurity_connector_ci/tools/update-test-archive.py --check
python -B connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --check
python -B ci/checks/documentation/check-change-records.py
python -B ci/checks/documentation/check-variable-documentation.py
python -B ci/checks/documentation/check-doc-links.py
git diff --check
```

## Sicherheitsauswirkung

Die Fixtureänderung stellt die Validierungsausführung wieder her und behält strenge Compilerwarnungen. Sie ändert keine Authentifizierung, Autorisierung, Protokollverarbeitung, Isolation oder Produktionsruntime. Invalid-Config-Text bleibt als exakte feste Diagnose geprüft; der NULL-Diagnosepfad schreibt im Stub nicht mehr durch einen fehlenden Puffer.

## Dokumentation und Runtime-Evidenz

Dieses Record-Paar dokumentiert den Fixture-/API-Kompatibilitätsfix. Er erzeugt ausschließlich kompilierte Admission-Evidenz; daraus folgt keine neue echte Host- oder kanonische Lifecycle-Qualifikation oder Capability-Promotion.

## Nicht ausgeführte Prüfungen

Kein lokaler Sonar-Befehl oder Hook lief, weil der Nutzer sie aussetzte. Framework-[PR #211](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/211) wurde veröffentlicht. Sein Head `f5e58fb` scheiterte im gehosteten Lint, weil das Spezialistenarchiv noch den früheren Fixturehash enthielt. Dieser generatorbasierte Folgefix benötigt neue gehostete Prüfungen und SonarCloud-Gates nach Veröffentlichung. Parent- oder MRTS-Lieferaktionen sind nicht enthalten.

## Einschränkungen und Restrisiko

Der Harness bindet die aktuelle externe Parent-API. Künftige API-Änderungen erfordern Fixturepflege. Stub-basierte Admissiontests ersetzen keine tatsächliche Listener- oder Connector-Hostvalidierung.

## Finaler Diff- und Review-Status

Testdiff und Record-Paar wurden in Framework-PR #211 veröffentlicht. Die fehlende generierte Archivbindung wurde lokal erneuert und geprüft; der aktuelle PR-Head benötigt neue gehostete Prüfungen und eine Framework-master-Integration bleibt separate ausstehende Arbeit. Parent-Gitlink-Status ist update_required über seine separat autorisierte Änderung.

Ein normaler Basismerge integriert Framework-master `8ab5c458d85ed8747b23c9dff3c37b544a538d29` (Apache-First-Byte-PR #207). Das Archiv wurde aus zusammengeführten Quellen regeneriert und bewahrt die vollständige Master-Struktur einschließlich der Apache-First-Byte-Testzeile; gegenüber Master unterscheidet sich nur der Traefik-Fixturehash. Nach Veröffentlichung bleiben gehostete Prüfungen des aktuellen Heads erforderlich.

Ein weiterer normaler Merge integriert Framework-master `9251476135fe2c25d8a15d69d180a6ed9776a864` (Connector-CLI- und Lighttpd-Fixture-PR #210). Native Archivregenerierung bewahrt dessen Inventarhash und neue Spezialistendefinitionen sowie den aktuellen Traefik-Fixturehash. Relevante Native-H2-/MRC1-/MSC2-Framework-Quellhashes der Receipts bleiben bytegleich; die Receipts behalten ihre ursprüngliche Framework-Revision. Fokussierte Admission-/Common-Prüfungen verwenden externen Parent `900ca9e5d14d92bfb3fb6b4d92d041597d576094`. Neue gehostete Prüfungen bleiben erforderlich.
