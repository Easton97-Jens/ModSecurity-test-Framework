# Change Record

**Sprache:** [English](20261230-04-readonly-product-sources.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261230-04-readonly-product-sources |
| UTC-Datum | 2026-12-30 |
| Framework-Basisrevision | `421221daff5987e164bb1a748e7fd9ff01e68c10` |
| Issue oder Pull Request | Funktionale Folgekorrektur zu Updater-Lauf `52703584694`; die Auslieferung übernimmt der Integrator. |

## Motivation und Problemstellung

Der Updater erreichte die isolierte Produktquellzulassung, konnte den geliehenen
Git-Checkout unter der Validator-UID jedoch nicht lesen. Bereinigte
Git-Umgebungen entfernten die geerbte Repository-Ausnahme; der Dateileser
setzte außerdem Root oder die aktuelle UID als Owner voraus. Der ausgewählte
Kernel-Readonly-Checkout benötigt explizite Kompatibilität bei unveränderter
Quellidentität und unverändertem Verhalten beschreibbarer Checkouts.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework verantwortet `modsecurity_test_framework/connector_integration.py`,
`modsecurity_test_framework/product_contracts.py` und
`tests/connector_adapter/test_readonly_product_sources.py`.
Parent-Quellen, Gitlinks, Pins und MRTS liegen außerhalb dieser Framework-Änderung.

## Akzeptanzkriterien

Die zwei positiven Borrowed-Readonly-Fälle müssen bestehen; beschreibbare
fremde Checkouts und ein abweichender Dateiowner bleiben abgewiesen.
Bestehende Dateimodus-, Single-Link-, No-Follow-, Größen-, Vorher-/Nachher-
Identitäts- und vollständige Snapshot-Prüfungen bleiben erhalten.
Standardfälle und Selektoren bleiben unverändert; die vier neuen Tests sind
explizite Spezialisten.

## Untersuchte Alternativen

Wiederhergestellte geerbte globale Git-Einstellungen würden den separat
bereinigten nativen Tree-Pfad nicht abdecken. Beliebige fremde Owner würden
den ausgewählten Checkout falsch beschreiben. Die Implementierung verwendet
stattdessen den bestehenden exakten Root- und Kernel-Readonly-Kontext.

## Implementierungsentscheidung

Ein geliehener Checkout benötigt das tatsächliche Dateisystemflag `ST_RDONLY`.
Sein exakter Root erhält eine kommandolokale `safe.directory`-Option sowohl
für reguläre Git-Aufrufe als auch native Tree-Authentifizierung.
Same-Owner-Verhalten sowie native Objekt-/Byteidentitätsprüfungen bleiben
unverändert.

Der Dateileser akzeptiert zusätzlich eine fremde UID nur dann, wenn die Datei
auf einem Kernel-Readonly-Dateisystem liegt und ihre UID der des ausgewählten
Readonly-Checkout-Owners entspricht. Bestehende Root-/aktuelle-UID-Ausnahmen,
Modusprüfungen und Quellsnapshots bleiben erhalten.

Die Eigentümerabfrage verwendet den bereits zugelassenen Verzeichnisdeskriptor.
Git- und Quellleser validieren und öffnen ihre ausgewählten Wurzeln vor dieser
Abfrage; die Hilfsfunktion wählt oder öffnet keinen zusätzlichen Pfad.

Die Fixture folgt der bestehenden `ON_DEMAND_TESTS`/`load_tests`-Auswahlkonvention.
Explizite Ausführung erfordert Root in einem privaten Mountnamespace;
fehlende Voraussetzungen lösen `PermissionError` mit `BLOCKED` aus. Eine
nicht ausgewählte Suite oder ein blockierter Kontext ist kein
Ausführungsnachweis. Der SHA-256 der aktuellen Fixture lautet
`6d886ecf5a2094f5d83c6433ade40dd580956d0810f103d5fe488a8f592baf59`.

## Geänderte Dateien und Tests

Die drei obigen Framework-Quell-/Testdateien und dieses Companion-Record-Paar
bilden die funktionale Änderung. Die vier Regressionen prüfen native
Git-/Tree-Identität, Readonly-Dateibesitz und die zwei erhaltenen
Ablehnungsbedingungen. Cleanup hängt die Fixture vor dem Entfernen ihres
Temporärverzeichnisses aus.

Die offiziellen Quellbinding-Autoren aktualisieren den Legacy-Integrationsdigest,
die zwei Rust-Framework-Quelldigests und den abgeleiteten Legacy-Inventardigest.
Der Archivautor ergänzt vier Definitionen und eine Quelle:
9.842 Definitionen / 743 Quellen; alle bisherigen Einträge bleiben erhalten.
Standardfälle, Selektoren, Quellindizes und Produktquellpfade bleiben unverändert.

## Befehle und Ergebnisse

Die Evidenz gehört zur aktuellen Aufgabe
`finish-nine-profiles-20261230`.

| Befehl oder Verfahren | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Regression im privaten Kernel-Mountnamespace, RED | 1 | Zwei positive Fehler; beide Negativfälle PASS. | Root-Regressionsbeleg |
| Dieselbe Vier-Fall-Namespace-Regression, GREEN | 0 | Alle vier PASS mit tatsächlichen Readonly-Mounts. | Root-Regressionsbeleg |
| Bestehende fokussierte Unit-Auswahl | 0 | 22 vorhandene Tests PASS. | Root-Unit-Beleg |
| Vollständige Integrations-/Zulassungsmodulauswahl | 1 | 54 PASS; Test zum aufgezeichneten Paar bricht vor Ausführung wegen fehlender CONNECTOR_REVISION ab. | Aktuelle Testausgabe |
| Ruff über die drei geänderten Quell-/Testdateien | 0 | Drei Dateien PASS. | Root-Lint-Beleg |
| Finale deskriptorgebundene Mount- und Kontextguards | 0 | 20 PASS: vier Kernel-Mount-Regressionen und 16 vorhandene Guards. | Aktuelle Aufgabenausführung |
| Kanonische Rust-Binding- und Archivprüfungen | 0 | Beide stimmen mit ihren aktuellen Quelleingaben überein. | Aktuelle Autorenprüfungen |
| make check-documentation | 0 | Alle fünf Dokumentationskomponenten PASS. | Aktuelle Dokumentationsprüfung |

## Sicherheitsauswirkung

Dies ist funktionale Kompatibilitätsarbeit für geliehene Readonly-Quellen.
Bestehende Owner-, Modus-, native Identitäts- und Snapshot-Prüfungen bleiben
wirksam. Connector-Sicherheitsbewertung oder weitergehende Remediation
werden nicht behauptet.

## Dokumentation und Runtime-Evidenz

Dieses englisch-deutsche Record-Paar beschreibt dieselbe Änderung und
Einschränkungen. Kernel-Mount-/Datei-/Git-Beobachtungen sind Evidenz der
Quellzulassung; Connector-Host-, Native-Transaktions-, Protokoll- oder
Lifecycle-Abnahme wurde nicht erfasst.

## Nicht ausgeführte Prüfungen

Gehostete CI und Updater-Wiederholung bleiben bei diesem Snapshot `NOT_RUN`.
Der Test zum aufgezeichneten Paar hat aus dem unkonfigurierten Aufruf oben kein
Verhaltensergebnis. Connector-Hostabnahme, Coverage-Prozentsatz oder Abschluss
der Gesamtmigration werden nicht behauptet.

## Einschränkungen und Restrisiko

Der erste gehostete Lintlauf erkannte das zusätzliche Legacy-Integrationsbinding;
dessen offizieller Autor und das abgeleitete Rust-Binding wurden danach
aktualisiert. Die fokussierten Ergebnisse decken den ausgewählten Borrowed-Readonly-Pfad ab.
Eine Wiederholung des gehosteten Updaters muss die vollständige Integration
noch bestätigen. Fehlende Voraussetzungen bleiben `BLOCKED`; eine deaktivierte
Spezialistenauswahl ist kein PASS.

## Finaler Diff- und Review-Status

Ein begrenztes statisches Review prüfte die zwei Git-Pfade, Datei-/Snapshot-Erhalt,
direkte Aufrufer und Unittest-Cleanup. Die frühere Frage zur Discovery ist durch
das aktuelle Spezialistengate adressiert. Der Quell- und generierte Feldvergleich
erhält alle bestehenden Auswahlverträge. Ein gehostetes CI- oder Merge-Ergebnis
wird hier nicht behauptet.
