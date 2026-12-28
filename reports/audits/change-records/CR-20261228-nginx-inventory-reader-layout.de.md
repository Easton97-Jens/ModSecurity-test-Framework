# Change Record: lesbare private NGINX-Inventarausgabe

**Sprache:** [English](CR-20261228-nginx-inventory-reader-layout.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261228-nginx-inventory-reader-layout |
| Datum (UTC) | 2026-12-28 |
| Basisrevision | `e20fbfbdf32ffb02cd1ad16924d90786cef9d698` |

## Motivation und Problemstellung

Native PR #7 auf dc2c7f5 erhält sein explizites Quellprofil; die gehostete NGINX-Inventarzulassung scheitert jedoch vor den Host-Fällen. Die native Projektion liegt unter einem root-eigenen 0711-Vorfahren. Der unprivilegierte Runner kann diesen durchqueren, aber nicht wie vom Deskriptorleser benötigt zum Lesen öffnen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigenes Composite, bestehende Regression, exaktes Current-Source-Amendment, generierte Metadaten und Sprachpaare. Produktcode, native Gitlinks und MRTS liegen außerhalb dieser Änderung. Deskriptorleser und sämtliche Verzeichnismodi bleiben unverändert.

## Akzeptanzkriterien

Beide Inventarausgabe-Deklarationen verwenden die vorhandene runner-eigene Native-Fixture-Wurzel mit Modus 0700. Private Provisionierungstempwurzel, Quellprofil, exakte Revision, Selektor, Workeridentität und Host-Evidenzwurzeln erhalten. Kanonische 50 Ausführungen und 60 Fälle erhalten.

## Untersuchte Alternativen

Die Auflistbarkeit des root-eigenen Provisionierungsvorfahren würde dessen Datenschutzvertrag verändern. Eine Anpassung des Deskriptorlesers würde die gemeinsame Zulassungsschnittstelle erweitern. Das bereits angelegte private Native-Fixture bietet die benötigten lesbaren Vorfahren.

## Implementierungsentscheidung

Ausgabeumgebung und CLI-Argument auf NATIVE_FIXTURE_ROOT setzen und dessen bestehende Identität/Modus unmittelbar vor der Nutzung erneut prüfen. Unveränderlichen Migrationsanker erhalten und nur den exakt zugelassenen aktuellen Quellhash über die vorhandene geschlossene Amendment-Tabelle ersetzen.

## Geänderte Dateien und Tests

Elf Framework-Pfade: Composite, Current-Source-Amendment und bestehender Ankertest, bestehende Shell-Übergabe- und Exact-Head-Vertragsregressionen, zwei generierte Metadaten, Quellprofil-Anleitungspaar und dieses Record-Paar. Keine neue Default-Ausführung und kein neuer Default-Fall.

## Befehle und Ergebnisse

Die erweiterte Regression führt die tatsächliche YAML aus und scheitert vor der Korrektur für native-cpp, default und nicht gesetzte Auswahl; danach besteht sie. Sie prüft beide Ausgabedeklarationen, erhält den Provisionierungstemppfad und liest identische Bytes durch den unveränderten Deskriptorleser zurück. Ein separater lokaler Versuch mit unprivilegiertem Kindprozess weist die alte 0711-Abstammung mit EACCES zurück und liest identische Inventarbytes im vorhandenen privaten Fixture-Modell. Alle 36 fokussierten Methoden bestehen nach Aktualisierung der bestehenden Exact-Head-Ausgabeassertion. Offizielle Metadatenprüfungen und gepinnte Ruff-Lint-/Formatprüfungen bestehen. Ein unabhängiger Staging-Bytevergleich belegt genau eine vorhandene Quellbindung, dieselben 50 Ausführungen/60 Fälle und drei bestehende Archiv-Quellhashänderungen bei ansonsten identischen Inventar-/Archivdaten. Vollständiger nativer Kandidaten-Quick-Check endet mit 0. Eigenständiger Framework-Linter und Dokumentationsprüfungen enden mit 0. Der begrenzte Scan aller elf Kandidatendateien meldet keine Secrets; abschließende Record- und Staging-Prüfungen begleiten die Veröffentlichung.

## Sicherheitsauswirkung

Die Änderung korrigiert einen Aufrufpfad nach beabsichtigter geschlossener Ablehnung. Sie lockert weder Validierung noch Verzeichniszugriffe. Der bestehende Worker kann das private Provisionierungsblatt weiterhin nicht durchqueren; dessen Vorfahrenmodi bleiben erhalten. Keine neue Schwachstelle oder Produkt-Laufzeitkorrektur wird behauptet.

## Dokumentation und Runtime-Evidenz

Die Anleitungspaare erklären Inventar- und Provisionierungswurzeln. Regressionen belegen Aufruf- und Dateileserverhalten. Sie führen keine gehosteten NGINX-Host-Fälle aus und qualifizieren kein Produktionsverhalten.

## Nicht ausgeführte Prüfungen

Gehostete CI am aktuellen Head und neue offizielle native Pinübernahme benötigen Veröffentlichung und gesondert freigegebene Framework-Integration. Die lokale Steuerungsvalidierung ersetzt weder den echten gehosteten NGINX-Lauf noch die finale Produktabnahme.

## Einschränkungen und Restrisiko

Das native Update bleibt getrennt. Die sechs blockierten vollständigen lighttpd-Stabilitätsprofile sind nicht betroffen. Ein aktueller gehosteter Exact-Head-NGINX-Nachweis bleibt erforderlich.

## Finaler Diff- und Review-Status

Separater Framework-Branch ab e20fbfb vorbereitet. Gezielte Rot-/Grün-Regressionen, kanonische Metadaten, unabhängiger Staging-Auswahlbeweis, vollständiger nativer Kandidaten-Quick-Check, eigenständiger Framework-Linter, Dokumentation und begrenzte Secrets-Prüfung bestehen. Abschließende Record- und Staging-Prüfungen begleiten die Veröffentlichung. Dieser Patch führt weder Merge noch natives Pinupdate aus.
