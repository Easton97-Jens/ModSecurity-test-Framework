# Änderungsnachweis: Abhängigkeiten der lighttpd-NULL-Fixture

**Sprache:** Deutsch | [English](CR-20261229-lighttpd-null-fixture.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | CR-20261229-lighttpd-null-fixture |
| Datum (UTC) | 2026-12-29 |
| Basisrevision | `5933c4b809adeb919d3565743a658fc1aa4c4a53` |

## Motivation und Problemstellung

Native-PR #10 auf4ec35b6 kann seine bisherige lighttpd-NULL-Probe nicht kompilieren:
Der extrahierte Antwortabschluss verwendet inzwischen Held-Response-Helper,
die in der kontrollierten Fixture fehlen. Das Produktmodul baut bereits.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur Framework-eigene hostfreie Fixture und generierte Testmetadaten. Parent-
Produktquellen, Hostkonfiguration, Pins und MRTS bleiben unverändert.

## Akzeptanzkriterien

Alle sechs bisherigen NULL-/Normalfälle, striktes C17 mit Warnungen als Fehler
und aktive Assertions behalten. Automatische Auswahl bei66 Ausführungen und100
Fällen halten. Auslassung jedes der drei NULL-Guards erkennen.

## Untersuchte Alternativen

Keine fehlschlagenden Fälle löschen, Deklarationen oder Warnungen unterdrücken,
Produkthelper durch erfolgreiche No-ops ersetzen oder das Inventar umgehen.

## Implementierungsentscheidung

Vorhandene echte Held-Response-Helper extrahieren, ihren Common-Policyheader
einbinden und erforderliche kontrollierte Hosttypen ergänzen. Unerwartete Header-
Zugriffe oder Socket-Shutdowns brechen die Fixture ab: NULL-/gesunde Allow-
Eingaben dürfen diese Operationen nie erreichen. Negative Varianten entfernen
nur den gewählten Guard und müssen kompilieren, bevor ein fehlerhafter Prozess-
Exit als Erkennung zählt. Alle Unitartefakte laufen im eigenen temporären Ordner.

## Geänderte Dateien und Tests

NULL-Guard-Testmodul, kanonisch erzeugte Metadaten und dieses Nachweispaar.
Die zusätzliche Auslassungsmethode bleibt außerhalb automatischer Auswahl.

## Befehle und Ergebnisse

Explizite On-Demand-Läufe von `test_native_sonar_null_guards` bestanden jeweils
sieben Methoden gegen Native-master33c6fb1 und PR #10 auf4ec35b6. Alle sechs
bisherigen Fälle und drei Auslassungsvarianten pro Quelle bleiben erhalten.
Kein Compilerflag geändert. Kanonische lighttpd-Auswahl, Metadaten, Lint und
Nachweise werden vor Lieferung separat geprüft.

## Sicherheitsauswirkung

Fixture-Kompatibilitätswartung ohne neuen Produktbefund oder Produktfix. Die
Host-Seams stoppen unerwartete Operationen; ein hostfreies PASS beweist keine
native SDK- oder Transportfunktion. Schutzmaßnahmen und Gates bleiben gleich.

## Dokumentation und Runtime-Evidenz

Der kontrollierte Unitumfang steht ausdrücklich im Modul und Nachweispaar.
Vorhandene native Verkehrsbelege bleiben getrennt und unverändert.

## Nicht ausgeführte Prüfungen

Gehostete Head-CI folgt dem Push des Aufgabenbranches. Restliche volle lighttpd-
Host-, Leistungs- und Stabilitätsabnahme benötigt weiterhin die freigegebene Umgebung.

## Einschränkungen und Restrisiko

Die Fixture beweist weder Namespace-Verfügbarkeit noch Produktionsreife aller
vier Hosts. Echte Held-Response-Transportwirkung gehört in Host-Laufzeittests.

## Finaler Diff- und Review-Status

Nur Framework-eigene Testkompatibilität enthalten. Zusätzliche private TODO-
Arbeit bleibt ausgeschlossen. Kein Framework-Merge oder Parent-Pinwechsel umfasst.
