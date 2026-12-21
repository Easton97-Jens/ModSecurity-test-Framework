# Nativer Connector-Umfang des Frameworks

**Sprache:** [English](CR-20261220-native-framework-scope.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261220-native-framework-scope |
| Datum (UTC) | 2026-12-20 |
| Basis-Revision | 42f34b33aeec5751ebc6829edf23996f11f3d23f |

## Motivation und Problemstellung

Die aktive Framework-Suite wählte sechs Hostfamilien, während der
Produktumfang vier direkt integrierte C/C++-Hosts umfasst. Ältere
Action-Pfade nutzten außerdem externe HAProxy- und lighttpd-Wege.

## Betroffene Komponenten und Sicherheitsgrenzen

Aktives Inventar, CI-Aktionen, Profilauflösung, Runtime-Dispatch und
lighttpd-Wiring-Checks wählen nun Apache, NGINX, HAProxy HTX und gepatchtes
lighttpd. Der unveränderliche Connector-Action-Lock und seine historischen
Baseline-Digests bleiben erhalten. Aktuelle Amendments binden exakte Bytes.

## Akzeptanzkriterien

Die No-CRS-Standardauswahl umfasst vier native Hosts. With-CRS/no-MRTS
akzeptiert nur Apache- und gepatchte lighttpd-Receipts und führt NGINX und
HAProxy HTX ohne eigene native CRS-Belege als blockiert. Inventar und Archiv
müssen übereinstimmen.

## Untersuchte Alternativen

Ein vollständiges Entfernen des Spezialistenarchivs würde historische
Testdefinitionen verwerfen. Es bleibt für ausdrücklich ausgewählte
On-Demand-Arbeit erhalten; die Standardsuite wählt nur native Hosts.

## Implementierungsentscheidung

Aktive Selektoren und Runner werden auf native Wege begrenzt. Die sieben
geänderten Integrationsaktionen werden durch exakte aktuelle Digests gegen
ihre unveränderlichen Migrationsbaselines gebunden. Der geprüfte Python-Pfad
wird dem CRS-Schritt für private Runtime-Roots explizit übergeben.

Nachtrag zu PR #306 (2026-12-21): Der Linker des nativen Selbsttests erhält
den Laufzeit-Bibliothekspfad als getrennte Argumente, damit die Pfadgrenze
erhalten bleibt. Die Bindung im aktiven Inventar wurde für den
geänderten Runner aktualisiert. Das generierte Spezialistenarchiv
wurde aus diesem Inventar aktualisiert.

## Geänderte Dateien und Tests

Framework connector.mk, active-cases.json, Runtime-Runner, CI-Aktionen,
Capability- und Dokumentationschecks, lighttpd-Wiring-Checks, der
Source-Authority-Validator und seine Vertragstests. Das Testarchiv wurde
aus dem aktualisierten Inventar neu erzeugt. EN/DE-Nachweise sind gepaart.

## Befehle und Ergebnisse

Aktives Inventar und vollständiges Spezialistenarchiv bestanden. Sechs
lighttpd-Wiring-/Claim-Checks, C17-Kompilierung für Common und lighttpd,
Vier-Host-Capabilities, No-CRS-Dokumentation, CRS-Matrix-Semantik,
Python-/YAML-/Shell-Syntax, git diff --check und zwölf Mutationstests für
die Source-Authority bestanden. Der kanonische Pin-Validator bestand direkt. Die Vier-Host-Konfigurationsreferenz, der Parent-Sonar-Umfang, der native HAProxy-Vertrag und gezielte CFamily-Inventar-/Include-Prüfungen bestanden lokal.
Der Nachtrag zu PR #306 bestand Syntax-/Import-Prüfungen, die Prüfung der
exakten Linker-Argumente für zwei gültige Pfadvarianten, einen
Compiler-Dry-Run und zwei lokale Linkvorgänge. Der Inventar-Wartungscheck meldete nach der
Aktualisierung eines Digests VERIFIED. Der Prüfmodus des
Spezialistenarchiv-Generators bestätigte das neu erzeugte Archiv.

## Sicherheitsauswirkung

Es wird keine neue Host-Runtime- oder CRS-Qualifikation behauptet. Exakte
Quelldigests erhalten geprüfte Action-Pins und Ausführungsgrenzen; der
unveränderliche Migrations-Lock wird nicht geändert. Der Nachtrag erhält den
beabsichtigten Linker-Pfad als einen Wert und ändert keine Runtime-Evidenz.

## Dokumentation und Runtime-Evidenz

Das ausgewählte CRS-Gate verlangt zwei unabhängig geprüfte native Receipts.
Die lokale Matrixprüfung bestätigt nur die Disposition: zwei ausgewählte
Pass-Zeilen, vier blockierte und zehn nicht ausgeführte Zeilen. Sie ist kein
Host-Lauf.

## Nicht ausgeführte Prüfungen

Der volle Host-Lauf mit ON_DEMAND_TESTS=1 wurde nicht gestartet, da die
Repository-Regel dafür eine gesonderte Freigabe verlangt.

## Einschränkungen und Restrisiko

Historische Spezialtest-Fixtures verbleiben im Framework-Archiv. NGINX und
HAProxy HTX benötigen eigene native CRS-Laufzeitbelege vor einer Qualifikation.
GitHub Actions bleibt das maßgebliche plattformübergreifende Gate.

## Finaler Diff- und Review-Status

Lokaler Diff, Source-Bindings und exakte Action-Digests wurden geprüft.
Der Nachtrag bleibt in PR #306 für CI- und Sonar-Review.
