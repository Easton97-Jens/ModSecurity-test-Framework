# Change Record

**Sprache:** [English](CR-20261203-nginx-startup-hostruntime-projection.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261203-nginx-startup-hostruntime-projection |
| UTC | 2026-12-03 |
| Framework | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |

## Motivation und Problemstellung

Der kanonische NGINX-Lauf besitzt eine vollständige Startup-Receipt. Die Hostruntime-Projektion verlangt bisher ein zusätzliches Evidenzobjekt und bleibt dadurch blockiert.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Projektion liest vorhandene kanonische Artefakte des NGINX-Startup-Falls. Die archivierten NGINX-Fixtures prüfen die MIME-Auswahl der Engine und die späte Intervention im Safe-Modus.

## Akzeptanzkriterien

Nur eine passende, native und vollständig validierte `valid_rules_file`-Receipt darf alle sechs Dimensionen erfüllen. Fehlende, veränderte oder fremde Belege bleiben blockiert.

## Untersuchte Alternativen

Der vorhandene kanonische Receipt-Validator liefert die benötigte Prüfung. Eine erneute Hostausführung gehört zur getrennten Laufabnahme.

## Implementierungsentscheidung

Der Writer prüft Manifest und Artefaktdigests, verbindet Run- und Quellidentität und verwendet die bestehenden kanonischen Validatoren. Der Record und seine Kurzfassung nennen den einzelnen Startup-Fall als Geltungsbereich. Das MIME-Ausschluss-Fixture wählt die geprüften MIME-Typen in libModSecurity. Das Safe-Fixture verlangt die Aktion nach dem Header-Commit und prüft weiterhin Status, Regel und Antwort.

## Geänderte Dateien und Tests

`write-hostruntime-record.py`, `test_hostruntime_record.py`, das generierte Spezialarchiv, `nginx_phase4_content_type_out_of_scope.yaml`, `nginx_phase4_safe_log_only.yaml` und dieser deutsch/englische Änderungsnachweis.

## Befehle und Ergebnisse

| Prüfung | Resultat |
| --- | --- |
| `python -m unittest modsecurity_connector_tests.test_hostruntime_record -v` | 35 Methoden bestanden. |
| Verträge zu archivierten MIME- und Content-Type-Fixtures | 10 Methoden bestanden. |
| `update-inventory-bindings.py --check` | Bestanden. |
| `update-test-archive.py`, danach `--check` | Spezialarchiv nativ aktualisiert und Prüfung bestanden. |
| `check-change-records.py` | Bestanden. |
| Readback des aufbewahrten H1-Bundles | PASS für den einzelnen Startup-Fall. Quellartefakte unverändert. |

Die Kommandos verwenden den Framework-Interpreter und explizite Framework-/Parent-Quellen unter dem RTK-Starter. Das private Prüfprotokoll bewahrt die Ausgaben.

### Integration gegen den aktuellen Master

Der PR228-Head wurde ausschließlich lesend als `0acb35d5d7352b1ca01b19eddd7c4e70be0a027b` bestätigt. Der integrierte Branch enthält jetzt Master `129978ea1d4ad8a44d2fe939a7ee283f935210bb`; nur das generierte Spezialistenarchiv war konfliktbehaftet und wurde aus den vereinigten Quellen neu erzeugt. Writer und vorhandene Test-/Fixture-Quellen bleiben bytegleich zum ursprünglichen PR-Head. Die Inventarbindungen bestanden die Wartungsprüfung ohne Neugenerierung.

Auf dem vorherigen Kandidaten mit identischen Writer-/Fixture-Quellen stoppten die sechs NGINX-Projektionsmethoden unter Framework-Python 3.15.2 bereits beim Fixture-Aufbau mit 19 Failures: Ihre Valid-Rules-Artefakte verlangen UID 0, diese Umgebung verwendet UID 1000. Der repräsentative Test scheiterte mit dem geladenen kanonischen Validator des ursprünglichen PRs identisch; die Funktion zur Eigentümerprüfung ist unverändert. Die zehn MIME-/Content-Type-Tests ergaben neun bestandene Tests und einen Fehler wegen des fehlenden hartcodierten externen Analyseverzeichnisses. Diese eine Methode bestand, nachdem ein lokaler Teststarter ausschließlich ihr temporäres Fixture-Verzeichnis in das autorisierte `TMP_ROOT` verlegte, ohne Assertions oder Sicherheitsprüfungen zu ändern. Dies ist kein vollständiges PASS der unveränderten Suite; keine Eigentümerprüfung wurde geändert oder simuliert.

Der aktuelle integrierte Stand besteht die kanonischen Inventar-/Archiv-, Framework-Vertragskatalog-, Dokumentations- und Diff-Prüfungen. Ein neuer nativer Hostnachweis wird nicht behauptet. RTK und lokaler Sonar entfallen gemäß ausdrücklicher Ausnahme für diese Aufgabe. Auf dem veröffentlichten Head bleibt eine neue SonarQube-Cloud-Analyse mit null Befunden erforderlich; sichtbare fehlgeschlagene Checks und feste Repository-Vorgaben bleiben Merge-Blocker. Parent-Produktcode, dessen Framework-Gitlink und MRTS bleiben unverändert.

## Sicherheitsauswirkung

Fehlende native Prozessbeobachtungen, fremde Revisionen und beschädigte oder widersprüchliche Artefakte verhindern die Projektion.

## Dokumentation und Runtime-Evidenz

Der vorhandene Hostlauf wird ausschließlich lesend geprüft. Sein Parent-/Framework-Paar behält seine ursprüngliche Bindung.

## Nicht ausgeführte Prüfungen

Ein neuer nativer Hostlauf und gehostete CI für diese lokale Änderung stehen aus.

## Einschränkungen und Restrisiko

Der Nachweis gilt für den einzelnen nativen Startup-Fall. Vollständige Matrix-, P4- oder Produktionsfreigaben benötigen ihre eigenen Belege.

## Finaler Diff- und Review-Status

Der ursprüngliche Readback verwendete das historische Host-Revisionspaar. Für diese Portierung gilt der aktive Sonar-Secrets-Ablauf.
