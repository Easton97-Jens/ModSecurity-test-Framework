# Change Record

**Sprache:** [English](CR-20261211-nginx-h1-canonical-readback.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-h1-canonical-readback |
| UTC | 2026-12-11 |
| Framework-Basis | `526f5ed8` |

## Motivation und Problemstellung

Der native H1-Lauf zeichnete alle 129 ausgewählten Ausführungen auf. Die kanonische Prüfung beanstandete pauschale Dateiverweise und die fehlende gemessene Transportphase. Zwei P4-Ergebnisse hatten bei der bisherigen Alias-Normalisierung den nativen Beleg eines anderen Falls übernommen.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die native Transportprojektion, die kanonische Alias-Normalisierung und die unabhängige Transportevidenzprüfung. Die versiegelten Host- und Clientbelege behalten ihre ursprünglichen Bytes und Quellenidentitäten.

## Akzeptanzkriterien

Jede Transportprojektion bindet die tatsächlichen Originalzeilen und erhält die gemessene Phase. Jeder eigenständig ausgeführte P4-Fall behält seinen eigenen Originalbeleg. Der unabhängige Leser öffnet die authentifizierten Belege erneut und prüft Ziel- und Kontrolltransaktion sowie das abschließende Cleanup.

## Untersuchte Alternativen

Ein Statuscode allein belegt Ursache, Antwortvollständigkeit und Cleanup nicht. Die bisherige Aliaslogik unterstützt gemeinsame Beobachtungen für kompatible Fälle ohne eigene Quellenbindung. Native Receipts benennen einen einzelnen Fall und brauchen dessen eigene Bindung.

## Implementierungsentscheidung

Die Projektion verweist auf das gemessene Origin-Arrayelement und die passenden Access- und Diagnosezeilen. Sie erhält die gemessene Transportphase getrennt vom abschließenden Cleanup-Ereignis. Die Aliaslogik bewahrt die ursprüngliche Identität nativer Receipts. Der unabhängige Leser prüft die 15 geschlossenen Transportoperationen anhand ihrer versiegelten Originale.

## Geänderte Dateien und Tests

Der No-CRS-Leser und der Transport-Hardening-Prüfer ändern sich gemeinsam mit dem nativen Vertrag und der Transportprojektion. Gezielt geprüft werden Verweise, Phasenprojektion, Alias-Identität und die Ablehnung ungültiger nativer Belege.

## Befehle und Ergebnisse

Zehn Projektionstests und 23 Tests des unabhängigen Transportprüfers bestanden. Drei originale r3-Transportbelege wurden mit der korrigierten Implementierung erfolgreich erneut gelesen.

## Sicherheitsauswirkung

Native Autorität, Original-Hashes, genaue Fallidentitäten und belegtes Cleanup sind weiterhin erforderlich. Die bisherigen Anforderungen an regelgebundene Transport- und Strict-Belege gelten weiter.

## Dokumentation und Runtime-Evidenz

Der Entwicklungslauf r3 verwendete Parent `6dfc166e` und Framework `f4476f6f`. Er lieferte die Fehlerdiagnosen und die ursprünglichen, am Host gemessenen Belege.

## Nicht ausgeführte Prüfungen

Ein neuer Hostlauf auf dem korrigierten Revisionspaar und die offizielle gepinnte Abnahme werden separat verfolgt.

## Einschränkungen und Restrisiko

Die zwei katalogisierten Phase-1-Fälle für Drop und Abort erfordern ein eigenständiges Signal der gepinnten Engine. Für zusätzliche H1-Sequenzfälle gelten die bestehenden Evidenzanforderungen.

## Finaler Diff- und Review-Status

Der zweisprachige Change Record begleitet den Framework-PR zur Evidenzprüfung.
