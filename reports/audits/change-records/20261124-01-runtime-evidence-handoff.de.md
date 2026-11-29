# Change Record für die Übergabe von Framework-Laufzeitevidenz

[English](20261124-01-runtime-evidence-handoff.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261124-01-runtime-evidence-handoff |
| Datum UTC | 2026-11-24 |
| Framework-Basis | b4d619127a3fbd2a4074998e874c592d693413b9 |

## Motivation und Problemstellung

Der HAProxy-Elternprozess erzeugte Kindresultate neu. Dabei gingen Request- und Transaction-ID für den Collector verloren. Der native Lifecycle zeigte weitere Abweichungen bei Fallnamen, Pfadfreigaben und Fixture-Auflösung. Die öffentliche Apache-P3-YAML-ID behält ihren HTTP-403-Vertrag. Die nativen Werkzeuge für Inventar und Archiv haben sechs Quelldigests aktualisiert und die neuen Tests als On-demand-Definitionen erfasst.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind die Framework-Runtime-Übergabe, die HAProxy- und NGINX-Harnesses und Apache-First-Byte-Fixtures. Kindresultate bleiben auf das Fallverzeichnis beschränkt. Apache reicht den bereits zugelassenen Root an beide Upstream-Operationen weiter.

## Akzeptanzkriterien

Vollständige Kindresultate und getrennte Identitäten je Wiederholung erhalten. Abweichende Identitäten und doppelte Request- oder Transaction-IDs ablehnen. Zusammenfassungen verwenden kanonische YAML-Namen. Der HTX-Versionsvertrag wird über den expliziten Parentroot aufgelöst.

## Untersuchte Alternativen

Ein im Elternprozess erzeugtes Ersatzresultat verliert das Requestfenster des Kindes. Ein gemeinsam genutztes Fallverzeichnis erschwert die Unterscheidung früherer und aktueller Versuche.

## Implementierungsentscheidung

Das Kindresultat vor dem Anhängen prüfen und für wiederholte Fälle ein frisches Verzeichnis reservieren. Fehlschläge im Setup erhalten und Kind-Exitcodes mit dem Resultatstatus abgleichen. Erwartete NGINX-IDs aus dem geladenen Fallnamen ableiten. Apache-P3-Fixturename und Katalog abgleichen und den zugelassenen First-Byte-Root weitergeben. Ein abgelöster H2-Abschluss kann den ursprünglichen OPENED-Beleg desselben Streams und derselben Anfragelebensdauer verwenden. Die Reset-Richtung benötigt ihren eigenen Beleg.

## Geänderte Dateien und Tests

Shell-Entrypoints und gemeinsame Case-CLI decken Resultatübergabe, Reportselektion und Pfadweitergabe ab. Regressionen verwenden synthetisches JSON, erfasste Shellargumente und den vorhandenen Protokollevidenzvertrag.

## Befehle und Ergebnisse

Framework-Makefile-Vertrag, öffentliche Contract-API und No-CRS-Katalog bestanden während der Implementierung. Der originale HAProxy-Mehrfallharness lieferte nach dem Fix zwei korrelierte Hostresultate. Eine wiederholte Auswahl erhielt drei Versuche für zwei Fall-IDs. Die öffentliche Contract-API bestand nach der Katalogregeneration alle 30 Tests. Das Inventar wählt weiterhin 100 Fälle über 80 Ausführungen.

## Sicherheitsauswirkung

Die Aggregation prüft Fall, Connector, Lauf, Quellrevision und beobachteten Status. Der vorhandene begrenzte Artefaktleser und die Eingrenzung nativer Events gelten.

## Dokumentation und Runtime-Evidenz

Die Laufübergabe dokumentiert exakte lokale Revisionen, Artefakte und terminale Prüfungen je Ausführungspfad. Eine Vertragsvalidierung attestiert keine Hostlaufzeitwirkung.

## Nicht ausgeführte Prüfungen

Die profilweite H2-Abnahme gehört zur eigenen Hostqualifikation. Dieser Change Record hält Implementierung und Entwicklungsprüfungen vor der abschließenden lokalen Kandidatenabnahme fest.

## Einschränkungen und Restrisiko

Ein Reset allein belegt keine gekürzte Antwort. Für eine vollständige Drahtaussage im NGINX-libcurl-Pfad fehlen unabhängige Byte- und Streamende-Beobachtungen.

## Finaler Diff- und Review-Status

Lokaler Kandidatenstand im isolierten Framework-Checkout.
