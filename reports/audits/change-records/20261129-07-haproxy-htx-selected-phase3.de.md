# Nativer HTX-Producer für den ausgewählten Phase-3-Fall

**Sprache:** Deutsch | [English](20261129-07-haproxy-htx-selected-phase3.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-07-haproxy-htx-selected-phase3 |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `b8c1f7d68818d6ec539de239950f332688deb9ca` |
| Issue oder Pull Request | Lokale Fortsetzung zu Framework-PR #208 |

## Motivation und Problemstellung

Der native HTX-Runner lieferte die kompakte P3-Beobachtung, führte den ausgewählten Full-Lifecycle-P3-Fall jedoch weder auf seinem eigenen Katalogpfad aus noch veröffentlichte er dessen Quellzeile. Deshalb fehlte auch die Wiederverwendung für ursprünglichen und sichtbaren Status.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigener HTX-Runner, Helper, Quellcollector und fokussierte Tests. Der native Host behält die Eigentümerschaft der Transaktions-ID. Parent-Produktquellen und MRTS bleiben externe Grenzen.

## Akzeptanzkriterien

Die Auswahl einer der beiden P3-Katalogbehauptungen startet genau eine echte Katalog-P3-Anfrage. Der Helper prüft den geschlossenen Phase-/Regel-/Status-/Aktionsvertrag und veröffentlicht die native Entscheidungsidentität. Der Collector verlangt die explizite HTX-Identität und bindet die ausgewählte Zeile an dieses Ereignis. Fehlende, widersprüchliche oder mehrdeutige Evidenz liefert keine engere Statuswiederverwendung.

## Untersuchte Alternativen

Eine Umbenennung der alten kompakten Summary würde keine neue Katalogausführung liefern. Zwei Probes in jeweils neu gestarteten Hosts könnten dieselbe prozesslokale Stream-ID erzeugen. Der Runner wählt deshalb bei Auswahl den tatsächlichen Katalog-Probe und behält sonst den bisherigen kompakten Probe.

## Implementierungsentscheidung

Die ausgewählte Anfrage verwendet `/no-crs/full-lifecycle/response-header-deny`, prüft Client403, genau eine Upstream200-Antwort und die native P3-Ablehnung durch Regel1100201 und erhält ihr eigenes Fallverzeichnis. Der Eventwriter gibt die native Entscheidungs-ID erst nach Schreiben seines geprüften Ereignisses zurück. Die ausgewählte Summary trägt diese Identität. Der kompakte P3-Status beschreibt weiterhin diesen beobachteten P3-Ausgang. Bestehende Katalogwiederverwendung mit exakter Ereignisbindung liefert die Behauptung zu ursprünglichem und sichtbarem Status; Aggregation und Promotionkontrollen bleiben unverändert.

## Geänderte Dateien und Tests

`run_haproxy_htx_runtime.sh` erhält bedingten ausgewählten Dispatch und Summaryidentität. `haproxy_htx_smoke_helper.py` erlaubt den geschlossenen ausgewählten Fall und Katalog-Upstreampfad. `collect-no-crs-source.py` verlangt die gebundene ausgewählte Summary. Tests prüfen Shelldispatch, Hostlogidentität, fehlende/falsche Identität, Precommit-Semantik und exakte Wiederverwendung einschließlich Ablehnung doppelter Ereignisse. Native Generatoren aktualisieren Quellbindungen und Spezialistenarchiv.

## Befehle und Ergebnisse

Die Validierung verwendet den Framework-eigenen Interpreter, explizite Quellwurzeln und externe temporäre Pfade. Exakte Kommandos, Exitcodes und Logs liegen unter der externen Run-ID `chat05-htx-p3-after-merge-20261129`. Abschließende Ergebnisse werden dort vor lokaler Übergabe in `results.json` und `report.md` festgehalten.

## Sicherheitsauswirkung

Die neue Quellzeile verlangt eine begrenzte native Transaktionsidentität und erhält Phase-/Regel-/Aktions-/Statusprüfungen. Kein übergebener Requestheader ersetzt die Hostidentität. Kein Gate, Finalizer oder Validator wird abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieser gepaarte Record beschreibt Producer-Verdrahtung und Unit-Verträge. Aus synthetischen Unit-Ereignissen wird keine frische Hostabnahme behauptet. Erst ein beobachteter kanonischer Hostlauf kann belegen, dass die beiden ausgewählten Behauptungen nun bestehen.

## Nicht ausgeführte Prüfungen

In dieser Fortsetzung wurde kein schwerer Hostbuild oder Runtime-Lauf gestartet. Kein GitHub-Push oder Workflow gestartet. Lokales Sonar entfiel auf ausdrückliche Nutzeranweisung.

## Einschränkungen und Restrisiko

Die Arbeit zielt auf zwei der zuvor fehlenden ausgewählten Behauptungen. Andere fehlende native HTX-Fälle und alle separat gerouteten H2-Behauptungen behalten ihren bisherigen Status. Headerfälle benötigen zusätzliche auditgebundene Regelbeobachtungen und einen begrenzten Sender mit Duplikaterhalt; sie liegen außerhalb dieses fokussierten lokalen Schritts.

## Finaler Diff- und Review-Status

Diese Fortsetzung basiert nach PR #208 auf dem integrierten Framework-master; ihr Branch bleibt für eine separate Draft-Lieferung erhalten. Frische Hostevidenz und reguläre Delivery-Gates sind vor einer Runtime-Abschlussbehauptung erforderlich. Kein Parent-Gitlink-Update enthalten.
