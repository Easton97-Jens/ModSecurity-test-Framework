# Change Record: CR-20261229-htx-phase-completion-proof

**Sprache:** [English](CR-20261229-htx-phase-completion-proof.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261229-htx-phase-completion-proof |
| Datum (UTC) | 2026-12-29 |
| Basis-Revision | `8620f918ed7aa70e8b2920bf5f255c5e4d568225` |

## Motivation und Problemstellung

Der native H1-Modusprüfer verwirft gültige erfolgreiche Antwortbody-Phasenabschlüsse als unerwartete Anfragebody-Abschlüsse. Alle fünf erhaltenen echten Modusfälle treffen diesen Parserfehler. Das aktuelle native Protokoll enthält den Abschluss der gutartigen Folgekontrolle sowie erfolgreiche Zielabschlüsse für die High-Limit-/MIME-Kontrolle.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigener HAProxy-Nachweisparser, seine gezielten Tests und gepaarte Harness-Dokumentation. Nativer Produktcode, Quellpins, Regeleingaben, Wire-Prüfungen, Isolation und MRTS bleiben unverändert. Der getrennte native H1-Lauf im Parent behält seinen ursprünglichen Fehler.

## Akzeptanzkriterien

Erfolgreiche Antwortbody-Metadaten nur für das zulässige Ziel/die Folgekontrolle des festgelegten Falls sowie exakten Phasen-/EOS-/Status-/Aktions-/nativen Identitäts- und Byte-/MIME-Vertrag akzeptieren. Doppelte Transaktions-/Phasenpaare, fremde Metadaten, verbotenen Zielerfolg und widersprüchliche Zähler verwerfen. Zielentscheidungs-, Hostaktions-, Byte-, Barrieren- und Cleanup-Prüfungen erhalten.

## Untersuchte Alternativen

Ignorierte Abschlusszeilen verlören ihre Identitäts- und Zählerprüfung. Eine Zählung als Entscheidungen würde zusätzliche Entscheidungen erfinden. Ein nur auf der Transaktion beruhender Eindeutigkeitsschlüssel kann legitime P2- und P4-Beobachtungen derselben Transaktion nicht darstellen. Exakte phasengebundene Verträge verwenden.

## Implementierungsentscheidung

Die optionale historische Behandlung von Anfragebody-Abschlüssen erhalten. Antwortbody-Zeilen anhand der bereits unabhängig geprüften Wire-Bodygrößen und MIME-Auswahl mit exakten JSON-Werttypen validieren. Einen Eindeutigkeitsschlüssel je Transaktion/Phase verwenden. Ein gesperrtes Ziel hat keinen Vertrag für einen erfolgreichen Antwortabschluss; die kleine gutartige Folgekontrolle ist uncommitted, zulässige große Ziele sind committed.

## Geänderte Dateien und Tests

`haproxy_htx_smoke_helper.py`, `test_haproxy_htx_smoke_helper.py`, das HAProxy-Harness-README-Paar und dieses Change-Record-Paar. Das aktive Inventar aktualisiert ausschließlich den geprüften Helper-Quelldigest; Selektoren und Expansionen bleiben mit 66 Ausführungen / 100 Fällen unverändert. Das Spezialistenarchiv wird über seinen bestehenden Generator neu erzeugt. Eine neue ausdrücklich gewählte Regressionsmethode deckt falsche Identität, Transaktion, Phase, EOS, Status, Commit-Zustand, Zähler/Typen und Duplikate ab; sie wird nicht der Standardauswahl hinzugefügt.

## Befehle und Ergebnisse

Die aktualisierte Positiv-Fixture scheitert am ursprünglichen Parser: 39 Methoden, fünf Teilfallfehler. Der Kandidat besteht 40 Methoden einschließlich aller bisherigen Prüfungen und der gezielten Metadatenregressionen in einer Framework-eigenen Python-3.15.3-Umgebung ohne System-Site-Pakete oder installierte Drittanbieterabhängigkeiten. Die unabhängige erneute Auswertung aller fünf erhaltenen nativen Wire-Nachweise besteht die vollständigen bisherigen Validatoren. `make check-documentation`, Python-Syntaxprüfungen, `git diff --check`, Standardinventar-Zulassung und Prüfung des generierten Spezialistenarchivs bestehen. Gehostete CI steht aus.

## Sicherheitsauswirkung

Die Änderung behebt einen falschen Fehler im Testadapter; sie ändert kein Connector-Verhalten. Zusätzliche Abschlussmetadaten werden anhand eines festgelegten Vertrags für erfolgreiche Beobachtungen geprüft. Native Fehler, Entscheidungen, Hostaktionen oder Wire-/Cleanup-Prüfungen werden nicht unterdrückt. Keine zusätzliche tiefgehende Sicherheitsanalyse; vertrauliche Advisorys bleiben privat.

## Dokumentation und Runtime-Evidenz

Das README-Paar beschreibt akzeptierte Metadaten und Nachweisgrenzen. Die erneute Fünf-Fälle-Auswertung ist eine Offlineinterpretation erhaltener Originalartefakte, kein frischer Hostlauf und keine kanonische Promotion. Externe Native-Quelle `038077dc24774dbd3a331b83dddde1b851c18609`; dies behauptet kein Parent-Pin-Update.

## Nicht ausgeführte Prüfungen

Frische kanonische HAProxy-Nachweise warten auf Framework-Integration und offizielle Pin-Übernahme im Parent. Gehostete CI lief für diesen Kandidaten noch nicht. Keine zusätzliche sachfremde historische Matrix oder tiefe Sicherheitsanalyse.

## Einschränkungen und Restrisiko

Der ausdrücklich gewählte H1-Nachweis ist getrennt von H2/H3-, CRS- und Durchsatzabnahme. Fehlende optionale historische Abschlüsse werden nicht zu einer neuen nativen Abschlussbehauptung hochgestuft. Ein gültiger Fehlerbericht und eine Offlineauswertung werden nicht zum kanonischen PASS des aktuellen Heads.

## Finaler Diff- und Review-Status

Reiner Framework-Aufgabenbranch; begrenzter Diff und lokale Prüfungen sind geprüft, gehostete Prüfungen stehen aus. Höchster automatischer Stand ist ein geprüfter PR. Parent-Gitlink bleibt unverändert; jede Übernahme erfolgt über den offiziellen Submodul-Updater nach getrennt freigegebener Framework-Integration.
