# Änderungsnachweis: native TODO-Testverträge

**Sprache:** [English](CR-20261229-native-todo-contracts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261229-native-todo-contracts |
| Datum (UTC) | 2026-12-29 |
| Basis-Revision | `148db4ecbfa8949e1716ed5cd1fd28597baea37d` |

## Motivation und Problemstellung

Die TODO-Prüfung fand veraltete Apache-Harnesspfade/Fingerabdruck,
lighttpd-Abhängigkeitsextraktion und native HTX-H2-Annahmen. Der echte H2-Lauf
benötigte außerdem einen fehlenden gesunden P4-Beobachtungsproduzenten im Parent.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Extraktion, kontrollierte Fixtures, echte Engine-Tests,
H2-Observer/Reader/Bundle und zweisprachige Dokumentation. Native Implementierung
bleibt Parent-eigen. MRTS und Parent-Pins bleiben gleich.

## Akzeptanzkriterien

Strikte Kompilierung, alle vorhandenen nativen Negativkontrollen, vollständige
Quellenzuständigkeit und das unveränderte automatische 100-Fälle-Hardlimit
behalten. Echte native P4-Beobachtungen und saubere quellgebundene Belege verlangen.

## Untersuchte Alternativen

Keine fehlschlagenden Methoden löschen, Abschlussevents erfinden oder
Quellenzulassung lockern. Entfernte Pfade und alte Annahmen durch aktuelle
native Verträge ersetzen und historische Fehlversuche erhalten.

## Implementierungsentscheidung

Den gepflegten Apache-Harness und Deskriptoridentitäten verwenden, Closefehler
und Mutationen behalten. Den geprüften Fingerabdruck des unveränderten Checkers
nachführen. Echte lighttpd-Abhängigkeiten extrahieren. Alle elf nativen H2-Mode-
Methoden behalten und entfernte Companion-Zweige löschen. Volle native IDs an
tatsächliche Hostzähler binden; explizite Streaming-MIME, originale Upstream-
Bodyidentität, exaktes Off-Enforcement und echte native P4-Snapshots verlangen.
Fehlende oder unvollständige Beobachtungen qualifizieren nicht. Kontrollierte
Writer-Seams bleiben von echten Engine-Getter- und clientseitigen Wirebelegen getrennt.

## Geänderte Dateien und Tests

Gezielte Extraktions-, Fixture-, Observer-/Reader-/Bundle- und Apache-/HTX-
Testmodule zusammen mit kanonischen Metadaten und gepaarter Anleitung.
Keine Produkt- oder MRTS-Quelle wird ins Framework verschoben.

## Befehle und Ergebnisse

Separate Apache-Processguard-, Common-Adoption- und kontrollierte lighttpd-Läufe
bestanden. Die neueste exakte Off-Grenznegativkontrolle bestand mit einunddreißig
H2-Vertragsmethoden. Sechs echte Engine-P4-Snapshotmethoden bestanden. Finale
Writer-, Metadaten-, Lint- und saubere Commitpaar-H2-Belege sind vor Lieferung
erforderlich; ihre Ergebnisse werden an tatsächliche Quellidentitäten gebunden.

Das private Commitpaar d9d0fb0 / f938ae3 bestand alle zwölf H2-Fälle samt sauberem
Bundle, acht gepflegte Held-Response-Fälle, 37 Request-Spool-Fälle und sechs
beibehaltene H3-Kontrollen. Die folgende Änderung der gesunden P2-Vorbereitung
ist mit acht Physical-Writer-Methoden abgedeckt: ASan/UBSan, echte Serialisierung,
Zurückweisung übergroßer Felder, fremde IDs, deterministische zwischenzeitliche
Erstfehler, 32 gleichzeitige P2-Writer und negative Mutationen. Das saubere externe
Laufzeitpaar bf7ceca /25cb3b6 bestand danach zwölf H2-Fälle samt strengem Bundle,
acht Held-Response-,37 Request-Spool- und sechs H3-Kontrollen, zwei
konfigurationsgebundene Leistungsgates und sechs zehnminütige Stabilitätsprofile.
Diese Belege bleiben an dieses Quellpaar gebunden, nicht an einen späteren Framework-Commit.

Zusätzliche Framework-Vertragswartung unterstützt beide legitimen Common-
Writerpfade mit weiterhin geprüfter Serialisierung und physischen Schreibvorgängen.
Elf Methoden bestanden gegen öffentlichen Native-Master und private Umsetzung,
einschließlich drei abgewiesener Auslassungsmutationen mit Ablenkungsaufrufen.
Die lighttpd-NULL-Fixture extrahiert ihre echten optionalen Held-Abhängigkeiten
und weist unerwartete Hostaktionen ab. Die separat veröffentlichte reine
Fixturekorrektur ist Framework-PR #338; sie veröffentlicht diesen privaten
Beobachtungsproduzenten nicht. Kanonische Bindungshashes werden ohne Änderung
der66 Ausführungen /100 Fälle regeneriert. Der vollständige Standard-Quick-Check
bestand mit dieser korrigierten privaten Arbeitskopie; kein sauberer
Laufzeitpaar-Quick-Check wird daraus abgeleitet.

## Sicherheitsauswirkung

Keine Namespace-, Compilerwarnungs-, Quellenzulassungs-, Standardbudget- oder
Sinkfehlerregel wird gelockert. Zusätzliche native Beobachtungen bleiben bis
zur Maintainerfreigabe ein privater Folgepatch; dieser Nachweis gibt nichts frei.

## Dokumentation und Runtime-Evidenz

Die gepaarte Anleitung erklärt Observer-Bindung, Streaming-MIME und den Umfang
nativer geloggter Meldungen. Ein bestandener Fallbericht aus einer schmutzigen
Arbeitskopie ist kein qualifiziertes Bundle; das Sauberkeitsgate bleibt.

## Nicht ausgeführte Prüfungen

Veröffentlichte Head-CI, offizielle Parent-Pinübernahme, sechs lighttpd-
Stabilitätsprofile und die breitere historische Lastmatrix bleiben eigene Pflichten.

## Einschränkungen und Restrisiko

Spezialisten bleiben ausdrücklich On-Demand. Die aktive Auswahl bleibt bei
sechsundsechzig Ausführungen und einhundert Fällen. Diese Änderungen bewirken
keine Capability-Hochstufung oder Produktionsfreigabe aller vier Hosts.

## Finaler Diff- und Review-Status

Die unabhängige Prüfung identifizierte Writer-/Extraktorabhängigkeiten und weitere
Negativkontrollen, die vor Lieferung geprüft werden. Kein Merge ist eingeschlossen.

**Veröffentlichungsentscheidung:**

Der Maintainer gab die geprüften zusätzlichen Native-/Framework-Pakete am
2026-12-29 zur getrennten PR-Veröffentlichung ausdrücklich frei. Die Advisory
bleibt privat; dies ist keine Merge- oder Produktionsfreigabe. Aktueller
Framework-Master wird regulär integriert. Die dort bereits integrierte
NULL-Fixturekorrektur wird im neuen PR nicht dupliziert; überlappende generierte
Metadaten werden ausschließlich kanonisch bei unverändert66/100 aufgelöst.
