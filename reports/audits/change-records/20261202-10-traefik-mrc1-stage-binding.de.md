# Change Record

**Sprache:** [English](20261202-10-traefik-mrc1-stage-binding.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-10-traefik-mrc1-stage-binding |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 0fb60d393b38701da74554be4e040776d28bc96c |
| Issue oder Pull Request | Noch nicht veröffentlicht |

## Motivation und Problemstellung

Das kanonische klassische MRC1-Target wurde vom äußeren Runner zugelassen,
aber vom Stage-Guard vor der Hostausführung abgewiesen. Seine Transport- und
Konfigurationsinventare verwendeten außerdem die Native-Adapteridentität und
widersprachen dem kanonischen forwardAuth-Manifest auch bei leerem Fehlerlauf.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Stagezulassung, kanonische Orchestrierung und payload-freier
Transportinventar-Writer. Parent-Quelle und Gitlink bleiben unverändert; MRTS
bleibt read-only. Die Korrektur erhält die Profil- und Evidenzidentitätsgrenze.

## Akzeptanzkriterien

Das exakte klassische MRC1-Profil mit eigenem Target passiert die Stagezulassung.
Native behält sein eigenes Paar. Gemischte, unbekannte und connectorfremde Paare
scheitern vor Provisionierung. Alle Transport- und Konfigurationsinventare
bewahren den gewählten effektiven Modus, auch leere Fehlerartefakte ohne
abgeleitete Clientbeobachtungen.

## Untersuchte Alternativen

Eine allgemeine Guard-Ausnahme würde fremde Targets zulassen. Die Ableitung aus
Events scheitert, wenn kein Event vorliegt. Das Stagepaar wird explizit gebunden,
das geprüfte Hostprofil an den Inventar-Writer übergeben.

## Implementierungsentscheidung

Nur das klassische MRC1-Profil mit eigenem kanonischem Target wird zugelassen.
Der Writer erhält ein Hostprofil mit geschlossener Connector-/Profilzuordnung;
bestehende Aufrufer behalten Native als Standard. Die CLI löst den Modus vor
Ausgabeerstellung auf und nutzt ihn für Beobachtungen, Verbindungslebenszyklus,
Barrieren und Konfigurationshashes.

## Geänderte Dateien und Tests

`run-connector-stage.sh`, `run-no-crs-baseline.sh`, Transportinventar-Writer,
neues MRC1-Stagebinding-Testmodul, generiertes Spezialistenarchiv und dieses
Record-Paar. Tests führen den echten Stagezulassungspräfix und die Writer-CLI
aus: leerer Fehlerlauf, Native-/MRC1-Identitäten, Barrieren, alle anderen nativen
Connectorprofile, falsche Targets sowie unbekannte/connectorfremde Profile.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Framework-Unittest MRC1-Stagebinding, MRC1-Kanonik und Transport-Lifecycle | 0 | 21 bestanden, ein erwarteter Gitlink-Trust-Skip | Externer Tasklauf t07-resume-20261202 |

## Sicherheitsauswirkung

Keine Connector-Security-Remediation wird behauptet. Stagezulassung und
Artefaktidentität bleiben an das gewählte Profil gebunden. Ungültige Profile
scheitern vor Ausgabeerstellung; leere Fehlerläufe bewahren null beobachtete
Transportdatensätze.

## Dokumentation und Runtime-Evidenz

EN/DE-Change-Records dokumentieren die Bindung. Fokussierte Shellzulassungs- und
Writertests beweisen den Framework-Vertrag. Hier wurde kein Traefikhost gestartet.

## Nicht ausgeführte Prüfungen

Frische Hostabnahme und Hosted-CI/SonarCloud bleiben Aufgabe der Integration.
Lokale Sonar-CLI/Hooks sind auf ausdrückliche Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Die beabsichtigte Stagezulassung beweist keine P1–P4-Hostwirkungen, CRS,
P4-Precommit-Verweigerung oder Produktionsreife. Frische kanonische
Hostreceipts bleiben erforderlich.

## Finaler Diff- und Review-Status

Fokussierter Diff, Dokumentation, generiertes Archiv und Whitespace sind im
externen Ausführungsplan geprüft. Der isolierte Commit geht an die Integration;
kein Push, PR oder Mastermerge durch diesen Worker. Lokale Secretsanalyse
bleibt ausgesetzt.
