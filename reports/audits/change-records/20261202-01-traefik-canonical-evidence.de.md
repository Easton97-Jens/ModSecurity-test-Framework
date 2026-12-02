# Change Record

**Sprache:** [English](20261202-01-traefik-canonical-evidence.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-01-traefik-canonical-evidence |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 8d5e7025f1ab0c07d91f58c61a69b5eca29a6654 |
| Issue oder Pull Request | Kein neuer Pull Request bei Dokumentationsübergabe |

## Motivation und Problemstellung

Traefik-H1-Diagnosen veröffentlichten keine dauerhaften Requestbeobachtungen,
die der kanonische Collector akzeptiert. Dem klassischen MRC1-Observer fehlte
ein eigener Full-Lifecycle-Einstieg. Native H2 benötigt explizite Enginekontrollen
für MIME/Access/Limits und vorbereitete CRS-Identität statt eines festen Versionslabels.
Der generische Hostruntime-Preflight wies außerdem das gepinnte statische
Traefik-Binary ab, weil er den falschen Versionsbefehl und das statische
`ldd`-Ergebnis als Fehler behandelte.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Traefik-Runner, H2-Testobserver, Hostruntime-Preflight, Auswahl/Katalog, Collector, Stager,
Lifecycle-Dispatch, fokussierte Tests und gepaarte Dokumentation. Die Evidenzgrenze
bindet Clientresultate an Lauf, Quelle, Request und Transaktion und anschließend
an reale strukturierte Hostevents. Parent-Produktquellen sind eine externe
Abhängigkeit; die aktuelle Vorbereitung nutzt Parent
`d056959c8c6ee7ff79d816ed6932481c0b58b963`. Parent-Gitlink: unverändert,
Aktualisierung erst nach separater Framework-Lieferung erforderlich. MRTS bleibt
read-only. Die zugelassene Standardtestauswahl bleibt erhalten.

## Akzeptanzkriterien

Benannte Native-/MRC1-H1-Auswahlen erhalten sechs bzw. fünf feste Pflichten;
falsche Identitäten, Duplikate und fremde Referenzen scheitern an der Validierung.
Dauerhafte Beobachtungen überleben spätere Fehler. Der P4-Allow-Sentinel bleibt
ohne strukturierten Hostbeleg nonpromoting. H2-Kontrollen verlangen tatsächliche
Wire-/Engineevidenz und vorbereitete CRS-Includeidentität. Gepaarte Dokumentation
beschreibt diese Grenzen. Frische Hostabnahme auf sauberer Revision und gehostete
Liefergates bleiben offen.

## Untersuchte Alternativen

Promotion skalarer Summaries würde Request-/Eventbindung verlieren. Die Auswahl
des vollständigen Spezialistenkatalogs würde den begrenzten H1-Pflichtensatz
verdecken. Die Umsetzung nutzt benannte On-Demand-Kernauswahlen und erhält
zusätzliche Diagnosen separat. Für einen P4-Precommit-Beleg wird keine vollständige
Antwortpufferung eingeführt.

## Implementierungsentscheidung

Typisierte Traefik-Client-JSONL nach verifizierten Antworten dauerhaft speichern
und jeden Append per fsync sichern. Nur feste Beobachtungs-/Eventpfade verlagern.
Typisierte Identitäten, Status, Adapter und doppelte Fall-/Request-IDs vor der
normalen Eventkorrelation prüfen. Einen klassischen MRC1-Full-Lifecycle-Target
hinzufügen und Native-/Composite-H2-Trennung erhalten. Optionale Native-H2-
Policykontrollen dokumentieren effektive Engineregeln; Reject benötigt ein
korreliertes tatsächliches Bodylimit-Ergebnis und Streamreset. Der CRS-Helfer
prüft vorbereitete Quellen mit dem Repositoryprüfer und hasht expandierte Includes
vor und nach Ausführung. Der Preflight nutzt Traefiks `version`-Subkommando,
verlangt einen erfolgreichen exakten Versionstreffer und verifiziert ein
statisches ELF unabhängig vor Annahme der genauen statischen `ldd`-Diagnose.
Konfigurationsidentität allein belegt keinen Regeltreffer.

## Geänderte Dateien und Tests

Traefik `runtime_native_smoke.py`, `runtime_smoke.py`, Native-H2-Runner und
C-Observer; Lifecycle-Collector/-Stager/-Launcher/-Profil-Dispatch; Katalogauswahl
und Sentinelzeile; fokussierte Collector-, Staging-, Profil-, Modus-, MRC1-,
CRS-Identitäts-, H2-Response-Policy- und Hostruntime-Preflight-Tests. Gepaarte Guides und Variablenreferenzen
beschreiben die Nutzung. Öffentlicher Contract-Katalog und Spezialistenarchiv wurden aus ihren
Quellverträgen regeneriert.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `make check-documentation PYTHON=<Framework-Interpreter>` | 0 | Links, Sprachpaar-/Variablenreferenzen, 2.295 Repositorypfade und Change-Record-Vertrag bestanden | Framework-Kandidat, 2026-12-02 |
| `make check-no-crs-catalog check-framework-contract-catalog` | 0 | 169 Katalogfälle und generierter öffentlicher Katalog stimmten überein | Framework-Kandidat, 2026-12-02 |
| `update-test-archive.py --check` | 0 | Spezialistenarchiv stimmte mit erhaltenen Quelldefinitionen überein | Framework-Kandidat, 2026-12-02 |
| Fokussierte Framework-Unittests | 0 | 148 Tests bestanden, drei erwartete Skips; zwei integrierte Traefik-Collectortests bestanden | Framework-Kandidat, 2026-12-02 |
| `cc -std=c17 -Wall -Wextra -Werror -fsyntax-only` | 0 | Native-H2-Observer-Syntax mit Parent-Includepfaden bestanden | Framework-Kandidat, 2026-12-02 |
| Hostruntime-Preflight-Unittestmodul | 0 | 33 Tests bestanden, einschließlich negativer Versions- und statischer ELF-Fälle | Framework-Folgekandidat, 2026-12-02 |

## Sicherheitsauswirkung

Die Änderung stärkt die Zuordnung von Testevidenz. Sie führt keine Parent-
Security-Remediation durch und behauptet keine neue Produktfähigkeit.
Testobserver-Receipts erhalten das tatsächliche Engineergebnis. Dieser Record
enthält keine Rohbodys, Audit-Matchwerte oder Credentials. Lokale Sonar-CLI und
Hooks bleiben auf ausdrückliche Nutzeranweisung ausgesetzt; gehostete CI- und
SonarCloud-Anforderungen gelten weiter.

## Dokumentation und Runtime-Evidenz

Englische/deutsche Testing-/Evidence-, Variablen- und Protokollvorbereitungsguides
sowie gepaarte Recordindizes aktualisiert. Die Dokumentationsaufgabe erfasste
keine frischen realen Hostabnahmebelege. Frühere Receipts behalten ihre ursprüngliche
Revisionsbindung.

## Nicht ausgeführte Prüfungen

Frische kanonische Native-/MRC1-Hosts, Native-/Composite-H2-Hostkontrollen und
aktuelle Kandidaten-CI-/SonarCloud-Gates bleiben während der Umsetzung offen.
Lokale Sonar-Prüfungen entfallen gemäß Nutzeraussetzung. Generierte Ausgaben und fokussierte Diffprüfungen bestanden; frische Hosts und
finale Gesamtdiff-Lieferprüfungen stehen aus.

## Einschränkungen und Restrisiko

Dem positiven P4-Sentinel fehlt strukturierte nicht disruptive Hostevidenz;
er kann nicht promoviert werden. Der aktuelle streamende Native-Pfad committet
vor P4 bei EOS; ein reales P4-Body-Deny vor Commit mit nicht leerem Body bleibt
unqualifiziert. Profilgebundene H1-Kernabnahme zertifiziert weder den gesamten
Spezialistenkatalog noch H2. CRS-Requestkontrollen zertifizieren keine volle
P4-CRS-Abdeckung. Aktuelle Master-Cloudresultate analysieren diese uncommitteten
Framework-Änderungen nicht.

## Finaler Diff- und Review-Status

Der Framework-Kandidat ist uncommittet. Fokussierte Quell-, Generator- und
Dokumentationsvalidierung bestand; frische Hosts und exakte Head-Lieferprüfungen
stehen aus. Bei dieser Record-Aktualisierung gab es keinen Commit, Push, PR oder Merge.
