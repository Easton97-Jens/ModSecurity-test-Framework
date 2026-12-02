# Den ausgewählten nativen HTX-Fall mit kleingeschriebenem Header ausführen

**Sprache:** Deutsch | [English](20261202-02-haproxy-htx-lowercase-header.md)

## Identität

| Field | Value |
| --- | --- |
| Change ID | 20261202-02-haproxy-htx-lowercase-header |
| UTC date | 2026-12-02 |
| Framework base revision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation und Problemstellung

Die Katalogoperation `case_insensitive_header_name` wurde vom kompakten HTX-Hostrunner nicht aufgerufen. Die vorhandene Core-Deny-Anfrage mit großgeschriebenem Header belegt diese Operation nicht.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-HTX-Hostharness, begrenzter Metadatenhelper, enges Mapping nativer Summaries im Collector und fokussierte Regressionen. Parent-Produktquellen und MRTS bleiben unverändert; Parent-Gitlink: unverändert.

## Akzeptanzkriterien

Exakten kleingeschriebenen Header und Katalog-URI an den nativen Host senden; legitime Kontrolle erfolgreich und keine Zielanfrage am Upstream; HTTP403 an native Phase1/Regel1100001 und eigene Transaktion binden. Fehlenden oder fremden Clientfingerprint, Transaktion oder Regel zurückweisen.

## Untersuchte Alternativen

Ein Umbenennen der Core-Anfrage würde den ausgewählten Vertrag nicht ausführen. Ein HTTP-Transaktionsheader ersetzt keine native Host-Streamidentität. Dieser Slice ergänzt eine unabhängige Anfrage.

## Implementierungsentscheidung

Die Zielanfrage läuft nur bei Auswahl ihres exakten Falltokens. Eine unabhängige legitime Anfrage erhöht zuerst die Stream-ID des frischen Hosts; so bleibt das Ziel vom separaten Core-Deny-Prozess unterscheidbar. Die Kontrolle nutzt ein getrenntes Upstreamprofil; für das Ziel bleibt die Null-Upstream-Prüfung bestehen. Ein SHA256-Fingerprint bindet Methode, URI und Headerliste einschließlich Groß-/Kleinschreibung ohne Werte aufzubewahren. Der Eventhelper prüft ihn vor der Projektion des echten nativen Deny-Logs. Der Collector verlangt das benannte Summaryfeld und die passende native Transaktion; der Normalizer prüft weiter Regel, Phase und Eventidentität. Der Katalog verlangt nun die fünf bereits im YAML geforderten Eventmetadaten; zuvor konnte eine Summary ohne passendes Event bestehen. Receipt-Funktionen bleiben unverändert.

## Geänderte Dateien und Tests

HTX-Shell/Helper, Katalogmetadatenanforderung, natives Summarymapping im Collector und Helper-/Collectorregressionen; nativ regenerierte Inventarbindungen/Archiv. Negativtests weisen fehlende oder geänderte Requestfingerprints sowie fremde Transaktion/Regel/Phase zurück. Neue Spezialregressionen bleiben auf Abruf; die Defaultauswahlzahl bleibt unverändert.

## Befehle und Ergebnisse

Fokussierte Helper-/Collectorklassen: 75 Tests,72bestanden und3bestehende Gitlink-Skips, Exit0. Shellsyntax bestanden. Finale Validierung und Hostergebnis stehen im Koordinationsbericht; dieser Record behauptet noch keinen Host-PASS.

## Sicherheitsauswirkung

Keine Validierung oder Produktkontrolle wird geschwächt. Der neue Fingerprint bewahrt nur Digestmetadaten. Geschlossene Eventprojektion und vorhandene Artefaktcontainment bleiben erhalten.

## Dokumentation und Runtime-Evidenz

Gepaarter englischer/deutscher Record. Sieben verwandte ausgewählte Fälle bleiben offen: transaction_id_present, transaction_id_generated_or_fallback, phase1_transaction_id, multiple_headers, duplicate_header_names, empty_header_value und log_only. Ihre nicht disruptiven Matches benötigen einen separat geprüften Auditproducer mit Korrelation; native Hostlogs/-events lassen solche Entscheidungen derzeit aus. Der Titel zum gelieferten Transaktionsbezeichner muss zudem mit der produktseitigen Streamidentität abgeglichen werden.

## Nicht ausgeführte Prüfungen

Kein vollständiges test-active, CRS, Cloudanalyse, Push, PR oder Merge wird behauptet. Lokale Sonarprüfung/Hooks entfallen gemäß ausdrücklicher Nutzeranweisung.

## Einschränkungen und Restrisiko

Dieser Slice deckt einen ausgewählten HTX-H1-Fall ab. Er qualifiziert keine Geschwisterprofile, schließt die sieben auditabhängigen Fälle nicht und belegt keine vollständige Lifecycle-Abnahme.

## Finaler Diff- und Review-Status

Framework-Slice auf36af61b0. Review und echte Hostvalidierung des exakten Revisionsstands bleiben vor Auslieferung erforderlich.
