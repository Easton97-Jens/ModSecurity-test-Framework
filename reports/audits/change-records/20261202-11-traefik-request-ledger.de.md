# Änderungsnachweis

**Sprache:** [English](20261202-11-traefik-request-ledger.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-11-traefik-request-ledger |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 0fb60d393b38701da74554be4e040776d28bc96c |
| Issue oder Pull Request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation und Problemstellung

Die kanonische Traefik-Finalisierung lehnte echte gespeicherte HTTP-Clientbeobachtungen
ab, weil ihr Verkehrsledger ausschließlich das Envoy-Clientschema akzeptierte.
Ein echter Native-H1-Lauf erreichte die Hoststufe und stoppte anschließend an
dieser Validierungsgrenze.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Finalisierung für kanonische No-CRS-Läufe und gezielte Ledgertests.
Parent-Quellen und Gitlink bleiben unverändert; MRTS bleibt schreibgeschützt.
Die Grenze schützt Laufidentität, Payload-Abwesenheit und die Trennung von
beobachtetem Verkehr und Fallfreigabe.

## Akzeptanzkriterien

Begrenzte Native- und klassische MRC1-Produzentenfelder mit exakter kanonischer
Lauf-, Quell-, Connector- und Adapteridentität akzeptieren. Nicht deklarierte
Felder, ungültige Typen, fehlerhafte verschachtelte Sentinel-Metadaten und geänderte
Ledgerdigests ablehnen. Envoy-Anforderungen und unabhängige Fall-/Capability-Prüfung
erhalten.

## Untersuchte Alternativen

Traefik-Felder zur Envoy-Feldliste hinzuzufügen würde inkompatible Schemas mischen.
Ledgerprüfungen zu entfernen würde die Integritätsgrenze der Belege aufgeben.

## Implementierungsentscheidung

Nach explizitem Client-Belegtyp eine geschlossene Traefik-Variante auswählen.
Native- und forwardAuth-Formen besitzen getrennte Pflichtmetadaten. Identitäten,
Pfade, Digests, Zähler und Flags begrenzen sowie verschachtelte Sentinel-Identität
und Wire-Metadaten prüfen. Artefaktbytes, Audit und native Lifecycle-Zuordnung
prüft der Collector weiterhin unabhängig; ein Ledger belegt nur beobachteten Verkehr.

## Geänderte Dateien und Tests

`ci/checks/catalog/no_crs_baseline.py`, gezieltes Traefik-Ledgertestmodul,
generiertes Spezialtestarchiv sowie zweisprachiger Änderungsnachweis/Index.
Tests prüfen beide Adapter, Identitäts-/Typ-/Feld-/Digest-/Nested-Mutationen,
Envoy-Kompatibilität und fehlende Capability-Freigabe durch Clientbeobachtungen allein.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Lauf-ID oder freigegebener Belegpfad |
| --- | --- | --- | --- |
| Framework-eigenes Python: gezielte Ledger- und kanonische Collectortests | 0 | 21 Tests bestanden | Externer Tasklauf t07-resume-20261202 |
| Schreibgeschützte Prüfung des echten Native-H1-Quellledgers | 0 | Sieben echte Zeilen gegen kanonisches Manifest akzeptiert | canonical-native-final-b |

**Inventory-Folgekorrektur aus Hosted-CI.**

Der erste Lintlauf des PR-Heads wies dreizehn veraltete vorhandene Quelldigests
in `connector_suite/config/testing/active-cases.json` zurück. Der native Aufruf
`update-inventory-bindings.py --check` reproduzierte `INVENTORY_BINDINGS_DRIFT`;
`--apply` erneuerte ausschließlich vorhandene Framework-Hashfelder. Ausführungszeilen,
Fallauswahl, Quellmitgliedschaft und Default-Fallgrenze bleiben unverändert.
Das generierte Spezialtestarchiv wurde mit seinem eigenen Generator erneuert.

| Befehl | Exit-Code | Kurzergebnis | Lauf-ID oder freigegebener Belegpfad |
| --- | --- | --- | --- |
| `python -P connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --check` vor Korrektur | 1 | Dreizehn veraltete Quelldigests reproduziert | t07-resume-20261202/inventory-binding-plan.md |
| `python -P connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --apply` | 0 | Nur vorhandene Digestfelder erneuert | Derselbe Taskplan |

## Sicherheitsauswirkung

Unbekannte oder unbegrenzte Metadaten und falsche Identität werden weiterhin
abgewiesen. Rohe Bodies bleiben ausgeschlossen. Der Envoy-Validator bleibt für
seinen Belegtyp aktiv; Verkehrsbeobachtungen können weder bestandene Fälle noch
verifizierte Capabilities hinzufügen.

## Dokumentation und Runtime-Evidenz

Zweisprachige Nachweise erklären die Schemakorrektur. Gezielte Fixtures prüfen
die Validierung. Der echte Ledger des fehlgeschlagenen Laufs wurde gelesen, ohne
Originalbelege zu ändern; dies ist keine frische erfolgreiche kanonische Hostabnahme.

## Nicht ausgeführte Prüfungen

Gehostete CI/SonarCloud und frische Hostabnahme bleiben Integrationsaufgaben.
Lokale Sonar-CLI/Hooks sind gemäß ausdrücklicher Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Dies beweist weder P4-Precommit-Deny noch vollständige Laufzeitmatrizen oder
Produktionsreife. Die Prüfung verschachtelter Metadaten ersetzt keine Prüfung
der gespeicherten Artefakte und nativen Belege.

## Finaler Diff- und Review-Status

Begrenzter Quell-/Testdiff geprüft; Dokumentations-, Archiv- und Whitespace-Prüfungen
stehen im externen Ausführungsplan. Kein Push, PR oder Master-Merge durch diesen
Worker. Lokale Secrets-Analyse unter der Sonar-Aussetzung nicht ausgeführt.
