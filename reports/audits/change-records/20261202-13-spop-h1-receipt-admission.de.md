# Originale SPOP-H1-Observer-Receipts mit ausdrücklichen Lifecycle-Lücken aufnehmen

**Sprache:** Deutsch | [English](20261202-13-spop-h1-receipt-admission.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-13-spop-h1-receipt-admission |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `74b440e2` |
| Issue oder Pull Request | Folgearbeit zu Framework-PR #220 |

## Motivation und Problemstellung

Der H1-Observer besitzt originale Companion-Verknüpfungen für P3 und P4 Safe, aber keine geschlossene Aufnahmeschnittstelle für einen künftigen kanonischen Importer. Eine einfache PASS-Summary belegt die übrigen Lifecycle-Verpflichtungen nicht.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework-Paket ergänzt eine vorgelagerte Aufnahme-API und CLI. Parent-Quelle, Gitlink und MRTS bleiben unverändert. Die Observer-Identität bleibt `test_only_observer`.

## Akzeptanzkriterien

Nur das ausdrückliche Profil `haproxy_spop_h1_observer_v1` und ein festgelegter originaler SHA256 werden akzeptiert. Der Originalbeleg muss erneut bestehen. Fehlende P1/P2-Deny-Kontrollen, Strict, Off, Reject und First Byte bleiben NOT_EXECUTED; canonical_import bleibt NOT_EXECUTED.

## Untersuchte Alternativen

Ein generischer nativer HTX-Fall oder die Promotion der Combined-Hostsummary würde die originale Observer-Grenze verlieren. Eine vollständige kanonische Route erfordert eine spätere Schema-/Collector-/Finalizer-Integration.

## Implementierungsentscheidung

Der vorhandene Validator der aufbewahrten Originale wird aufgerufen, seine gemessenen Verknüpfungen werden erhalten und jede fehlende Verpflichtung wird ausdrücklich ausgegeben. Der Gesamtstatus dieses vorgelagerten Vertrags ist immer NOT_EXECUTED.

## Geänderte Dateien und Tests

`modsecurity_test_framework/haproxy_spop_h1_admission.py` und fokussierte Tests mit vollständigen Originaldateien, neu versiegelter Korruption von Transaktion/Handle/Lease/Regel/Cleanup/Quelle sowie gültigen Kontrollen; generiertes Archiv und dieser EN/DE-Eintrag.

## Befehle und Ergebnisse

Vier fokussierte Aufnahmetests bestanden. Observer-Regression, Generatorprüfungen und Dokumentation werden getrennt im Ausführungsplan erfasst.

## Sicherheitsauswirkung

Ein Aufrufer kann dieser API keine abgeleiteten PASS-Fakten übergeben. Der Originalvalidator bleibt maßgeblich; unvollständige Lifecycle-Ansprüche werden nicht PASS.

## Dokumentation und Runtime-Evidenz

Dieser Eintrag besitzt eine vollständige Begleitübersetzung. Aufnahmetests und CLI erzeugen keinen frischen nativen Hostbeleg.

## Nicht ausgeführte Prüfungen

Für diesen Meilenstein wurden kein nativer Build, Host, vollständiger aktiver Satz, CI oder Cloud-Analyse ausgeführt. Lokale manuelle Sonar-Prüfung und Hooks bleiben durch Nutzeranweisung ausgenommen.

## Einschränkungen und Restrisiko

Kanonische NoCRS-Schemas, benannte Auswahl, Shelldispatch, Collector für aufbewahrte Kopien und Finalizer-/validate --check all-Integration bleiben unvollständig. Dieses Modul ist eine geprüfte erste Grenze, kein kanonisches Lifecycle-Ergebnis.

## Finaler Diff- und Review-Status

Vor Integration ist ein fokussierter Diffreview erforderlich. Das aktive Inventar bleibt bei 80 Ausführungen/100 Fällen; diese Aufnahme bleibt Opt-in.
