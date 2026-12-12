# Auf den Envoy-H2-ext_proc-Dienst warten

**Sprache** | [English](CR-20261212-envoy-h2-service-readiness.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-envoy-h2-service-readiness |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `b24dbe7981f9e067e9f1445f165ff5819668b7da` |

## Motivation und Problemstellung

Der echte Envoy-ext_proc-H2-Adapter startete Dienst und Envoy unmittelbar
nacheinander und wartete nur auf den Downstream-Listener von Envoy. Ein Lauf
mit exakt gebundenen Quellen handelte TLS 1.3 und ALPN h2 aus, erhielt bei
der ersten Nachbaranfrage aber HTTP 500: Envoy konnte den Dienst nicht
erreichen. Cluster und Dienst verwendeten denselben Loopback-Port. Das
Cleanup bestand.

## Betroffene Komponenten und Sicherheitsgrenzen

Geändert werden der Framework-eigene H2-Hostadapter und seine gezielten Tests.
Parent-Produktcode, das gepinnte Envoy-Binary, der Dienstbuild, Wire-Orakel,
Timeouts und Cleanup-Regeln bleiben eigene Grenzen. Die Parent-Revision
`ef831c055074de9d2806ad9cafc8eeecd1b54777` ist eine externe Testeingabe.

## Akzeptanzkriterien

Vor dem Envoy-Start mit der vorhandenen begrenzten Prozess-/TCP-Prüfung auf
den Dienstlistener warten. Ein verzögerter Listener darf keinen vorzeitigen
Envoy-Start auslösen; ein beendeter Dienst muss ihn verhindern. Die echten
H2-Fälle behalten TLS-/ALPN-, native Korrelations-, Stream- und Cleanup-Prüfungen.

## Untersuchte Alternativen

Eine feste Pause würde den Wettlauf verdecken, aber keinen Listener belegen.
Längere H2-Fristen oder die Annahme von HTTP 500 würden Nachweise schwächen.

## Implementierungsentscheidung

Direkt nach Dienststart `wait_host_listener(service_port, processes)` aufrufen.
Der Helper besitzt bereits eine endliche Wiederholungsgrenze und verwirft
vorzeitig beendete Kinder. Der Composite-H2-Adapter nutzt dieselbe Reihenfolge.

## Geänderte Dateien und Tests

`envoy_h2_acceptance.py` wartet auf den Dienst. Zwei Tests in
`test_envoy_h2_acceptance.py` prüfen verzögerte Bereitschaft und Dienstausfall.
Das Framework-eigene Spezialarchiv wurde aus den Testdefinitionen neu erzeugt.

## Befehle und Ergebnisse

Gezielte Regression: 2/2 bestanden. Vollständiges Envoy-H2-Vertragsmodul:
19/19 bestanden. Ein diagnostischer Hostlauf auf dem geänderten Arbeitsbaum
erzielte 10/10 Fall-PASS in Safe, zusätzlichem P2-Allow, Off und Strict;
alle vier Läufe meldeten Cleanup PASS. Die Receipts kennzeichnen den
Framework-Arbeitsbaum als geändert und qualifizieren kein finales Revisionspaar.
Ein anschließender sauberer Commit-Kandidat bestand dieselben zehn Fälle mit
Cleanup PASS; die Prüfung des finalen PR-Heads folgt nach der Archivaktualisierung.

## Sicherheitsauswirkung

Der Dienst muss vor Envoys Testverkehr tatsächlich lauschen. Bestehende
Timeouts, Fehlerpfade, native/Client-Belegverknüpfungen und Cleanup bleiben
verpflichtend.

## Dokumentation und Runtime-Evidenz

Laufbezogene Receipts bleiben außerhalb des Repositorys. Die spätere
Hostqualifikation auf einem festen Commit wird getrennt nachgewiesen.

## Nicht ausgeführte Prüfungen

Die vollständigen H1-/H2-/H3- und Gesamtinventare sind eigene Arbeiten. Dieser
Change Record qualifiziert sie nicht.

## Einschränkungen und Restrisiko

Die diagnostischen Hostreceipts belegen noch keine finale Revision. Produkt-
und Betreiberanforderungen der übrigen Profile bleiben offen.

## Finaler Diff- und Review-Status

Der gezielte Fix erhält den vorhandenen begrenzten Readiness-Helper und alle
H2-Orakel. Framework-PR-Review und Prüfung des exakten Heads sind eigene Gates.
