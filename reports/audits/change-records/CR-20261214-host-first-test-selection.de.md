# Change Record: CR-20261214-host-first-test-selection

**Sprache:** [English](CR-20261214-host-first-test-selection.md) | Deutsch

## Identität

| Field / Feld | Value / Wert |
| --- | --- |
| Change-ID | CR-20261214-host-first-test-selection |
| UTC | 2026-12-14 |
| Framework base | `07e233d3a5ca555845e28dca8ef43596d1c8412a` |

## Motivation und Problemstellung

Den Anteil echter Host-Anfragen im begrenzten Standard erhöhen, ohne Tests zu löschen oder Kompatibilität als nativen Lauf auszugeben.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur Auswahl, Ausführung und Berichte des Frameworks. Parent, Gitlink, MRTS, CI-Rechte, Sicherheitsprüfungen und Herkunftsprüfung bleiben unverändert.

## Akzeptanzkriterien

Der reine Host-Lauf wählt sechs gebundene Ausführungen mit zwölf Fällen ohne Konfigurationsprüfungen aus. Der Standard behält 100 Fälle. Zwei verschobene Tests bleiben auf Abruf ausführbar.

## Untersuchte Alternativen

Ein Umbenennen der Kompatibilitätsrouten würde die Abdeckung überzeichnen. Den kompletten nativen Lifecycle-Katalog automatisch laufen zu lassen würde seinen Nachweis- und Zeitplanvertrag ändern. Der explizite native Lauf bleibt bestehen.

## Implementierungsentscheidung

NGINX-H1-Allow/Deny in den bestehenden strengen No-CRS-Runner aufnehmen. Synthetische HAProxy/SPOP-Beobachtung und historisches Konfigurations-Ledger auf Abruf verschieben. Der Host-Lauf erfasst nach einem Fehler die übrigen Ergebnisse, ohne die Abschlussbewertung zu lockern.

## Geänderte Dateien und Tests

Inventar, Zulassung nativer Argumente, No-CRS-Dispatcher, Make-Ziel, regeneriertes Auswahlarchiv, Nutzerdoku und dieser zweisprachige Nachweis.

## Befehle und Ergebnisse

| Prüfung | Ergebnis |
| --- | --- |
| Prüfläufe für Quellbindungen und Auswahlartefakt | Bestanden |
| Zugelassene Auswahl und kanonischer NGINX-Plan | Sechs Host-Ausführungen, zwölf Fälle, Standard weiterhin 100; NGINX-Plan genau zwei Fälle |
| HAProxy/SPOP und Konfigurations-Ledger auf Abruf | Zwei bestanden, nichts übersprungen |
| Ausgewählter NGINX-Hostlauf | BLOCKED (77); Provisionierung lehnte Shell-Eigentümer oder Dateimodus ab, keine Anfrage ausgeführt |

## Sicherheitsauswirkung

Keine Security-Remediation. Quellbindungen, Fehlerweitergabe, Privilegiengrenzen und vorhandene Sicherheitsprüfungen bleiben erhalten.

## Dokumentation und Runtime-Evidenz

Englische und deutsche Doku trennt Konfigurationsprüfung, Kompatibilitäts-Smoke und nativen Lifecycle. Kein Laufzeit-PASS aufgezeichnet.

## Nicht ausgeführte Prüfungen

Kein vollständiger Sechs-Host-Lauf, kein P2–P4-Nachweis, kein kompletter Standardlauf und kein Framework-Gesamtlint auf dem geschützten gepinnten Runner.

## Einschränkungen und Restrisiko

Der Parent muss einen geprüften Framework-Commit übernehmen, bevor sich sein Standard ändert. Kompatibilitätsprofile bleiben darauf beschränkt. Native Host-Nachweise sind weiterhin nötig.

## Finaler Diff- und Review-Status

Entwurf zur Review. Der blockierte Host bleibt als solcher ausgewiesen. Nur Framework-Dateien sind betroffen.
