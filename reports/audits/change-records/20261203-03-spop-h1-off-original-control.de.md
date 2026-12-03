# Originale SPOP-H1-P4-Off-Kontrolle bewahren

**Sprache:** Deutsch | [English](20261203-03-spop-h1-off-original-control.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-03-spop-h1-off-original-control |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `9c286fc269e673eea523e7329030f570a8bdee40` |
| Issue oder Pull Request | Framework PR #220 Nacharbeit |

## Motivation und Problemstellung

Der originale H1-SPOP/HTX-Observer hatte keinen P4-Off-Fall. Eine vollständige Safe-Antwort beweist nicht, dass Off die Hostintervention unterdrückt und zugleich dieselbe Ownertransaktion und Regelauswertung erhält.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-H1-SPOP-Observer, begrenzte Originalreceiptaufnahme, semantische Negativtests und zweisprachiger Leserleitfaden. Parentproduktquellen und -gitlink bleiben unverändert; MRTS bleibt schreibgeschützt. Frühere Quellrevisionen liefern keinen nativen Off-Beleg für diese Änderung.

## Akzeptanzkriterien

Ein expliziter fünfter Originalfall verlangt die exakte Konfiguration `phase4-mode off`, die disruptive Owner-EOS-Regel1100301 derselben Transaktion, kein terminales Hostinterventionsoutcome, vollständigen Zielbody und eine vollständige legitime Folgeanfrage auf derselben H1-Verbindung. Der First-Byte-Präfix des Ziels muss vor Restfreigabe und EOS beobachtet werden. Retention öffnet sämtliche Originalfälle und Quellen erneut; projizierte oder neu versiegelte Verfälschungen scheitern. Kanonischer Status bleibt NOT_EXECUTED mit null PASS.

## Untersuchte Alternativen

Ein ausbleibender Hostblock allein könnte auch bedeuten, dass die Engineregel nie lief. Ein Safe-Beleg ersetzt weder die Off-Konfiguration noch ihr unterdrücktes Hostoutcome. Strict und Reject benötigen einen eigenen begrenzten Parser für unvollständige H1-Antworten sowie originale Postcommit-Aktions- und Verbindungsendeprüfungen; sie bleiben in diesem Quellschnitt offen.

## Implementierungsentscheidung

`phase4_off` ergänzt die geschlossene originale Observerfallliste. Bestehende Regel und Request-/Ownerlease-/HTX-Join bleiben erforderlich; genau zwei Request-Pass-Entscheidungen sind zulässig, während das originale Owner-EOS weiterhin die disruptive P4-Entscheidung aufzeichnet. Jedes Interventionsoutcome oder jeder Postcommitfehler im nativen Hostlog wird verworfen. Der Parser für vollständige Antworten und die explizite Folgeanfrage auf derselben Verbindung verhindern, dass ein Abbruch oder eine Ersatzverbindung Off erfüllt. Die originale First-Byte-Barriere wird für diesen Fall mitverwendet. Admission zeichnet nur den partiell gemessenen Off-Join auf und erhält Strict/Reject als offen.

## Geänderte Dateien und Tests

Observerkonfiguration/-lauf/-prüfung, partielle Admission, Originalfixture und neu versiegelte semantische Negativtests, zweisprachiger Leitfaden und generiertes Archiv. Negativfälle behandeln für Off geliehene Safe-Konfiguration oder -Outcomes, terminale Hostaktion, fehlendes/fremdes/doppeltes Owner-EOS, unvollständige oder geänderte Zielentity, Ersatzverbindung für die Folgeanfrage, fehlendes Cleanup und verletzte First-Byte-Freigabereihenfolge.

## Befehle und Ergebnisse

Der Frameworkinterpreter führte über `rtk bypass` die vier H1-Observer-/Admission-/Retention-/Dispatchmodule aus: **38/38 PASS** in19.694s, Exit0. Inventarquellbindungen und Vertragskatalog wurden mit Exit0 geprüft. Archivgenerierung und `--check` endeten0; es ergänzt genau vier On-demand-Testdefinitionen (8907→8911) und verändert nur die beiden Testquellbindungen. Das aktive Inventar bleibt bytegleich80 Ausführungen/100 Fälle. Vollständiges `make check-documentation` endete0 mit398 EN/DE-Paaren; `git diff --check` endete0. Die übernommenen Off-Tests bestanden vor Ergänzung der semantischen Negativfälle ebenfalls36/36; deren Log bleibt separat erhalten.

## Sicherheitsauswirkung

Der Off-Beleg verlangt, dass Engineauswertung und unterdrückte Hostintervention dieselbe Originaltransaktion beschreiben. Anforderungen an Quellen, Manifeste, Wire, Ownerlease, Cleanup und legitimen Verkehr bleiben erhalten. Der neue Responsefall kann kein kanonisches Lifecycleergebnis promovieren.

## Dokumentation und Runtime-Evidenz

Der EN/DE-Leitfaden beschreibt den partiellen Off-Vertrag, die originale First-Byte-Barriere und offene Strict-/Rejectlücken. Für diese Quellrevision wurde kein nativer Build oder Connectorhostlauf ausgeführt; Validierungsfixtures belegen keine native Unterstützung.

## Nicht ausgeführte Prüfungen

Native Builds/Hosts, aktive Suite, Push, Merge und lokale Sonar-Analyse/-Hooks wurden nicht ausgeführt. Die neue Quelle benötigt frische quellgenaue Builds und ein originales Fünffall-Hostreceipt, anschließend unabhängigen Review und aktuelle CI-/Cloudabnahme.

## Einschränkungen und Restrisiko

Kanonischer Lifecyclestatus bleibt NOT_EXECUTED mit null PASS. Strict und Reject bleiben offen. Ein Clientparser, der eine vollständige Content-Length-Entity verlangt, kann ihre beabsichtigte unvollständige Antwort beziehungsweise Verbindungsbeendigung nicht klassifizieren. Diese Änderung liefert nur den Off-Quellvertrag und dessen geprüften Validator.

## Finaler Diff- und Review-Status

Der begrenzte Quell-/Test-/Generator-/Dokumentationsdiff wurde geprüft; die erforderlichen lokalen Checks bestanden. Unabhängiger Review, quellgenaue native Builds und Hostabnahme bleiben Koordinatorschritte.
