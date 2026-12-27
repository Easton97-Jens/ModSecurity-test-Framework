# Change Record

**Sprache:** [English](CR-20261211-nginx-h1-sequence-transport-evidence.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-h1-sequence-transport-evidence |
| UTC | 2026-12-11 |
| Framework-Basis | `6caa4cfc` |

## Motivation und Problemstellung

Der unabhängige Hardening-Leser verlangt kausale Transportevidenz. Bestehende native HTTP/1.1-Sequenzen halten sie in einzeln versiegelten Fallbelegen fest. Drei Strict-Kontrollen brauchten zusätzlich eine unabhängig belegte vollständige Folgeantwort.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft den NGINX-H1-Sequenzclient, den Hosttreiber, den Validator der originalen HTTP-Übertragung und den unabhängigen Transportleser.

## Akzeptanzkriterien

Öffne die genau zugeordneten NGINX-Sequenzbelege erneut mit ihrer Fall- und Quellenautorität. Binde jede Antwort an native Anfrage, Transaktion und abschließendes Cleanup. Bei Strict-Abbruch sind der ursprüngliche 200-Präfix, die Regelintervention und ein später vollständig übertragenes 200 auf einer eigenen Verbindung zu belegen.

## Untersuchte Alternativen

Normalisierte Ereignisse enthalten die HTTP-Rahmung des Clients nicht. Versiegelte Originalsequenzen ermöglichen die Prüfung von Framing und nativer Zuständigkeit durch beide Leser.

## Implementierungsentscheidung

Vier Strict-Sequenzen erfassen jeweils zwei Anfragen und Antworten mit getrennten Sockets und gemessenen Zeitgrenzen. Der Validator prüft die unvollständige Erstantwort und parst die Folgeantwort unabhängig. Der Hardening-Leser öffnet die bestehenden geschlossenen Sequenzfälle und erhält den generischen Transportvertrag für die übrigen Fälle.

Das Strict-Access-Log hält die tatsächlich gemessene Worker-PID als Zahl fest. Die NGINX-Common-Prüfung kennt den geprüften lokalen P4-Pfad für die erste vollständige Chain und prüft seine Zulassung, den Abschluss und die direkte Fortsetzung beim Streaming.

## Geänderte Dateien und Tests

Sequenzclient, Hosttreiber, Validator für versiegelte Sequenzen, Hardening-Prüfer und gezielte Regressionstests wurden geändert.

## Befehle und Ergebnisse

45 gezielte Client- und Treibertests sowie 29 Tests des Sequenzvalidators bestanden. Der unabhängige Leser öffnete die 17 bestehenden Sequenzbelege aus dem privaten H1-Lauf erneut. Für die Strict-Wire-Belege ist ein neuer Hostlauf erforderlich.

## Sicherheitsauswirkung

Der Leser prüft Revisionsautorität, Original-Hashes, bekannte Fallidentität und das genaue Transaktions-Cleanup. Der kanonische Bericht enthält Hashes und abgeleitete Werte.

## Dokumentation und Runtime-Evidenz

Das private r3-Bundle hält die ursprüngliche H1-Hostevidenz fest. Die Strict-Client-Regression verwendet zwei echte Loopback-Sockets mit Kontrolle der originalen Antwortbytes.

## Nicht ausgeführte Prüfungen

Die native Strict-Abnahme am Host und der vollständige gepinnte H1-Lauf werden separat verfolgt.

## Einschränkungen und Restrisiko

Für die beiden Phase-1-Fälle für Drop und Abort braucht der aktuelle Engine-Pin ein eigenständiges Drop-Signal.

## Finaler Diff- und Review-Status

Der Change Record begleitet den Framework-PR und seine Prüfungen am aktuellen Head.
