# Änderungsnachweis

**Sprache:** Deutsch | [English](20261129-01-traefik-native-h1-phase4-modes.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | `20261129-01-traefik-native-h1-phase4-modes` |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue oder Pull Request | Lokale Chat-07-Arbeit, keine Lieferung beauftragt |


Die Liefervorbereitung verwendet Framework-master `e69e60b36fd754f64388b8c631f6492853a19dbe`. Die hier genannten Host-Receipts entstanden auf der früheren Entwicklungsbasis `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` mit den protokollierten lokalen Änderungen. Ihre ursprüngliche Quell-/Revisionsbindung bleibt erhalten; sie sind historische Diagnosebelege und qualifizieren keinen neuen sauberen Liefercommit. Der aktuelle Liefercheckout wiederholt fokussierte lokale Vertrags-, Inventar- und Dokumentationsprüfungen.


## Motivation und Problemstellung

Der native H1-Smoke wählt Safe und führt Strict nicht aus. Seine Ergebnisse qualifizieren Off oder Strict nicht. Ein expliziter Modus benötigt übereinstimmende Dienst-/Plugin-Konfiguration, einen nativen Body-Regeltreffer, den Drahtabschluss und eine gesunde Kontrollanfrage.

## Betroffene Komponenten und Sicherheitsgrenzen

Der native Traefik-Runtime-Runner und seine gezielten Python-Tests gehören dem Framework. Das native Middlewareverhalten ist eine externe Parent-Abhängigkeit. Der Parent-Gitlink bleibt unverändert und MRTS bleibt lesend.

## Akzeptanzkriterien

- Ein explizites `TRAEFIK_NATIVE_PHASE4_MODE` akzeptiert genau `off`, `safe` oder `strict` und konfiguriert Engine und Plugin.
- Ein nicht disruptiver P4-Body-Sentinel und die späte Deny-Regel treffen nativ auf ihren eigenen Transaktions-IDs.
- Clientframing, Bytezahl, Digest, erstes Byte vor Upstream-EOS und Folgeergebnis werden unabhängig beobachtet.
- Off/Safe erhalten die vollständige Entity und eine Folgeanfrage derselben Verbindung. Strict verlangt unvollständiges Chunkframing und Erholung auf einer frischen Verbindung.
- Explizite Receipts bleiben diagnostisch. Ohne Variable bleibt der bestehende Safe-Lifecycle ausgewählt.

## Untersuchte Alternativen

Die synthetische Safe-Finalisierung würde Strict falsch beschreiben. Eine vollständige Content-Length-Entity mit anschließendem Close als Truncation auszulegen würde die Clientwirkung übertreiben. Die explizite Probe verwendet deshalb ein eigenes Receipt und eine gechunkte Strict-Antwort.

## Implementierungsentscheidung

Der explizite Modus ergänzt einen privaten Regelwrapper mit nativem Serial/H-Audit und Regel `1100399`. Die Auditprüfung verlangt Regel-ID und Unique-ID der Transaktion in derselben Zeile. Die reale Antwortfixture hält EOS zurück, bis der Client sein erstes Bodybyte erhält. Strict verwendet eine durch Close begrenzte Upstreamantwort, damit Traefik den Chunkabschluss besitzt. Payloads werden gezählt und gehasht, ohne Bodyartefakte abzulegen. Das Receipt erfasst Modus, Quell-/Artefakthashes und Cleanup. CRS und kanonische Safe-Evidenzausgabe werden für diesen Diagnosepfad abgewiesen.

## Geänderte Dateien und Tests

- `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py` ergänzt explizite Modusdiagnostik.
- `connector_suite/modsecurity_connector_tests/test_traefik_native_phase4_modes.py` prüft Modusbindung, Auditidentität, reale HTTP-Barrieren/Keepalive und positive/negative Strict-Abschlüsse.
- Dieses EN/DE-Nachweispaar dokumentiert die Framework-Änderung.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| Gezieltes `python -B -m unittest ...test_traefik_native_phase4_modes.TraefikNativePhase4ModesTest` mit expliziten Connector-/Testroots | 0 | Fünf Tests bestanden. Lokale HTTP-Fixtures prüfen die Probe, keine Traefik-Fähigkeit. | `t07.AgO4VxCY/framework-h1-tests` |
| Bestehende native Local-Plugin-Testklasse direkt mit `unittest` ausgewählt | 1 | 50 bestanden, zwei veraltete Parent-Quellassertionen fehlgeschlagen: zehn erwartete statt elf Konfigurationsfelder und ein fehlender alter Listenerhookname. | lokale Taskvalidierung |
| Native Local-Plugin-Auswahl auf Modulebene | 1 | Der geprüfte Runnerdigest weist den geänderten Runner zurück. Der Coordinator erzeugte anschließend die geprüften Bindings und das Spezialarchiv neu; beide Prüfungen bestehen. | lokale Taskvalidierung |
| Explizite reale Hostdiagnostik für `off`, `safe`, `strict` | jeweils 0 | Native Audittreffer für Deny `1100301` und Sentinel `1100399`, Drahtwirkung, Folgeanfragen und gestoppte Prozesse. | `t07.AgO4VxCY/native-h1-mode-{off,safe,strict}` |

## Sicherheitsauswirkung

Die neue Prüfung weist einen Regeltreffer einer fremden Transaktion und eine vollständige Entity als Strict-Erfolg ab. Ein Strict-Reset kann nach allen Nutzbytes erfolgen. Die beobachteten 55/55 Bytes belegen weder Zurückhalten noch Vertraulichkeitsschutz.

## Dokumentation und Runtime-Evidenz

Das Nachweispaar dokumentiert die Opt-in-Variable und Evidenzgrenzen. Die realen Hostdiagnosen verwenden gepinntes Traefik 3.7.17 und einen echten Common/libmodsecurity-UDS-Dienst gegen task-eigene Parent-Quellen. Dies ist explizite externe Runtimevalidierung, keine Framework-Promotion und kein kanonisches P1–P4-Receipt.

## Nicht ausgeführte Prüfungen

Repositoryweites Lint, aktuelles CI, kanonischer Abschluss, H2, CRS, Engine-Limit-/MIME-Varianten und P4 vor Commit liegen außerhalb dieses gezielten Patches. Das konfigurierte Framework-Venv fehlte. Der Parent-Agent wählte den vorhandenen gepinnten Framework-Interpreter unter dem externen, vom Coordinator ausgewählten Framework-Interpreter für gezielte Prüfungen.

## Einschränkungen und Restrisiko

Der Regelwrapper hasht Basisdatei und Wrapper, keinen transitiven Includeabschluss. Die Diagnose erwartet natives Serial/H-Auditformat. Die geprüften Quellbindungen und das Spezialarchiv wurden neu erzeugt; beide Prüfungen bestehen. Kanonische Lifecycleintegration und die verbleibenden Modus-/Transportfälle bleiben offen. Off erfordert die Parent-Korrektur des nativen Parsers.

## Finaler Diff- und Review-Status

Der Patch liegt ohne Commit in einem isolierten Framework-Klon. Push, PR, Merge, Parent-Gitlink- und MRTS-Änderung erfolgten nicht. Der Coordinator übernahm den Patch in den isolierten Framework-Checkout. Der Abgleich mit kanonischer Evidenz steht aus.
