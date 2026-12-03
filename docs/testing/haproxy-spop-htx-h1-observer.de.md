# On-demand HAProxy-SPOP/HTX-H1-Observer

**Sprache:** Deutsch | [English](haproxy-spop-htx-h1-observer.md)

`make on-demand-haproxy-spop-htx-h1 ON_DEMAND_TESTS=1` wählt die benannte Route `haproxy_spop_h1_observer_v1`. Sie führt den vorhandenen H1-Testobserver mit ausdrücklich vorbereiteten nativen HTX- und SPOP-Observer-Builds aus, nimmt das Originalreceipt auf, kopiert es durch Rohcollector und kanonischen Finalizer und führt danach `validate --check all` aus. Das gewählte Hostprofil ist `spop-htx-h1-test-observer`; die Artefakthülle ist `generic`.

Der Target verlangt saubere Quellcheckouts und originale Manifeste von `ci/provisioning/prepare-haproxy-h2-test-build.py` sowie `ci/provisioning/prepare-haproxy-spop-h2-test-build.py` für genau die gewählten Parent-/Framework-Revisionen. Diese Observer-Builder liefern die vorhandenen transportneutralen Owner-Zeugen, die H1 verwendet. Der Target provisioniert oder baut keine nativen Komponenten neu. Ursprüngliche Buildverzeichnisse, Binaries, transformierte Quellen und gepinnte Bibliothek müssen zur Validierung erhalten bleiben.

Vor dem Parent-Aufruf mit ausdrücklichem Framework-Pfad und Interpreter sind diese laufbezogenen Eingaben zu setzen:

| Eingabe | Bedeutung |
| --- | --- |
| `HAPROXY_SPOP_H1_HTX_MANIFEST` | Absolutes originales HTX-Observer-Buildmanifest |
| `HAPROXY_SPOP_H1_SPOA_MANIFEST` | Absolutes originales SPOP-Observer-Buildmanifest |
| `HAPROXY_SPOP_H1_SOCKET_ROOT` | Frisches kurzes privates Socketverzeichnis; längster Fallsocketpfad muss unter 100 Bytes bleiben |
| `NO_CRS_RUN_ID` | Frische Laufidentität |
| `RUNTIME_RUN_ROOT` | Externe Basis für rohe Runtimebelege |
| `RUNTIME_LOG_ROOT` | Getrenntes Geschwisterverzeichnis der Runtimebasis |
| `EVIDENCE_ROOT` | Externe kanonische Evidenzbasis |

Die konfigurierten externen Verified-Run-Wurzeln und der erforderliche echte Host-Ausführungskontext sind zu verwenden. Jedes ausgewählte Raw-/Canonical-/Socket-/Log-Laufverzeichnis muss frisch sein. Das Profil weist widersprüchliche Full-Lifecycle-/Fünf-Connector-/H2-Auswahlen sowie fehlende oder fremde Buildmanifeste vor der Hostausführung ab.

Der Observer wählt fünf ausdrückliche H1-Fälle: P1-Header-Deny, P2-Body-Deny, P3-Response-Header-Deny, P4 Safe und P4 Off. Jeder hat eine getrennte legitime Folgeanfrage. P1 verwendet genau `X-Modsec-Smoke: block` und Regel 1100001; P2 verwendet den begrenzten Request-Body-Marker und Regel 1100101. Der originale Wirestatus muss mit derselben SPOP-Transaktion sowie Enginephase und Regel übereinstimmen. Das abgewiesene Ziel darf im Upstreamreceipt nicht vorkommen und braucht einen unbeanspruchten HTX-Kontextabbau ohne Response-Lease oder Companion-Claim. Seine legitime Folgeanfrage muss ihren eigenen originalen Join SPOP-UUID → Handlehash → Lease → HTX-Claim/Response samt Cleanup abschließen. P3 und P4 Safe bewahren ihre originalen Response-Joins derselben Transaktion.

Das Receipt zeichnet die zwei Requestkontrollen und drei Response-Joins erst nach Wiederöffnung aller fünf Originalfälle als getrennte gemessene Verpflichtungen auf. Der kanonische Plan erhält acht noch unerfüllte bestehende H1-Verpflichtungen. **Kein kanonischer Fall wird PASS; der Gesamtstatus bleibt NOT_EXECUTED.** Strict und Reject bleiben offen. Sie benötigen einen begrenzten Parser für unvollständige H1-Antworten sowie getrennte Originalprüfungen der Postcommit-Aktion und des Verbindungsendes; der Client für vollständige Entities in diesem Schnitt kann sie nicht abnehmen. P4 Off verwendet die wirksame Hostkonfiguration `phase4-mode off` mit derselben disruptiven Ownerregel und originalem Owner-EOS; der Host darf keine terminale Interventionsaktion ausgeben, muss die vollständige Zielentity weiterleiten und eine legitime Folgeanfrage auf derselben H1-Verbindung abschließen. Die partielle Messung verlangt die Off-Identität und dieselbe originale Präfixbarriere. Das P4-Safe-Ziel sendet zusätzlich einen festen Antwortbodypräfix und hält die verbleibenden Entitybytes zurück, bis der H1-Client genau diesen Präfix beobachtet. Die aufbewahrte Clientbeobachtung und unabhängige Upstreambarriere müssen Zielpfad, Clientport, Präfixlänge/-hash und monotone Reihenfolge binden: Präfix senden, Clientbody beobachten, Rest freigeben, EOS senden. Fehlende, fremde, vertauschte oder nur als Boolean projizierte Belege scheitern. Erst ein originales Fünffall-Hostreceipt dieser Quellrevision kann First Byte vor EOS zur partiellen gemessenen Safe-Pflicht ergänzen. Nach einer Quelländerung sind frische native Builds und ein neues originales Fünffall-Hostreceipt erforderlich, bevor Runtime-Evidenz vorliegt; Unit-Fixtures allein messen kein Hostverhalten. Das Profil erhält `test_only_observer` und verändert die aktive Auswahl von 80 Ausführungen und 100 Fällen nicht.

Kanonische Ausgabe ist `EVIDENCE_ROOT/haproxy/NO_CRS_RUN_ID`. Die geschlossene Originalmenge liegt unter `inventory/spop-h1-observer`; spätere `validate --check all`-Aufrufe wählen für diese benannte Route die kopierte wirksame Capability-Datei und öffnen aufbewahrte Originale erneut. Die ursprünglichen nativen Buildbäume bleiben erforderlich, auch wenn wegwerfbare Runtimeoriginale oder Rohkopien entfernt wurden.

Die Voraussetzung für begrenztes Parsing unvollständiger Antworten unterscheidet Peer-EOF und Verbindungsreset für einen nichtleeren Teil einer HTTP-200-Content-Length-Antwort. Mehrdeutiges Framing wird abgewiesen; der Parser bestätigt keine Intervention. Strict-/Reject-Erfassung, Zuordnung der ursprünglichen Postcommit-Aktion und native Hostfälle bleiben offen; der vorhandene Client für vollständige Antworten ruft diesen Helfer noch nicht auf.
