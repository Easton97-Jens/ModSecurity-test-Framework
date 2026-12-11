# On-demand HAProxy-SPOP/HTX-H1-Observer

**Sprache:** [English](haproxy-spop-htx-h1-observer.md) | Deutsch

`make on-demand-haproxy-spop-htx-h1 ON_DEMAND_TESTS=1` wählt die benannte Route `haproxy_spop_h1_observer_v1`. Ihr Hostprofil ist `spop-htx-h1-test-observer`; die Artefakthülle ist `generic`. Sie führt einen nativen Observer aus, öffnet sein versiegeltes Originalreceipt erneut, erstellt eine laufbezogene Capability-Datei, initialisiert den kanonischen Lauf, sammelt Originale und führt Finalisierung sowie `validate --check all` aus.

Das Target verlangt saubere Parent- und Framework-Checkouts und originale Manifeste von `ci/provisioning/prepare-haproxy-h2-test-build.py` sowie `ci/provisioning/prepare-haproxy-spop-h2-test-build.py` für genau die gewählten Revisionen. Diese Builder liefern die von H1 verwendeten transportneutralen Owner-Zeugen. Das Target provisioniert keine nativen Komponenten. Ursprüngliche Buildverzeichnisse, Binaries, transformierte Quellen und gepinnte Bibliothek müssen zur Validierung erhalten bleiben. Strict und natives Response-Limit-Reject verlangen die typisierte MRC1-v3-Response-Companion-Implementierung des Parents und passende Gegenstellen; ein v2-Fallback wird abgewiesen.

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

Die konfigurierten externen Verified-Run-Wurzeln und der erforderliche echte Host-Ausführungskontext sind zu verwenden. Jedes ausgewählte Raw-/Canonical-/Socket-/Log-Laufverzeichnis muss frisch sein. Widersprüchliche Full-Lifecycle-/Fünf-Connector-/H2-Auswahlen sowie fehlende oder fremde Buildmanifeste scheitern vor der Hostausführung.

## Sieben Originalfälle und acht kanonische Pflichten

Der Producer führt P1-Header-Deny, P2-Body-Deny, P3-Response-Header-Deny, P4 Safe, P4 Off, P4 Strict und natives P4-Response-Limit-Reject aus. Jeder Fall hat eine getrennte legitime Folgeanfrage. Die geschlossene Originalmenge wird auf diese acht bestehenden kanonischen IDs abgebildet:

| Kanonische ID | Erforderliche Originalbeobachtung |
| --- | --- |
| `allow_without_marker` | Erfolgreiche legitime Folgeanfrage mit eigener Transaktion und Cleanup |
| `deny_header_marker_403` | P1-Headermarker, Regel 1100001 und Client 403 |
| `deny_request_body_marker_403` | P2-Bodymarker, Regel 1100101 und Client 403 |
| `phase3_deny_before_commit` | Companion-P3-Entscheidung derselben Transaktion vor Response-Commit |
| `phase4_deny_after_commit_log_only_safe` | Safe-Ownerentscheidung, Log-only-Hostaktion und vollständige Antwort |
| `phase4_deny_after_commit_abort_strict` | Strict-Ownerentscheidung, eindeutige native Abbruchaktion und unvollständige Originalantwort |
| `phase4_body_reject` | Typisiertes natives Body-Limit-Reject, gebundenes P4/403-Owner-EOS und terminale Host-/Clientwirkung |
| `phase4_first_byte_before_response_end` | Originaler Clientpräfix wird vor Freigabe des gehaltenen Upstream-Tails beobachtet |

Der benannte Katalogdeskriptor wählt ausdrücklich die legitime Folgeanfrage des P1-Falls für `allow_without_marker`. Dabei handelt es sich um einen begrenzten POST ohne Marker, mit vollständigem nativem P2-Snapshot und eigenem Response-Owner-Join; der generische Katalog-GET `/no-crs/allow` wird auf dieser benannten Route nicht ausgeführt. Der alternative Aufruf belegt dieselbe Allow-Pflicht und behält seine ursprünglichen Anfragebytes und native Identität bei.

P4 Off ist eine zusätzliche Producerkontrolle. Sie verwendet die wirksame Hostkonfiguration `phase4-mode off` mit disruptiver Ownerregel und Owner-EOS, weist jede terminale Interventionsaktion ab, leitet die vollständige Entity weiter und beendet eine legitime Folgeanfrage auf derselben Verbindung. Daraus entsteht keine neunte kanonische ID.

P1 verwendet genau `X-Modsec-Smoke: block`; P2 nutzt den begrenzten Request-Body-Marker. Wirestatus, SPOP-Transaktion und Enginephase/-regel müssen übereinstimmen. Das abgewiesene Ziel darf im Upstreamreceipt nicht vorkommen und braucht einen unbeanspruchten HTX-Kontextabbau ohne Response-Lease oder Companion-Claim. Eine legitime Folgeanfrage muss ihren eigenen originalen Join SPOP-UUID → Handlehash → Lease → HTX-Claim/Response samt Cleanup abschließen. Responsefälle bewahren den Responsejoin derselben Transaktion.

Die Präfixbarriere bindet Zielpfad, Clientport, Präfixlänge/-hash und monotone Reihenfolge: Präfix veröffentlichen, Clientbody beobachten, Tail freigeben, EOS. Fehlende, fremde, vertauschte oder nur als Boolean projizierte Daten scheitern. Strict und Reject verwenden `H1Client.request_incomplete`; Peer-EOF und Reset bleiben getrennt. Vollständige Entities, ungültiges Framing, Sendefehler, Timeout und lokale Fristen scheitern. Chunked-Terminalbelege müssen das Originalframing enthalten und den fehlenden Abschlusschunk beweisen. Die Zielverbindung wird geschlossen; ihre legitime Folgeanfrage nutzt einen neuen Client für vollständige Antworten. Eine Socketbeobachtung allein behält `intervention_verified=false`; native Aktion und ursprüngliche Engine-/Ownerbelege sind unabhängig erforderlich. Strict verwirft doppelte, widersprüchliche oder fremde Hostaktionen. Reject verlangt zwei gesunde P2-Request-Snapshots, das gebundene disruptive Target-Owner-EOS P4/403 und den typisierten nativen Body-Limit-Host-Abort. Technische Fehler ersetzen keine saubere Policyaktion; P2-Request-Bytezähler werden nicht als P4-Response-Zähler projiziert.

## Kanonische Aufnahme und Retentionvalidierung

Nur ein Receipt mit allen sieben Originalfällen, genau acht kanonischen Zuordnungen, passenden Quell-/Laufidentitäten und keiner offenen Pflicht kann den kanonischen Import freigeben. Native JSON-Felder, Ownerfakten, Hostaktionen und Clientbeobachtungen behalten getrennte Herkunftsreferenzen. Der alternative benannte Evidenzvertrag öffnet Originale erneut; er erfindet keine fehlenden nativen Eventfelder aus Host-/Clientprojektionen.

Der Runner führt den ursprünglichen Hostlauf aus und nimmt dessen Receipt vor der kanonischen Initialisierung auf. Danach leitet er aus dem konservativen Quelloverlay eine Datei für diesen Lauf ab. Nur `late_intervention_abort`, `first_byte_before_response_end` und `response_body_limits` können durch das validierte Receipt zunächst als `implemented_not_asserted` erworben werden; kanonische PASS-Fälle begründen später die verifizierte Capability-Menge. Die Datei wird einmal vor `init` geschrieben und unverändert aufbewahrt. Globale Parent-Capabilities bleiben konservativ. Fehlende, alte Fünffall-, unvollständige oder beschädigte Receipts können diese Fähigkeiten nicht freigeben. Fehler bei Host-, Aufnahme- oder Versionsprüfung erhalten einen konservativen fehlgeschlagenen Lauf.

Konkrete native Versionen stammen aus der begrenzten Versionsausgabe des hashgeprüften zugelassenen HAProxy-Binaries und dem öffentlichen `msc_who_am_i()`-Ergebnis der zugelassenen libmodsecurity-Bibliothek. Ihre Provenienz bindet Lauf, Quellen und Buildmanifeste; fehlende, veränderte oder ungültige Versionsquellen scheitern. Unit-Fixtures dürfen diese Ermittlung ausdrücklich simulieren; dies deckt nur den Vertrag ab.

Kanonische Ausgabe ist `EVIDENCE_ROOT/haproxy/NO_CRS_RUN_ID`. Die geschlossene Originalmenge liegt unter `inventory/spop-h1-observer`. Spätere `validate --check all`-Aufrufe wählen die aufbewahrte laufbezogene Capability-Datei und öffnen deren Originalbelege und Zuordnungen erneut. Ursprüngliche native Buildbäume bleiben erforderlich, auch wenn wegwerfbare Runtimeoriginale oder Rohkopien entfernt wurden.

## Qualifikationsgrenze

Der benannte Runner darf kanonisch `PASS` nur nach Bestehen aller acht originalvalidierten Pflichten liefern; erfolgreiche Originale werden nicht mehr zwingend als `NOT_EXECUTED` geführt. Dieser Quellvertrag zertifiziert keinen bestimmten nativen Lauf. Nach Quelländerungen sind frische Builds und ein neues originales Siebenfall-Hostreceipt erforderlich. Die synthetischen Aufnahme-/Retention-/Dispatch- und Observertests belegen ihre Validierungsverträge. Bestandene Tests oder das Kompilieren nativer Komponenten geben kein Hostreceipt frei und begründen kein kanonisches PASS; ein frischer vollständiger nativer Hostlauf und Retention-Replay bleiben für das aktuelle Quellpaar erforderlich. Die Route erhält `test_only_observer`, bewahrt die Standardauswahl von 80 Ausführungen/100 Fällen und qualifiziert weder die vollständige H2-Matrix noch historische Ruleset-Fixtures.
