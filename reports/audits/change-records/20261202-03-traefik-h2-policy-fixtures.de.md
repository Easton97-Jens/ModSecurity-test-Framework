# Change Record

**Sprache:** [English](20261202-03-traefik-h2-policy-fixtures.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-03-traefik-h2-policy-fixtures |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue oder Pull Request | Bei lokaler Implementierung nicht vorhanden |

## Motivation und Problemstellung

Die optionalen Native-Traefik-H2-Responsekontrollen hängten MIME-Clear und
MIME-Auswahl im selben geparsten Regelbatch an. Die gepinnte Engine leert beim
Merge die Quell-MIME-Menge; dadurch wurde der positive Sentinel nicht geprüft.
Der CRS-Validator erwartete außerdem einen Pfad ohne Query, während das gepinnte
Traefik den vollständigen Requestpfad erfasst. Ein nachfolgender echter Hostlauf
zeigte eine weitere falsche Annahme: Beide SQLi-Varianten erreichen den Upstream
mit leerem Requestbody, bevor die native Phase-2-Regel `949110` die Response sperrt.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Native-H2-Fixturekonfiguration und Access-/Wire-Validierung.
Die Grenze betrifft wahrheitsgemäße Inspektion und Requestzuordnung. Parentprodukt,
Parent-Gitlink, Abhängigkeiten und MRTS bleiben unverändert.

## Akzeptanzkriterien

Optionale Policies ersetzen die eigenen Basiskontrollen durch genau eine explizite
MIME-Auswahl und erhalten alle Phasenregeln. Fehlende oder mehrdeutige
Basisdirektiven scheitern. CRS-Access bleibt exakt gleich dem validierten
Wirepfad einschließlich Query. SQLi-Kontrollen verlangen exakt die beobachtete
P2-Regel/Phase, eine leere Upstreamanfrage und abgeschlossene Upstreamantwort,
eine 403 mit ausschließlich der exakten lokalen Ablehnungsentity sowie gesunde
Nachbar-/Folgestreams. Fokussierte Positiv- und Negativtests bestehen.

## Untersuchte Alternativen

Ein angehängtes Clear-Overlay hängt vom nachgewiesenen Engine-Mergeverhalten ab.
Das Entfernen von CRS-Queries würde die kontrollunterscheidende Eingabe verwerfen.
Ein frischer Policy-Regelbatch und der exakte vollständige Pfad erhalten die Evidenz.

## Implementierungsentscheidung

Baseline behält ihr ursprüngliches Include. Andere Responsepolicies materialisieren
die eigenen Basisregeln, ersetzen ausschließlich Responsezugriff/MIME/Limit/Aktion
und verweigern verschachtelte Includes oder Clear-Direktiven. Receipts erhalten
Basis- und effektiven Regelhash. CRS-Access wird mit dem bereits validierten
Clientrequestpfad einschließlich exakter Query verglichen. Die Folgeänderung
modelliert die gemessene Native-Streaminggrenze: Upstreamdispatch kann vor
P2-Deny liegen. Sie verlangt Regel `949110` in `request_body`, keinen Responsecommit
und exakte lokale Ablehnungsbytes samt Digest. Ergebnisse weisen für beide
SQLi-Varianten ausdrücklich `upstream_contacted_before_p2_deny=true`,
`p2_denial_prevents_upstream_dispatch=false` und
`original_response_forwarded=false` aus. Eine Verhinderung des Upstreamkontakts
wird damit nicht behauptet.

## Geänderte Dateien und Tests

- `connector_suite/adapters/traefik/harness/traefik_native_h2_acceptance.py`
- `connector_suite/modsecurity_connector_tests/test_traefik_h2_response_policy.py`
- Dieses gepaarte Change Record und seine englisch/deutschen Indexeinträge.

Tests prüfen ausgewählte/ausgeschlossene MIME-Konfiguration, erhaltene Phasenregeln,
fehlende oder doppelte Kontrollen, verbotene Regelvererbung, veränderte oder fehlende
CRS-Accessqueries, falsche P2-Regel/Phase, fehlende oder zusätzliche Upstreamrecords,
nichtleere Requestbodies, geleakte/ersetzte Cliententities, Status-/Verbindungsfehler
sowie bestehende Wire-/Native-Lifecycle-Verträge.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `rtk bypass "$PYTHON" -m unittest modsecurity_connector_tests.test_traefik_h2_response_policy modsecurity_connector_tests.test_traefik_native_h2_acceptance` | 0 | 42 Tests bestanden | Externes task-eigenes `h2-fixture-plan.md` |
| `rtk bypass git diff --check` | 0 | Keine Whitespacefehler | Lokaler isolierter Framework-Worktree |
| `rtk bypass env FRAMEWORK_ROOT="$TEST_ROOT" PYTHON="$PYTHON" PYTHONDONTWRITEBYTECODE=1 TMPDIR="$CODEX_TEMP_ROOT" make check-documentation` | 0 | Links, Variablen, 2297 Pfade und Change Record bestanden | Lokaler isolierter Framework-Worktree |

Die obigen Befehle verwenden konfigurierte Interpretervariablen; exakter Aufruf
und externe Checkout-/Evidenzpfade stehen im lokalen Taskplan.

## Sicherheitsauswirkung

Dies korrigiert Fixturekonfiguration und Evidenzzuordnung. Strikter Queryvergleich
bleibt erhalten; mehrdeutige Policyeingaben werden abgelehnt. Keine produktive
Security-Remediation oder Connectorpromotion wird behauptet.

## Dokumentation und Runtime-Evidenz

Dieses englisch/deutsche Recordpaar beschreibt die Änderung. Für diese Folgeänderung
wurde keine Host-Runtime-Evidenz erhoben; frische Hostläufe auf den resultierenden
Revisionen sind erforderlich. Frühere Diagnoseresultate werden nicht umetikettiert.

## Nicht ausgeführte Prüfungen

Hostwiederholungen und gehostete CI/SonarCloud koordiniert der Parenttask.
Lokale Sonar-CLI/Hooks sind auf ausdrückliche Nutzeranweisung ausgesetzt.
Abhängigkeits-, MRTS- oder Parentprüfungen betreffen diesen Framework-Fixturediff nicht.

## Einschränkungen und Restrisiko

Unitverträge belegen die erzeugten Regeln und strikte Zuordnungslogik. Reale
MIME-Auswahl/Ausschluss, Limits und CRS-Kontrollen brauchen noch frische Hostläufe
auf der Folgerevision. Nur negative Kontrollen belegen keine positive Inspektion.
Die CRS-Requestkontrollen zeigen eine lokale 403 nach Upstreamkontakt. Sie belegen
keinen P2-Schutz vor Upstreamdispatch und keine vollständige P4-CRS-Abdeckung.
Der Upstream kann die Anfrage bereits gesehen oder verarbeitet haben.

## Finaler Diff- und Review-Status

Begrenzte Implementierung und Whitespace-Diff wurden lokal geprüft. Keine Secrets,
rohen Auditinhalte, Requestbodies oder privaten Schlüssel sind enthalten.
Der erste Fix ist lokaler Commit `094bfa52931c05826ab55d8210201a0360fe7ce7`;
diese P2-Folgeänderung ist ein separater Taskbranch-Commit zur Integration durch
den Parenttask. Hier kein Push, PR oder Merge.
