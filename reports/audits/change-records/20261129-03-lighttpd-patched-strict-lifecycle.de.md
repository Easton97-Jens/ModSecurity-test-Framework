# Lighttpd-patched-Strict-Lifecycle

**Sprache:** [English](20261129-03-lighttpd-patched-strict-lifecycle.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-03-lighttpd-patched-strict-lifecycle |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `ed2de63098effb27933506a043cc7c55b7620568` |
| Issue oder Pull Request | Review vor Veröffentlichung auf `codex/lighttpd-h1-framing-strict-20261129` |

## Motivation und Problemstellung

Der Lifecycle-Runner für patched Lighttpd prüfte Safe-P4, aber keinen kanonischen Strict-Postcommit-Fall. Im Collector fehlte die bestehende Strict-Fall-ID in der Prüfung, die spätere technische Fehler ablehnt.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-patched-Lifecycle-Runner, Probe, Ergebniswriter, Profilresolver und Collector. Parent-H1-Abbruchimplementierung ist externe Abhängigkeit. Trusted-Namespace-Zulassung, Quell-/Lauf-/Transaktionsbindung und rohe Hostereignisvalidierung bleiben erhalten. Parent-Gitlink unverändert; MRTS read-only.

## Akzeptanzkriterien

Bestehenden Strict-Katalogfall ohne verifizierte Capability-Promotion auswählen; Clientpräfix vor Upstreamende, unvollständige deklarierte Entity mit EOF, korrelierten Hostabbruch und gesunde Folgeanfrage beobachten. Fehlende/falsche Evidenz und spätere technische Fehler ablehnen. Safe-Fall erhalten.

## Untersuchte Alternativen

Eine begrenzte Connector-Diagnose allein integriert keine kanonische Framework-Auswahl. Capabilities ohne kanonischen Hostlauf als verified zu markieren würde Evidenz übertreiben. Namespace-Zulassung zu umgehen wurde verworfen.

## Implementierungsentscheidung

Nach dem Safe-Host einen separat konfigurierten Strict-Host im zugelassenen Namespace ausführen, mit begrenzter synchronisierter Upstream-/Clientprobe und fail-closed Writer. late_intervention_abort als implemented_not_asserted auswählbar machen. Explizite Strict-Ergebniszeile durch generischen Collector importieren und Vorrang technischer Fehler auch auf die Strict-Fall-ID anwenden.

## Geänderte Dateien und Tests

`run_patched_full_lifecycle.sh`, `write_patched_lifecycle_results.py`, neue `patched_strict_probe.py` und `test_patched_strict_probe.py`; Lifecycle-`resolve-full-lifecycle-profile.py` und `test_full_lifecycle_profiles.py`; `collect-no-crs-source.py` und `test_collect_no_crs_source.py`. `connector_suite/adapters/lighttpd/tests/test_patched_host_contract.py`: Framework-Pfadzuordnung und Strict-Quellvertragserwartung korrigiert.

## Befehle und Ergebnisse

Alle Befehle liefen über RTK mit Framework-eigenem Python.

| Befehl oder Verfahren | Exit-Code | Ergebnis | Evidenz |
| --- | --- | --- | --- |
| Fokussierte Full-Lifecycle-Profil-Unittest-Suite | 0 | 8/8 bestanden | Ergebnisse des Strict-Profil-Workers |
| `rtk bypass "${PYTHON}" -m unittest -v modsecurity_connector_tests.test_collect_no_crs_source` | 0 | 42 bestanden, 3 Trusted-Tree-Skips | `strict-collector-full-v2.log` |
| `sh -n` für patched Lifecycle-Runner | 0 | Syntax bestanden | Ergebnisse des Runner-Workers |

`rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.harness.test_patched_strict_probe`: Exit 0, finaler Helper 9/9 in 7,106 Sekunden bestanden (`patched-strict-helper-get-final.log`). Finaler kombinierter Befehl `rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.harness.test_patched_strict_probe adapters.lighttpd.tests.test_patched_event_validation`: Exit 0, 21/21 in 42,783 Sekunden bestanden (`patched-strict-combined-final.log`). Shellsyntax, AST- und Diffprüfungen bestanden. `rtk make check-change-records check-bilingual-docs check-doc-links PYTHON="${PYTHON}" PYTHON_ENV_AUTO=0`: Exit 0; Recordstruktur, Sprachpaare/Variablendokumentation und Links bestanden (`framework-strict-docs-check-v2.log`).

Finaler Befehl `rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.tests.test_patched_host_contract.PatchedHostContractTest`: Exit 0, 34 Tests insgesamt, 32 bestanden und zwei Namespace-Skips in 5,745 Sekunden; keine verbleibenden Klassenfehler. Log: `patched-host-paths-class-v2.log`.

## Sicherheitsauswirkung

Collector-Regression reproduzierte vor Korrektur alle sechs späteren Fehlerfälle: engine_error, host_error, timeout, short_write, upstream_reset und status:error. Legitimer Abbruch allein bleibt zulässig; spätere Fehler erhalten keinen PASS. Namespace- und Ereignisbindungsgates bleiben erforderlich. Unter der Nutzer-Aussetzung wird kein neuer Sonar-Pass behauptet.

## Dokumentation und Runtime-Evidenz

Dieses EN/DE-Paar und der kurze neue Abschnitt in `connector_suite/adapters/lighttpd/harness/README.md` und `README.de.md` dokumentieren die Framework-Integration. Externe begrenzte Parent-Candidate4-H1-Evidenz zeigte Strict 21/49 deklarierte Bytes, EOF und gesunde Folgeanfrage. Der frühere Helperbericht unter `chat08-patched-strict-probe-20261129/control/` wird als PASS zurückgenommen: Stärkere Rohereignisvalidierung fand bei der OPTIONS-Folgeanfrage trotz HTTP 200 ein protocol_error/status:error derselben Transaktion. Der ersetzende begrenzte native Lauf unter `chat08-patched-strict-probe-20261129/control3/result.json` bestand mit frischem gleichkontextigem Preflight unter UID/GID 33: Strict lieferte 22/50 Bytes, danach sauberes EOF und korrelierten Hostabbruch; eine unabhängige gewöhnliche GET-Anfrage lieferte vollständige bekannte 20/20 Bytes mit korrekter Content-Length, SHA-256, EOF, eigener Hosttransaktionsidentität und ohne rohen technischen Fehler. Der Host blieb gesund und wurde gestoppt. Das rohe Strict-Ereignis behält eos_seen=false, da der Abbruch während der Bodyübergabe geschah; kein Strict-EOS wird behauptet. Die frühere unabhängige Candidate4-Diagnose mit 21/49 bleibt gültig. Das ist begrenzte Evidenz mit canonical_qualification=false.

## Nicht ausgeführte Prüfungen

Anfängliche Gateprobe im normalen Kontext `rtk bypass unshare --user --map-root-user --mount --pid --fork /usr/bin/true`: Exit 1 mit Operation not permitted. Kanonische Full-Lifecycle-Hostausführung bleibt in dieser Namespace-Umgebung aus. Vollständige CI/Current-Head-Quality-Gate liefen nicht. Recordstruktur, Sprachpaare und Links bestanden im oben dokumentierten Make-Aufruf.

## Einschränkungen und Restrisiko

Nur H1-Auswahl; H2/H3 bleiben nicht verfügbar. implemented_not_asserted ist nicht verified. Drei Collectortests benötigen sauberen Trusted-Tree/reguläre common.sh und wurden im geänderten Checkout übersprungen. Parent-Abbruchverhalten benötigt weiterhin kanonische Hostevidenz für exakt diese Quellen.

## Finaler Diff- und Review-Status

Reviewstand vor Veröffentlichung: Der Kandidat ist lokal committet und auf den vertrauenswürdigen Framework-Master `ed2de63098effb27933506a043cc7c55b7620568` übertragen; die Integrationsfolgekorrektur ist lokal validiert. Der Koordinator prüfte Quell-, Pin- und Validierungsänderungen. Veröffentlichung, aktuelle PR-Prüfungen und Merge sind durch diesen Record nicht belegt. Faktenparität, Struktur, Sprachpaare, Links und Whitespace bestanden. Parent-Gitlink und MRTS sind unverändert. Keine rohen Payloads, Zugangsdaten oder sensiblen Logs sind aufgenommen.


**Aktueller Delivery-Kandidat.**

Der Nutzer hat die Lieferung der Kandidatenkorrekturen bei weiterhin offener kanonischer Abnahme ausgewählt. Die erste Delivery-Validierung verwendete Framework-Basis `e69e60b36fd754f64388b8c631f6492853a19dbe`; der unten dokumentierte Stand nach Bootstrap ersetzt diese Basis. Der Framework-Capability-Validator verlangt für die 14 implementierten H1/P4-Kandidatenfähigkeiten exakt `implemented_not_asserted`; der Regressionstest verwirft `verified` und `not_implemented`. Inventar-Quellbindungen und das Spezialistenarchiv wurden mit dem nativen Generator aktualisiert; aktive Fallauswahl und Offline-Ausnahmen bleiben identisch. Fokussierte Probe-/Host-/Profil-/Collector-Tests: 96 insgesamt, 91 bestanden, fünf Skips (zwei Namespace-, drei Gitlink-/Trusted-Tree-Voraussetzungen). Log `framework-patched.log`. Vollständige Dokumentationsprüfung und Shellsyntax bestanden. Die kanonische Stock-Attestierung, der kanonische patched Hostlauf und ein echter Engine-API-Fehlerbeleg bleiben offen.

Capability-Vertragssuite einschließlich H1-Kandidaten-Regressionsfall: 19/19 bestanden (`framework-capabilities.log`).

Nach dem getrennten vertrauenswürdigen Bootstrap-PR wurde der unveröffentlichte Kandidat auf Framework-Master `ed2de63098effb27933506a043cc7c55b7620568` übertragen. Der Hosted-Analyse-Eingang ist unveränderlich Parent `ad4b6b62073a647a1d9497525224836b8f06affa`; der Token-tragende Workflow verwendet ausschließlich die bereits gemergte private Action aus `ed2de63098effb27933506a043cc7c55b7620568`. Quellvertrag, nativer Pin-Synchronisierer und generiertes Lock bleiben exakt gebunden. Die Common-Adoption-Prüfung verlangt den abgestimmten H1-Abortexport und eine protokollierte Hostaktion; `late_intervention_abort` und `abort_connection` bleiben exakt `implemented_not_asserted`. Negative Tests verwerfen fehlende Module/Core-APIs und eine Capability-Promotion. Workflow-/Sicherheitsverträge: 43/43; Offline-Action-Diagnostik: 44/44; native Action-Pins und Permissions bestanden. Keine lokale Sonar-Vorbereitung oder Analyse ausgeführt.

Letzte Probe-/Host-/Profil-/Collector-Prüfung gegen den stabilen Parent `75a1e550c3b19f3960f46c26e3705a4b8d14dc94`: 97 insgesamt, 92 bestanden, fünf unveränderte Namespace-/Trusted-Tree-Skips. Der zusätzliche Common-Adoption-Regressionsfall besteht einschließlich negativer API- und Promotion-Mutationen.

PR #205: Die beiden Hosted-CI-Lintfehler am ersten Head hatten dieselbe Ursache: Der Negativtest zur kanonischen Action-Provenienz ersetzte eine veraltete SHA und änderte die Quelle dadurch nicht. Die Mutation verwendet nun die exakt geprüfte `COMMIT`-Konstante und verlangt vorab deren Vorkommen im Quelltext. Die Ablehnung beschädigter Provenienz bleibt erhalten; kein Workflow-Gate wird abgeschwächt.

Die anschließende Hosted-Archivprüfung erkannte den geänderten Quelldigest dieses Negativtests. Das Spezialistenarchiv wurde über den nativen Generator aktualisiert; exakt ein Quelldigest änderte sich, aktive Fallauswahl und Testdefinitionen blieben unverändert.

Die Hosted-Native-Kompilierung stoppte danach vor dem Scanner bei der bestehenden HAProxy-I10-Caller-Fixture: Die aktualisierte unveränderliche Produktfixture enthält drei Eventhelper, die dem festen Extraktionsinventar fehlten. `write_optional_late_event`, `is_optional_late_event` und `record_event_failure` werden nun vor `write_event` als exakte Produktdefinitionen extrahiert. Der gewöhnliche fokussierte C17/-Werror-Unittest reproduzierte zunächst die fehlenden Deklarationen; nach der Ergänzung bestanden Kompilierung und Caller-Matrix. Produktcode, Warnungen und Host-Stubs wurden nicht verändert. Dies repariert die Abhängigkeitsclosure der für Lighttpd nötigen Produktfixture-Umstellung.

Die vollständige fokussierte HAProxy-I10-Caller-Klasse bestand anschließend 4/4 Methoden in 122,836 Sekunden, einschließlich Modus-/Commit-/Wiedereintrittsmatrix und negativer Redirect-, Strict-Transport- und Boundary-Mutationen (`framework-haproxy-i10.log`).

Nach Veröffentlichung des Helper-Closure-Fixes fehlten die PR-Workflows, weil der inzwischen gemergte Framework-PR #197 einen Konflikt in den beiden generierten Testmetadatendateien erzeugt hatte. Master `4a8f645ccfcabf57b0e51492d798ee67f3c947a4` wurde ohne Umschreiben veröffentlichter Historie integriert. Seine aktiven Ausführungen und Offline-Ausnahmen bleiben vollständig erhalten; Task-Quelldigests und Spezialistenarchiv wurden aus diesem kombinierten Stand nativ regeneriert. Die voneinander unabhängigen Collector-Änderungen beider Aufgaben bleiben erhalten. Ein früherer grüner CI-Stand wird nicht als Prüfung des neuen Merge-Heads gewertet.

Der vollständige Hosted-Native-Build bestand am PR-Head `810e23aa48539df1d4aee27e1641b238a5659751`. Das gebundene SonarCloud-Rücklesen ergab Quality Gate `OK`, keine Hotspots und 13 offene PR-Issues; die verlangte Null-Bedingung war damit nicht erfüllt. Die Harness-Korrektur extrahiert die unveränderten Präfix-, Bestätigungs- und EOF-Leseschritte aus der Strict-Probe und die Identitätsprüfung aus dem Writer. Zeitgrenzen, Bytegrenzen, technische Fehlerablehnung und rohe EOS-Metadaten bleiben erhalten. Der Pausendateiname ist zentral definiert, und eine ungenutzte Bindung entfällt. Das gemeinsame Transaktions-ID-Muster verwendet `\d` mit `re.ASCII`; Regressionen verwerfen arabisch-indische und vollbreite Dezimalziffern in Probe sowie Ziel- und Folge-ID des Writers. Fokussierte Probe-/Host-/Profil-/Collector-Prüfung: 98 insgesamt, 93 bestanden, fünf unveränderte Namespace-/Trusted-Tree-Skips in 19,356 Sekunden (`framework-patched.log`). Ein neuer Hosted-Analysebeleg mit null Issues ist für diese Folgekorrektur noch ausstehend. Kanonische Stock- und patched-Abnahme bleiben offen.

Nach den Cloud-Korrekturen wurde auch Framework-Master `5dd49e2443fb9bac4bac8e4654eec3eaa325107d` aus PR #203 ohne Umschreiben der veröffentlichten Taskhistorie integriert. Erneut betrafen die Konflikte nur generierte Testmetadaten; die aktiven Ausführungen und Offline-Ausnahmen des neuen Masters wurden erhalten und die Task-Quelldigests nativ neu erzeugt. Der Collector behält sowohl die neuen NGINX-Invocation-Receipt-Prüfungen als auch die Lighttpd-Strict-Fehlerpräzedenz. CI und Cloud-Abnahme müssen den daraus entstehenden neuen PR-Head prüfen.

Das exakte Cloud-Rücklesen am Head `0601eb015b661b68eba80624576d40561cfb55b0` ergab Quality Gate `OK`, null Hotspots und noch ein Issue (`python:S3776`, Strict-Writer 16/15). Als kleinste Folgekorrektur wurde ausschließlich die bestehende Prüfung erwarteter Fixture-Felder samt exaktem Typvergleich und identischer Fehlermeldung in einen Helper ausgelagert. Ziel-/Folge-Fehlerpräzedenz, Identitätsbindung, Ereignisauswahl und rohe EOS-Projektion bleiben erhalten. Der neue Null-Nachweis durch Hosted-Analyse steht aus; die kanonische Lighttpd-Abnahme bleibt offen.

Die gezielte Prüfung dieser letzten Helper-Extraktion bestand mit 98 Tests insgesamt: 93 PASS und fünf unveränderte Namespace-/Trusted-Tree-Skips in 16,768 Sekunden (`framework-patched.log`).

Während der letzten Writer-Korrektur rückte Framework-Master auf `ccc827686c20f4a7d7097edb148326e47b715129` vor. Die normale Merge-Integration behält den neuen B1-Nativeintrag samt exakter `RUNTIME_SOURCE`-Bindung, alle 80 Default-Ausführungen und 1.150 Offline-Ausnahmen einschließlich der fünf neuen AWK-Staging-Einträge und erweiterten Python-Staging-Fälle. Lighttpd- und HAProxy-Extraktionsclosure bleiben erhalten. Die gewöhnliche HAProxy-Caller-Kontrolle bestand; die neue B1-Fixture kompilierte und linkte, verfehlte beim Ausführen gegen den ausgewählten Parent jedoch `independent_overlap` (0; die drei übrigen Merkmale 1, 96 Transaktionen). B1 wird daher ausdrücklich nicht als PASS dargestellt; sein Upstream-Record verlangt die separate Parent-B1-Runtimeimplementierung, während die ausgewählte ältere Runtime Verbindungs-Callbacks serialisiert. Test, Quelle und Gates bleiben unverändert. Der neue Hosted-CI-/Cloud-Stand muss separat geprüft werden.

Für den Head `7b0e9aeceebebf70732a5e8f29c737bd4ba3971b` bestanden anschließend alle zwölf PR-CI-Workflows. Das exakte SonarCloud-Rücklesen vom 29.11.2026 um 15:05:26 UTC ergab Quality Gate `OK`, null offene Issues und null Hotspots. Die beiden danach gemergten Framework-Änderungen #199 und #206 wurden gemeinsam aus Master `2eb250a3ec35d80df5380ff9aea09701864ff535` in einer normalen Integration übernommen; ihre Envoy-/H2-Quellen bleiben unverändert. Konflikte beschränkten sich auf generierte Testmetadaten, die aus der gesamten aktuellen Fallauswahl nativ regeneriert wurden. Der gebündelte neue PR-Head benötigt erneut eigene CI- und Cloud-Belege; die kanonische Lighttpd-Hostabnahme bleibt offen.
