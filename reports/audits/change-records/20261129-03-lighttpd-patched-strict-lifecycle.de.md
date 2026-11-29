# Lighttpd-patched-Strict-Lifecycle

**Sprache:** [English](20261129-03-lighttpd-patched-strict-lifecycle.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-03-lighttpd-patched-strict-lifecycle |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue oder Pull Request | Keine; lokaler Kandidat |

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

Aktuelle Gateprobe im normalen Kontext `rtk bypass unshare --user --map-root-user --mount --pid --fork /usr/bin/true`: Exit 1 mit Operation not permitted. Kanonische Full-Lifecycle-Hostausführung bleibt in dieser Namespace-Umgebung aus. Vollständige CI/Current-Head-Quality-Gate liefen nicht. Recordstruktur, Sprachpaare und Links bestanden im oben dokumentierten Make-Aufruf.

## Einschränkungen und Restrisiko

Nur H1-Auswahl; H2/H3 bleiben nicht verfügbar. implemented_not_asserted ist nicht verified. Drei Collectortests benötigen sauberen Trusted-Tree/reguläre common.sh und wurden im geänderten Checkout übersprungen. Parent-Abbruchverhalten benötigt weiterhin kanonische Hostevidenz für exakt diese Quellen.

## Finaler Diff- und Review-Status

Lokaler uncommitted Framework-Kandidat; Recordpaar auf Faktenparität und Whitespace geprüft; Struktur-/Sprachpaar-/Linkchecks bestanden. Abschließender Gesamt-Runnerreview bleibt beim übergeordneten Auftrag. Kein Commit, Push, PR oder Merge. Parent-Gitlink und MRTS unverändert. Keine rohen Payloads, Zugangsdaten oder sensiblen Logs aufgenommen.


**Aktueller Delivery-Kandidat.**

Der Nutzer hat die Lieferung der Kandidatenkorrekturen bei weiterhin offener kanonischer Abnahme ausgewählt. Basis ist Framework `e69e60b36fd754f64388b8c631f6492853a19dbe`. Der Framework-Capability-Validator verlangt für die 14 implementierten H1/P4-Kandidatenfähigkeiten exakt `implemented_not_asserted`; der Regressionstest verwirft `verified` und `not_implemented`. Inventar-Quellbindungen und das Spezialistenarchiv wurden mit dem nativen Generator aktualisiert; aktive Fallauswahl und Offline-Ausnahmen bleiben identisch. Fokussierte Probe-/Host-/Profil-/Collector-Tests: 96 insgesamt, 91 bestanden, fünf Skips (zwei Namespace-, drei Gitlink-/Trusted-Tree-Voraussetzungen). Log `framework-patched.log`. Vollständige Dokumentationsprüfung und Shellsyntax bestanden. Die kanonische Stock-Attestierung, der kanonische patched Hostlauf und ein echter Engine-API-Fehlerbeleg bleiben offen.

Capability-Vertragssuite einschließlich H1-Kandidaten-Regressionsfall: 19/19 bestanden (`framework-capabilities.log`).
