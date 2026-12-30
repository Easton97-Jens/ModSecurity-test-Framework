# Change Records

**Sprache:** [English](README.md) | Deutsch

Dieses Verzeichnis enthält gepaarte englische/deutsche Records für nicht
triviale Framework-Änderungen. Es ist bewusst von Connector-erzeugter Ausgabe
unter `reports/testing` und von jedem Audit-Pfad eines Parent-Repositories
getrennt.

Nutze [die englische Vorlage](TEMPLATE.md) und ihr
[deutsches Gegenstück](TEMPLATE.de.md). Halte beide Record-Dateien mit dem
finalen Framework-Diff synchron und bewahre Evidenz payload-frei und redigiert
auf, wie in der
[Änderungsnachverfolgbarkeit](../../../docs/change-traceability.de.md)
beschrieben.

## Aktuelle Records

- [Traefik-H1-Runner-Auswahl (2026-12-11)](20261211-01-traefik-h1-runner-selection.de.md)
- [Stock-Lighttpd-Vertrag für Client-Abbruch während der Response (2026-12-11)](CR-20261211-lighttpd-response-client-abort-contract.de.md)
- [Stock-Lighttpd-Spool-Fehlervertrag (2026-12-11)](20261211-01-lighttpd-spool-failure-contract.de.md)
- [Stabilität der Lighttpd-Strict-Fixture-Barriere (2026-12-11)](CR-20261211-lighttpd-strict-helper-stability.de.md)

- [Triage der Abruf-Tests, Speicherwurzel und Repository-Lint (2026-12-04)](20261204-01-test-health-on-demand-storage-lint.de.md)

- [Rust-Workspace-Testbelege (2026-12-03)](20261203-02-rust-workspace-receipts.de.md)

- [Traefik-Hostruntime- und Abschlussvertrag (2026-12-03)](20261203-01-traefik-hostruntime-closure-contract.de.md)

- [Lighttpd-Abnahmevoraussetzungen (2026-12-03)](20261203-01-lighttpd-qualification-prerequisites.de.md)

- [Traefik-Runroots und physisches EOF (2026-12-02)](20261202-16-traefik-run-roots-and-eof.de.md)

- [Traefik-Hostartefaktgrenzen (2026-12-02)](20261202-15-traefik-host-artifact-boundaries.de.md)
- [Traefik Qualitäts- und Abschlusskorrekturen (2026-12-02)](20261202-14-traefik-quality-and-completion.de.md)
- [Gestagte Traefik-Hostversion (2026-12-02)](20261202-13-traefik-host-version.de.md)
- [Traefik-MRC1-Startreihenfolge (2026-12-02)](20261202-12-traefik-mrc1-startup-order.de.md)
- [Traefik-Request-Beobachtungsledger (2026-12-02)](20261202-11-traefik-request-ledger.de.md)
- [Klassische Traefik-MRC1-Stagebindung (2026-12-02)](20261202-10-traefik-mrc1-stage-binding.de.md)

- [Traefik-Sentinel-Lifecycle-Widersprüche (2026-12-02)](20261202-09-traefik-sentinel-conflicts.de.md)
- [Private kanonische Traefik-Laufwurzeln (2026-12-02)](20261202-08-traefik-private-run-root.de.md)
- [Traefik-H1-Auswahlregression (2026-12-02)](20261202-07-traefik-profile-assertions.de.md)
- [Klassischer Traefik-MRC1-P4-Allow-Nachweis (2026-12-02)](20261202-06-traefik-mrc1-p4-allow-proof.de.md)
- [Traefik-Auswahlschemas (2026-12-02)](20261202-05-traefik-selection-schemas.de.md)
- [Nativer Traefik-P4-Allow-Nachweis (2026-12-02)](20261202-04-traefik-native-p4-allow-proof.de.md)
- [Traefik-H2-Responsepolicy-Fixtures (2026-12-02)](20261202-03-traefik-h2-policy-fixtures.de.md)
- [Vertrauenswürdige Traefik-MRC1-Provenienz (2026-12-02)](20261202-02-traefik-mrc1-provenance.de.md)
- [Kanonische Traefik-Evidenz vorbereiten (2026-12-02)](20261202-01-traefik-canonical-evidence.de.md)
- [Connector-Matrixprüfung isolieren (2026-11-30)](20261130-02-isolate-connector-matrix-checks.de.md)

- [Historische Change Records archivieren (2026-11-29)](20261129-01-archive-historical-change-records.de.md)
- [No-CRS-Sonar-Wartbarkeit (2026-10-03)](20261003-02-no-crs-sonar-maintainability.de.md)
- [NGINX-Size-Configtest-Vertrag (2026-10-03)](20261003-01-nginx-size-configtest.de.md)
- [NGINX-Konfigurationstest-Evidence (2026-10-01)](20261001-02-nginx-configtest-evidence.de.md)
- [NGINX-Empty-Header-Runner (2026-10-01)](20261001-01-empty-header-runner.de.md)

## Historische Records

Die 88 englisch-deutschen Record-Paare von Juli bis September 2026 sind in der [archivierten Git-Revision](https://github.com/Easton97-Jens/ModSecurity-test-Framework/tree/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records) abrufbar. Ihre ursprünglichen Dateinamen und Inhalte bleiben erhalten. In einem Klon mit dieser Revision zeigt `git show <revision>:<repository-relative-path>` einzelne Dateien an.

Ausgewählte historische Records

- [NGINX-Vertrag für kanonische Abdeckung (2026-09-30)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260930-01-nginx-canonical-coverage-contract.de.md)
- [ModSecurity-v3-Multipart-Handling beheben (2026-09-09)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260909-01-remediate-modsecurity-v3-multipart.de.md)
- [Framework-Contract-API hinzufügen (2026-08-24)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260824-01-add-framework-contract-api.de.md)
- [Re-Entry des geerbten Upstream-Snapshots beheben (2026-08-21)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260821-02-fix-inherited-upstream-snapshot-reentry.de.md)
- [Traefik-Runtime-Pin-Divergenz beheben (2026-08-14)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260814-01-remediate-traefik-runtime-pin-divergence.de.md)
- [Fünf-Connector-With-CRS-/No-MRTS-Evidenzvertrag hinzufügen (2026-08-10)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260810-01-add-five-connectors-with-crs-no-mrts-contract.de.md)
- [Nur kanonische leere CRS-`.gitmodules`-Provenance-Metadaten zulassen (2026-08-09)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260809-02-allow-exact-empty-crs-gitmodules-provenance.de.md)
- [Invarianz der Common-Version-Post-Apply-Test-Fixture beheben (2026-08-09)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260809-01-fix-common-version-post-apply-test-invariance.de.md)
- [Migration des Common-Version-Publishers auf ein GitHub-App-Token (2026-08-08)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260808-02-migrate-common-version-publisher-app-token.de.md)
- [PR-#50-Follow-up für CI und SonarQube Cloud (2026-07-26)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260726-04-remediate-pr50-ci-sonar-followup.de.md)
- [Wiederherstellung der exakten ModSecurity-v3-Provenance-Prüfung für rekursive Topologie (2026-07-23)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260723-02-remediate-modsecurity-v3-topology-provenance.de.md)
- [Framework-CPython-3.14-CI-Migration (2026-07-22)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260722-02-migrate-framework-python-314-ci.de.md)
- [Konsolidierung der Framework-PRs 39–41 (2026-07-22)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260722-01-consolidate-framework-pr-39-41.de.md)
- [Framework-Workflow-Tooling-Update (2026-07-21)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260721-01-framework-workflow-tools-update.de.md)
