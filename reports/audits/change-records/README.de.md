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

- [Privates Matrix- und CI-Follow-up (2026-12-27; unveröffentlicht)](CR-20261227-matrix-ci-follow-up.de.md)
- [Geschlossenes natives C/C++-Quellprofil (2026-12-27)](CR-20261227-native-cpp-source-profile.de.md)
- [Lebenszyklus-Matrix P1 bis P4 (2026-12-25)](20261225-07-lifecycle-matrix.de.md)
- [I12-Archiv entfernen (2026-12-25)](20261225-04-remove-i12-archive.de.md)
- [Aktuelle Testprogramme für NGINX und die Runtime (2026-12-25)](20261225-03-current-nginx-fixtures.de.md)
- [Optionaler Response-Companion in den Connector-Tests (2026-12-25)](20261225-02-optional-response-companion.de.md)
- [Gemeinsames Zurückhalten in Phase 4 in den Connector-Prüfungen (2026-12-25)](20261225-01-common-phase4-hold.de.md)
- [Sonar-Befunde in nativen Testhilfen (2026-12-24)](20261224-02-native-fixture-findings.de.md)
- [Eingestellte Connector-Wege entfernen und alte Berichte archivieren (2026-12-24)](20261224-01-remove-retired-paths.de.md)
- [Envoy- und Traefik-Altsubstanz entfernen (2026-12-22)](CR-20261222-retire-envoy-traefik.de.md)
- [Nativer Connector-Umfang des Frameworks (2026-12-20)](CR-20261220-native-framework-scope.de.md)
- [Regression für Traefik-Native-Informationsantworten (2026-11-01)](20261101-01-traefik-native-informational.de.md)
- [MRTS-Paketvollständigkeit und Quellenbindung (2026-10-30)](20261030-01-mrts-package-integrity.de.md)

## Historische Records

Die 242 englisch-deutschen Record-Paare von Oktober bis 15. Dezember 2026 und die Dateien aus `reports/audits/findings/` sind in der [archivierten Git-Revision `c8a56db5`](https://github.com/Easton97-Jens/ModSecurity-test-Framework/tree/c8a56db5ead33bf7e00fdef61e46c768286ab8b9/reports/audits) verfügbar. Der Branch `master_archiv_20261224` hält dieselbe Revision fest. Der MRTS-Record bleibt hier, weil `connector_suite/modsecurity_connector_ci/tools/build-migration-map.py` ihn nennt.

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
