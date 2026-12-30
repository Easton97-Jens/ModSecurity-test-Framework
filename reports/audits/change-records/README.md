# Change records

**Language:** English | [Deutsch](README.de.md)

This directory holds paired English/German records for non-trivial Framework
changes. It is intentionally separate from connector-produced `reports/testing`
output and from any parent repository audit path.

Use [the English template](TEMPLATE.md) and its
[German counterpart](TEMPLATE.de.md). Keep both record files synchronized with
the final Framework diff, and keep evidence payload-free and redacted as
described in [change traceability](../../../docs/change-traceability.md).

## Current records

- [Traefik H1 runner selection (2026-12-11)](20261211-01-traefik-h1-runner-selection.md)
- [Stock lighttpd response-stage client-abort contract (2026-12-11)](CR-20261211-lighttpd-response-client-abort-contract.md)
- [Stock lighttpd spool failure contract (2026-12-11)](20261211-01-lighttpd-spool-failure-contract.md)
- [Lighttpd Strict fixture barrier stability (2026-12-11)](CR-20261211-lighttpd-strict-helper-stability.md)

- [On-demand test triage, storage root and repository lint (2026-12-04)](20261204-01-test-health-on-demand-storage-lint.md)

- [Rust workspace receipts (2026-12-03)](20261203-02-rust-workspace-receipts.md)

- [Traefik hostruntime and closure contract (2026-12-03)](20261203-01-traefik-hostruntime-closure-contract.md)

- [Lighttpd qualification prerequisites (2026-12-03)](20261203-01-lighttpd-qualification-prerequisites.md)

- [Traefik run roots and physical EOF (2026-12-02)](20261202-16-traefik-run-roots-and-eof.md)

- [Traefik host artifact boundaries (2026-12-02)](20261202-15-traefik-host-artifact-boundaries.md)
- [Traefik quality and completion follow-up (2026-12-02)](20261202-14-traefik-quality-and-completion.md)
- [Traefik staged host version (2026-12-02)](20261202-13-traefik-host-version.md)
- [Traefik MRC1 startup order (2026-12-02)](20261202-12-traefik-mrc1-startup-order.md)
- [Traefik request observation ledger (2026-12-02)](20261202-11-traefik-request-ledger.md)
- [Traefik classic MRC1 stage binding (2026-12-02)](20261202-10-traefik-mrc1-stage-binding.md)

- [Traefik sentinel lifecycle conflicts (2026-12-02)](20261202-09-traefik-sentinel-conflicts.md)
- [Private Traefik canonical run roots (2026-12-02)](20261202-08-traefik-private-run-root.md)
- [Traefik H1 selection regression assertions (2026-12-02)](20261202-07-traefik-profile-assertions.md)
- [Classic Traefik MRC1 P4 allow proof (2026-12-02)](20261202-06-traefik-mrc1-p4-allow-proof.md)
- [Traefik selection output schemas (2026-12-02)](20261202-05-traefik-selection-schemas.md)
- [Native Traefik P4 allow proof (2026-12-02)](20261202-04-traefik-native-p4-allow-proof.md)
- [Traefik H2 response policy fixtures (2026-12-02)](20261202-03-traefik-h2-policy-fixtures.md)
- [Traefik MRC1 trusted provenance (2026-12-02)](20261202-02-traefik-mrc1-provenance.md)
- [Traefik canonical evidence preparation (2026-12-02)](20261202-01-traefik-canonical-evidence.md)
- [Isolate Connector matrix verification (2026-11-30)](20261130-02-isolate-connector-matrix-checks.md)
- [Archive historical Change Records (2026-11-29)](20261129-01-archive-historical-change-records.md)
- [No-CRS Sonar maintainability (2026-10-03)](20261003-02-no-crs-sonar-maintainability.md)
- [NGINX size configtest contract (2026-10-03)](20261003-01-nginx-size-configtest.md)
- [NGINX configuration-test evidence (2026-10-01)](20261001-02-nginx-configtest-evidence.md)
- [NGINX empty-header runner (2026-10-01)](20261001-01-empty-header-runner.md)

## Historical records

The 88 English/German record pairs dated July through September 2026 are available at the [archived Git revision](https://github.com/Easton97-Jens/ModSecurity-test-Framework/tree/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records). Their original filenames and contents are preserved. In a clone containing that revision, use `git show <revision>:<repository-relative-path>` to read an individual file.

Selected historical records

- [NGINX canonical coverage contract (2026-09-30)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260930-01-nginx-canonical-coverage-contract.md)
- [Remediate ModSecurity v3 multipart handling (2026-09-09)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260909-01-remediate-modsecurity-v3-multipart.md)
- [Add Framework contract API (2026-08-24)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260824-01-add-framework-contract-api.md)
- [Fix inherited-upstream snapshot re-entry (2026-08-21)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260821-02-fix-inherited-upstream-snapshot-reentry.md)
- [Remediate Traefik runtime pin divergence (2026-08-14)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260814-01-remediate-traefik-runtime-pin-divergence.md)
- [Add five-connector With-CRS/No-MRTS evidence contract (2026-08-10)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260810-01-add-five-connectors-with-crs-no-mrts-contract.md)
- [Allow only canonical empty CRS `.gitmodules` provenance metadata (2026-08-09)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260809-02-allow-exact-empty-crs-gitmodules-provenance.md)
- [Fix Common-version post-apply test-fixture invariance (2026-08-09)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260809-01-fix-common-version-post-apply-test-invariance.md)
- [Migrate the Common-version publisher to a GitHub App token (2026-08-08)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260808-02-migrate-common-version-publisher-app-token.md)
- [PR #50 CI and SonarQube Cloud follow-up (2026-07-26)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260726-04-remediate-pr50-ci-sonar-followup.md)
- [Restore exact ModSecurity v3 recursive topology provenance validation (2026-07-23)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260723-02-remediate-modsecurity-v3-topology-provenance.md)
- [Framework CPython 3.14 CI migration (2026-07-22)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260722-02-migrate-framework-python-314-ci.md)
- [Framework PRs 39–41 consolidation (2026-07-22)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260722-01-consolidate-framework-pr-39-41.md)
- [Framework workflow tooling update (2026-07-21)](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/853ee5486f8dfde6252499510426f8dd3d0b0020/reports/audits/change-records/20260721-01-framework-workflow-tools-update.md)
