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

- [Private matrix and CI follow-up (2026-12-27; unpublished)](CR-20261227-matrix-ci-follow-up.md)
- [Closed native C/C++ source profile (2026-12-27)](CR-20261227-native-cpp-source-profile.md)
- [Lifecycle matrix P1 to P4 (2026-12-25)](20261225-07-lifecycle-matrix.md)
- [Remove the I12 archive (2026-12-25)](20261225-04-remove-i12-archive.md)
- [Current NGINX and runtime test fixtures (2026-12-25)](20261225-03-current-nginx-fixtures.md)
- [Optional response companion in the connector tests (2026-12-25)](20261225-02-optional-response-companion.md)
- [Common Phase 4 hold in the connector checks (2026-12-25)](20261225-01-common-phase4-hold.md)
- [Sonar findings in native test fixtures (2026-12-24)](20261224-02-native-fixture-findings.md)
- [Remove retired connector paths and archive old reports (2026-12-24)](20261224-01-remove-retired-paths.md)
- [Retire Envoy and Traefik implementation paths (2026-12-22)](CR-20261222-retire-envoy-traefik.md)
- [Native connector Framework scope (2026-12-20)](CR-20261220-native-framework-scope.md)
- [Traefik native informational-response regression (2026-11-01)](20261101-01-traefik-native-informational.md)
- [MRTS package completeness and source binding (2026-10-30)](20261030-01-mrts-package-integrity.md)

## Historical records

The 242 English/German record pairs dated October through 15 December 2026 and the files of `reports/audits/findings/` are available at the [archived Git revision `c8a56db5`](https://github.com/Easton97-Jens/ModSecurity-test-Framework/tree/c8a56db5ead33bf7e00fdef61e46c768286ab8b9/reports/audits). The branch `master_archiv_20261224` keeps the same revision. The MRTS record stays here because `connector_suite/modsecurity_connector_ci/tools/build-migration-map.py` names it.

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
