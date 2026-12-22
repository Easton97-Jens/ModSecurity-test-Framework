# Component, action, and tool version refresh

**Language:** English | [Deutsch](CR-20261222-version-refresh.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261222-version-refresh |
| Date (UTC) | 2026-12-22 |
| Base revision | 412e200b |

## Motivation and problem statement

Several pinned components, GitHub Actions, and security tools were behind their
current reviewed releases. The scheduled maintenance workflow did not renew
them: `ci/tools/sync-canonical-workflow-pins.py` failed to import
`modsecurity_test_framework` when the workflow ran it as a script, so the whole
version plan ended as `fatal`.

## Affected components and security boundaries

The change touches the canonical pins in `ci/lib/common.sh`, the component lock
and manifest, the security-tool lock, seven workflows, the CRS contract views,
and the generated active-case digest and selection archive. Every pin remains an
exact version with a commit or a SHA-256 digest. No check, permission, or trust
boundary is relaxed.

## Acceptance criteria

- The pin synchronization runs from any working directory.
- The maintenance resolver accepts the complete candidate, including the
  downloaded tool assets.
- All pin, lock, workflow, CRS, documentation, and Change Record checks pass.
- The test groups report no failure that the base revision does not report.

## Alternatives considered

Editing single pins by hand was rejected, because the lock, manifest, workflow,
CRS, and archive views have to change together. The Framework's own resolver and
synchronization tools produced this change instead.

## Implementation decision

| Component | Previous | New |
| --- | --- | --- |
| ModSecurity | 3.0.18 | 3.0.19 |
| OWASP CRS | 4.30.0 | 4.31.0 |
| HAProxy and HAProxy HTX | 3.2.28 | 3.2.29 |
| Traefik | 3.7.22 | 3.8.3 |
| OpenSSL | 4.1.0 | 4.1.1 |
| AWS-LC | 5.13.0 | 5.19.0 |
| PCRE2 | 10.49 | 10.50 |
| go-ftw | 2.6.2 | 2.8.0 |
| Node.js | 26.13.0 | 26.15.1 |
| Ruff | 0.17.4 | 0.17.8 |
| Zizmor | 1.32.0 | 1.33.1 |
| OSV-Scanner | 2.7.1 | 2.8.1 |
| Scorecard | 5.6.0 | 5.7.0 |
| codeql-action | 4.39.3 | 4.39.7 |
| create-github-app-token | 3.3.0 | 3.5.0 |
| create-pull-request | 8.1.2 | 8.1.4 |
| dependency-review-action | 5.0.0 | 5.0.1 |
| setup-go | 7.0.0 | 7.1.0 |
| setup-node | 7.1.0 | 7.2.0 |

The pin synchronization now adds its own checkout to `sys.path`, as
`sync-crs-contract-views.py` already does.

Ruff 0.17.8 reports a local variable in `refresh-connector-reports.py` that hid
the imported function `connector_root`. The `bounded-smoke` profile would have
stopped there with an `UnboundLocalError`; the import now has its own name.

`.gitleaks.toml` excepts one more public value: the commit of
`create-github-app-token` 3.5.0, only as this exact value and only in
`ci/lib/common.sh`. It matches the upstream tag.

These versions stay unchanged on purpose:

- `sonarqube-scan-action` stays at 8.4.1. The Framework's Sonar contract and the
  Connector repository's component synchronization accept only this commit, so
  its update needs a coordinated transition across both repositories.
- ShellCheck 0.12.0, `sonarqube-scan-action` 9, and PyYAML 6.0.5 are releases
  that the resolver reserves for a manual review.
- The protected NGINX root broker keeps CRS 4.30.0 and NGINX 1.31.4. These
  literals form their own reviewed trust anchor and follow a protected gitlink.
- `test_compiler_guides.py` expects ModSecurity 3.0.18 in the Connector guides.
  It can change only together with those guides.

## Changed files and tests

- Pins and locks: `ci/lib/common.sh`, `ci/provisioning/runtime-component-lock.json`,
  `ci/provisioning/runtime-components.manifest.json`,
  `ci/tooling/security-tools.lock.yml`
- Workflows: the seven files under `.github/workflows/` that use a renewed action
  or the Node.js version
- CRS views: the framework contract catalog, `crs_sqli_anomaly_block.yaml`, and
  the three With-CRS/no-MRTS schemas
- Generated: `active-cases.json` and `test-selection-archive.generated.json`
- `TEST-COVERAGE-SUMMARY.md`: `coverage_summary_stamp.py --mark-stale` changed only
  the stamp and the freshness line, because the CRS case file changed. Every number
  is unchanged.
- Documentation: `docs/github-actions-workflow-security.md` and its German version
- Tests: a new test runs the pin synchronization as a script from another
  directory; it fails without the import correction. `test_component_sbom.py`
  expects the new HAProxy and Traefik versions.

## Commands and results

| Command | Exit | Result |
| --- | --- | --- |
| `update-workflow-tools.py validate-canonical-generated-candidate --verify-tool-assets --validate-proposed-tree` | 0 | Candidate accepted, tool assets match their digests |
| `make` for 13 checks: component lock, components, common/Python/workflow/CRS pins, Python version, workflows, documentation links, bilingual documents, variables, paths, Change Records | 0 | All passed |
| `unittest discover -s tests/makefile_contract`, `tests/contract_api`, `tests/ci_security` | 0 | All passed |
| `unittest discover -s tests/no_crs` | 1 | 710 tests, 18 failing cases; the base revision reports the same 18 |
| `unittest discover -s tests/security_regression` | 1 | 605 tests, 45 failing cases; the base revision reports the same 45 |

## Security impact

The refresh adopts current upstream releases, including the ModSecurity 3.0.19,
OpenSSL 4.1.1, and HAProxy 3.2.29 maintenance releases. This record does not
assess their individual advisories.

## Documentation and runtime evidence

The workflow security guide lists the new action versions in both languages. No
host runtime was built or started with the new components.

## Checks not run

The full host campaign behind `ON_DEMAND_TESTS=1` was not run, because it needs a
separate authorization. The local Sonar secrets scan did not reach its host; the
diff was reviewed for credentials by hand, and CI runs its own secret scan.

## Limitations and residual risk

The coverage summary stays marked as stale until someone runs
`make generate-test-matrix`.

Host builds with the new HAProxy, OpenSSL, AWS-LC, PCRE2, and ModSecurity
versions are proven only by CI or a later host run. Draft #307 also selects
ModSecurity 3.0.19 and will conflict in `ci/lib/common.sh`.

## Final diff and review status

The complete diff was reviewed against the version plan. The change is delivered
as a draft pull request for CI and SonarQube Cloud.
