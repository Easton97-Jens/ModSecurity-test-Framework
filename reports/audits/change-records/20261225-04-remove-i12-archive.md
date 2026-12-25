# Change record

**Language:** English | [Deutsch](20261225-04-remove-i12-archive.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-04-remove-i12-archive |
| UTC date | 2026-12-25 |
| Framework base revision | `0cfd1963e859ff87f77a71a4abb4535464927abe` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

The I12 archive holds sources, runners, and results of a capture campaign from
October 2026. It covers Apache, NGINX, HAProxy, and lighttpd of that time, and
also products that no longer exist: the HAProxy SPOP agent, the response
companion, and the lighttpd sidecar. The owner approved the removal on
2026-12-25 for every file that nothing needs.

## Affected components and security boundaries

The directories `lifecycle/i12` and `lifecycle/apache-i12`, the I12 runners of
the HAProxy harness, three report generators, and their tests. No product code
and no runner of the current evidence targets changes.

## Acceptance criteria

- No build, test, workflow, or license needs a removed file.
- Every I12 file that is still in use stays.
- `quick-check`, the documentation checks, and the adapted tests pass.

## Alternatives considered

Keeping the whole archive was rejected: no build, test, or workflow can use its
captures with the current Connector. Removing every I12 file was rejected too,
because five of them are still in use.

## Implementation decision

### Why nothing needs the files

- Every capture is bound to the hashes of the source files it instruments. The
  seven capture profiles name 40 such files. With the current Connector, 36
  differ, three no longer exist, and one matches. No profile matches
  completely, so none can be applied any more.
- The removed tests check the capture programs, their overlays, and the
  recorded results, not the current connectors.
- The remaining callers are adapted in this change, see below.
- No license requires keeping them. Three data files held old copies of NGINX
  connector sources; the current sources and their license are in the
  Connector repository.
- The branch `master_archiv_20261224` keeps them.

### Files that stay

| File | Reason |
| --- | --- |
| `lib/i12_path_safety.py`, `config/testing/i12/apache-native-oracle-overrides.json`, `test_i12_path_safety.py` | `run_apache_smoke.sh` uses them through `apache_oracle_overrides.py` |
| `test_apache_i12_mapper.py`, `apache_i12_mapper_probe.c` | They compile the current Apache request mapper |

### Adapted callers

- `test_tls_protocol_floor.py` checked two TLS clients of the archive. It now
  checks the TLS client of the HAProxy HTX smoke with the same cases: TLS 1.0
  and 1.1 refused, TLS 1.2 and 1.3 accepted, wrong host name and unknown
  certificate refused.
- `ci-findings-regressions.yml` no longer runs the process test of the removed
  companion client.
- `test_native_sonar_null_guards.py` keeps the six lighttpd cases. The two
  removed cases checked a fault library of the archive.
- `check-repository-path-references.py` loses its exemption for two archived
  data files. The check has fewer exceptions now.
- `test_native_assert_ndebug_contract.py` no longer skips files with `i12` in
  their name.
- `test_sonar_path_boundaries.py` is removed. It could not be imported since
  the Traefik clients were removed, and its last other subject was a program
  of the archive.
- The entries in `.gitleaks.toml` stay, because the full scan reads the
  history.

## Changed files and tests

- Removed: 279 files with about 128,000 lines, among them 65 test modules with
  1003 test methods
- Adapted: the callers named above, `ci-findings-regressions.yml`,
  `native-cfamily-recipes.py`, `run-on-demand-triage.py`,
  `active_test_inventory.py`, and two documents
- Refreshed: `active-cases.json`, `source-map.json`, `test-map.tsv`, and the
  generated test archive. The default selection has 60 instead of 63 cases:
  the two fault library cases and one case of an archived ledger are gone.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| The adapted and the kept test modules | 0 | 76 passed | local |
| `make quick-check` with Connector `master` `c3fce4f2` | 0 | Passed | local |
| Change-record, link, path, and variable checks | 0 | Passed | local |

## Security impact

None on the product. The TLS checks keep their cases with a client that is
still in use, and one exemption of the path check is gone.

## Documentation and runtime evidence

This record exists in English and German. The removed results describe
revisions from October 2026 and prove nothing about the current connectors.

## Checks not run

- No live host run. No product file and no current runner changes.

## Limitations and residual risk

- Reports in the Connector repository that name I12 files are history. They
  point to files that only the archive branch has.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
