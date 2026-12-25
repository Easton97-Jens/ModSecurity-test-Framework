# Change record

**Language:** English | [Deutsch](20261225-06-remove-retired-product-tests.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-06-remove-retired-product-tests |
| UTC date | 2026-12-25 |
| Framework base revision | `7ee7c6a21662d9d98d9d44c1d6ef9b76bc2e7396` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

The Connector removed the HAProxy SPOP agent and the lighttpd sidecar with its
pull request #602, and the response companion with #615. The Framework still
contained their runners, fixtures, and tests. They can no longer compile or
run.

The removal of the companion also broke tests of products that still exist. The
HAProxy binding self-test and the lifecycle observer no longer compiled.

## Affected components and security boundaries

Connector tests, their C fixtures and runners, the native analysis recipes, and
the Sonar workflow. No product code changes.

## Acceptance criteria

- A test is deleted only if the product it checks no longer exists on the
  Connector `master`.
- Tests of existing products keep their checks and compile against Connector
  `e35695dd`.
- All native Framework sources compile in the Sonar analysis.
- `quick-check` passes.

## Alternatives considered

Keeping the files as history: the archive branch `master_archiv_20261224`
already preserves them.

## Implementation decision

- Deleted: the SPOP H1 and H2 runners with their observer, schemas, and tests;
  the lighttpd sidecar runner, build helpers, and tests; the fixtures and tests
  of the response companion.
- Adapted to the HAProxy filter inside the process: the binding self-test, the
  host caller test, the event tests, and the source contracts. The host caller
  test now also covers holding, releasing, and aborting a response.
- The lifecycle observer no longer observes companion functions.
- The Sonar workflow analyses the native sources against Connector `e35695dd`
  and calls the private action at the commit that accepts this revision.
- `h2_evidence.py` keeps the evidence reader for the HAProxy HTTP/2 acceptance.
  It was part of the Envoy adapter, which was deleted earlier.

## Changed files and tests

39 files are deleted, 72 changed, and 7 added; three of the added files replace
deleted ones under a new name. About 25,000 lines are removed.

| Test | Result with Connector `e35695dd` before | Now |
| --- | --- | --- |
| HAProxy binding self-test | Did not compile | Passes |
| `test_haproxy_i10_host_callers` | Failed: missing companion functions | Passes, with mutation checks for redirect, hold, and abort |
| `test_native_lifecycle_observer` | Did not compile | Passes |
| `test_engine_response_limits` | Three programs did not compile | Passes |

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `make quick-check` with Connector `e35695dd` | 0 | Passed | local |
| Compile all native sources like the Sonar workflow | 0 | 48 of 48 | local |
| HAProxy binding self-test with libModSecurity 3.0.18 | 0 | Passed | local |
| `test_haproxy_i10_host_callers` with sanitizers and the HAProxy 3.2.28 headers | 0 | Passed | local |
| The changed test modules | 0 | Passed, except the modules listed under limitations | local |

## Security impact

None on the product. The Sonar workflow keeps its trust boundary: one reviewed
action commit and one reviewed Connector revision.

## Documentation and runtime evidence

This record exists in English and German. The documentation no longer links to
deleted files. The SPOP chapters of the HAProxy harness are marked as
historical. No runtime evidence is claimed.

## Checks not run

- No live host run. The Connector pull request #615 lists its live results.

## Limitations and residual risk

These on-demand modules failed before this change and still fail, because they
describe removed products or an outdated state:

- `test_haproxy_h2_acceptance`, `test_haproxy_h2_bundle`,
  `test_haproxy_h2_p4_modes`
- `test_sonar_reliability_contract`, `test_nginx_exact_head_gate_contract`
- `test_sonar_analysis_contract`

`run_haproxy_smoke.sh` and some chapters of the documentation still describe
the SPOP path.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
