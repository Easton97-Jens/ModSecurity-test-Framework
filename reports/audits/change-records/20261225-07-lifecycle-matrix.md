# Change record

**Language:** English | [Deutsch](20261225-07-lifecycle-matrix.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-07-lifecycle-matrix |
| UTC date | 2026-12-25 |
| Framework base revision | `7202352be0e3e287150689eba77d4f0e17c273e2` |
| Issue or pull request | Framework pull request of branch `claude/project-thread-39mw3h`; Parent pull request 618 |

## Motivation and problem statement

The owner wants every connector to handle Phases 1 to 4 with allow, deny, and
redirect in each Phase 4 mode `off`, `safe`, and `strict`, over HTTP/1.1,
HTTP/2, and HTTP/3, and to write its own Phase 4 log whose target the operator
chooses. Parent ADR-006 names this as criterion R1. The Framework had single
cases for parts of it, but no runner that crosses all of it against one host.

## Affected components and security boundaries

- `tests/runners/live_matrix.py`, `live_matrix_hosts.py`, `live_matrix_run.py`:
  new runner. It starts a loopback backend and the host on loopback ports only,
  writes host files only below the given output directory, refuses an output
  directory inside the Framework checkout, and records statuses, byte counts,
  and rule IDs, never a body.
- Two on-demand NGINX tests now expect the Phase 4 log event in mode `off`.
  This follows the Parent change in pull request 618.

## Acceptance criteria

- The matrix covers each phase, action, mode, and protocol, plus the held and
  the larger Phase 4 body.
- The expected results match the Parent document of Phase 4 results.
- The log targets `own`, `general`, `both`, and `none` are each checked for the
  log that must exist and the log that must not exist.
- A run against NGINX built with `h1-h2-h3-quic` passes.
- The unit tests run without a host.

## Alternatives considered

- New YAML cases for the existing smoke harnesses: each harness covers one host
  and does not cross modes, protocols, and log targets in one run. The HAProxy
  and lighttpd harnesses have no Phase 4 mode.
- One test per combination in the case catalog: 189 entries per connector that
  differ only in their parameters.

## Implementation decision

The matrix is data: rules, requests, and expected results live in
`live_matrix.py`. A renderer per host writes its configuration; NGINX and Apache
are the first. Apache runs over HTTP/1.1, h2c, and HTTP/2 only, because it has
no released HTTP/3. The client is curl; HTTP/3 needs a curl with HTTP/3, passed with
`--h3-curl`. Each mode runs with the log target `both`, and three requests in
mode `safe` check the other targets.

## Changed files and tests

- New runner files and `tests/runners/test_live_matrix.py` (25 unit tests,
  including boundary cases at the 64 KiB hold, empty input, missing logs, and
  malformed log lines).
- `Makefile`: targets `test-live-matrix-contract`, part of `lint`, and
  `live-matrix`.
- `connector_suite/modsecurity_connector_tests/test_nginx_late_error_results.py`
  and `test_nginx_native_intervention_chain.py`: mode `off` now writes the
  Phase 4 event.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `make test-live-matrix-contract` | 0 | 25 tests pass | None |
| `live_matrix_run --connector apache`, HTTP/1.1, h2c, HTTP/2, all modes and log targets, Parent revision with pull request 618 | 0 | 144 of 144 requests pass; 48 of 144 before the Parent fix | None, local run |
| `live_matrix_run --connector nginx`, all modes, protocols, and log targets, Parent revision with pull request 618 | 0 | 189 of 189 requests pass | None, local run |
| Same run against the NGINX module without the Parent fix | 1 | 181 of 189; mode `off` misses the Phase 4 rule in the own log | None, local run |
| `test_nginx_late_error_results`, `test_nginx_native_intervention_chain` with `ON_DEMAND_TESTS=1` against the Parent fix | 0 | 16 and 14 tests pass | None |
| `make check-bilingual-docs check-doc-links check-repository-path-references` | 0 | documentation checks pass | None |

## Security impact

No security remediation. The runner listens on loopback only and stores no
body content. The test key and certificate for HTTP/2 and HTTP/3 are generated
per run in the output directory.

## Documentation and runtime evidence

`docs/testing/lifecycle-matrix.md` and its German companion, links in
`docs/README.md` and `docs/README.de.md`, and `LIVE_MATRIX_ARGS` in the
variable reference. The NGINX run is local runtime evidence, not a recorded
evidence run, and promotes no capability.

## Checks not run

- HAProxy and lighttpd: no renderer yet.
- The full `make lint` chain: the new target was run on its own.
- No CI job calls `live-matrix` yet; it needs built hosts and an HTTP/3 curl.

## Limitations and residual risk

- The two updated NGINX tests fail against a Parent revision without pull
  request 618. Both are on-demand tests.
- Free ports are chosen before the host binds them, so a parallel process can
  take one in between; the run then reports the host start as blocked.

## Final diff and review status

The complete diff was read, whitespace was checked, and no secret or private
path is included.
