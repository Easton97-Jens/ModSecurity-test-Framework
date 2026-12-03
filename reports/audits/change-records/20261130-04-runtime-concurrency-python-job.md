# Change record

**Language:** English | [Deutsch](20261130-04-runtime-concurrency-python-job.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261130-04-runtime-concurrency-python-job |
| UTC date | 2026-11-30 |
| Framework base revision | `9211c55` (Framework `master` at branch creation) |
| Issue or pull request | Framework pull request for branch `claude/b1-runtime-concurrency-job-20261130` |

## Motivation and problem statement

Review item B1 adds the Parent workflow `common-runtime-concurrency.yml` with
the job `runtime-concurrency`. Review item B10 adds the job
`connector-parser-fuzz` to `fuzz-common.yml`. That job installs the canonical Python and runs
`make setup-dev` and `make prepare-runtime-components` before a benchmark and a
ThreadSanitizer run. The Python version contract keeps a closed inventory of
Python-bearing Parent jobs and reports this job as unlisted.

## Affected components and security boundaries

`connector_suite/modsecurity_connector_ci/checks/common/check-python-version-contract.py`
and its test. The new job must still satisfy every normal-job rule (exact
setup step, `check-latest: false`, interpreter verifier before first Python
use). No other boundary changes. Parent gitlink unchanged; MRTS read-only.

## Acceptance criteria

- `EXPECTED_NORMAL_PYTHON_JOBS` contains `common-runtime-concurrency.yml:runtime-concurrency`
  and `fuzz-common.yml:connector-parser-fuzz`.
- The inventory test expects 49 normal jobs and names both new jobs.

## Alternatives considered

Running the benchmark inside an existing listed job was rejected: it would hide
an unrelated runtime check inside a structure or smoke job.

## Implementation decision

One inventory entry and the matching test expectation. The Parent workflow is
delivered separately; the inventory becomes consistent once both are merged
and the Parent pins this Framework commit.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/common/check-python-version-contract.py`
- `connector_suite/modsecurity_connector_tests/test_python_version_contract.py`
- `reports/audits/change-records/20261130-04-runtime-concurrency-python-job.md` and `.de.md`

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_python_version_contract` | 1 | 41 tests, 5 failures; the same 5 fail on unchanged `master` with the same Parent checkout (they need a Parent whose gitlink matches) | `b1-concurrency-job-20261130` |
| `check-python-version-contract.py` against the Parent B1 branch | 1 | the job is no longer reported as unlisted; remaining messages concern the unpinned Framework revision | `b1-concurrency-job-20261130` |
| Framework repository checks | see final section | see final section | `b1-concurrency-job-20261130` |

## Security impact

No security remediation. The listed job remains subject to every Python
interpreter rule of the contract.

## Documentation and runtime evidence

No reader-facing documentation changes. No runtime evidence collected.

## Checks not run

The full Parent `check-python-version-contract` with a matching gitlink can
only run after this commit is pinned in the Parent.

## Limitations and residual risk

Until both changes are merged and pinned, the Parent Python update workflow
reports either the unlisted job (Parent first) or the missing job (Framework
first).

## Final diff and review status

Reviewed staged diff and whitespace before commit; only Framework files.
Parent gitlink disposition: `update_required` after merge.
