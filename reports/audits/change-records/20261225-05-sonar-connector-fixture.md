# Change record

**Language:** English | [Deutsch](20261225-05-sonar-connector-fixture.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-05-sonar-connector-fixture |
| UTC date | 2026-12-25 |
| Framework base revision | `7ee7c6a21662d9d98d9d44c1d6ef9b76bc2e7396` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

The Sonar workflow compiles all native Framework sources against one fixed
Connector revision. The current one, `1985ee99`, still contains the response
companion, the SPOP agent, and the lighttpd sidecar. The Connector has removed
these products, so the Framework tests must be analysed against a newer
Connector.

The private Sonar action accepts exactly one Connector revision, and the
workflow calls this action by commit. The action therefore has to be merged
before the workflow can use it.

## Affected components and security boundaries

The private Sonar action `.github/actions/sonar-private`, its reviewed digest,
and its offline tests. The workflow still calls the action at `4113b27f` with
Connector `1985ee99`, so the running analysis does not change yet.

## Acceptance criteria

- The action accepts Connector `e35695dd826a294123a4d02a0d98241082f6f26a` only.
- The previous revision, branch names, and other commits are rejected.
- The trust boundary checks of the workflows pass without a change.

## Alternatives considered

- Accept any commit: this would remove the check that the analysed Connector
  was reviewed.
- Change the action and the workflow in one pull request: not possible, because
  the workflow calls the action by the commit that this pull request creates.

## Implementation decision

`FIXTURE` in `main.cjs` names the new revision, and `MAIN_SHA256` in
`sonar_diagnostics_contract.py` names the new digest of this file. The next
pull request moves the workflow pin and the Connector revision together.
Pull request #202 used the same order.

## Changed files and tests

- `.github/actions/sonar-private/main.cjs`
- `modsecurity_test_framework/sonar_diagnostics_contract.py`
- `tests/security_regression/sonar-private-diagnostics.test.cjs`: the previous
  revision is now one of the rejected values.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `node --test tests/security_regression/sonar-private-diagnostics.test.cjs` | 0 | 44 passed | local |
| `test_common_canonical_pins`, `test_sync_canonical_workflow_pins`, `test_update_workflow_tools` | 0 | Passed | local |
| `check-ci-security-contract.py`, `check-github-actions-workflows.py` | 0 | Passed | local |

## Security impact

None. The action still accepts one reviewed Connector revision, and the token
handling is unchanged.

## Documentation and runtime evidence

This record exists in English and German. No runtime evidence is claimed.

## Checks not run

- The changed action does not run in this pull request, because the workflow
  still calls the previous commit. It runs for the first time in the next one.

## Limitations and residual risk

- Until the next pull request is merged, the analysis uses the older Connector.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
