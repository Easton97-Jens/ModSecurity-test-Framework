# Change record

**Language:** English | [Deutsch](20261202-02-sdk-contract-spdx-lines.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-02-sdk-contract-spdx-lines |
| UTC date | 2026-12-02 |
| Framework base revision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Issue or pull request | Framework pull request for branch `claude/b3-spdx-sdk-contract-20261202` |

## Motivation and problem statement

Review item B3 adds `SPDX-License-Identifier: Apache-2.0` to every Parent
source file. `check-common-sdk-contract.py` treats any server name in a Common
file, comments included, as an integration reference unless the file also
says that no integration is implied. The license identifier "Apache-2.0"
therefore made every Common file fail with
`server-specific token 'apache' lacks non-integration context`.

## Affected components and security boundaries

`connector_suite/modsecurity_connector_ci/checks/common/check-common-sdk-contract.py`.
The Common host-neutrality rule stays in force for all other text. Parent
gitlink unchanged; MRTS read-only.

## Acceptance criteria

- A line that consists only of an SPDX license identifier is removed before
  the server-token scan. The identifier is one word made of letters, digits,
  dot, plus or minus, optionally inside a C, line or hash comment.
- A server name anywhere else, including on an SPDX line with additional
  words, still fails.
- The forbidden-include check still reads the unmodified text.

## Alternatives considered

Rewording the Parent headers to contain a "no connector" phrase was rejected:
it would satisfy the heuristic by wording instead of meaning, and a standard
SPDX line cannot carry extra text.

## Implementation decision

`SPDX_LICENSE_LINE` matches whole SPDX lines only, and the token scan uses
the text without them.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/common/check-common-sdk-contract.py`
- `reports/audits/change-records/20261202-02-sdk-contract-spdx-lines.md` and `.de.md`

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Check against the Parent B3 branch (313 files with SPDX headers, PR #486) | 0 | `common-sdk-contract: pass`; the unchanged check fails on the first Common file | `b3-spdx-20261202` |
| Check against Parent `master` `d056959c` | 0 | pass, no behavior change without headers | `b3-spdx-20261202` |
| Mutation: `/* apache hook */` added to a Common header | 1 | rejected with the existing message | `b3-spdx-20261202` |
| Mutation: `/* SPDX-License-Identifier: Apache-2.0 nginx hook */` | 1 | rejected (`nginx` lacks context) | `b3-spdx-20261202` |
| `ruff check` on the script; inventory bindings and test views `--check` | 0 | clean, verified | `b3-spdx-sdk-20261202` |
| `make check-documentation test-change-record-contract` | see final section | see final section | `b3-spdx-sdk-20261202` |

## Security impact

No weakening of the Common host-neutrality rule: only a standalone license
identifier is ignored, and mutations with real server references still fail.

## Documentation and runtime evidence

No reader-facing documentation changes. No runtime evidence.

## Checks not run

The full Parent `quick-check` with this Framework revision is recorded in the
Parent B3 pull request.

## Limitations and residual risk

A one-word license identifier that happens to equal a server name would be
ignored on an SPDX line; no such SPDX license exists.

## Final diff and review status

Reviewed staged diff and whitespace before commit; only Framework files.
Parent gitlink disposition: `update_required` after merge.
