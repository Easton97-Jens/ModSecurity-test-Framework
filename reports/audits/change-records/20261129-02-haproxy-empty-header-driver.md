# Change record

**Language:** English | [Deutsch](20261129-02-haproxy-empty-header-driver.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-02-haproxy-empty-header-driver |
| UTC date | 2026-11-29 |
| Framework base revision | c44d609035c3093b29baef79276d26a9b466977f |
| Issue or pull request | None; local task worktree |

## Motivation and problem statement

The HAProxy case sender passed HTTP header lines directly to curl. Curl interprets `Name:` as suppression, so a case with a present empty field reached the server without that field. The historical empty-header case had its rule in the effective ruleset; this client behavior invalidated the intended fixture input.

## Affected components and security boundaries

Framework HAProxy request sender and its focused loopback regression. Parent product source, Parent gitlink and MRTS are external and unchanged by this correction. Only harmless loopback requests are used.

## Acceptance criteria

A present empty header reaches the server as one empty field. Absent fields remain absent; normal values containing a colon and duplicate fields preserve their values and order. The unchanged sender must demonstrate the original failure.

## Alternatives considered

Changing the shared serializer would put curl syntax into HTTP header files and affect other clients. Translate empty fields only at the HAProxy curl boundary instead.

## Implementation decision

Map an empty value or the serializer's single formatting space after the first colon to curl's `Name;` syntax. Preserve all other header lines. The shared runner serializer stays unchanged. Explicit no-op default branches retain other lines and values, addressing the two shell:S131 reports without changing wire behavior.

## Changed files and tests

`connector_suite/adapters/haproxy/harness/run_haproxy_smoke.sh` and `connector_suite/modsecurity_connector_tests/test_haproxy_empty_header_driver.py`. The test uses the existing real curl and loopback HTTP collector. Source binding and specialist archive metadata are refreshed through their native generators. This paired record documents the change.

## Commands and results

Focused checks use the Framework-owned interpreter, explicit Parent/Framework source revisions, `ON_DEMAND_TESTS=1` and external temporary/output roots. The unchanged sender failed two empty-header subcases while the absent/nonempty/duplicate controls passed. After the correction all three tests passed, including both empty forms. `rtk bypass sh -n connector_suite/adapters/haproxy/harness/run_haproxy_smoke.sh` passed. Native inventory generators and documentation validation are recorded in the task handoff.


| Command | Exit | Evidence |
| --- | --- | --- |
| `rtk bypass env ... python -B -m unittest modsecurity_connector_tests.test_haproxy_empty_header_driver` | 0 | 3 tests; `chat05-empty-header-20261129/focused.log` |
| `rtk bypass env ... python -B connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --apply` | 0 | One source digest; 80 selectors/100 cases unchanged |
| `rtk bypass env ... python -B connector_suite/modsecurity_connector_ci/tools/update-test-archive.py` | 0 | Only inventory digest changed; 8620 definitions unchanged |
| `rtk bypass make check-active-inventory FRAMEWORK_ROOT=...` (Parent entry) | 0 | `chat05-empty-header-20261129/inventory.log` |
| Change Record, variable documentation and link checks | 0 | `records.log`, `variables.log`, `links.log` in the task evidence root |
| `rtk bypass git diff --check` | 0 | No whitespace errors |

## Security impact

No product vulnerability remediation is claimed. The correction preserves the intended synthetic test input; it does not change connector security controls.

## Documentation and runtime evidence

Real curl requests were observed by an independent loopback HTTP server. This validates client wire behavior and does not prove HAProxy engine rule matching or hosted P1–P4 acceptance. No historical attack payload was replayed.

## Checks not run

No Sonar hook or manual Sonar scan ran, following the current explicit user instruction. No complete connector matrix or CI run was performed for this focused change.

## Limitations and residual risk

The historical case requires a fresh hosted run before it can earn PASS. Existing historical evidence remains unchanged. This fix supports the existing serializer forms and preserves nonempty header semantics.

## Final diff and review status

Local task branch only; exact commit and validation logs are reported in the handoff. No push, pull request or merge is claimed. Parent gitlink disposition: unchanged. MRTS impact: default_read_only.
