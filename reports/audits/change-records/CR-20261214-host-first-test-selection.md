# Change Record: CR-20261214-host-first-test-selection

**Language:** English | [Deutsch](CR-20261214-host-first-test-selection.de.md)

## Identity

| Field / Feld | Value / Wert |
| --- | --- |
| Change ID | CR-20261214-host-first-test-selection |
| UTC | 2026-12-14 |
| Framework base | `07e233d3a5ca555845e28dca8ef43596d1c8412a` |

## Motivation and problem statement

Prioritize real request traffic in the capped default inventory without deleting tests or treating a compatibility result as a native result.

## Affected components and security boundaries

Framework selection, dispatch and reporting only. Parent source, gitlink, MRTS, CI permissions, security checks and provenance validators are unchanged.

## Acceptance criteria

The host-only target selects six bound host invocations and 12 cases, with no config-only rows. The default cap remains 100. The two moved tests remain executable only on demand.

## Alternatives considered

Reclassifying the current compatibility routes as native would overstate coverage. Automatically running the entire native lifecycle catalogue would change its evidence and scheduling contract. Retain the existing explicit native lane.

## Implementation decision

Add NGINX H1 allow/deny to the existing strict No-CRS dispatch. Move the synthetic HAProxy/SPOP observation and historical configuration ledger to on-demand. The host-only wrapper retains remaining results after a failing host, without relaxing the final result.

## Changed files and tests

Inventory, native argument admission, No-CRS dispatcher, Connector Make target, regenerated selection archive, consumer docs and this bilingual record.

## Commands and results

| Check | Result |
| --- | --- |
| Inventory binding and archive generators, check mode | Passed |
| Admitted selection and NGINX canonical plan | 6 host executors, 12 selected cases, default 100; NGINX plan contains exactly its 2 cases |
| On-demand HAProxy/SPOP and configuration ledger | 2 passed, no skips |
| Selected NGINX host execution | BLOCKED (77); provisioning rejected the shell ownership or mode, no request ran |

## Security impact

No security remediation. Source bindings, failure propagation, privilege boundaries and existing security gates are preserved.

## Documentation and runtime evidence

English and German connector-suite docs distinguish configuration, compatibility smoke and native lifecycle. No runtime pass was recorded.

## Checks not run

No full six-host run, P2–P4 claim, default suite execution or framework-wide lint on the protected/pinned runner.

## Limitations and residual risk

The Parent must consume a reviewed Framework pin before its default changes. Compatibility profiles are still compatibility-only. Explicit native host receipts remain necessary.

## Final diff and review status

Draft for review. The host blocker was retained, not made to pass; only Framework files are in scope.
