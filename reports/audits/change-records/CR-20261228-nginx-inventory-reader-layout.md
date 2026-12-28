# Change Record: readable private NGINX inventory output

**Language:** English | [Deutsch](CR-20261228-nginx-inventory-reader-layout.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261228-nginx-inventory-reader-layout |
| Date (UTC) | 2026-12-28 |
| Base revision | `e20fbfbdf32ffb02cd1ad16924d90786cef9d698` |

## Motivation and problem statement

Native PR #7 at dc2c7f5 preserves its explicit source profile but its hosted NGINX inventory admission fails before host cases. The native projection is written under a root-owned 0711 ancestor. The unprivileged runner can traverse that ancestor but cannot open it for reading, as required by the descriptor reader.

## Affected components and security boundaries

Framework-owned composite, its existing regression, exact current-source amendment, generated metadata and paired documentation. Product code, native gitlinks and MRTS are outside this change. The descriptor reader and all directory modes remain unchanged.

## Acceptance criteria

Use the existing runner-owned 0700 native-fixture root for both inventory output declarations. Preserve the private provisioning temp root, source profile, exact revision, selector, worker identity and host evidence roots. Preserve the canonical 50 executions and 60 cases.

## Alternatives considered

Opening the root-owned provisioning ancestor to directory listing would alter its privacy contract. Changing the descriptor reader would broaden a shared admission interface. The already allocated private native fixture provides the required readable ancestry.

## Implementation decision

Change the output environment and CLI argument to NATIVE_FIXTURE_ROOT and recheck its existing identity/mode immediately before use. Retain the immutable migration baseline and replace only the exact admitted current-source hash through the existing closed amendment table.

## Changed files and tests

Eleven Framework paths: composite, current-source amendment and existing anchor test, existing shell handoff and exact-head contract regressions, two generated metadata files, source-profile guide pair and this record pair. No new default execution or case.

## Commands and results

The extended actual-YAML regression fails for native-cpp, default and unset callers before the correction, and passes afterwards. It checks both output declarations, preserves the provisioning temp path and round-trips bytes through the unchanged descriptor reader. A separate local unprivileged-child experiment rejects the old 0711 ancestry with EACCES and reads identical inventory bytes under the existing private fixture model. All 36 focused methods pass after updating the existing exact-head output assertion. Official metadata checks and pinned Ruff lint/format checks pass. An independent staged-byte comparison proves one existing source-binding update, the same 50 executions/60 cases and three existing archive source-hash updates with all other inventory/archive data unchanged. The full native candidate Quick Check exits 0. Standalone Framework lint and documentation checks exit 0. The bounded scan of all eleven candidate files reports no secrets; final record and staged checks accompany publication.

## Security impact

This corrects a caller path incompatibility after an intended fail-closed rejection. It does not relax validation or grant additional directory access. The existing worker cannot traverse the private provisioning leaf; its ancestor modes are preserved. No new vulnerability or product runtime fix is claimed.

## Documentation and runtime evidence

The paired guide describes the inventory and provisioning roots. The regressions establish invocation and file-reader behavior. They do not execute the hosted NGINX host cases or qualify production behavior.

## Checks not run

Current-head hosted CI and a new official native pin adoption require publication and separately authorized Framework integration. Local control-plane validation does not replace the real hosted NGINX run or final product acceptance.

## Limitations and residual risk

The native update remains separate. The six blocked full lighttpd stability profiles are unaffected. A current hosted exact-head NGINX result is still required.

## Final diff and review status

Prepared on a separate Framework branch from e20fbfb. Targeted red/green regressions, canonical metadata, independent staged selection proof, full native candidate Quick Check, standalone Framework lint, documentation and bounded Secrets validation pass. Final record and staged checks accompany publication. No merge or native pin update is performed by this patch.
