# Change Record: native CI source-profile and publisher handoffs

**Language:** English | [Deutsch](CR-20261228-nginx-source-profile-handoff.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261228-nginx-source-profile-handoff |
| Date (UTC) | 2026-12-28 |
| Base revision | `fbc096df8a2ff9b78371b8d189579d3400f1bd1d` |

## Motivation and problem statement

The official native update PR builds NGINX but loses CONNECTOR_TEST_SOURCE_PROFILE at its later env -i boundary, selecting legacy sources and rejecting the inventory before host cases start. A separately reviewed native publisher correction also needs exact source-profile admission while old master is still used for the official pin handoff.

## Affected components and security boundaries

Framework-owned exact-head composite, existing contract tests, two explicit specialists, officially derived metadata and paired documentation. Native publisher implementation and pins are delivered separately. MRTS remains read-only. Environment isolation, source admission, exact revision, worker identity, private root, two-case selector and existing PR identity controls remain enforced.

## Acceptance criteria

Preserve native-cpp, default and an unset caller through the actual clean-environment shell block and exactly one CLI option. Preserve the canonical 50-execution/60-case selection and exact source-set equality. In native-cpp admit exactly the existing native publisher and its four-reference body-file correction; retain only the original Parent publisher digest in the default profile. Reject partial renaming, another output root, omitted identity recheck and credential persistence.

## Alternatives considered

Inferring the profile from missing files would violate its explicit contract. Inheriting the whole environment or removing source checks would change isolation or admission. The selected fix carries the existing profile explicitly across the established boundary.

## Implementation decision

Add the existing profile to env -i and the explicit --source-profile option. Reconcile one stale strict test with the unchanged canonical sixteen-source NGINX closure. Keep the existing Parent publisher digest and add two separately pinned native digests selected only by native-cpp; all other normalization and contract checks remain unchanged. Two new on-demand specialist modules execute the checked-in shell through synthetic observation endpoints, including twelve publisher behavior expectations. No live PR mutation or WAF host is performed by these regressions.

## Changed files and tests

Eleven paths: composite action; existing NGINX and CI-security contract tests; two new specialist modules; two officially generated metadata files; paired native-profile guide; this Change Record pair. Default case selectors and inventory structure stay unchanged. Generators refresh only the two existing changed test-source bindings and archive three new explicit specialist methods.

## Commands and results

With explicit native a54bd69 and Framework fbc096d development contexts plus the reviewed deltas, canonical validation v5 passes all 36 explicitly selected methods (the three NGINX modules, publisher-body specialist and existing local-Git/identity module). This includes three NGINX callers, twelve publisher behavior expectations and four rejected publisher mutations. Both official metadata --check modes pass. The complete native candidate make quick-check exits 0. An independent comparison of staged canonical bytes proves exactly two existing source-SHA changes, unchanged inventory structure/selectors and 50 executions/60 cases, plus three new archived on-demand methods. A separate nested fbc096d worktree provides relative documentation targets only; the native recorded gitlink stays unchanged. Earlier failed setup and test-mutation attempts are retained privately, including missing nested documentation targets and Windows/Git line-ending drift. Final paired documentation, scoped secret scan and staged-path checks are repeated before publication.

## Security impact

The maintainer explicitly authorized publication of the reviewed native publisher correction; its advisory remains private. The Framework admits only exact profile-specific publisher bytes and retains token, permission, identity, draft, marker, revision and Gate checks. The NGINX regression proves an unrelated inherited variable is absent. No credentials, private logs or advisory details are included.

## Documentation and runtime evidence

The paired source-profile guide documents explicit environment propagation and bounded publisher admission. Regressions prove shell/environment behavior, identity rejection and closed shape admission. They do not prove a live GitHub publication, hosted NGINX run, C/C++ runtime, load result or production qualification.

## Checks not run

Hosted current-head CI and a real native exact-head rerun require publication, separately authorized Framework integration and official Parent pin adoption. Native master still uses its existing publisher until its own reviewed PR is separately integrated. These local control-plane checks do not qualify connector runtime or production acceptance.

## Limitations and residual risk

A real official existing-PR update and connector acceptance remain separate work on the final exact tuple. The default legacy publisher is not silently replaced by the native variant. This change does not qualify the six blocked lighttpd stability profiles.

## Final diff and review status

The intended Framework-only scope is eleven paths. Canonical source bindings and archive are independently verified; standard selection stays at 50/60 and source admission stays closed. The complete local candidate quick-check and 36 focused methods pass. Final documentation, scoped secret scan and staged-path verification precede publication; hosted current-head evidence remains separate.
