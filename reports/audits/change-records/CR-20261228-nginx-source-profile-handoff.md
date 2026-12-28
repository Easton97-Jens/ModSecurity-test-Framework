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

The first hosted lint rejects the changed composite against its immutable migration source. Register the correction through the existing REVIEWED_CURRENT_SOURCE_AMENDMENTS mechanism: retain baseline 2fbf70e6497ca8d7b11ff322b8ccc8a17216db95b3d085d1b254e53c2a9dc0d5 and admit only current c13703fa02ee4f00d9f86df2d959a8c633e2f98240123cd386aefa18dc33111e. A byte comparison proves that removing the two added profile lines reconstructs the baseline exactly. Extend the existing closed amendment table test; its wrong-baseline regression also covers this entry. No registry path, immutable lock or authentication rule is exempted.

## Changed files and tests

Thirteen Framework paths: composite action; exact current-source amendment and its existing migration-anchor regression; existing NGINX and CI-security contract tests; two new specialist modules; two officially generated metadata files; paired native-profile guide; this Change Record pair. Default case selectors and inventory structure stay unchanged. Generators refresh only two existing changed test-source bindings and archive three new explicit specialist methods.

The archive additionally refreshes the existing Framework migration-anchor test source hash; its definitions, selectors and all default cases are unchanged.

## Commands and results

With explicit native a54bd69 and Framework fbc096d development contexts plus the reviewed deltas, canonical validation v5 passes all 36 explicitly selected methods (the three NGINX modules, publisher-body specialist and existing local-Git/identity module). This includes three NGINX callers, twelve publisher behavior expectations and four rejected publisher mutations. Both official metadata --check modes pass. The complete native candidate make quick-check exits 0. An independent comparison of staged canonical bytes proves exactly two existing source-SHA changes, unchanged inventory structure/selectors and 50 executions/60 cases, plus three new archived on-demand methods. A separate nested fbc096d worktree provides relative documentation targets only; the native recorded gitlink stays unchanged. Earlier failed setup and test-mutation attempts are retained privately, including missing nested documentation targets and Windows/Git line-ending drift. Final paired documentation, scoped secret scan and staged-path checks are repeated before publication.

Hosted lint 52295128414 fails at the frozen NGINX source digest, after inventory/archive checks pass. The separate canonical-common-pin validation and complete independent ci/tools/safe-make.sh lint both exit 0. The latter includes the existing exact amendment/incorrect-baseline regressions, component provenance, API/workflow contracts, 96 documentation pairs and coverage-summary freshness. Final metadata, paired-documentation, staged-scope and scoped-secret checks are repeated for the remediation.

After the anchor-table extension, the official archive generator refreshes exactly one additional existing Framework test-source SHA. The independent staged comparison also verifies this exact staged blob; no additional archive structure, method count or selection changes are admitted.

Hosted Python-quality run 52301106910 requests deterministic wrapping of the long amendment-table key. The repository-pinned Ruff check and format --check both pass after that one formatting correction. An independent comparison proves the entire test module AST is identical to its pre-format published version. The official generator refreshes the same existing archive source-hash slot; definitions and selection remain unchanged.

## Security impact

The maintainer explicitly authorized publication of the reviewed native publisher correction; its advisory remains private. The Framework admits only exact profile-specific publisher bytes and retains token, permission, identity, draft, marker, revision and Gate checks. The NGINX regression proves an unrelated inherited variable is absent. No credentials, private logs or advisory details are included.

## Documentation and runtime evidence

The paired source-profile guide documents explicit environment propagation and bounded publisher admission. Regressions prove shell/environment behavior, identity rejection and closed shape admission. They do not prove a live GitHub publication, hosted NGINX run, C/C++ runtime, load result or production qualification.

## Checks not run

Hosted current-head CI and a real native exact-head rerun require publication, separately authorized Framework integration and official Parent pin adoption. Native master still uses its existing publisher until its own reviewed PR is separately integrated. These local control-plane checks do not qualify connector runtime or production acceptance.

## Limitations and residual risk

A real official existing-PR update and connector acceptance remain separate work on the final exact tuple. The default legacy publisher is not silently replaced by the native variant. This change does not qualify the six blocked lighttpd stability profiles.

## Final diff and review status

The intended Framework-only scope is thirteen paths. Canonical source bindings and archive are independently verified; standard selection stays at 50/60. The migration snapshot, action authority and source registry remain immutable; an exact reviewed current-source amendment admits the two-line NGINX correction. Complete native candidate quick-check v5 and 36 focused methods pass. The complete independent Framework lint passes. Final metadata, paired-documentation, scoped-secret and staged checks accompany the remediation; hosted current-head checks remain separate.
