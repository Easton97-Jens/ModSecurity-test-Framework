# Change record

**Language:** English | [Deutsch](20261203-01-lighttpd-qualification-prerequisites.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-01-lighttpd-qualification-prerequisites |
| UTC date | 2026-12-03 |
| Framework base revision | 1b8a0905ea503240e471d5acece7e90890d4cfdf |

## Motivation and problem statement

The Stock Lighttpd runner requires an independently issued 15-field operator attestation, but assembling the exact artifact tuple for review was manual. The patched H1 host still lacks a protected executable build/SDK handoff and independent live No-CRS rule provenance. Neither gap permits a canonical acceptance claim.

## Affected components and security boundaries

The Framework owns the two preparation helpers, focused tests and paired build documentation. Stock review material remains separate from the operator's attestation. The patched handoff is a same-UID diagnostic snapshot and grants no runtime admission. Parent product code, the protected supervisor, CI admission and MRTS are unchanged.

## Acceptance criteria

Stock export must bind a clean exact Parent/Framework/gitlink pair to native host/product/test manifests, source/SDK/artifact digests and Stock linkage, reject unsafe paths and incomplete output, and never issue an attestation. Patched diagnosis must reject mismatched repository roots/revisions, manifests, paths and digests, and record all host, seal, live-provenance, runtime and canonical flags as false. Negative tests and EN/DE documentation must cover both.

## Alternatives considered

Automatically issuing the operator attestation or treating the patched diagnostic snapshot as a protected runtime receipt would cross the independent-review boundary. Reusing the fixture-only CI job as a host run would omit executable build/SDK provenance. These alternatives were rejected.

## Implementation decision

The Stock exporter writes a bounded review package with review.json, checksums.json, README.md and a final complete.json marker; its verifier rejects missing or altered documents. The caller chooses a private parent, while the exporter owns the fixed `stock-review` child name. Output creation uses no-follow directory descriptors, an opened-parent identity check, and fixed exclusive document names. The patched helper validates the native core, host, module, proxy and selected SDK inputs and writes an explicit diagnostic-only JSON document to a new private location. It checks each opened ancestor descriptor and the output parent's identity before exclusive creation. Neither helper launches a host or calls the protected supervisor.

## Changed files and tests

The two helpers and their focused test modules are under connector_suite; the paired Lighttpd build README explains invocation and limits. The generated specialist test archive was refreshed through its checked-in generator for the new on-demand definitions. On the integrated Framework worktree, 23 Stock tests and 18 patched handoff tests passed separately after path-hardening changes. The patched helper also validated an existing native build on the earlier exact Parent/Framework pair 7c498c19/3d7ac066, with all runtime and canonical flags false. This historical diagnostic does not establish a current-head host result.

## Commands and results

The integrated Framework worktree ran the Stock review unittest module (23 tests, PASS) and patched handoff unittest module (18 tests, PASS). The checked-in test archive generator refreshed the retained on-demand definition list after CI detected stale generated output. Full Framework lint and documentation checks passed on the prior PR head. A prior exact native build was accepted only for the patched diagnostic snapshot; no host was started.

### Master integration follow-up

The PR now incorporates Framework master
`41550612021f2141d1c7b7a400299dd12a5a9e23`. The only merge conflict was the
generated specialist archive, which was rebuilt with the canonical generator.
The active inventory exactly matches that master revision; neither Lighttpd
helper required a source correction. All 41 focused tests passed again under
Python 3.15.2, and the inventory/archive and Framework contract-catalog checks
passed. The existing Sonar result was zero; a fresh Cloud analysis is still
required for this integrated head. Local RTK and local Sonar were waived by the
user for the remediation.

## Security impact

The exporters reject symlinks, hardlinks, unsafe writable ancestry, mismatched source identity and manipulated artifacts. The patched root check explicitly requires both supplied directories to be Git repository roots. These checks reduce accidental or malicious attribution of review inputs; they do not make same-UID files immutable or replace independent operator review.

## Documentation and runtime evidence

No host is started by either helper. Stock still requires an independent operator-issued attestation and official runner evidence. Patched H1 still needs a protected executable build/SDK handoff, immutable seal, permitted private namespace, independent live-rule provenance and protected P1–P4 receipt. The existing supervisor's fail-closed provenance control remains in force.

## Checks not run

A positive Stock export on the new committed Parent/Framework pair, hosted CI and SonarCloud on a final PR head remain to be checked by the coordinating task. The restored Sonar SSH bridge was used for bundled Secrets scans; no complete local code-quality analysis is claimed. The helpers' same-UID input replacement limit is explicit.

## Limitations and residual risk

The independently issued Stock attestation and the protected patched P1–P4 runtime receipt remain absent. Same-UID artifact replacement remains possible after the diagnostic snapshot; the helper does not seal executable inputs.

## Final diff and review status

Focused source and trust-boundary review found one nested-repository-root gap in the patched helper; it was corrected and its negative test passed. The first PR analysis exposed a stale generated archive and maintainability/path-sink findings. The second PR analysis left five new issues: two Stock path-traversal signals, two temporary-ancestor warnings and one duplicated label. The latter three prompted an exact-component sticky-ancestor policy and a shared label, with two new negative tests. Independent source review found no reachable CLI traversal through the Stock sinks. To remove caller control over the final write entry, the exporter now requires the fixed `stock-review` child and adds a negative test; caller-selected private parents remain supported. No private-path check was relaxed. The final paired diff, documentation checks and delivery status are retained by the coordinating task. No canonical Lighttpd acceptance or master integration is claimed here.
