# Keep NGINX host connection numbers out of QUIC evidence

**Language:** English | [Deutsch](CR-20261212-nginx-quic-evidence-identity.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-nginx-quic-evidence-identity |
| Date (UTC) | 2026-12-12 |
| Base revision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation and problem statement

On the integrated Parent `dae4edfa` and pinned Framework `b24dbe79`, the native driver produced eight successful H3 operations. The canonical reader rejected their case records. The projection had copied the NGINX event's process-local `nginx-<number>` into the QUIC connection identifier field.

## Affected components and security boundaries

The Framework case projection and original packet receipt share the same validator boundary. Native packet data contributes only its verified metadata.

## Acceptance criteria

- Reopen each original H3 receipt and reproduce the canonical projection without the host number.
- Retain the original native event bytes and the hashed packet evidence.
- Keep the fallback, selection and evidence-mutation controls.

## Alternatives considered

The packet reader already verifies hashed identifiers. Retaining those original hashes avoids adding a new derived connection identity.

## Implementation decision

For verified NGINX QUIC evidence, leave the optional canonical field empty when its source is the NGINX host number. The retained native events still hold the original number. The validated packet bundle supplies the hashed QUIC metadata. The independent identifier checks continue to reject raw QUIC identifiers.

Integration maintenance extracts the protocol-semantic projection, downstream-protocol requirement and configuration-receipt completeness checks into small helpers. Their decisions and error order remain unchanged. The NGINX number pattern uses `\d` with `re.ASCII`, preserving the original ASCII-only match while addressing the two PR findings and the two existing complexity findings in this validator.

## Changed files and tests

Canonical No-CRS reader, NGINX protocol fixtures, inventory bindings and the generated specialist archive.

## Commands and results

Reopened all eight original H3 bundles with the development reader. The focused suite exercised 51 tests. One Make fixture exceeded the existing 30-second limit during that run and passed in a separate repeat within the same limit. Inventory and archive generation and their `--check` runs passed.

The integration candidate includes Framework master `a6528e5adf0edba2809fba91601a121ff59c96d7`. Protocol and selection regressions passed 35/35, including the ASCII-pattern boundary; the migrated Make protocol-wiring module passed 10/10 against the unchanged external Parent `2f74f9b1294aeb66b375c9b68b4b041a8ded4704`. The supplementary configuration/characterization run passed 25/27: two existing fixtures require root-owned files and fail under this environment's non-root user. Both failures were reproduced unchanged on the master baseline; those checks were not weakened. Local execution used the isolated Framework Python 3.12.16 environment. Canonical Python 3.15.1 CI and current-head SonarCloud analysis remain required.

## Security impact

The canonical field accepts the existing QUIC identifier format. The projection avoids attributing an NGINX process-local number to QUIC.

## Documentation and runtime evidence

The original interface and packet evidence is from the exact published Parent and pinned Framework. The development readback records all eight projected cases. It does not update the original result or its acceptance status.

## Checks not run

A fresh integrated-pair H3 run requires the official pin. The proposed reader was verified against the retained source-matched originals.

## Limitations and residual risk

The current canonical executor covers eight of the 17 H3-specific catalogue cases. The extended preparation bundles retain separate admission and validation.

Exact CI, a Framework integration, the separate Parent pin and a fresh canonical H3 run are required for an official result.

## Final diff and review status

The change is limited to the bounded NGINX host identifier format and its regression coverage. The remaining fixtures use current selection counts and explicit connector identity.

The generated-file merge conflicts retain master's inventory selection and regenerate source bindings and the specialist archive with their existing generators. The additional validator refactoring changes no runtime inputs, selection policies or evidence requirements. Parent files, its Framework gitlink and MRTS sources remain unchanged.
