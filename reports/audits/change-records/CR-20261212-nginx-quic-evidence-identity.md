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

## Implementation decision and rationale

For verified NGINX QUIC evidence, leave the optional canonical field empty when its source is the NGINX host number. The retained native events still hold the original number. The validated packet bundle supplies the hashed QUIC metadata. The independent identifier checks continue to reject raw QUIC identifiers.

## Acceptance criteria

- Reopen each original H3 receipt and reproduce the canonical projection without the host number.
- Retain the original native event bytes and the hashed packet evidence.
- Keep the fallback, selection and evidence-mutation controls.

## Changed files

Canonical No-CRS reader, NGINX protocol fixtures, inventory bindings and the generated specialist archive.

## Commands executed

Reopened all eight original H3 bundles with the development reader. The focused suite exercised 51 tests. One Make fixture exceeded the existing 30-second limit during that run and passed in a separate repeat within the same limit. Inventory and archive generation and their `--check` runs passed.

## Security impact

The canonical field accepts the existing QUIC identifier format. The projection avoids attributing an NGINX process-local number to QUIC.

## Runtime evidence

The original interface and packet evidence is from the exact published Parent and pinned Framework. The development readback records all eight projected cases. It does not update the original result or its acceptance status.

## Known limitations

The current canonical executor covers eight of the 17 H3-specific catalogue cases. The extended preparation bundles retain separate admission and validation.

## Remaining risks

Exact CI, a Framework integration, the separate Parent pin and a fresh canonical H3 run are required for an official result.

## Checks not run and rationale

A fresh integrated-pair H3 run requires the official pin. The proposed reader was verified against the retained source-matched originals.

## Final diff and review status

The change is limited to the bounded NGINX host identifier format and its regression coverage. The remaining fixtures use current selection counts and explicit connector identity.
