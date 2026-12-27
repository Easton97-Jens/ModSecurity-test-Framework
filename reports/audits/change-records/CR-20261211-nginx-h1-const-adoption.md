# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-h1-const-adoption.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-h1-const-adoption |
| UTC | 2026-12-11 |
| Framework base | `c8730aaf` |

## Motivation and problem statement

The bounded NGINX pre-commit checker matches the reviewed function body and its declaration. The Parent resolves Sonar rule C:S995 by qualifying the request pointer as read-only.

## Affected components and security boundaries

The change covers the NGINX Common adoption checker and its local regression.

## Acceptance criteria

Both reviewed declarations require the same bounded first-chain code and produce identical checker results.

## Alternatives considered

Broad matching would weaken the guard over response-size arithmetic and terminal handling. The implementation uses one exact declaration substitution.

## Implementation decision

Compile the read-only declaration from the reviewed function pattern. Select one of the two exact signatures before testing the existing body constraints.

## Changed files and tests

The checker accepts the `const` qualifier on the request argument in addition to the earlier signature. The regression runs each signature and compares results.

## Commands and results

The focused Python test passed using the exact Parent PR #520 candidate. The live checker accepted the Parent follow-up containing the read-only parameter.

## Security impact

The same body, length, terminal and streaming requirements apply to both signatures.

## Documentation and runtime evidence

The change applies to the NGINX source checker. The Parent code change has its own compile and runtime verification.

## Checks not run

The official Parent follow-up is verified separately after its Framework gitlink is integrated.

## Limitations and residual risk

The checker is tied to the reviewed bounded P4 implementation.

## Final diff and review status

The paired Change Record accompanies the Framework pull request.
