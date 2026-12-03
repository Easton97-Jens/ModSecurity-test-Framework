# Collect bounded original H1 terminal responses

**Language:** English | [Deutsch](20261203-05-spop-h1-terminal-client.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-05-spop-h1-terminal-client |
| UTC date | 2026-12-03 |
| Framework base revision | `e2113171633b44568756b9fc7dd40cfa85fd5ca6` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

The bounded parser needs original receive-side terminal observations before Strict/Reject can collect native responses.

## Affected components and security boundaries

Framework H1 client, focused transport guards and paired guide. Parent product and gitlink unchanged; MRTS read-only.

## Acceptance criteria

Explicit Strict/Reject target identity, bounded original response bytes and separate receive-side EOF/reset. Send failure, local deadline/timeout, malformed framing and complete entities fail. The target socket is retired; follow-up uses a fresh complete-response client. No intervention PASS is inferred.

## Alternatives considered

Treating a send reset or timeout as a response terminal would invent a host observation. The explicit client operation catches reset only around receive.

## Implementation decision

Add H1Client.request_incomplete, which invokes the existing parser and returns original wire hashes and run/case/role/path/client identity with intervention_verified=false. Always close the connection. Preserve complete-response dispatch and all existing case validators.

## Changed files and tests

Observer client, seven focused terminal-client guards, paired guide and Change Record, generated selection archive.

## Commands and results

Final four-module H1 regression passed 47/47 in27.138s, exit0, including seven new terminal-client tests. Inventory check, archive generation/check, contract catalog, full documentation402 EN/DE pairs and diffcheck passed. Active inventory is byte-identical80/100. Initial two unittest invocations omitted explicit source context and failed at module import; corrected invocations passed.

## Security impact

Only receive-side EOF/reset with a nonempty incomplete HTTP200 Content-Length response can yield an observation. Identity checks precede send. Local failures grant no terminal/intervention claim; uncertain connections are closed.

## Documentation and runtime evidence

The paired guide describes the bounded client prerequisite and pending native integration. No native runtime evidence is produced.

## Checks not run

Native builds/hosts, active suite, push, merge and local Sonar analysis/hook not run.

## Limitations and residual risk

The native five-case dispatcher does not yet invoke this operation. Mode-specific same-transaction postcommit action, fresh legitimate follow-up proof and original Strict/Reject receipt cases remain pending. Canonical status stays NOT_EXECUTED with zero PASS.

## Final diff and review status

Final diff and tests are reviewed locally; independent source review and native qualification remain coordinator steps.
