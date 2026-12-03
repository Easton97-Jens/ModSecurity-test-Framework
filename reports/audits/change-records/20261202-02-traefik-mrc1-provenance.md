# Change record

**Language:** English | [Deutsch](20261202-02-traefik-mrc1-provenance.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-02-traefik-mrc1-provenance |
| UTC date | 2026-12-02 |
| Framework base revision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue or pull request | Local follow-up; delivery pending |

## Motivation and problem statement

The selected classic MRC1 H1 producer configured only the ordinary response
observer. Its native transactions therefore lacked trusted run provenance and
the corresponding nondisruptive phase-completion and cleanup events.

## Affected components and security boundaries

Framework Traefik `runtime_smoke.py`, focused provenance tests and this paired
record. Parent product support is an external dependency, verified by source at
`d056959c8c6ee7ff79d816ed6932481c0b58b963`. Parent gitlink remains unchanged;
MRTS remains read-only. No default catalog expansion is introduced.

## Acceptance criteria

The selected producer configures the supported outer provenance observer,
ForwardAuth and inner confirmation observer in that order. Both private sockets
must be admitted before host traffic and absent after cleanup. Ordinary diagnostic
configuration remains available. Real-host acceptance and final delivery remain
pending outside this local change.

## Alternatives considered

Mapping client request headers to trusted provenance would cross the trust
boundary. A configured selection identifier plus distinct request/transaction
and wire identities preserves the existing Parent reservation contract.

## Implementation decision

Use operator configuration for the validated run ID and fixed transport case
`traefik_mrc1_h1_v1`. This case identifies the multi-request H1 selection, not each
catalog case. Individual cases remain correlated by durable request rows and
real client receipts. Forward only the one-time reservation capability to
ForwardAuth, configure its response capacity at 32768 bytes, and require the
inner `confirmProvenance` instance. Select a fresh sibling MTP1 socket in the
service-owned 0700 directory, verify its actual 0600 identity without connecting,
and require cleanup. Ignore inherited provenance socket settings in ordinary
diagnostic service launches.

## Changed files and tests

`connector_suite/adapters/traefik/scripts/runtime_smoke.py` and
`connector_suite/modsecurity_connector_tests/test_traefik_mrc1_provenance.py`.
The focused tests cover the atomic chain, bounded settings, default behavior,
listener environment isolation, private socket modes, stale sockets and symlinks.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Framework Python `-m unittest modsecurity_connector_tests.test_traefik_mrc1_provenance modsecurity_connector_tests.test_traefik_runtime_smoke_security` | 0 | 31 tests run; two expected host skips | `runs/t07-resume-20261202/mrc1-provenance-plan.md` |
| Framework Python `-m unittest modsecurity_connector_tests.test_traefik_trusted_provenance` | 0 | 11 tests run; two expected host skips | Isolated Framework worktree |
| `make check-documentation` with Framework interpreter | 0 | Links, bilingual pairs, 2298 path references and Change Record contract passed | Isolated Framework worktree |
| `git diff --check` | 0 | Scoped diff passed | Isolated Framework worktree |

## Security impact

Trusted identifiers come from operator configuration. The existing Parent outer
observer strips client capabilities; inner confirmation binds the private
reservation before backend entry. No raw capability, body, audit match or credential
is retained in this record. The socket receipt does not open a reservation session.
Local Sonar remains suspended under the current user instruction.

## Documentation and runtime evidence

This record documents selection identity and socket boundaries. The Parent
observer supplies opaque tuple correlation with reuse false. A real keepalive claim
still requires the independent client socket measurement. Unit/configuration checks
do not replace current-pair host acceptance.

## Checks not run

This worker did not run the real MRC1 host or hosted CI/SonarCloud. The P4 sentinel
proof, collector, stager and catalog selection remain separate work.

## Limitations and residual risk

The new chain enables trusted native event emission but does not by itself prove
a P4 rule match, a wire result, physical connection reuse or complete P1–P4 support.
The ordinary MRC1 late intervention remains log-only according to its product contract.

## Final diff and review status

Scoped implementation, tests and paired documentation reviewed locally. The change
is prepared for a separate Framework commit. Integration into the combined
candidate, real-host acceptance and delivery remain pending.
