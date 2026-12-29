# Change Record: native held-response regression fixtures

**Language:** English | [Deutsch](CR-20261228-native-held-regressions.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261228-native-held-regressions |
| Date (UTC) | 2026-12-28 |
| Base revision | `5b5f996a1d69e474e567ed52c6f7645d87bec4f1` |

## Motivation and problem statement

The native held-response changes need actual dependency extraction, narrow
host-header admission and source-bound cleanup/serialization regressions.
Earlier fixtures either omitted a new dependency or assumed every precommit
response must apply the native status before the owner's Safe/Strict policy.

## Affected components and security boundaries

Framework-owned compiled fixtures, NGINX source-admission checks, generated
inventory/archive and paired documentation. Native implementation and host
qualification remain Parent-owned. MRTS is unchanged and read-only.

## Acceptance criteria

Preserve strict compiler warnings, exact source admission, shadow/symlink
negative controls, native errors and existing default selection. Exercise real
JSONL serialization, healthy held Safe and mandatory large/exempt controls,
NGINX dispatcher ordering, once-only logging and witnessed transport cancel.

## Alternatives considered

Disabling unused-function warnings would hide extraction mistakes. Treating
every early disconnect as success would hide phase-order errors. Adding every
specialist to default discovery would change the active test budget. These
approaches are not used.

## Implementation decision

Extract the actual held helper only when a selected function calls it. Admit
the exact additional host protocol headers while preserving local shadow and
symlink rejection. Capture the emitter's real stdio JSONL. Add a dedicated
NGINX cancellation fixture with actual Common FSM and independent transport
witnesses. Keep legitimate earlier failures and incomplete negative controls.

## Changed files and tests

The NGINX admission checker and its regression; shared sink and response-policy
fixtures; NGINX native logging and intervention-chain fixtures; the new response
transport-cancel module; generated active inventory and specialist archive;
connector-test-suite and central variable-reference language pairs and this
Change Record pair. Add the
Framework-owned opt-in held H1/H2 wire runner, shared physical-connection
witness, native HTX request-spool runner and source-bound witness negative-control
methods. All sixteen methods and forty functional variants are selected
through the common authoritative inventory. All earlier default selectors and
cases remain; the expanded total is sixty-six executions/one hundred cases,
at the unchanged one-hundred-case limit.

## Commands and results

Twelve transport-status subcases and four dispatcher subcases failed before
their corresponding Parent corrections. The targeted compiled selections
passed sixty runtime/NGINX logging tests and twenty-six intervention/redirect
tests with warnings as errors. Inventory bindings and regenerated specialist
archive checks passed. The final combined targeted selection passed all
eighty-seven methods; candidate Quick Check and three plain plus three
combined ASan/UBSan Common executions passed against the private pairing.
The maintained held H1/H2 route passed eight controls each on Apache, NGINX
and HAProxy. The maintained HTX spool route passed all thirty-seven capacity,
framing, gate, cleanup and engine-event controls. The earlier ten negative-control methods passed before independent review
identified additional oracle weaknesses. The final sixteen-method/forty-
variant inventory run and strengthened host routes passed. Full candidate
Quick Check passed with the canonical sixty-six-execution/one-hundred-case
selection. An initial missing final configuration LF and a second run with an
incorrect host-action expectation for an engine-only event remain failed
runner attempts; neither is relabeled PASS. Final metadata and source scans
are separate delivery checks.

## Security impact

Private review candidate paired with confidential Parent findings. No source
admission, compiler warning, namespace requirement or event-error expectation
is weakened. An absent successful event is never taken as successful logging.
Publication requires the maintainer's specific release of this follow-up.

## Documentation and runtime evidence

The paired test guide identifies the specialist routes and their limits.
Compiled fixtures establish selected function behavior. The separately run
loopback routes establish their measured H1/H2 connection and request-spool
controls on supplied native artifacts. They do not establish HTTP/3, sustained
load or four-host production readiness; those require their own host evidence.

## Checks not run

Final published-head Framework CI and dependent native pin adoption require
separate delivery and integration authority. The blocked lighttpd namespace is
not bypassed and a host build is not reported as traffic acceptance.

## Limitations and residual risk

The active inventory grows from fifty/sixty to sixty-six executions and
one hundred expanded cases, retaining all prior default coverage and the hard
limit of one hundred. The new witness tests use the common canonical selection;
other specialists require explicit on-demand selection. Parent Framework gitlink is
unchanged; its official update workflow remains the only pin delivery route.

## Final diff and review status

The original private source/test delta and the added maintained wire runners
were reviewed independently. The final nonce fence and all sixteen selected
method definitions were rechecked. Final lint,
metadata, paired-documentation and full candidate checks are reported on the
actual delivered revision. No merge or product production approval is implied.
