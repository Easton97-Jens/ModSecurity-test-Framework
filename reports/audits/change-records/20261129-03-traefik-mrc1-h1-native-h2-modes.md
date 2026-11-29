# Change record

**Language:** English | [Deutsch](20261129-03-traefik-mrc1-h1-native-h2-modes.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-03-traefik-mrc1-h1-native-h2-modes |
| UTC date | 2026-11-29 |
| Framework base revision | e69e60b36fd754f64388b8c631f6492853a19dbe |
| Issue or pull request | [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) |


Delivery preparation uses Framework master `e69e60b36fd754f64388b8c631f6492853a19dbe`. The host receipts cited here were produced from the earlier development base `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` with the recorded local changes. Their original source/revision binding is preserved; they are historical diagnostic evidence and do not qualify a new clean delivery commit. The current delivery checkout repeats focused local contract, inventory and documentation checks.


## Motivation and problem statement

The classic Traefik ForwardAuth MRC1 smoke did not qualify request-body denial and late P4 mode behavior together. The native H2 runner also needed an explicit Off selection and matching plugin/service mode configuration after the native smoke generator gained its own mode field.

## Affected components and security boundaries

Framework MRC1 H1 diagnostic runner and tests; native H2 runner, contract tests and paired runner documentation; existing inventory digests and generated specialist archive. Parent production code is an external dependency. Parent gitlink is unchanged. MRTS remains read-only.

## Acceptance criteria

The opt-in MRC1 diagnostic correlates P1 through P4 with native rule and transaction evidence, proves no protected upstream request for P1/P2 denial, observes P3 denial before the original entity, and proves late P4 output and a healthy followup on the same connection. Native H2 binds exactly one selected mode in both plugin and service configuration, accepts Off explicitly, and keeps host and wire evidence distinct from unit checks. A non-disruptive P4 allow case requires rule 1100399 on the target transaction and a complete H2 entity in each mode.

## Alternatives considered

Task-local scripts would lose reusable diagnostics. Reusing the Safe fixture for Off keeps the same late-rule stimulus while an explicit result ID and mode identify the Off run. Adding another YAML mode key would leave ambiguous host configuration, so the existing key is replaced with cardinality validation.

## Implementation decision

Add the opt-in MRC1 diagnostic without promoting its receipt to canonical qualification. Use a bounded harmless response prefix to cross ReverseProxy buffering before upstream EOS. Validate transaction-bound native deny and non-disruptive sentinel audit matches. Bind H2 service and plugin modes explicitly and validate real event forms: Off/Safe confirm late log-only action; Strict combines effective configuration, native decision, reset and cleanup evidence. A Traefik-local fixture adds the response-only sentinel without changing the shared Envoy fixture. Native audit reads use the existing 16 MiB bounded reader with regular-file, ownership, single-link and O_NOFOLLOW checks. The private audit starts with mode 0600; validation retains only explicitly derived rule/transaction/count/hash evidence, then removes the raw audit before publishing PASS because audit part H can include a synthetic body match value. A lifetime guard also removes the raw audit on runtime, event-writer and validation failures; three focused negative controls cover these paths.

## Changed files and tests

- connector_suite/adapters/traefik/scripts/runtime_smoke.py
- connector_suite/modsecurity_connector_tests/test_traefik_mrc1_diagnostic.py
- connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py
- connector_suite/adapters/traefik/harness/traefik_native_h2_acceptance.py
- connector_suite/adapters/traefik/harness/native-h2-rules.conf
- connector_suite/modsecurity_connector_tests/test_traefik_native_h2_acceptance.py
- connector_suite/adapters/traefik/harness/README.native-h2.md and README.native-h2.de.md
- connector_suite/config/testing/active-cases.json and generated specialist archive

## Commands and results

| Command or procedure | Exit code | Result |
| --- | --- | --- |
| MRC1 opt-in real Traefik H1 diagnostic, Off | 0 | Eight P1-P4 cases and controls pass; coordinator receipt |
| MRC1 opt-in real Traefik H1 diagnostic, Safe | 0 | Eight P1-P4 cases and controls pass; coordinator receipt |
| Focused MRC1 diagnostic Python tests | 0 | Two tests pass; coordinator receipt |
| Compiled MRC1 admission and config-error diagnostic regression | 0 | Twelve existing mode/startup/provenance combinations plus a CR/LF/ESC error-buffer case pass with C17 -Wall -Wextra -Werror; before-fix stderr assertion failed as expected |
| Native H2 contract Python tests | 0 | 32 tests pass after failure-path audit cleanup; coordinator receipt |
| Native H2 real Traefik host, Off | 0 | Two cases pass including native P4 allow sentinel; matching plugin/service modes and cleanup |
| Native H2 real Traefik host, Safe | 0 | Eight selected scenarios pass including native P4 allow sentinel; matching plugin/service modes and cleanup |
| Native H2 real Traefik host, Strict | 0 | Two cases pass including native P4 allow sentinel; late target reset code 2, healthy peer/followup and cleanup |
| MSC2 TLS-H2 after no-write completion fix | 0 | Eight actual host cases pass; 182 stable source hashes and cleanup confirmed |
| Canonical Native launcher retry | 124 | 600-second timeout before host start; manifest NOT_EXECUTED |
| update-inventory-bindings.py --apply | 0 | Earlier integration refreshed runtime_smoke.py and composite middleware_test.go; the config-error regression refresh found no existing digest slot drift and preserved the default selection |
| update-test-archive.py | 0 | Specialist definitions regenerated through the generator |
| update-inventory-bindings.py --check | 0 | Existing bindings verified |
| update-test-archive.py --check | 0 | Archive matches inventory and retained definitions |
| Combined native H2 and MRC1 diagnostic Python tests | 0 | 34 tests pass with explicit Parent context |
| Change Record, bilingual, repository path and documentation link checks | 0 | All four checks pass |
| git diff --check | 0 | No whitespace errors |

## Security impact

The compiled admission contract now makes runtime creation fail with synthetic CR/LF/ESC bytes under serve plus active provenance. It asserts route rejection before listeners or profile setup and exactly one fixed stderr line, `traefik config/start failed`, followed by LF. The Parent diagnostic fix is an external product dependency; this extracted-production C contract is not a real-host qualification.

Synthetic markers, private local runtime paths, native transaction correlation, cleanup and evidence validation are retained. No automatic default case selection or connector capability promotion is added. Local Sonar checks are suspended by the user's explicit instruction.

## Documentation and runtime evidence

MRC1 Off and Safe receipts are diagnostic host evidence with process, socket and upstream cleanup. After the failure-path audit cleanup fix, fresh native H2 receipts under `native-h2-audit-cleanup-final` passed Off two cases, Safe eight cases and Strict two cases, each with exit 0, matching plugin/service modes, verified TLS 1.3/ALPN h2, first byte before upstream EOS and owned cleanup. Rule 1100399 matched the target transaction exactly once in every mode; the retained record is explicitly derived from native libmodsecurity audit part H and contains no match value. Raw audits were removed before PASS. The independent verification in `native-h2-audit-cleanup-final/verification.json` checked all 171 current source hashes per mode and every retained raw-artifact hash. Off/Safe complete with END_STREAM. Strict late target stream 3 returns HTTP 200 and 33 body bytes before RST_STREAM code 2; peer and followup finish with HTTP 200 and END_STREAM on the same connection. The fresh MSC2 H2 retake after the no-write completion fix separately passed all eight cases with a freshly built service and 182 stable source hashes. Its `msc2-h2-no-write-final/final-verification.json` confirms binary hash `eb7a4eb76a843554afc7a1c81b6ea1b2cbaf1c2aff28de5386a4a77c2695f1d4`, Strict target reset code 2, healthy peer/followup and fully checked cleanup. These two adapter variants keep distinct receipts. Source identities explicitly record uncommitted Parent and Framework changes; clean final-pair delivery qualification remains open. Earlier receipts retain their original source binding; the fresh native retake covers the final audit-cleanup harness.

## Checks not run

Framework head `14fc2e02448647ab7737dc18126d6ae0c49bb0ba` had all nine hosted workflows successful and Quality Gate OK before this follow-up. Its 18 open new code smells and incomplete sanitized analysis diagnostics remain disclosed in the PR. Separately, the Parent native Traefik ForwardAuth target gate failed on external Parent head `111e99100fd3af89d31bc20cd8a2a2db2d3e61e6` for `csecurity:S5145`: raw config-error text reached the new preflight stderr sink. The focused compiled test reproduced the control-byte output before the Parent fix and passed after its fixed diagnostic. Receipt `s5145-remediation/result.json` binds the dirty Parent/Framework source bytes used for that regression. New Framework and Parent follow-up heads require fresh hosted checks; no resolved target gate or current clean-pair qualification is claimed. Local Sonar was not run under the user's explicit suspension. The canonical Native launcher was attempted but did not reach host start within 600 seconds: `canonical-native-resume/result.json` records exit 124 and manifest NOT_EXECUTED. Both development source worktrees contained uncommitted changes at that run. Canonical Native full-lifecycle and MRC1 completion-chain acceptance remain open.

## Limitations and residual risk

The later Parent preflight parser and diagnostic changes mean the retained Native H2 source closure differs in `connectors/traefik/src/traefik_forwardauth_service_main.c`; prior MRC1 and Native H2 host receipts remain historical. The compiled diagnostic regression does not replace those hosts.

The streaming ReverseProxy commits headers before libmodsecurity evaluates P4 at EOS. A real P4 body denial before commit is not proved by this route; the synthetic Writer control covers its seam only. Canonical MRC1 completion-chain qualification and technical host failure cases remain open. These Framework changes do not deliver a new Parent gitlink or prove all transport profiles.

**SonarCloud refactor follow-up.**

The MRC1 runner separates readiness, one-case HTTP exchange, entity/follow-up and audit/outcome validation while preserving lifecycle cleanup and failed-case receipts. Constants replace repeated MIME/path literals, explicit branches select the response tail, and intentional access-log suppression is documented. Five focused MRC1 tests passed, including four real local HTTP Off/Safe deny/allow combinations that verify digest, first byte before EOS and same-connection follow-up, plus cleanup and late keepalive-failure receipt controls. The broader three-module run executed 40 tests with exit 0 and two existing conditional skips. Receipt `mrc1-sonar-fixes/result.json` binds the final runner/test hashes. The H2 harness uses a named mode error, documents exclusive empty audit creation, and its failure tests isolate the throwing call while retaining writer-stop-before-removal assertions. All 32 H2 contracts, syntax and diff checks passed; normalized harness AST equivalence after constant expansion is recorded in `h2-sonar-fixes/result.json`. No new Traefik host run is inferred.

The delivery branch includes a normal merge of Framework master `ed2de63098effb27933506a043cc7c55b7620568` at `8b4d860c2a0a1a9bf68fbf6612a85be7dd57a2be`. Generated JSON conflicts were resolved with current generators while preserving the new master selection. A subsequent refactor addresses the 18 new hosted SonarCloud hints recorded on the earlier head `14fc2e02448647ab7737dc18126d6ae0c49bb0ba`. The user now requires zero new open SonarCloud issues before integration. Rule resolution and that zero-issue result remain pending on the final committed head; no local Sonar or hook ran under the continuing user suspension. No finding is marked resolved solely from local tests.

Independent read-only comparison found no concrete regression or weakened assertion in the refactored protocol, barrier, entity, follow-up and cleanup paths. Local Python/Go checks remain contract or local HTTP evidence. Changed runner, harness and test source hashes mean the earlier H1/H2/MRC1 host receipts retain their original historical source identity. They do not qualify the refactored source; canonical host qualification remains open. Inventory bindings and the specialist archive were regenerated from current sources without expanding the default selection. Parent production changes and its hosted target gates remain external dependencies; the Parent gitlink is unchanged and MRTS remains read-only.

**Sentinel overlay repair and source dependency.** The current base rules already define the P4 sentinel ID `1100399`. The earlier H1/MRC1 wrappers appended the same ID and failed libmodsecurity configuration loading before the host could run. A shared Framework helper now reuses a compatible direct-base rule and requires `log,auditlog` with `SecRuleUpdateActionById`; it appends the sentinel only when absent and rejects incompatible or duplicate IDs. The initial repair passed 14 focused tests and real pinned-libmodsecurity configuration loads for present/absent rules. The final quote-aware action parsing also preserves valid commas inside quoted messages; its 15 focused tests and pinned-libmodsecurity loads for comma, quote and backslash variants passed. Final receipts are `sentinel-rule-fix/quoted-action-result.json` and `sentinel-rule-fix/quoted-libmodsecurity-load.json`; the earlier `result.json` receipt remains historical. The helper SHA-256 at that checkpoint was `020dc278a9df11a79f1347505746d9d0aaf1a27c26957c1bd293227f24d8c3ee`. These configuration checks do not establish a host PASS, native transaction correlation or a complete transitive Include closure.

The new imported `modsecurity_test_framework/phase4_sentinel_rules.py` must be part of every applicable source identity. Native H1 and MRC1 receipts now hash the helper explicitly; the native H2 source-identity list includes the helper alongside its runner dependency. Inventory/archive outputs are refreshed through their generators after final source edits. Earlier H1/H2/MRC1 receipts, including those before this repair, remain historical. The final native-runner complexity cleanup passed 14 focused tests with two explicit Parent-gitlink conditional skips, syntax and diff checks; its final source hash is `2c26db4d1b4536daa3e468222461e78d10553d5e56a59641224fca7eb83a50ed`. Final current-source host retakes and hosted SonarCloud zero-issue confirmation remain required coordinator work. Local Sonar and hooks remain suspended.

**Inventory admission closure and final parser repair.** The sentinel helper is now a fixed SHA-256 Framework source binding in the five existing Traefik config, No-CRS, CRS, offline provenance and native-host execution closures. Schema-5 Product ordinals are shifted while preserving their logical paths; execution IDs, cases and selection partitions are preserved. A regression loads the real inventory and verifies that changed helper bytes are rejected before a selected child can start. The final helper parser accepts apostrophes and double quotes in unquoted operators of unrelated SecRule ARGS rules; the focused parser checks and real pinned-libmodsecurity loading proofs are recorded in `sentinel-parser-fix/result.json`. Its final SHA-256 is `e8958f8a6424e7e3f1db5622cf866f6778a91e701c05aa316fb6d618d9889897`. Inventory/archive are regenerated after the final source edits. Current-head hosted gates and host qualification remain coordinator work.

## Final diff and review status

The first delivery commit `f95e68970e82166e765bb6b395ba3472570379f7` was pushed on `codex/chat07-traefik-phase4-20261129` and opened as [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200). GitHub readback at that SHA showed the PR open, Draft and mergeable. The delivery checkout was committed and clean before the admission-test/archive/record follow-up; the earlier development worktrees and cited host receipts retain their original dirty-source identity. Focused local contract, inventory, archive and documentation checks passed. The previous Framework head passed its hosted workflows and Quality Gate with the disclosed limitations; the admission-test/archive/record follow-up needs new current-head checks, as does the external Parent diagnostic fix. No merge, Parent gitlink update or MRTS change occurred. Canonical current-head runtime qualification remains open.
