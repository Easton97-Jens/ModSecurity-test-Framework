# Change record

**Language:** English | [Deutsch](20261129-01-traefik-native-h1-phase4-modes.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | `20261129-01-traefik-native-h1-phase4-modes` |
| UTC date | 2026-11-29 |
| Framework base revision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue or pull request | [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) |


Delivery preparation uses Framework master `e69e60b36fd754f64388b8c631f6492853a19dbe`. The host receipts cited here were produced from the earlier development base `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` with the recorded local changes. Their original source/revision binding is preserved; they are historical diagnostic evidence and do not qualify a new clean delivery commit. The current delivery checkout repeats focused local contract, inventory and documentation checks.


## Motivation and problem statement

The native H1 smoke selects Safe and does not execute Strict. Its results cannot qualify Off or Strict. An explicit mode needs matching service/plugin configuration, a native body rule match, wire completion, and a healthy control request.

## Affected components and security boundaries

The native Traefik runtime runner and its focused Python tests are Framework-owned. Native middleware behavior is an external Parent dependency. Parent gitlink is unchanged and MRTS remains read-only.

## Acceptance criteria

- An explicit `TRAEFIK_NATIVE_PHASE4_MODE` accepts exactly `off`, `safe`, or `strict` and configures both engine and plugin.
- A non-disruptive P4 body sentinel and the late deny rule match natively on their own transaction IDs.
- Client framing, byte count, digest, first byte before upstream EOS, and follow-up result are observed independently.
- Off/Safe preserve a complete entity and same-connection follow-up. Strict requires incomplete chunked framing and recovery on a fresh connection.
- Explicit receipts remain diagnostic. The existing absent-variable Safe lifecycle remains selected by default.

## Alternatives considered

Reusing Safe synthetic finalization for Strict would mislabel the host outcome. Treating a complete Content-Length body followed by close as truncation would overstate the client effect. The explicit probe therefore uses a separate receipt and chunked Strict response.

## Implementation decision

The explicit mode path adds a private rules wrapper with native Serial/H audit output and rule `1100399`. The audit predicate requires rule ID and transaction unique ID on the same line. The live response fixture holds EOS until the client receives its first body byte. Strict uses a close-delimited upstream response so Traefik owns chunk termination. Payloads are counted and hashed without persisting body artifacts. The receipt records selected modes, source/artifact hashes, and cleanup. CRS and canonical Safe evidence output are rejected for this diagnostic path.

## Changed files and tests

- `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py` adds explicit mode diagnostics.
- `connector_suite/modsecurity_connector_tests/test_traefik_native_phase4_modes.py` checks mode binding, same-transaction audit matching, live HTTP barriers/keepalive, and positive/negative Strict framing.
- This English/German Change Record pair records the Framework change.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Focused `python -B -m unittest ...test_traefik_native_phase4_modes.TraefikNativePhase4ModesTest` with explicit connector/test roots | 0 | Five tests pass. Local HTTP fixtures test the probe, not Traefik support. | `t07.AgO4VxCY/framework-h1-tests` |
| Existing native local-plugin test class, selected directly with `unittest` | 1 | 50 pass and two stale Parent source assertions fail: ten expected config fields versus eleven, and an absent old listener hook name. | local task validation |
| Module-level native local-plugin selection | 1 | Reviewed runner digest mismatch refuses the modified runner. The coordinator subsequently regenerated the reviewed bindings and specialist archive; both checks pass. | local task validation |
| Explicit real-host mode diagnostics, `off`, `safe`, `strict` | 0 each | Native audit matches for deny `1100301` and sentinel `1100399`, wire outcomes, follow-up requests, and stopped processes. | `t07.AgO4VxCY/native-h1-mode-{off,safe,strict}` |

## Security impact

The new predicate rejects a rule match from another transaction and rejects a complete entity as Strict success. A Strict reset can follow all payload bytes. The observed 55/55 bytes do not establish withholding or confidentiality protection.

## Documentation and runtime evidence

The paired record documents the opt-in variable and evidence limits. Real-host diagnostics used pinned Traefik 3.7.17 and a real Common/libmodsecurity UDS service against task-owned Parent source. This is explicit external runtime validation, not Framework connector promotion or a canonical P1–P4 receipt.

## Checks not run

The original focused H1 run did not include repository-wide lint, canonical completion, H2, CRS, engine limit/MIME variants or P4 precommit. Delivery preparation passed 39 focused Python contracts plus inventory, archive and documentation checks using the existing external Framework interpreter. Hosted CI and Sonar Quality Gate started after publication and were still pending at the last readback; they must be refreshed for the follow-up commit. Local Sonar remained suspended by the user's explicit instruction.

## Limitations and residual risk

The rules wrapper hashes its base file and wrapper, not the transitive include closure. The diagnostic expects Native Serial/H audit formatting. The reviewed source bindings and specialist archive have been regenerated and their checks pass. Canonical lifecycle integration and remaining mode/transport matrix cases stay open. Parent native parser support for Off is required.

**SonarCloud refactor follow-up.**

The native runner now names repeated engine/rules literals and separates bounded request reading, barrier-aware writing, entity hashing/termination and follow-up validation into small helpers. First flush still precedes barrier release; EOS is marked after the final flush. `IncompleteRead.partial`, same-socket follow-up checks and unconditional release/close remain intact. The focused four-module Python run executed 96 tests with exit 0 and two explicit Parent-gitlink mismatch skips in transport source contracts. These skips remain missing evidence rather than passes. Syntax and diff checks passed; source-bound details and retained preparation failures are in `python-native-sonar/result.json`.

The delivery branch includes a normal merge of Framework master `ed2de63098effb27933506a043cc7c55b7620568` at `8b4d860c2a0a1a9bf68fbf6612a85be7dd57a2be`. Generated JSON conflicts were resolved with current generators while preserving the new master selection. A subsequent refactor addresses the 18 new hosted SonarCloud hints recorded on the earlier head `14fc2e02448647ab7737dc18126d6ae0c49bb0ba`. The user now requires zero new open SonarCloud issues before integration. Rule resolution and that zero-issue result remain pending on the final committed head; no local Sonar or hook ran under the continuing user suspension. No finding is marked resolved solely from local tests.

Independent read-only comparison found no concrete regression or weakened assertion in the refactored protocol, barrier, entity, follow-up and cleanup paths. Local Python/Go checks remain contract or local HTTP evidence. Changed runner, harness and test source hashes mean the earlier H1/H2/MRC1 host receipts retain their original historical source identity. They do not qualify the refactored source; canonical host qualification remains open. Inventory bindings and the specialist archive were regenerated from current sources without expanding the default selection. Parent production changes and its hosted target gates remain external dependencies; the Parent gitlink is unchanged and MRTS remains read-only.

**Sentinel overlay repair and source dependency.** The current base rules already define the P4 sentinel ID `1100399`. The earlier H1/MRC1 wrappers appended the same ID and failed libmodsecurity configuration loading before the host could run. A shared Framework helper now reuses a compatible direct-base rule and requires `log,auditlog` with `SecRuleUpdateActionById`; it appends the sentinel only when absent and rejects incompatible or duplicate IDs. The initial repair passed 14 focused tests and real pinned-libmodsecurity configuration loads for present/absent rules. The final quote-aware action parsing also preserves valid commas inside quoted messages; its 15 focused tests and pinned-libmodsecurity loads for comma, quote and backslash variants passed. Final receipts are `sentinel-rule-fix/quoted-action-result.json` and `sentinel-rule-fix/quoted-libmodsecurity-load.json`; the earlier `result.json` receipt remains historical. The helper SHA-256 at that checkpoint was `020dc278a9df11a79f1347505746d9d0aaf1a27c26957c1bd293227f24d8c3ee`. These configuration checks do not establish a host PASS, native transaction correlation or a complete transitive Include closure.

The new imported `modsecurity_test_framework/phase4_sentinel_rules.py` must be part of every applicable source identity. Native H1 and MRC1 receipts now hash the helper explicitly; the native H2 source-identity list includes the helper alongside its runner dependency. Inventory/archive outputs are refreshed through their generators after final source edits. Earlier H1/H2/MRC1 receipts, including those before this repair, remain historical. The final native-runner complexity cleanup passed 14 focused tests with two explicit Parent-gitlink conditional skips, syntax and diff checks; its final source hash is `2c26db4d1b4536daa3e468222461e78d10553d5e56a59641224fca7eb83a50ed`. Final current-source host retakes and hosted SonarCloud zero-issue confirmation remain required coordinator work. Local Sonar and hooks remain suspended.

**Inventory admission closure and final parser repair.** The sentinel helper is now a fixed SHA-256 Framework source binding in the five existing Traefik config, No-CRS, CRS, offline provenance and native-host execution closures. Schema-5 Product ordinals are shifted while preserving their logical paths; execution IDs, cases and selection partitions are preserved. A regression loads the real inventory and verifies that changed helper bytes are rejected before a selected child can start. The final helper parser accepts apostrophes and double quotes in unquoted operators of unrelated SecRule ARGS rules; the focused parser checks and real pinned-libmodsecurity loading proofs are recorded in `sentinel-parser-fix/result.json`. Its final SHA-256 is `e8958f8a6424e7e3f1db5622cf866f6778a91e701c05aa316fb6d618d9889897`. Inventory/archive are regenerated after the final source edits. Current-head hosted gates and host qualification remain coordinator work.

## Final diff and review status

The first delivery commit `f95e68970e82166e765bb6b395ba3472570379f7` was pushed on `codex/chat07-traefik-phase4-20261129` and opened as [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200). GitHub readback at that SHA showed the PR open, Draft and mergeable. The delivery checkout was committed and clean before this record-only follow-up; the earlier development worktrees and cited host receipts retain their original dirty-source identity. Focused local contract, inventory, archive and documentation checks passed. Hosted CI and Sonar Quality Gate were still pending and must be read again for the follow-up commit. No merge, Parent gitlink update or MRTS change occurred. Canonical current-head runtime qualification remains open.
