# On-demand HAProxy SPOP/HTX H1 observer

**Language:** English | [Deutsch](haproxy-spop-htx-h1-observer.de.md)

`make on-demand-haproxy-spop-htx-h1 ON_DEMAND_TESTS=1` selects the named `haproxy_spop_h1_observer_v1` route. It runs the existing H1 test observer against explicitly prepared native HTX and SPOP observer builds, admits the original receipt, copies it through the raw collector and canonical finalizer, then executes `validate --check all`. The selected host profile is `spop-htx-h1-test-observer`; the artifact envelope is `generic`.

The target requires clean source checkouts and original manifests from `ci/provisioning/prepare-haproxy-h2-test-build.py` and `ci/provisioning/prepare-haproxy-spop-h2-test-build.py`, produced for exactly the selected Parent/Framework revisions. Those observer builders supply the existing transport-neutral owner witnesses used by H1. The target does not provision or rebuild native components. The original build directories, binaries, transformed sources and pinned library must remain available for validation.

Before invoking the Parent target with the explicit Framework root/interpreter, set these run-specific inputs:

| Input | Meaning |
| --- | --- |
| `HAPROXY_SPOP_H1_HTX_MANIFEST` | Absolute original HTX observer build manifest |
| `HAPROXY_SPOP_H1_SPOA_MANIFEST` | Absolute original SPOP observer build manifest |
| `HAPROXY_SPOP_H1_SOCKET_ROOT` | Fresh short private socket directory; longest case socket path must be under 100 bytes |
| `NO_CRS_RUN_ID` | Fresh run identity |
| `RUNTIME_RUN_ROOT` | External raw runtime base |
| `RUNTIME_LOG_ROOT` | Distinct sibling of the raw runtime base |
| `EVIDENCE_ROOT` | External canonical evidence base |

Use the configured external verified-run roots and the required real host execution context. Every selected raw/canonical/socket/log run directory must be fresh. The profile rejects conflicting full-lifecycle/five-connector/H2 selections and missing or foreign build manifests before host execution.

The observer selects five explicit H1 cases: P1 header denial, P2 body denial, P3 response-header denial, P4 Safe and P4 Off. Each has a separate legitimate follow-up request. P1 uses the exact `X-Modsec-Smoke: block` input and rule 1100001; P2 uses the bounded request-body marker and rule 1100101. Their original wire status must agree with the same SPOP transaction and engine phase/rule. The denied target must be absent from the upstream receipt and have an unclaimed HTX context detach, with no response lease or companion claim. Its legitimate follow-up must complete its own original SPOP UUID → handle hash → lease → HTX claim/response join and cleanup. P3 and P4 Safe preserve their original same-transaction response joins.

The receipt records the two request controls and three response joins as separate measured obligations only after reopening all five original cases. The canonical plan retains eight unfulfilled existing H1 obligations. **No canonical case becomes PASS; the overall result remains NOT_EXECUTED.** Strict and Reject measurements remain pending. They need mode-specific native postcommit action checks, original terminal observations and retained receipt integration before qualification. P4 Off uses the effective host `phase4-mode off` with the same disruptive owner rule and original owner EOS; the host must emit no terminal intervention action, forward the complete target entity, and complete a legitimate follow-up on the same H1 connection. Its partial measurement requires the Off identity and the same original prefix barrier. The P4 Safe target additionally sends a fixed response-body prefix and holds its remaining entity bytes until the H1 client observes exactly that prefix. The retained client observation and independent upstream barrier must bind the target path, client port, prefix length/hash and monotonic order: prefix send, client body observation, tail release, EOS send. Missing, foreign, reordered or projected boolean evidence fails. Only an original five-case host receipt produced by this source revision can add First Byte before EOS to the partial measured Safe obligation. A source change requires fresh native builds and a new original five-case host receipt before it supplies runtime evidence; unit fixtures alone do not measure host behavior. The profile preserves `test_only_observer` and does not change the active selection of 80 executions and 100 cases.

Canonical output is `EVIDENCE_ROOT/haproxy/NO_CRS_RUN_ID`. The closed original set lives under `inventory/spop-h1-observer`; later `validate --check all` selects the copied effective capability manifest for this named route and reopens its retained originals. The original native build trees remain required even if disposable runtime originals or raw copies have been removed.

The explicit `H1Client.request_incomplete` operation now collects bounded original bytes and invokes the incomplete-response parser. It accepts only an explicit Strict/Reject target identity, distinguishes receive-side peer EOF from reset, and records the original run/case/role/path, client port, request/response hashes and entity byte counts. Send errors, timeout, local deadline, invalid framing and complete entities fail. The operation always closes the target connection; legitimate follow-up uses a fresh complete-response client. A prefix callback can record the existing client observation before the terminal event. This socket observation preserves `intervention_verified=false` and never establishes a native action. The existing five-case host route still uses the complete-response client; mode-specific native witnesses, original Strict/Reject receipt integration and host qualification remain pending.
