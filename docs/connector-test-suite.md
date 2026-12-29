# Test ownership and the Framework interface

**Language:** English | [Deutsch](connector-test-suite.de.md)

The Framework owns Common and connector tests, fixtures, fault modules, test
adapters, selection and inventories, provisioning, orchestration, collection,
correlation, validation and report generators. This includes checks of Connector
Makefiles, workflows and repository contracts.

The Connector owns productive Common and connector code, modules, services,
response companions, configuration, build dependencies, installation, packaging
and deployment. Root/component Make targets and CI entrypoints call the pinned
Framework. The product routes are Apache, NGINX, HAProxy HTX and patched lighttpd. Productive rule selection requires an explicit rules file.

The dependency is Connector → Framework. The Framework has no Connector
submodule. `tools/MRTS` has its own pinned source and integration boundary.

## Source and selection contracts

`TEST_ROOT` selects the Framework checkout. `CONNECTOR_ROOT` selects the
product checkout, and `CONNECTOR_REVISION` must match its exact Git HEAD.
`CONNECTOR_TEST_PROFILE` selects the profile. `CONNECTOR_TEST_OUTPUT_ROOT`
must already exist outside both checkouts with trusted non-symlink ancestry.
Connector tests reject missing or invalid product inputs. Framework-only
self-tests use their own source context.

The selection authority is
`connector_suite/config/testing/active-cases.json`. Inventory admission rejects
more than 100 standard cases. Read the selected inventory for its current
standard and on-demand counts. Definitions, selected cases, executions and
observed runs are different quantities. A retry is another attempt at the same
case. Archived entries require explicit on-demand selection.

### Prefer observed host behavior

The default No-CRS inventory contains a two-case allow/deny smoke on each
of the four native hosts. NGINX uses the native H1 module and the normal isolated
host runner; it is separate from the protected NGINX exact-head callback
suite. From the Parent checkout, use `make test-no-crs` for the No-CRS
selection, `make test-host-smoke` for only the four request-bearing smoke
executions, or `make runtime-smoke-nginx` for just those two NGINX cases.
The host-only target records remaining hosts even after an individual failure;
it keeps the existing failure and skip policy.
Neither command implies P2–P4 or production readiness.

The native aggregate is an acceptance gate, not a smoke report. It requires a
fresh run ID and all six distinct connectors. A missing, unexecuted, skipped,
blocked, canceled or stale **required** observation cannot pass. It runs the
canonical evidence validator and the six-connector core check after the
hosts. Out-of-scope catalog entries and historical records remain distinct
and are not counted as coverage for this run.

Two internal checks are still available, but are no longer in the default
budget: a synthetic HAProxy/SPOP observation and the historical
configuration ledger. With the explicit Connector context above,
use `--on-demand --execution offline.haproxy-spop-observation`
or `--on-demand --execution offline.configuration-ledger` on the inventory
runner. The canonical discovery, limit, provenance, isolation, and security
gates remain in place.

Schema 4 introduced separate fixed Framework source hashes and
`connector_source_paths`. Schema 5 retains those ordered pools and stores each
execution's `sources` as integer indexes into the fixed-Framework-then-Product
pool. Schemas 1–4 remain compatible. Boolean, unknown, duplicate and unused
references reject. Raw JSON and expanded UTF-8 source paths are each bounded at
2097152 bytes, with the expansion checked before materialization or source reads.
Maintenance preserves index order and updates atomically.

Product inputs are snapshotted from the selected revision, included in receipts
and rechecked before and after execution. Collector changes require a reviewed
fixed digest. Product updaters retain the independent Framework inventory.

`connector_suite/source-map.json`, `migration-baseline.json` and `test-map.tsv`
record source IDs, purposes, selectors, callers and Framework paths.
Python namespaces are `modsecurity_connector_tests`,
`modsecurity_connector_ci` and `connector_suite.adapters`. Go tests use external
overlays for package-private access. Native test translation units live in
`connector_native_tests/`.

The migration-map generator emits schema 3 with a per-Test-ID `prerequisites`
reference to an execution catalog. Its TSV retains the original seven columns
and appends machine prerequisites and readable tool, SDK, host, profile,
privilege, dependency, checkout and external-output columns. Make, CI/action,
Python, native C/C++, Go and Framework-selftest source routes retain their
locations and conditional or unresolved status. Discovery and source binding
establish selection inputs. Availability and execution require their own checks.
Case-profile metadata is separate from the runtime `--profile` input.

The map also records `migration.test-ownership`,
`migration.shared-test-mechanics`, `migration.mrts-separate-packet`,
`migration.connector-thin-integration` and `migration.clean-pair-integration`.
MRTS definitions, validation sources and package integration have their own
guards and review boundary.

### Input and executable authority

The canonical inventory is selected by the validated Framework root,
independently of `RUNNER_TEMP`, `TMP_ROOT` and `CONNECTOR_TEST_OUTPUT_ROOT`.
Canonical reads may admit the trusted checkout owner's UID alongside root and
the effective user. Alternate inventories remain restricted to the effective
user and must be admission fixtures under an independently declared application
root outside the Product and Framework checkouts. `TMPDIR` and a CLI
`--output-root` grant no input-read authority.

Admission walks trusted directories through held nofollow descriptors and
reads a bounded regular non-shared-writable leaf before strict JSON parsing.
POSIX `//` paths normalize to the descriptor walk's `/` anchor. Canonical
root-owned sources remain readable by an admitted unprivileged reader.
Deliberate same-UID namespace replacement and replacement of the trusted
application environment remain outside this boundary.

The authenticated Parent bridge exposes `connector-context` through
`ci/run-trusted-framework.py --tool connector-context`. It retains source
authentication and privilege guards. Raw Git object identity uses fixed,
unprivileged `git hash-object --no-filters`; immutable byte checks use SHA-256.
A sealed, owned JSON memfd carries the source filename and exact argv. Collector
metadata binds exact source pairs separately from payload arguments.

Lighttpd native preparation admits its output-root string before runtime policy,
directory creation or subprocesses. Names support Unicode alphanumeric and
combining characters and `/._-+@`. Whitespace, control characters, parser
punctuation and leading `//` reject. These paths also reach configure,
config.status and Make, so admission covers their downstream interpretation.

`--shellcheck` selects an existing executable pathname, fully resolved before
actionlint and rechecked immediately before use. Paths containing spaces or
command-shaped text remain literal executable paths. Unresolved command strings
reject. The selected tool and its parent policy remain trusted inputs.

## Invocation

This interface runs from a source checkout. Python starts with `-P` and
`PYTHONSAFEPATH=1`. Only the Framework root and `connector_suite/` belong in
`PYTHONPATH`; product sources load through scoped interfaces.

From the Connector checkout, explicitly select its pinned Framework when the
environment exports paths from another worktree:

```sh
FRAMEWORK_ROOT="$PWD/modules/ModSecurity-test-Framework" \
CONNECTOR_TEST_OUTPUT_ROOT="$EXTERNAL_OUTPUT" \
PYTHON="$FRAMEWORK_PYTHON" make check-active-inventory
```

The public source-checkout adapter also supports independent checkouts:

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector \
  --connector-root "$CONNECTOR_ROOT" --connector-revision "$CONNECTOR_REVISION" \
  --test-root "$FRAMEWORK_ROOT" --profile h1 \
  --output-root "$EXTERNAL_OUTPUT" --group inventory --check
```

Remove `--check` to execute the selected standard group. Additional inventory
cases require `--on-demand` and an explicit group/case/execution selector.
Named specialist interfaces also require `ON_DEMAND_TESTS=1`. Broad campaigns
require their own current scope and prerequisites.

### On-demand triage

Modules behind `ON_DEMAND_TESTS` never run in the 100-case default suite, so
they can break unnoticed. `make test-on-demand-triage` runs every such module
once, each in its own child process with a timeout, and writes `summary.json`
and `summary.md` below `ON_DEMAND_TRIAGE_OUTPUT` (default
`TEST_STORAGE_ROOT/on-demand-triage`). It needs `CONNECTOR_ROOT` and
`CONNECTOR_REVISION`; many modules also expect the Framework at the Connector's
`modules/ModSecurity-test-Framework` path. All children share the run's
storage root, so Unix socket paths that tests bind below it stay as short as in
a run outside the triage. Each child gets its own `TMPDIR` and `RUNNER_TEMP`
below the output directory, which must therefore lie inside the storage root:
tools that accept outputs only below the storage root also check temporary test
directories. Each test is sorted into:

| Category | Meaning | Next step |
| --- | --- | --- |
| `passed` | The test ran and succeeded. | None. |
| `environment_missing` | Skipped, `BLOCKED`/`NOT_EXECUTABLE`, or a tool, privilege, private evidence root or path outside both checkouts is absent on this host. | Provide the prerequisite where the test matters. |
| `stale` | An import, a name, a source string or a file inside one of the checkouts no longer exists. | Repair the test against the current source or delete it. |
| `failed` | Any other error, an assertion failure, a timeout or a crashed child. | Investigate; this can be a real regression. |

The scheduled `on-demand-triage.yml` workflow runs the same runner nightly
against both master heads: it clones the Connector master and attaches the
Framework checkout as a detached worktree at the submodule path, then uploads
the summary. The run is a triage aid: it
gates no pull request, is not part of the default suite, and a `passed` entry
is no runtime evidence. `ON_DEMAND_TRIAGE_JOBS` limits parallel children.

## Result integrity and host-specific contracts

Live evidence binds run, case, request and source revision. Host evidence
additionally requires an unambiguous host transaction. A request-local receipt
bounds captured logs. A foreign or ambiguous transaction cannot enrich the case.

A completed request with a valid closed receipt may produce a client-only
`request_bound` observation with `transaction_id: null` and
`promotion_allowed: false`. Observed client status stays separate from
intervention status. Write failures, missing mandatory rows and empty required
result sets fail the run.

Apache merges duplicate headers before the adapter observes them. The explicit
`apache-native` rule materializer preserves the original wire case, HTTP 200,
rule `1100504` and its audit assertion, and records the adaptation. Historical
artifact-pinned overrides retain their requirements.

NGINX's two injected internal pointer faults require HTTP 500,
`phase1_error`, `MSCONN_EVENT_CONNECTOR_ERROR` and `reason=connector_error`.
Malformed client input retains HTTP 400 and its protocol-error type.

Protected brokers authenticate the protected Parent base and its exact
Framework gitlink before selecting privileged test code. Gate-required Parent
paths remain authenticated entrypoints. Privileged runners treat candidate
Framework content as untrusted. Missing protected-host prerequisites remain blockers.

## Integration and evidence

The clean-pair CLI checks a committed Connector revision against its recorded
Framework gitlink by default. Both source repositories must contain the selected
Git objects. The CLI creates clean local checkouts, verifies required interfaces,
invokes Parent `test-framework-integration-probe` and validates the admitted
Common header test result. It requires Git, Make, compatible Python, `cc`
and existing private external output storage. It uses committed source objects.

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_ROOT" --framework-source "$FRAMEWORK_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" --output-root "$EXTERNAL_OUTPUT" \
  --python "$FRAMEWORK_PYTHON" --profile h1
```

An explicitly selected development revision records `mode: development` and
`standard_combination: false`:

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_ROOT" --framework-source "$FRAMEWORK_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" --output-root "$EXTERNAL_OUTPUT" \
  --python "$FRAMEWORK_PYTHON" --profile h1 \
  --development-framework-revision "$(git -C "$FRAMEWORK_ROOT" rev-parse HEAD)"
```

A successful probe establishes the repository interface for the actual Common
case. Hosted lifecycle and protected-gate qualification need matching host
evidence. Keep receipts in private external storage and exclude customer
payloads and credentials from versioned records.

Publish the Framework commit before updating dependent Connector gitlink and
full-SHA workflow references. Integrate the Framework PR before its dependent
Connector PR under the applicable user authorization and gates.

Change Records distinguish executed checks, failures, blockers and checks not
run. Earlier migration checkpoints, pair receipts and scanner inventories are
available in the [historical guide](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/3ee3ac86a76e4b732a366bd3c72ca3e9213f0216/docs/connector-test-suite.md).

## Held-response regression routes

The compiled specialist modules `test_runtime_response_observation_policy`,
`test_nginx_native_intervention_chain`, `test_nginx_native_logging` and
`test_nginx_response_transport_cancel` execute selected actual product
functions with controlled native/stdio/host seams. The response-policy fixture
captures actual serialized JSONL, including transport-only status zero, and
keeps large/exempt/invalid/native-failure negative controls. The cancellation
fixture requires independent host transport witnesses and preserves an earlier
native cause; it never invents response phases to make cleanup succeed.

Select these modules explicitly with `ON_DEMAND_TESTS=1` and the selected
Connector/Framework roots and revisions. The authoritative default inventory still
owns all default executions and cases; the generated archive describes these
specialists without activating them. Compiled seams do not replace physical
H1/H2/H3 neighbour, backend-isolation or load tests on matching real hosts.

## Native held-response and request-spool runtime routes

The opt-in Framework runner starts a fresh task-owned loopback host from supplied
compatible binaries; it does not install or rebuild a proxy. Select the reviewed
Framework Python, both roots/revisions, `PYTHONPATH`, `VERIFIED_RUN_ROOT` and the
SDK library path through the existing execution contract. Output must be a new
directory below the verified external run root, with no symlink ancestors.
Apache and NGINX require the existing root-master/non-root-worker preflight;
private logs remain inaccessible to workers except Apache's worker-owned event
sink. Existing output is never deleted. Exit 77 is a prerequisite blocker.

```sh
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_held_response_run \
  --connector nginx --host-binary "$NGINX_BINARY" --module "$NGINX_MODULE" \
  --output "$VERIFIED_RUN_ROOT/held-nginx-run-1"
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_held_response_run \
  --connector apache --host-binary "$HTTPD_BINARY" --module "$APACHE_MODULE" \
  --modules-dir "$HTTPD_MODULES_DIR" --output "$VERIFIED_RUN_ROOT/held-apache-run-1"
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_held_response_run \
  --connector haproxy --host-binary "$HAPROXY_BINARY" \
  --output "$VERIFIED_RUN_ROOT/held-htx-run-1"
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_request_spool_run \
  --host-binary "$HAPROXY_BINARY" --curl "$HTTP2_CURL" \
  --output "$VERIFIED_RUN_ROOT/htx-spool-run-1"
```

The held route checks Safe/Strict/Off H1 policy, original-body preservation and
same-socket Safe follow-up. Its raw H2 witness holds a known neighbour request
at the backend: Safe finishes both streams and a follow-up on that connection;
Strict must close the physical connection without releasing held headers or
body. RST_STREAM, GOAWAY or timeout alone never suffices. Fresh isolated rule
events must independently agree with mode, EOS, held state and visible status.
H1 is captured before H2; distinct transaction IDs bind both actions. A partial
HTTP/2 frame ending in EOF/reset is a failed witness, never a clean held close.

The HTX route fixes `tune.bufsize=65536` and verifies Content-Length/chunked
32 KiB, 96 KiB, 512 KiB and 2 MiB replay, a held prefix before P2, zero backend
admission before allow/after deny, trailers, 100-continue, twenty half-closes,
H2, disconnect/408 cleanup, unlinked 0600 CLOEXEC spool files and a healthy
follow-up. Each repetition has a unique request path. A post-deny backend
fence requires its own current application nonce acknowledgment before checking
the total connection count, so a connection without headers cannot hide. The correlated P2 event is an engine decision with unobserved host
action; actual client 403 and backend absence supply the separate host proof.
Receipts retain binary/runner hashes, selected base revisions and control results.

Sixteen negative-control methods in `test_native_held_response.py` contribute
forty explicitly enumerated functional cases to the authoritative inventory.
The full default selection is sixty-six executions/one hundred expanded cases,
at the unchanged one-hundred-case limit. Existing Common/Quick CI routes
select them through that same inventory; no automatic on-demand bypass is added.
They cannot certify a host. HTTP/3, native response errors,
CRS, stability, throughput and the non-root lighttpd namespace route require
separate applicable evidence. These runners never replace a blocked lighttpd
launcher with a root invocation or another connector.
