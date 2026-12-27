# Framework variables and placeholders

**Language:** English | [Deutsch](variables.de.md)

This reference explains caller-configurable Framework values. A command still
needs a short local explanation beside its example; this page is the central
reference for repeated names.

## Quick reference

| Variable | Area | Required | Default | Format | Short description |
|---|---|---:|---|---|---|
| [`FRAMEWORK_ROOT`](#framework_root) | paths | No | Framework checkout | absolute directory | Framework repository root |
| [`CONNECTOR_ROOT`](#connector_root) | paths | Target-dependent | current directory | absolute directory | Connector repository root |
| [`TEST_STORAGE_ROOT`](#test_storage_root) | paths | No | `RUNNER_TEMP`, else a private directory below `TMPDIR` | absolute writable directory | External root for builds and test scratch data |
| [`BUILD_ROOT`](#build_root-source_root-tmp_root-and-log_root) | build | No | state-local directory | absolute writable directory | Generated build artifacts |
| [`SOURCE_ROOT`](#build_root-source_root-tmp_root-and-log_root) | provisioning | No | state-local directory | absolute directory | Source acquisition location |
| [`TMP_ROOT`](#build_root-source_root-tmp_root-and-log_root) | runtime | No | below `BUILD_ROOT` | absolute directory | Temporary runtime files |
| [`LOG_ROOT`](#build_root-source_root-tmp_root-and-log_root) | logging | No | below `BUILD_ROOT` | absolute directory | Build and runtime logs |
| [`EVIDENCE_ROOT`](#evidence_root) | evidence | No | below `BUILD_ROOT` | absolute directory | No-CRS evidence runs |
| [`NO_CRS_RUN_ID`](#no_crs_run_id) | No-CRS | Canonical runs | `local` | filesystem-safe token | Evidence-run identity |
| [`CONNECTOR`](#connector-capabilities_file-evidence_stage-and-no_crs_artifact_profile) | No-CRS | Connector targets | none | connector key | Capability-manifest selector |
| [`PYTHON`](#tooling-status-values-and-sensitive-data) | tooling | No | `.venv/bin/python` or `python3` | executable path | Interpreter used by Make |
| [`PYTHONSAFEPATH`](#tooling-status-values-and-sensitive-data) | tooling | No | unset | `1` enables safe module search | Excludes implicit working/script paths; MRTS uses an isolated child with its exact trusted script directory |
| [`PROTOCOL_URL`](#protocol_url) | protocol | `protocol-client` | none | `http(s)://` URL | Explicit client target |
| `<fresh-source-root>` | five-connector CRS fixture | `verify-fixture` and `validate` | none | absolute directory | Fresh CRS source root containing `coreruleset/` |
| `<private-root>` | five-connector evidence | `validate` and `aggregate` | none | private absolute directory | Externally produced evidence and validator outputs |

## Repository, build, and runtime paths

### `FRAMEWORK_ROOT`

| Property | Meaning |
|---|---|
| Purpose | Locates Framework tests, CI tools, catalog files, and Framework reports. |
| Format | Absolute path to this repository checkout. |
| Required | Optional for Make; required when a nested CI script is launched from another directory. |
| Default | The Framework checkout; CI path bootstrap discovers it from the entrypoint. |
| Set by | Makefile, caller, or CI path bootstrap. |
| Scope | One command and child processes. |
| Example | `/work/ModSecurity-test-Framework` |
| Effect | Changes where Framework-owned source and docs are read. |
| Security | Do not execute a checkout you do not trust. |

### `CONNECTOR_ROOT`

| Property | Meaning |
|---|---|
| Purpose | Locates connector source, capability manifests, and connector reports. |
| Format | Absolute connector-repository root. |
| Required | Required when a target reads connector-owned files; optional for Framework-only catalog checks. |
| Default | Current directory for most targets; Framework root for Framework report refreshes. |
| Set by | Caller, Makefile, or runtime script. |
| Scope | One connector command or report generation run. |
| Example | `/work/ModSecurity-conector` |
| Effect | Selects `connectors/<connector>/` and `reports/testing/`. |
| Security | Must be trusted; writers validate output paths. |

### `TEST_STORAGE_ROOT`

| Property | Meaning |
|---|---|
| Purpose | The one external root for builds and test scratch data. Tests, specialist tools and the Make defaults derive their writable paths from it instead of a fixed host path. |
| Format | Absolute directory without `..`; not `/`, `/home` or `/root` itself, and not an existing directory that every user can write to, such as `/tmp` or `/var/tmp`. |
| Required | Optional. |
| Default | `RUNNER_TEMP` when set (GitHub Actions), otherwise `ModSecurity-conector-tests-<uid>` below `TMPDIR` or `/tmp`, created with mode 0700. It is never derived from `HOME`. |
| Set by | Caller or CI; read by `modsecurity_test_framework.storage.storage_root()` and the Makefile. |
| Scope | One command and its child processes. `STATE_HOME`, and with it `BUILD_ROOT` and `SOURCE_ROOT`, default to `TEST_STORAGE_ROOT/state` unless `XDG_STATE_HOME` is set. |
| Example | `TEST_STORAGE_ROOT=<temporary-work-root>` |
| Security | The private default must be a real directory owned by the current user and not writable by group or others. Do not point it at a checkout. |

### `BUILD_ROOT`, `SOURCE_ROOT`, `TMP_ROOT`, and `LOG_ROOT`

| Property | `BUILD_ROOT` | `SOURCE_ROOT` | `TMP_ROOT` | `LOG_ROOT` |
|---|---|---|---|---|
| Purpose | Build output | Sources | Temporary files | Diagnostics |
| Format | absolute writable directory | absolute directory | absolute writable directory | absolute writable directory |
| Required | optional | optional | optional | optional |
| Repository default | `STATE_HOME/ModSecurity-conector-build` | `STATE_HOME/ModSecurity-conector-src` | `BUILD_ROOT/tmp` | `BUILD_ROOT/logs` |
| Set by | Makefile, `ci/lib/common.sh`, or caller | same | same | same |
| Example | `<temporary-work-root>/build` | `<temporary-work-root>/src` | `<temporary-work-root>/tmp` | `<temporary-work-root>/logs` |
| Effect | Keeps generated output outside Git | selects source location | isolates transient files | selects log location |
| Security | Do not use a checkout or unisolated shared path | verify provenance | review before sharing | review before sharing |

The examples are temporary runtime paths, not repository-relative paths or
required host defaults.

## Evidence and No-CRS

### Five-connector With-CRS / No-MRTS command placeholders

`ci/checks/catalog/five_connectors_with_crs_no_mrts.py` uses explicit,
validated command arguments. Its closed profile is
`five-connectors-with-crs-no-mrts` for `apache`, `haproxy`, `envoy`,
`traefik`, and `lighttpd`; `nginx` is deliberately rejected for this profile
only.

| Placeholder | Required by | Meaning and constraint |
|---|---|---|
| `<fresh-source-root>` | `verify-fixture`, `validate`, `aggregate` | Absolute source root with a fresh `coreruleset/` checkout. The validator checks the pinned CRS rule file; it does not fetch or reuse an uncontrolled source. |
| `<private-root>` | `validate`, `aggregate` | Absolute, non-symlink, group/world-inaccessible directory outside the Framework checkout. It contains host-provided input and receives new result artifacts; existing result paths are refused. |
| `<fixed-connector>` | `validate` | Exactly one of `apache`, `haproxy`, `envoy`, `traefik`, or `lighttpd`. |
| `<id>` | `validate`, `aggregate` | Safe correlation token shared only by the five evidence bundles being validated. Do not use secrets, personal data, or customer identifiers. |

The validator derives the Framework commit from its clean checkout and rejects
a caller-supplied override. These arguments validate evidence only. They do
not provision CRS, start a connector, run MRTS, or establish a
connector-runtime PASS.

| Make variable | Used by | Meaning and constraint |
|---|---|---|
| `FIVE_CONNECTORS_WITH_CRS_NO_MRTS_EVIDENCE_ROOT` | `five-connectors-with-crs-no-mrts-validate`, `five-connectors-with-crs-no-mrts-aggregate` | Private evidence root passed to the fixed validator; it must meet the same path and permission requirements as `<private-root>`. |
| `FIVE_CONNECTORS_WITH_CRS_NO_MRTS_RUN_ID` | `five-connectors-with-crs-no-mrts-validate`, `five-connectors-with-crs-no-mrts-aggregate` | Required safe run ID. |
| `FIVE_CONNECTORS_WITH_CRS_NO_MRTS_CONNECTOR` | `five-connectors-with-crs-no-mrts-validate` | Required closed-set member; the Python CLI rejects every other connector. |

### `EVIDENCE_ROOT`

| Property | Meaning |
|---|---|
| Purpose | Root for canonical No-CRS evidence directories. |
| Format | Absolute writable directory. |
| Required | Optional locally; needed for a published canonical run. |
| Default | `BUILD_ROOT/no-crs-evidence`. |
| Set by | Makefile or caller. |
| Scope | One or more evidence runs. |
| Example | `<temporary-work-root>/evidence` |
| Effect | Parents `<connector>/<run-id>/` artifacts. |
| Security | Do not put secrets, user names, or ticket text in the path. |

### `NO_CRS_RUN_ID`

| Property | Meaning |
|---|---|
| Purpose | Identifies one evidence run. |
| Format | Short filesystem-safe token without `/` or `..`. |
| Required | Yes for canonical evidence; optional locally. |
| Default | `local`. |
| Set by | Caller, workflow, or orchestrator. |
| Scope | One complete connector or aggregate run. |
| Example | `six-connectors-core-20260712T164725Z` |
| Effect | Names evidence, plan, summary, and log subdirectories. |
| Security | Never use credentials, personal data, or customer IDs. |

### `CONNECTOR`, `CAPABILITIES_FILE`, `EVIDENCE_STAGE`, and `NO_CRS_ARTIFACT_PROFILE`

| Variable | Purpose | Required | Default | Example |
|---|---|---:|---|---|
| `CONNECTOR` | Selects the connector catalog context. | Yes for connector targets | none | `nginx` |
| `CAPABILITIES_FILE` | Manifest used by selection and validation. | No | `CONNECTOR_ROOT/connectors/CONNECTOR/capabilities.json` | `/work/ModSecurity-conector/connectors/nginx/capabilities.json` |
| `EVIDENCE_STAGE` | Existing stage to record. | No | `no_crs_baseline` | `minimal_runtime_smoke` |
| `NO_CRS_ARTIFACT_PROFILE` | Existing artifact layout profile. | No | `generic` | `full_lifecycle` |
| `NO_CRS_SELECTION_PROFILE` | Fixed selection: `full_catalog`, `apache_h1_v1`, `traefik_native_h1_v1`, or `traefik_mrc1_h1_v1`; named host profiles bind HTTP/1. | No | `full_catalog` | `apache_h1_v1` |

The Traefik named selections require `CONNECTOR=traefik`,
`EVIDENCE_STAGE=no_crs_baseline`, `NO_CRS_ARTIFACT_PROFILE=full_lifecycle`,
and downstream `http1`; Native binds `native-middleware`, MRC1 binds
`classic-mrc1-response-observer`. They contain seven and five core obligations.

`TRAEFIK_CANONICAL_OBSERVATIONS=1` enables durable typed per-request observations
in the selected Traefik host runner. The lifecycle launcher sets it for either
named H1 selection; `full-lifecycle-traefik-mrc1` also sets Safe mode. The value
controls evidence production and does not change product enforcement or grant
canonical acceptance. Each row still requires current run/source identity and
collector validation. Native also passes `--run-id` to the paired Parent engine
and requires native P4 completion/cleanup plus fixed audit/rule proof for its
positive P4 allow sentinel. An older Parent lacking this option fails closed.
MRC1's positive sentinel remains diagnostic.

The caller or Makefile sets these values for one plan/init/finalize sequence.
They change selection and validation paths, never connector runtime semantics.
Use catalog-supported values only. Related orchestration inputs are
`NO_CRS_RUN_DIR`, `PLAN_FILE`, `NO_CRS_STAGE_RC`, `NO_CRS_STAGE_REASON`,
`NO_CRS_FINALIZE_ARGS`, `NO_CRS_PROTOCOL_CLIENT_ARTIFACT_DIR`, and
`NO_CRS_SUMMARY_ROOT`; their defaults are below `BUILD_ROOT` or `EVIDENCE_ROOT`.
`NO_CRS_STAGE_REASON` must not contain secrets or personal data.

`NO_CRS_FINALIZE_ARGS` accepts additional `finalize` options. Its value is
parsed as POSIX shell-style quoting into individual arguments, so quote an
option value containing spaces. It is passed to the finalizer as argument data,
not evaluated as Make or shell code; control operators such as `;` remain
literal arguments, as does Make function syntax such as `$(...)`.

## Protocol, cache, and provisioning

### `NGINX_DOWNSTREAM_PROTOCOL`

Selects the actual native NGINX downstream: `http1` (default), TLS `h2`, or
QUIC `h3`. H2 requires a compatible `h1-h2` or `h1-h2-h3-quic` build; H3
requires `h1-h2-h3-quic`. A build profile alone does not change the default.
Modern canonical cases use the native protocol executor and independently
verified client/access/QUIC evidence; unsupported stream features remain
unexecuted. See [native protocol execution](../nginx-native-protocol-execution.md).

### `PROTOCOL_URL`

| Property | Meaning |
|---|---|
| Purpose | Explicit endpoint for `make protocol-client`. |
| Format | `http://` or `https://` URL. |
| Required | Yes for `make protocol-client`. |
| Default | No default. |
| Set by | Caller or workflow. |
| Scope | One protocol-client invocation. |
| Example | `https://127.0.0.1:8443/phase4` |
| Effect | Selects the target recorded in payload-free client evidence. |
| Security | Test URLs can reveal internal host names. |

`PROTOCOL_PROFILE` defaults to `http1`; `PROTOCOL_ARTIFACT_DIR` is below
`BUILD_ROOT`; `PROTOCOL_STRICT` and `PROTOCOL_INSECURE` default to `0`.
`PROTOCOL_FOLLOWUP_URL` is required only for strict evidence. Optional binding
fields are `PROTOCOL_CONNECTOR`, `PROTOCOL_INTEGRATION_MODE`,
`PROTOCOL_RUN_ID`, `PROTOCOL_TRANSACTION_ID`, `PROTOCOL_TRANSPORT_CASE_ID`,
`PROTOCOL_RULE_ID`, `PROTOCOL_PHASE`, `PROTOCOL_STREAM_ID`,
`PROTOCOL_UPSTREAM_PROTOCOL`, `PROTOCOL_QUIC_UDP_OBSERVED`, and
`PROTOCOL_OBSERVATION_SIDECAR`. `PROTOCOL_CACERT` is a certificate path; a
private key is secret and must never be passed or recorded here.

The stable public targets keep their hyphenated names while using maintained
underscore-named tools: `make protocol-client` runs
`ci/checks/protocol/protocol_client.py`, `make check-protocol-evidence` runs
`ci/checks/protocol/check_protocol_evidence.py`, and
`make check-transport-hardening-evidence` runs
`ci/checks/evidence/check_transport_hardening_evidence.py`.

`OPENSSL_VERSION`, `OPENSSL_TAG`, `OPENSSL_ARCHIVE_NAME`,
`OPENSSL_SOURCE_URL`, and `OPENSSL_SHA256` are the canonical reviewed OpenSSL
release tuple in `ci/lib/common.sh`; they are not caller inputs. The current
`NGINX_QUIC_TLS_*` identity values derive from that tuple and remain the only
implemented external-TLS source consumed by the NGINX H3 profile.
`AWS_LC_REPOSITORY`, `AWS_LC_TAG`, and `AWS_LC_COMMIT` are a separate reviewed
repository/tag/peeled-commit tuple for future host-owned selection. The
checker binds the parsed GitHub repository to its approved identity before any
upstream lookup. The existing scheduled canonical maintenance workflow selects
its latest stable release and updates `AWS_LC_TAG` and `AWS_LC_COMMIT` as one
validated tuple. It excludes drafts, prereleases, and non-numeric FIPS tags;
there is no implicit major-version freeze. Missing or inconsistent provenance
blocks an update instead of weakening the commit pin. Updates are proposed in
a Draft PR, not automatically merged. These pins do not enable an AWS-LC
provisioner, build profile, or HTTP/2/HTTP/3 runtime claim by themselves.

`MRTS_ROOT`, `MRTS_BUILD_ROOT`, `MRTS_DEFINITIONS`, `MRTS_RULES_OUT`,
`MRTS_FTW_OUT`, `MRTS_LOAD_FILE`, and `MRTS_CASE_ROOT` select existing MRTS
inputs or generated paths. `MODSECURITY_MRTS_VARIANT` accepts `no-mrts` or
`with-mrts`; `MODSECURITY_MRTS_INCLUDE_FEATURE_DEMO=1` enables optional demo
content only after collision checks.

`MRTS_PACKAGE_ROOT` selects a fresh validated package under `BUILD_ROOT/mrts`.
`MODSECURITY_MRTS_PREPARED=1` requests manifest-verified reuse of that package;
it does not attest a host test. `MRTS_UPSTREAM_DEFINITIONS` and
`MRTS_FEATURE_DEMO_DEFINITIONS` select the definition directories, while
`MRTS_RUNTIME_PORT` selects the private FTW destination port (default `80`).
`MRTS_RUNTIME_ROOT` reports the private materialization created per shell/host.
See [MRTS preparation](../mrts-preparation.md) for the explicit CLI contract.

`CRS_APPROVED_REPO_URL`, `CRS_APPROVED_COMMIT`, `CRS_RELEASE_TAG`,
`CRS_RULE_FILE_SHA256`, and `CRS_GIT_REF` are the central CRS provenance
tuple in `ci/lib/common.sh`; they are not caller inputs.
`fetch-crs.sh` rejects a differing `CRS_REPO_URL` or `CRS_GIT_REF` before Git
runs, fetches only the exact central tag ref, and requires its peeled object to
equal `CRS_APPROVED_COMMIT`; it never accepts a caller-selected ref. Environment
attempts to replace either approved provenance literal are overwritten by the
central definition. `CRS_RULE_FILE_SHA256` binds the checked SQLi rule file to
that immutable commit; bounded automatic CRS-v4 maintenance resolves and
updates the tag, peeled commit, and rule digest as one reviewable group.

`CRS_SOURCE_DIR` must be an absent path below the permitted external
`SOURCE_ROOT`; an existing directory or link is rejected rather than reused.
The fetch path initializes a fresh repository, sets and reads back the exact
HTTPS origin, fetches the approved full commit without automatic tags or
recursive submodules, then fetches only the exact reviewed tag ref and compares
its peeled object, `FETCH_HEAD^{commit}`, the resolved commit object, and final
`HEAD^{commit}` with that same identity. An absent `.gitmodules`
path is accepted. The one present root `.gitmodules` path is accepted only as
the regular, non-symlinked, zero-byte Git empty blob
`e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` in the approved tree, checkout
index, and worktree. The approved tree and checkout index must contain no
Gitlink, and no nested manifest, local `submodule.*` configuration, or
`.git/modules` registry may exist. Every other manifest or submodule state is
rejected before use; no recursive submodule initialization occurs. The same
checkout verifier runs in `prepare-crs.sh` immediately before it reads source
templates, rules, or plugins or writes runtime files, so a replacement after
fetch is rejected at the source-consumption boundary.
`CRS_RUNTIME_DIR` and `MODSECURITY_RULE_PREAMBLE_FILE` remain runtime-path
inputs. Do not duplicate CRS pins in workflows. `CACHE_ROOT`,
`VERIFIED_COMPONENT_CACHE`, and `CONNECTOR_COMPONENT_CACHE` are cache paths
and require provenance checks.

`MODSECURITY_V3_APPROVED_REPO_URL` and `MODSECURITY_V3_APPROVED_COMMIT` are
the canonical ModSecurity v3 provenance values in `ci/lib/common.sh`.
`MODSECURITY_V3_RELEASE_TAG` is release metadata only. The legacy
`MODSECURITY_REPO_URL`, `MODSECURITY_V3_GIT_URL`, `MODSECURITY_GIT_REF`, and
`MODSECURITY_V3_GIT_REF` aliases normalize to those reviewed values when empty
or unset; a non-empty differing value is rejected before Git use and never
selects an object. The V3 fetch route initializes a fresh repository, verifies its literal origin,
fetches the full commit without tags or automatic recursive submodules, and
compares the fetched, resolved, and checked-out commit identities. It then
explicitly initializes only the static approved recursive topology. A V3 build
input must have that root identity and the exact eight-child `(path, origin,
commit)` graph declared by the `ci_modsecurity_v3_*_gitlinks` helpers in
`ci/lib/common.sh`; every checkout must be non-symlinked, contained, detached,
clean, and have exactly one approved `origin`. `.gitmodules` and Gitlinks are
accepted only as that exact static graph; missing, extra, or mismatched
topology is rejected. The only fresh-provisioning entry point is
`ci_provision_approved_modsecurity_v3_checkout`; it requires an absent
destination directly below an existing canonical non-symlinked parent, creates
that destination privately, and does not reuse an existing V3 source. Its
provenance operations use the verified `/usr/bin/git` rather than a caller's
`PATH`, run post-init commands from the new root's canonical physical
directory with an explicit worktree while keeping `GIT_DIR` and `GIT_WORK_TREE`
unset for Git's recursive helper, and clear local redirect, attributes,
sparse-checkout, and custom recursive-update
configuration before submodule processing.

## Common-version resolver

`ci/tools/check-common-versions.py` is the data-driven, atomic resolver for
the external-component provenance defaults in `ci/lib/common.sh`. Its
`COMPONENT_DEFINITIONS` registry is the single inventory: each record names
the component variables, trusted upstream and hosts, stable-release and
compatibility policies, checksum strategy, resolver adapter, update policy,
and one atomic update group. Resolver adapters contain no independent
component policy. A relevant provenance variable that has no registry owner
is an error; a variable with more than one owner is also rejected.

The resolver uses only the official upstream indicated by the record. It
rejects redirects and unexpected final URLs, and verifies the official asset
digest or peeled Git-tag commit before accepting a candidate. When an
automatic record changes, it writes every changed member of that record's
atomic group together: version/tag, derived source or download URL, asset name
where applicable, checksum URL, and SHA-256. URLs that contain a version
variable are rendered from the updated group rather than chosen independently.

| Component | Policy | Official latest and provenance strategy |
|---|---|---|
| Envoy | automatic | Latest non-draft, non-prerelease `v<version>` GitHub release; Linux asset and release digest or official checksum manifest. |
| Traefik | automatic | Latest non-draft, non-prerelease `v<version>` GitHub release; Linux archive and GitHub release digest or official checksum manifest. |
| lighttpd | automatic | Latest stable numeric release from official `releases-1.4.x/latest.txt`; explicit `LIGHTTPD_SERIES`, release-root, and series-base URL are checked with the archive and SHA-256 manifest. |
| Apache httpd | automatic | Latest numeric official Apache listing release, constrained to the documented current major/minor series; official per-asset SHA-256 file. |
| APR | automatic | Latest numeric official Apache listing release, constrained to the documented current major/minor series; official per-asset SHA-256 file. |
| APR-util | automatic | Latest numeric official Apache listing release, constrained to the documented current major/minor series; official per-asset SHA-256 file. |
| PCRE2 | automatic | Latest non-draft, non-prerelease `pcre2-<version>` GitHub release; release-asset digest. |
| NGINX | automatic | Latest non-draft, non-prerelease `release-<version>` GitHub release; release-asset digest and matching release tag/ref/asset tuple. |
| OpenSSL | automatic | Latest non-draft, non-prerelease `openssl-<version>` GitHub release; release-asset digest. NGINX QUIC/TLS aliases must resolve to this canonical tuple. |
| AWS-LC | automatic | Latest stable `v<version>` GitHub release, across major lines; tag and immutable peeled commit update atomically after official repository and current-pin validation. Drafts, prereleases, and non-numeric FIPS tags are excluded. The tuple does not select a build path and is never auto-merged. |
| HAProxy | automatic | Latest numeric official HAProxy-directory release, constrained by the explicit `HAPROXY_SERIES` and release-root/base tuple; official per-asset SHA-256 file. |
| HAProxy HTX | automatic | Latest numeric official HAProxy-directory release in its own explicit HTX series, release-root, and base tuple; the official per-asset SHA-256 is updated with that tuple and it is never inferred from the normal HAProxy result. |
| OWASP Core Rule Set | automatic | Latest non-draft, non-prerelease stable GitHub release matching `v4.x.x`; the fixed repository, immutable peeled Git-tag commit, and checked SQLi rule-file SHA-256 update as one atomic provenance group. Releases outside `v4.x.x` are never automatically applied. |
| ModSecurity v3 | manual_review | Latest stable `v3.<version>` GitHub release and immutable peeled Git-tag commit are reported for review; the reviewed tag/commit pin is not automatically changed. |
| ModSecurity Apache connector | not_applicable | Repo-local connector source unless explicitly configured; no common-version acquisition contract exists. |
| ModSecurity NGINX connector | not_applicable | Repo-local connector source unless explicitly configured; no common-version acquisition contract exists. |
| go-ftw | automatic | Mandatory global GitHub release/tag/immutable-commit provenance check in every maintenance run. |
| Albedo | automatic | Mandatory global GitHub release/tag/immutable-commit provenance check in every maintenance run. |
| CI maintenance globals | automatic | Mandatory global checks for canonical Python/PyYAML pins, the latest stable Node.js pin including major transitions, workflow actions, and CI-security tools; artifacts and generated views are checked as one plan. |
| Expat | not_applicable | The Framework does not acquire Expat; the Parent consumes the reviewed immutable `R_2_8_3` commit in its connector-scoped runtime provisioner. |
| Default branch | not_applicable | Local policy default, not an upstream release source. |

`manual_review` is an intentional preservation boundary, not a failed update:
the resolver reports the latest release and proves the review pins remain
unchanged while independent automatic groups are updated with
`--defer-reviewed-provenance`. `not_applicable` prevents a future local hint
or connector default from silently becoming an updater input. The shared
maintenance orchestrator always includes go-ftw, Albedo, and all CI-maintenance
globals; `--component` filters only additional runtime/source components.
Scheduled, manually dispatched, full, and component-scoped runs therefore
produce one plan containing the mandatory global results. `unknown`, `blocked`,
and `error` are fail-closed and prevent an update candidate.

Use `--list-components` to print the registry's exact selectable names. Use
one or more exact `--component <name>` options to resolve only selected
records; an unknown name is rejected.

```sh
python3 ci/tools/check-common-versions.py --list-components
python3 ci/tools/resolve-canonical-maintenance.py --check \
  --component 'Envoy' --plan "$RUNNER_TEMP/common-version-maintenance.json"
```

Without `--component`, the orchestrator processes every runtime/source record
in deterministic order and always adds the mandatory global scopes. With one or
more `--component` values, only the extra runtime/source records are filtered;
go-ftw, Albedo, Python, PyYAML, Node, workflow actions, and CI-security tools
remain in the plan. `--check` is read-only. A plan records typed safe updates,
deterministic manual-review entries, source/candidate hashes, and generated-view
status. Only a separately authorized, SHA-256-bound safe-update plan may be
applied.

The `Check common.sh versions` workflow invokes the shared orchestrator on its
schedule, on `workflow_dispatch`, and for full or component-scoped runs. Its
`component` input filters only extra runtime/source records. Resolver and
candidate jobs are read-only with respect to the checkout; the separately
guarded publisher re-resolves and validates a SHA-256-bound plan before it can
create or update its Draft pull request. Generated runtime, Python, workflow,
and CRS views are checked in the same plan. Manual-review issues are reconciled
only by a trusted default-branch job from the typed plan; pull requests do not
gain issue-write authority.

A Node.js major update is still proposed only as a literal-pin Draft PR. Its
`ci/lib/common.sh` change is in the CI-security-quality pull-request path, so
Pyright runs with that candidate Node.js runtime before hosted CI, SonarQube
Cloud review, and any separately authorized integration decision.

## Tooling, status values, and sensitive data

`PYTHON` defaults to `.venv/bin/python` when present, otherwise `python3`.
`PYTHONDONTWRITEBYTECODE=1` is the repository default. `REFRESH`,
`SMOKE_CASES`, `CASE_SCOPE`, `FORCE_ALL_CASES`, `EXTRA_CASE_ROOTS`,
`RESULTS_DIR`, and the `VERIFIED_*` roots constrain existing runs; they do not
add capabilities or cases. Connector-family variables (`APXS_*`, `NGINX_*`,
`HAPROXY_*`, `ENVOY_*`, `TRAEFIK_*`, and `LIGHTTPD_*`) are target inputs and
compatibility aliases. Reviewed upstream version/URL/asset/digest tuples are
canonical literals in `ci/lib/common.sh`; attempts to replace those tuple
fields are rejected. Runtime paths and host-discovered executables remain
caller inputs where the target explicitly permits them.

`make lint` is static validation, not runtime proof. `make check-no-crs-catalog`
validates catalog structure. `make protocol-client` needs `PROTOCOL_URL`.
Exit `0` means only that the invoked command completed its checks; it does not
mean every catalog case is PASS. `1` is a general error, `2` an invalid
argument or contract error, and `77` an explicitly unavailable prerequisite.
Case statuses are `PASS`, `FAIL`, `BLOCKED`, `NOT EXECUTED`, `NOT APPLICABLE`,
and `UNSUPPORTED`; see the [glossary](glossary.md).

Never commit, log, or copy private keys, tokens, cookies, authorization
headers, passwords, API keys, or client secrets into canonical evidence. Use
`<secret-from-secure-store>` in a non-executable example instead of a value.

## Canonical Python CI pins

`CI_CANONICAL_PYTHON_VERSION`, `CI_CANONICAL_PYYAML_VERSION`, and
`CI_CANONICAL_PYYAML_SHA256` in `ci/lib/common.sh` are the sole manually
maintained values for the CI interpreter and its reviewed PyYAML wheel. The
wheel's supported artifact/platform identity is part of the same canonical
maintenance plan and may not drift independently. The committed
`.python-version` and `requirements-ci.lock` files are generated views. Run
`ci/tools/sync-canonical-python-pins.py --check` to validate them or `--write`
to update them atomically; the tool performs no network discovery.

`CI_OSV_LEGACY_BASE_SHA` / `CI_OSV_LEGACY_BASE_VERSION` and
`CI_OSV_PY314_BASE_SHA` / `CI_OSV_PY314_BASE_VERSION` bind exact historical OSV
bootstrap tuples. `CI_OSV_PY314_MAINTENANCE_BASE_SHA` additionally admits only
`68ca7b411db12ed96ee6208aa792b43e8043470c` with the same exact reviewed
`3.14.10` version. These are canonical source fields, not caller overrides;
`ci/tools/sync-canonical-workflow-pins.py` emits their fixed workflow env views.
Only the original CP313 tuple may synthesize an absent selector. Every CP314
exception requires its base `.python-version` blob; another SHA, newer patch,
or prerelease is rejected rather than selecting bootstrap code from the head.

`CI_OSV_PY314_TOOLING_BASE_SHA` additionally binds the immutable PR snapshot
base `ff7cae78e085e179950c4b871bbf1d5327c69069` to that same exact `3.14.10`
version. It preserves the published maintenance-base tuple; no existing
exception is replaced and a missing CP314 selector still fails closed.

## Additional documented inputs and placeholders

The values below appear in focused build, import, testing, or historical
compatibility guides. They are target inputs unless their named target says
otherwise. Active upstream tuple fields are read from the canonical
`ci/lib/common.sh` definitions and generated views; they are not independent
documentation defaults. An empty or unavailable value must result in a clear
prerequisite error rather than an assumed PASS. Build paths are absolute runtime
paths and should remain outside the Git worktree. Explicitly permitted source
inputs still require provenance review before use.

| Names | Area and format | Default / setter | Example and safety note |
|---|---|---|---|
| `ALLOW_EXTERNAL_CONNECTOR_REPOS` | source acquisition boolean | `0`; caller or CI | `1` opts in to external source fetches; review the repository first. |
| `BUILD_HTTPD_FROM_SOURCE`, `BUILD_NGINX_FROM_SOURCE`, `BUILD_PCRE2_FROM_SOURCE`, `XDG_STATE_HOME` | build boolean or state-home path | target default or host state home; caller | `1` enables the named source build; `XDG_STATE_HOME=<temporary-work-root>/state` selects a state-home outside Git. |
| `APACHE_BIN`, `APACHECTL_BIN`, `APXS_BIN`, `HTTPD_PREFIX`, `HTTPD_VERSION`, `APR_VERSION` | Apache executable/path input or canonical version field | canonical tuple in `ci/lib/common.sh`, or host discovery for executable paths | `/opt/httpd/bin/httpd`; do not treat a host installation as portable evidence. |
| `APR_UTIL_PINNED_VERSION`, `APR_UTIL_PINNED_SOURCE_URL`, `APR_UTIL_PINNED_SHA256`, `APR_UTIL_PINNED_SHA256_URL`, `APR_UTIL_VERSION`, `APR_UTIL_SOURCE_URL`, `APR_UTIL_SHA256`, `APR_UTIL_SHA256_URL` | reviewed APR-util provider, asset, and SHA-256 tuple | canonical tuple in `ci/lib/common.sh`; generated lock/manifest views are checked against it | Runtime values must exactly equal the canonical provider, version, asset, digest, and same-asset checksum URL. Empty, malformed, mismatched, mirror, host, path, or version values block before Apache provisioning, download, cache use, or extraction. The checksum URL is supplementary metadata, never a digest fallback. |
| `NGINX_BIN`, `NGINX_GITHUB_REPO`, `NGINX_RELEASE_TAG`, `NGINX_SOURCE_GIT_REF`, `NGINX_RELEASE_ASSET_NAME`, `NGINX_SOURCE_MODE`, `NGINX_SOURCE_REPO_URL`, `NGINX_SHA256` | NGINX executable, compatibility GitHub URL alias, fixed release tag/ref, release-asset name, source mode, or SHA-256 digest input | reviewed fixed source tuple; see [NGINX fixed-release provenance](#nginx-fixed-release-provenance) | NGINX accepts only the reviewed `github-release` provenance path. A floating `latest` tag or ref is rejected; it is not a supported compatibility mode. |
| `PCRE2_VERSION`, `PCRE_CONFIG` | dependency version or executable | central pin or host discovery | `PCRE_CONFIG=/usr/bin/pcre2-config`; a host path is only an example. |
| `PCRE2_VERSION`, `PCRE2_SOURCE_URL`, `PCRE2_SHA256`, `PCRE2_SHA256_URL`, `PCRE_CONFIG` | dependency version, HTTPS source URL, 64-hex SHA-256, version-tooling metadata, or executable | central pin or host discovery | `PCRE2_SHA256=<64-hex>` must be non-empty, syntactically valid, and exactly match the archive before extraction. Empty, whitespace-only, malformed, or mismatching values block before `tar`; `PCRE2_SHA256_URL` is not a fallback. The same pin is also installed into the shared libModSecurity prefix, so `MODSECURITY_LIB_DIR` contains `libpcre2-8.so.0`; libModSecurity is linked with `LD_RUN_PATH=$ORIGIN` and must carry exactly that `DT_RUNPATH`, so no host loads the distribution PCRE2 through it. NGINX is linked against that PCRE2 with the prefix `lib/` as run path, `mod_security3.so` gets the same run path, and `httpd` uses `$ORIGIN`-relative run paths for its APR and PCRE2, so they bind without a harness library path. |
| `MODSECURITY_APACHE_SOURCE_DIR`, `MODSECURITY_NGINX_SOURCE_DIR`, `MODSECURITY_SOURCE_DIR`, `MODSECURITY_V3_SOURCE_DIR`, `MODSECURITY_V3_DIR`, `MODSECURITY_V3_ROOT` | absolute source/build directory | below `SOURCE_ROOT` or `BUILD_ROOT` | `<temporary-work-root>/src/libmodsecurity`; V3 source must be a reviewed standalone checkout, never an untrusted checkout. |
| `MODSECURITY_GIT_REF`, `MODSECURITY_V3_GIT_REF`, `LIBMODSECURITY_VERSION`, `MODSECURITY_INCLUDE_DIR`, `MODSECURITY_LIB_DIR`, `MODSECURITY_INC`, `MODSECURITY_LIB`, `MODSECURITY_PKG_CONFIG` | release metadata, version, include/lib/pkg-config input | canonical pin or discovery | Empty legacy aliases normalize to the canonical v3 tuple; the full reviewed commit, not an alias, selects V3 source. |
| `MODSECURITY_TEST_VARIANT` | test variant enum | `no-crs` or target-selected | `with-crs` loads CRS before local rules; it does not change catalog semantics. |
| `MRTS_NATIVE_ROOT` | absolute MRTS source path | derived from `MRTS_ROOT` | `<temporary-work-root>/src/MRTS`; generated output remains under `MRTS_BUILD_ROOT`. |
| `FORCE_ALL_CASES`, `REFRESH`, `RESPONSE_BODY_PROBE_REPEAT` | test/report boolean or positive count | target default | `FORCE_ALL_CASES=1`; does not promote evidence automatically. |
| `RESULTS_DIR`, `LOG_DIR`, `RUN_DIR`, `STDOUT_LOG`, `STDERR_LOG`, `RAW_RESULT` | generated runtime/evidence paths | below `BUILD_ROOT` or the run directory | `<temporary-work-root>/build/results`; logs may contain sensitive diagnostics. |
| `CANONICAL_EVENTS`, `HOST_RC`, `HOST_VERSION`, `NAME`, `NO_CRS_BASELINE`, `RUN_ID` | evidence metadata value or `--source-log NAME=PATH` label | evidence tool or caller | `RUN_ID=six-connectors-core-20260712T164725Z`; do not place secrets in metadata. |
| `GITHUB_WORKSPACE`, `RUNNER_TEMP` | CI-provided absolute paths | GitHub Actions runner | set by the runner; never assume them on a local host. |
| `HOME`, `PWD`, `TMPDIR` | host shell paths | host shell | inherited from the shell; use an explicit Framework root for reproducibility. |
| `ON_DEMAND_TRIAGE_OUTPUT`, `ON_DEMAND_TRIAGE_JOBS` | triage output directory or positive child count | `TEST_STORAGE_ROOT/on-demand-triage` and `nproc`; caller | Output stays outside both checkouts and inside `TEST_STORAGE_ROOT`; the summary holds test IDs and first error lines only. |
| `TARGET` | Make target name | supplied by `make` or the caller | `TARGET=linux-glibc`; allowed values depend on the invoked upstream build. |
| `USER_TOKEN` | sensitive authentication value | no repository default | `<secret-from-secure-store>`; never commit, log, or pass it in a visible process argument. |

### Connector source-checkout interface

| Variable | Meaning and required value |
|---|---|
| `CONNECTOR_REVISION` | Exact Git HEAD of the explicitly selected product checkout; callers must not supply a different revision. |
| `TEST_ROOT` | Explicit Framework checkout used by the public Connector test entrypoint; must match the executing Framework package. |
| `CONNECTOR_TEST_OUTPUT_ROOT` | Existing trusted output directory outside both source checkouts; reject symlinked ancestry. |
| `CONNECTOR_TEST_PROFILE` | Explicit lowercase test-profile identity; the Rust workspace lane uses `rust-workspace`. It does not declare host capability. |
| `CONNECTOR_TEST_PRODUCT_CONTRACT` | Make argument selecting `legacy-c` (generic default) or `rust-product-v1`; inherited environment values are rejected. Parent Make passes Rust literally. |
| `CONNECTOR_TEST_EXPECTED_PRODUCT_CONTRACT` | Make argument stating the consumer's expected contract; defaults to `legacy-c` and must match the selected product. Set both arguments for Rust. |
| `CONNECTOR_TEST_DEVELOPMENT_FRAMEWORK_REVISION` | Optional Make argument for an explicitly reviewed Rust development combination: the exact selected forty-character lowercase hexadecimal Framework Git SHA. Empty means the recorded dependency; environment selection is rejected. |
| `CARGO_NEXTEST` | Rust workspace test tool, default `cargo-nextest` on PATH; an explicit executable path is allowed. The receipt adapter requires version `0.9.154`. This QA tool can be installed with a separate Rust toolchain of at least 1.91; the project MSRV remains 1.90. |
| `NEXTEST_EXPERIMENTAL_LIBTEST_JSON` | Set internally to `1` by the Rust runner for pinned `libtest-json-plus` format `0.1`. Test inventory and unique terminal events are reconciled; compatibility-suite counters are not added together. |
| `EXTERNAL_OUTPUT` | Caller-selected alias for that external output directory in documentation examples; no implicit default. |
| `FRAMEWORK_PYTHON` | Explicit compatible Python interpreter used for the selected Framework source checkout. |
| `ON_DEMAND_TESTS` | Set to `1` only for an explicitly selected specialist invocation; this does not authorize every archived case. |
| `PYTHONPATH` | Only the selected Framework root and its `connector_suite/` directory for Connector source-checkout tests; omit product and unrelated directories. |
| `PYTHONSAFEPATH` | Set to `1` and invoke Python with `-P` to exclude the implicit unsafe working/script directory from module search. |

### NGINX fixed-release provenance

NGINX source provisioning is a fixed, reviewed release path rather than a
rolling channel. When a caller leaves the tuple unset, the static reviewed
default is used. An explicitly supplied empty value is invalid and fails
closed; `NGINX_SOURCE_GIT_REF` may be derived only from the explicit reviewed
`NGINX_RELEASE_TAG`.

| Tuple field | Required reviewed value |
|---|---|
| `NGINX_SOURCE_MODE` | canonical `NGINX_SOURCE_MODE` in `ci/lib/common.sh` |
| `NGINX_SOURCE_REPO_URL` | canonical `NGINX_SOURCE_REPO_URL` in `ci/lib/common.sh` |
| `NGINX_RELEASE_TAG` | canonical `NGINX_RELEASE_TAG` in `ci/lib/common.sh` |
| `NGINX_SOURCE_GIT_REF` | derived from the canonical release tag |
| `NGINX_RELEASE_ASSET_NAME` | derived canonical asset field |
| `NGINX_SHA256` | canonical digest in `ci/lib/common.sh` |

`NGINX_GITHUB_REPO` is a compatibility alias only; it cannot select an origin
other than the canonical NGINX repository. The archive endpoint and asset name
are derived from the canonical release tuple; see `ci/lib/common.sh` and the
generated runtime manifest for the current view.

For NGINX, `latest` is prohibited as both `NGINX_RELEASE_TAG` and
`NGINX_SOURCE_GIT_REF`. Those values, a missing tag/ref/asset/digest, an
invalid digest, a noncanonical source repository or source mode, and a
tag/ref/asset mismatch are rejected before cache selection, a network request,
download, or extraction. The NGINX provenance check resolves only the
configured tag through `/releases/tags/<tag>`; it never uses the NGINX
`/releases/latest` endpoint. A newer NGINX release requires a separate atomic
review of the full tuple.

Cache reuse is bound to a non-symlinked manifest and a key over the full
`(source repository, source mode, release tag, source ref, release asset name,
expected SHA-256)` tuple. A cache entry with a missing, mismatched, or legacy
`latest` identity cannot be reused. The selected archive must match the
non-empty, 64-hex `NGINX_SHA256` value before it is staged or extracted, and
the staged copy is verified again. These source-provenance checks do not claim
a connector or production-runtime result.

## Measurement and explicit-input export examples

These caller-supplied example variables do not change runtime profile defaults.

| Variable | Meaning and allowed value |
|---|---|
| `PARENT_SHA`, `FRAMEWORK_SHA` | Actual selected clean Parent/Framework HEAD; exact lowercase 40-hex Git revision. |
| `MEASUREMENT_ROOT`, `INPUT_ROOT` | Fresh task-owned absolute external directories for measurement outputs and reviewed SBOM inputs/outputs. |
| `GOTOOLCHAIN` | `local` prevents an implicit Go toolchain download. |
| `GOWORK` | `off` disables incidental workspace-module selection. |
| `GOPROXY`, `GOSUMDB` | `off` selects cached offline Go module export; missing cache entries remain errors. |
| `PYTHONNOUSERSITE` | `1` excludes incidental user-site packages from selected Python measurements. |

| Placeholder | What to replace | Allowed values and example |
|---|---|---|
| `<connector>` | Connector catalog key | `apache`, `nginx`, `haproxy`, `envoy`, `traefik`, or `lighttpd`; for example `nginx`. |
| `<run-id>` | Filesystem-safe evidence-run token | no `/` or `..`; for example `six-connectors-core-20260712T164725Z`. |
| `<workspace>` | Portable checkout parent or CI workspace | an absolute workspace path, for example `/work/modsecurity`. |
| `<full-framework-revision>` | Explicitly reviewed Framework development commit | Exact selected Git SHA with forty lowercase hexadecimal characters; abbreviated revisions and ambient environment selection are rejected. |
| `<temporary-work-root>` | Portable alias for a generator's temporary work directory | an absolute, writable directory outside the Git worktree, for example a caller-provided `TMP_ROOT`; it is a presentation alias, not a literal path to copy into a command. |
| `<case>` and `<name>` | Catalog case identifier or metadata name | use an existing YAML `name`, for example `request-headers-basic`. |
| `<TAG>` | Existing upstream tag | use a reviewed upstream tag, for example `v1.27.0`. |
| `<local-paths>`, `<system-paths>`, `<local-build-root>`, and `<Location>` | Documentation placeholders for lists or a configuration section | replace with the local paths or section actually used; for example `<temporary-work-root>/build` or `<Location /protected>`. |
| `<secret-from-secure-store>` | Non-executable secret placeholder | retrieve it through the approved secret store; it must never become a committed literal. |
