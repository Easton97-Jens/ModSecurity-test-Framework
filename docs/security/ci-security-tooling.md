# Framework CI security tooling

**Language:** English | [Deutsch](ci-security-tooling.de.md)

This guide describes the Framework-owned CI security controls. It applies only
to this repository. It does not initialize, scan, execute, or alter the
read-only `tools/MRTS` checkout, and it does not establish connector-runtime
security claims.

## Security model

Ordinary pull-request workflows, including `ci-security-osv.yml`, use
`pull_request`. The OSV job receives only `contents: read`, checks out the
immutable pull-request base SHA with no persisted credential or submodules,
fetches only the numbered GitHub pull-request head reference, verifies the
reported head SHA, and reads only the two named dependency manifests as bounded
data. Its Python bootstrap is materialized once as a regular non-symlink file
below private `runner.temp` from the trusted base. A present base
`.python-version` must be a bounded blob and use the strict
stable-CPython-3.15 grammar. Four exact historical tuples remain supported:
`f73f8842f45318e2df8aff1d31855eeb7c20a22f` predates the file and alone
receives fixed compatibility value `3.13.14`;
`91145b7ba721bdec4e89af754cf40bf496fd2a08` and `68ca7b411db12ed96ee6208aa792b43e8043470c` and `ff7cae78e085e179950c4b871bbf1d5327c69069` must contain exactly `3.14.10`.
Other CP313/CP314 selectors or missing base files fail closed. The selected
interpreter therefore matches the
trusted base lock installed by the job. Its checked-out Framework source and
scanner helper are the base revision; it never reads a PR-head Python selector,
checks out, or executes PR-head content. All routine jobs receive only `contents: read`, use immutable Action SHAs
with reviewed version comments, and check out with `persist-credentials: false`
and `submodules: false`. They do not restore or save caches and do not upload
arbitrary artifacts.

Every ordinary CI-security pull-request checkout explicitly selects the
immutable PR head rather than GitHub's synthetic merge ref. Jobs that serve
both PR and non-PR events use `github.event.pull_request.head.sha ||
github.sha`; trusted default-branch jobs use `github.sha`. The Gitleaks
PR-range job uses the PR head directly and proves the checked-out SHA before
scanning. The OSV PR job instead runs only the trusted base revision and uses
the verified PR object solely for bounded dependency-manifest blob reads. Its
isolated `setup-python` version-file bootstrap is derived only from the
trusted base or the one SHA-bound CP313 compatibility case. The local
semantic evidence contract validates these mappings and the executable scanner
commands after discarding shell comments and excluding control-flow bodies,
unreachable post-`exit` commands, and uncalled helpers.

Every workflow has an explicit timeout and concurrency behavior. PR and normal
CI jobs cancel superseded runs for the same workflow/ref. The three scheduled
maintenance jobs deliberately do not cancel an active run: the common-version
job validates only an ephemeral runner-temporary candidate and has no delivery
path, the workflow/tool updater can create or continue only its matching Draft
maintenance PR, and the artifact-cleanup job deletes only artifacts under its
documented retention policy.

`security-events: write` is limited to the trusted, non-PR
`ci-security-codeql.yml` upload job. Its read-only PR companion
`ci-security-codeql-pr.yml` analyzes the exact PR head with `upload: never`
and `upload-database: false`; it never receives `security-events: write`.
OSV and Scorecard use checksum-verified release CLIs outside the checkout,
receive no GitHub token, and do not publish SARIF. Their PR jobs can therefore
analyze fork heads with only `contents: read`. OSV retains only validated,
fixed-path JSON comparison evidence; Scorecard PR jobs remain artifact-free.
No workflow uses `id-token: write`.

## Workflows and scope

| Workflow | Trigger and trust boundary | Control |
| --- | --- | --- |
| `ci-security-workflow-lint.yml` | PR, default-branch push, manual | Checksum-verified actionlint with ShellCheck, offline zizmor, immutable-pin/permission/checkout contracts, parsed semantic evidence validation, and safe/unsafe fixtures. |
| `ci-security-quality.yml` | PR and default-branch changes to the CI-security Python scope or to any Python file | Checksum-verified Ruff lint/format and Pyright using an exact Node.js runtime. The scope is the CI-security and Change Record checkers, downloader, and their tests. A repository-wide Ruff step rejects undefined names (`F821`, `F823`) in every Python file, and `ci/checks/analysis/check-unused-imports.py` rejects every unused import (`F401`) that `unused-imports.baseline.json` does not record. The baseline may only shrink, because modules are also read through their module objects. |
| `ci-security-secrets.yml` | PR, schedule, manual | Gitleaks checks out and proves the exact PR head, then scans the exact merge-base-to-head range with `--redact=100`; full history is scheduled/manual advisory until findings are triaged. |
| `ci-security-osv.yml` | Constrained non-privileged `pull_request`; scheduled and manual default branch | The PR job executes the trusted PR base SHA, fetches the numbered PR reference without checkout, verifies its exact head SHA, and compares bounded `requirements-dev.txt` and `requirements-ci.lock` blobs without remediation. `setup-python` receives only a private regular non-symlink version file materialized from a bounded trusted-base blob. Strict CPython 3.15 is required except for exact pre-selector base `f73f8842f45318e2df8aff1d31855eeb7c20a22f`, which alone selects `3.13.14`, and exact transition bases `91145b7ba721bdec4e89af754cf40bf496fd2a08` and `68ca7b411db12ed96ee6208aa792b43e8043470c` and `ff7cae78e085e179950c4b871bbf1d5327c69069`, which require `3.14.10`. Every other CP313/CP314 selector or missing base file fails closed, and no PR-head Python selector, source, or workflow content is read or executed. It fails only for newly introduced OSV vulnerability groups. Every revision must provide `requirements-dev.txt`; the PR head must provide `requirements-ci.lock`, while a pre-introduction base revision receives a bounded empty optional input. Base, head, and comparison JSON are retained for one day only after regular-file, size, and JSON validation. The named inputs never traverse `tools/MRTS`; scheduled/manual default-branch scans are advisory. |
| `sonarqube.yml` | Default-branch push, manual and same-repository PR | Inline SDK/NGINX/native compilation preparation, immutable official scanner, fixed Framework project and terminal Quality Gate. The token exists only at the scan step; no local scan prerequisite or standalone private wrapper remains. |
| `check-python-version.yml` | Scheduled/manual trusted `master` revision | A three-stage CPython-maintenance workflow resolves a candidate, validates it, and only then may publish a Draft review PR. The two read-only stages use the checked-out trusted revision and no token; candidate validation materializes only the fixed `${{ runner.temp }}/framework-python-3.15-candidate` path. The publisher is gated by `github.ref == 'refs/heads/master'` and a validated candidate, re-resolves it independently, limits changes to the canonical `ci/lib/common.sh` assignment, generated `.python-version`, source-digest inventory and derived specialist archive, and uses the fixed review branch `automation/update-framework-python-315`. |
| `ci-security-codeql-pr.yml` | PR | CodeQL analyzes the exact PR head with only `contents: read`, the pinned Action's `linked` tool bundle, `upload: never`, and `upload-database: false`. It analyzes GitHub Actions, Python, and C/C++ and ignores `tools/MRTS/**`; it never receives a Code Scanning write permission. |
| `ci-security-codeql.yml` | Default-branch push, schedule, manual | Trusted CodeQL analyzes the exact `github.sha` with the same bounded language scope and linked tool bundle. Its one job-scoped `security-events: write` permission is used only to upload Code Scanning SARIF after non-PR execution. No Go or JavaScript/TypeScript scope is claimed, and C/C++ uses `build-mode: none` so the scan does not provision connector or MRTS dependencies. |
| `ci-security-scorecard.yml` | PR; default-branch push, schedule, manual on the default branch | A checksum-verified OpenSSF Scorecard binary assesses the exact local PR checkout without a GitHub token. The PR result is JSON-validated but artifact-free. Trusted default-branch jobs use the exact `github.sha`, retain one validated bounded JSON file for one day, and remain advisory because no score threshold is imposed; scanner and JSON-validation failures are not advisory. No SARIF is uploaded. |
| `ci-security-dependency-review.yml` | Dependency-changing PRs | Dependency Review checks high-severity vulnerabilities and runtime/development scopes without automatic remediation or PR comments. |
| `check-common-versions.yml` | Scheduled/manual trusted default revision | The sole canonical maintenance orchestrator retains one caller-bound plan. Before either fresh runner invokes the native workflow-tool helper, candidate and publisher install the existing hash-locked CI requirements and complete `pip check`; they then snapshot the native workflow-tool input surface before applying the plan and derive the exact lock-based tool candidate. Both verify release provenance, changed tool asset checksums, and an isolated proposed tree; the publisher binds its revalidation to the candidate job's SHA-256, accepts only one exact allowlist-scoped Draft PR branch, and verifies an existing branch's native subset against base-derived bytes. |
| `update-submodules.yml` | Scheduled/manual trusted default revision | A read-only resolver resolves only the full SHA at `Easton97-Jens/MRTS` `refs/heads/main`. A separate read-only validator explicitly initializes only the declared `tools/MRTS` submodule, checks the detached candidate, and runs `make quick-check`. The default-branch publisher revalidates the SHA, accepts an existing Draft branch only when it changes `tools/MRTS` alone, uses a normal non-force push, and creates a matching Draft PR only. |

The existing `lint.yml`, `test-common.yml`, Action-version check, canonical
common/workflow-tool maintenance, and artifact-cleanup workflows use the same
immutable Action, permission, checkout, timeout, and concurrency contract.
This scope hardens `test-common.yml` workflow execution only; its independently
governed common-case catalog assertion and materialization semantics are not a
CI-security product fix.

## Provenance and dependency controls

`ci/tooling/security-tools.lock.yml` is the authoritative record for every
remote Action and downloaded CLI in this CI scope. It records the name,
version, immutable release commit, upstream release, licence, purpose,
platform, update procedure, and—where a binary/package is downloaded—the
exact release asset and SHA-256.

The CI-security contract also resolves every parsed non-local workflow `uses`
reference recursively and binds it to that lock's action name and exact
`immutable_commit`, regardless of YAML key spelling. Source-level immutable-pin
and release-comment checks remain defense in depth. Regression fixtures prove
that quoted keys and flow mappings carrying a different full SHA are rejected.

### Go analysis tool pins

Go analysis tools have no release asset, so they are pinned only in
`ci/lib/common.sh` as the groups `CI_GO_TOOL_STATICCHECK_*` and
`CI_GO_TOOL_GOVULNCHECK_*`, each with the fields `MODULE`, `PACKAGE`, `VERSION`
and `MODULE_SUM`: `staticcheck` (`honnef.co/go/tools` `v0.8.2`) and
`govulncheck` (`golang.org/x/vuln` `v1.10.0`), each with its `h1:` module sum. A consumer
builds the exact package version with its own pinned Go toolchain and verifies
the module sum before and the binary's build information after the build.
`load_canonical_go_tools()` in `ci/tools/common_canonical_pins.py` parses these
assignments without sourcing the file and rejects incomplete groups, version
ranges, foreign package paths and shell expressions;
`check-common-versions.py --validate-canonical` enforces the same group shape
and ownership as for the other canonical CI pins.

Every Action record also fixes its `release_resolution`. Most Actions use the
official `latest-release` endpoint. `github/codeql-action` instead uses the
reviewed `same-major-release` mode because its `releases/latest` response may
describe a CodeQL bundle rather than the Action. The resolver reads one bounded
official release page, accepts only published non-prerelease numeric Action
tags in the locked `v4` major, then resolves that exact tag through the Git API
to its immutable commit. It never treats a bundle or a new Action major as an
Action update.

This distinction is required by the observed master failure in run
`31975000540`: `github/codeql-action/releases/latest` returned a CodeQL bundle
tag (`codeql-bundle-v2.26.3`), so the generic stable-Action parser could not
produce a valid Action tag and the canonical resolver failed closed. The
minimal correction keeps the existing same-major automatic update path, but
gets CodeQL's `latest_upstream` comparison from the bounded official release
page and selects only numeric, published, non-prerelease Action tags across
majors. An automatically selected same-major tag is still resolved through the
Git API and must match its immutable commit. A newer major is review metadata
only; it is never silently applied by maintenance.

`ci/tools/fetch-security-tool.py` accepts only named lock records, direct
HTTPS GitHub release assets, and an absolute, non-symlink strict child of the
current-user-owned `RUNNER_TEMP` directory. A completed redirect is allowed
only to `github.com`, `objects.githubusercontent.com`, or
`release-assets.githubusercontent.com`. It verifies the SHA-256 before
publishing a raw executable or extracting an archive, rejects unsafe archive
paths, links, and devices, extracts only the locked executable or package tree,
and publishes the result atomically. It never installs a package into the
Framework checkout.

`ci/tools/update-workflow-tools.py` remains the native updater helper for that
lock scope; it no longer has a separate GitHub Actions publisher. Its
lock-based candidate can change only release/version, immutable commit, and—
in a tool record—the expected asset tuple and SHA-256. The canonical workflow
captures the helper's fixed validation inputs before plan application, derives
the candidate from that snapshot and the generated lock afterwards, and fails
closed on a stale lock, unexpected field, URL, asset naming rule, or digest.
Both read-only candidate validation and publisher revalidation checksum-check
changed tool assets and apply only in a bounded runner-temporary proposed tree.
After deriving the native candidate, that proposed tree is regenerated from
the trusted `common.sh` source before its bytes are compared with the canonical
plan result. This makes a shared Action/tool/runtime update fail closed unless
every generated view has the same canonical output.
The publisher binds the second derivation to the candidate job's SHA-256,
checks the exact Draft PR identity and branch allowlist, and, before reusing an
existing branch, checks the native subset's base identity and generated bytes.
It creates or updates only the fixed Draft PR. It does not execute a downloaded
asset, use
`pull_request_target`, force-push, or merge.

The helper's optional GitHub API bearer credential is restricted to fixed HTTPS
`api.github.com` repository paths when an explicitly reviewed caller supplies
it. The consolidated candidate and publisher validation steps receive no
`GITHUB_TOKEN`; release, download, and other-host requests never receive a
credential. Redirects are rejected before a credential can cross authorities,
and tokens are never emitted in plans, summaries, or diagnostics. This does
not change the workflow permissions or the repository-limited publisher
App-token boundary.

The canonical common-maintenance job verifies that the generated JSON and
Markdown plans exist even when the resolver returns a fatal result. Only the
Markdown plan is appended to the hosted `GITHUB_STEP_SUMMARY`; the JSON plan
remains runner-local and is not durably retained. The job then returns the
original non-zero resolver code, so the failure remains diagnosable without
weakening the fail-closed resolver, inventory, digest, or publisher gates.

The shared maintenance plan always resolves and classifies the mandatory
global scopes for Go-FTW, Albedo, canonical Python/PyYAML/Node pins, and the
canonical CI pins. A `--component` filter narrows only additional runtime and
source components. Review-plan reconciliation validates those global scopes
from the normalized `component_results` associated with the concrete checked
component IDs; aggregate result scopes such as `github-actions` and
`ci-security-tools` are not themselves component IDs. This preserves global
coverage for scheduled, manually dispatched, full, and component-filtered
runs while rejecting a plan whose normalized results omit a mandatory scope.
The validator also rejects duplicate normalized component IDs and mismatched
fixed global scope/component pairs. It permits the reviewed dynamic families
for Action components (`github-action-*`) and security-tool components
(`ci-tool-*`), while retaining the fixed mappings for Go-FTW, Albedo, Python,
PyYAML, Node, and the named aggregate CI helper components.

The producer/reconciler contract retains the optional `component_results`
fields `current`, `latest_compatible`, `latest_upstream`, and `source` even
when a component has no value for them; the canonical producer represents
those unavailable values as empty strings. Validate-only normalization accepts
these bounded empty optional values and applies the HTTPS check to `source`
only when it is non-empty. This keeps the shared plan schema compatible with
all mandatory global components without turning an unavailable advisory value
into a resolver failure.

Before any review issue is read or written, the reconciler validates the raw
runner-local plan, including its canonical SHA-256. It then passes the accepted
normalized representation directly to the reconciliation core; it does not
revalidate normalized defaults as if they were the signed raw plan, rewrite the
artifact, or recompute `plan_sha256`. Direct callers retain the same raw-plan
validation boundary before normalization. Consequently, an implicit active
review state cannot change the signed plan representation or weaken the
trusted-branch, App-token, scope, or digest gates.

`update-submodules.yml` is intentionally separate from the lock/tool updater:
it updates only the Framework-owned `tools/MRTS` gitlink, never MRTS content.
It accepts only a full SHA from the named MRTS `main` branch, explicitly
initializes only that direct submodule in the runner-local checkout, and
publishes only a verified gitlink-only Draft PR. Its publisher uses no App
private key, force push,
default-branch push, merge, or PR-triggered execution.

`requirements-ci.lock` is a generated view of the canonical CI Python and
PyYAML fields in `ci/lib/common.sh` (`CI_CANONICAL_PYTHON_VERSION`,
`CI_CANONICAL_PYYAML_VERSION`, and `CI_CANONICAL_PYYAML_SHA256`). The generated
lock carries the exact reviewed artifact and official PyPI SHA-256; it is checked
network-free by `ci/tools/sync-canonical-python-pins.py --check`.
Workflows select the exact reviewed patch with `check-latest: false` and invoke
`bash ci/tools/install-hash-locked-ci-dependencies.sh` without arguments. The
shell delegates to the reviewed standard-library installer
`ci/tools/install_hash_locked_ci_dependencies.py`. Binary wheel pins retain the
hash-locked binary installation path. The CPython 3.15 source route verifies
the official PyYAML source archive and the four exact setuptools, wheel,
Cython, and packaging wheels in `ci/pyyaml-build-tools.lock.json` before use.
Build tools run in a disposable virtual environment with a scrubbed environment;
the build and installation steps use no index or dependency resolution. The
backend builds a pure Python wheel without LibYAML, and the locally produced
wheel's SHA-256 is locked before runtime installation. Only PyYAML enters the
runtime environment; build tools remain in the disposable environment. Both
environments receive `pip check`. The target must be a virtual environment or
the GitHub Actions setup-python prefix verified against `pythonLocation` and
the selected executable. Temporary build files and generated wheel/hash locks
remain under external `RUNNER_TEMP` or `TMPDIR` and are removed on exit.
Routine Dependabot `github-actions` version-update PRs are disabled with
`open-pull-requests-limit: 0`. `check-common-versions.yml` is the sole routine
publisher for canonical Action/tool releases: it creates or updates one fixed
Draft PR containing `common.sh`, the lock, generated workflow views, and the
paired documentation. The zero limit does not suppress Dependabot security
updates; they remain a distinct security alert/review path and are not bundled
with routine version updates. Dependabot continues to monitor `pip`; every
proposed update remains subject to the lock/provenance review and immutable-pin
contract, and no workflow auto-fixes a dependency.

Source builds require an explicit `RUNNER_TEMP` directory outside the checkout.
The directory must belong to the current user, have no group/world write bits,
and use a physical path with trusted ancestors; root-owned sticky shared
ancestors are allowed. Generic `TMPDIR`, `TMP` and `TEMP` values do not select
the build root. For a local venv invocation, set `RUNNER_TEMP` to the task-owned
external directory explicitly. The disposable build child remains private; its
backend receives only that child as `TMPDIR`.

## CPython baseline and maintenance contract

`.python-version` is the single canonical Framework interpreter selector. It
must be a regular, non-symlink UTF-8 file containing exactly one
newline-terminated stable `3.15.<numeric patch>` value. It does not permit a
floating selector, wildcard, prerelease, alternative implementation, or a
second line. Every active `actions/setup-python` use selects it through
`python-version-file: .python-version` and sets `check-latest: false`, except
for the two separately verified data files below:

- The `candidate-validate` job in `check-python-version.yml` alone may use
  `${{ runner.temp }}/framework-python-3.15-candidate`. The updater writes that
  fixed private-runner path only after independently accepting the expected
  candidate under the same strict grammar; it is a regular non-symlink file
  and no caller controls its path.
- The `pull-request-head` OSV job alone may use
  `${{ runner.temp }}/framework-osv-trusted-base-python-version`. It
  materializes that fixed private path from the trusted base `.python-version`
  after size and stable-3.15 validation. The exact historical base
  `f73f8842f45318e2df8aff1d31855eeb7c20a22f` alone may synthesize `3.13.14`
  when its file is absent. The exact base
  `91145b7ba721bdec4e89af754cf40bf496fd2a08` and `68ca7b411db12ed96ee6208aa792b43e8043470c` and `ff7cae78e085e179950c4b871bbf1d5327c69069` must contain `3.14.10`.
  Only these exact SHA/version pairs use the inline binary bootstrap. Current
  trusted bases invoke their checked-out central installer; they never fetch
  bootstrap code from the PR head or fall back because a helper is missing.
  This preserves the trusted base interpreter/lock pair.


`ci/tools/update-python-version.py` is the only native Python-baseline
updater. It obtains metadata only from the documented public Python.org JSON
endpoint, rejects redirects and unrecognized metadata, accepts only published
stable CPython 3.15 patch releases, and writes no repository file other than
the canonical pin in `ci/lib/common.sh`; `.python-version` is regenerated from
that source. It neither consumes a GitHub token nor scrapes HTML. The
scheduled/manual `check-python-version.yml` workflow separates read-only
resolution from candidate validation. Its publisher independently re-resolves
and validates the candidate, is restricted by
`github.ref == 'refs/heads/master'`, and can create or update only a Draft PR on
`automation/update-framework-python-315` with exactly `ci/lib/common.sh`, generated `.python-version`,
`connector_suite/config/testing/active-cases.json` and
`connector_suite/reports/testing/test-selection-archive.generated.json` as change paths. It never auto-merges or uses a floating version selector.

`ci/tools/sync-maintenance-test-views.py --root . --write` runs the existing
inventory-binding generator first and then the specialist-archive generator;
`--check` verifies both without writes. The canonical common updater runs this
last, includes only these two additional data outputs in its closed publisher
paths, and restores them with its existing transaction rollback on failure.
The Python publisher checks four exact paths and its single canonical assignment.
Before checking out an existing Draft head, its trusted helper reads bounded
regular Git blobs, preserves modes and compares both metadata files byte for
byte against the trusted base plus the new common-source digest. Every selection
and unrelated field stays unchanged; the archive may change only its inventory
digest. Git and inherited cross-repository context are cleared. A standalone
`--write` failure can leave partial generated metadata; it must fail the job
before publication, while common maintenance restores its full snapshot.

The static-tool baselines follow the same contract: `pyproject.toml` declares
Ruff `target-version = "py315"`, and `pyrightconfig.json` declares
`"pythonVersion": "3.15"`. These are analysis baselines, not a claim that a
local or hosted validation run for `CI_CANONICAL_PYTHON_VERSION` has completed.

OSV's current scope is deliberately explicit. Its `.lock` suffix is not a
Python-requirements filename that OSV Scanner accepts directly, so the workflow
materializes the exact Git blob as `requirements-ci.txt` inside private runner
temporary storage before scanning it. This is an input-compatibility adapter,
not a dependency rewrite, source-tree modification, or automatic fix.
The custom JSON build-tool lock is not automatically recognized by OSV Scanner.
The current two-manifest scan therefore does not establish vulnerability-scan
coverage for the four source-build dependencies. Their exact source/hash review
and installer tests are separate evidence, not an OSV pass for those packages.
`pyproject.toml` currently contains CI-tool configuration rather than project
dependencies, and the Framework has no constraints or Go-module contract. A
future manifest type requires an explicit lock, scanner-scope, and contract
update rather than silent recursive discovery.

To update a record, verify the upstream release-tag-to-commit identity, licence,
asset filename/member, and SHA-256. Update the lock, matching workflow version
comments, the contract tests, and this guide in one reviewed change. The native
updater applies the same tuple rules and still leaves a Draft PR for review; do
not replace a SHA pin with a mutable tag.

## Evidence, retention, and SonarQube Cloud

The security workflows intentionally publish no arbitrary scanner artifacts.
Gitleaks redacts findings. Only trusted, non-PR CodeQL execution uses the
GitHub code-scanning SARIF channel; the PR companion deliberately performs no
SARIF or database upload. OSV validates that its exact-base, exact-head, and
comparison files are regular bounded JSON objects before retaining that
comparison evidence for one day; OSV input reports must additionally satisfy
the expected result/package/group schema. Scorecard validates its PR result
without an artifact and retains its bounded current-revision JSON evidence for
one day. Neither scanner uploads SARIF. GitHub retention and access controls
therefore apply separately to CodeQL platform records, bounded OSV and
Scorecard artifacts, and workflow logs.

The artifact exception is deliberately narrow: OSV uploads only the three
fixed PR JSON paths, and OSV/Scorecard default-branch jobs upload only one
fixed current-revision JSON path. Each file is a non-symlink regular UTF-8 JSON
object capped at 1 MiB. Names use the GitHub run ID, there are no glob uploads
or downstream artifact consumers, and no additional GitHub write permission is
granted. Scorecard is governance evidence, not a cosmetic target: local,
no-token results do not prove branch protection, reviews, Security Policy,
SAST, fuzzing, maintained status, or repository-token permissions. Results
drive review and technically justified remediation; they never authorize an
automatic policy or dependency change.

[The Sonar workflow](../../.github/workflows/sonarqube.yml) is the maintained
Sonar executable integration. SDK preparation, NGINX header configuration and
native compilation capture are inline in its YAML; runtime-generated scripts
remain in private external runner directories. The standalone private Node
action, diagnostic contract and Sonar-only CLI/configuration files are retired.
This deliberately changes the former custom wrapper's trust model. Ordinary
credential hygiene, immutable official Action pins and the Quality Gate remain;
a local Sonar scan is not a prerequisite for repository reads or development.
Useful generic path, provenance, null-guard and runner regressions continue under
neutral names, and shared runtime callers use the generic source-path policy.

The official `SonarSource/sonarqube-scan-action` `v8.5.1` is pinned to
`70bad232163b09d998ea0707ee80c0ec80798c16`, using scanner `8.5.0.16571` with signature
verification enabled. It targets `Easton97-Jens_ModSecurity-test-Framework` in
organization `easton97-jens` at `https://sonarcloud.io`. The job has a 60-minute
bound and a 600-second terminal Quality Gate wait.
Default-branch pushes, manual runs and same-repository pull requests analyze
the exact checked-out SHA. Fork PRs cannot enter the token-bearing job.
`SONAR_TOKEN` exists only on the immutable official scanner step; checkout
credentials are not persisted and the GitHub token has only `contents: read`.
Native analysis prerequisite installation verifies Ubuntu `26.04` / `resolute`
and a readable regular Ubuntu archive keyring before writing a fixed root-owned
Deb822 source file. It enables only the official HTTPS Ubuntu archive
(`resolute`, `resolute-updates`, `resolute-backports`) and security archive
(`resolute-security`) with the existing signing key and standard components.
APT index errors remain fatal through `APT::Update::Error-Mode=any`; all existing
native packages remain required. This repairs runners with missing Ubuntu index
sources without bypassing repository signatures or changing the Quality Gate.
Local profile/mutation and syntax checks do not establish a successful hosted
package installation, native analysis, or Quality Gate.

Generic CI contracts bind the official scan Action to its canonical source and
matching generated lock, preserve the same-repository token boundary, and keep
tokens out of job-wide environments and shell steps. Focused offline regressions
extract and exercise the workflow-owned Python bodies, source snapshots and
unsafe-path refusals. They do not execute the hosted SDK/native build or scanner.
The workflow waits for server-side processing and the terminal Quality Gate;
missing credentials, scanner errors and failed gates remain failures.
Automatic analysis must be disabled for this project before CLI analysis can
replace the existing GitHub App analysis. Token-name presence alone does not
prove project permission or a successful scan.

`sonar-project.properties` keeps the complete maintained root in scope,
including Python tools, runners and normalizers, shell/provisioning scripts,
GitHub Actions, native sources and generic YAML/JSON configuration and fixtures.
Only independent `tools/MRTS/**`, generated `reports/**` and Git metadata
`.git/**` are excluded. The Git-metadata exclusion applies to both MAIN and
TEST classification; maintained dotfiles and workflow configuration remain in scope.
The Python analysis baseline is `sonar.python.version=3.15`.
Python `test_*.py`/`*_test.py` and Go `*_test.go` files are TEST; implementation
helpers and CFamily files remain MAIN. Coverage is explicitly outside the user
contract (`sonar.coverage.exclusions=**`); security, reliability and duplication
analysis are retained, without rule suppression or Quality Gate changes.

The inline native compiler recorder executes real C/C++ compilation using the
existing native recipes, then requires exact equality between the tracked
Framework native translation units and the compilation database. A new unit
fails until its actual capture is implemented. No Framework smoke executable or
native WAF transaction is run. The workflow materializes the explicit external
Product input `CONNECTOR_REVISION=1985ee990150e25d638ac3bb05c1249c47d3f0d8` for
referenced headers and native recipe inputs; that input is independently bound
and is not a current Parent Rust runtime qualification.

The database, objects, SDK-layout links, source digests, compiler logs and
scanner cache/work files stay outside both source checkouts in private run
paths. Preseeded or symlinked outputs are rejected. The recorder preserves a
physical `__file__` and `--record-compile` self-invocation, records successful
compiler commands, and rechecks workflow/recorder, source and host-header
snapshots before publishing the database. Existing generic native recipe and
provisioning modules remain shared source; no maintained standalone Sonar
preparation entrypoint is required.

Inline SDK preparation invokes the existing Framework provisioner and native
builder. They verify the canonical ModSecurity origin, approved exact commit
and submodule identities. Fresh private run/source roots are admitted before
provisioning. NGINX headers come from the approved configured source and its
actual include list; installed `include/lib` and native `headers/src/.libs` SDK
layouts remain distinct. Compilation Database mode preserves the CFamily
security-analysis input. Language/rule availability, server processing,
findings, hotspots and the current-head Quality Gate require live evidence.
The workflow-only refactor has not locally run the native preparation or Cloud
analysis; compile-only and source checks do not qualify connector security or
runtime behavior.

The hosted analysis of PR #138 at `5ef4dc3c` built the approved SDK on Ubuntu
26.04, compiled the one maintained C unit and completed CLI upload and server
processing (analysis `eb2599ca-c449-4e33-8cb3-e643eb0b593d`). CFamily executed
eight taint rules with no resulting issues, and Python enabled 32 taint rules.
The scan indexed 764 files before the Git-metadata correction, using C, Python,
shell, YAML and JSON profiles. This revision contained no analyzed C++ or Go
unit; enabled language support does not establish a language-specific scan.

Four Python security reports in the compiler recorder were individually reviewed
against the shipped local CLI caller and resolved as false positives. The fixed
private evidence destination, same-privilege operator compiler selection,
list-based subprocess arguments and JSON content do not establish an HTTP or
privilege boundary. This source-specific disposition changes neither rules nor
the Quality Gate. Fresh readback then reported an A security rating and a passing
gate for that analysis; the original hosted job retains its earlier failed-gate
conclusion. Every follow-up head requires fresh hosted and server evidence.
The shell analyzer warning at `ci/lib/common.sh` line 2617 was not reproduced by
`bash -n` or `sh -n`; the necessary arithmetic expression is retained. A passing
gate does not establish complete security or absence of vulnerabilities.

## Local validation

Use a Framework virtual environment and a task-owned cache/output location;
do not create a virtual environment or caches in `tools/MRTS`. Focused commands
include:

```sh
make test-ci-security-contract
make check-documentation
make lint
```

The dedicated semantic workflow-evidence check is also available as:

```sh
python3 ci/checks/security/check-ci-security-evidence-contract.py
```

The CI workflow additionally exercises the pinned actionlint, zizmor, Ruff,
and Pyright tools. If an auxiliary runtime is absent locally, record that
limitation rather than substituting a global or user-site installation.
