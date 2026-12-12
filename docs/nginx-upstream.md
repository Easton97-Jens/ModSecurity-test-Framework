# Upstream NGINX integration

**Language:** English | [Deutsch](nginx-upstream.de.md)

The `nginx-upstream` profile connects the Framework to the standalone
[`owasp-modsecurity/ModSecurity-nginx`](https://github.com/owasp-modsecurity/ModSecurity-nginx)
repository. It uses the NGINX build supplied by the caller. The existing
connector context, Parent source layout and Parent active-test inventory keep
their existing contracts.

## Scope and completeness

The profile inventories the complete canonical Framework catalog and its YAML
sources. Every catalog entry receives a classification and a reason. Inventory
coverage and executed runtime coverage are separate measurements.

| Selection | Meaning |
| --- | --- |
| `--suite all` | Default. Runs the executable applicable cases and requires every applicable required entry to have an executable test and a successful result. Required entries without an executor remain incomplete. |
| `--suite http` | Explicitly limits execution to the portable HTTP scope. A successful result qualifies this scope only. The report still shows the remaining inventory. |
| `--case` | Explicit selection of a canonical case ID, repeatable. This is a selected-case run, not full-corpus evidence. |

Cases for another connector are not applicable. Cases requiring a fork-only
directive, native instrumentation or a host-specific observation retain that
reason. An inventory entry without executable material is not a successful
runtime test. CRS-dependent cases require the appropriate additional
integration; the No-CRS profile does not silently count them as passed.

Framework self-tests validate the test infrastructure. They are separate from
this NGINX runtime command and from the native tests already maintained by the
upstream connector. This profile does not run every Python, C, Go, other-host
or MRTS test in the Framework against NGINX.

**Current limitation:** the complete catalog contains applicable native and
contract-only entries for which this upstream adapter has no executor. With
the current corpus, an unfiltered `all` run remains incomplete and cannot be
green. The portable HTTP adapter is an executable integration scope; it does
not establish full-corpus parity.

## Inputs and prerequisites

Use a pinned Framework **source checkout**. The lightweight public-contract
wheel does not contain this host runner, its YAML corpus or its source-checkout
support modules.

The caller supplies Python 3.11 or newer, the reviewed PyYAML dependency in
that interpreter, and an already built NGINX with libModSecurity and the
selected connector. Use the existing version and artifact hash in
[`requirements-ci.lock`](../requirements-ci.lock) and the
[reviewed dependency-installation procedure](security/ci-security-tooling.md).
The action does not install dependencies or resolve a newer parser release.

HTTP execution requires PyYAML because YAML block-scalar trailing newlines are
part of the request and response fixtures. The minimal standard-library reader
is sufficient for inventory metadata, but changes fixture bytes in some body
cases. Without PyYAML, HTTP cases are reported as `blocked` with
`pyyaml_required_for_http_execution`; inventory remains available without it.

The maintained CI interpreter is recorded in
[`.python-version`](../.python-version). Its canonical source-dependency
installer has its own narrower interpreter contract. The entry point's
Python minimum does not qualify another interpreter/dependency combination as
the complete Framework CI environment. Supply a reviewed environment rather
than an unpinned installation. Start with a Linux build for this integration.

| Argument | Required value |
| --- | --- |
| `--connector-root` | Absolute standalone connector Git checkout. |
| `--connector-revision` | Exact checked-out connector commit. Use the actual checkout HEAD, including when a CI checkout is a merge commit. |
| `--nginx-binary` | Absolute path to the NGINX binary built using that checkout. |
| `--module-mode builtin` | Connector compiled into NGINX with `--add-module`. No `load_module` directive is rendered. |
| `--module-mode dynamic --module-path` | Matching dynamic connector module and NGINX binary; the module is loaded explicitly. |
| `--output-root` | Existing private writable parent outside both source checkouts. Each run creates a private child directory. |
| `--timeout` | Optional per-operation timeout in seconds, greater than zero and at most 60; default 10. |

The caller is responsible for connecting the binary to the selected source
build. Recording the checkout revision and binary identity does not by itself
prove how an arbitrary supplied binary was compiled. Both the native tests and
the Framework tests should receive the same build artifact and libraries.
The report records `framework_worktree_clean` and `yaml_parser_version` along
with source and build identities. Binary and module hashes are compared before
and after execution; changed build artifacts invalidate the run.

## Local use

From the Framework checkout, inspect selection first:

```sh
framework_root="$(pwd -P)"
PYTHONPATH="$framework_root" python3 -P -m modsecurity_test_framework.upstream_nginx inventory
```

The following paths illustrate two separate checkouts and external results.
Replace the example paths with the actual local build and checkouts:

```sh
connector_root="/work/ModSecurity-nginx"
nginx_binary="/work/nginx/objs/nginx"
output_root="/work/test-results/nginx-framework"
mkdir -p -m 700 "$output_root"
connector_revision="$(git -C "$connector_root" rev-parse HEAD)"
PYTHONPATH="$framework_root" python3 -P -m modsecurity_test_framework.upstream_nginx run \
  --connector-root "$connector_root" \
  --connector-revision "$connector_revision" \
  --nginx-binary "$nginx_binary" \
  --module-mode builtin \
  --output-root "$output_root" \
  --suite all
```

Use `--suite http` only when intentionally selecting that narrower scope.
An admitted run writes `inventory.json`, `summary.json`, `summary.md` and
per-case artifacts. Its final JSON on standard output includes
`report_directory`, the absolute path to the fresh run directory. Preserve
reports from unsuccessful runs as well. Invocation or admission errors can
occur before summary files exist; these are reported on standard error with
exit code `2`.

| Exit code | Meaning |
| --- | --- |
| `0` | Inventory completed, or the explicitly selected runtime scope succeeded. |
| `1` | An executed test failed. |
| `2` | Invocation, checkout or inventory validation failed. |
| `3` | Required execution is blocked, not executable or incomplete. |

## Add to the existing upstream CI

Keep the upstream Python, Perl and HTTP checks. Add the Framework as a separate
step after the same NGINX build. The
[composite action](../.github/actions/nginx-upstream/action.yml) only invokes
the profile; checkout, Python setup, build and artifact upload remain with the
caller. The action does not need the other Connector repository or its
submodule layout.

Select Python 3.11 or newer with the reviewed PyYAML dependency in the consumer
job before these steps. The example assumes that `python3` resolves to that
prepared interpreter. If the job uses an explicitly provisioned environment,
set the action's `python` input to its interpreter path. The default
interpreter and packages of a runner image are not a compatibility guarantee.

The example assumes the existing NGINX build step has `id: nginx_build`, the
connector checkout is at `ModSecurity-nginx`, and the binary is at
`nginx/objs/nginx`. Configure the repository variable
`MODSECURITY_TEST_FRAMEWORK_SHA` with the reviewed full 40-character Framework
commit containing this integration. The variable is a required deployment
input; it must not contain a moving branch or tag.

Add these steps to a Linux job. The explicit conditions allow both test suites
to report when an earlier native test fails after a successful build:

```yaml
- name: Validate Framework pin
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' }}
  id: framework_pin
  shell: bash
  env:
    FRAMEWORK_REVISION: ${{ vars.MODSECURITY_TEST_FRAMEWORK_SHA }}
  run: |
    set -euo pipefail
    [[ "$FRAMEWORK_REVISION" =~ ^[0-9a-f]{40}$ ]]

- name: Get pinned ModSecurity test framework
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' && steps.framework_pin.outcome == 'success' }}
  id: framework_checkout
  uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    repository: Easton97-Jens/ModSecurity-test-Framework
    ref: ${{ vars.MODSECURITY_TEST_FRAMEWORK_SHA }}
    path: modsecurity-test-framework
    persist-credentials: false
    fetch-depth: 1

- name: Prepare Framework invocation
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' && steps.framework_checkout.outcome == 'success' }}
  id: framework_input
  shell: bash
  env:
    FRAMEWORK_REVISION: ${{ vars.MODSECURITY_TEST_FRAMEWORK_SHA }}
  run: |
    set -euo pipefail
    [[ "$(git -C modsecurity-test-framework rev-parse HEAD)" == "$FRAMEWORK_REVISION" ]]
    umask 077
    mkdir -p "$RUNNER_TEMP/nginx-framework-results"
    connector_revision="$(git -C ModSecurity-nginx rev-parse HEAD)"
    printf 'connector-revision=%s\n' "$connector_revision" >> "$GITHUB_OUTPUT"

- name: Run Framework upstream profile
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' && steps.framework_input.outcome == 'success' }}
  uses: ./modsecurity-test-framework/.github/actions/nginx-upstream
  with:
    connector-root: ${{ github.workspace }}/ModSecurity-nginx
    connector-revision: ${{ steps.framework_input.outputs.connector-revision }}
    nginx-binary: ${{ github.workspace }}/nginx/objs/nginx
    module-mode: builtin
    output-root: ${{ runner.temp }}/nginx-framework-results
    suite: all

- name: Preserve Framework results
  if: ${{ !cancelled() }}
  uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  with:
    name: nginx-framework-${{ strategy.job-index }}
    path: ${{ runner.temp }}/nginx-framework-results/**
    if-no-files-found: warn
```

An incomplete `all` run is intentionally a failing check. Selecting `http`
is an explicit scope decision, not a way to claim that the rest passed. Keep
the selected scope visible in required-check names and retained reports.

## Maintenance and validation

Run the focused upstream-profile tests and existing public-contract tests
before updating the pinned Framework revision, using the configured Framework
Python environment:

```sh
make test-upstream-nginx
make test-contract-api
```

The Framework `lint` target also invokes `test-upstream-nginx`. These are
Framework self-tests; they do not start a supplied production NGINX build.
Check the inventory after case changes: unknown or missing source associations
must be reviewed instead of silently reducing the selected corpus. Keep
native connector tests as their own CI results.

The profile's tests, inventory and documentation checks establish the
integration contract. A real NGINX runtime result requires an executed run
against the selected build. Protocol, lifecycle and connector capability
claims remain bounded by the observations that the run actually records.
