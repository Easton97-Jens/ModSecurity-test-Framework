# Native self-tests reject an incomplete library directory

**Language:** English | [Deutsch](CR-20261222-native-library-selection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261222-native-library-selection |
| Date (UTC) | 2026-12-22 |
| Base revision | 534acc1e607c948067ba9bbdbeae6393bc1ac015 |

## Motivation and problem statement

When `--modsecurity-lib` or `MODSECURITY_LIB_DIR` named an existing directory
without libModSecurity, the linker fell back to the system library. The native
self-test then passed, although it had tested another version than the selected one.

## Affected components and security boundaries

The change affects only the library selection of the native test runner. It makes
the check stricter. No product code, permission, or trust boundary changes.

## Acceptance criteria

- An empty or incomplete library directory stops the run with `NATIVE_TEST_REJECTED`.
- A complete directory produces the same linker command as before.
- Targets that do not link libModSecurity are unaffected.

## Alternatives considered

Inspecting the finished binary with `ldd` would also find the wrong library, but
only after the build, and it depends on the loader environment.

## Implementation decision

`_modsecurity_library_root` requires `libmodsecurity.so` together with
`libmodsecurity.so.3`, or `libmodsecurity.a`. The second shared name matters because
the loader looks it up at run time and would otherwise fall back in the same way.
A run without an explicit directory still uses the system library.

## Changed files and tests

- `connector_native_tests/run.py` and both language versions of its README
- `tests/contract_api/test_native_library_selection.py`: empty, incomplete, dangling,
  shared, and static cases, and a target without the library
- Generated: `active-cases.json` digest and `test-selection-archive.generated.json`

## Commands and results

| Command | Exit | Result |
| --- | --- | --- |
| `unittest discover -s tests/contract_api` | 0 | 35 tests passed |
| New test file without the correction | 1 | The rejection cases fail |
| Two native targets with an empty library directory | 2 | Rejected with the new message |
| Seven native self-tests with libModSecurity 3.0.19 | 0 | All passed |
| `sync-maintenance-test-views.py --check` | 0 | Inventory and archive agree |

## Security impact

No vulnerability is corrected. The change prevents a test result from being
credited to the wrong library version.

## Documentation and runtime evidence

The native test README describes the requirement in both languages. No host runtime
was started, and no runtime evidence is claimed.

## Checks not run

The host campaign behind `ON_DEMAND_TESTS=1` was not run, because it needs a separate
authorization. The local Sonar secrets scan did not reach its host; the diff was
reviewed for credentials by hand.

## Limitations and residual risk

`LD_LIBRARY_PATH` can still direct the loader to another library, because it takes
precedence over the embedded run path.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
