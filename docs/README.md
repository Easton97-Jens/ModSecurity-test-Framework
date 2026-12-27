# Framework documentation

**Language:** English | [Deutsch](README.de.md)

## Guides

| Task | Read |
| --- | --- |
| Run connector tests | [Test suite](connector-test-suite.md) and [connector integration](connector-integration.md) |
| Define or select test cases | [Catalog and cases](catalog-and-cases.md) and [framework contract API](framework-contract-api.md) |
| Interpret results | [Testing and evidence](testing-and-evidence.md) |
| Admit the native C/C++ Product without retired Parent sources | [Closed native source profile](testing/native-cpp-source-profile.md) |
| Check P1 to P4 in every mode, protocol, and log target | [Lifecycle matrix](testing/lifecycle-matrix.md) |
| Understand ownership and data flow | [Architecture](architecture.md) |
| Develop or review changes | [Development](development.md) and [change traceability](change-traceability.md) |
| Maintain CI trust and security | [CI security tooling](security/ci-security-tooling.md) and [GitHub Actions workflow security](github-actions-workflow-security.md) |
| Look up an input or term | [Variables and placeholders](reference/variables.md) and [glossary](reference/glossary.md) |

## Generated outputs

Find [coverage and runtime reports](testing/test-coverage-overview.md) and the
root [coverage summary](../TEST-COVERAGE-SUMMARY.md). Update them through their
report generator.

## Documentation checks

```sh
make check-documentation
make check-test-matrix
```

Maintain both language versions and update links when moving a topic. Use the
Framework's [Change Record](change-traceability.md) for non-trivial changes.
