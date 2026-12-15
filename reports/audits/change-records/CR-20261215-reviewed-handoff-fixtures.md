# Change Record: CR-20261215-reviewed-handoff-fixtures

**Language:** English | [Deutsch](CR-20261215-reviewed-handoff-fixtures.de.md)

## Identity

Framework base: `adafdf0c`. User-local date: 2026-12-15.

## Motivation and acceptance

The reviewed release tuple in Framework #299 changed, but the migrated compiler-guide and candidate-verifier tests still expected libModSecurity 3.0.17 and NGINX 1.31.8. Test the paired Parent projection of libModSecurity 3.0.18 and NGINX 1.31.11. Keep synthetic Git-object fixtures and deliberately stale inputs distinct from the current pins.

## Changes and checks

Update the two owned test modules, regenerate source bindings and the specialist selection archive. Both generator checks passed. The two suites passed 62 tests against the locally prepared matching Parent projection. No native host, published Parent CI or protected broker change was tested or made.

## Delivery dependency

The Connector needs a separate reviewed, atomic NGINX handoff using the merged Framework revision. This PR changes no Connector ref, checks, runner permissions, runtime source or dependency selection.
