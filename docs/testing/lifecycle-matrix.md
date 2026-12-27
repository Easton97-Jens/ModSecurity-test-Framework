# Lifecycle matrix P1 to P4

**Language:** English | [Deutsch](lifecycle-matrix.de.md)

The lifecycle matrix checks one connector host against every combination of
phase, action, Phase 4 mode, and downstream protocol. It also checks where the
connector writes its log. It is host runtime evidence for the readiness
criterion R1 of the Parent ADR-006; a pass does not promote a capability by
itself.

## What it sends

| Part | Values |
| --- | --- |
| Phase | 1 request headers, 2 request body, 3 response headers, 4 response body |
| Action | allow, deny (`403`), redirect (`302` with `Location`) |
| Phase 4 mode | `off`, `safe`, `strict` |
| Protocol | `h1` (HTTP/1.1), `h2c` (HTTP/2 without TLS), `h2` (HTTP/2 with TLS), `h3` (HTTP/3) |
| Phase 4 body | 1 KiB (held) and 128 KiB (larger than the 64 KiB hold) |
| Log target | `own` (own Phase 4 log), `general` (host error log), `both`, `none` |

Each mode runs every request over every selected protocol with the log target
`both`. The targets `own`, `general`, and `none` then run three requests in
mode `safe` over `h1` to show that the switch sends the log only where it is
configured.

## Expected results

| Request | Expected |
| --- | --- |
| allow | `200` and the complete body |
| deny or redirect in P1 to P3 | `403`, or `302` with the rule's `Location` |
| deny or redirect in P4, held body | the same as P1 to P3, in every mode |
| deny or redirect in P4, larger body | `safe`: `200`, complete body, rule logged; `strict` and `off`: the response is cut off |

Every rule match must also appear in the log of the configured target. The
runner records statuses, byte counts, and rule IDs only; it never stores a
body.

## Running it

The matrix needs a built host, its connector module, and a curl client. The
`h3` column needs a curl built with HTTP/3; pass it with `--h3-curl`.

```sh
make test-live-matrix-contract
make live-matrix LIVE_MATRIX_ARGS="--connector nginx --host-binary <host-binary> --module <module-file> --output <run-output-dir>"
```

Optional arguments select a subset: `--modes off,safe`, `--protocols h1,h2`,
and `--log-targets own,general`. The output directory must lie outside the
Framework checkout. It receives `results.jsonl` with one record per request
and `summary.json`.

| Exit status | Meaning |
| --- | --- |
| `0` | every request passed |
| `1` | a request failed, or a host did not start |
| `2` | invalid arguments |
| `77` | host binary, module, or HTTP/3 client missing |

## Hosts

| Host | Protocols | Notes |
| --- | --- | --- |
| NGINX | `h1`, `h2c`, `h2`, `h3` | The master opens the own Phase 4 log. |
| Apache | `h1`, `h2c`, `h2` | Pass `--modules-dir` with the host modules (`mod_http2`, `mod_ssl`, `mod_proxy`). The worker opens the own Phase 4 log, so its directory belongs to the worker user. No released HTTP/3. |

HAProxy and lighttpd follow; until then the runner refuses them as unknown
connectors. A protocol that a host does not support natively ends the run with
exit status `77`.
