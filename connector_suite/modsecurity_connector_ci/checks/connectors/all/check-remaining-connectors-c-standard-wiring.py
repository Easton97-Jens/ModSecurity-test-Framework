from modsecurity_test_framework.connector_context import test_root

framework_root = test_root()
mk = (framework_root / "connector_suite/connector.mk").read_text(encoding="utf-8")
script = (
    framework_root
    / "connector_suite/modsecurity_connector_ci/checks/connectors/all/check-remaining-connectors-c-standards.sh"
).read_text(encoding="utf-8")
need = [
    "check-remaining-connectors-c17",
    "check-remaining-connectors-c23",
    "check-remaining-connectors-future-c",
    "check-remaining-connectors-c17-lint",
]
missing = [name for name in need if name not in mk]
if missing:
    raise SystemExit("missing Makefile targets: " + ", ".join(missing))
if "lighttpd_modsecurity_mapper.h" not in script:
    raise SystemExit("missing native lighttpd header smoke")
if "connectors/lighttpd/metadata.c" not in script:
    raise SystemExit("missing native lighttpd metadata compile source")
if "connectors/lighttpd/src/*.c" not in script:
    raise SystemExit("native lighttpd src/*.c discovery is missing")
if "connectors/envoy/" in script or "connectors/traefik/" in script:
    raise SystemExit("retired connector C sources must not be required")
if 'profiles="c17 c23 c2y"' not in script:
    raise SystemExit("aggregate C standards path must run c17, c23, and c2y when profile is unset")
if "SKIPPED/BLOCKED: remaining connectors C standard profile" not in script:
    raise SystemExit("aggregate path must skip optional unsupported profiles")
if "|| true" in script:
    raise SystemExit("compiler invocation must not be masked with || true")
if 'command -v "$cc"' not in script or "missing C compiler" not in script or "exit 77" not in script:
    raise SystemExit("missing C compiler must return blocked exit 77")
if "rc=$?" not in script or 'return "$rc"' not in script:
    raise SystemExit("compiler return code must be captured and preserved")
if "FAIL: remaining connectors C standard check failed" not in script:
    raise SystemExit("source/header compile failures must be reported as failures")
compile_body = script.split("compile_one() {", 1)[1].split("\n  }", 1)[0]
if "return 77" in compile_body or "exit 77" in compile_body:
    raise SystemExit("compile_one must not convert compile failures to 77")
if "*)" not in script or "unknown remaining connector C standard profile" not in script:
    raise SystemExit("profile case must have an explicit default error")
print("remaining connector C standard wiring: ok")
