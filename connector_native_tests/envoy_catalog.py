"""Run explicitly selected, unchanged Framework YAML cases through native Rust Envoy."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path

from connector_native_tests import catalog_cases, envoy_native
from connector_native_tests.native_common import NativeLaneError, _private_file
from modsecurity_test_framework.runners import runner_core as core


class CatalogUpstream(envoy_native.Upstream):
    def respond(self, head=False):
        self.connection.settimeout(3)
        identity = self.headers.get("x-request-id", "")
        state = self.server.fixture
        try:
            body = envoy_native._request_body(self)
            with state["lock"]:
                selected = state["catalogue"][identity]
                state["completed"].append({
                    "transaction_id": identity, "request_bytes": len(body),
                    "request_sha256": hashlib.sha256(body).hexdigest(),
                    "method": self.command, "path": self.path,
                    "internal_context_header_present": envoy_native.internal_headers_present(self.headers),
                    "internal_lease_header_present":
                        self.headers.get("x-msconnector-composite-lease") is not None})
            if self.command != selected.document["request"].get("method", "GET") or \
                    self.path != selected.document["request"].get("path", "/") or \
                    body != core.request_body_bytes(selected.document):
                raise NativeLaneError("origin request differs from the original catalogue input")
            payload = core.response_body(selected.document).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Last-Modified", "Thu, 01 Jan 1970 00:00:00 GMT")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if not head:
                self.wfile.write(payload)
                self.wfile.flush()
        except (OSError, ValueError, KeyError) as error:
            with state["lock"]:
                state["errors"].append({"transaction_id": identity,
                                        "reason": type(error).__name__})
            self.close_connection = True


def request(port, context, identity, selected, *, composite, context_probe=False):
    document = selected.document
    body = core.request_body_bytes(document)
    headers = list(core.request_header_entries(document))
    names = {name.lower() for name, _ in headers}
    if "host" not in names:
        headers.append(("Host", "example.test"))
    headers.append(("x-request-id", identity))
    if composite:
        headers.append(("x-msconnector-composite-lease", "fixture-client-metadata"))
    if context_probe:
        headers.extend((name, "fixture-client-context") for name in envoy_native.HTTP_CONTEXT)
    method = document["request"].get("method", "GET")
    if "content-length" not in names and (body or method == "POST"):
        headers.append(("Content-Length", str(len(body))))
    client = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=3)
    try:
        client.putrequest(method, document["request"].get("path", "/"),
                          skip_host=True, skip_accept_encoding=True)
        for name, value in headers:
            client.putheader(name, str(value))
        client.endheaders(body if body else None)
        response = client.getresponse()
        length = response.length
        truncated = False
        try:
            payload = response.read(catalog_cases.MAX_ENTITY + 1)
        except http.client.IncompleteRead as error:
            payload, truncated = error.partial, True
        truncated |= length is not None and len(payload) < length
        if len(payload) > catalog_cases.MAX_ENTITY:
            raise NativeLaneError("catalogue client response exceeds its bound")
        return {"status": response.status, "body": payload, "truncated": truncated,
                "transport": "http_status",
                "internal_context_header_present":
                    envoy_native.internal_headers_present(response.headers, response=True),
                "internal_lease_header_present":
                    response.getheader("x-msconnector-composite-lease") is not None}
    finally:
        client.close()


class Lane(envoy_native.Lane):
    upstream_handler = CatalogUpstream

    def __init__(self, args):
        if os.environ.get("ON_DEMAND_TESTS") != "1":
            raise NativeLaneError("catalogue execution requires explicit on-demand admission")
        # Validate all inputs before creating a lane, build or host process.
        from modsecurity_test_framework.connector_context import ConnectorContext
        selected = catalog_cases.load_cases(args.case, ConnectorContext.from_environment().tests)
        super().__init__(args)
        self.selected = selected
        self.fixture["catalogue"] = {}
        self.receipt["selection_mode"] = "existing_framework_yaml"
        self.receipt["catalogue"] = [case.binding() for case in selected]
        self.receipt["input_materialization"] = {
            "original_rules_requests_expectations": True,
            "added_correlation_header": "x-request-id",
            "reserved_header_probe": self.adapter == "ext_authz",
            "private_context_header_probe": self.authz_transport == "http",
            "default_origin": "runner_core.response_body; HTTP200 text/plain; Last-Modified epoch",
            "wire_streaming_qualified": False}
        for case in selected:
            self.input(case.path)
        # These existing assertion/materializer modules are outside native_common's
        # executable-source subset and must be bound explicitly as runtime inputs.
        for directory in ("tests/runners", "tests/normalizers"):
            for path in sorted((self.context.tests / directory).glob("*.py")):
                self.input(path)
        if any(case.document.get("no_crs_baseline") for case in selected):
            self.input(self.context.tests / "tests/rules/no-crs-baseline.conf")
            self.input(self.context.tests / "tests/cases/no-crs-baseline/catalog.json")

    def bindings(self):
        super().bindings()
        for case in getattr(self, "selected", ()):
            case.verify_unchanged()

    def execute(self):
        self.prepare_runtime()
        self.receipt["profile_configuration"]["catalogue_case_count"] = len(self.selected)
        for index, selected in enumerate(self.selected, 1):
            self.run_catalogue_case(index, selected)
        return 0

    def run_catalogue_case(self, index, selected):
        selected.verify_unchanged()
        name = f"catalogue-{index}"
        root = self.directory / name
        root.mkdir(mode=0o700)
        audit_dir = root / "audit"
        audit_dir.mkdir(mode=0o700)
        audit = root / "audit.log"
        rules, configuration = root / "rules.conf", root / "runtime.conf"
        preamble = self.context.tests / "tests/rules/no-crs-baseline.conf" \
            if selected.document.get("no_crs_baseline") else None
        core.write_rules_file(selected.document, rules, output_root=self.directory,
                              audit_log_file=audit, audit_log_dir=audit_dir,
                              rules_preamble_file=preamble)
        events = root / "events.jsonl"
        _private_file(configuration,
                      f"enabled=on\nrules_file={rules}\ntransaction_id_header=x-request-id\n"
                      f"request_body_mode=buffered\nresponse_body_mode=streaming\n"
                      f"phase4_mode=off\nevent_path={events}\n")
        self.input(rules)
        self.input(configuration)
        observed, port = self.start_scenario(name, "off", "buffered", root, configuration)
        self.counter += 1
        identity = f"envoy-{observed['service_pid']}-{self.counter}"
        with self.fixture["lock"]:
            self.fixture["catalogue"][identity] = selected
        native_case = selected.native_case(identity)
        observed["cases"].append(native_case)
        observed["catalogue_case_id"] = selected.case_id
        response = request(port, self.client_tls, identity, selected,
                           composite=self.adapter == "ext_authz", context_probe=self.authz_transport == "http")
        body_file = root / "response.body"
        descriptor = os.open(body_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(response["body"])
        public = {key: value for key, value in response.items() if key != "body"}
        public.update(body_length=len(response["body"]),
                      body_sha256=hashlib.sha256(response["body"]).hexdigest())
        check = {"name": selected.case_id, "status": "FAIL", "transaction_id": identity,
                 "catalogue": selected.binding(), "observed": public, "errors": []}
        self.receipt["checks"].append(check)
        self.finish_scenario(name, "off", observed)
        from . import envoy_workers
        rows = envoy_workers.read_rows(observed)
        errors = catalog_cases.assert_observation(selected, response, body_file=body_file,
                                                   audit_file=audit, rows=rows)
        observed["upstream_evidence"] = envoy_native.verify_composite_upstream(
            self.fixture["completed"], observed["cases"], private_http=self.authz_transport == "http")
        if self.adapter == "ext_authz" and public["internal_lease_header_present"]:
            errors.append("internal lease leaked into actual client response")
        if self.authz_transport == "http" and public["internal_context_header_present"]:
            errors.append("private authorization context leaked into actual client response")
        check["errors"] = errors
        if errors:
            raise NativeLaneError("unchanged catalogue case failed: " + selected.case_id)
        check["status"] = "PASS"

    def verify_final(self):
        super().verify_final()
        for selected, check, scenario in zip(self.selected, self.receipt["checks"], self.scenarios,
                                              strict=True):
            selected.verify_unchanged()
            if check["name"] != selected.case_id or check["catalogue"] != selected.binding():
                raise NativeLaneError("catalogue result lost its original identity/expectations")
            if envoy_native.verify_composite_upstream(
                    self.fixture["completed"], scenario["cases"],
                    private_http=self.authz_transport == "http") != scenario["upstream_evidence"]:
                raise NativeLaneError("catalogue origin evidence changed after child exit")
            response = dict(check["observed"])
            root = Path(scenario["event_path"]).parent
            from . import envoy_workers
            rows = envoy_workers.read_rows(scenario)
            errors = catalog_cases.assert_observation(selected, response,
                                                       body_file=root / "response.body",
                                                       audit_file=root / "audit.log", rows=rows)
            if errors or check["errors"] or check["status"] != "PASS":
                raise NativeLaneError("catalogue assertions changed after child exit")
        if self.fixture["errors"]:
            raise NativeLaneError("catalogue origin reported an error")


def main(argv=None):
    parser = envoy_native.argument_parser()
    parser.description = __doc__
    parser.add_argument("--case", type=Path, action="append", required=True,
                        help="existing Framework YAML case; repeat explicitly (on-demand only)")
    args = parser.parse_args(argv)
    try:
        envoy_native.service_selection(args.adapter, args.service_entry)
        envoy_native.validate_transport(args.adapter, args.authz_transport)
        from . import envoy_workers
        envoy_workers.selection(args.engine_workers, adapter=args.adapter,
                                entry=args.service_entry, transport=args.authz_transport)
    except NativeLaneError as error:
        parser.error(str(error))
    if os.environ.get("ON_DEMAND_TESTS") != "1":
        parser.error("catalogue execution requires explicit ON_DEMAND_TESTS=1")
    from modsecurity_test_framework.connector_context import ConnectorContext
    try:
        catalog_cases.load_cases(args.case, ConnectorContext.from_environment().tests)
    except NativeLaneError as error:
        parser.error(str(error))
    except (OSError, ValueError):
        parser.error("invalid selected Framework catalogue case")
    return envoy_native.run_lane(args, lane_factory=Lane)


if __name__ == "__main__":
    raise SystemExit(main())
