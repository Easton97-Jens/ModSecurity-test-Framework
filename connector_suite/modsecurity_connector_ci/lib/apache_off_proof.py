"""Reopen original Apache off-mode client and host evidence before promotion."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

# The upstream sends more than the 64 KiB response hold before it pauses, so the
# client sees the prefix of a committed response.
PREFIX = b"first-byte-prefix" + b"x" * 70000
BODY = PREFIX + b"no-crs-phase4-exec-sentinel"
DENY_BODY = PREFIX + b"no-crs-response-body-marker"
# tests.runners.runner_core.READY_BODY, written by the native materializer.
READY_BODY = b"ready\n"
TRANSACTION_ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}"
REQUEST_WINDOW_FILENAME = "request-window.json"
CASE_IDS = {"apache_phase4_off_sentinel", "apache_phase4_off_deny"}
RAW_PROOF_FIELDS = frozenset({
    "schema_version", "case_id", "run_id", "uri", "mode", "authority_root",
    "files", "hashes", "expected_followup_sha256",
})
PROJECTION_FIELDS = frozenset({"projection_version", "projection_producer", "original_hashes"})
CLIENT_OBSERVATION_FIELDS = frozenset({"client_observation", "native_request_witness"})
ARTIFACT_NAMES = frozenset({
    "prefix_snapshot", "paused", "paused_receipt", "release", "body", "status",
    "client_exit", "followup_body", "followup_status", "followup_headers", "audit", "phase4",
    "response_headers", "client_error",
})


def verify_ingress(proof: dict, *, audit_path: Path, case_id: str, run_id: str,
                   authority: Path, source_revision: str | None = None) -> None:
    """Require the source row's original audit before producing projections."""
    if proof.get("files", {}).get("audit") != str(audit_path):
        raise ValueError("Apache off proof substituted the source audit")
    verify(proof, case_id=case_id, run_id=run_id, authority=authority, source_revision=source_revision)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sentinel_witness(proof: dict, *, authority: Path, source_revision: str | None = None) -> dict:
    """Bind the native absence claim to the actual request interval and audit ID."""
    from tests.runners.case_cli import _request_artifact, _request_window_data

    audit_path = Path(proof["files"]["audit"])
    audit = _request_artifact(audit_path, authority, 16 * 1024 * 1024).decode("utf-8", "replace")
    request = re.compile(r"(?m)^GET " + re.escape(proof["uri"]) + r" HTTP/1\.[01]\r?$")
    blocks = [block for block in re.split(r"(?m)^---[^\n]*---A--\s*$", audit)
              if request.search(block)]
    if len(blocks) != 1 or '[id "1100399"]' not in blocks[0]:
        raise ValueError("Apache off sentinel requires one audited target request")
    transactions = set(re.findall(r'\[unique_id "([^"\r\n]{1,256})"\]', blocks[0]))
    if len(transactions) != 1:
        raise ValueError("Apache off sentinel audit transaction is ambiguous")
    transaction = transactions.pop()
    if not re.fullmatch(TRANSACTION_ID_PATTERN, transaction):
        raise ValueError("Apache off sentinel audit transaction is invalid")
    window_path = audit_path.parent / REQUEST_WINDOW_FILENAME
    window, window_raw = _sentinel_window(proof, window_path, authority, source_revision)
    log = Path(window["event_log"])
    if proof["files"].get("phase4", str(log)) != str(log):
        raise ValueError("Apache off sentinel substituted the request event log")
    # Apache creates this file lazily; an absent log is valid only for the
    # independently anchored, empty native request interval.
    raw = _request_artifact(log, authority, 16 * 1024 * 1024) if log.exists() else b""
    _request_window_data(raw, log, window)
    bindings = []
    # The log belongs to this case. Reject target decisions outside the
    # bracket too, including late records appended after the client completed.
    for line in raw.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict):
            raise ValueError("Apache off sentinel native event must be an object")
        tx, uri = event.get("transaction_id"), event.get("uri")
        if (not isinstance(tx, str) or not re.fullmatch(TRANSACTION_ID_PATTERN, tx)
                or not isinstance(uri, str) or len(uri) > 8192):
            raise ValueError("Apache off sentinel native event identity is invalid")
        bindings.append({"uri_sha256": digest(uri.encode()), "transaction_sha256": digest(tx.encode())})
    witness = {"evidence_type": "apache_off_sentinel_negative_v1", "uri": proof["uri"],
               "transaction_id": transaction, "source_sha256": digest(raw),
               "request_window": str(window_path), "request_window_sha256": digest(window_raw),
               "event_bindings": bindings}
    _verify_sentinel_witness(proof, witness, authority, source_revision)
    return witness


def _sentinel_window(proof: dict, path: Path, authority: Path,
                     source_revision: str | None = None) -> tuple[dict, bytes]:
    from tests.runners.case_cli import _request_artifact, _validate_request_window

    raw = _request_artifact(path, authority, 16384)
    window = json.loads(raw)
    if not isinstance(window, dict):
        raise ValueError("Apache off sentinel request window must be an object")
    source = window.get("source_revision", "")
    if not isinstance(source, str) or not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("Apache off sentinel request source revision is invalid")
    if source_revision is not None and source != source_revision:
        raise ValueError("Apache off sentinel window belongs to another source revision")
    case = (Path(__file__).resolve().parents[3] /
            "tests/cases/no-crs-baseline/connector-specific/apache" / (proof["case_id"] + ".yaml"))
    _validate_request_window(window, path, authority,
                            {"case_id": proof["case_id"], "run_id": proof["run_id"], "source_revision": source},
                            case, completed=True)
    log = Path(window["event_log"])
    if proof["case_id"].endswith("_sentinel") and log != path.parent / "phase4.log":
        raise ValueError("Apache off sentinel request log escaped its authority")
    if (log.parent != path.parent or any(p.is_symlink() for p in (log, *log.parents))
            or not log.resolve().is_relative_to(authority.resolve())):
        raise ValueError("Apache off sentinel request log escaped its authority")
    return window, raw


def _verify_sentinel_witness(proof: dict, witness: dict, authority: Path,
                             source_revision: str | None = None) -> None:
    fields = {"evidence_type", "uri", "transaction_id", "source_sha256", "request_window",
              "request_window_sha256", "event_bindings"}
    if (not isinstance(witness, dict) or set(witness) != fields
            or witness.get("evidence_type") != "apache_off_sentinel_negative_v1"
            or witness.get("uri") != proof["uri"]
            or not isinstance(witness.get("transaction_id"), str)
            or not re.fullmatch(TRANSACTION_ID_PATTERN, witness["transaction_id"])):
        raise ValueError("Apache off sentinel negative witness identity differs")
    _, window_raw = _sentinel_window(proof, Path(witness["request_window"]), authority, source_revision)
    if digest(window_raw) != witness["request_window_sha256"]:
        raise ValueError("Apache off sentinel request window changed")
    if not isinstance(witness["source_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", witness["source_sha256"]):
        raise ValueError("Apache off sentinel native source digest is invalid")
    bindings = witness["event_bindings"]
    if not isinstance(bindings, list):
        raise ValueError("Apache off sentinel native bindings are invalid")
    for binding in bindings:
        if (not isinstance(binding, dict) or set(binding) != {"uri_sha256", "transaction_sha256"}
                or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in binding.values())):
            raise ValueError("Apache off sentinel native binding is invalid")
        if (binding["uri_sha256"] == digest(proof["uri"].encode())
                or binding["transaction_sha256"] == digest(witness["transaction_id"].encode())):
            raise ValueError("Apache off sentinel has a native target intervention")


def _verify_identity(proof: dict, case_id: str, run_id: str,
                     allow_collector_projection: bool) -> None:
    if not isinstance(proof, dict) or set(proof) - RAW_PROOF_FIELDS - PROJECTION_FIELDS - CLIENT_OBSERVATION_FIELDS:
        raise ValueError("Apache off proof contains unapproved fields")
    if not RAW_PROOF_FIELDS <= proof.keys():
        raise ValueError("Apache off proof fields missing")
    _verify_projection(proof, allow_collector_projection)
    if (proof.get("schema_version") != 1 or proof.get("case_id") != case_id
            or proof.get("run_id") != run_id or proof.get("mode") != "off"
            or case_id not in CASE_IDS):
        raise ValueError("Apache off proof identity mismatch")
    expected_uri = "/apache-phase4/off-" + ("sentinel" if case_id.endswith("_sentinel") else "deny")
    if proof.get("uri") != expected_uri:
        raise ValueError("Apache off target URI mismatch")


def _verify_projection(proof: dict, allow_collector_projection: bool) -> None:
    projection_fields = PROJECTION_FIELDS
    if not allow_collector_projection and projection_fields.intersection(proof):
        raise ValueError("raw Apache off ingress cannot supply collector projections")
    if "projection_version" in proof and (
            proof["projection_version"] != 1
            or proof.get("projection_producer") != "apache_off_collector_v1"):
        raise ValueError("Apache off projection lacks collector provenance")
    if projection_fields.intersection(proof) and (
            not projection_fields <= proof.keys()
            or not isinstance(proof["original_hashes"], dict)
            or set(proof["original_hashes"]) - {"audit", "phase4"}):
        raise ValueError("Apache off projection contains unapproved fields")


def _authority_root(proof: dict, authority: Path | None,
                    allow_collector_projection: bool) -> Path:
    if authority is None:
        if not allow_collector_projection or proof.get("projection_version") != 1:
            raise ValueError("raw Apache off proof requires explicit source authority")
        root = Path(str(proof.get("authority_root", "")))
    else:
        root = authority
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("Apache off proof authority missing")
    if any(path.is_symlink() for path in (root, *root.parents)):
        raise ValueError("Apache off proof authority has a symlink ancestor")
    root = root.resolve()
    return root


def _artifact_path(value: str, root: Path) -> Path:
    path = Path(value)
    if not path.is_absolute() or not path.is_relative_to(root) or not path.resolve().is_relative_to(root):
        raise ValueError("Apache off artifact escaped authority")
    for ancestor in (path, *path.parents):
        if ancestor.is_symlink():
            raise ValueError("Apache off artifact symlink")
        if ancestor == root:
            break
    return path


def _read_artifacts(proof: dict, case_id: str, root: Path) -> tuple[dict, dict]:
    required = {"prefix_snapshot", "paused", "paused_receipt", "release", "body",
                "status", "client_exit", "followup_body", "followup_status", "audit"}
    if case_id.endswith("_deny"):
        required.add("phase4")
    files, hashes = proof.get("files", {}), proof.get("hashes", {})
    if (not isinstance(files, dict) or not isinstance(hashes, dict)
            or set(files) != set(hashes) or set(files) - ARTIFACT_NAMES):
        raise ValueError("Apache off artifact maps contain unapproved or unequal fields")
    if not required <= files.keys():
        raise ValueError("Apache off proof files missing")
    paths, data = {}, {}
    for name, value in files.items():
        path = _artifact_path(value, root)
        raw = path.read_bytes()
        if digest(raw) != hashes.get(name):
            raise ValueError("Apache off artifact digest mismatch")
        paths[name], data[name] = path, raw
    return paths, data


def _verify_pause(proof: dict, paths: dict, data: dict) -> None:
    paused = json.loads(data["paused"])
    receipt = json.loads(data["paused_receipt"])
    if (paused.get("upstream_paused") is not True or paused.get("upstream_eos_sent") is not False
            or paused.get("body_payload_persisted") is not False):
        raise ValueError("Apache off snapshot was not paused before EOS")
    if (data["prefix_snapshot"] != PREFIX
            or receipt.get("prefix_sha256") != digest(PREFIX)
            or receipt.get("paused_sha256") != digest(data["paused"])
            or any(receipt.get(k) != proof.get(k) for k in ("case_id", "run_id", "uri", "mode"))
            or paths["paused_receipt"].stat().st_mtime_ns >= paths["release"].stat().st_mtime_ns
            or paths["prefix_snapshot"].stat().st_mtime_ns >= paths["release"].stat().st_mtime_ns):
        raise ValueError("Apache off first byte did not precede release")


def interrupted_client_observation(body: bytes, client_exit: int,
                                   expected: bytes = DENY_BODY, prefix: bytes = PREFIX) -> dict:
    """Measure an interrupted response without claiming entity truncation."""
    if (client_exit not in {18, 56} or not body.startswith(prefix)
            or not expected.startswith(body) or not expected.startswith(prefix)):
        raise ValueError("Apache late deny client entity or interrupted transport differs")
    return {"received_entity_bytes": len(body), "received_entity_sha256": digest(body),
            "expected_entity_bytes": len(expected), "expected_entity_sha256": digest(expected),
            "entity_complete": body == expected, "transport_complete": False,
            "client_exit": client_exit}


def verify_interrupted_transport(headers: bytes, diagnostic: bytes, client_exit: int) -> None:
    """Require captured chunked-response framing failure or a peer reset."""
    header_lines = [line.lower().split(b":", 1) for line in headers.splitlines() if b":" in line]
    if not any(name.strip() == b"transfer-encoding" and value.strip() == b"chunked"
               for name, value in header_lines):
        raise ValueError("Apache late deny lacks original chunked response headers")
    expected = (b"transfer closed with outstanding read data remaining"
                if client_exit == 18 else b"connection reset by peer")
    if expected not in diagnostic.lower():
        raise ValueError("Apache late deny lacks original interrupted transport diagnostic")


def _verify_interrupted_client(proof: dict, data: dict, client_exit: int) -> None:
    measured = interrupted_client_observation(data["body"], client_exit)
    if "client_observation" not in proof:
        raise ValueError("Apache off deny requires original transport observation")
    if proof["client_observation"] != measured:
        raise ValueError("Apache off client observation differs from original bytes")
    verify_interrupted_transport(data.get("response_headers", b""),
                                 data.get("client_error", b""), client_exit)


def _verify_client(proof: dict, data: dict, sentinel: bool) -> None:
    if data["status"].strip() != b"200" or data["followup_status"].strip() != b"200":
        raise ValueError("Apache off client status differs")
    if (data["followup_body"] != READY_BODY
            or proof.get("expected_followup_sha256") != digest(READY_BODY)):
        raise ValueError("Apache off followup entity differs")
    client_exit = int(data["client_exit"].strip())
    if sentinel and (data["body"] != BODY or client_exit != 0 or CLIENT_OBSERVATION_FIELDS.intersection(proof)):
        raise ValueError("Apache off client bytes or completion differ")
    if not sentinel:
        _verify_interrupted_client(proof, data, client_exit)


def audit_transaction_id(raw: bytes, uri: str, rule: str) -> str:
    """Resolve one audited target request and its bounded native transaction ID."""
    audit = raw.decode("utf-8", "replace")
    request_line = re.compile(r"(?m)^GET " + re.escape(uri) + r" HTTP/1\.[01]\r?$")
    blocks = [block for block in re.split(r"(?m)^---[^\n]*---A--\s*$", audit)
              if request_line.search(block)]
    if (len(blocks) != 1 or len(request_line.findall(blocks[0])) != 1
            or f'[id "{rule}"]' not in blocks[0]):
        raise ValueError("Apache off audit requires exactly one target request/rule")
    transactions = set(re.findall(r'\[unique_id "([^"\r\n]{1,256})"\]', blocks[0]))
    if len(transactions) != 1:
        raise ValueError("Apache off audit transaction is missing or ambiguous")
    transaction = transactions.pop()
    if not re.fullmatch(TRANSACTION_ID_PATTERN, transaction):
        raise ValueError("Apache off audit transaction is invalid")
    return transaction


def _verify_audit(proof: dict, data: dict, case_id: str, run_id: str, rule: str) -> dict:
    if proof.get("projection_version") == 1:
        audit = json.loads(data["audit"])
        if (audit.get("evidence_type") != "redacted_apache_off_audit"
                or audit.get("uri") != proof["uri"] or audit.get("rule_id") != rule
                or audit.get("source_sha256") != proof.get("original_hashes", {}).get("audit")
                or audit.get("case_id") != case_id or audit.get("run_id") != run_id):
            raise ValueError("Apache off redacted audit binding differs")
    else:
        audit = {"transaction_id": audit_transaction_id(data["audit"], proof["uri"], rule)}
    transaction = audit.get("transaction_id")
    if not isinstance(transaction, str) or not re.fullmatch(TRANSACTION_ID_PATTERN, transaction):
        raise ValueError("Apache off audit transaction is invalid")
    return audit


def _verify_sentinel(proof: dict, data: dict, audit: dict, root: Path,
                     source_revision: str | None) -> None:
    if proof.get("projection_version") == 1:
        if "phase4" not in data:
            raise ValueError("Apache off sentinel negative witness missing")
        witness = json.loads(data["phase4"])
        _verify_sentinel_witness(proof, witness, root, source_revision)
        if (witness["source_sha256"] != proof["original_hashes"].get("phase4")
                or witness["transaction_id"] != audit.get("transaction_id")):
            raise ValueError("Apache off sentinel negative source binding differs")
    else:
        sentinel_witness(proof, authority=root, source_revision=source_revision)


def _verify_event_identities(events: list, proof: dict) -> None:
    for event in events:
        tx = event.get("transaction_id")
        if not isinstance(tx, str) or not re.fullmatch(TRANSACTION_ID_PATTERN, tx):
            raise ValueError("Apache off transaction ID must be bounded metadata")
    if proof.get("projection_version") == 1 and not all(
            e.get("source_sha256") == proof.get("original_hashes", {}).get("phase4")
            for e in events):
        raise ValueError("Apache off redacted event source binding differs")


def deny_witness(proof: dict, *, authority: Path, source_revision: str | None = None) -> dict:
    """Freeze the native transaction from the completed, anchored target interval."""
    from tests.runners.case_cli import _request_artifact, _request_window_data

    path = Path(proof["files"]["audit"]).parent / REQUEST_WINDOW_FILENAME
    window, window_raw = _sentinel_window(proof, path, authority, source_revision)
    log = Path(window["event_log"])
    if proof["files"].get("phase4") != str(log):
        raise ValueError("Apache off deny substituted the request event log")
    raw = _request_artifact(log, authority, 16 * 1024 * 1024)
    interval = _request_window_data(raw, log, window)
    events = [json.loads(line) for line in interval.splitlines() if line.strip()]
    if not all(isinstance(event, dict) for event in events):
        raise ValueError("Apache off deny interval events must be objects")
    targets = [event for event in events if event.get("uri") == proof["uri"]]
    if len(targets) != 1:
        raise ValueError("Apache off deny interval requires one native target decision")
    transaction = targets[0].get("transaction_id")
    if not isinstance(transaction, str) or not re.fullmatch(TRANSACTION_ID_PATTERN, transaction):
        raise ValueError("Apache off deny interval transaction is invalid")
    return {"evidence_type": "apache_off_deny_request_v1", "uri": proof["uri"],
            "transaction_id": transaction, "source_sha256": digest(raw),
            "request_id": window["request_id"],
            "request_window": str(path), "request_window_sha256": digest(window_raw)}


def verify_captured_request_identity(proof: dict, row: dict) -> None:
    """Keep the raw row's independently captured native identity bound at ingress."""
    if not proof["case_id"].endswith("_deny"):
        return
    witness = proof["native_request_witness"]
    if (row.get("transaction_id") != witness["transaction_id"]
            or row.get("request_id") != witness["request_id"]):
        raise ValueError("Apache off deny raw row and witnessed request identities differ")


def _verify_deny_witness(proof: dict, root: Path,
                         source_revision: str | None) -> str:
    witness = proof.get("native_request_witness")
    fields = {"evidence_type", "uri", "transaction_id", "source_sha256",
              "request_window", "request_window_sha256", "request_id"}
    if not isinstance(witness, dict) or set(witness) != fields:
        raise ValueError("Apache off deny native request witness is missing or invalid")
    if witness["request_window"] != str(Path(proof["files"]["audit"]).parent / REQUEST_WINDOW_FILENAME):
        raise ValueError("Apache off deny witness substituted the request window")
    if proof.get("projection_version") != 1:
        if witness != deny_witness(proof, authority=root, source_revision=source_revision):
            raise ValueError("Apache off deny native request witness differs")
    else:
        window, raw = _sentinel_window(proof, Path(witness["request_window"]), root, source_revision)
        if (witness["evidence_type"] != "apache_off_deny_request_v1"
                or witness["uri"] != proof["uri"]
                or witness["request_window_sha256"] != digest(raw)
                or witness["request_id"] != window["request_id"]
                or witness["source_sha256"] != proof.get("original_hashes", {}).get("phase4")):
            raise ValueError("Apache off deny projected request witness differs")
    transaction = witness["transaction_id"]
    if not isinstance(transaction, str) or not re.fullmatch(TRANSACTION_ID_PATTERN, transaction):
        raise ValueError("Apache off deny witnessed transaction is invalid")
    return transaction


def _verify_deny(proof: dict, data: dict, rule: str, transaction: str) -> None:
    events = [json.loads(line) for line in data["phase4"].splitlines() if line.strip()]
    _verify_event_identities(events, proof)
    target_events = [e for e in events if e.get("uri") == proof["uri"]]
    if len(target_events) != 1:
        raise ValueError("Apache off requires exactly one native target decision")
    event = target_events[0]
    if event["transaction_id"] != transaction:
        raise ValueError("Apache off native and witnessed transactions differ")
    if sum(e.get("transaction_id") == event["transaction_id"] for e in events) != 1:
        raise ValueError("Apache off target transaction has multiple native decisions")
    if not (str(event.get("rule_id")) == rule
            and event.get("requested_action") == "deny"
            and event.get("actual_action") == "deny" and event.get("late_intervention_mode") == "off"
            and event.get("response_committed") is True and event.get("eos_seen") is True
            and event.get("reason") == "native_phase4_mode_off"):
        raise ValueError("Apache off native late deny missing")


def verify(proof: dict, *, case_id: str, run_id: str, authority: Path | None = None,
           allow_collector_projection: bool = False, source_revision: str | None = None) -> None:
    """Validate original artifacts and the mode-specific native decision contract."""
    _verify_identity(proof, case_id, run_id, allow_collector_projection)
    # Canonical receipts use a metadata name admitted by the payload filter.
    # Reopen the same original artifact under its raw proof name internally.
    if "projection_version" in proof or any("client_entity_artifact" in proof.get(field, {}) for field in ("files", "hashes")):
        if not allow_collector_projection or proof.get("projection_version") != 1:
            raise ValueError("entity artifact requires collector projection")
        proof = dict(proof)
        for field in ("files", "hashes"):
            values = dict(proof[field])
            if "client_entity_artifact" not in values or "body" in values:
                raise ValueError("ambiguous or missing projected entity artifact")
            values["body"] = values.pop("client_entity_artifact")
            proof[field] = values
    root = _authority_root(proof, authority, allow_collector_projection)
    paths, data = _read_artifacts(proof, case_id, root)
    _verify_pause(proof, paths, data)
    sentinel = case_id.endswith("_sentinel")
    _verify_client(proof, data, sentinel)
    rule = "1100399" if sentinel else "1100301"
    audit = _verify_audit(proof, data, case_id, run_id, rule)
    if sentinel:
        _verify_sentinel(proof, data, audit, root, source_revision)
    else:
        transaction = _verify_deny_witness(proof, root, source_revision)
        _verify_deny(proof, data, rule, transaction)
