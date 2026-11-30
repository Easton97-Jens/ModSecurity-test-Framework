#!/usr/bin/env python3
"""Persist Apache synchronized response observations before releasing upstream EOS."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from pathlib import Path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def contained(path: str, root: Path) -> Path:
    result = Path(path).resolve(strict=True)
    if not result.is_file() or not result.is_relative_to(root):
        raise ValueError("proof artifact must be a file within authority_root")
    return result


def write_json(path: Path, payload: dict) -> None:
    # Fresh case directories and exclusive creation prevent stale proof reuse.
    with path.open("x", encoding="utf-8") as stream:
        json.dump(payload, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def capture(args: argparse.Namespace) -> None:
    root = Path(args.authority_root).resolve(strict=True)
    paused = contained(args.paused, root)
    body = contained(args.body, root)
    release = Path(args.release)
    if release.exists():
        raise ValueError("upstream release already exists")
    pause = json.loads(paused.read_text(encoding="utf-8"))
    if (pause.get("schema_version") != 1
            or pause.get("evidence_type") != "synchronized_upstream_paused"
            or pause.get("upstream_paused") is not True
            or pause.get("upstream_eos_sent") is not False):
        raise ValueError("upstream is not paused before EOS")
    prefix = body.read_bytes()
    if prefix != args.expected_prefix.encode("utf-8"):
        raise ValueError("client prefix differs before upstream release")
    snapshot = Path(args.log_dir) / "apache-off-prefix.bin"
    with snapshot.open("xb") as stream:
        stream.write(prefix)
        stream.flush()
        os.fsync(stream.fileno())
    receipt = {"schema_version": 1, "case_id": args.case_id,
               "run_id": args.run_id, "uri": args.uri, "mode": args.mode,
               "prefix_sha256": digest(snapshot), "paused_sha256": digest(paused)}
    write_json(Path(args.log_dir) / "apache-off-paused.json", receipt)
    # Separate receipt and release even on filesystems with coarse timestamps.
    time.sleep(0.01)
    if release.exists():
        raise ValueError("upstream released during prefix capture")


def late_client_observation(log: Path, files: dict, root: Path) -> dict:
    from modsecurity_connector_ci.lib.apache_off_proof import interrupted_client_observation, verify_interrupted_transport

    if not {"response_headers", "client_error"} <= files.keys():
        raise ValueError("late client observation requires original transport artifacts")
    measured = interrupted_client_observation(files["body"].read_bytes(),
                                              int(files["client_exit"].read_bytes().strip()))
    observation = contained(str(log / "late-client-observation.json"), root)
    if json.loads(observation.read_bytes()) != measured:
        raise ValueError("late client observation differs from original entity")
    verify_interrupted_transport(files["response_headers"].read_bytes(),
                                 files["client_error"].read_bytes(), measured["client_exit"])
    return measured


def finalize(args: argparse.Namespace) -> None:
    root = Path(args.authority_root).resolve(strict=True)
    log = Path(args.log_dir)
    candidates = {"prefix_snapshot": str(log / "apache-off-prefix.bin"),
                  "paused_receipt": str(log / "apache-off-paused.json"),
                  "paused": args.paused, "release": args.release,
                  "body": args.body, "status": str(log / "first-byte-status.txt"),
                  "client_exit": str(log / "first-byte-client-exit.txt"),
                  "followup_body": str(log / "off-followup-body.txt"),
                  "followup_status": str(log / "off-followup-status.txt"),
                  "followup_headers": str(log / "off-followup-headers.txt"),
                  "audit": args.audit}
    if Path(args.phase4).is_file():
        candidates["phase4"] = args.phase4
    for name, filename in (("response_headers", "response-headers.txt"),
                           ("client_error", "first-byte-client.err")):
        if (log / filename).is_file():
            candidates[name] = str(log / filename)
    files = {key: contained(value, root) for key, value in candidates.items()}
    receipt = json.loads(files["paused_receipt"].read_text(encoding="utf-8"))
    identity = {"schema_version": 1, "case_id": args.case_id,
                "run_id": args.run_id, "uri": args.uri, "mode": args.mode}
    if any(receipt.get(key) != value for key, value in identity.items()):
        raise ValueError("paused receipt identity differs")
    if (receipt.get("prefix_sha256") != digest(files["prefix_snapshot"])
            or receipt.get("paused_sha256") != digest(files["paused"])):
        raise ValueError("paused artifacts changed after receipt")
    if files["paused_receipt"].stat().st_mtime_ns >= files["release"].stat().st_mtime_ns:
        raise ValueError("paused receipt must precede upstream release")
    expected_followup = contained(args.expected_followup, root)
    payload = dict(identity, authority_root=str(root),
                   files={key: str(value) for key, value in files.items()},
                   hashes={key: digest(value) for key, value in files.items()},
                   expected_followup_sha256=digest(expected_followup))
    observation = log / "late-client-observation.json"
    if not observation.is_file() and (args.mode == "strict" or args.case_id.endswith("_deny")):
        raise ValueError("late deny requires an original client observation")
    if observation.is_file():
        payload["client_observation"] = late_client_observation(log, files, root)
    if args.mode == "off" and args.case_id.endswith("_deny"):
        from modsecurity_connector_ci.lib.apache_off_proof import deny_witness
        payload["native_request_witness"] = deny_witness(payload, authority=root)
    write_json(log / "apache-off-proof.json", payload)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "finalize"))
    for key in ("authority-root", "log-dir", "case-id", "run-id", "uri", "mode", "paused", "release", "body"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--expected-prefix", default="")
    parser.add_argument("--audit")
    parser.add_argument("--phase4")
    parser.add_argument("--expected-followup")
    args = parser.parse_args()
    if args.mode not in ("off", "safe", "strict"):
        parser.error("mode must be off, safe or strict")
    try:
        (capture if args.action == "capture" else finalize)(args)
    except (ValueError, OSError, TypeError) as exc:
        parser.exit(1, "apache_sync_proof: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
