"""Corruption controls for Apache's received TLS H2 frame evidence."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from modsecurity_test_framework.connector_context import load_source, test_root

WIRE = load_source(test_root() / "connector_suite/adapters/apache/harness/apache_h2_wire.py")


class ApacheH2WireTests(unittest.TestCase):
    def fixture(self, scenario="strict"):
        paths = {name: f"/apache-h2/unit/{name}" for name in ("target", "peer", "followup")}
        target_body = WIRE.STRICT_BODY if scenario in {"strict", "safe"} else WIRE.PREFIX if scenario == "upstream_reset" else WIRE.COMPLETE
        bodies = {1: WIRE.COMPLETE, 3: target_body, 5: WIRE.COMPLETE}
        reset = scenario in {"strict", "upstream_reset"}
        frames = [
            {"stream_id": 3, "monotonic_ns": 30, "type": 0, "flags": 0, "size": len(target_body), "entity_bytes": len(target_body)},
            {"stream_id": 3, "monotonic_ns": 40, "type": 3 if reset else 0, "flags": 0 if reset else 1, "size": 4 if reset else 0},
            {"stream_id": 1, "monotonic_ns": 50, "type": 0, "flags": 1, "size": len(WIRE.COMPLETE), "entity_bytes": len(WIRE.COMPLETE)},
            {"stream_id": 5, "monotonic_ns": 70, "type": 0, "flags": 1, "size": len(WIRE.COMPLETE), "entity_bytes": len(WIRE.COMPLETE)},
        ]
        if reset:
            frames[1]["reset_code"] = 2
        else:
            frames[1]["entity_bytes"] = 0
        terminal = {str(frame["stream_id"]): frame for frame in frames[1:]}
        frames.extend({"stream_id": stream, "monotonic_ns": timestamp, "type": 1,
                       "flags": 4, "size": 1, "status": 200}
                      for stream, timestamp in ((1, 15), (3, 25), (5, 65)))
        frames.sort(key=lambda frame: frame["monotonic_ns"])
        for frame in frames:
            frame["direction"] = "received"
        wire = {
            "alpn": "h2", "tls_verified": True, "tls_version": "TLSv1.3",
            "connection_count": 1, "local_port": 30000, "peer_port": 30001,
            "requests": [{"stream_id": stream, "path": paths[name], "transaction_id": paths[name], "monotonic_ns": timestamp}
                         for name, stream, timestamp in (("peer", 1, 10), ("target", 3, 20), ("followup", 5, 60))],
            "frames": frames, "terminal": terminal,
            "body_bytes": {str(stream): len(body) for stream, body in bodies.items()},
            "body_sha256": {str(stream): hashlib.sha256(body).hexdigest() for stream, body in bodies.items()},
            "status": {str(stream): 200 for stream in bodies},
        }
        return paths, wire

    def validate(self, directory, paths, wire, scenario):
        (directory / "wire.json").write_text(json.dumps(wire))
        return WIRE.validate_wire(directory, paths, scenario)

    def test_all_selected_modes_preserve_terminal_bytes_and_digest(self):
        for scenario in ("strict", "upstream_reset", "safe", "off"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(prefix="apache-wire-") as root:
                paths, wire = self.fixture(scenario)
                completed, reset, rows = self.validate(Path(root), paths, wire, scenario)
                self.assertEqual(completed["peer"]["transport_end"], "end_stream")
                self.assertEqual(completed["followup"]["bytes"], len(WIRE.COMPLETE))
                self.assertEqual(reset is not None, scenario in {"strict", "upstream_reset"})
                self.assertEqual(sum(row["event"] == "request_started" for row in rows), 3)

    def test_unbound_or_incomplete_wire_evidence_is_rejected(self):
        corruptions = {
            "foreign path": lambda d: d["requests"][1].update(path="/foreign"),
            "foreign stream": lambda d: next(row for row in d["frames"] if row["type"] == 0).update(stream_id=7),
            "wrong direction": lambda d: d["terminal"]["3"].update(direction="sent"),
            "zero reset": lambda d: d["terminal"]["3"].update(reset_code=0),
            "target end stream": lambda d: d["terminal"]["3"].update(type=0, flags=1, size=0, entity_bytes=0),
            "peer reset": lambda d: d["terminal"]["1"].update(type=3, flags=0, size=4, reset_code=8),
            "early followup": lambda d: d["requests"][2].update(monotonic_ns=45),
            "wrong digest": lambda d: d["body_sha256"].update({"3": "0" * 64}),
            "wrong bytes": lambda d: d["body_bytes"].update({"3": 1}),
            "second connection": lambda d: d.update(connection_count=2),
            "wrong terminal summary": lambda d: d["terminal"].pop("3"),
            "unobserved status": lambda d: next(row for row in d["frames"] if "status" in row).pop("status"),
        }
        for name, corrupt in corruptions.items():
            with self.subTest(corrupt=name), tempfile.TemporaryDirectory(prefix="apache-wire-corrupt-") as root:
                paths, baseline = self.fixture()
                wire = copy.deepcopy(baseline)
                corrupt(wire)
                with self.assertRaises(ValueError):
                    self.validate(Path(root), paths, wire, "strict")

    def test_safe_requires_complete_entity_and_end_stream(self):
        with tempfile.TemporaryDirectory(prefix="apache-wire-safe-") as root:
            paths, wire = self.fixture("safe")
            wire["body_bytes"]["3"] -= 1
            body_frame = next(row for row in wire["frames"] if row["stream_id"] == 3 and row["type"] == 0)
            body_frame["entity_bytes"] -= 1
            body_frame["size"] -= 1
            wire["body_sha256"]["3"] = hashlib.sha256(WIRE.STRICT_BODY[:-1]).hexdigest()
            with self.assertRaisesRegex(ValueError, "complete"):
                self.validate(Path(root), paths, wire, "safe")


if __name__ == "__main__":
    unittest.main()
