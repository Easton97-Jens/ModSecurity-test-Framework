from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[1] / "adapters/apache/harness/apache_engine_limit_proof.py"
SPEC = importlib.util.spec_from_file_location("apache_engine_limit_proof", PATH)
PROOF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROOF)


class ApacheEngineLimitProofTests(unittest.TestCase):
    def arguments(self, mode="partial"):
        uri = PROOF.URI[mode]
        action = "ProcessPartial" if mode == "partial" else "Reject"
        mime = "text/plain" if mode == "partial" else "text/html"
        size = 17 if mode == "partial" else 36 if mode == "reject" else 8 if mode == "at" else 7
        messages = [f"Appending response body: {size} bytes. Limit set to: 8"]
        if mode == "partial":
            messages += ["Response body limit is marked to process partial"]
        if mode == "reject":
            messages += ["Response body limit is marked to reject the request"]
        messages += ["Starting phase RESPONSE_BODY. (SecRules 4)"]
        if mode == "partial":
            messages += ['(Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.',
                         'Target value: "first-by" (Variable: RESPONSE_BODY)', 'Rule returned 0.']
        status = 403 if mode == "reject" else 200
        event = {"event": "body_limit", "uri": uri, "body_limit_outcome": "reject", "actual_action": "deny",
                 "http_status": 403, "response_committed": False, "eos_seen": True}
        return dict(uri=uri, rules=f"SecRuleEngine On\nSecResponseBodyAccess On\nSecResponseBodyLimit 8\nSecResponseBodyLimitAction {action}\nSecResponseBodyMimeType {mime}\n".encode(),
                    debug="\n".join(f"[engine-tx] [{uri}] [9] {message}" for message in messages).encode(),
                    headers=f"HTTP/1.1 {status} OK\r\nContent-Type: {mime}\r\n\r\n".encode(),
                    body=PROOF.PARTIAL_BODY if mode == "partial" else PROOF.REJECT_BODY if mode == "reject" else b"01234567" if mode == "at" else b"0123456",
                    events=json.dumps(event).encode() if mode == "reject" else b"", client_exit=0, status=status)

    def test_partial_requires_real_prefix_and_normal_full_client_completion(self):
        args = self.arguments()
        self.assertEqual(PROOF.verify("partial", **args)["engine_inspected_prefix_bytes"], 8)
        mutations = [("debug", b""), ("body", b"first-byte-prefix"), ("client_exit", 18),
                     ("debug", args["debug"].replace(b'"first-by"', b'"first-byte-prefix"')),
                     ("debug", args["debug"].replace(b"Rule returned 0.", b"Rule returned 1.")),
                     ("debug", args["debug"].replace(b"engine-tx", b"other", 1)),
                     ("debug", args["debug"] + b'\n[engine-tx] [' + args["uri"].encode() + b'] [4] Content-Type is not marked to be inspected'),
                     ("events", b'{"actual_action":"deny"}'),
                     ("debug", args["debug"] + b'\n[engine-tx] [' + args["uri"].encode() + b'] [4] (Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.\n[engine-tx] [' + args["uri"].encode() + b'] [9] Target value: "first-byte-prefixno-crs-response-body-marker" (Variable: RESPONSE_BODY)\n[engine-tx] [' + args["uri"].encode() + b'] [4] Rule returned 1.'),
                     ("rules", args["rules"].replace(b"Limit 8", b"Limit 9"))]
        for field, value in mutations:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                PROOF.verify("partial", **dict(args, **{field: value}))

    def test_reject_requires_native_event_and_no_original_entity(self):
        args = self.arguments("reject")
        self.assertIsNone(PROOF.verify("reject", **args)["engine_inspected_prefix_bytes"])
        for field, value in (("events", b""), ("body", b"body-exceeds-eight-byte-phase4-limit"),
                             ("body", b"body-exceeds-eight-byte"),
                             ("body", PROOF.REJECT_BODY + b"body-exceeds-eight-byte"),
                             ("events", args["events"] + b'\n' + args["events"]),
                             ("events", args["events"] + b'\n' + args["events"].replace(b'"response_committed": false', b'"response_committed": true')),
                             ("events", args["events"].replace(b'"response_committed": false', b'"response_committed": true')),
                             ("status", 500)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                PROOF.verify("reject", **dict(args, **{field: value}))

    def test_under_and_at_limit_have_complete_entities_and_no_rejection(self):
        for mode, count in (("under", 7), ("at", 8)):
            args = self.arguments(mode)
            self.assertEqual(PROOF.verify(mode, **args)["engine_inspected_prefix_bytes"], count)
            with self.assertRaises(ValueError):
                PROOF.verify(mode, **dict(args, body=args["body"][:-1]))
            with self.assertRaises(ValueError):
                PROOF.verify(mode, **dict(args, events=b'{"event":"body_limit"}'))

    def test_partial_timing_requires_prefix_before_release_and_paused_upstream(self):
        paused = json.dumps({"upstream_paused": True, "upstream_eos_sent": False}).encode()
        PROOF.verify_timing(b"first-byte-prefix", paused, 1, 2)
        for prefix, state, first, release in ((b"wrong", paused, 1, 2), (b"first-byte-prefix", paused, 2, 2),
                                            (b"first-byte-prefix", paused.replace(b"false", b"true"), 1, 2)):
            with self.assertRaises(ValueError):
                PROOF.verify_timing(prefix, state, first, release)


if __name__ == "__main__":
    unittest.main()
