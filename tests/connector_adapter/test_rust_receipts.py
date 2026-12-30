"""Receipt contracts based on actual nextest 0.9.154 and stable rustdoc output."""
import copy
import json
from pathlib import Path
import unittest

from connector_native_tests import rust_receipts as receipts


def output(*events):
    return "\n".join(json.dumps(event) for event in events) + "\n"


def inventory_document(names=("passes",), ignored=()):
    return {"test-count": len(names), "rust-suites": {"receipt-fixture": {
        "package-name": "receipt-fixture", "binary-name": "receipt_fixture", "kind": "lib",
        "status": "listed", "testcases": {name: {"kind": "test", "ignored": name in ignored,
            "filter-match": {"status": "mismatch" if name in ignored else "matches"}}
            for name in names}}}}


def suite(event, count=1, **counts):
    row = {"type": "suite", "event": event,
           "nextest": {"crate": "receipt-fixture", "test_binary": "receipt_fixture", "kind": "lib"}}
    if event == "started":
        row["test_count"] = count
    else:
        row.update(passed=0, failed=0, ignored=0, measured=0, filtered_out=0)
        row.update(counts)
    return row


def case(name, event):
    return {"type": "test", "event": event, "name": "receipt-fixture::receipt_fixture$" + name}


def passing_events():
    return [{"reason": "build-finished", "success": True}, suite("started"),
            case("passes", "started"), case("passes", "ok"), suite("ok", passed=1)]


class RustReceiptTests(unittest.TestCase):
    def test_fragmented_compatibility_suites_count_unique_test_terminals(self):
        # Observed nextest output flushes these suite chunks separately. The
        # repeated ignored/filtered counters must not inflate unique case counts.
        names = ("conditional_failure", "expected_panic", "ignored", "passes")
        inventory = receipts.nextest_inventory(json.dumps(inventory_document(names, ("ignored",))))
        events = [{"reason": "build-finished", "success": True}, suite("started", 4)]
        events += [case(name, "started") for name in names]
        events += [case("ignored", "ignored"), case("conditional_failure", "ok"),
                   case("expected_panic", "ok"), suite("ok", passed=2, ignored=1),
                   suite("started", 4), case("passes", "ok"),
                   suite("ok", passed=1, ignored=1, filtered_out=2)]
        result = receipts.nextest_result(output(*events), inventory)
        self.assertEqual(result["counts"], {"listed": 4, "event_starts": 4, "passed": 3,
                                             "failed": 0, "ignored": 1, "filtered_out": 0})

    def test_failure_is_a_test_outcome_and_never_its_captured_payload(self):
        events = passing_events()
        events[3].update(event="failed", stdout="sensitive diagnostic is log-only")
        events[-1] = suite("failed", failed=1)
        result = receipts.nextest_result(output(*events),
            receipts.nextest_inventory(json.dumps(inventory_document())))
        self.assertEqual(result["counts"]["failed"], 1)
        self.assertNotIn("sensitive diagnostic", json.dumps(result))

    def test_missing_unknown_and_duplicate_test_outcomes_are_rejected(self):
        valid = passing_events()
        variants = [valid[:3] + valid[4:], valid[:3] + [case("foreign", "ok")] + valid[4:],
                    valid[:4] + [valid[3]] + valid[4:], valid[:3] + [valid[2]] + valid[3:],
                    [valid[0], valid[2], valid[3]], valid[:1] + valid[2:]]
        for events in variants:
            with self.subTest(events=events), self.assertRaises(receipts.RustReceiptError):
                receipts.nextest_result(output(*events),
                    receipts.nextest_inventory(json.dumps(inventory_document())))

    def test_real_cargo_build_records_alone_cannot_be_a_successful_test_receipt(self):
        inventory = receipts.nextest_inventory(json.dumps(inventory_document()))
        with self.assertRaises(receipts.RustReceiptError):
            receipts.nextest_result(output({"reason": "build-finished", "success": True}), inventory)
        failed = receipts.nextest_result(output({"reason": "build-finished", "success": False}), inventory)
        self.assertFalse(failed["build_success"])
        self.assertEqual(failed["counts"]["event_starts"], 0)

    def test_invalid_json_duplicate_keys_and_invalid_counts_are_rejected(self):
        for text in ('{"test-count":1,"test-count":1}', '[]', '{invalid'):
            with self.subTest(text=text), self.assertRaises(receipts.RustReceiptError):
                receipts.nextest_inventory(text)
        for count in (True, -1, 2):
            value = inventory_document()
            value["test-count"] = count
            with self.subTest(count=count), self.assertRaises(receipts.RustReceiptError):
                receipts.nextest_inventory(json.dumps(value))

    def test_ambiguous_binary_names_and_unlisted_binaries_are_rejected(self):
        value = inventory_document()
        value["rust-suites"]["another-kind"] = copy.deepcopy(value["rust-suites"]["receipt-fixture"])
        value["rust-suites"]["another-kind"]["kind"] = "bin"
        value["test-count"] = 2
        with self.assertRaises(receipts.RustReceiptError):
            receipts.nextest_inventory(json.dumps(value))
        value = inventory_document()
        value["rust-suites"]["receipt-fixture"]["status"] = "skipped"
        with self.assertRaises(receipts.RustReceiptError):
            receipts.nextest_inventory(json.dumps(value))

    def test_filtered_cases_are_distinct_from_ignored_and_passed_cases(self):
        value = inventory_document()
        value["rust-suites"]["receipt-fixture"]["testcases"]["passes"]["filter-match"]["status"] = "mismatch"
        inventory = receipts.nextest_inventory(json.dumps(value))
        events = passing_events()
        with self.assertRaises(receipts.RustReceiptError):
            receipts.nextest_result(output(*events), inventory)
        events[3] = case("passes", "ignored")
        events[-1] = suite("ok", filtered_out=1)
        result = receipts.nextest_result(output(*events), inventory)
        self.assertEqual(result["counts"]["filtered_out"], 1)
        self.assertEqual(result["counts"]["passed"], 0)

    @staticmethod
    def doc_listing():
        return (output({"reason": "build-finished", "success": True})
                + "src/lib.rs - (line 1): test\nsrc/lib.rs - (line 4): test\n\n2 tests, 0 benchmarks\n")

    @staticmethod
    def doc_run(outcome="ignored", failed=0, ignored=1):
        return (output({"reason": "build-finished", "success": True}) + "\nrunning 2 tests\n"
                + "test src/lib.rs - (line 1) ... ok\n"
                + f"test src/lib.rs - (line 4) ... {outcome}\n\n"
                + f"test result: {'FAILED' if failed else 'ok'}. 1 passed; {failed} failed; "
                + f"{ignored} ignored; 0 measured; 0 filtered out; finished in 0.15s\n")

    def test_actual_stable_doctest_inventory_and_ignored_outcome(self):
        result = receipts.doctest_result(self.doc_run(), receipts.doctest_inventory(self.doc_listing()))
        self.assertEqual(result["counts"], {"listed": 2, "passed": 1, "failed": 0,
                                             "ignored": 1, "filtered_out": 0})

    def test_doctest_failure_is_not_converted_to_ignored_or_passed(self):
        result = receipts.doctest_result(self.doc_run("FAILED", failed=1, ignored=0),
                                           receipts.doctest_inventory(self.doc_listing()))
        self.assertEqual(result["counts"]["failed"], 1)

    def test_doctest_missing_duplicate_or_inconsistent_results_are_rejected(self):
        text = self.doc_run()
        variants = (text.replace("test src/lib.rs - (line 1) ... ok\n", ""),
                    text.replace("running 2 tests", "running 1 test"),
                    text.replace("1 passed;", "2 passed;"),
                    text.replace("test src/lib.rs - (line 1) ... ok\n", "test foreign ... ok\n"),
                    text + "test result:" + text.split("test result:", 1)[1])
        for value in variants:
            with self.subTest(value=value), self.assertRaises(receipts.RustReceiptError):
                receipts.doctest_result(value, receipts.doctest_inventory(self.doc_listing()))

    def test_rustdoc_compile_fail_and_should_panic_preserve_inventory_identity(self):
        listing = receipts.doctest_inventory(self.doc_listing())
        text = self.doc_run("ok", failed=0, ignored=0).replace("1 passed;", "2 passed;")
        text = text.replace("(line 1) ...", "(line 1) - compile fail ...")
        text = text.replace("(line 4) ...", "(line 4) - should panic ...")
        result = receipts.doctest_result(text, listing)
        self.assertEqual(result["counts"]["passed"], 2)
        self.assertEqual([row["kind"] for row in result["tests"]], ["compile_fail", "should_panic"])
        self.assertEqual([row["name"] for row in result["tests"]], listing["tests"])

    def test_rustdoc_annotations_cannot_admit_foreign_duplicate_or_unknown_tests(self):
        listing = receipts.doctest_inventory(self.doc_listing())
        text = self.doc_run()
        variants = (
            text.replace("src/lib.rs - (line 1)", "foreign.rs - (line 1) - compile fail"),
            text.replace("(line 1) ...", "(line 1) - unknown annotation ..."),
            text.replace("test src/lib.rs - (line 4) ... ignored",
                         "test src/lib.rs - (line 1) - compile fail ... ok"),
        )
        for value in variants:
            with self.subTest(value=value), self.assertRaises(receipts.RustReceiptError):
                receipts.doctest_result(value, listing)

    def test_empty_doctest_package_still_requires_listing_and_execution(self):
        build = output({"reason": "build-finished", "success": True})
        listing = receipts.doctest_inventory(build + "0 tests, 0 benchmarks\n")
        result = receipts.doctest_result(build + "running 0 tests\n"
            + "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n", listing)
        self.assertEqual(result["counts"]["listed"], 0)
        with self.assertRaises(receipts.RustReceiptError):
            receipts.doctest_result(build, listing)

    def test_cargo_metadata_binds_doctest_selection_to_the_exact_workspace(self):
        value = {"version": 1, "workspace_root": "/selected", "workspace_members": ["id"],
                 "packages": [{"id": "id", "name": "member", "targets": [{"doctest": True}]}]}
        self.assertEqual(receipts.doc_packages(json.dumps(value), Path("/selected")), ["member"])
        with self.assertRaises(receipts.RustReceiptError):
            receipts.doc_packages(json.dumps(value), Path("/foreign"))
        del value["packages"][0]["targets"][0]["doctest"]
        with self.assertRaises(receipts.RustReceiptError):
            receipts.doc_packages(json.dumps(value), Path("/selected"))


if __name__ == "__main__":
    unittest.main()
