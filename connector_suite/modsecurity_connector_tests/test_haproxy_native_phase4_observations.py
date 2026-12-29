"""Real native P4 snapshots, with explicit invalid-observation controls."""
import json
import os
import subprocess
import unittest

from modsecurity_connector_tests import test_haproxy_engine_response_limits as native

if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


PROGRAM = r'''
#include <modsecurity/transaction.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int defect;
static size_t observed_length(Transaction *tx) {
    return defect == 7 ? SIZE_MAX : msc_get_response_body_length(tx);
}
#if defined(HAPROXY_HAVE_MSC_GET_RULES_MESSAGES_RULE_IDS) && HAPROXY_HAVE_MSC_GET_RULES_MESSAGES_RULE_IDS
static size_t observed_count(const Transaction *tx) {
    if (defect == 1) return 129U;
    if (defect == 2) return msc_get_rules_messages_size(tx) + 1U;
    if (defect == 3) return 0U;
    return msc_get_rules_messages_size(tx);
}
static size_t observed_ids(const Transaction *tx, int64_t *ids, size_t capacity) {
    size_t written = msc_get_rules_messages_rule_ids(tx, ids, capacity);
    if (defect == 4 && written > 0) return written - 1U;
    if (defect == 5 && written > 0) ids[written - 1U] = 0;
    return written;
}
#define msc_get_rules_messages_size observed_count
#define msc_get_rules_messages_rule_ids observed_ids
#endif
#define msc_get_response_body_length observed_length
#include "connectors/haproxy/src/haproxy_modsecurity_binding.c"
int main(int argc, char **argv) {
    assert(argc == 4);
    const int scenario = atoi(argv[2]);
    const int selected_defect = atoi(argv[3]);
    haproxy_modsecurity_engine_config cfg = {0};
    msconnector_config_init(&cfg.common_config);
    msconnector_config_apply_defaults(&cfg.common_config);
    cfg.rules_file = argv[1];
    haproxy_modsecurity_engine *engine = NULL;
    haproxy_modsecurity_transaction *tx = NULL;
    haproxy_modsecurity_decision decision;
    haproxy_modsecurity_request request = {0};
    haproxy_modsecurity_header host = {"Host", "localhost"};
    request.method = "GET"; request.uri = "/p4-observation"; request.http_version = "2.0";
    request.client_ip = "192.0.2.1"; request.client_port = 1234;
    request.server_ip = "198.51.100.1"; request.server_port = 8080;
    request.headers = &host; request.header_count = 1;
    request.request_id = "native-p4-original";
    assert(!haproxy_modsecurity_engine_create(&cfg, &engine, &decision));
    assert(!haproxy_modsecurity_transaction_begin_request(engine, &request, &decision, &tx));
    haproxy_modsecurity_phase4_snapshot snapshot;
    msconnector_error error; msconnector_error_init(&error);
    assert(!haproxy_modsecurity_transaction_response_body_snapshot(NULL, &snapshot, &error));
    assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, NULL, &error));
    assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
    assert(!haproxy_modsecurity_transaction_finish_request_body(tx, &decision));
    haproxy_modsecurity_header mime = {"Content-Type", scenario == 1 ? "application/json" : "text/plain"};
    haproxy_modsecurity_response response = {0};
    response.status = 200; response.protocol = "HTTP/2";
    response.headers = &mime; response.header_count = 1;
    assert(!haproxy_modsecurity_transaction_process_response_headers(tx, &response, &decision));
    assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
    assert(!haproxy_modsecurity_transaction_set_response_commit_state(tx, scenario != 4, 0));
    assert(!haproxy_modsecurity_transaction_append_response_body_chunk(tx,
        (const unsigned char *)"abcdefgh", 8U, &decision));
    assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
    assert(!haproxy_modsecurity_transaction_finish_response_body(tx, &decision));
    if (scenario == 3) {
        assert(decision.disruptive);
        assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
    } else {
        defect = selected_defect;
        if (defect == 7) {
            assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
            assert(error.code == MSCONNECTOR_ERROR_INTERNAL);
        } else {
            assert(haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
            assert(snapshot.event.flags.eos_seen);
            assert(snapshot.event.flags.response_committed == (scenario != 4));
            assert(snapshot.event.body.bytes_seen == 8U);
            assert(snapshot.event.body.bytes_inspected == (scenario == 1 ? 0U : scenario == 2 ? 4U : 8U));
            assert(snapshot.event.flags.body_truncated == (scenario == 1 || scenario == 2));
            assert(snapshot.event.decision.actual_action == NULL || !snapshot.event.decision.actual_action[0]);
            assert(!snapshot.event.flags.connection_aborted && !snapshot.event.http.visible_http_status);
            assert(!strcmp(snapshot.event.meta.transaction_id, "native-p4-original"));
            char line[8192]; int truncated = 0;
            assert(msconnector_event_write_jsonl_line(&snapshot.event, line, sizeof(line), &truncated) && !truncated);
            fputs(line, stdout);
            printf("ids:");
            for (size_t index = 0; index < snapshot.rule_count; ++index)
                printf("%s%lld", index ? "," : "", (long long)snapshot.rule_ids[index]);
            puts("");
            const msconnector_transaction_contract saved = tx->contract;
            tx->contract.cleanup_started = 1;
            assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
            tx->contract = saved; tx->contract.completed_phase_mask &= ~MSCONNECTOR_TRANSACTION_PHASE_MASK_P3;
            assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
            tx->contract = saved; tx->contract.active_phase = MSCONNECTOR_PHASE_RESPONSE_BODY;
            assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
            tx->contract = saved; tx->contract.error_class = MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR;
            assert(!haproxy_modsecurity_transaction_response_body_snapshot(tx, &snapshot, &error));
            tx->contract = saved;
        }
    }
    haproxy_modsecurity_transaction_abort(tx);
    haproxy_modsecurity_engine_destroy(engine);
    return 0;
}
'''


class NativePhase4Observations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.HaproxyRealEngineResponseLimitTests.setUpClass.__func__(cls)
        objroot = cls.build / "haproxy-modsecurity-binding"
        cls.resolution = dict(line.split("=", 1) for line in (objroot / "paths.env").read_text().splitlines() if "=" in line)
        if cls.resolution["HAPROXY_MODSECURITY_RULE_IDS_API"] != "available":
            raise unittest.SkipTest("this specialist requires the native RuleMessage-ID API")
        cls.objects = [str(path) for path in objroot.glob("*.o")
                       if path.name not in {"haproxy_modsecurity_binding.o", "haproxy_modsecurity_binding_self_test.o"}
                       and not path.name.startswith("verify_")]
        cls.source = cls.runroot / "p4-snapshot.c"
        cls.source.write_text(PROGRAM)
        cls.binaries = {}
        for available in (False, True):
            binary = cls.runroot / ("p4-snapshot-" + str(int(available)))
            command = ["cc", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
                       "-I", str(native.ROOT), "-I", str(native.ROOT / "common/include"),
                       "-I", os.environ.get("MODSECURITY_INCLUDE_DIR", "/usr/include"),
                       f"-DHAPROXY_HAVE_MSC_GET_RULES_MESSAGES_RULE_IDS={int(available)}",
                       str(cls.source), *cls.objects, cls.resolution["MODSECURITY_LIBRARY"],
                       f'-Wl,-rpath,{cls.resolution["MODSECURITY_LIB_DIR"]}', "-lstdc++", "-o", str(binary)]
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise AssertionError(compiled.stdout + compiled.stderr)
            cls.binaries[available] = binary

    def run_snapshot(self, scenario=0, defect=0, available=True):
        rules = self.runroot / "p4.conf"
        rules.write_text('SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n'
                         'SecResponseBodyMimeType text/plain\nSecAuditEngine Off\n'
                         'SecAction "id:1250941,phase:1,pass,log"\n'
                         'SecAction "id:1250943,phase:3,pass,log"\n'
                         'SecRule RESPONSE_BODY "@contains abc" "id:1250944,phase:4,pass,log"\n'
                         'SecRule RESPONSE_BODY "@contains abc" "id:1250945,phase:4,pass,log"\n'
                         'SecRule RESPONSE_BODY "@contains abc" "id:1250946,phase:4,pass,nolog"\n'
                         + ('SecResponseBodyLimit 4\nSecResponseBodyLimitAction ProcessPartial\n' if scenario == 2 else '')
                         + ('SecRule RESPONSE_BODY "@contains abc" "id:1250947,phase:4,deny,status:403,log"\n' if scenario == 3 else ''))
        result = subprocess.run([str(self.binaries[available]), str(rules), str(scenario), str(defect)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        if scenario == 3 or defect == 7:
            self.assertEqual(result.stdout.strip(), "")
            return None, []
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[1].startswith("ids:"))
        ids = [int(value) for value in lines[1][4:].split(",") if value]
        return json.loads(lines[0]), ids

    def test_native_logged_p4_ids_exclude_prior_phases_and_nolog_matches(self):
        for scenario in (0, 2, 4):
            with self.subTest(scenario=scenario):
                event, ids = self.run_snapshot(scenario)
                self.assertEqual(ids, [1250944, 1250945])
                self.assertEqual((event["event"], event["reason"]), ("phase_complete", "native_phase4_matches_complete"))
                self.assertEqual(event["transport_result"], "not_observable")

    def test_mime_exclusion_reports_actual_zero_inspection(self):
        event, ids = self.run_snapshot(1)
        self.assertEqual(ids, [])
        self.assertEqual(event["body_bytes_inspected"], 0)
        self.assertEqual(event["reason"], "native_phase4_matches_complete")

    def test_disruptive_p4_cannot_be_relabelled_healthy(self):
        self.run_snapshot(3)

    def test_unavailable_optional_api_is_explicit_not_complete(self):
        event, ids = self.run_snapshot(available=False)
        self.assertEqual(ids, [])
        self.assertEqual((event["event"], event["reason"]), ("observation_incomplete", "native_phase4_matches_unavailable"))

    def test_incomplete_or_invalid_snapshots_cannot_claim_completion(self):
        for defect in (1, 2, 3, 4, 5):
            with self.subTest(defect=defect):
                event, ids = self.run_snapshot(defect=defect)
                self.assertEqual(ids, [])
                self.assertEqual(event["event"], "observation_incomplete")
                self.assertEqual(event["reason"], "native_phase4_matches_overflow" if defect == 1 else "native_phase4_matches_inconsistent")

    def test_out_of_range_native_length_is_rejected(self):
        self.run_snapshot(defect=7)
