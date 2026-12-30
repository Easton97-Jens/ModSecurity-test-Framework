"""Retained native HTX request-body owner, EOS and limit event fixtures."""
import json
import os
import subprocess
import unittest
from modsecurity_connector_tests import test_haproxy_engine_response_limits as native




# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


REQUEST_BODY_PROGRAM = r'''
#include "haproxy_modsecurity_binding.h"
#include "msconnector/event_jsonl.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
 assert(argc == 4); const char *profile = argv[2];
 int scenario = atoi(argv[3]); int deny = scenario == 1; int partial = scenario == 2;
 haproxy_modsecurity_engine_config cfg = {0};
 msconnector_config_init(&cfg.common_config); msconnector_config_apply_defaults(&cfg.common_config);
 cfg.rules_file = argv[1];
 haproxy_modsecurity_engine *engine = NULL;
 haproxy_modsecurity_transaction *tx = NULL;
 haproxy_modsecurity_decision d;
 haproxy_modsecurity_header h[] = {{"Host", "localhost"}, {"Content-Type", "text/plain"}};
 haproxy_modsecurity_request r = {0};
 r.method = "POST"; r.uri = "/p2-control"; r.http_version = "2.0";
 r.client_ip = "192.0.2.1"; r.client_port = 1234;
 r.server_ip = "198.51.100.1"; r.server_port = 8080;
 r.headers = h; r.header_count = 2; r.request_id = "native-p2-original";
 assert(haproxy_modsecurity_engine_create(&cfg, &engine, &d) == 0);
 assert(haproxy_modsecurity_transaction_begin_request_with_profile(engine, &r, profile, &d, &tx) == 0);
 msconnector_event event; msconnector_error error; msconnector_error_init(&error);
 assert(!haproxy_modsecurity_transaction_request_body_event(NULL, &event, &error));
 assert(!haproxy_modsecurity_transaction_request_body_event(tx, NULL, &error));
 assert(!haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));
 assert(haproxy_modsecurity_transaction_append_request_body_chunk(tx,
   (const unsigned char *)"012345678901234", 15, &d) == 0);
 assert(!haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));
 assert(haproxy_modsecurity_transaction_append_request_body_chunk(tx,
   (const unsigned char *)"5678901234567890", 16, &d) == 0);
 assert(!haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));
 assert(haproxy_modsecurity_transaction_finish_request_body(tx, &d) == 0);
 assert(d.disruptive == deny);
 if (deny) {
   assert(!haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));
 } else {
   msconnector_error_init(&error);
   assert(haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));
   assert(strcmp(event.meta.transaction_id, "native-p2-original") == 0);
   assert(strcmp(event.meta.integration_mode, "native-htx") == 0);
   assert(event.flags.eos_seen && event.body.bytes_seen == 31U &&
       event.body.bytes_inspected == (partial ? 8U : 31U));
   assert(event.flags.body_truncated == partial);
   char json[8192]; int truncated = 0;
   assert(msconnector_event_write_jsonl_line(&event, json, sizeof(json), &truncated) && !truncated);
   puts(json);
   if (strcmp(profile, "haproxy-htx") == 0) {
     haproxy_modsecurity_response response = {0};
     response.status = 200; response.protocol = "HTTP/2";
     assert(haproxy_modsecurity_transaction_process_response_headers(tx, &response, &d) == 0);
   }
   assert(!haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));
 }
 haproxy_modsecurity_transaction_abort(tx);
 haproxy_modsecurity_engine_destroy(engine); return 0;
}
'''


class NativeRequestBodyEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.HaproxyRealEngineResponseLimitTests.setUpClass.__func__(cls)
        source = cls.runroot / "request-events.c"
        source.write_text(REQUEST_BODY_PROGRAM)
        objroot = cls.build / "haproxy-modsecurity-binding"
        resolution = dict(line.split("=", 1) for line in (objroot / "paths.env").read_text().splitlines() if "=" in line)
        objects = [str(p) for p in objroot.glob("*.o")
                   if p.name != "haproxy_modsecurity_binding_self_test.o" and not p.name.startswith("verify_")]
        command = ["rtk", "bypass", "cc", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
            "-I", str(native.ROOT / "connectors/haproxy/src"), "-I", str(native.ROOT / "common/include"),
            str(source), *objects, resolution["MODSECURITY_LIBRARY"],
            f'-Wl,-rpath,{resolution["MODSECURITY_LIB_DIR"]}', "-lstdc++", "-o", str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    def test_native_p2_eos_counters_and_owner_are_retained_only_after_allow(self):
        for profile in ("haproxy-htx",):
            for deny in (False, True):
                with self.subTest(profile=profile, deny=deny):
                    rules = self.runroot / "p2.conf"
                    rules.write_text('SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecAuditEngine Off\n'
                        + ('SecRule REQUEST_BODY "@contains 012345" "id:1250932,phase:2,deny,status:403,log"\n' if deny else ''))
                    result = subprocess.run(["rtk", "bypass", str(self.binary), str(rules), profile, str(int(deny))],
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    if deny:
                        self.assertEqual(result.stdout.strip(), "")
                    else:
                        event = json.loads(result.stdout)
                        self.assertEqual((event["phase"], event["status"], event["eos_seen"]),
                                         ("request_body", "ok", True))
                        self.assertEqual((event["body_bytes_seen"], event["body_bytes_inspected"]), (31, 31))
                        self.assertEqual(event["transaction_id"], "native-p2-original")
                        self.assertEqual(event["integration_mode"], "native-htx")

    def test_native_request_body_partial_limit_preserves_allow_without_full_inspection_claim(self):
        for profile in ("haproxy-htx",):
            for limit, action, marker, scenario in (
                (8, "ProcessPartial", "5678901234567890", 2),
                (64, "ProcessPartial", "5678901234567890", 1),
                (8, "Reject", "5678901234567890", 1),
                (8, "ProcessPartial", "012345", 1),
            ):
                with self.subTest(profile=profile, limit=limit, action=action, marker=marker):
                    rules = self.runroot / "p2-partial.conf"
                    rules.write_text('SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecAuditEngine Off\n'
                        + f'SecRequestBodyLimit {limit}\nSecRequestBodyNoFilesLimit {limit}\nSecRequestBodyLimitAction {action}\n'
                        + f'SecRule REQUEST_BODY "@contains {marker}" "id:1250933,phase:2,deny,status:403,log"\n')
                    result = subprocess.run(["rtk", "bypass", str(self.binary), str(rules), profile, str(scenario)],
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    if scenario == 1:
                        self.assertEqual(result.stdout.strip(), "")
                    else:
                        event = json.loads(result.stdout)
                        self.assertEqual((event["status"], event["eos_seen"], event["body_truncated"]), ("ok", True, True))
                        self.assertEqual((event["body_bytes_seen"], event["body_bytes_inspected"]), (31, 8))
                        self.assertEqual(event["reason"], "native_request_body_partial")

    def test_native_request_body_getter_out_of_range_is_rejected(self):
        # Compile the actual binding against one controlled invalid Getter.
        # The same real Engine/P2 path and all other native calls remain real.
        program = REQUEST_BODY_PROGRAM.replace('#include "haproxy_modsecurity_binding.h"',
            '#include <stdint.h>\n#include <modsecurity/transaction.h>\n'
            'static size_t invalid_native_length(Transaction *tx) {(void)tx; return SIZE_MAX;}\n'
            '#define msc_get_request_body_length invalid_native_length\n'
            '#include "connectors/haproxy/src/haproxy_modsecurity_binding.c"')
        anchor = '   assert(haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));'
        self.assertEqual(program.count(anchor), 1)
        program = program.replace(anchor,
            '   assert(!haproxy_modsecurity_transaction_request_body_event(tx, &event, &error));\n'
            '   assert(error.code == MSCONNECTOR_ERROR_INTERNAL);\n'
            '   haproxy_modsecurity_transaction_abort(tx); haproxy_modsecurity_engine_destroy(engine); return 0;')
        source = self.runroot / "invalid-native-length.c"
        source.write_text(program)
        objroot = self.build / "haproxy-modsecurity-binding"
        resolution = dict(line.split("=", 1) for line in (objroot / "paths.env").read_text().splitlines() if "=" in line)
        objects = [str(p) for p in objroot.glob("*.o")
                   if p.name not in {"haproxy_modsecurity_binding.o", "haproxy_modsecurity_binding_self_test.o"}
                   and not p.name.startswith("verify_")]
        binary = self.runroot / "invalid-native-length"
        command = ["rtk", "bypass", "cc", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
            "-I", str(native.ROOT), "-I", str(native.ROOT / "common/include"),
            "-I", os.environ.get("MODSECURITY_INCLUDE_DIR", "/usr/include"),
            str(source), *objects, resolution["MODSECURITY_LIBRARY"],
            f'-Wl,-rpath,{resolution["MODSECURITY_LIB_DIR"]}', "-lstdc++", "-o", str(binary)]
        compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
        rules = self.runroot / "invalid-native-length.conf"
        rules.write_text('SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecAuditEngine Off\n')
        result = subprocess.run(["rtk", "bypass", str(binary), str(rules), "haproxy-htx", "0"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
