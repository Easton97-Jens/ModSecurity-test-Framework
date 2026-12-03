"""Real engine P3/P4 event snapshot after OUTCOME, before native finish."""
from pathlib import Path
import json
import os
import subprocess
import unittest
from modsecurity_connector_tests import test_haproxy_engine_response_limits as native

PROGRAM = r'''
#include "haproxy_modsecurity_binding.h"
#include "msconnector/event_jsonl.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
 assert(argc == 4); int phase = atoi(argv[2]);
 haproxy_modsecurity_engine_config cfg = {0};
 msconnector_config_init(&cfg.common_config);
 msconnector_config_apply_defaults(&cfg.common_config);
 cfg.common_config.phase4_mode = MSCONNECTOR_PHASE4_MODE_SAFE;
 cfg.rules_file = argv[1];
 haproxy_modsecurity_engine *engine = NULL;
 haproxy_modsecurity_transaction *tx = NULL;
 haproxy_modsecurity_decision d;
 haproxy_modsecurity_header h[] = {{"Host", "localhost"}};
 haproxy_modsecurity_request r = {0};
 r.method = "GET"; r.uri = "/events"; r.http_version = "2.0";
 r.client_ip = "192.0.2.1"; r.client_port = 1234;
 r.server_ip = "198.51.100.1"; r.server_port = 8080;
 r.headers = h; r.header_count = 1; r.request_id = "sdk-owner-events";
 assert(haproxy_modsecurity_engine_create(&cfg, &engine, &d) == 0);
 assert(haproxy_modsecurity_transaction_begin(engine, &r, &d, &tx) == 0);
 assert(haproxy_modsecurity_transaction_handoff_response_companion(tx) == 0);
 assert(haproxy_modsecurity_transaction_claim_response_companion(tx) == 0);
 haproxy_modsecurity_response response = {0};
 haproxy_modsecurity_header rh[] = {{"Content-Type", "text/plain"}};
 response.status = 200; response.protocol = "HTTP/1.1";
 response.headers = rh; response.header_count = 1;
 assert(haproxy_modsecurity_transaction_process_response_headers(tx, &response, &d) == 0);
 if (phase == 4) {
   assert(haproxy_modsecurity_transaction_set_response_commit_state(tx, 1, 1) == 0);
   assert(haproxy_modsecurity_transaction_append_response_body_chunk(tx, (const unsigned char *)"abc", 3, &d) == 0);
   assert(haproxy_modsecurity_transaction_finish_response_body(tx, &d) == 0);
 }
 assert(d.disruptive && d.rule_id == 1250931);
 msconnector_decision requested;
 msconnector_decision_set_deny(&requested, 403, NULL, "SECRET-MATCHED-INPUT");
 requested.phase = phase == 3 ? MSCONNECTOR_PHASE_RESPONSE_HEADERS : MSCONNECTOR_PHASE_RESPONSE_BODY;
 msconnector_event event;
 msconnector_error error;
 msconnector_error_init(&error);
 assert(!haproxy_modsecurity_transaction_response_event(tx, &requested, &event, &error));
 assert(haproxy_modsecurity_transaction_record_response_companion_outcome(tx,
   phase == 3 ? MSCONNECTOR_DECISION_ACTION_DENY : MSCONNECTOR_DECISION_ACTION_LOG_ONLY,
   phase == 3 ? "denied" : "log_only", phase == 3 ? 403 : 200, 0) == 0);
 msconnector_error_init(&error);
 assert(haproxy_modsecurity_transaction_response_event(tx, &requested, &event, &error));
 assert(strcmp(event.decision.rule_id, "1250931") == 0);
 assert(event.flags.response_committed == (phase == 4));
 assert(event.flags.eos_seen == (phase == 4));
 assert(event.body.bytes_seen == (phase == 4 ? 3U : 0U));
 int fd = -1; assert(msconnector_open_private_event_file(argv[3], &fd));
 FILE *file = fdopen(fd, "a"); assert(file != NULL);
 char json[8192];
 assert(msconnector_event_write_jsonl_stream(&event, file, json, sizeof(json), &error));
 assert(msconnector_event_file_close(&file, &error) && file == NULL);
 file = fopen(argv[3], "r"); assert(file != NULL);
 char physical[8192]; assert(fgets(physical, sizeof(physical), file));
 assert(strcmp(json, physical) == 0 && strstr(physical, "SECRET-MATCHED-INPUT") == NULL);
 assert(fclose(file) == 0); fputs(physical, stdout);
 assert(haproxy_modsecurity_transaction_finish_with_decision(tx, &d) == 0);
 haproxy_modsecurity_engine_destroy(engine);
 return 0;
}
'''


class NativeCompanionEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.HaproxyRealEngineResponseLimitTests.setUpClass.__func__(cls)
        source = cls.runroot / "companion-events.c"
        source.write_text(PROGRAM)
        objroot = cls.build / "haproxy-modsecurity-binding"
        resolution = dict(line.split("=", 1) for line in (objroot / "paths.env").read_text().splitlines() if "=" in line)
        objects = [str(p) for p in objroot.glob("*.o") if p.name != "haproxy_modsecurity_binding_self_test.o" and not p.name.startswith("verify_")]
        command = ["rtk", "proxy", "cc", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
            "-I", str(native.ROOT / "connectors/haproxy/src"), "-I", str(native.ROOT / "common/include"),
            str(source), *objects, resolution["MODSECURITY_LIBRARY"],
            f'-Wl,-rpath,{resolution["MODSECURITY_LIB_DIR"]}', "-lstdc++", "-o", str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        cls.receipt_root = Path(os.environ["HAPROXY_NATIVE_TEST_RECEIPTS"]) if os.environ.get("HAPROXY_NATIVE_TEST_RECEIPTS") else None
        if cls.receipt_root:
            cls.receipt_root.mkdir(parents=True, exist_ok=True)
            (cls.receipt_root / "compile.json").write_text(json.dumps(dict(argv=command, exit=result.returncode, stdout=result.stdout, stderr=result.stderr), indent=2))
            (cls.receipt_root / "companion-events.c").write_text(PROGRAM)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    def test_real_native_outcome_event_bytes(self):
        for phase in (3, 4):
            rules = self.runroot / "rules.conf"
            rules.write_text('SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n'
                'SecResponseBodyMimeType text/plain\nSecAuditEngine Off\n'
                f'SecAction "id:1250931,phase:{phase},deny,status:403,log"\n')
            command = ["rtk", "proxy", str(self.binary), str(rules), str(phase), str(self.runroot / f"p{phase}-events.jsonl")]
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            if self.receipt_root:
                (self.receipt_root / f"p{phase}.json").write_text(json.dumps(dict(argv=command, exit=result.returncode, stdout=result.stdout, stderr=result.stderr), indent=2))
                (self.receipt_root / f"p{phase}.conf").write_text(rules.read_text())
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            event = json.loads(result.stdout)
            self.assertNotIn("late_intervention_mode", event)
            self.assertEqual(event["rule_id"], "1250931")
            self.assertEqual(event["actual_action"], "deny" if phase == 3 else "log_only")
            self.assertEqual(event["response_committed"], phase == 4)
            print(result.stdout, end="")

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
 if (strcmp(profile, "request-authorization") == 0) {
   r.body = (const unsigned char *)"0123456789012345678901234567890"; r.body_len = 31;
   assert(haproxy_modsecurity_transaction_begin_request_authorization(engine, &r, &d, &tx) == 0);
   msconnector_event atomic_event; msconnector_error atomic_error; msconnector_error_init(&atomic_error);
   if (deny) {
     assert(!haproxy_modsecurity_transaction_request_body_event(tx, &atomic_event, &atomic_error));
     haproxy_modsecurity_transaction_abort(tx);
   } else {
     assert(haproxy_modsecurity_transaction_request_body_event(tx, &atomic_event, &atomic_error));
     char json[8192]; int truncated = 0;
     assert(msconnector_event_write_jsonl_line(&atomic_event, json, sizeof(json), &truncated) && !truncated);
     puts(json);
     assert(haproxy_modsecurity_transaction_finish_with_decision(tx, &d) == 0);
   }
   haproxy_modsecurity_engine_destroy(engine); return 0;
 }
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
   assert(strcmp(event.meta.integration_mode, strcmp(profile, "haproxy-htx") == 0 ?
       "native-htx" : "spoe-spop-agent") == 0);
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
   } else {
     assert(haproxy_modsecurity_transaction_handoff_response_companion(tx) == 0);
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
        for profile in ("haproxy-htx", "haproxy-spoe-spop", "request-authorization"):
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
                        self.assertEqual(event["integration_mode"], "native-htx" if profile == "haproxy-htx" else "spoe-spop-agent")

    def test_native_request_body_partial_limit_preserves_allow_without_full_inspection_claim(self):
        for profile in ("haproxy-htx", "haproxy-spoe-spop", "request-authorization"):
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


P4_MATCH_PROGRAM = r'''
#include "haproxy_modsecurity_binding.h"
#include "msconnector/event_jsonl.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
 assert(argc == 5); const char *profile = argv[2]; int expected = atoi(argv[3]);
 haproxy_modsecurity_engine_config cfg = {0};
 msconnector_config_init(&cfg.common_config); msconnector_config_apply_defaults(&cfg.common_config);
 cfg.common_config.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF; cfg.rules_file = argv[1];
 haproxy_modsecurity_engine *engine = NULL;
 haproxy_modsecurity_transaction *tx = NULL;
 haproxy_modsecurity_decision d;
 haproxy_modsecurity_header h[] = {{"Host", "localhost"}};
 haproxy_modsecurity_request r = {0};
 r.method = "GET"; r.uri = "/p4-control"; r.http_version = "2.0";
 r.client_ip = "192.0.2.1"; r.client_port = 1234;
 r.server_ip = "198.51.100.1"; r.server_port = 8080;
 r.headers = h; r.header_count = 1; r.request_id = "native-p4-original";
 assert(haproxy_modsecurity_engine_create(&cfg, &engine, &d) == 0);
 assert(haproxy_modsecurity_transaction_begin_request_with_profile(engine, &r, profile, &d, &tx) == 0);
 assert(haproxy_modsecurity_transaction_finish_request_body(tx, &d) == 0);
 if (strcmp(profile, "haproxy-spoe-spop") == 0) {
   assert(haproxy_modsecurity_transaction_handoff_response_companion(tx) == 0);
   assert(haproxy_modsecurity_transaction_claim_response_companion(tx) == 0);
 }
 haproxy_modsecurity_header rh[] = {{"Content-Type", "text/plain"}};
 haproxy_modsecurity_response response = {0};
 response.status = 200; response.protocol = "HTTP/2"; response.headers = rh; response.header_count = 1;
 assert(haproxy_modsecurity_transaction_process_response_headers(tx, &response, &d) == 0);
 msconnector_event event; msconnector_error error; char id[32]; msconnector_error_init(&error);
 assert(!haproxy_modsecurity_transaction_p4_match_event(tx, 0, &event, id, sizeof(id), &error));
 assert(haproxy_modsecurity_transaction_append_response_body_chunk(tx,
   (const unsigned char *)argv[4], (unsigned int)strlen(argv[4]), &d) == 0);
 assert(!haproxy_modsecurity_transaction_p4_match_event(tx, 0, &event, id, sizeof(id), &error));
 /* BEFORE_EOS */
 assert(haproxy_modsecurity_transaction_finish_response_body(tx, &d) == 0);
 assert(!d.disruptive && d.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE);
 if (strcmp(profile, "haproxy-spoe-spop") == 0) {
   assert(!haproxy_modsecurity_transaction_p4_match_event(tx, 0, &event, id, sizeof(id), &error));
   assert(haproxy_modsecurity_transaction_record_response_companion_outcome(tx,
      MSCONNECTOR_DECISION_ACTION_ALLOW, "allowed", 200, 0) == 0);
 }
 int count = 0, sentinel = 0;
 for (size_t index = 0; ; ++index) {
   msconnector_error_init(&error);
   int result = haproxy_modsecurity_transaction_p4_match_event(tx, index, &event, id, sizeof(id), &error);
   if (result == 2) { break; }
   assert(result == 1 && error.code == MSCONNECTOR_ERROR_NONE);
   assert(event.flags.eos_seen && !event.flags.body_truncated);
   assert(event.body.bytes_seen == strlen(argv[4]) && event.body.bytes_inspected == strlen(argv[4]));
   assert(strcmp(event.meta.transaction_id, "native-p4-original") == 0);
   assert(strcmp(event.meta.integration_mode, strcmp(profile,"haproxy-htx") == 0 ? "native-htx" : "spop-htx-response-companion") == 0);
   char json[8192]; int truncated = 0;
   assert(msconnector_event_write_jsonl_line(&event, json, sizeof(json), &truncated) && !truncated);
   puts(json); ++count;
   if (strcmp(id, "1100399") == 0) { ++sentinel; }
 }
 assert(count == expected && sentinel == (expected ? 1 : 0));
 assert(haproxy_modsecurity_transaction_error_class(tx) == MSCONNECTOR_TRANSACTION_ERROR_NONE);
 assert(haproxy_modsecurity_transaction_finish_with_decision(tx, &d) == 0);
 haproxy_modsecurity_engine_destroy(engine); return 0;
}
'''


class NativeP4MatchEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.HaproxyRealEngineResponseLimitTests.setUpClass.__func__(cls)
        cls.compile_program(P4_MATCH_PROGRAM, "p4-matches")

    @classmethod
    def compile_program(cls, program, name, private=False):
        source = cls.runroot / (name + ".c")
        source.write_text(program)
        objroot = cls.build / "haproxy-modsecurity-binding"
        resolution = dict(line.split("=", 1) for line in (objroot / "paths.env").read_text().splitlines() if "=" in line)
        excluded = {"haproxy_modsecurity_binding_self_test.o"}
        if private:
            excluded.add("haproxy_modsecurity_binding.o")
        objects = [str(p) for p in objroot.glob("*.o") if p.name not in excluded and not p.name.startswith("verify_")]
        binary = cls.runroot / name
        command = ["rtk", "bypass", "cc", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
            "-I", str(native.ROOT), "-I", str(native.ROOT / "connectors/haproxy/src"),
            "-I", str(native.ROOT / "common/include"), "-I", os.environ.get("MODSECURITY_INCLUDE_DIR", "/usr/include"),
            str(source), *objects, resolution["MODSECURITY_LIBRARY"],
            f'-Wl,-rpath,{resolution["MODSECURITY_LIB_DIR"]}', "-lstdc++", "-o", str(binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)
        return binary

    def run_match_case(self, profile, *, marker=True, logged=True, phase=4, extra=0, expected=1, binary=None):
        rules = self.runroot / "p4-match.conf"
        rules.write_text('SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n'
            'SecResponseBodyMimeType text/plain\nSecAuditEngine Off\n'
            + (f'SecAction "id:1100399,phase:1,pass,log"\n' if phase == 1 else
               f'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" "id:1100399,phase:4,pass,{"log" if logged else "nolog"}"\n')
            + ''.join(f'SecAction "id:{1200000+i},phase:4,pass,log"\n' for i in range(extra)))
        body = "prefix-no-crs-phase4-exec-sentinel" if marker else "legitimate-control"
        result = subprocess.run(["rtk", "bypass", str(binary or self.runroot / "p4-matches"), str(rules), profile, str(expected), body],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(rows), expected)
        for row in rows:
            self.assertEqual((row["event"], row["phase"], row["status"], row["action"]),
                             ("rule_match", "response_body", "ok", "allow"))
        return rows

    def test_native_off_rule_match_requires_logged_marker_in_new_p4_suffix(self):
        for profile in ("haproxy-htx", "haproxy-spoe-spop"):
            for params in ({}, {"marker": False, "expected": 0}, {"logged": False, "expected": 0},
                           {"phase": 1, "expected": 0}, {"extra": 255, "expected": 256},
                           {"extra": 256, "expected": 0}):
                with self.subTest(profile=profile, params=params):
                    self.run_match_case(profile, **params)

    def test_incomplete_or_changed_native_message_snapshot_never_creates_match(self):
        preamble = '#include <modsecurity/transaction.h>\nstatic int snapshot_fault;\n'
        preamble += ('static size_t observed_ids(const Transaction *tx, int64_t *ids, size_t cap) {\n'
            ' size_t count = msc_get_rules_messages_rule_ids(tx, ids, cap);\n'
            ' if (snapshot_fault == 1 && count) { ids[0] += 1; }\n'
            ' if (snapshot_fault == 2 && count) { return count - 1; }\n'
            ' if (snapshot_fault == 3 && count) { ids[0] = -1; }\n'
            ' return count; }\n#define msc_get_rules_messages_rule_ids observed_ids\n'
            '#include "connectors/haproxy/src/haproxy_modsecurity_binding.c"')
        for fault in (1, 2, 3):
            with self.subTest(fault=fault):
                program = P4_MATCH_PROGRAM.replace('#include "haproxy_modsecurity_binding.h"', preamble)
                program = program.replace(' /* BEFORE_EOS */', f' snapshot_fault = {fault};')
                binary = self.compile_program(program, f"p4-fault-{fault}", private=True)
                self.run_match_case("haproxy-htx", phase=1, extra=1, expected=0, binary=binary)
