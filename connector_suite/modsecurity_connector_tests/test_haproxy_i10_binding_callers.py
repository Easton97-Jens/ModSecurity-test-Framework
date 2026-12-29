"""Full HAProxy binding compilation, real Common FSM, controlled native API."""
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_test_framework.storage import storage_root
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest
from modsecurity_connector_tests import test_haproxy_libmodsecurity_compat as compat

ROOT = connector_root()
BINDING = source_path('connectors/haproxy/src/haproxy_modsecurity_binding.c', root=ROOT)

class HAProxyI10BindingCallers(unittest.TestCase):
    def run_caller(self, source, *, arguments=()):
        temp_root = Path(os.environ.get("TMPDIR", str(storage_root("tmp"))))
        temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="haproxy-i10-native-", dir=temp_root) as directory:
            temp = Path(directory)
            fixture = compat.HAProxyLibModSecurityCompatibilityTests()
            fixture.setUp()
            include, _ = fixture.write_fake_installation(temp / "native",
                optional_declaration=False, optional_symbol=False)
            native_path = temp / "native/fake_modsecurity.c"
            native = "#include <stdio.h>\n" + native_path.read_text()
            control = """
const char *native_failure;
int native_failure_result;
unsigned int native_calls, native_cleanups;
size_t native_request_body_limit = (size_t)-1;
char native_http_version[16];
int native_intervention;
static int test_native(const char *name) {
    native_calls++;
    return native_failure != 0 && strcmp(name, native_failure) == 0 ? native_failure_result : 1;
}
"""
            native = native.replace("struct ModSecurity {", control + "\nstruct ModSecurity {")
            native = native.replace(
                'if (intervention != 0) memset(intervention, 0, sizeof(*intervention)); return 0;',
                'if (intervention != 0) { memset(intervention, 0, sizeof(*intervention)); '
                'if (native_intervention) { intervention->status = 403; intervention->disruptive = 1; '
                'intervention->log = native_intervention == 2 ? '
                '"Response body limit is marked to reject the request" : "[id \\\"123\\\"]"; '
                'return 1; } } return 0;')
            native = native.replace('(void)version; return 1;',
                'snprintf(native_http_version, sizeof(native_http_version), "%s", version); return 1;')
            native = re.sub(r"(int msc_(?:process|append|add)[^\n]+)return 1;", r"\1return test_native(__func__);", native)
            # Common reads retained bytes from the native transaction after an
            # append. Model that state rather than returning a constant length.
            header = include / "modsecurity/modsecurity.h"
            header.write_text(header.read_text() +
                "\nsize_t msc_get_request_body_length(Transaction *);\n")
            native = native.replace("struct Transaction { int value; };",
                "struct Transaction { int value; size_t request_body_length; };")
            native = native.replace("return &TRANSACTION_INSTANCE;",
                "TRANSACTION_INSTANCE.request_body_length = 0; return &TRANSACTION_INSTANCE;")
            append = "int msc_append_request_body(Transaction *value, const unsigned char *data, size_t length) { (void)value; (void)data; (void)length; return test_native(__func__); }"
            self.assertIn(append, native)
            native = native.replace(append, """
int msc_append_request_body(Transaction *value, const unsigned char *data, size_t length) {
    int result = test_native(__func__);
    size_t remaining = native_request_body_limit - value->request_body_length;
    (void)data;
    if (result != 0 && result != 1) return result;
    value->request_body_length += length < remaining ? length : remaining;
    return length > remaining ? 0 : result;
}
size_t msc_get_request_body_length(Transaction *value) { return value->request_body_length; }
int verify_native_request_body_fixture(void) {
    Transaction *value = msc_new_transaction(NULL, NULL, NULL);
    const unsigned char body[] = "abcd";
    if (msc_get_request_body_length(value) != 0) return 1;
    native_request_body_limit = 3;
    if (msc_append_request_body(value, body, 2) != 1 ||
            msc_get_request_body_length(value) != 2) return 2;
    if (msc_append_request_body(value, body, 2) != 0 ||
            msc_get_request_body_length(value) != 3) return 3;
    native_failure = "msc_append_request_body";
    native_failure_result = -1;
    if (msc_append_request_body(value, body, 1) != -1 ||
            msc_get_request_body_length(value) != 3) return 4;
    value = msc_new_transaction(NULL, NULL, NULL);
    if (msc_get_request_body_length(value) != 0) return 5;
    native_failure = NULL;
    native_failure_result = 0;
    native_request_body_limit = (size_t)-1;
    native_calls = 0;
    return 0;
}
""")
            native = native.replace("void msc_transaction_cleanup(Transaction *value) { (void)value; }",
                "void msc_transaction_cleanup(Transaction *value) { (void)value; native_cleanups++; }")
            native_path.write_text(native)
            # Copy only the owned binding TU for mutation, preserving its native includes.
            binding = temp / "binding.c"
            binding.write_text(source)
            harness = temp / "caller.c"
            fixture_name = "haproxy_i10_binding_caller_test.c"
            fixture_source = (source_path('tests', root=ROOT) / fixture_name).read_text()
            self.assertIn("int main(int argc, char **argv) {", fixture_source)
            fixture_source = fixture_source.replace("int main(int argc, char **argv) {",
                "int verify_native_request_body_fixture(void);\n"
                "int main(int argc, char **argv) {\n"
                "    if (verify_native_request_body_fixture() != 0) {\n"
                '        fputs("native request body fixture failed\\n", stderr); return 1;\n'
                "    }", 1)
            fixture_source = fixture_source.replace('"PRODUCT_BINDING"', '"' + str(binding) + '"')
            fixture_source = fixture_source.replace("PRODUCT_RULES", str(source_path('connectors/haproxy/harness/fixtures/modsecurity-binding-lifecycle.conf', root=ROOT)))
            harness.write_text(fixture_source)
            makefile = (source_path('connectors/haproxy/Makefile', root=ROOT)).read_text()
            sdk = next(line.split(":=", 1)[1].split() for line in makefile.splitlines()
                       if line.startswith("COMMON_SDK_SRCS :="))
            sources = [source_path('common/src', root=ROOT) / item.rsplit("/",1)[1] for item in sdk]
            command = ["cc", "-std=c17", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror",
                       "-I", str(include), "-I", str(ROOT), "-I", str(source_path('common/include', root=ROOT)),
                       "-I", str(source_path('connectors/haproxy/src', root=ROOT)), "-I", str(source_path('common/runtime', root=ROOT)),
                       "-pthread", "-ffunction-sections", "-Wl,--gc-sections", str(harness), str(native_path),
                       str(source_path('connectors/haproxy/src/haproxy_modsecurity_mapper.c', root=ROOT)),
                       str(source_path('connectors/profile_registry.c', root=ROOT)), *(str(s) for s in sources),
                       "-o", str(temp / "caller")]
            if os.environ.get("HAPROXY_I10_BINDING_SANITIZERS") == "1":
                command[1:1] = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            compiled = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            return subprocess.run([str(temp / "caller"), *arguments], capture_output=True, text=True, cwd=temp, timeout=30)








    def test_native_response_decisions_accept_host_outcome(self):
        for phase in ("3", "4", "body-limit", "body-limit-logging-failure"):
            with self.subTest(phase=phase):
                result = self.run_caller(BINDING.read_text(), arguments=(phase,))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_body_limit_logging_failure_negative_control(self):
        source = BINDING.read_text()
        old = 'int result = process_transaction_logging(transaction, decision);'
        self.assertIn(old, source)
        result = self.run_caller(source.replace(old,
            '(void)process_transaction_logging(transaction, decision); int result = 0;'),
            arguments=("body-limit-logging-failure",))
        self.assertNotEqual(result.returncode, 0, "native logging failure was ignored")

    def test_terminal_decision_outcome_negative_control(self):
        source = BINDING.read_text()
        guard = '''(msconnector_transaction_contract_is_terminal(&transaction->contract) &&
                ((transaction->contract.status != MSCONNECTOR_TRANSACTION_STATUS_TERMINAL &&
                  transaction->contract.status != MSCONNECTOR_TRANSACTION_STATUS_COMPLETED) ||
                 (transaction->contract.error_class != MSCONNECTOR_TRANSACTION_ERROR_NONE &&
                  transaction->contract.error_class != MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT)))'''
        self.assertIn(guard, source)
        source = source.replace(guard,
            'msconnector_transaction_contract_is_terminal(&transaction->contract)')
        for phase in ("3", "4", "body-limit"):
            with self.subTest(phase=phase):
                result = self.run_caller(source, arguments=(phase,))
                self.assertNotEqual(result.returncode, 0, "terminal outcome rejection survived")





    def test_real_binding_phase_commit_first_failure_and_reentry(self):
        result = self.run_caller(BINDING.read_text())
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_terminal_reentry_and_commit_negative_controls(self):
        source = BINDING.read_text()
        mutations = {
            "technical-outcome-admitted": (
                "transaction->contract.error_class != MSCONNECTOR_TRANSACTION_ERROR_NONE &&",
                "0 &&"),
            "direct-commit-rejected": ("(transaction->response_companion.response_phases_require_companion &&\n                !transaction->response_companion.response_companion_claimed)",
                "!transaction->response_companion.response_companion_claimed"),
            "header-failure-not-terminal": ("MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE, \"msc_add_response_header failed\");",
                "MSCONNECTOR_TRANSACTION_ERROR_NONE, \"msc_add_response_header failed\");"),
        }
        for name, (old, new) in mutations.items():
            with self.subTest(mutation=name):
                self.assertIn(old,source)
                result = self.run_caller(source.replace(old,new))
                self.assertNotEqual(result.returncode,0,name + " survived")


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
