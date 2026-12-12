"""On-demand native regression for independent Common transaction ownership.

Requires the selected Parent source, a C/C++ compiler and libModSecurity. The
bounded callback rendezvous proves overlap; this is not host/CRS throughput
qualification. All native state, lifecycle and event emission are real.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root
from modsecurity_connector_ci.lib.common_runtime_source import runtime_unity_header


class RuntimeParallelTransactionTests(unittest.TestCase):
    def test_native_overlap_ids_event_chain_and_active_lease(self) -> None:
        root = connector_root()
        compiler = shlex.split(os.environ.get("CC", "cc"))
        linker = shlex.split(os.environ.get("CXX", "c++"))
        for command in (compiler, linker):
            if not command or shutil.which(command[0]) is None:
                self.fail("C and C++ compilers are required for the native parallel test")
        output_root = os.environ.get("RUNNER_TEMP")
        if not output_root or not Path(output_root).is_absolute():
            self.fail("RUNNER_TEMP must explicitly select an external absolute output directory")
        with tempfile.TemporaryDirectory(prefix="runtime-parallel-", dir=output_root) as temporary:
            directory = Path(temporary)
            rules = directory / "rules.conf"
            rules.write_text(
                'SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n'
                'SecRule REQUEST_URI "@streq /blocked" "id:1001,phase:1,deny,status:403,nolog"\n',
                encoding="utf-8",
            )
            events = directory / "events.jsonl"
            config = directory / "runtime.conf"
            config.write_text(
                f"enabled=on\nrules_file={rules}\nrequest_body_mode=streaming\n"
                f"response_body_mode=streaming\nphase4_mode=off\nuse_error_log=off\nevent_path={events}\n",
                encoding="utf-8",
            )
            common = ["-std=c17", "-Wall", "-Wextra", "-Werror", "-pthread",
                      "-I", str(root), "-I", str(root / "common/include"),
                      "-I", str(root / "common/runtime")]
            include = os.environ.get("MODSECURITY_INCLUDE_DIR")
            if include:
                common += ["-I", include]
            sources = sorted((root / "common/src").glob("*.c"))
            sources += [root / "connectors/profile_registry.c"]
            objects = []
            for index, source in enumerate(sources):
                obj = directory / f"common-{index}.o"
                self.run_command(compiler + common + ["-c", str(source), "-o", str(obj)])
                objects.append(str(obj))
            obj = directory / "probe.o"
            fixture = Path(__file__).with_name("runtime_parallel_transactions_probe.c")
            # The probe includes the whole runtime through the generated unity
            # header: the main file and its modules, in both source layouts.
            unity = directory / "msconnector_runtime_unity.h"
            unity.write_text(runtime_unity_header(
                root / "common/runtime/msconnector_runtime.c"), encoding="utf-8")
            self.run_command(compiler + common + [
                '-DRUNTIME_SOURCE="' + str(unity) + '"',
                "-c", str(fixture), "-o", str(obj),
            ])
            binary = directory / "probe"
            library = os.environ.get("MODSECURITY_LIB_DIR")
            library_flags = ["-L", library, "-Wl,-rpath," + library] if library else []
            self.run_command(linker + objects + [str(obj)] + library_flags +
                             ["-lmodsecurity", "-pthread", "-o", str(binary)])
            result = subprocess.run([str(binary), str(config)], capture_output=True,
                                    text=True, timeout=25, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr[-6000:])
            summary = json.loads(result.stdout)
            for key in ("independent_overlap", "allow_block_lifecycle", "unique_ids", "expired_duplicate_lease"):
                self.assertEqual(summary[key], 1, key)
            records = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines()]
            self.assertGreaterEqual(len(records), summary["concurrent_transactions"])
            previous = 0
            blocked_ids = set()
            for record in records:
                self.assertEqual(record["previous_event_hash"], previous)
                self.assertNotEqual(record["event_hash"], 0)
                previous = record["event_hash"]
                if record["uri"] == "/blocked" and record["http_status"] == 403:
                    blocked_ids.add(record["transaction_id"])
            self.assertGreaterEqual(len(blocked_ids), summary["concurrent_transactions"])

    def run_command(self, command: list[str]) -> None:
        result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
        self.assertEqual(result.returncode, 0, "native fixture build failed:\n" + result.stderr[-6000:])


if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == "__main__":
    unittest.main()
