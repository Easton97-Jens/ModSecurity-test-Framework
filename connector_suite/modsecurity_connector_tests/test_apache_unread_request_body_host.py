"""Real httpd: request bodies that the content handler never reads.

The default handler serves a static file without touching the request body, so
the connector has to consume it before the response starts. A request with both
Transfer-Encoding and Content-Length once ended in a 500 on that path.

Requires explicit ``APACHE_HTTPD`` (httpd binary) and ``APACHE_SECURITY_MODULE``
(built ``mod_security3.so``). Shared httpd modules are loaded from
``APACHE_MODULES_DIR``, by default the ``modules`` directory of that httpd.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest


HOST_MODULES = ("mpm_event", "unixd", "authz_core")
RULES = """\
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_BODY "@contains blocked-body" "id:4101,phase:2,deny,status:403,log"
"""
CHUNKED = "Transfer-Encoding: chunked\r\n"
BOTH = "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n"
BOTH_REVERSED = "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n"


def chunked(body: bytes) -> bytes:
    return b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)


class ApacheUnreadRequestBodyHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        httpd = os.environ.get("APACHE_HTTPD")
        module = os.environ.get("APACHE_SECURITY_MODULE")
        if not httpd or not module:
            raise unittest.SkipTest("real host test requires APACHE_HTTPD and APACHE_SECURITY_MODULE")
        for path in (httpd, module):
            if not Path(path).is_file():
                raise RuntimeError(f"selected file does not exist: {path}")
        default_modules = Path(httpd).resolve().parent.parent / "modules"
        modules = Path(os.environ.get("APACHE_MODULES_DIR") or default_modules)
        built_in = subprocess.run([httpd, "-l"], check=True, capture_output=True,
                                  text=True, timeout=10).stdout
        directory = tempfile.TemporaryDirectory(prefix="apache-unread-body-",
                                                dir=os.environ.get("RUNNER_TEMP"))
        cls.addClassCleanup(directory.cleanup)
        work = Path(directory.name)
        work.chmod(0o755)
        documents = work / "documents"
        for location in ("plain", "limited"):
            (documents / location).mkdir(parents=True)
            (documents / location / "file.txt").write_bytes(b"static\n")
        (work / "rules.conf").write_text(RULES, encoding="utf-8")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        lines = [f'ServerRoot "{work}"']
        lines += [f'LoadModule {name}_module "{modules}/mod_{name}.so"'
                  for name in HOST_MODULES if f"mod_{name}.c" not in built_in
                  and f"{name.removeprefix('mpm_')}.c" not in built_in.split()]
        lines += [f'LoadModule security3_module "{module}"', "ServerName localhost",
                  f'PidFile "{work}/httpd.pid"', f'ErrorLog "{work}/error.log"',
                  f"Listen 127.0.0.1:{cls.port}", f'DocumentRoot "{documents}"',
                  f'<Directory "{documents}">', "  Require all granted", "</Directory>",
                  '<Location "/limited">', "  LimitRequestBody 1000", "</Location>",
                  "modsecurity on", f'modsecurity_rules_file "{work}/rules.conf"']
        if os.geteuid() == 0:
            lines += ["User nobody", f"Group {'nogroup' if cls.has_group('nogroup') else 'nobody'}"]
        configuration = work / "httpd.conf"
        configuration.write_text("\n".join(lines) + "\n", encoding="utf-8")
        cls.error_log = work / "error.log"
        with (work / "output.log").open("wb") as output:
            cls.process = subprocess.Popen([httpd, "-DFOREGROUND", "-f", str(configuration)],
                                           stdout=output, stderr=output)
        cls.addClassCleanup(cls.stop)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and cls.process.poll() is None:
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise AssertionError("httpd did not start:\n" + (work / "output.log").read_text())

    @staticmethod
    def has_group(name: str) -> bool:
        getent = shutil.which("getent")
        return bool(getent) and subprocess.run([getent, "group", name], check=False,
                                               capture_output=True, timeout=10).returncode == 0

    @classmethod
    def stop(cls) -> None:
        if cls.process.poll() is None:
            cls.process.terminate()
            try:
                cls.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                cls.process.kill()
                cls.process.wait(timeout=10)

    def statuses(self, method: str, path: str, framing: str, body: bytes) -> list[int]:
        """Send one request and return every status line received until close."""
        head = (f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                f"Content-Type: text/plain\r\n{framing}\r\n").encode("ascii")
        received = b""
        with socket.create_connection(("127.0.0.1", self.port), 10) as connection:
            connection.sendall(head + body)
            while data := connection.recv(65536):
                received += data
        return [int(status) for status in re.findall(rb"HTTP/1\.1 (\d{3}) ", received)]

    def assert_status(self, expected: int, path: str, framing: str, body: bytes) -> None:
        for method in ("GET", "POST"):
            with self.subTest(method=method, framing=framing):
                self.assertEqual(self.statuses(method, path, framing, body), [expected],
                                 self.error_log.read_text(errors="replace")[-2000:])

    def test_both_length_headers_do_not_fail_a_static_request(self) -> None:
        for framing in (BOTH, BOTH_REVERSED):
            self.assert_status(200, "/plain/file.txt", framing, chunked(b"hello"))

    def test_phase_two_inspects_a_body_the_handler_never_reads(self) -> None:
        body = b"a blocked-body b"
        self.assert_status(403, "/plain/file.txt", BOTH, chunked(body))
        self.assert_status(403, "/plain/file.txt", CHUNKED, chunked(body))
        self.assert_status(403, "/plain/file.txt", f"Content-Length: {len(body)}\r\n", body)

    def test_malformed_chunk_gets_one_bad_request_response(self) -> None:
        self.assert_status(400, "/plain/file.txt", BOTH, b"zz\r\nbroken")
        self.assert_status(400, "/plain/file.txt", CHUNKED, b"5\r\nhello\r\nzz\r\nbroken")

    def test_host_body_limit_keeps_its_own_status(self) -> None:
        body = b"y" * 2000
        self.assert_status(413, "/limited/file.txt", BOTH, chunked(body))
        self.assert_status(413, "/limited/file.txt", CHUNKED, chunked(body))
        self.assert_status(413, "/limited/file.txt", f"Content-Length: {len(body)}\r\n", body)


# Parent default discovery uses the one admitted active-case inventory.
if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
