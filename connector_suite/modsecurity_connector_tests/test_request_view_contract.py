"""Rules must see the same request on every host.

HTTP/2, HTTP/3 and absolute-form requests carry the scheme and the authority in
the host's URI. A path rule must match all the same, REQUEST_FILENAME must not
start with "http://", the server address must not come from the Host header, and
RESPONSE_PROTOCOL must read "HTTP/<version>". Apache's part of this contract is
compiled against APR in test_apache_i12_mapper.
"""
from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import function_definition, holds_responses

ROOT = connector_root()
HAPROXY = "connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c"

# The parser stand-in returns what HAProxy 3.2's http_parse_path() returns: all
# text after the authority, or nothing if the authority ends the URI.
HAPROXY_PREAMBLE = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define HAPROXY_MODSECURITY_HTX_MAX_URI_BYTES 64U
#define HTX_SL_F_HAS_SCHM 1U
enum { HTTP_METH_OPTIONS, HTTP_METH_GET };
struct ist { char *ptr; size_t len; };
struct htx_sl { unsigned int flags; struct { struct { int meth; } req; } info; const char *uri; };
struct http_uri_parser { struct ist uri; };
static struct ist ist(const char *text) { return (struct ist){(char *)text, strlen(text)}; }
static struct ist htx_sl_req_uri(const struct htx_sl *sl) { return ist(sl->uri); }
static struct http_uri_parser http_uri_parser_init(struct ist uri) { return (struct http_uri_parser){uri}; }
static struct ist http_parse_path(struct http_uri_parser *parser) {
    char *authority = strstr(parser->uri.ptr, "://");
    assert(authority != NULL);
    return ist(authority + 3 + strcspn(authority + 3, "/?#"));
}
'''
HAPROXY_MAIN = r'''
static void expect(unsigned int flags, int method, const char *uri, const char *expected) {
    const struct htx_sl sl = {flags, {{method}}, uri};
    char *target = haproxy_modsecurity_htx_dup_request_target(&sl);
    assert(target != NULL && strcmp(target, expected) == 0);
    free(target);
}
int main(void) {
    expect(0U, HTTP_METH_GET, "/a?b=c", "/a?b=c");
    expect(0U, HTTP_METH_GET, "/go?to=http://other.test/x", "/go?to=http://other.test/x");
    expect(HTX_SL_F_HAS_SCHM, HTTP_METH_GET, "https://host:8443/a/%2541?b=c", "/a/%2541?b=c");
    expect(HTX_SL_F_HAS_SCHM, HTTP_METH_GET, "http://host", "/");
    expect(HTX_SL_F_HAS_SCHM, HTTP_METH_GET, "http://host?b=c", "/?b=c");
    expect(HTX_SL_F_HAS_SCHM, HTTP_METH_OPTIONS, "http://host", "*");
    return 0;
}
'''


@unittest.skipUnless(holds_responses(ROOT), "this Connector has the earlier request view")
class RequestViewContract(unittest.TestCase):
    def source(self, name: str) -> str:
        return source_path(name, root=ROOT).read_text(encoding="utf-8")

    def test_haproxy_passes_the_path_of_an_absolute_uri(self):
        compiler = shutil.which(os.environ.get("CC", "cc"))
        if compiler is None:
            self.skipTest("a C compiler is required")
        source = self.source(HAPROXY)
        program = "\n".join((HAPROXY_PREAMBLE, *(function_definition(source, name) for name in (
            "haproxy_modsecurity_htx_dup_ist", "haproxy_modsecurity_htx_dup_request_target")),
            HAPROXY_MAIN))
        with tempfile.TemporaryDirectory(prefix="request-view-", dir=os.environ.get("RUNNER_TEMP")) as directory:
            unit, binary = Path(directory) / "target.c", Path(directory) / "target"
            unit.write_text(program, encoding="utf-8")
            subprocess.run([compiler, "-std=c17", "-Wall", "-Wextra", "-Werror", str(unit), "-o", str(binary)],
                           check=True, timeout=60)
            subprocess.run([str(binary)], check=True, timeout=10)
        capture = function_definition(source, "haproxy_modsecurity_htx_capture_request_headers")
        self.assertIn("ctx->request.uri = haproxy_modsecurity_htx_dup_request_target(sl);", capture)

    def test_haproxy_configuration_check_covers_rules_and_filter_order(self):
        source = self.source(HAPROXY)
        self.assertIn(".check = haproxy_modsecurity_htx_filter_check,", source)
        check = function_definition(source, "haproxy_modsecurity_htx_filter_check")
        self.assertIn("haproxy_modsecurity_htx_load_engine(config)", check)
        self.assertIn("haproxy_modsecurity_engine_destroy(config->engine);", check)
        # Behind the compression filter, Phase 4 would only get compressed bytes.
        self.assertIn("previous->id == http_comp_flt_id", check)

    def test_lighttpd_server_address_ignores_the_host_header(self):
        mapper = self.source("connectors/lighttpd/src/lighttpd_modsecurity_mapper.c")
        mapped = function_definition(mapper, "lighttpd_modsecurity_map_request")
        self.assertIn("source.server.address = map_server_address(request->con, storage);", mapped)
        self.assertNotIn("server_name", mapped)
        self.assertIn("getsockname(con->fd,", function_definition(mapper, "map_server_address"))

    def test_response_protocol_has_one_spelling(self):
        haproxy = function_definition(self.source(HAPROXY), "haproxy_modsecurity_htx_process_response_headers")
        self.assertIn('"HTTP/%s", ctx->request.http_version', haproxy)
        runtime = function_definition(self.source("common/runtime/msconnector_runtime_engine.c"),
                                      "native_process_response_headers")
        self.assertIn('"HTTP/%s"', runtime)
        self.assertRegex(runtime, r"msc_process_response_headers\(native->transaction, response->status,\s*protocol\)")
        for name in ("connectors/apache/src/msc_filters.c",
                     "connectors/nginx/src/ngx_http_modsecurity_header_filter.c"):
            with self.subTest(source=name):
                source = self.source(name)
                self.assertIn('"HTTP/2.0"', source)
                self.assertIsNone(re.search(r'"HTTP [0-9]', source))


if __name__ == "__main__":
    unittest.main()
