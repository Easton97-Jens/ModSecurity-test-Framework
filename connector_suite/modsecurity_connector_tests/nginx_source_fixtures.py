"""Real NGINX connector helpers that several compiled source fixtures need."""
from __future__ import annotations

from pathlib import Path

from modsecurity_connector_tests.c_source_contract import function_definition
from modsecurity_test_framework.connector_context import source_path

NGX_STRLCHR = r'''
static u_char *ngx_strlchr(u_char *first, const u_char *last, u_char wanted) {
    for (; first < last; ++first) { if (*first == wanted) { return first; } }
    return NULL;
}
'''


def original_method_source(root: Path) -> str:
    """The actual lookup of the client's method, with the host helper it calls.

    The fixture's request type needs method_name, http_protocol, request_line,
    request_start and internal."""
    common = source_path("connectors/nginx/src/ngx_http_modsecurity_common.h", root=root)
    return NGX_STRLCHR + "static ngx_str_t\n" + function_definition(
        common.read_text(encoding="utf-8"), "ngx_http_modsecurity_original_method") + "\n"
