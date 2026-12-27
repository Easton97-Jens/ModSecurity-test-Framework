"""Execute the productive NGINX header iterator against linked-list boundaries."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root, source_path

from modsecurity_connector_tests.c_source_contract import function_definition

ROOT = connector_root()
COMMON = source_path("connectors/nginx/src/ngx_http_modsecurity_common.h", root=ROOT)

PREAMBLE = r"""
#include <stddef.h>
#include <stdio.h>
#include <string.h>
typedef unsigned long ngx_uint_t;
typedef struct { const char *name; int identity; } ngx_table_elt_t;
typedef struct ngx_list_part_s ngx_list_part_t;
struct ngx_list_part_s {
    void *elts;
    ngx_uint_t nelts;
    ngx_list_part_t *next;
};
"""

HARNESS = r"""
static int traverse(const ngx_list_part_t *first,
    ngx_table_elt_t *const *expected, size_t count)
{
    const ngx_list_part_t *part = first;
    ngx_table_elt_t *data = part->elts;
    ngx_uint_t index = 0;
    for (size_t position = 0; position < count; ++position) {
        ngx_table_elt_t *actual = ngx_http_modsecurity_next_header(
            &part, &data, &index);
        if (actual != expected[position]) {
            fprintf(stderr, "wrong header at position %zu\n", position);
            return 1;
        }
    }
    for (int repeat = 0; repeat < 3; ++repeat) {
        if (ngx_http_modsecurity_next_header(&part, &data, &index) != NULL) {
            fputs("iterator returned a header after exhaustion\n", stderr);
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    ngx_table_elt_t headers[] = {{"one", 1}, {"two", 2}, {"three", 3}};
    ngx_table_elt_t duplicates[] = {{"X-Repeat", 1}, {"X-Repeat", 2}};
    ngx_table_elt_t *ordered[] = {&headers[0], &headers[1], &headers[2]};
    ngx_table_elt_t *repeated[] = {&duplicates[0], &duplicates[1]};
    ngx_list_part_t tail = {&headers[2], 1, NULL};
    ngx_list_part_t middle = {&headers[1], 1, &tail};
    ngx_list_part_t first = {headers, 1, &middle};
    ngx_list_part_t empty = {NULL, 0, NULL};
    if (argc != 2) return 2;
    if (strcmp(argv[1], "empty") == 0) return traverse(&empty, NULL, 0);
    if (strcmp(argv[1], "single") == 0) {
        first.nelts = 3;
        first.next = NULL;
        return traverse(&first, ordered, 3);
    }
    if (strcmp(argv[1], "chained") == 0) return traverse(&first, ordered, 3);
    if (strcmp(argv[1], "empty-parts") == 0) {
        ngx_list_part_t empty_tail = {NULL, 0, NULL};
        ngx_list_part_t empty_middle = {NULL, 0, &middle};
        ngx_list_part_t empty_first = {NULL, 0, &first};
        first.next = &empty_middle;
        tail.next = &empty_tail;
        return traverse(&empty_first, ordered, 3);
    }
    if (strcmp(argv[1], "duplicates") == 0) {
        first.elts = duplicates;
        middle.elts = &duplicates[1];
        middle.next = NULL;
        return traverse(&first, repeated, 2);
    }
    if (strcmp(argv[1], "exhausted") == 0) {
        const ngx_list_part_t *part = &first;
        ngx_table_elt_t *data = headers;
        ngx_uint_t index = first.nelts;
        ngx_table_elt_t *expected[] = {&headers[1], &headers[2]};
        if (ngx_http_modsecurity_next_header(&part, &data, &index) != expected[0]
            || part != &middle || index != 1) return 1;
        if (ngx_http_modsecurity_next_header(&part, &data, &index) != expected[1]
            || part != &tail || index != 1) return 1;
        for (int repeat = 0; repeat < 3; ++repeat) {
            if (ngx_http_modsecurity_next_header(&part, &data, &index) != NULL
                || part != &tail || index != 1) return 1;
        }
        return 0;
    }
    return 2;
}
"""


class NginxHeaderIterationContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(
            prefix="nginx-header-iterator-", dir=os.environ.get("RUNNER_TEMP")
        )
        cls.addClassCleanup(cls.temporary.cleanup)
        directory = Path(cls.temporary.name)
        definition = function_definition(
            COMMON.read_text(encoding="utf-8"), "ngx_http_modsecurity_next_header"
        )
        fixture = directory / "iterator.c"
        fixture.write_text(
            PREAMBLE + "\nstatic ngx_table_elt_t *\n" + definition + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = directory / "iterator"
        compiled = subprocess.run(
            shlex.split(os.environ.get("CC", "cc"))
            + ["-std=c17", "-Wall", "-Wextra", "-Werror", str(fixture), "-o", str(cls.binary)],
            check=False, capture_output=True, text=True, timeout=30,
        )
        if compiled.returncode:
            raise AssertionError(compiled.stderr[-6000:])

    def probe(self, scenario):
        result = subprocess.run(
            [str(self.binary), scenario], check=False,
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_list_is_exhausted(self):
        self.probe("empty")

    def test_single_part_preserves_header_order(self):
        self.probe("single")

    def test_chained_parts_preserve_header_order(self):
        self.probe("chained")

    def test_empty_leading_middle_and_trailing_parts_are_skipped(self):
        self.probe("empty-parts")

    def test_duplicate_names_remain_distinct_headers(self):
        self.probe("duplicates")

    def test_consumed_part_advances_and_exhaustion_stays_stable(self):
        self.probe("exhausted")


# Parent default discovery uses the one admitted active-case inventory.
if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == "__main__":
    unittest.main()
