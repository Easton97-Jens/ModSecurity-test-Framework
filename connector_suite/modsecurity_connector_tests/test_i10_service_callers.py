"""Compiled productive MRC1 callers; controlled runtime/backend seams.

Socket bytes and callback results are observed here, not live proxy transport.
Mutation checks use external source copies and keep checkout assertions intact.
"""
from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import has_response_companion

ROOT = connector_root()

TRANSPORT = r'''
#include "common/runtime/response_companion_transport.c"
#include <assert.h>
static int raw, calls, failures;
static msconnector_error_code cause;
static int callback(msconnector_error *e) {
    ++calls;
    if (raw != 1) { msconnector_error_set(e, cause, "typed failure", "fixture"); }
    return raw;
}
static int claim(void *c, const char *h, msconnector_response_companion_backend_session *s, msconnector_error *e) {
    (void)h; s->opaque=c; return callback(e);
}
static int headers(void *c, const msconnector_response_companion_backend_session *s,
    const msconnector_response *r, msconnector_decision *d, msconnector_error *e) {
    (void)c; (void)s; (void)r; msconnector_decision_set_allow(d); return callback(e);
}
static int body(void *c, const msconnector_response_companion_backend_session *s,
    const unsigned char *b, size_t n, msconnector_error *e) {
    (void)c; (void)s; (void)b; (void)n; return callback(e);
}
static int eos(void *c, const msconnector_response_companion_backend_session *s,
    msconnector_decision *d, msconnector_error *e) {
    (void)c; (void)s; msconnector_decision_set_allow(d); return callback(e);
}
static int commit(void *c, const msconnector_response_companion_backend_session *s,
    int h, int b, msconnector_error *e) { (void)c; (void)s; (void)h; (void)b; return callback(e); }
static int outcome(void *c, const msconnector_response_companion_backend_session *s,
    const msconnector_response_companion_host_action *a, msconnector_error *e) {
    (void)c; (void)s; (void)a; return callback(e);
}
static int release(void *c, msconnector_response_companion_backend_session *s, msconnector_error *e) {
    (void)c; int r=callback(e); if (r==1) { s->opaque=NULL; } return r;
}
static int cancel(void *c, msconnector_response_companion_backend_session *s, int u, msconnector_error *e) {
    (void)u; return release(c,s,e);
}
static void fail(void *c, msconnector_response_companion_backend_session *s, msconnector_transaction_error_class f) {
    (void)c; assert(f != MSCONNECTOR_TRANSACTION_ERROR_NONE); ++failures; s->opaque=NULL;
    if (cause == MSCONNECTOR_ERROR_MODSECURITY_FAILURE) { assert(f == MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE); }
    if (cause == MSCONNECTOR_ERROR_PROTOCOL) { assert(f == MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL); }
    if (cause == MSCONNECTOR_ERROR_TIMEOUT) { assert(f == MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT); }
    if (cause == MSCONNECTOR_ERROR_RUNTIME_UNAVAILABLE) { assert(f == MSCONNECTOR_TRANSACTION_ERROR_ENGINE_UNAVAILABLE); }
}
int main(int argc, char **argv) {
    msconnector_response_companion_transport transport={0};
    response_companion_session_state state;
    response_companion_frame frame={0};
    msconnector_response_companion_transport_worker worker={0};
    unsigned char payload[128]={0}, header[12], reply[4096]={0};
    int pair[2], result; size_t size;
    assert(argc==4); raw=atoi(argv[2]); cause=(msconnector_error_code)atoi(argv[3]);
    transport.config.backend=(msconnector_response_companion_backend){
        .context=&transport,.allow_parallel_callbacks=1,.claim=claim,.process_response_headers=headers,
        .append_response_body_chunk=body,.finish_response_body=eos,.set_response_commit_state=commit,
        .record_host_action=outcome,.cancel=cancel,.release=release,.fail=fail};
    atomic_init(&transport.synchronization.backend_faulted,0);
    transport.config.operation_timeout_ms=1000U; transport.config.max_header_count=32U;
    transport.config.max_header_bytes=8192U;
    response_companion_reset_session_state(&state); state.claimed=1; state.session.opaque=&transport;
    state.response_headers=1; state.committed=1; state.has_decision=1;
    msconnector_decision_set_deny(&state.latest_decision,403,"stale-rule","stale");
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0); worker.transport=&transport; worker.socket_fd=pair[0];
    frame.payload=payload;
    if (strcmp(argv[1],"claim")==0) {
        state.claimed=0; state.session.opaque=NULL; memset(payload,'a',64U);
        frame.opcode=RESPONSE_COMPANION_CLAIM; frame.payload_size=64U;
        result=response_companion_handle_claim(&worker,&state,&frame);
    } else if (strcmp(argv[1],"headers")==0) {
        state.response_headers=0; state.committed=0;
        response_companion_write_u16(payload,200U); response_companion_write_u16(payload+2U,8U);
        memcpy(payload+4U,"HTTP/1.1",8U); frame.payload_size=14U;
        frame.opcode=RESPONSE_COMPANION_RESPONSE_HEADERS;
        result=response_companion_handle_headers(&worker,&state,&frame);
    } else if (strcmp(argv[1],"commit")==0) {
        state.committed=0; payload[0]=1; frame.payload_size=2U; frame.opcode=RESPONSE_COMPANION_COMMIT;
        result=response_companion_handle_commit(&worker,&state,&frame);
    } else if (strcmp(argv[1],"body")==0) {
        frame.payload_size=1U; frame.opcode=RESPONSE_COMPANION_RESPONSE_BODY;
        result=response_companion_handle_body(&worker,&state,&frame);
    } else if (strcmp(argv[1],"eos")==0) {
        frame.opcode=RESPONSE_COMPANION_RESPONSE_EOS;
        result=response_companion_handle_eos(&worker,&state,&frame);
    } else if (strcmp(argv[1],"outcome")==0) {
        frame.opcode=RESPONSE_COMPANION_OUTCOME; frame.payload_size=4U;
        payload[0]=MSCONNECTOR_DECISION_ACTION_DENY; response_companion_write_u16(payload+2U,403U);
        result=response_companion_handle_outcome(&worker,&state,&frame);
    } else if (strcmp(argv[1],"cancel")==0) {
        frame.opcode=RESPONSE_COMPANION_CANCEL; frame.payload_size=1U;
        result=response_companion_handle_cancel(&worker,&state,&frame);
    } else {
        state.response_eos=1; frame.opcode=RESPONSE_COMPANION_RELEASE;
        result=response_companion_handle_release(&worker,&state,&frame);
    }
    assert(calls==1); assert(recv(pair[1],header,sizeof(header),MSG_WAITALL)==12);
    size=response_companion_read_u32(header+8U); assert(size<=sizeof(reply));
    assert(recv(pair[1],reply,size,MSG_WAITALL)==(ssize_t)size);
    if (raw != 1) {
        assert(result==0 && reply[1]==1U);
        assert(response_companion_read_u16(reply+6U)==(unsigned int)cause);
        assert(state.session.opaque==NULL && failures==1);
        assert(strstr((char *)reply+12U,"stale-rule")==NULL);
        response_companion_abort_session(&transport,&state,MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR);
        assert(failures==1 && calls==1);
    } else { assert(result==1 && reply[1]==0U && failures==0); }
    close(pair[0]); close(pair[1]); return 0;
}
'''


@unittest.skipUnless(has_response_companion(ROOT),
                     "the bound Parent no longer has the response companion")
class ServiceCallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="i10-service-", dir=os.environ.get("RUNNER_TEMP"))
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        cls.transport = cls.compile(TRANSPORT, "transport")

    @classmethod
    def compile(cls, fixture, name, include_root=ROOT):
        source = cls.directory / f"{name}.c"
        binary = cls.directory / f"{name}.bin"
        source.write_text(fixture)
        command = shlex.split(os.environ.get("CC", "cc")) + [
            "-std=c17", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-I", str(include_root), "-I", str(ROOT), "-I", str(source_path('common/include', root=ROOT)),
            "-I", str(source_path('common/runtime', root=ROOT)), str(source),
        ]
        command += [str(p) for p in sorted((source_path('common/src', root=ROOT)).glob("*.c"))]
        command += [str(source_path('connectors/profile_registry.c', root=ROOT)), "-o", str(binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
        if result.returncode:
            raise AssertionError(result.stderr[-6000:])
        return binary

    def run_case(self, binary, *args, expected=0):
        result = subprocess.run([str(binary), *map(str, args)], capture_output=True, text=True, timeout=5, check=False)
        if expected == 0:
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        else:
            self.assertNotEqual(result.returncode, 0, "mutation unexpectedly passed")

    def test_mrc1_callbacks_propagate_typed_errors_and_cleanup_once(self):
        for operation in ("claim", "headers", "commit", "body", "eos", "outcome", "cancel", "release"):
            for cause in (12, 20, 15, 13, 4):
                for raw in (0, -1, 2):
                    with self.subTest(operation=operation, cause=cause, raw=raw):
                        self.run_case(self.transport, operation, raw, cause)

    def test_valid_mrc1_callbacks_still_acknowledge_success(self):
        for operation in ("claim", "headers", "commit", "body", "eos", "outcome", "cancel", "release"):
            self.run_case(self.transport, operation, 1, 12)

    def test_mutations_cannot_convert_errors_into_success(self):
        for relative, fixture, old, new, args in (
            ("common/runtime/response_companion_transport.c", TRANSPORT,
             "if (result == 1) {\n        return 1;", "if (result != 0) {\n        return 1;",
             ("body", -1, 12)),
            ("common/runtime/response_companion_transport.c", TRANSPORT,
             "case MSCONNECTOR_ERROR_MODSECURITY_FAILURE:\n        return MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE;",
             "case MSCONNECTOR_ERROR_MODSECURITY_FAILURE:\n        return MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR;",
             ("body", 0, 12)),
        ):
            with self.subTest(source=relative, args=args):
                mutation_root = self.directory / "mutated-transport"
                path = mutation_root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                text = (ROOT / relative).read_text()
                self.assertEqual(text.count(old), 1)
                path.write_text(text.replace(old, new, 1))
                binary = self.compile(fixture, mutation_root.name, mutation_root)
                self.run_case(binary, *args, expected=1)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
