"""Compiled HTX host-control regression seams."""
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_test_framework.storage import storage_root
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import function_definition, holds_responses

ROOT = connector_root()
PREAMBLE = r'''
#include "connectors/haproxy/src/haproxy_modsecurity_binding.h"
#include "msconnector/event_jsonl.h"
#include "msconnector/error.h"
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int replies,shutdowns,cleanups,events,phase_result,native_event_calls;
static msconnector_transaction_error_class failure=MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE;
struct stream {struct {short status;} *txn;};
struct haproxy_modsecurity_htx_filter_context {
 haproxy_modsecurity_transaction *transaction;
 struct {char transaction_id[128];int disabled,fail_closed,error_emitted,host_failure_applied;haproxy_modsecurity_decision error;} lifecycle;
 struct {int headers_seen,finished;} request;
 struct {int headers_seen,headers_committed;} response;
};
#define SF_ERR_KILLED 1
static void ha_warning(const char *format,...) {if(strcmp(format,"%s")==0){events++;}}
static void http_set_term_flags(struct stream *s){(void)s;}
static void *http_error_message(struct stream *s){(void)s;return NULL;}
static void http_reply_and_close(struct stream *s,short status,void *m){(void)s;(void)status;(void)m;replies++;}
static void stream_shutdown(struct stream *s,int flag){assert(s && flag==SF_ERR_KILLED);shutdowns++;}
/* Controlled sink/transport boundaries for this classification/reentry fixture.
 * Physical bytes and real host APIs are verified by the native physical event
 * and productive HTX host-caller fixtures, rather than claimed here. */
static int haproxy_modsecurity_htx_write_event(struct haproxy_modsecurity_htx_filter_context *ctx,const haproxy_modsecurity_decision *d){
 assert(ctx && d==&ctx->lifecycle.error && d->error_class!=MSCONNECTOR_TRANSACTION_ERROR_NONE);
 native_event_calls++;return 1;
}
static void haproxy_modsecurity_htx_abort_response_stream(struct stream *s){
 stream_shutdown(s,SF_ERR_KILLED);
}
static void haproxy_modsecurity_htx_request_snapshot_free(struct haproxy_modsecurity_htx_filter_context *ctx){(void)ctx;}
void haproxy_modsecurity_transaction_abort(haproxy_modsecurity_transaction *t){(void)t;cleanups++;}
void haproxy_modsecurity_transaction_abort_with_error(haproxy_modsecurity_transaction *t,msconnector_transaction_error_class e){(void)t;failure=e;cleanups++;}
msconnector_transaction_error_class haproxy_modsecurity_transaction_error(const haproxy_modsecurity_transaction *t){(void)t;return failure;}
const char *haproxy_modsecurity_transaction_id(const haproxy_modsecurity_transaction *t){(void)t;return "test-id";}
int haproxy_modsecurity_transaction_error_event_write_checked(haproxy_modsecurity_transaction *t,haproxy_modsecurity_decision *d,char *line,size_t n,msconnector_error *e){(void)t;return haproxy_modsecurity_error_event_write_checked(d,"test-id",line,n,e);}
int haproxy_modsecurity_transaction_finish_with_decision(haproxy_modsecurity_transaction *t,haproxy_modsecurity_decision *d){(void)t;d->error_class=failure;d->phase=5;return phase_result;}
'''
MAIN = r'''
#define CHECK(x) do{if(!(x)){fprintf(stderr,"failure line %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void) {
 struct {short status;} host={0};struct stream stream={.txn=(void *)&host};
 struct haproxy_modsecurity_htx_filter_context ctx={0};
 ctx.transaction=(void *)1;ctx.lifecycle.error.error_class=failure;
 CHECK(haproxy_modsecurity_htx_fail_closed_precommit(&stream,&ctx,"native")==-1);
 CHECK(haproxy_modsecurity_htx_fail_closed_precommit(&stream,&ctx,"native")==-1);
 CHECK(replies==1 && events==1 && native_event_calls==1 && cleanups==1);
 ctx=(struct haproxy_modsecurity_htx_filter_context){0};ctx.transaction=(void *)1;
 haproxy_modsecurity_htx_fail_closed_postcommit(&stream,&ctx,"native");
 haproxy_modsecurity_htx_fail_closed_postcommit(&stream,&ctx,"native");
 CHECK(shutdowns==1 && events==2 && native_event_calls==2 && cleanups==2);
 ctx=(struct haproxy_modsecurity_htx_filter_context){0};ctx.transaction=(void *)1;phase_result=1;
 CHECK(haproxy_modsecurity_htx_finish_context(&ctx)==1 && ctx.transaction==NULL && ctx.lifecycle.error.phase==5);
 return 0;
}
'''


class HaproxyHostNativeResultsTests(unittest.TestCase):
    def test_actual_htx_eos_never_downgrades_native_reject_or_engine_failure(self):
        source = source_path("connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c", root=ROOT).read_text()
        eos = function_definition(source, "haproxy_modsecurity_htx_finish_response")
        program = r'''
#include "haproxy_modsecurity_binding.h"
#include "msconnector/late_intervention.h"
#include <assert.h>
#include <sys/resource.h>
struct stream { int unused; };
struct http_msg { void *chn; };
struct haproxy_modsecurity_htx_filter_config { msconnector_config common_config; };
struct filter { struct haproxy_modsecurity_htx_filter_config *config; };
#define FLT_CONF(filter) ((filter)->config)
struct haproxy_modsecurity_htx_filter_context {
 haproxy_modsecurity_transaction *transaction;
 struct { int disabled, fail_closed; haproxy_modsecurity_decision error; } lifecycle;
 struct { int headers_seen, headers_committed, finished; } response;
};
static haproxy_modsecurity_decision requested;
static int native_calls, aborted, logged, finished;
/* Only a Parent that holds responses has a decision before the commitment. */
static int held;
__attribute__((unused)) static void haproxy_modsecurity_htx_apply_held_decision(struct stream *s,struct haproxy_modsecurity_htx_filter_context *ctx,const haproxy_modsecurity_decision *d) {(void)s;assert(!ctx->response.headers_committed && d->disruptive);++held;}
__attribute__((unused)) static void haproxy_modsecurity_htx_fail_closed_request_phase(struct stream *s,struct haproxy_modsecurity_htx_filter_context *ctx,const char *why) {(void)s;(void)why;ctx->lifecycle.fail_closed=1;++aborted;}
__attribute__((unused)) static void haproxy_modsecurity_htx_mark_quic_response_end(const struct stream *s,const struct http_msg *m) {(void)s;(void)m;}
static void unregister_data_filter(struct stream *s,void *c,struct filter *f) {(void)s;(void)c;(void)f;}
static void haproxy_modsecurity_htx_fail_closed_postcommit(struct stream *s,struct haproxy_modsecurity_htx_filter_context *ctx,const char *why) {(void)s;(void)why;ctx->lifecycle.fail_closed=1;++aborted;}
int haproxy_modsecurity_transaction_finish_response_body(haproxy_modsecurity_transaction *tx,haproxy_modsecurity_decision *out) {(void)tx;++native_calls;*out=requested;return 0;}
static void haproxy_modsecurity_htx_report_late_decision(const struct haproxy_modsecurity_htx_filter_config *cfg,struct haproxy_modsecurity_htx_filter_context *ctx,const haproxy_modsecurity_decision *d) {(void)cfg;(void)ctx;(void)d;++logged;}
static void haproxy_modsecurity_htx_abort_context(struct haproxy_modsecurity_htx_filter_context *ctx) {ctx->transaction=NULL;++finished;}
static void haproxy_modsecurity_htx_abort_response_stream(struct stream *s) {(void)s;++aborted;}
static int haproxy_modsecurity_htx_finish_context(struct haproxy_modsecurity_htx_filter_context *ctx) {ctx->transaction=NULL;++finished;return 0;}
/* ACTUAL EOS */
int main(void) {
 struct rlimit no_core={0,0};assert(setrlimit(RLIMIT_CORE,&no_core)==0);
 for (int mode=0;mode<=2;++mode) {
  for (int cause=0;cause<3;++cause) {
   struct haproxy_modsecurity_htx_filter_config cfg={0};
   struct haproxy_modsecurity_htx_filter_context ctx={0};
   struct filter filter={&cfg};struct stream stream={0};struct http_msg msg={0};
   cfg.common_config.phase4_mode=(enum msconnector_phase4_mode)mode;
   ctx.transaction=(void *)1;ctx.response.headers_seen=1;ctx.response.headers_committed=1;
   requested=(haproxy_modsecurity_decision){0};requested.phase=4;
   requested.disruptive=1;requested.status=403;
   requested.body_limit=cause==0;
   requested.error_class=cause==0?MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT:
     cause==2?MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE:MSCONNECTOR_TRANSACTION_ERROR_NONE;
   native_calls=aborted=logged=finished=0;
   int result=haproxy_modsecurity_htx_finish_response(&stream,&filter,&msg,&ctx);
   assert(native_calls==1 && ctx.response.finished);
   if (cause!=1 || mode==MSCONNECTOR_PHASE4_MODE_STRICT ||
       (OFF_ENFORCES && mode==MSCONNECTOR_PHASE4_MODE_OFF)) {
    assert(result==-1 && aborted==1 && ctx.lifecycle.fail_closed);
    if(cause!=1) assert(logged==0);
   } else {
    assert(result==1 && aborted==0 && !ctx.lifecycle.fail_closed);
    assert(logged==1 && finished==1);
   }
   if (OFF_ENFORCES) {
    /* Nothing is committed yet: every mode applies the decision itself. */
    ctx=(struct haproxy_modsecurity_htx_filter_context){0};
    ctx.transaction=(void *)1;ctx.response.headers_seen=1;
    native_calls=aborted=logged=held=0;
    assert(haproxy_modsecurity_htx_finish_response(&stream,&filter,&msg,&ctx)==1);
    assert(native_calls==1 && held==1 && aborted==0 && logged==0);
   }
  }
 }
 return 0;
}
'''
        off_enforces = holds_responses(ROOT)
        if off_enforces:
            eos = function_definition(source, "haproxy_modsecurity_htx_enforces_late_decision") + "\n" + eos
        program = program.replace("/* ACTUAL EOS */", f"#define OFF_ENFORCES {int(off_enforces)}\n/* ACTUAL EOS */")
        parent = Path(os.environ.get("TMPDIR") or os.environ["RUNNER_TEMP"])
        with tempfile.TemporaryDirectory(prefix="htx-eos-native-limit-", dir=parent) as temporary:
            directory = Path(temporary)
            for old_control in (False, True):
                selected = eos
                if old_control:
                    start = selected.index("    /* Native Reject and real processing failures")
                    end = selected.index("    haproxy_modsecurity_htx_report_late_decision", start)
                    selected = selected[:start] + selected[end:]
                fixture = directory / "eos.c"
                fixture.write_text(program.replace("/* ACTUAL EOS */", selected))
                binary = directory / ("old-eos" if old_control else "eos")
                command = shlex.split(os.environ.get("CC", "cc")) + [
                    "-std=c17", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT / "common/include"),
                    "-I", str(ROOT / "connectors/haproxy/src"), str(fixture),
                    str(ROOT / "common/src/late_intervention.c"), "-o", str(binary)]
                built = subprocess.run(command, capture_output=True, text=True, timeout=30)
                self.assertEqual(built.returncode, 0, built.stderr)
                observed = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5, cwd=directory)
                if old_control:
                    self.assertNotEqual(observed.returncode, 0, "old Safe native-limit downgrade survived")
                else:
                    self.assertEqual(observed.returncode, 0, observed.stderr)

    def test_host_error_reentry_applies_each_failure_once(self):
        parent = Path(os.environ.get("TMPDIR") or os.environ.get("RUNNER_TEMP") or str(storage_root("tmp")))
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="haproxy-host-native-", dir=parent) as temporary:
            directory = Path(temporary)
            htx = (source_path('connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c', root=ROOT)).read_text()
            binding = (source_path('connectors/haproxy/src/haproxy_modsecurity_binding.c', root=ROOT)).read_text()
            functions = [function_definition(binding, name) for name in ("contract_phase_from_decision", "haproxy_modsecurity_error_event_write_checked", "haproxy_modsecurity_error_event_write")]
            functions += [function_definition(htx, name) for name in ("haproxy_modsecurity_htx_abort_context", "haproxy_modsecurity_htx_finish_context", "haproxy_modsecurity_htx_error_phase", "haproxy_modsecurity_htx_report_error", "haproxy_modsecurity_htx_fail_closed_precommit", "haproxy_modsecurity_htx_fail_closed_postcommit")]
            fixture = directory / "fixture.c"
            fixture.write_text(PREAMBLE + "\n".join(functions) + MAIN)
            binary = directory / "fixture"
            args = shlex.split(os.environ.get("CC", "cc")) + ["-D_POSIX_C_SOURCE=200809L", "-std=c17", "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-Wl,--gc-sections", "-I", str(ROOT), "-I", str(source_path('common/include', root=ROOT)), "-I", str(source_path('common/runtime', root=ROOT)), str(fixture)] + [str(source_path('common/src', root=ROOT) / name) for name in ("block_statuses.c", "error.c", "decision.c", "intervention.c", "event.c", "event_jsonl.c", "json_escape.c", "http_status.c", "status.c", "transaction_state.c")] + ["-o", str(binary)]
            compiled = subprocess.run(args, capture_output=True, text=True, timeout=90)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            observed = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(observed.returncode, 0, observed.stderr)

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
