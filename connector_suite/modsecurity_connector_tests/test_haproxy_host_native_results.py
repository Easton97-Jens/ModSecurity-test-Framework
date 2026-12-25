"""Compiled HTX host-control and SPOP owner bridge regression seams."""
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_test_framework.storage import storage_root
from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import read_runtime_source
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
#include "connectors/haproxy/src/haproxy_spop_response_companion_backend.h"
#include "msconnector/event_jsonl.h"
#include "msconnector/error.h"
#include <assert.h>
#include <pthread.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int replies,shutdowns,cleanups,events,phase_result,decisions,native_calls;
static int native_event_calls,outcome_events,outcome_records;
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
static void haproxy_modsecurity_htx_companion_cancel_and_close(struct haproxy_modsecurity_htx_filter_context *ctx,const msconnector_error *e){(void)ctx;(void)e;}
static void haproxy_modsecurity_htx_request_snapshot_free(struct haproxy_modsecurity_htx_filter_context *ctx){(void)ctx;}
void haproxy_modsecurity_transaction_abort(haproxy_modsecurity_transaction *t){(void)t;cleanups++;}
void haproxy_modsecurity_transaction_abort_with_error(haproxy_modsecurity_transaction *t,msconnector_transaction_error_class e){(void)t;failure=e;cleanups++;}
msconnector_transaction_error_class haproxy_modsecurity_transaction_error(const haproxy_modsecurity_transaction *t){(void)t;return failure;}
const char *haproxy_modsecurity_transaction_id(const haproxy_modsecurity_transaction *t){(void)t;return "test-id";}
int haproxy_modsecurity_transaction_error_event_write_checked(haproxy_modsecurity_transaction *t,haproxy_modsecurity_decision *d,char *line,size_t n,msconnector_error *e){(void)t;return haproxy_modsecurity_error_event_write_checked(d,"test-id",line,n,e);}
int haproxy_modsecurity_transaction_finish_with_decision(haproxy_modsecurity_transaction *t,haproxy_modsecurity_decision *d){(void)t;native_calls++;d->error_class=failure;d->phase=5;return phase_result;}
int haproxy_modsecurity_transaction_claim_response_companion(haproxy_modsecurity_transaction *t){(void)t;native_calls++;return phase_result;}
int haproxy_modsecurity_transaction_process_response_headers(haproxy_modsecurity_transaction *t,const haproxy_modsecurity_response *r,haproxy_modsecurity_decision *d){(void)t;(void)r;native_calls++;d->error_class=failure;return phase_result;}
int haproxy_modsecurity_transaction_append_response_body_chunk(haproxy_modsecurity_transaction *t,const unsigned char *b,unsigned int n,haproxy_modsecurity_decision *d){(void)t;(void)b;(void)n;native_calls++;d->error_class=failure;return phase_result;}
int haproxy_modsecurity_transaction_finish_response_body(haproxy_modsecurity_transaction *t,haproxy_modsecurity_decision *d){(void)t;native_calls++;d->error_class=failure;return phase_result;}
int haproxy_modsecurity_transaction_set_response_commit_state(haproxy_modsecurity_transaction *t,int h,int b){(void)t;(void)h;(void)b;native_calls++;return phase_result;}
int haproxy_modsecurity_transaction_record_response_companion_outcome(haproxy_modsecurity_transaction *t,msconnector_decision_action a,const char *r,int s,int b){(void)t;(void)a;(void)r;(void)s;(void)b;native_calls++;if(phase_result==0)outcome_records++;return phase_result;}
#define SPOP_BRIDGE_MAX_HEADERS 4
typedef struct {FILE *decision_log;pthread_mutex_t decision_log_lock;int decision_log_lock_initialized;msconnector_error decision_log_error;struct {char decision_log[128];} config;} agent_state;
typedef struct {
 haproxy_spop_response_companion_owner_command command;
 haproxy_modsecurity_transaction *transaction;
 haproxy_modsecurity_header headers[4];
 agent_state *state;
 int success,transaction_consumed,error_event_attempted;
 msconnector_error error;
 msconnector_decision decision;
 char transaction_id[128];
} spop_bridge_task_context;

static int spop_bridge_outcome_event_write(spop_bridge_task_context *c){
 assert(c && c->transaction && c->command.decision && !c->transaction_consumed);
 assert(c->command.decision->phase==MSCONNECTOR_PHASE_RESPONSE_HEADERS);
 assert(outcome_records==outcome_events+1);
 outcome_events++;return 1;
}
static int set_bridge_native_decision(spop_bridge_task_context *c,const haproxy_modsecurity_decision *d){(void)c;(void)d;decisions++;return 1;}
'''
MAIN = r'''
#define CHECK(x) do{if(!(x)){fprintf(stderr,"failure line %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(int argc,char **argv) {
 (void)argc;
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
 agent_state state={0};state.decision_log=fopen(argv[1],"w+");CHECK(state.decision_log);CHECK(pthread_mutex_init(&state.decision_log_lock,NULL)==0);state.decision_log_lock_initialized=1;
 msconnector_response response={0};
 for(int kind=0;kind<2;kind++) {
  failure=kind?MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT:MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE;
  for(int op=HAPROXY_SPOP_RESPONSE_COMPANION_RESPONSE_HEADERS;op<=HAPROXY_SPOP_RESPONSE_COMPANION_RESPONSE_EOS;op++) {
   spop_bridge_task_context context={0};context.state=&state;context.transaction=(void *)1;context.command.operation=op;context.command.response=&response;
   int before=native_calls;run_spop_bridge_task(&context);
   CHECK(!context.success && native_calls==before+1 && decisions==0);
   CHECK(context.error.code==(kind?MSCONNECTOR_ERROR_BODY_TOO_LARGE:MSCONNECTOR_ERROR_MODSECURITY_FAILURE));
  }
 }
 spop_bridge_task_context context={0};context.state=&state;context.transaction=(void *)1;context.command.operation=HAPROXY_SPOP_RESPONSE_COMPANION_FAIL;context.command.error_class=MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL;
 run_spop_bridge_task(&context);CHECK(context.success && context.transaction_consumed && failure==MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL);
 phase_result=0;context=(spop_bridge_task_context){0};context.state=&state;context.transaction=(void *)1;context.command.operation=HAPROXY_SPOP_RESPONSE_COMPANION_RESPONSE_HEADERS;context.command.response=&response;
 run_spop_bridge_task(&context);CHECK(context.success && decisions==2);
 /* OUTCOME must cross its controlled event boundary while the native owner
  * remains held, after recording the native outcome and before RELEASE. */
 msconnector_decision outcome_decision;msconnector_decision_set_deny(&outcome_decision,403,NULL,"controlled");
 outcome_decision.phase=MSCONNECTOR_PHASE_RESPONSE_HEADERS;
 context=(spop_bridge_task_context){0};context.state=&state;context.transaction=(void *)1;
 context.command.operation=HAPROXY_SPOP_RESPONSE_COMPANION_OUTCOME;
 context.command.decision=&outcome_decision;
 int before_outcome_native=native_calls,before_outcome_decisions=decisions;
 run_spop_bridge_task(&context);
 CHECK(context.success && !context.transaction_consumed && outcome_events==1);
 CHECK(native_calls==before_outcome_native+1 && decisions==before_outcome_decisions+1);
 /* Real terminal caller must propagate a real buffered flush failure once. */
 int descriptor=fileno(state.decision_log),saved=dup(descriptor);CHECK(saved>=0);
 CHECK(close(descriptor)==0);context=(spop_bridge_task_context){0};context.state=&state;context.transaction=(void *)1;
 context.command.operation=HAPROXY_SPOP_RESPONSE_COMPANION_FAIL;context.command.error_class=MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL;
 int before_cleanups=cleanups;run_spop_bridge_task(&context);
 CHECK(!context.success && context.transaction_consumed && cleanups==before_cleanups+1);
 CHECK(context.error.code==MSCONNECTOR_ERROR_IO && state.decision_log_error.code==MSCONNECTOR_ERROR_IO);
 CHECK(dup2(saved,descriptor)==descriptor);CHECK(close(saved)==0);clearerr(state.decision_log);
 long failed_size=ftell(state.decision_log);CHECK(failed_size>=0);
 haproxy_modsecurity_decision d={.error_class=MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL};
 CHECK(!spop_bridge_error_event_write(&context,&d));CHECK(ftell(state.decision_log)==failed_size);
 context=(spop_bridge_task_context){0};context.state=&state;context.transaction=(void *)1;
 context.command.operation=HAPROXY_SPOP_RESPONSE_COMPANION_RESPONSE_HEADERS;context.command.response=&response;
 int before_native=native_calls,before_decisions=decisions;run_spop_bridge_task(&context);
 CHECK(!context.success && context.error.code==MSCONNECTOR_ERROR_IO && native_calls==before_native && decisions==before_decisions);
 context.command.operation=HAPROXY_SPOP_RESPONSE_COMPANION_RELEASE;before_cleanups=cleanups;run_spop_bridge_task(&context);
 CHECK(!context.success && context.transaction_consumed && cleanups==before_cleanups+1 && native_calls==before_native);
 CHECK(ftell(state.decision_log)==failed_size);
 CHECK(fclose(state.decision_log)==0);CHECK(pthread_mutex_destroy(&state.decision_log_lock)==0);
 FILE *persisted=fopen(argv[1],"r");CHECK(persisted && fseek(persisted,0,SEEK_END)==0);
 CHECK(ftell(persisted)==failed_size);CHECK(fclose(persisted)==0);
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
 struct { int mode; } companion;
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
__attribute__((unused)) static int haproxy_modsecurity_htx_finish_companion_response(struct stream *s,struct filter *f,struct http_msg *m,struct haproxy_modsecurity_htx_filter_context *c) {(void)s;(void)f;(void)m;(void)c;return -1;}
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

    def test_host_error_reentry_and_bridge_error_classification(self):
        parent = Path(os.environ.get("TMPDIR") or os.environ.get("RUNNER_TEMP") or str(storage_root("tmp")))
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="haproxy-host-native-", dir=parent) as temporary:
            directory = Path(temporary)
            htx = (source_path('connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c', root=ROOT)).read_text()
            spop = read_runtime_source(ROOT)
            binding = (source_path('connectors/haproxy/src/haproxy_modsecurity_binding.c', root=ROOT)).read_text()
            functions = [function_definition(binding, name) for name in ("contract_phase_from_decision", "haproxy_modsecurity_error_event_write_checked", "haproxy_modsecurity_error_event_write")]
            functions += [function_definition(htx, name) for name in ("haproxy_modsecurity_htx_abort_context", "haproxy_modsecurity_htx_finish_context", "haproxy_modsecurity_htx_error_phase", "haproxy_modsecurity_htx_report_error", "haproxy_modsecurity_htx_fail_closed_precommit", "haproxy_modsecurity_htx_fail_closed_postcommit")]
            functions += [function_definition(spop, name) for name in ("spop_bridge_error_event_flush", "spop_bridge_error_event_write", "spop_bridge_terminal_error", "run_spop_bridge_native_operation", "spop_bridge_operation_error", "spop_bridge_error_code", "record_spop_bridge_operation_failure", "spop_bridge_sink_ready", "run_spop_bridge_task")]
            fixture = directory / "fixture.c"
            fixture.write_text(PREAMBLE + "\n".join(functions) + MAIN)
            binary = directory / "fixture"
            args = shlex.split(os.environ.get("CC", "cc")) + ["-D_POSIX_C_SOURCE=200809L", "-pthread", "-std=c17", "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-Wl,--gc-sections", "-I", str(ROOT), "-I", str(source_path('common/include', root=ROOT)), "-I", str(source_path('common/runtime', root=ROOT)), str(fixture)] + [str(source_path('common/src', root=ROOT) / name) for name in ("block_statuses.c", "error.c", "decision.c", "intervention.c", "event.c", "event_jsonl.c", "json_escape.c", "http_status.c", "status.c", "transaction_state.c")] + ["-o", str(binary)]
            compiled = subprocess.run(args, capture_output=True, text=True, timeout=90)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            observed = subprocess.run([str(binary), str(directory / "events.jsonl")], capture_output=True, text=True, timeout=10)
            self.assertEqual(observed.returncode, 0, observed.stderr)

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
