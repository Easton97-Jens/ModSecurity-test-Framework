"""Compile actual host decision selection with stale backend framing and output guards."""
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_test_framework.storage import storage_root
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import function_definition

ROOT = connector_root()
MODULE = source_path('connectors/lighttpd/module/mod_msconnector.c', root=ROOT)
PREAMBLE = r'''
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
typedef int handler_t;
enum {HANDLER_GO_ON,HANDLER_ERROR,HANDLER_FINISHED};
enum {MSCONNECTOR_ERROR_HOST_API_FAILURE};
typedef enum {MSCONNECTOR_DECISION_ACTION_DENY,MSCONNECTOR_DECISION_ACTION_REDIRECT} msconnector_decision_action;
typedef struct {int disruptive,status;const char *redirect_url;} msconnector_decision;
typedef struct {int code;} msconnector_error;
typedef struct {void *runtime;} plugin_data;
typedef struct {int technical_failed,api_failed,host_response_attempted,response_processed;void *transaction;} handler_ctx;
typedef struct {int http_status;struct {off_t bytes_out;} write_queue;
 int stale_length,stale_location,queued_body,resp_body_started,resp_body_finished;struct {void *errh;} conf;} request_st;
static int resets,actions,failures,identity_headers,locations;
#define HTTP_HEADER_LOCATION 1
#define CONST_STR_LEN(s) (s),(uint32_t)(sizeof(s)-1U)
static void http_header_response_set(request_st *r,int id,const char *name,uint32_t name_size,const char *value,uint32_t size){
 (void)r;assert(id==HTTP_HEADER_LOCATION && name_size==strlen(name) && size==strlen(value));++locations;
}
static int msconnector_decision_is_redirect(const msconnector_decision *d){return d->status>=300 && d->status<=399;}
static int mod_msconnector_emit_host_transaction_id(request_st *r,const plugin_data *p,const handler_ctx *c){(void)r;(void)p;(void)c;++identity_headers;return 1;}
static int msconnector_decision_is_disruptive(const msconnector_decision *d){return d->disruptive;}
static int msconnector_decision_http_status(const msconnector_decision *d){return d->status;}
static void msconnector_error_init(msconnector_error *e){e->code=0;}
static const char *msconnector_error_code_name(int code){(void)code;return "test";}
static handler_t http_status_set_err(request_st *r,int status){r->http_status=status;return HANDLER_FINISHED;}
static handler_t http_status_set_err_fin(request_st *r,int status){r->resp_body_finished=1;return http_status_set_err(r,status);}
static void http_response_reset(request_st *r){++resets;r->http_status=0;r->stale_length=0;r->stale_location=0;r->queued_body=0;r->resp_body_started=0;}
static handler_t mod_msconnector_fail_request(request_st *r,void *runtime,handler_ctx *c,int code){
 (void)r;(void)runtime;(void)c;(void)code;++failures;return HANDLER_ERROR;
}
static int msconnector_runtime_transaction_record_host_action(void *tx,const msconnector_decision *d,int action,int status,const char *transport,int aborted,msconnector_error *error){
 (void)tx;(void)d;(void)transport;(void)error;assert(!aborted && (action==MSCONNECTOR_DECISION_ACTION_REDIRECT ? status==302 && locations==1 : status==403 && !locations));++actions;return 1;
}
static void log_error(void *errh,const char *file,int line,const char *message,...){(void)errh;(void)file;(void)line;(void)message;}
'''
MAIN = r'''
int main(int argc,char **argv){
 assert(argc==2);int mode=atoi(argv[1]);plugin_data p={0};handler_ctx c={.transaction=&c,.response_processed=1};
 request_st r={.http_status=200,.stale_length=33,.stale_location=1,.queued_body=7,.resp_body_started=1};
 msconnector_decision d={.disruptive=1,.status=mode==1?302:403};
 if(mode==2)r.write_queue.bytes_out=1;
 if(mode==3)c.response_processed=0;
 if(mode==4)d.disruptive=0;
 /* A redirect needs a target that stays inside one header line. */
 if(mode==5){d.status=302;d.redirect_url="/blocked";}
 if(mode==6){d.status=302;d.redirect_url="/blocked\r\nX-Injected: 1";}
 handler_t result=mod_msconnector_apply_decision(&r,&p,&c,&d);
 if(mode==2){assert(result==HANDLER_ERROR && failures==1 && resets==0 && actions==0 && r.http_status==200);}
 else if(mode==4){assert(result==HANDLER_GO_ON && resets==0 && actions==0);}
 else {assert(result==HANDLER_FINISHED && r.http_status==(mode==5?302:403) && locations==(mode==5) && actions==1 && c.host_response_attempted);
  assert(resets==(mode==3?0:1));
  assert(r.resp_body_finished==(mode==3?0:1));
  assert(identity_headers==(mode==3?0:1));
  if(mode!=3)assert(!r.stale_length && !r.stale_location && !r.queued_body && !r.resp_body_started);
 }
 return 0;
}
'''

class PrecommitResponseReplacementTests(unittest.TestCase):
    def compile_hook(self, directory, mutation=None):
        source = MODULE.read_text()
        hook = "static handler_t mod_msconnector_apply_decision(" + source.split(
            "static handler_t mod_msconnector_apply_decision(", 1)[1].split("\n/*", 1)[0]
        # Newer Products answer a redirect rule with its target.
        self.redirects = "mod_msconnector_select_decision_status(" in hook
        if self.redirects:
            hook = function_definition(source, "mod_msconnector_select_decision_status") + "\n" + hook
        if mutation == "injection":
            hook = hook.replace('strpbrk(decision->redirect_url, "\\r\\n") == NULL', "1")
        if mutation == "reset":
            hook = hook.replace("http_response_reset(r);", "(void)r;")
        if mutation == "finish":
            hook = hook.replace("http_status_set_err_fin(r, status)", "http_status_set_err(r, status)")
        if mutation == "commit":
            hook = hook.replace("if (r->write_queue.bytes_out > 0)", "if (0)")
        program = Path(directory) / (str(mutation) + ".c")
        program.write_text(PREAMBLE + hook + MAIN)
        binary = program.with_suffix("")
        result = subprocess.run(["cc", "-std=c17", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", str(program), "-o", str(binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return binary

    def test_real_decision_clears_backend_state_and_rejects_committed_replacement(self):
        parent = os.environ.get("TMP_ROOT") or os.environ.get("RUNNER_TEMP") or str(storage_root())
        with tempfile.TemporaryDirectory(prefix="lighttpd-precommit-", dir=parent) as directory:
            binary = self.compile_hook(directory)
            for mode in range(7 if self.redirects else 5):
                result = subprocess.run([str(binary), str(mode)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, f"mode={mode}: {result.stderr}")
            mutations = [("reset", 0), ("reset", 1), ("commit", 2), ("finish", 1)]
            if self.redirects:
                mutations += [("reset", 5), ("injection", 6)]
            for mutation, mode in mutations:
                binary = self.compile_hook(directory, mutation)
                result = subprocess.run([str(binary), str(mode)], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0, mutation)


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
