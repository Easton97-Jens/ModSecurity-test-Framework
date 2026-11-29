"""Exercise classic-route admission before either listener is created."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_connector_tests.c_source_contract import function_definition


class MRC1StrictAdmission(unittest.TestCase):
    def test_route_and_config_check_apply_profile(self):
        root = connector_root()
        route = source_path(
            "connectors/traefik/src/traefik_forwardauth_service_main.c", root=root
        ).read_text()
        service = source_path(
            "common/runtime/http_authorization_service.c", root=root
        ).read_text()
        harness = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define AUTH_ERROR_SIZE 512
#define MSCONNECTOR_TRAEFIK_PROVENANCE_HEADER "provenance"
typedef struct { int strict_post_commit_action; } msconnector_transaction_profile;
typedef struct { int strict; } msconnector_runtime;
typedef struct { const char *connector_name, *integration_mode;
 const msconnector_transaction_profile *transaction_profile;
} msconnector_http_authorization_profile;
typedef struct { int (*claim)(void); void *userdata; const char *token_header;
 int (*complete)(void); } msconnector_http_authorization_trusted_binding;
typedef struct { int check_config; const char *config_path;
 const msconnector_http_authorization_trusted_binding *trusted_binding; } authorization_cli;
static msconnector_transaction_profile registry = {1};
static msconnector_http_authorization_profile traefik_forwardauth_profile = {"traefik", "forwardAuth", NULL};
static int traefik_response_companion;
static int listeners, destroys, profiles, integrations;
static msconnector_runtime instance;
static int msconnector_traefik_provenance_claim(void) { return 1; }
static int msconnector_traefik_provenance_complete(void) { return 1; }
static int traefik_confirm_response_companion(void) { return 1; }
static int msconnector_runtime_create(const char *name, const char *config,
 msconnector_runtime **runtime, char *error, size_t size) {
 (void)name;
 if (strcmp(config,"invalid") == 0) {
  if (error != NULL && size > 0U)
   snprintf(error,size,"invalid config\r\nforged log\033[31m");
  return 0;
 }
 instance.strict = strcmp(config,"strict") == 0; *runtime=&instance; return 1;
}
static int msconnector_runtime_set_event_integration_mode(msconnector_runtime *r,
 const char *mode) { assert(r == &instance); assert(strcmp(mode,"forwardAuth") == 0); ++integrations; return 1; }
static int msconnector_runtime_set_transaction_profile(msconnector_runtime *r,
 const msconnector_transaction_profile *p) { ++profiles; return p && (!r->strict || p->strict_post_commit_action); }
static void msconnector_runtime_destroy(msconnector_runtime **r) { ++destroys; *r=NULL; }
static const msconnector_transaction_profile *msconnector_profile_registry_find(const char *name) {
 assert(strcmp(name,"traefik-forwardauth")==0); return &registry;
}
static int validate_profile(const msconnector_http_authorization_profile *p) { return p && p->transaction_profile; }
static int parse_cli(int argc,char **argv,authorization_cli *cli) {
 memset(cli,0,sizeof(*cli));
 for(int i=1;i<argc;++i) {
  if(strcmp(argv[i],"--check-config")==0) cli->check_config=1;
  if(strcmp(argv[i],"--config")==0 && i+1<argc) cli->config_path=argv[++i];
 }
 return cli->config_path != NULL;
}
static void print_usage(const char *name) { (void)name; }
static int serve_authorization(const authorization_cli *cli,const msconnector_http_authorization_profile *p,
 msconnector_runtime *r) {
 (void)cli; assert(p->transaction_profile != NULL); assert(r == &instance);
 assert(integrations == 1); ++listeners; msconnector_runtime_destroy(&r); return 0;
}
int msconnector_http_authorization_service_main_with_trusted_binding(int,char **,
 const msconnector_http_authorization_profile *,const msconnector_http_authorization_trusted_binding *);
static int msconnector_http_authorization_service_main(int argc,char **argv,
 const msconnector_http_authorization_profile *p) {
 return msconnector_http_authorization_service_main_with_trusted_binding(argc,argv,p,NULL);
}
static int msconnector_traefik_provenance_start_with_confirmation(const char *path,
 int (*confirm)(void),void *data) { (void)path;(void)confirm;(void)data;++listeners;return 1; }
static void msconnector_traefik_provenance_stop(void) {}
__SERVICE__
__PREFLIGHT__
__ROUTE__
int main(int argc, char **argv) {
 if (argc > 1 && strcmp(argv[1],"--invalid-config") == 0) {
  char *args[]={"test","--serve","--config","invalid",NULL};
  assert(route_main(4,args)==1); assert(listeners==0); assert(profiles==0);
  return 0;
 }
 const char *modes[]={"off","safe","strict"};
 for(int m=0;m<3;++m) for(int serve=0;serve<2;++serve) {
  char *args[]={"test",serve?"--serve":"--check-config","--config",(char *)modes[m],NULL};
  listeners=destroys=profiles=integrations=0;
  int result=route_main(4,args);
  assert((result==0)==(m!=2)); assert(registry.strict_post_commit_action==1);
  assert(profiles>0 && destroys>0);
  assert(integrations <= 1);
  if(m!=2) assert(integrations == 1);
  if(m==2 || !serve) assert(listeners==0);
  else assert(listeners>0);
 }
 return 0;
}
'''
        harness = harness.replace("__SERVICE__", function_definition(
            service, "msconnector_http_authorization_service_main_with_trusted_binding"))
        harness = harness.replace("__PREFLIGHT__", function_definition(
            route, "traefik_check_profile_before_provenance"))
        harness = harness.replace("__ROUTE__", function_definition(route, "main").replace(
            "int main(", "int route_main(", 1))
        with tempfile.TemporaryDirectory(prefix="mrc1-admission-") as temporary:
            directory = Path(temporary)
            source = directory / "test.c"
            source.write_text(harness)
            binary = directory / "test"
            compiled = subprocess.run([
                os.environ.get("CC", "cc"), "-std=c17", "-Wall", "-Wextra",
                "-Werror", str(source), "-o", str(binary)
            ], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            for provenance in ("", str(directory / "provenance.sock")):
                env = dict(os.environ, MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET=provenance)
                result = subprocess.run([str(binary)], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            env = dict(os.environ, MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET=str(
                directory / "provenance.sock"))
            rejected = subprocess.run([str(binary), "--invalid-config"], env=env,
                                      capture_output=True)
            self.assertEqual(rejected.returncode, 0, rejected.stderr)
            self.assertEqual(rejected.stderr, b"traefik config/start failed\n")


if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == "__main__":
    unittest.main()
