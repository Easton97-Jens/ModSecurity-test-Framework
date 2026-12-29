"""Physical native HTX Common events; controlled host, real Common serializer."""
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_test_framework.storage import storage_root
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from modsecurity_connector_tests.c_source_contract import function_definition

ROOT = connector_root()
FILTER = source_path('connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c', root=ROOT)


class NativePhysicalEvents(unittest.TestCase):
    def compile_probe(self, source, sanitizers=False):
        structs = source[source.index("struct haproxy_modsecurity_htx_filter_config {"):
                         source.index("typedef int (*haproxy_modsecurity_htx_append_body_chunk)")]
        names = ["haproxy_modsecurity_htx_report_decision"]
        for name in (
            "haproxy_modsecurity_htx_observed_error_phase",
            "haproxy_modsecurity_htx_event_reason",
            "haproxy_modsecurity_htx_event_eos",
            "haproxy_modsecurity_htx_held_rule",
            "haproxy_modsecurity_htx_prepare_event",
            "haproxy_modsecurity_htx_phase4_mode_name",
            "haproxy_modsecurity_htx_prepare_request_body_event",
            "haproxy_modsecurity_htx_event_sink_failed",
            "haproxy_modsecurity_htx_write_optional_late_event",
            "haproxy_modsecurity_htx_is_optional_late_event",
            "haproxy_modsecurity_htx_record_event_failure",
            "haproxy_modsecurity_htx_write_response_body_snapshot",
            "haproxy_modsecurity_htx_write_event",
            "haproxy_modsecurity_htx_error_phase",
            "haproxy_modsecurity_htx_append_data",
        ):
            if name + "(" in source:
                names.insert(0, name)
        names.sort(key=lambda name: source.index(name + "("))
        bodies = []
        for name in names:
            body = function_definition(source, name)
            start = source.index(body)
            previous = source[source.rfind("\n", 0, start - 1) + 1:start].strip()
            bodies.append(previous + "\n" + body if not body.startswith("static ") else body)
        wired = "FILE *events_file;" in structs
        setup = ('cfg.events_file = sink; cfg.events_path = "configured.jsonl"; '
                 'assert(pthread_mutex_init(&cfg.events_lock, NULL) == 0); '
                 'cfg.events_lock_initialized = 1; ctx.config = &cfg;') if wired else '(void)cfg;'
        program = r'''
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "haproxy_modsecurity_binding.h"
#include "msconnector/event_jsonl.h"
#include "msconnector/event_protocol.h"
#include "msconnector/decision.h"
#include "msconnector/decision_action.h"
#if __has_include("response_companion_client.h")
#include "response_companion_client.h"
#endif
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#define HAPROXY_MODSECURITY_HTX_RESPONSE_HANDLE_LENGTH 64U
/* An internal failure answers 500; a Parent without the response hold, 503. */
#if __has_include("msconnector/response_hold.h")
#include "msconnector/response_hold.h"
#define INTERNAL_FAILURE_STATUS 500
#else
#define INTERNAL_FAILURE_STATUS 503
#endif
static void ha_warning(const char *format, ...) { (void)format; }
/* Product technical rendering is covered by existing binding tests. */
int haproxy_modsecurity_error_event_write_checked(const haproxy_modsecurity_decision *d,
 const char *id, char *line, size_t size, msconnector_error *e) {
 (void)d; (void)id; (void)line; (void)size; (void)e; return 0;
}
struct ist { char *ptr; size_t len; };
typedef int (*haproxy_modsecurity_htx_append_body_chunk)(
    haproxy_modsecurity_transaction *, const unsigned char *, unsigned int,
    haproxy_modsecurity_decision *);
static int append_calls;
int haproxy_modsecurity_transaction_append_request_body_chunk(
 haproxy_modsecurity_transaction *tx, const unsigned char *body, unsigned int size,
 haproxy_modsecurity_decision *decision) {
 (void)tx; (void)body; (void)size; (void)decision; ++append_calls; return 0;
}
int haproxy_modsecurity_transaction_append_response_body_chunk(
 haproxy_modsecurity_transaction *tx, const unsigned char *body, unsigned int size,
 haproxy_modsecurity_decision *decision) {
 (void)tx; (void)body; (void)size; (void)decision; ++append_calls; return 0;
}
/* Real construction of the completed-P2 event is covered by the binding tests. */
static _Atomic int request_body_events;
static int request_body_control;
static msconnector_error *concurrent_request_sink_error;
int haproxy_modsecurity_transaction_request_body_event(
 const haproxy_modsecurity_transaction *tx, msconnector_event *event,
 msconnector_error *error) {
 ++request_body_events; msconnector_event_init(event);
 if (request_body_control == 3 || request_body_control == 4) {
   assert(concurrent_request_sink_error);
   msconnector_error_set(concurrent_request_sink_error, MSCONNECTOR_ERROR_IO,
       "another writer failed during P2 preparation", "fixture");
 }
 if (request_body_control == 1 || request_body_control == 4) {
   msconnector_error_set(error, MSCONNECTOR_ERROR_PHASE_SEQUENCE, "invalid test P2", "fixture");
   return 0;
 }
 event->meta.connector = "haproxy"; event->meta.integration_mode = "native-htx";
 event->meta.transaction_id = request_body_control == 2 ? "foreign" : tx ? (const char *)tx : "recovered";
 event->meta.event = "phase_complete";
 event->meta.message_id = "MSCONN_EVENT_TRANSACTION_PHASE";
 event->decision.phase = MSCONNECTOR_PHASE_REQUEST_BODY;
 event->decision.status = MSCONNECTOR_STATUS_OK;
 event->decision.action = "allow"; event->decision.requested_action = "allow";
 if (request_body_control == 5) {
   event->http.transport_result = "oversized-transport-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
 }
 return 1;
}
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
/* This is a controlled Binding seam, not proof of Engine observation. */
static int snapshot_control;
static msconnector_error *concurrent_sink_error;
int haproxy_modsecurity_transaction_response_body_snapshot(
 const haproxy_modsecurity_transaction *tx, haproxy_modsecurity_phase4_snapshot *snapshot,
 msconnector_error *error) {
 memset(snapshot, 0, sizeof(*snapshot));
 if (snapshot_control >= 5) {
   assert(concurrent_sink_error);
   msconnector_error_set(concurrent_sink_error, MSCONNECTOR_ERROR_IO,
       "another writer failed during preparation", "fixture");
 }
 if (snapshot_control == 6) {
   msconnector_error_set(error, MSCONNECTOR_ERROR_PHASE_SEQUENCE, "invalid test P4", "fixture");
   return 0;
 }
 if (snapshot_control == 1) {
   msconnector_error_set(error, MSCONNECTOR_ERROR_PHASE_SEQUENCE, "invalid test P4", "fixture");
   return 0;
 }
 msconnector_event_init(&snapshot->event);
 snapshot->event.meta.connector = "haproxy";
 snapshot->event.meta.integration_mode = "native-htx";
 snapshot->event.meta.transaction_id = snapshot_control == 2 ? "foreign" :
     tx ? (const char *)tx : "native-independent-physical";
 snapshot->event.meta.event = snapshot_control == 3 ? "observation_incomplete" : "phase_complete";
 snapshot->event.meta.message_id = "MSCONN_EVENT_TRANSACTION_PHASE";
 snapshot->event.decision.phase = MSCONNECTOR_PHASE_RESPONSE_BODY;
 snapshot->event.decision.status = MSCONNECTOR_STATUS_OK;
 snapshot->event.decision.action = "allow";
 snapshot->event.decision.requested_action = "allow";
 snapshot->event.decision.reason = snapshot_control == 3 ? "native_phase4_matches_overflow" : "native_phase4_matches_complete";
 snapshot->event.http.transport_result = "not_observable";
 snapshot->event.flags.eos_seen = 1; snapshot->event.flags.response_committed = 1;
 snapshot->event.body.bytes_seen = 8; snapshot->event.body.bytes_inspected = 8;
 if (snapshot_control < 3) {
   snapshot->rule_count = 2;
   snapshot->rule_ids[0] = 1250951;
   snapshot->rule_ids[1] = INT64_C(123456789012345);
 }
 return 1;
}
#endif
/* STRUCTS */
/* FUNCTIONS */
static int sink_fault_writes, sink_recovered;
static ssize_t native_sink_fault(void *opaque, const char *data, size_t size) {
 (void)opaque; (void)data; sink_fault_writes++;
 if (sink_recovered) { return (ssize_t)size; }
 errno = EIO; return -1;
}
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
static int snapshot_fail_after, snapshot_successful_writes, snapshot_write_attempts;
static ssize_t snapshot_sink_fault(void *opaque, const char *data, size_t size) {
 (void)opaque;
 ++snapshot_write_attempts;
 if (snapshot_successful_writes >= snapshot_fail_after) { errno = EIO; return -1; }
 assert(memmem(data, size, "native-independent-physical", 27));
 assert(!memmem(data, size, "native_phase4_matches_complete", 30));
 ++snapshot_successful_writes;
 return (ssize_t)size;
}
#endif
struct writer_arg { struct haproxy_modsecurity_htx_filter_config *config; unsigned int index; };
static void *write_parallel_event(void *opaque) {
 struct writer_arg *arg = opaque;
 struct haproxy_modsecurity_htx_filter_context ctx = {0};
 haproxy_modsecurity_decision d = {0};
 ctx.config = arg->config;
 snprintf(ctx.lifecycle.transaction_id, sizeof(ctx.lifecycle.transaction_id), "parallel-%u", arg->index);
 d.disruptive = 1; d.phase = 2; d.status = 403; d.rule_id = 1250922;
 strcpy(d.action, "deny");
 haproxy_modsecurity_htx_report_decision("parallel", &ctx, &d);
 assert(!ctx.lifecycle.fail_closed);
 return NULL;
}
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
static void *write_parallel_snapshot(void *opaque) {
 struct writer_arg *arg = opaque;
 struct haproxy_modsecurity_htx_filter_context ctx = {0};
 haproxy_modsecurity_decision decision = {0}; decision.phase = 4;
 ctx.config = arg->config;
 snprintf(ctx.lifecycle.transaction_id, sizeof(ctx.lifecycle.transaction_id), "snapshot-%u", arg->index);
 ctx.transaction = (haproxy_modsecurity_transaction *)ctx.lifecycle.transaction_id;
 assert(haproxy_modsecurity_htx_write_event(&ctx, &decision));
 assert(!ctx.lifecycle.fail_closed);
 return NULL;
}
static void *write_parallel_request_event(void *opaque) {
 struct writer_arg *arg = opaque;
 struct haproxy_modsecurity_htx_filter_context ctx = {0};
 haproxy_modsecurity_decision decision = {0}; decision.phase = 2;
 ctx.config = arg->config;
 snprintf(ctx.lifecycle.transaction_id, sizeof(ctx.lifecycle.transaction_id), "request-%u", arg->index);
 ctx.transaction = (haproxy_modsecurity_transaction *)ctx.lifecycle.transaction_id;
 assert(haproxy_modsecurity_htx_write_event(&ctx, &decision));
 assert(!ctx.lifecycle.fail_closed);
 return NULL;
}
#endif
int main(void) {
 FILE *sink = fopen("physical-events.jsonl", "w+"); assert(sink != NULL);
 struct haproxy_modsecurity_htx_filter_config cfg = {0};
 struct haproxy_modsecurity_htx_filter_context ctx = {0};
 /* SETUP */
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
 concurrent_sink_error = &cfg.events_error;
#endif
 strcpy(ctx.lifecycle.transaction_id, "native-independent-physical");
 _Static_assert(sizeof(ctx.response.payload_bytes_seen) == sizeof(uint64_t),
     "response observation width must not depend on size_t");
 struct ist payload = {.ptr = "data", .len = 4U};
 ctx.response.payload_bytes_seen = (uint64_t)UINT32_MAX - 1U;
 assert(haproxy_modsecurity_htx_append_data(&ctx, payload,
     haproxy_modsecurity_transaction_append_response_body_chunk,
     &ctx.response.payload_bytes_seen FIXTURE_APPEND_OBSERVATION) == 0);
 assert(ctx.response.payload_bytes_seen == (uint64_t)UINT32_MAX + 3U);
 ctx.response.payload_bytes_seen = UINT64_MAX - 1U;
 assert(haproxy_modsecurity_htx_append_data(&ctx, payload,
     haproxy_modsecurity_transaction_append_response_body_chunk,
     &ctx.response.payload_bytes_seen FIXTURE_APPEND_OBSERVATION) == 0);
 assert(ctx.response.payload_bytes_seen == UINT64_MAX && append_calls == 2);
 ctx.request.payload_bytes_seen = (uint64_t)SIZE_MAX - 1U;
 assert(haproxy_modsecurity_htx_append_data(&ctx, payload,
     haproxy_modsecurity_transaction_append_request_body_chunk,
     &ctx.request.payload_bytes_seen FIXTURE_APPEND_OBSERVATION) == -1 && append_calls == 2);
 ctx.lifecycle.error.error_class = MSCONNECTOR_TRANSACTION_ERROR_NONE;

 haproxy_modsecurity_decision d = {0};
 d.disruptive = 1; d.phase = 1; d.status = 403; d.rule_id = 1250921;
 strcpy(d.action, "deny"); strcpy(d.log_message, "SECRET-MATCHED-PAYLOAD");
 for (int phase = 1; phase <= 4; ++phase) {
   d.phase = phase;
   ctx.request.finished = phase >= 2;
   ctx.response.headers_committed = phase == 4;
   ctx.response.finished = phase == 4;
   ctx.response.original_status = phase >= 3 ? 206 : 0;
   haproxy_modsecurity_htx_report_decision("request", &ctx, &d);
 }
 assert(fflush(sink) == 0);
 assert(ftell(sink) > 0); /* stderr/audit is not the configured Common sink. */
 rewind(sink); char line[8192]; assert(fgets(line, sizeof(line), sink) != NULL);
 assert(strstr(line, "native-independent-physical") != NULL);
 assert(strstr(line, "1250921") != NULL);
 assert(strstr(line, "SECRET-MATCHED-PAYLOAD") == NULL);
 assert(strstr(line, "\"actual_action\":\"\"") != NULL);
 assert(strstr(line, "engine_decision") != NULL);
 for (int phase = 2; phase <= 4; ++phase) {
   assert(fgets(line, sizeof(line), sink) != NULL);
   assert(strstr(line, "native-independent-physical") != NULL);
   assert(strstr(line, "1250921") != NULL);
   assert(strstr(line, "\"actual_action\":\"\"") != NULL);
 }
 assert(fgets(line, sizeof(line), sink) == NULL);
 assert(fseek(sink, 0, SEEK_END) == 0); long before = ftell(sink);
 d.disruptive = 0; d.rule_id = 0;
 haproxy_modsecurity_htx_report_decision("allow", &ctx, &d);
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
 assert(fflush(sink) == 0 && ftell(sink) > before);
 assert(fseek(sink, before, SEEK_SET) == 0);
 for (int item = 0; item < 3; ++item) {
   assert(fgets(line, sizeof(line), sink));
   assert(strstr(line, "native-independent-physical"));
   assert(strstr(line, "\"actual_action\":\"\""));
   assert(strstr(line, "not_observable"));
   assert(strstr(line, "\"visible_http_status\":0,"));
   assert(strstr(line, "\"connection_aborted\":false"));
   assert(strstr(line, "\"body_bytes_seen\":8,"));
   assert(strstr(line, "\"body_bytes_inspected\":8,"));
   assert(strstr(line, "\"eos_seen\":true"));
   assert(strstr(line, "\"response_committed\":true"));
   assert(!strstr(line, "SECRET-MATCHED-PAYLOAD"));
   if (item < 2) {
     assert(strstr(line, "\"event\":\"rule_match\""));
     assert(strstr(line, item == 0 ? "1250951" : "123456789012345"));
   } else { assert(strstr(line, "native_phase4_matches_complete")); }
 }
 assert(!fgets(line, sizeof(line), sink));
 assert(fseek(sink, 0, SEEK_END) == 0); before = ftell(sink);
#else
 assert(ftell(sink) == before); /* Allow does not invent an intervention. */
#endif
 d.disruptive = 1; d.rule_id = 1250921;
 d.error_class = MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE;
 haproxy_modsecurity_htx_report_decision("error", &ctx, &d);
 assert(fseek(sink, before, SEEK_SET) == 0);
 assert(fgets(line, sizeof(line), sink) != NULL);
 assert(strstr(line, "invalid_engine_response") != NULL);
 assert(strstr(line, "\"rule_id\":\"\"") != NULL);
 assert(fclose(sink) == 0);
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
 for (snapshot_control = 1; snapshot_control <= 6; ++snapshot_control) {
   cfg.events_file = tmpfile(); assert(cfg.events_file);
   msconnector_error_init(&cfg.events_error);
   struct haproxy_modsecurity_htx_filter_context checked = {0}; checked.config = &cfg;
   strcpy(checked.lifecycle.transaction_id, "native-independent-physical");
   haproxy_modsecurity_decision healthy = {0}; healthy.phase = 4;
   int ok = haproxy_modsecurity_htx_write_event(&checked, &healthy);
   if (snapshot_control < 3 || snapshot_control >= 5) {
     assert(!ok && checked.lifecycle.fail_closed && ftell(cfg.events_file) == 0);
     assert(checked.lifecycle.error.phase == 4);
     if (snapshot_control >= 5) { assert(cfg.events_error.code == MSCONNECTOR_ERROR_IO); }
   } else {
     assert(ok && !checked.lifecycle.fail_closed);
     rewind(cfg.events_file); assert(fgets(line, sizeof(line), cfg.events_file));
     if (snapshot_control == 3) {
       assert(strstr(line, "observation_incomplete"));
       assert(!strstr(line, "matches_complete"));
     } else {
       assert(strstr(line, "\"event\":\"phase_complete\""));
       assert(strstr(line, "native_phase4_matches_complete"));
       assert(strstr(line, "\"visible_http_status\":0,"));
       assert(strstr(line, "\"connection_aborted\":false"));
       assert(strstr(line, "\"body_bytes_seen\":8,"));
       assert(strstr(line, "\"body_bytes_inspected\":8,"));
       assert(strstr(line, "\"eos_seen\":true"));
       assert(strstr(line, "\"response_committed\":true"));
     }
     assert(!strstr(line, "rule_match"));
     assert(!fgets(line, sizeof(line), cfg.events_file));
   }
   assert(fclose(cfg.events_file) == 0);
 }
 snapshot_control = 0;
 concurrent_sink_error = NULL;
 msconnector_error_init(&cfg.events_error);
#endif
 cookie_io_functions_t ops = {.write = native_sink_fault};
 cfg.events_file = fopencookie(NULL, "w", ops); assert(cfg.events_file != NULL);
 assert(setvbuf(cfg.events_file, NULL, _IONBF, 0) == 0);
 ctx.lifecycle.error.error_class = MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT;
 ctx.lifecycle.error.phase = 4;
 d.error_class = MSCONNECTOR_TRANSACTION_ERROR_NONE;
 haproxy_modsecurity_htx_report_decision("sink-fault", &ctx, &d);
 assert(ctx.lifecycle.fail_closed && cfg.events_error.code == MSCONNECTOR_ERROR_IO);
 assert(ctx.lifecycle.error.error_class == MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT);
 int writes = sink_fault_writes;
 d.disruptive = 0; d.rule_id = 0;
 for (int phase = 1; phase <= 3; phase += 2) {
   struct haproxy_modsecurity_htx_filter_context next = {0}; next.config = &cfg;
   next.request.headers_seen = 1; next.request.finished = phase == 3;
   next.response.headers_seen = phase == 3; d.phase = phase;
   haproxy_modsecurity_htx_report_decision("later-allow", &next, &d);
   assert(next.lifecycle.fail_closed && sink_fault_writes == writes);
   assert(next.lifecycle.error.phase == phase);
 }
 assert(!msconnector_event_file_close(&cfg.events_file, &cfg.events_error));
 for (int phase = 1; phase <= 3; phase += 2) {
   for (int cause = 0; cause < 3; ++cause) {
     msconnector_error_init(&cfg.events_error);
     cfg.events_file = fopencookie(NULL, "w", ops); assert(cfg.events_file != NULL);
     assert(setvbuf(cfg.events_file, NULL, _IONBF, 0) == 0);
     struct haproxy_modsecurity_htx_filter_context failed = {0}; failed.config = &cfg;
     failed.request.headers_seen = 1; failed.request.finished = phase == 3;
     failed.response.headers_seen = phase == 3;
     haproxy_modsecurity_decision denied = {0};
     denied.phase = phase; denied.disruptive = 1; denied.status = 403;
     strcpy(denied.action, "deny");
     if (cause == 1) {
       failed.lifecycle.error.error_class = MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT;
       failed.lifecycle.error.phase = 2; failed.lifecycle.error.status = 504;
     } else if (cause == 2) {
       denied.error_class = MSCONNECTOR_TRANSACTION_ERROR_ENGINE_UNAVAILABLE;
       denied.status = 503;
     }
     haproxy_modsecurity_htx_report_decision("exact-phase-sink-fault", &failed, &denied);
     assert(failed.lifecycle.fail_closed && cfg.events_error.code == MSCONNECTOR_ERROR_IO);
     assert(failed.lifecycle.error.phase == (cause == 1 ? 2 : phase));
     assert(failed.lifecycle.error.error_class == (cause == 1 ?
       MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT : cause == 2 ?
       MSCONNECTOR_TRANSACTION_ERROR_ENGINE_UNAVAILABLE : MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR));
     assert(failed.lifecycle.error.status ==
       (cause == 1 ? 504 : cause == 2 ? 503 : INTERNAL_FAILURE_STATUS));
     assert(!msconnector_event_file_close(&cfg.events_file, &cfg.events_error));
   }
 }
 /* Late Safe event failures stay local diagnostics; Strict and native
  * Reject retain their terminal sink/control semantics. */
 for (int mode = 1; mode <= 2; ++mode) {
   msconnector_error_init(&cfg.events_error);
   cfg.common_config.phase4_mode = (enum msconnector_phase4_mode)mode;
   cfg.events_file = fopencookie(NULL, "w", ops); assert(cfg.events_file);
   assert(setvbuf(cfg.events_file, NULL, _IONBF, 0) == 0);
   struct haproxy_modsecurity_htx_filter_context late = {0};
   late.config = &cfg; late.response.headers_committed = 1;
   late.response.original_status = 200; late.response.finished = 1;
   strcpy(late.lifecycle.transaction_id, "late-safe-fault");
   haproxy_modsecurity_decision rule = {0};
   rule.phase = 4; rule.disruptive = 1; rule.status = 403;
   rule.rule_id = 1250923; strcpy(rule.action, "deny");
   assert(!haproxy_modsecurity_htx_write_event(&late, &rule));
   if (mode == MSCONNECTOR_PHASE4_MODE_SAFE) {
     assert(!late.lifecycle.fail_closed);
     assert(late.lifecycle.error.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE);
     assert(cfg.events_error.code == MSCONNECTOR_ERROR_NONE);
     sink_recovered = 1;
     struct haproxy_modsecurity_htx_filter_context recovered = {0};
     recovered.config = &cfg;
     strcpy(recovered.lifecycle.transaction_id, "recovered");
     haproxy_modsecurity_decision mandatory = rule; mandatory.phase = 2;
     assert(haproxy_modsecurity_htx_write_event(&recovered, &mandatory));
     assert(!recovered.lifecycle.fail_closed && cfg.events_error.code == MSCONNECTOR_ERROR_NONE);
     mandatory.disruptive = 0; mandatory.rule_id = 0;
     assert(haproxy_modsecurity_htx_write_event(&recovered, &mandatory));
     assert(!recovered.lifecycle.fail_closed && !ferror(cfg.events_file));
     assert(request_body_events == 1);
     sink_recovered = 0;
   } else {
     assert(late.lifecycle.fail_closed && cfg.events_error.code == MSCONNECTOR_ERROR_IO);
   }
   msconnector_error close_error; msconnector_error_init(&close_error);
   (void)msconnector_event_file_close(&cfg.events_file, &close_error);
 }
 /* An existing stdio indicator or mandatory error remains sticky even
  * when a later late-Safe event would otherwise be optional. */
 for (int prior = 0; prior < 2; ++prior) {
   msconnector_error_init(&cfg.events_error);
   cfg.common_config.phase4_mode = MSCONNECTOR_PHASE4_MODE_SAFE;
   cfg.events_file = fopencookie(NULL, "w", ops); assert(cfg.events_file);
   assert(setvbuf(cfg.events_file, NULL, _IONBF, 0) == 0);
   sink_recovered = 0;
   if (prior == 0) {
     (void)fputs("earlier mandatory event\n", cfg.events_file);
     assert(ferror(cfg.events_file));
   } else {
     msconnector_error_set(&cfg.events_error, MSCONNECTOR_ERROR_EVENT_TOO_LARGE,
         "prior mandatory failure", "test");
   }
   sink_recovered = 1;
   int before_optional = sink_fault_writes;
   struct haproxy_modsecurity_htx_filter_context late = {0};
   late.config = &cfg; late.response.headers_committed = 1;
   haproxy_modsecurity_decision rule = {0};
   rule.phase = 4; rule.disruptive = 1; rule.status = 403;
   rule.rule_id = 1250924; strcpy(rule.action, "deny");
   assert(!haproxy_modsecurity_htx_write_event(&late, &rule));
   assert(late.lifecycle.fail_closed && sink_fault_writes == before_optional);
   assert(cfg.events_error.code == (prior == 0 ? MSCONNECTOR_ERROR_IO : MSCONNECTOR_ERROR_EVENT_TOO_LARGE));
   if (prior == 0) { assert(ferror(cfg.events_file)); }
   struct haproxy_modsecurity_htx_filter_context allow = {0}; allow.config = &cfg;
   rule.disruptive = 0; rule.rule_id = 0;
   assert(!haproxy_modsecurity_htx_write_event(&allow, &rule) && allow.lifecycle.fail_closed);
   msconnector_error close_error; msconnector_error_init(&close_error);
   (void)msconnector_event_file_close(&cfg.events_file, &close_error);
   sink_recovered = 0;
 }
 msconnector_error_init(&cfg.events_error);
 cfg.common_config.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF;
 cfg.events_file = fopen("parallel-events.jsonl", "w+"); assert(cfg.events_file != NULL);
 pthread_t threads[32]; struct writer_arg args[32];
 for (unsigned int i = 0; i < 32; ++i) {
   args[i] = (struct writer_arg){&cfg, i};
   assert(pthread_create(&threads[i], NULL, write_parallel_event, &args[i]) == 0);
 }
 for (int i = 0; i < 32; ++i) assert(pthread_join(threads[i], NULL) == 0);
 rewind(cfg.events_file); unsigned int count = 0; unsigned int seen = 0;
 while (fgets(line, sizeof(line), cfg.events_file)) {
   char *id = strstr(line, "parallel-"); unsigned int index = 99;
   assert(id && sscanf(id, "parallel-%u", &index) == 1 && index < 32);
   assert((seen & (1U << index)) == 0); seen |= 1U << index; count++;
 }
 assert(count == 32 && seen == 0xffffffffU);
 assert(msconnector_event_file_close(&cfg.events_file, &cfg.events_error));
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
 for (int buffered = 0; buffered <= 1; ++buffered) {
   for (snapshot_fail_after = 0; snapshot_fail_after <= 2; ++snapshot_fail_after) {
     snapshot_successful_writes = 0; snapshot_write_attempts = 0;
     msconnector_error_init(&cfg.events_error);
     cookie_io_functions_t snapshot_ops = {.write = snapshot_sink_fault};
     cfg.events_file = fopencookie(NULL, "w", snapshot_ops); assert(cfg.events_file);
     char buffer[8192];
     assert(setvbuf(cfg.events_file, buffered ? buffer : NULL, buffered ? _IOFBF : _IONBF,
         buffered ? sizeof(buffer) : 0U) == 0);
     struct haproxy_modsecurity_htx_filter_context failed = {0}; failed.config = &cfg;
     strcpy(failed.lifecycle.transaction_id, "native-independent-physical");
     /* Retain an earlier independently typed first cause. */
     failed.lifecycle.error.error_class = MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT;
     failed.lifecycle.error.phase = 2; failed.lifecycle.error.status = 504;
     haproxy_modsecurity_decision healthy = {0}; healthy.phase = 4;
     assert(!haproxy_modsecurity_htx_write_event(&failed, &healthy));
     assert(failed.lifecycle.fail_closed && cfg.events_error.code == MSCONNECTOR_ERROR_IO);
     assert(snapshot_successful_writes == snapshot_fail_after);
     assert(failed.lifecycle.error.error_class == MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT);
     assert(failed.lifecycle.error.phase == 2 && failed.lifecycle.error.status == 504);
     int attempts_after_failure = snapshot_write_attempts;
     assert(!haproxy_modsecurity_htx_write_event(&failed, &healthy));
     assert(snapshot_successful_writes == snapshot_fail_after);
     assert(snapshot_write_attempts == attempts_after_failure);
     msconnector_error closing; msconnector_error_init(&closing);
     (void)msconnector_event_file_close(&cfg.events_file, &closing);
   }
 }
 msconnector_error_init(&cfg.events_error);
 cfg.events_file = tmpfile(); assert(cfg.events_file);
 for (unsigned int i = 0; i < 32; ++i) {
   args[i] = (struct writer_arg){&cfg, i};
   assert(pthread_create(&threads[i], NULL, write_parallel_snapshot, &args[i]) == 0);
 }
 for (int i = 0; i < 32; ++i) assert(pthread_join(threads[i], NULL) == 0);
 rewind(cfg.events_file); count = 0; seen = 0;
 while (fgets(line, sizeof(line), cfg.events_file)) {
   char *id = strstr(line, "snapshot-"); unsigned int index = 99;
   assert(id && sscanf(id, "snapshot-%u", &index) == 1 && index < 32);
   assert((seen & (1U << index)) == 0); seen |= 1U << index;
   assert(strstr(line, "1250951") && strstr(line, "\"event\":\"rule_match\""));
   for (int item = 1; item <= 2; ++item) {
     assert(fgets(line, sizeof(line), cfg.events_file));
     id = strstr(line, "snapshot-"); unsigned int next = 99;
     assert(id && sscanf(id, "snapshot-%u", &next) == 1 && next == index);
     assert(strstr(line, item == 1 ? "123456789012345" : "native_phase4_matches_complete"));
   }
   ++count;
 }
 assert(count == 32 && seen == 0xffffffffU);
 assert(msconnector_event_file_close(&cfg.events_file, &cfg.events_error));
 /* Preparation errors and independently failed writes retain their phase
  * and first cause. A foreign or unserializable event never reaches the sink. */
 for (request_body_control = 0; request_body_control <= 5; ++request_body_control) {
   msconnector_error_init(&cfg.events_error);
   cfg.events_file = tmpfile(); assert(cfg.events_file);
   concurrent_request_sink_error = &cfg.events_error;
   struct haproxy_modsecurity_htx_filter_context checked = {0}; checked.config = &cfg;
   strcpy(checked.lifecycle.transaction_id, "recovered");
   haproxy_modsecurity_decision healthy = {0}; healthy.phase = 2;
   int ok = haproxy_modsecurity_htx_write_event(&checked, &healthy);
   if (request_body_control == 0) {
     assert(ok && !checked.lifecycle.fail_closed);
     rewind(cfg.events_file); assert(fgets(line, sizeof(line), cfg.events_file));
     assert(strstr(line, "\"event\":\"phase_complete\"") && strstr(line, "\"phase\":\"request_body\""));
     assert(strstr(line, "\"transaction_id\":\"recovered\""));
     assert(!fgets(line, sizeof(line), cfg.events_file));
   } else {
     if (ok || !checked.lifecycle.fail_closed || ftell(cfg.events_file) != 0) {
       fprintf(stderr, "request preparation control=%d ok=%d fail_closed=%d error=%d\n",
           request_body_control, ok, checked.lifecycle.fail_closed, (int)cfg.events_error.code);
     }
     assert(!ok && checked.lifecycle.fail_closed && ftell(cfg.events_file) == 0);
     assert(checked.lifecycle.error.phase == 2);
     assert(cfg.events_error.code != MSCONNECTOR_ERROR_NONE);
     if (request_body_control == 3 || request_body_control == 4) {
       assert(cfg.events_error.code == MSCONNECTOR_ERROR_IO);
     } else if (request_body_control == 5) {
       assert(cfg.events_error.code == MSCONNECTOR_ERROR_EVENT_TOO_LARGE);
     }
     int calls = request_body_events;
     assert(!haproxy_modsecurity_htx_write_event(&checked, &healthy));
     assert(request_body_events == calls && ftell(cfg.events_file) == 0);
   }
   assert(fclose(cfg.events_file) == 0);
 }
 request_body_control = 0; concurrent_request_sink_error = NULL;
 msconnector_error_init(&cfg.events_error);
 cfg.events_file = tmpfile(); assert(cfg.events_file);
 for (unsigned int i = 0; i < 32; ++i) {
   args[i] = (struct writer_arg){&cfg, i};
   assert(pthread_create(&threads[i], NULL, write_parallel_request_event, &args[i]) == 0);
 }
 for (int i = 0; i < 32; ++i) assert(pthread_join(threads[i], NULL) == 0);
 rewind(cfg.events_file); count = 0; seen = 0;
 while (fgets(line, sizeof(line), cfg.events_file)) {
   char *id = strstr(line, "request-"); unsigned int index = 99;
   assert(id && sscanf(id, "request-%u", &index) == 1 && index < 32);
   assert((seen & (1U << index)) == 0); seen |= 1U << index; count++;
   assert(strstr(line, "\"event\":\"phase_complete\"") && strstr(line, "\"phase\":\"request_body\""));
 }
 assert(count == 32 && seen == 0xffffffffU);
 assert(msconnector_event_file_close(&cfg.events_file, &cfg.events_error));
#endif
 assert(pthread_mutex_destroy(&cfg.events_lock) == 0);
 return 0;
}
'''
        append_observation = ", NULL" if "haproxy_modsecurity_decision *observed_decision" in source else ""
        program = "#define FIXTURE_APPEND_OBSERVATION " + append_observation + "\n" + program
        program = program.replace("/* STRUCTS */", structs).replace("/* FUNCTIONS */", "\n".join(bodies)).replace("/* SETUP */", setup)
        temp_root = Path(os.environ.get("TMPDIR", str(storage_root("tmp"))))
        temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="haproxy-physical-event-", dir=temp_root) as directory:
            temp = Path(directory)
            c = temp / "physical.c"
            c.write_text(program)
            sources = ["event_jsonl.c", "transaction_state.c", "transaction_id.c", "log_sanitize.c", "rule_id.c", "late_intervention.c", "event.c", "json_escape.c", "status.c", "http_status.c", "decision.c", "decision_action.c", "intervention.c", "error.c", "memory.c", "block_statuses.c"]
            command = ["cc", "-std=c17", "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-Wl,--gc-sections", "-pthread",
                "-I", str(source_path('common/include', root=ROOT)), "-I", str(source_path('common/runtime', root=ROOT)),
                "-I", str(source_path('connectors/haproxy/src', root=ROOT)), str(c),
                *(str(source_path('common/src', root=ROOT) / name) for name in sources), "-o", str(temp / "physical")]
            if sanitizers:
                command[1:1] = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return subprocess.run([str(temp / "physical")], capture_output=True, text=True, cwd=temp, timeout=30)

    def test_configured_native_common_sink_is_physical(self):
        result = self.compile_probe(FILTER.read_text())
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_events_under_asan_ubsan(self):
        result = self.compile_probe(FILTER.read_text(), sanitizers=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_optional_stream_indicator_cleanup_mutation_is_detected(self):
        source = FILTER.read_text()
        cleanup = "if (ferror(config->events_file)) { clearerr(config->events_file); }"
        self.assertIn(cleanup, source)
        result = self.compile_probe(source.replace(cleanup, "/* old sticky stdio indicator */", 1))
        self.assertNotEqual(result.returncode, 0, "optional stdio poisoning mutation survived")

    def test_sink_phase_guessing_mutation_is_detected(self):
        source = FILTER.read_text()
        guard = "ctx->lifecycle.error.phase = decision->phase;"
        self.assertGreaterEqual(source.count(guard), 1)
        result = self.compile_probe(source.replace(guard,
            "ctx->lifecycle.error.phase = ctx->response.headers_seen ? 4 : 2;"))
        self.assertNotEqual(result.returncode, 0, "guessed sink phase mutation survived")

    def test_omitted_physical_write_mutation_is_detected(self):
        source = FILTER.read_text()
        old = "ok = msconnector_event_write_jsonl_stream(&event, config->events_file,\n        line, sizeof(line), &config->events_error);"
        self.assertIn(old, source)
        replacement = "(void)event; (void)line; ok = 1;"
        result = self.compile_probe(source.replace(old, replacement, 1))
        self.assertNotEqual(result.returncode, 0, "physical writer omission survived")

    def test_omitted_phase4_snapshot_or_record_is_detected(self):
        source = FILTER.read_text()
        call = "ok = haproxy_modsecurity_htx_write_response_body_snapshot(ctx, &snapshot, line, sizeof(line));"
        self.assertIn(call, source)
        mutations = (
            source.replace(call, "(void)haproxy_modsecurity_htx_write_response_body_snapshot; ok = 1;", 1),
            source.replace("for (size_t index = 0U; index < snapshot->rule_count; ++index)",
                           "for (size_t index = 1U; index < snapshot->rule_count; ++index)", 1),
            source.replace("return msconnector_event_write_jsonl_stream(&snapshot->event, config->events_file,\n        line, line_size, &config->events_error);",
                           "return 1;", 1),
            source.replace("ok = msconnector_event_file_write(config->events_file, line, &config->events_error);",
                           "ok = 1;", 1),
        )
        for mutated in mutations:
            with self.subTest(mutation=mutations.index(mutated)):
                self.assertNotEqual(mutated, source)
                result = self.compile_probe(mutated)
                self.assertNotEqual(result.returncode, 0, "P4 snapshot omission survived")

    def test_phase4_writer_cannot_invent_host_outcome_or_retry_sticky_sink(self):
        source = FILTER.read_text()
        sticky = "if (haproxy_modsecurity_htx_event_sink_failed(ctx, decision ? decision->phase : 0)) { return 0; }"
        self.assertEqual(source.count(sticky), 1)
        replacements = (
            ("event = snapshot->event;", "event = snapshot->event; event.http.visible_http_status = 200;"),
            ("event = snapshot->event;", "event = snapshot->event; event.flags.connection_aborted = 1;"),
            ("event = snapshot->event;", "event = snapshot->event; event.body.bytes_inspected = 7;"),
            (sticky, "if (decision && !decision->disruptive && decision->phase == 4) { msconnector_error_init(&config->events_error); clearerr(config->events_file); } else " + sticky),
            ("if (config->events_error.code == MSCONNECTOR_ERROR_NONE && config->events_file != NULL)", "if (1)"),
            ("msconnector_event_write_jsonl_line(&snapshot.event, line, sizeof(line), &truncated)",
             "(snapshot.event.http.visible_http_status = 200, msconnector_event_write_jsonl_line(&snapshot.event, line, sizeof(line), &truncated))"),
        )
        for index, (old, new) in enumerate(replacements):
            with self.subTest(mutation=index):
                self.assertIn(old, source)
                result = self.compile_probe(source.replace(old, new, 1))
                self.assertNotEqual(result.returncode, 0, "invented outcome or repeated failed write survived")

    def test_prepared_phase2_correlation_and_serialization_mutations_are_detected(self):
        source = FILTER.read_text()
        replacements = (
            ('strcmp(event->meta.transaction_id, ctx->lifecycle.transaction_id) != 0', '0'),
            ('!msconnector_event_write_jsonl_line(&event, line, sizeof(line), &truncated)',
             '(msconnector_event_write_jsonl_line(&event, line, sizeof(line), &truncated), 0)'),
        )
        for index, (old, new) in enumerate(replacements):
            with self.subTest(mutation=index):
                self.assertEqual(source.count(old), 1)
                result = self.compile_probe(source.replace(old, new, 1))
                self.assertNotEqual(result.returncode, 0, "invalid prepared P2 event survived")

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
