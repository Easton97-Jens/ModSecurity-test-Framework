#!/usr/bin/env python3
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import (
    definition_index, expand_runtime_text, read_runtime_source, runtime_translation_units,
)
import re
import sys
ROOT = connector_root()
paths = [p for p in (source_path('connectors/haproxy', root=ROOT)).rglob('*') if p.is_file() and p.suffix in {'.c','.h','.md',''}]
text = '\n'.join(p.read_text(errors='ignore') for p in paths)
binding = (source_path('connectors/haproxy/src/haproxy_modsecurity_binding.c', root=ROOT)).read_text()
mapper = (source_path('connectors/haproxy/src/haproxy_modsecurity_mapper.c', root=ROOT)).read_text()
spop_main = source_path('connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c', root=ROOT)
spop_modules = {path.name for path in runtime_translation_units(spop_main)[1:]}
runtime_text = '\n'.join(expand_runtime_text(p) if p.name == spop_main.name else p.read_text(errors='ignore')
                         for p in (source_path('connectors/haproxy', root=ROOT)).rglob('*.c')
                         if p.name != 'haproxy_modsecurity_mapper.c' and p.name not in spop_modules)
spop_runtime = read_runtime_source(ROOT)
haproxy_harness = (source_path('connectors/haproxy/harness/run_haproxy_smoke.sh', root=ROOT)).read_text()


def mask_c_comments(source):
    """Preserve code offsets while preventing comments from satisfying checks."""
    def mask(match):
        return ''.join('\n' if char == '\n' else ' ' for char in match.group(0))

    return re.sub(r'/\*.*?\*/|//[^\n]*', mask, source, flags=re.DOTALL)


def c_function(source, signature):
    """Return one complete function from comment-masked C source."""
    start = source.index(signature)
    body_start = source.index('{', start)
    depth = 0
    for index in range(body_start, len(source)):
        if source[index] == '{':
            depth += 1
        elif source[index] == '}':
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise ValueError(f'unterminated function: {signature}')


mapper_checked = mask_c_comments(mapper)
binding_checked = mask_c_comments(binding)
request_mapper = c_function(mapper_checked, 'int haproxy_modsecurity_map_owned_request(')
response_mapper = c_function(mapper_checked, 'int haproxy_modsecurity_map_owned_response(')
header_validator = c_function(mapper_checked, 'static int haproxy_validate_source_headers(')
engine_creator = c_function(binding_checked, 'int haproxy_modsecurity_engine_create(')
rule_id_decoder = c_function(binding_checked, 'static void capture_log_rule_id(')
intervention_capture = c_function(binding_checked, 'static int capture_intervention(')
# Match the reviewed helper, not the former inline spelling. An exact body
# comparison rejects early returns, missing guards and unchecked conversions;
# compiled helper tests separately exercise native/Common behavior.
expected_rule_id_decoder = r'''static void capture_log_rule_id(haproxy_modsecurity_decision *decision,
        const char *log) {
    char common_rule_id[64] = {0};
    char *end = 0;
    long parsed;

    if (msconnector_rule_id_extract_from_message(log, common_rule_id,
            sizeof(common_rule_id)) <= 0) {
        return;
    }
    parsed = strtol(common_rule_id, &end, 10);
    if (end != common_rule_id && end != 0 && *end == '\0' &&
            parsed >= 0L && parsed <= (long)INT_MAX) {
        decision->rule_id = (int)parsed;
    }
}'''
# The reviewed collector validates the native callback before delegating to
# the metadata helper. Keep that live call chain scoped, not a token elsewhere.
intervention_details = c_function(binding_checked, 'static int capture_intervention_details(')
expected_intervention_capture = r"""static int capture_intervention(
        Transaction *transaction,
        int phase,
        haproxy_modsecurity_decision *decision,
        int response_append_active, int response_body_eos) {
    ModSecurityIntervention intervention;
    int native_result;
    if (transaction == 0 || decision == 0) {
        return 1;
    }
    init_decision(decision, phase);
    init_intervention(&intervention);
    native_result = msc_intervention(transaction, &intervention);
    if ((native_result != 0 && native_result != 1) ||
        (intervention.disruptive != 0 && intervention.disruptive != 1) ||
        (native_result == 0 && intervention.disruptive)) {
        native_error_decision(decision, "invalid native intervention result");
        msc_intervention_cleanup(&intervention);
        return 1;
    }
    if (native_result == 1 &&
        capture_intervention_details(&intervention, phase, decision,
            response_append_active, response_body_eos) != 0) {
        msc_intervention_cleanup(&intervention);
        return 1;
    }
    msc_intervention_cleanup(&intervention);
    return 0;
}"""
# Bind the entire live metadata path, including its success tail: a matching
# prefix must not hide a later decision reset, early return or unchecked branch.
expected_intervention_details = r"""static int capture_intervention_details(
        const ModSecurityIntervention *intervention,
        int phase, haproxy_modsecurity_decision *decision,
        int response_append_active, int response_body_eos) {
    msconnector_intervention common_intervention;
    int truncated = 0;
    int body_limit;
    enum msconnector_phase common_phase;
    char rule_id[MSCONNECTOR_MAX_RULE_ID_LENGTH + 1U] = {0};

    common_intervention = msconnector_intervention_make(
        intervention->disruptive, intervention->status, intervention->url,
        intervention->log);
    common_phase = MSCONNECTOR_PHASE_CONNECTION;
    if (phase == 2) {
        common_phase = MSCONNECTOR_PHASE_REQUEST_BODY;
    }
    body_limit = msconnector_intervention_is_request_body_limit_rejection(
        common_phase, &common_intervention);

    common_intervention.redirect_url = intervention->url;
    capture_log_rule_id(decision, intervention->log);
    if (msconnector_rule_id_extract_from_message(intervention->log,
            rule_id, sizeof(rule_id)) < 0 && phase == 4 &&
        response_append_active && intervention->disruptive) {
        native_error_decision(decision, "malformed response append metadata");
        return 1;
    }
    decision->body_limit = body_limit ||
        msconnector_intervention_is_response_body_limit_rejection(
            phase == 4 ? MSCONNECTOR_PHASE_RESPONSE_BODY : common_phase,
            &common_intervention, rule_id, response_append_active,
            response_body_eos);
    if (phase == 4 && response_append_active &&
        intervention->disruptive && !decision->body_limit) {
        native_error_decision(decision, "unexpected disruptive response append");
        return 1;
    }
    if (decision->body_limit) {
        decision->error_class = MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT;
    }
    decision->disruptive = intervention->disruptive;
    if (intervention->status > 0) {
        decision->status = intervention->status;
    } else {
        decision->status = HAPROXY_MODSECURITY_EXPECTED_STATUS;
    }
    if (capture_intervention_action(intervention, body_limit, decision) != 0) {
        return 1;
    }
    copy_message(decision->log_message, sizeof(decision->log_message),
        intervention->log);
    msconnector_sanitize_log_message(intervention->log, intervention->log != 0 ? strlen(intervention->log) : 0U,
        decision->log_message, sizeof(decision->log_message), &truncated);
    return 0;
}"""

def normalized_c(source):
    return re.sub(r'\s+', ' ', source).strip()


def with_transaction(source):
    """Return the corrected form of one reviewed rule-ID function.

    It passes the native transaction, so the Common helper can ask the engine
    about an ambiguous record. Nothing else in the function may differ.
    """
    for old, new in (
        ('capture_log_rule_id(haproxy_modsecurity_decision *decision,',
         'capture_log_rule_id(const Transaction *transaction, haproxy_modsecurity_decision *decision,'),
        ('capture_intervention_details( const ModSecurityIntervention',
         'capture_intervention_details( const Transaction *transaction, const ModSecurityIntervention'),
        ('capture_intervention_details(&intervention,', 'capture_intervention_details(transaction, &intervention,'),
        ('capture_log_rule_id(decision,', 'capture_log_rule_id(transaction, decision,'),
        ('msconnector_rule_id_extract_from_message(', 'msconnector_rule_id_extract_for_transaction(transaction, '),
    ):
        source = source.replace(old, new)
    return source


rule_id_path = [normalized_c(source) for source in (
    rule_id_decoder, intervention_capture, intervention_details)]
expected_rule_id_path = [normalized_c(source) for source in (
    expected_rule_id_decoder, expected_intervention_capture, expected_intervention_details)]
# The whole path uses one form: the older text parser or the corrected helper.
rule_id_decoder_is_bounded = rule_id_path in (
    expected_rule_id_path, [with_transaction(source) for source in expected_rule_id_path])
spop_checked = mask_c_comments(spop_runtime)


def spop_function(signature):
    """Return one SPOP runtime function, private or shared between modules."""
    return c_function(spop_checked[definition_index(spop_checked, signature):], signature)


decision_log_entry = spop_function('int decision_log_write(')
uses_native_p2_writer = 'int decision_log_write_observation(' in spop_checked
decision_log_observation = (spop_function('int decision_log_write_observation(')
                            if uses_native_p2_writer else '')
native_p2_signature = 'int decision_log_write_request_complete('
native_p2_entry = (spop_function(native_p2_signature)
                   if uses_native_p2_writer and native_p2_signature in spop_checked else '')
decision_log_producer = decision_log_observation or decision_log_entry
decision_log_renderer = spop_function('void decision_log_render_metadata(')
legacy_metadata_renderer_call = (
    'decision_log_render_metadata(file, state, request, decision, '
    'modsecurity_processed, decision_text, phase4_disruptive'
    + (', request_body_event);' if uses_native_p2_writer else ');')
)
derived_metadata_renderer_call = (
    'decision_log_render_metadata(file, state, request, decision, '
    'modsecurity_processed, decision_text'
    + (', request_body_event);' if uses_native_p2_writer else ');')
)
uses_derived_phase4_state = derived_metadata_renderer_call in normalized_c(decision_log_producer)
metadata_renderer_call = (derived_metadata_renderer_call if uses_derived_phase4_state
                          else legacy_metadata_renderer_call)
expected_phase4_predicate = """int decision_log_phase4_disruptive(
        const notify_request *request,
        const haproxy_modsecurity_decision *decision,
        int modsecurity_processed) {
    return modsecurity_processed && request->http_metadata.is_response_body &&
        decision->phase == 4 && decision->disruptive != 0 &&
        decision->error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE;
}"""
phase4_predicate = ''
if 'int decision_log_phase4_disruptive(' in spop_checked:
    try:
        phase4_predicate = spop_function('int decision_log_phase4_disruptive(')
    except ValueError:
        pass
phase4_predicate_assignment = (
    r'phase4_disruptive\s*=\s*decision_log_phase4_disruptive\(\s*'
    r'request\s*,\s*decision\s*,\s*modsecurity_processed\s*\)\s*;'
)
derived_phase4_state_is_checked = (
    normalized_c(phase4_predicate) == normalized_c(expected_phase4_predicate)
    and re.search(r'(?m)^\s*' + phase4_predicate_assignment, decision_log_producer) is not None
    and re.search(r'(?m)^\s*const\s+int\s+' + phase4_predicate_assignment,
                  decision_log_renderer) is not None
)
common_event_call = (
    'event_serialized = phase4_common_event_write(file, request, decision, '
    'phase4_requested_action(decision, decision_text), "", '
    'safe_decision_reason_code(decision, modsecurity_processed, decision_text), &error);'
)
decision_log_producer_flat = normalized_c(decision_log_producer)
decision_log_metadata = (decision_log_entry + decision_log_observation
                         + native_p2_entry + decision_log_renderer)
phase4_event_writer = spop_function('int phase4_common_event_write(')
ok = True
def check(cond,msg):
    global ok
    print(('PASS' if cond else 'FAIL')+': '+msg)
    ok = ok and cond
check(metadata_renderer_call in decision_log_producer_flat,
      'HAProxy mandatory decision writer invokes the metadata renderer with current operation state')
check(not uses_derived_phase4_state or derived_phase4_state_is_checked,
      'HAProxy derived Phase4 state uses the complete native predicate in writer and renderer')
if uses_native_p2_writer:
    expected_entry = """int decision_log_write(
        agent_state *state, const notify_request *request,
        const haproxy_modsecurity_decision *decision,
        int modsecurity_processed, const char *decision_text) {
    return decision_log_write_observation(state, request, decision,
        modsecurity_processed, decision_text, NULL);
}"""
    p2_flat = normalized_c(native_p2_entry)
    owner_guard = normalized_c("""if (!haproxy_modsecurity_transaction_request_body_event(transaction, &event, &error) ||
            event.meta.transaction_id == NULL ||
            strcmp(event.meta.transaction_id, request->request_id) != 0 ||
            event.meta.integration_mode == NULL ||
            strcmp(event.meta.integration_mode, "spoe-spop-agent") != 0) {""")
    guard_at = p2_flat.find(owner_guard)
    error_at = p2_flat.find('state->decision_log_error = error;', guard_at)
    fail_at = p2_flat.find('return 0;', error_at)
    write_at = p2_flat.find(normalized_c(
        'return decision_log_write_observation(state, request, decision, 1, '
        'decision_text, &event);'), fail_at)
    check(
        normalized_c(decision_log_entry) == normalized_c(expected_entry)
        and 'const msconnector_event *request_body_event' in decision_log_observation
        and guard_at >= 0 and error_at > guard_at
        and fail_at > error_at and write_at > fail_at
        and 'msconnector_error_set(&error, MSCONNECTOR_ERROR_PHASE_SEQUENCE,' in native_p2_entry
        and 'decision_log_finish_staging(file, event_serialized, &serialized_size, &error);' in decision_log_observation
        and 'msconnector_event_file_write(state->decision_log, serialized, &error)' in decision_log_observation,
        'HAProxy native P2 writer binds the original transaction before the atomic metadata row')
check('msconnector_config common_config' in text, 'HAProxy config/runtime embeds msconnector_config common_config')
check('msconnector_config_init' in text and 'msconnector_config_merge' in text and 'msconnector_config_validate' in text, 'HAProxy uses Common config init/merge/validate')
for sym in ['msconnector_parse_bool','msconnector_parse_phase4_mode','msconnector_parse_size']:
    check(sym in text or 'BLOCKED' in text, f'HAProxy uses or documents {sym}')
check('msconnector_parse_bool("on", &bool_value) != 1' in binding, 'Common parser success is treated as return value 1')
check('msconnector_parse_size("1048576", &size_value) != 1' in binding and 'msconnector_parse_size("1m"' not in binding, 'size parser probe uses decimal bytes, not 1m')
check('config_error[0] = \'\\0\';' in binding, 'config error buffer is initialized before use')
check('MSCONNECTOR_DIRECTIVE_' in text or 'msconnector_directive_spec' in text or 'msconnector_directive_adapter' in text, 'HAProxy references Common directive macros/specs/adapters')
check('haproxy_modsecurity_map_owned_request' in text and 'msconnector_request_mapper_contract' in text and 'msconnector_request_mapper_validate_output' in text, 'HAProxy request mapper uses Common request contract')
check('haproxy_modsecurity_map_owned_response' in text and 'msconnector_response_mapper_contract' in text and 'msconnector_response_mapper_validate_output' in text, 'HAProxy response mapper uses Common response contract')
check('haproxy_modsecurity_map_owned_request(' in runtime_text, 'request mapper has a callsite outside mapper.c/.h')
check('haproxy_modsecurity_map_owned_response(' in runtime_text, 'response mapper has a callsite outside mapper.c/.h')
check('haproxy_modsecurity_mapped_request_cleanup(&mapped_request)' in binding, 'request mapper callsite cleans up mapped header array')
check('haproxy_modsecurity_mapped_response_cleanup(&mapped_response)' in binding, 'response mapper callsite cleans up mapped header array')
check('haproxy_modsecurity_mapped_request_cleanup' in mapper and 'haproxy_modsecurity_mapped_response_cleanup' in mapper, 'owned mapper cleanup APIs exist')
check('free(mapped->owned_headers)' in mapper and 'free((void *)' not in mapper, 'cleanup frees non-const owned_headers without const casts')
check('(void *)request->headers' not in mapper and '(void *)response->headers' not in mapper, 'mapper does not cast const request/response headers for free')
host_validation_call = 'haproxy_validate_source_headers(src->headers, src->header_count, 1,'
headers_to_common_call = 'haproxy_headers_to_common(src->headers, src->header_count,'
request_header_validation = '''if (haproxy_validate_source_headers(src->headers, src->header_count, 1,
            error, error_len) != 1) {
        return 0;
    }'''
host_rejection = '''if (host_header == 0 || host_header->value == 0 ||
            host_header->value_size == 0U) {
        haproxy_mapper_error(error, error_len, "missing or invalid Host header");
        haproxy_modsecurity_mapped_request_cleanup(out);
        return 0;
    }'''
request_validation = '''rc = msconnector_request_mapper_validate_output(contract, &out->request, error, error_len);
    if (rc != 1) {
        haproxy_modsecurity_mapped_request_cleanup(out);
        return 0;
    }'''
common_request_validation = '''if (msconnector_request_validate(&out->request) != 1) {
        haproxy_mapper_error(error, error_len, "invalid mapped request headers");
        haproxy_modsecurity_mapped_request_cleanup(out);
        return 0;
    }'''
response_validation = '''rc = msconnector_response_mapper_validate_output(contract, &out->response, error, error_len);
    if (rc != 1) {
        haproxy_modsecurity_mapped_response_cleanup(out);
        return 0;
    }'''
common_response_validation = '''if (msconnector_response_validate(&out->response) != 1) {
        haproxy_mapper_error(error, error_len, "invalid mapped response headers");
        haproxy_modsecurity_mapped_response_cleanup(out);
        return 0;
    }'''
config_merge_validation = '''if (msconnector_config_merge(&created->common_config, &created->common_config,
                &config->common_config) != 1 ||
                msconnector_config_validate(&created->common_config, config_error,
                    sizeof(config_error)) != 1) {
            copy_message(decision->log_message, sizeof(decision->log_message),
                config_error[0] != '\\0' ? config_error : "Common config validation failed");
            haproxy_modsecurity_engine_destroy(created);
            return 1;
        }'''
check(config_merge_validation in engine_creator,
      'engine configuration treats Common merge and validation return 1 as success')
check(request_header_validation in request_mapper and
      request_mapper.index(request_header_validation) < request_mapper.index(headers_to_common_call),
      'request mapper validates exactly one Host before owned-header allocation')
check('if (haproxy_header_name_is(name, "host")) {' in header_validator and
      '++host_count;' in header_validator and
      'if (require_host && host_count != 1U) {' in header_validator and
      '"missing or duplicate Host header"' in header_validator,
      'header validation rejects missing or duplicate Host before mapper allocation')
check('msconnector_headers_find_first(out->request.headers' in request_mapper,
      'request mapper looks up Host header explicitly')
check(host_rejection in request_mapper,
      'request mapper rejects empty Host and cleans allocated mapper state')
check('out->request.server.address = src->server_ip;' in request_mapper and
      'out->request.hostname = host_header->value;' in request_mapper and
      'out->request.hostname = src->server_ip;' not in request_mapper and
      request_mapper.index(host_rejection) < request_mapper.index('out->request.hostname = host_header->value;'),
      'request mapper derives hostname from validated Host and keeps server_ip as server address')
check(request_validation in request_mapper and common_request_validation in request_mapper,
      'request mapper evaluates Common validation returns and cleans failures')
check(response_validation in response_mapper and common_response_validation in response_mapper,
      'response mapper evaluates Common validation returns and cleans failures')
check('return 1;' in mapper, 'request/response mappers return 1 on success')
check('msconnector_headers_find_first' in text, 'HAProxy uses Common header lookup helpers')
check('msconnector_event_write_jsonl_line' in text or 'msconnector_rule_id_extract_' in text or 'msconnector_json_escape' in text or 'msconnector_sanitize_log_message' in text, 'HAProxy uses Common event/rule/json/log primitives or documents gap')
check('char common_rule_id[64] = {0};' in rule_id_decoder,
      'rule-id buffer is initialized before extraction')
check(rule_id_decoder_is_bounded, 'rule-id extraction only uses positive results')
for field in [
    'rule_message', 'matched_variable', 'matched_value_snippet', 'redirect_url',
    'client_ip', 'method', 'uri', 'host',
]:
    check(f'JSON_FIELD_STRING("{field}"' not in decision_log_metadata,
          f'HAProxy decision JSONL omits payload-bearing field {field}')
check(metadata_renderer_call in decision_log_producer_flat and
      'safe_decision_reason_code' in decision_log_renderer and
      'json_write_string(file, reason_code)' in decision_log_renderer,
      'HAProxy decision JSONL emits a bounded safe reason code')
check(metadata_renderer_call in decision_log_producer_flat and
      common_event_call in decision_log_producer_flat and
      'actual_action = "";' in decision_log_renderer and
      'actual_action = phase4_actual_action' not in decision_log_metadata and
      'JSON_FIELD_STRING("transport_result", "not_observable")' in decision_log_renderer and
      'event.decision.actual_action = actual_action;' in phase4_event_writer and
      'event.http.transport_result = "not_observable";' in phase4_event_writer,
      'HAProxy pre-ACK response metadata leaves actual host action and transport unobserved')
check('phase4_common_event_write' in spop_runtime and
      'msconnector_event_write_jsonl_line' in spop_runtime and
      'event.meta.event = "phase4_intervention"' in spop_runtime and
      'event.meta.message_id' in spop_runtime,
      'HAProxy Phase4 diagnostics also emit the Common metadata-only event model')
check('http-response wait-for-body' not in haproxy_harness,
      'HAProxy host harness does not delay output with a response-body wait-for-body sample')
check('decision->log_message' not in decision_log_metadata and
      'reason != 0 ? reason' not in decision_log_metadata,
      'HAProxy decision JSONL does not serialize intervention log text')
check('NOTIFY header[%u] name=%s value=%s' not in spop_runtime and
      'method=%s path=%s uri=%s host=%s test_header=%s' not in spop_runtime,
      'HAProxy agent log does not serialize raw request header or URI values')
check('build_decision_ack_payload(&ack_payload, &decision,\n                        safe_decision_reason_code(' in spop_runtime,
      'HAProxy ACK error variable uses a safe classification instead of intervention text')
for bad in ['haproxy_parse_bool(', 'haproxy_parse_phase4(', 'haproxy_parse_size(', 'haproxy_json_escape(', 'haproxy_rule_id_extract(']:
    check(bad not in text, f'no duplicate helper {bad}')
for forbidden in ['production verified claim', 'runtime verified claim', 'full-matrix verified claim', 'crs verified claim']:
    check(forbidden not in text.lower(), f'no unsupported {forbidden}')
sys.exit(0 if ok else 1)
