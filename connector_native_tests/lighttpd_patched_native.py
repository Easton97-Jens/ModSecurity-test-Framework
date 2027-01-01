"""On-demand actual patched-lighttpd / original Rust Core native evidence.

This current-identity H1 fixture consumes a separately reviewed Parent-built
ABI-2 host/module. It does not activate or replace any default inventory case.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import threading
import time

from connector_native_tests import rust_invoke
from connector_native_tests.haproxy_native import verify_events
from connector_native_tests.lighttpd_stock_native import decode_json
from connector_native_tests.native_common import NativeLane, NativeLaneError, _artifact, _loaded_artifacts, _private_file
from modsecurity_connector_ci.lib import active_test_inventory as active

PROFILE = 'lighttpd-rust-patched-native'
PREFIX = b'first:'
TAIL = b'p4-marker'
ORDINARY = b'ordinary-response'
PHASES = ['request_headers', 'request_body', 'response_headers', 'response_body']
RULES = '''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 1048576
SecResponseBodyLimitAction Reject
SecRule REQUEST_URI "@streq /p1" "id:991001,phase:1,deny,status:403,nolog"
SecRule REQUEST_BODY "@contains blocked" "id:991002,phase:2,deny,status:403,nolog"
SecRule RESPONSE_HEADERS:X-Stage "@streq 3" "id:991003,phase:3,deny,status:403,nolog"
SecRule RESPONSE_BODY "@contains p4-marker" "id:991004,phase:4,deny,status:403,nolog"
SecRule REQUEST_URI "@streq /same" "id:991011,phase:1,pass,nolog,setvar:tx.native_original=kept"
SecRule TX:native_original "@streq kept" "id:991013,phase:3,deny,status:403,nolog"
SecRule REQUEST_URI "@streq /redirect" "id:991006,phase:1,redirect:https://example.test/next,status:302,nolog"
'''


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tree_digest(root):
    value = hashlib.sha256()
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise NativeLaneError('reviewed SDK source contains a symlink')
        if path.is_file():
            value.update(os.fsencode(path.relative_to(root))+b'\0'+_artifact(path)['sha256'].encode()+b'\0')
        elif not path.is_dir():
            raise NativeLaneError('reviewed SDK source contains a special file')
    return value.hexdigest()


def contract_values(path):
    result = {}
    for line in path.read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or key in result or not value:
            raise NativeLaneError('native version contract has an invalid or repeated entry')
        result[key] = value
    return result


def verify_review(review, binding, contract, builder_digest, lock_digest):
    if review.get('schema_version') != 1 or review.get('profile') != 'lighttpd-patched' \
            or review.get('version') != contract['LIGHTTPD_VERSION'] \
            or review.get('archive_sha256') != contract['LIGHTTPD_SHA256'] \
            or review.get('source_url') != contract['LIGHTTPD_DOWNLOAD_URL'] \
            or review.get('plugin_hook_abi') != 2 or review.get('native_engine_feature') is not True \
            or review.get('rust_source_sha256') != binding['connector_rust_source_sha256'] \
            or review.get('cargo_lock_sha256') != lock_digest \
            or review.get('builder_sha256') != builder_digest \
            or review.get('project_c_module_copied') is not False \
            or review.get('external_host_patch_applied') is not True \
            or review.get('release_patch_source_verified') is not True \
            or review.get('sdk_generated_sources_reproduced') is not False \
            or review.get('http_executed') is not False:
        raise NativeLaneError('native lighttpd build review differs from exact source/ownership/ABI')
    generated = review.get('sdk_generated_sources')
    if not isinstance(generated, dict) or len(generated) != 38:
        raise NativeLaneError('native SDK bootstrap inputs are missing or substituted')


class Barrier:
    def __init__(self):
        self.release = threading.Event()
        self.finish = threading.Event()


class Origin(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self):
        super().__init__(('127.0.0.1', 0), Handler)
        self.barriers = {}
        self.observed = []
        self.errors = []
        self.lock = threading.Lock()

    def handle_error(self, _request, _address):
        with self.lock:
            self.errors.append({'case':'unknown', 'error':type(sys.exception()).__name__})


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def do_HEAD(self):
        self.respond()

    def respond(self):
        name = self.headers.get('X-Rust-Case', '')
        try:
            if not re.fullmatch(r'[a-z0-9-]{1,96}', name):
                raise NativeLaneError('source case identity is invalid')
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 <= length <= 1024*1024:
                raise NativeLaneError('source request entity exceeds its bound')
            body = self.rfile.read(length)
            with self.server.lock:
                self.server.observed.append({'case':name,'path':self.path,'body_length':len(body)})
            payload = TAIL if self.path == '/p4' else b'ok' if self.path == '/health' else ORDINARY
            status = 204 if self.path == '/204' else 304 if self.path == '/304' else 200
            if self.path == '/interim':
                self.wfile.write(b'HTTP/1.1 100 Continue\r\n\r\n')
                self.wfile.flush()
            self.send_response(status)
            self.send_header('Content-Type', 'text/plain')
            if self.path == '/p3':
                self.send_header('X-Stage', '3')
            barrier = self.server.barriers.get(name)
            if barrier:
                if self.path == '/upstream-close':
                    self.send_header('Content-Length', str(len(PREFIX+TAIL)+100))
                else:
                    self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                self.wfile.write(PREFIX if self.path == '/upstream-close' else
                    f'{len(PREFIX):x}\r\n'.encode()+PREFIX+b'\r\n')
                self.wfile.flush()
                if not barrier.release.wait(4):
                    raise TimeoutError('real client prefix observation')
                if self.path != '/upstream-close':
                    self.wfile.write(f'{len(TAIL):x}\r\n'.encode()+TAIL+b'\r\n0\r\n\r\n')
                    self.wfile.flush()
                barrier.finish.set()
            else:
                self.send_header('Content-Length', '0' if status in (204,304) else str(len(payload)))
                self.end_headers()
                if self.command != 'HEAD' and status not in (204,304):
                    # The first lent entity range may schedule this host's P3.
                    # Offer its bounded entity in one write before intervention.
                    self.wfile.write(payload)
                    self.wfile.flush()
            self.close_connection = True
        except Exception as error:
            with self.server.lock:
                self.server.errors.append({'case':name,'error':type(error).__name__})
            self.close_connection = True


def free_port():
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1',0))
        return reservation.getsockname()[1]


def exchange(port, name, path, *, method='GET', body=b'', barrier=None):
    client = http.client.HTTPConnection('127.0.0.1', port, timeout=4)
    prefix = b''
    try:
        client.request(method, path, body=body,
            headers={'Host':'example.test','X-Rust-Case':name})
        response = client.getresponse()
        expected_length = response.length
        identity = response.getheader('X-Msconnector-Host-Transaction-Id')
        if barrier:
            prefix = response.read(len(PREFIX))
            if prefix != PREFIX or barrier.finish.is_set():
                raise NativeLaneError('actual client prefix did not precede controlled source EOS')
            barrier.release.set()
        incomplete = False
        try:
            rest = response.read(64*1024+1)
        except http.client.IncompleteRead as error:
            rest, incomplete = error.partial, True
        payload = prefix+rest
        if expected_length is not None and len(payload) < expected_length:
            incomplete = True
        if len(payload) > 64*1024:
            raise NativeLaneError('actual client entity exceeds its bound')
        return {'status':response.status,'body':payload,'identity':identity,
            'message_framing_complete':not incomplete,'first_byte_before_eos':bool(barrier),
            'first_prefix_bytes':len(prefix),'location':response.getheader('Location')}
    finally:
        if barrier:
            barrier.release.set()
        client.close()


def verify_physical(observed, *, status, body=None, incomplete=False, late=False, location=None):
    if observed.get('status') != status or observed.get('message_framing_complete') is not (not incomplete):
        raise NativeLaneError('actual native lighttpd status/framing differs')
    if not isinstance(observed.get('body'), bytes) or (body is not None and observed['body'] != body):
        raise NativeLaneError('actual native lighttpd entity differs')
    if late and (observed.get('first_byte_before_eos') is not True
            or observed.get('first_prefix_bytes') != len(PREFIX) or not observed['body'].startswith(PREFIX)):
        raise NativeLaneError('native late action lacks a real prefix-before-EOS observation')
    if location is not None and observed.get('location') != location:
        raise NativeLaneError('native redirect differs from actual client metadata')


class Lane(NativeLane):
    def __init__(self, args):
        super().__init__(args, profile=PROFILE, prefix='lighttpd-patched-native-', stop_signal=signal.SIGINT)
        self.children = []
        self.native_pids = {}
        self.teardown = []
        self.origin = None
        self.origin_thread = None
        self.review = None
        self.receipt.update(scenarios=[], configuration_checks=[], http_observations=[],
            qualification_scope='bounded current-identity single-process identity-encoded H1; full profile acceptance remains required')

    def input(self, path):
        record = _artifact(path)
        self.inputs[path] = record['sha256']
        self.receipt.setdefault('inputs', {})[str(path)] = record
        return path

    def stage(self, name, command, timeout=60):
        # Preserve executable argv as JSON scalars even when native callers
        # supply Path objects; a failed stage must still retain its receipt.
        return super().stage(name,list(map(str,command)),timeout)

    def bindings(self):
        super().bindings()
        for path, digest in self.inputs.items():
            if _artifact(path)['sha256'] != digest:
                raise NativeLaneError('selected native lighttpd input changed during invocation')
        if self.review and tree_digest(Path(self.review['sdk_source'])) != self.review['sdk_source_sha256']:
            raise NativeLaneError('reviewed external SDK source changed during invocation')

    def launch(self, name, arguments, environment=None):
        self.bindings()
        with rust_invoke._open_log(self.directory/(name+'.stdout')) as out:
            with rust_invoke._open_log(self.directory/(name+'.stderr')) as err:
                process = subprocess.Popen([*map(str,arguments)],
                    cwd=self.context.connector,env=environment or self.environment,
                    stdout=out,stderr=err,start_new_session=True)
        self.children.append((name,process))
        return process

    def stop(self, name, process):
        if process.poll() is None:
            native = self.native_pids.get(process.pid)
            if native is None or os.getpgid(native) != process.pid \
                    or Path(f'/proc/{native}/exe').resolve(strict=True) != self.host:
                raise NativeLaneError('owned native host identity was lost before drain')
            os.kill(native,signal.SIGINT)
            process.wait(timeout=6)
        if process.returncode != 0 or active._process_group_exists(process.pid):
            raise NativeLaneError('native lighttpd did not drain with zero exit and an empty process group')
        result = {'name':name,'actual_stop_signal':'SIGINT','exit_code':0,'process_group_gone':True}
        self.teardown.append(result)
        return result

    def configuration(self, directory, rules, *, mode='safe', request_mode='streaming',
                      response_mode='streaming', gate='pre-upstream', enabled=True,
                      extra='', port=None, upstream=9, stream=False, path=None):
        runtime = directory/'runtime.conf'
        _private_file(runtime, f'enabled=on\nrules_file={rules}\nevent_path={directory/"events.jsonl"}\n'
            f'request_body_mode={request_mode}\nresponse_body_mode={response_mode}\nphase4_mode={mode}\n'+extra)
        self.input(runtime)
        config = directory/'lighttpd.conf'
        directive = f'msconnector.request-body-gate = {json.dumps(gate)}\n' if gate is not None else ''
        _private_file(config, f'''server.modules = ( "mod_msconnector", "mod_proxy" )
server.document-root = {json.dumps(str(directory))}
server.bind = "127.0.0.1"
server.port = {port or free_port()}
server.pid-file = {json.dumps(str(directory/'host.pid'))}
server.errorlog = {json.dumps(str(directory/'host-error.log'))}
server.stream-response-body = {1 if stream else 0}
msconnector.enabled = "{'enable' if enabled else 'disable'}"
msconnector.config-file = {json.dumps(str(path) if path is not None else str(runtime))}
msconnector.expose-host-transaction-id = "enable"
{directive}proxy.server = ( "" => ( ( "host" => "127.0.0.1", "port" => {upstream} ) ) )
''')
        return self.input(config)

    def configuration_guards(self):
        controls = [
            ('valid-off',True,{'mode':'off'}), ('valid-safe',True,{}),
            ('valid-strict',True,{'mode':'strict'}),
            ('disabled-no-runtime',True,{'enabled':False,'path':Path('/nonexistent-native-runtime')}),
            ('request-buffered',False,{'request_mode':'buffered'}),
            ('response-buffered',False,{'response_mode':'buffered'}),
            ('streaming-no-gate',False,{'gate':None}),
            ('streaming-invalid-gate',False,{'gate':'late'}),
            ('none-with-gate',False,{'request_mode':'none'}),
            ('strict-unobserved',False,{'mode':'strict','response_mode':'none'}),
            ('invalid-runtime',False,{'extra':'unknown_native_option=on\n'}),
            ('missing-runtime',False,{'path':Path('/nonexistent-native-runtime')}),
        ]
        for name,expected,options in controls:
            directory = self.directory/('startup-'+name)
            directory.mkdir(mode=0o700)
            rules = self.input(_write(directory/'rules.conf',RULES))
            config = self.configuration(directory,rules,**options)
            process = self.launch('startup-'+name,[self.host,'-tt','-f',config,'-m',self.modules])
            code = process.wait(timeout=8)
            if active._process_group_exists(process.pid) or (code == 0) is not expected or code < 0:
                raise NativeLaneError('actual native startup control failed: '+name)
            self.receipt['configuration_checks'].append({'name':name,'exit_code':code,'accepted':code == 0})

    def ready(self, process, port, pidfile):
        deadline = time.monotonic()+8
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise NativeLaneError('actual native lighttpd exited before readiness')
            # Creation precedes publication of the native PID. An empty
            # file is not readiness; retain the same bounded deadline and
            # validate executable/group identity once a PID is available.
            published = pidfile.read_text().strip() if pidfile.exists() else ''
            if published:
                native = int(published)
                if Path(f'/proc/{native}/exe').resolve(strict=True) != self.host or os.getpgid(native) != process.pid:
                    raise NativeLaneError('actual native host identity differs from selected executable/group')
                self.native_pids[process.pid] = native
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.2):
                        return native
                except OSError:
                    pass
            time.sleep(.02)
        raise NativeLaneError('actual native lighttpd readiness deadline expired')

    def scenario(self, label, *, mode='safe', special=None):
        directory = self.directory/label
        directory.mkdir(mode=0o700)
        text = RULES
        if special == 'request-limit':
            text = text.replace('SecRequestBodyLimit 1048576','SecRequestBodyLimit 8').replace('SecRequestBodyNoFilesLimit 1048576','SecRequestBodyNoFilesLimit 8')
        if special == 'response-limit':
            text = text.replace('SecResponseBodyLimit 1048576','SecResponseBodyLimit 8')
        rules = self.input(_write(directory/'rules.conf',text))
        port = free_port()
        config = self.configuration(directory,rules,mode=mode,port=port,
            upstream=self.origin.server_port,stream=special in ('late','response-limit','upstream'))
        self.stage(label+'-configuration',[self.host,'-tt','-f',config,'-m',self.modules])
        environment = dict(self.environment,MSCONNECTOR_LIGHTTPD_NATIVE_RUN_ID=self.directory.name)
        process = self.launch(label+'-host',[self.host,'-D','-f',config,'-m',self.modules],environment)
        native = self.ready(process,port,directory/'host.pid')
        mapped = _loaded_artifacts(native,self.receipt['artifacts'],names=('lighttpd','module','libmodsecurity'))
        cases = [
            ('allow','/allow','GET',b'',200,None,None,False,ORDINARY),
            ('p1','/p1','GET',b'',403,'deny','991001',False,None),
            ('p2','/p2','POST',b'blocked',403,'deny','991002',False,None),
            ('p3','/p3','GET',b'',403,'deny','991003',False,None),
            ('p4','/p4','GET',b'',403,'deny','991004',False,None),
            ('same','/same','GET',b'',403,'deny','991013',False,None),
            ('redirect','/redirect','GET',b'',302,'redirect','991006',False,b''),
            ('head','/allow','HEAD',b'',200,None,None,False,b''),
            ('empty204','/204','GET',b'',204,None,None,False,b''),
            ('empty304','/304','GET',b'',304,None,None,False,b''),
            ('interim','/interim','GET',b'',200,None,None,False,ORDINARY),
        ]
        if special in ('late','response-limit','upstream'):
            action = None if special == 'upstream' else 'abort_connection' if mode == 'strict' or special == 'response-limit' else 'log_only'
            cases = [('late','/upstream-close' if special == 'upstream' else '/late','GET',b'',200,
                action,None if special != 'late' else '991004',True,PREFIX+TAIL if action == 'log_only' else None)]
        if special == 'request-limit':
            cases = [('p2','/p2','POST',b'0123456789abcdef',403,'deny',None,False,None)]
        cases.append(('health','/health','GET',b'',200,None,None,False,b'ok'))
        expected = {}
        observations = []
        for short,path,method,body,status,action,rule,late,payload in cases:
            name = label+'-'+short
            barrier = Barrier() if late else None
            if barrier:
                self.origin.barriers[name] = barrier
            observed = exchange(port,name,path,method=method,body=body,barrier=barrier)
            incomplete = bool(late and (action == 'abort_connection' or special == 'upstream'))
            verify_physical(observed,status=status,body=payload,incomplete=incomplete,late=late,
                location='https://example.test/next' if short == 'redirect' else None)
            identity = observed['identity']
            if not isinstance(identity,str) or not re.fullmatch(rf'lighttpd-{native}-[1-9][0-9]*',identity) or identity in expected:
                raise NativeLaneError('actual native response lost or repeated its trusted host identity')
            phases = PHASES[:1] if short == 'p1' or short == 'redirect' else PHASES[:2] if short == 'p2' else PHASES[:3] if short in ('p3','same') else PHASES
            cause = 'upstream_disconnect' if special == 'upstream' and short == 'late' else 'body_limit' if special in ('request-limit','response-limit') and short != 'health' else None
            response_bytes = None
            if 'response_body' in phases:
                response_bytes = 2 if short == 'health' else 0 if short in ('head','empty204','empty304') else \
                    len(PREFIX) if special == 'upstream' else len(PREFIX+TAIL) if late else \
                    len(TAIL) if short == 'p4' else len(ORDINARY)
            expected[identity] = {'name':name,'phases':phases,'action':action,'rule':rule,
                'visible':status,'error':cause,'error_phase':'request_body' if special == 'request-limit' else 'response_body',
                'unfinished_response':special == 'upstream' and short == 'late',
                'response_bytes':response_bytes,
                'request_bytes':None if short in ('p1','redirect') else len(body)}
            public = {key:value for key,value in observed.items() if key != 'body'}
            public.update(name=name,body_length=len(observed['body']))
            observations.append(public)
            self.receipt['http_observations'].append(public)
        teardown = self.stop(label+'-host',process)
        events_path = directory/'events.jsonl'
        raw = events_path.read_bytes()
        if len(raw) > 1024*1024 or not raw.endswith(b'\n') or events_path.stat().st_mode & 0o077:
            raise NativeLaneError('original native events are not bounded, private and complete')
        self.input(events_path)
        rows = [decode_json(line) for line in raw.splitlines()]
        transactions = verify_events(rows,run_id=self.directory.name,host_pid=native,expected=expected,
            connector='lighttpd',integration_mode='patched-native-lighttpd',transaction_pattern=rf'lighttpd-{native}-[1-9][0-9]*')
        self.receipt['scenarios'].append({'name':label,'native_host_pid':native,'loaded_sdk':mapped,
            'checks':observations,'native_transactions':transactions,'original_event_count':len(rows),'teardown':teardown})

    def prepare_native_host(self):
        path = self.input(self.args.lighttpd_build_review)
        if path.stat().st_size > 256*1024 or _artifact(path)['sha256'] != self.args.lighttpd_build_review_sha256:
            raise NativeLaneError('selected native lighttpd build review differs or exceeds bound')
        review = decode_json(path.read_bytes())
        if review.get('review_type') == 'lighttpd-rust-host-abi2-build-review/v1':
            from connector_native_tests import lighttpd_rust_host_review as rust_review
            try:
                selected = rust_review.select_artifacts(path,self.args.lighttpd_build_review_sha256,self.context,self.binding)
            except rust_review.ReviewError as error:
                raise NativeLaneError('Rust-host build review differs: '+str(error)) from error
            self.review = selected['review']
            for selected_path,digest in selected['inputs'].items():
                self.input(selected_path)
                if _artifact(selected_path)['sha256'] != digest:
                    raise NativeLaneError('selected Rust-host input changed during dispatch')
            self.host = selected['host']
            self.modules = selected['modules']
            self.receipt['artifacts'].update(selected['artifacts'])
            self.receipt.update(host_hook_provider=selected['host_hook_provider'],
                host_build_admission_scope=selected['admission_scope'])
        else:
            root = self.context.connector
            contract = self.input(root/'connectors/lighttpd/lighttpd-version.contract')
            builder = self.input(root/'modsecurity-connectors/lighttpd/tools/build-native.py')
            verify_review(review,self.binding,contract_values(contract),_artifact(builder)['sha256'],_artifact(root/'Cargo.lock')['sha256'])
            if review['version_contract_sha256'] != _artifact(contract)['sha256']:
                raise NativeLaneError('native selected version contract changed')
            self.review = review
            for record in [*review['build_inputs'].values(),*review['sdk_generated_sources'].values(),
                           *review['external_modules'].values(),review['sdk_build_info'],review['sdk_configuration'],
                           review['native_sdk'],*review['artifacts'].values()]:
                if _artifact(Path(record['path'])) != record:
                    raise NativeLaneError('native reviewed input/artifact differs')
                self.input(Path(record['path']))
            self.host = Path(review['artifacts']['lighttpd']['path']).resolve(strict=True)
            self.modules = Path(review['modules_directory']).resolve(strict=True)
            self.receipt['artifacts'].update(lighttpd=review['artifacts']['lighttpd'],
                module=review['artifacts']['rust_module'],libmodsecurity=review['native_sdk'])
        self.stage('rust-compiler',['rustc','--version','--verbose'])
        compiler = (self.directory/'rust-compiler.stdout').read_text().strip()
        if compiler != review['rust_compiler']:
            raise NativeLaneError('current compiler differs from reviewed native module')
        self.receipt.update(rust_compiler=compiler,host_build_review_sha256=_artifact(path)['sha256'])
        self.stage('sdk-identity',['cargo','test','--locked','-p','modsecurity-rs','--test','engine_lifecycle',
            'engine_is_libmodsecurity_3_0_18_or_newer','--','--exact','--nocapture'],timeout=180)
        diagnostic = (self.directory/'sdk-identity.stderr').read_text()
        found = re.search(r'LIBMODSECURITY_RUNTIME_VERSION=([0-9]+\.[0-9]+\.[0-9]+)',diagnostic)
        if found is None or found[1] != self.args.modsecurity_version:
            raise NativeLaneError('actual modsecurity-rs native SDK version differs')
        self.receipt['sdk_identity_probe_version'] = found[1]
        self.stage('host-context',[sys.executable,'-P','-m','modsecurity_connector_ci.runtime.common.hostruntime_preflight',
            '--execution-context-only','--connector','lighttpd','--profile',PROFILE,
            '--runtime-root',self.directory,'--output-dir',self.directory/'preflight'])
        self.configuration_guards()

    def execute(self):
        self.prepare_native_host()
        self.origin = Origin()
        self.origin_thread = threading.Thread(target=self.origin.serve_forever,name='lighttpd-patched-origin')
        self.origin_thread.start()
        self.scenario('basic')
        self.scenario('late-safe',special='late')
        self.scenario('late-strict',mode='strict',special='late')
        self.scenario('request-limit',special='request-limit')
        self.scenario('response-limit',special='response-limit')
        self.scenario('upstream',special='upstream')
        if self.origin.errors or any(row['path'] in ('/p1','/p2','/redirect') for row in self.origin.observed):
            raise NativeLaneError('native source error or pre-upstream intervention reached the source')
        self.receipt.update(http_count=len(self.receipt['http_observations']),
            transaction_count=sum(len(item['native_transactions']) for item in self.receipt['scenarios']),
            original_event_count=sum(item['original_event_count'] for item in self.receipt['scenarios']),status='PASS')
        self.bindings()
        return 0

    def cleanup(self):
        forced = False
        for name,process in reversed(self.children):
            if process.poll() is None:
                try:
                    self.stop(name,process)
                except (OSError,ValueError,subprocess.SubprocessError):
                    forced = True
                    active._terminate_process_group(process)
            elif active._process_group_exists(process.pid):
                forced = True
                active._terminate_process_group(process)
        if self.origin:
            for barrier in self.origin.barriers.values():
                barrier.release.set()
                barrier.finish.set()
            self.origin.shutdown()
            self.origin.server_close()
        if self.origin_thread:
            self.origin_thread.join(timeout=5)
        self.receipt['origin_errors'] = list(self.origin.errors) if self.origin else []
        self.receipt['origin_observations'] = list(self.origin.observed) if self.origin else []
        self.receipt['cleanup'].update(no_forced_cleanup=not forced,
            process_groups_gone=all(not active._process_group_exists(process.pid) for _,process in self.children),
            origin_thread_gone=self.origin_thread is None or not self.origin_thread.is_alive())
        if self.receipt['origin_errors'] or not all(self.receipt['cleanup'].values()):
            raise NativeLaneError('native source error or owned resource survived cleanup')


def _write(path,text):
    _private_file(path,text)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lighttpd-build-review',type=Path,required=True)
    parser.add_argument('--lighttpd-build-review-sha256',required=True)
    parser.add_argument('--modsecurity-version',required=True)
    args = parser.parse_args(argv)
    lane = None
    code = 1
    previous = signal.signal(signal.SIGTERM,active._termination_requested)
    previous_alarm = signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(subprocess.TimeoutExpired('native lighttpd lane',600)))
    previous_timer = signal.setitimer(signal.ITIMER_REAL,600)
    started = time.monotonic()
    try:
        lane = Lane(args)
        code = lane.execute()
    except (ValueError,OSError,KeyError,subprocess.SubprocessError,http.client.HTTPException) as error:
        if lane:
            lane.receipt.update(status='FAIL',reason=type(error).__name__,diagnostic_detail=str(error)[:512])
        else:
            print('Native lighttpd preflight failed: '+type(error).__name__,file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        if lane:
            try:
                lane.cleanup()
                lane.bindings()
            except (ValueError,OSError,subprocess.SubprocessError) as error:
                code = 1
                lane.receipt.update(status='FAIL',cleanup_error=type(error).__name__)
            lane.receipt['exit_code'] = code
            rust_invoke._write_json(lane.directory/'summary.json',lane.receipt)
            print(f'Native Rust patched lighttpd lane: {lane.receipt["status"]}; {lane.directory/"summary.json"}')
        signal.signal(signal.SIGTERM,previous)
        signal.signal(signal.SIGALRM,previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL,max(.001,previous_timer[0]-(time.monotonic()-started)),previous_timer[1])
    return code


if __name__ == '__main__':
    raise SystemExit(main())
