"""Derive direct execution from one authenticated isolation-controller revision.

Archived originals remain inert and unchanged. Callers must also bind relocation
and final executed source hashes; this transformation is no runtime acceptance.
"""
from __future__ import annotations

import ast
import hashlib


CONTROLLER_ORIGINAL_SHA256 = '76d5319b726a8fdba12b01ccc946aac80e8442f72ad4e262ff314f3f1db838b8'
ADMISSION_ORIGINAL_SHA256 = '99d9206e12afcc7bea684da1a6d6fc08a32be282984d81300476312c875f230f'
MAX_SOURCE_BYTES = 2 * 1024 * 1024
FORMAT = 'authenticated-direct-isolation-projection-v1'


def _authenticated(source, expected):
    if not isinstance(source, bytes) or len(source) > MAX_SOURCE_BYTES:
        raise ValueError('isolation source must be bounded bytes')
    if hashlib.sha256(source).hexdigest() != expected:
        raise ValueError('isolation source differs from the reviewed original')
    return source


def _replace(source, original, derived, count=1):
    if source.count(original) != count:
        raise ValueError('reviewed isolation transformation anchor differs')
    return source.replace(original, derived)


def _controller(source):
    edits = (
        (b"RTK = '/root/.local/bin/rtk'\n", b'', 1),
        (b"subprocess.run([RTK, 'proxy', *command]", b'subprocess.run(command', 1),
        (b"ROOT / 'rtk-data'", b"ROOT / 'data'", 2),
        (b'for p in (RTK, *SYSTEM.values()', b'for p in (*SYSTEM.values()', 1),
        (b"args = [RTK, 'proxy', SYSTEM['unshare']", b"args = [SYSTEM['unshare']", 1),
        (b'early RTK exit', b'early launcher exit', 1),
        (b"    bind(RTK, '/opt/controller/rtk', False)\n", b'', 1),
        (b", '/opt/controller/rtk'", b'', 1),
        (b"'/task/rtk-data'", b"'/task/data'", 1),
        (b'    # setpriv replaces PID1 before candidate RTK exists. There must be no\n'
         b'    # privileged RTK parent left reachable in the candidate PID namespace.\n',
         b'    # setpriv replaces PID1 before candidate execution. No privileged setup\n'
         b'    # process remains reachable in the candidate PID namespace.\n', 1),
    )
    for original, derived, count in edits:
        source = _replace(source, original, derived, count)
    return source


def derive_isolation_sources(controller, admission):
    """Preserve all original admission/isolation checks before approved direct exec."""
    original_controller = _authenticated(controller, CONTROLLER_ORIGINAL_SHA256)
    original_admission = _authenticated(admission, ADMISSION_ORIGINAL_SHA256)
    controller = _controller(original_controller)
    admission = _replace(
        original_admission,
        b"os.execv('/opt/controller/rtk', ['/opt/controller/rtk', 'proxy', *sys.argv[2:]])",
        b'os.execv(sys.argv[2], sys.argv[2:])')
    for source in (controller, admission):
        if b'rtk' in source.lower():
            raise ValueError('unsupported remaining command proxy reference')
        ast.parse(source)
    return controller, admission, {
        'format': FORMAT,
        'controller_original_sha256': CONTROLLER_ORIGINAL_SHA256,
        'admission_original_sha256': ADMISSION_ORIGINAL_SHA256,
        'controller_derived_sha256': hashlib.sha256(controller).hexdigest(),
        'admission_derived_sha256': hashlib.sha256(admission).hexdigest(),
        'source_copy_only': True,
        'runtime_qualified': False,
    }
