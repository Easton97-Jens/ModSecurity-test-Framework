"""Derive explicitly recorded native-command fixtures from authenticated originals.

Original archived objects remain unchanged. The result is a new fixture source,
whose identity must be included in the caller's executed-input ledger.
"""
from __future__ import annotations

import ast
import hashlib
import re


MAX_SOURCE_BYTES = 2 * 1024 * 1024


def project_compiler_wrapper(source, expected_sha256):
    """Project only the two exact archived POSIX compiler wrapper templates."""
    if not isinstance(source, bytes) or len(source) > MAX_SOURCE_BYTES:
        raise ValueError('compiler wrapper must be bounded bytes')
    original_sha = hashlib.sha256(source).hexdigest()
    if original_sha != expected_sha256:
        raise ValueError('original source hash differs from authenticated input')
    for compiler in (b'/usr/bin/gcc', b'/usr/bin/g++'):
        if source == b'#!/bin/sh\nexec rtk proxy ' + compiler + b' "$@"\n':
            derived = b'#!/bin/sh\nexec ' + compiler + b' "$@"\n'
            return derived, {'format': 'authenticated-direct-compiler-wrapper-v1',
                'original_sha256': original_sha, 'derived_sha256': hashlib.sha256(derived).hexdigest(),
                'compiler': compiler.decode(), 'source_copy_only': True, 'runtime_qualified': False}
    raise ValueError('unsupported compiler wrapper template')


def _wrapped_list(node):
    return (isinstance(node, ast.List) and len(node.elts) >= 3
            and all(isinstance(item, ast.Constant) for item in node.elts[:2])
            and node.elts[0].value == 'rtk' and node.elts[1].value in {'proxy', 'bypass'})


def _parse(source):
    try:
        return ast.parse(source.decode('utf-8'))
    except (UnicodeError, SyntaxError) as error:
        raise ValueError('fixture must be valid UTF-8 Python source') from error


def _wrapped_reference(tree):
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    scope_types = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)

    def scope(node):
        while not isinstance(node, scope_types):
            node = parents[node]
        return node

    bindings, wrapped, stores, wrapped_stores = {}, {}, {}, {}
    for node in ast.walk(tree):
        owner = scope(node)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bindings.setdefault(owner, set()).add(node.id)
            parent = parents[node]
            if not (isinstance(parent, ast.AugAssign) and isinstance(parent.op, ast.Add)):
                stores[owner, node.id] = stores.get((owner, node.id), 0) + 1
        if isinstance(node, ast.arg):
            bindings.setdefault(owner, set()).add(node.arg)
        if isinstance(node, ast.Assign) and _wrapped_list(node.value):
            wrapped.setdefault(owner, set()).update(
                target.id for target in node.targets if isinstance(target, ast.Name))
            for target in node.targets:
                if isinstance(target, ast.Name):
                    key = owner, target.id
                    wrapped_stores[key] = wrapped_stores.get(key, 0) + 1
    if any(stores[key] != count for key, count in wrapped_stores.items()):
        raise ValueError('ambiguous command binding in archived fixture')

    def is_wrapped(node):
        owner = scope(node)
        while True:
            if node.value.id in bindings.get(owner, ()):
                return node.value.id in wrapped.get(owner, ())
            if owner is tree:
                return False
            owner = scope(parents[owner])

    return is_wrapped


def native_argv_from_receipt(argv, *, execution=None):
    """Interpret a caller-authenticated receipt without executing its proxy.

    The caller retains the original receipt/hash and still validates the complete
    native executable, flags and operands. This function grants no authority.
    """
    if not isinstance(argv, list) or not argv or not all(isinstance(value, str) and '\x00' not in value for value in argv):
        raise ValueError('invalid historical command argv')
    if execution not in (None, 'direct'):
        raise ValueError('unsupported historical command execution mode')
    if argv[0] == 'rtk':
        if execution == 'direct':
            raise ValueError('direct command receipt contains a removed proxy')
        if len(argv) < 3 or argv[1] not in {'proxy', 'bypass'}:
            raise ValueError('unsupported historical command prefix')
        return list(argv[2:])
    return list(argv)


def receipt_command_argv(proof, check, *, allow_legacy=False):
    """Preserve the exact old Envoy producer grammar only in opted-in readers."""
    direct = (not allow_legacy or proof.get('command_execution') == 'direct'
              or check.get('command_execution') == 'direct')
    argv = check['argv']
    if not direct and (not isinstance(argv, list) or argv[:2] != ['rtk', 'proxy']):
        raise ValueError('historical receipt differs from exact producer command prefix')
    return native_argv_from_receipt(argv, execution='direct' if direct else None)


def _source_edits(source, tree):
    lines = source.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))

    def position(node, end=False):
        line = node.end_lineno if end else node.lineno
        column = node.end_col_offset if end else node.col_offset
        return starts[line - 1] + column

    edits = []
    is_wrapped = _wrapped_reference(tree)
    for node in ast.walk(tree):
        if _wrapped_list(node):
            end = position(node.elts[2]) if len(node.elts) > 2 else position(node, True) - 1
            edits.append((position(node) + 1, end, b'', 'prefix'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and is_wrapped(node):
            item = node.slice
            if not (isinstance(item, ast.Slice) and isinstance(item.lower, ast.Constant)
                    and item.lower.value == 2 and item.upper is None and item.step is None):
                raise ValueError('unsupported command slicing in archived fixture')
            edits.append((position(node), position(node, True), node.value.id.encode(), 'slice'))
    return sorted(edits)


def _reject_unsupported_commands(tree):
    symbolic = {target.id for node in ast.walk(tree) if isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                and node.value.value.rsplit('/', 1)[-1] == 'rtk'
                for target in node.targets if isinstance(target, ast.Name)}
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
            first = node.elts[0]
            if isinstance(first, ast.Name) and first.id in symbolic:
                raise ValueError('unsupported command reference in archived fixture')
            if (isinstance(first, ast.Constant) and isinstance(first.value, str)
                    and first.value.rsplit('/', 1)[-1] == 'rtk'):
                raise ValueError('unsupported command reference in archived fixture')
        if not isinstance(node, ast.Call) or not node.args:
            continue
        first = node.args[0]
        if isinstance(first, ast.Name) and first.id in symbolic:
            raise ValueError('unsupported command reference in archived fixture')
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            if re.match(r'(?:\S*/)?rtk(?:\s|$)', first.value):
                raise ValueError('unsupported command reference in archived fixture')


def project_python_commands(source, expected_sha256):
    """Authenticate input bytes and return a separately identified derived source."""
    if not isinstance(source, bytes) or len(source) > MAX_SOURCE_BYTES:
        raise ValueError('fixture source must be bounded bytes')
    original_sha = hashlib.sha256(source).hexdigest()
    if expected_sha256 != original_sha:
        raise ValueError('original source hash differs from authenticated input')
    tree = _parse(source)
    edits = _source_edits(source, tree)
    previous_end = 0
    for start, end, _replacement, _kind in edits:
        if start < previous_end:
            raise ValueError('overlapping command projection edits')
        previous_end = end
    derived = source
    for start, end, replacement, _kind in reversed(edits):
        derived = derived[:start] + replacement + derived[end:]
    _reject_unsupported_commands(_parse(derived))
    return derived, {
        'format': 'authenticated-direct-command-projection-v1',
        'original_sha256': original_sha,
        'derived_sha256': hashlib.sha256(derived).hexdigest(),
        'command_prefixes_removed': sum(kind == 'prefix' for *_, kind in edits),
        'command_slices_removed': sum(kind == 'slice' for *_, kind in edits),
        'source_copy_only': True,
        'runtime_qualified': False,
    }
