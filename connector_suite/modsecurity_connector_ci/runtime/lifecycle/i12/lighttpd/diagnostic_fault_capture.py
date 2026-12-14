#!/usr/bin/env python3
"""Add explicitly selected diagnostic faults to a disposable current Runtime.

These are caller/stdio boundary injections, never native SDK decisions. The
unchanged physical source, real SDK observations and selected overlay remain
separately bound by the preparation receipt.

The Runtime is one file or a main file plus modules. Every fragment edit
lands in the one translation unit that holds it, and each edited unit
receives exactly the observer headers its injected calls use.
"""
import hashlib
import json
import re
import runpy
from pathlib import Path

READER = runpy.run_path(str(
    Path(__file__).resolve().parents[4] / "lib" / "common_runtime_source.py"))

ANCHOR_ERROR = "Diagnostic fault anchor missing or ambiguous: "
STRIP_ERROR = "Fault overlay does not strip to its exact input"
SINK_HEADER_NAME = "patched_faults.h"
BUDGET_HEADER_NAME = "diagnostic_budget_observer.h"
FINISH_HEADER_NAME = "diagnostic_finish_observer.h"
# Each fragment edit names the observer headers its replacement calls.
SINK_EDITS = (
    ("msconnector_open_private_event_file(path, &fd)", "i12_sink_open(path, &fd)",
     (SINK_HEADER_NAME,)),
    ("fputs(json, runtime->event_file)", "i12_sink_puts(json, runtime->event_file)",
     (SINK_HEADER_NAME, BUDGET_HEADER_NAME)),
    ("fflush(runtime->event_file)", "i12_sink_flush(runtime->event_file)", (SINK_HEADER_NAME,)),
    ("fclose(runtime->event_file)", "i12_sink_close(runtime->event_file)", (SINK_HEADER_NAME,)),
    ("msconnector_event_write_jsonl_line(event, json, json_size, &truncated)",
     "i12_diagnostic_event_serialize(event, json, json_size, &truncated)",
     (SINK_HEADER_NAME, BUDGET_HEADER_NAME)),
)
FINISH_HEADER = "int msconnector_runtime_transaction_finish(\n"
BEGIN_HEADER = "int msconnector_runtime_transaction_begin(\n"
FIRST_INCLUDE = re.compile(r'^#include "[^"]+"\n', re.MULTILINE)


def observer_paths(source, sink_header, name):
    header = sink_header.with_name(name)
    if header.resolve() != header or header.stat().st_nlink != 1:
        raise ValueError("Observer must be a physical single-link input")
    output = source / name
    if output.exists() or output.is_symlink():
        raise ValueError("Observer output must be fresh")
    return header, output


def validated_fault_inputs(source, sink_header):
    source, sink_header = Path(source), Path(sink_header)
    if source.resolve() != source or sink_header.resolve() != sink_header:
        raise ValueError("Fault sources must have physical paths")
    marker_path = source / ".i12-disposable-source-copy.json"
    if marker_path.resolve() != marker_path or marker_path.stat().st_nlink != 1:
        raise ValueError("Fault source marker must be physical and single-link")
    marker = json.loads(marker_path.read_text())
    if marker.get("disposable") is not True or marker.get("path") != str(source):
        raise ValueError("Fault source must be the exact marked disposable copy")
    runtime = source / "common/runtime/msconnector_runtime.c"
    parts = list(READER["runtime_part_paths"](runtime))
    if not all(part.resolve() == part and part.stat().st_nlink == 1 for part in parts) \
            or sink_header.stat().st_nlink != 1:
        raise ValueError("Fault inputs must be physical single-link files")
    destination = source / SINK_HEADER_NAME
    if destination.exists() or destination.is_symlink():
        raise ValueError("Fault helper output must be fresh")
    budget_header, budget_output = observer_paths(source, sink_header, BUDGET_HEADER_NAME)
    finish_header, finish_output = observer_paths(source, sink_header, FINISH_HEADER_NAME)
    return parts, destination, budget_header, budget_output, finish_header, finish_output


class _Overlay:
    """Per-unit fault edits over one runtime part set.

    Every edit records its (original, replacement) pair so the strip check
    can restore each edited unit byte for byte before anything is written.
    """

    def __init__(self, parts):
        self.parts = parts
        self.originals = {part: part.read_bytes() for part in parts}
        self.texts = {part: self.originals[part].decode() for part in parts}
        self.edited: dict[Path, str] = {}
        self.applied: dict[Path, list[tuple[str, str]]] = {part: [] for part in parts}
        self.wanted: dict[Path, list[str]] = {part: [] for part in parts}

    def holder(self, fragment):
        """Return the one unit holding ``fragment`` exactly once."""
        hits = [part for part in self.parts if self.texts[part].count(fragment)]
        if len(hits) != 1 or self.texts[hits[0]].count(fragment) != 1:
            raise ValueError(ANCHOR_ERROR + fragment)
        return hits[0]

    def edit(self, fragment, after, headers):
        part = self.holder(fragment)
        text = self.edited.get(part, self.texts[part])
        if text.count(fragment) != 1:
            raise ValueError(ANCHOR_ERROR + fragment)
        self.edited[part] = text.replace(fragment, after, 1)
        self.applied[part].append((fragment, after))
        for header in headers:
            if header not in self.wanted[part]:
                self.wanted[part].append(header)

    def wrap_function(self, header, renamed, observed, header_name):
        """Rename one public function and add an observed wrapper beside it."""
        part = self.holder(header)
        text = self.edited.get(part, self.texts[part])
        start = text.index(header)
        end = text.index("\n}\n", start) + 3
        original = text[start:end]
        replacement = original.replace(header, renamed, 1) + observed
        self.edited[part] = text.replace(original, replacement, 1)
        self.applied[part].append((original, replacement))
        if header_name not in self.wanted[part]:
            self.wanted[part].append(header_name)

    def wrap_finish(self):
        """The finish wrapper renames the implementation; the wrapper observes."""
        observed = '''
int msconnector_runtime_transaction_finish(msconnector_runtime_transaction *transaction,
        msconnector_error *error) {
    const char *id = transaction == NULL ? NULL : transaction->metadata.transaction_id;
    i12_diagnostic_finish("enter", id, -999, 0,
        transaction == NULL ? -1 : transaction->completion.finish_attempted);
    const int actual = i12_diagnostic_finish_implementation(transaction, error);
    i12_diagnostic_finish("return", id, actual, error == NULL ? -1 : (int)error->code,
        transaction == NULL ? -1 : transaction->completion.finish_attempted);
    return actual;
}
'''
        self.wrap_function(FINISH_HEADER,
                           "static int i12_diagnostic_finish_implementation(",
                           observed, FINISH_HEADER_NAME)

    def wrap_begin(self):
        """Anchor on the public begin function, not on its delegation line.

        The options initializer and sibling begin variants change
        independently; the injection stays on the single untrusted entry.
        """
        part = self.holder(BEGIN_HEADER)
        text = self.edited.get(part, self.texts[part])
        start = text.index(BEGIN_HEADER)
        end = text.index("\n}\n", start) + 3
        original = text[start:end]
        delegation = "    return transaction_begin_internal("
        if original.count(delegation) != 1:
            raise ValueError(ANCHOR_ERROR + delegation)
        injected = ("    msconnector_request injected_request;\n"
            "    if (request != NULL && (i12_pointer_null(\"headers_null\", request->headers, request->header_count) ||\n"
            "            i12_pointer_null(\"method_null\", request->method, 1U))) {\n"
            "        const char *selected = getenv(\"MSCONNECTOR_LIGHTTPD_POINTER_FAULT\");\n"
            "        injected_request = *request;\n"
            "        if (strcmp(selected, \"headers_null\") == 0) injected_request.headers = NULL;\n"
            "        else injected_request.method = NULL;\n"
            "        request = &injected_request;\n"
            "    }\n")
        replacement = original.replace(delegation, injected + delegation, 1)
        self.edited[part] = text.replace(original, replacement, 1)
        self.applied[part].append((original, replacement))
        if SINK_HEADER_NAME not in self.wanted[part]:
            self.wanted[part].append(SINK_HEADER_NAME)

    def add_includes(self):
        """Give every edited unit exactly the observer headers its calls use.

        The includes go right after the unit's first include line so the
        types are visible; include insertions record (prefix, "").
        """
        for part, headers in self.wanted.items():
            if not headers:
                continue
            text = self.edited[part]
            first_include = FIRST_INCLUDE.search(text)
            if first_include is None:
                raise ValueError(ANCHOR_ERROR + "first include line")
            prefix = "".join(f'#include "{header}"\n' for header in headers)
            self.edited[part] = text[:first_include.end()] + prefix + text[first_include.end():]
            self.applied[part].append((prefix, ""))

    def _strip_part(self, restored, changes):
        """Return ``restored`` with its recorded edits undone in reverse."""
        for before, after in reversed(changes):
            # An include insertion records (prefix, ""); a fragment edit
            # records (original fragment, replacement).
            if after:
                if restored.count(after) != 1:
                    raise ValueError(STRIP_ERROR)
                restored = restored.replace(after, before, 1)
            else:
                if restored.count(before) != 1:
                    raise ValueError(STRIP_ERROR)
                restored = restored.replace(before, "", 1)
        return restored

    def verify_strip(self):
        """Restore every edited unit byte for byte before anything is written."""
        for part in self.parts:
            if part not in self.edited:
                continue
            restored = self._strip_part(self.edited[part], self.applied[part])
            if restored.encode() != self.originals[part]:
                raise ValueError(STRIP_ERROR)


def extend(source, sink_header):
    source, sink_header = Path(source), Path(sink_header)
    parts, destination, budget_header, budget_output, finish_header, finish_output = \
        validated_fault_inputs(source, sink_header)
    overlay = _Overlay(parts)
    input_receipt = hashlib.sha256(
        b"".join(overlay.originals[part] for part in parts)).hexdigest()
    overlay.wrap_finish()
    overlay.wrap_begin()
    for before, after, headers in SINK_EDITS:
        overlay.edit(before, after, headers)
    overlay.add_includes()
    overlay.verify_strip()
    for part, text in overlay.edited.items():
        part.write_text(text, encoding="utf-8")
    with destination.open("xb") as output:
        output.write(sink_header.read_bytes())
    with budget_output.open("xb") as output:
        output.write(budget_header.read_bytes())
    with finish_output.open("xb") as output:
        output.write(finish_header.read_bytes())
    fault_bytes = b"".join(part.read_bytes() for part in parts)
    return {"input_runtime_sha256": input_receipt,
        "fault_runtime_sha256": hashlib.sha256(fault_bytes).hexdigest(),
        "sink_header_sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
        "budget_observer_sha256": hashlib.sha256(budget_output.read_bytes()).hexdigest(),
        "finish_observer_sha256": hashlib.sha256(finish_output.read_bytes()).hexdigest(),
        "stripped_input_identity": True, "native_sdk_return_mutated": False,
        "sink_schema_producer_name": "reused lighttpd-patched-injected-sink-boundary-v1; route remains diagnostic"}
