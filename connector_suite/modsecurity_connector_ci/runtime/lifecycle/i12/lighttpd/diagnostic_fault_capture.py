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
# Each fragment edit names the observer headers its replacement calls.
OBSERVER_HEADERS = {
    "msconnector_open_private_event_file(path, &fd)": ("patched_faults.h",),
    "fputs(json, runtime->event_file)": ("patched_faults.h", "diagnostic_budget_observer.h"),
    "fflush(runtime->event_file)": ("patched_faults.h",),
    "fclose(runtime->event_file)": ("patched_faults.h",),
    "msconnector_event_write_jsonl_line(event, json, json_size, &truncated)":
        ("patched_faults.h", "diagnostic_budget_observer.h"),
}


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
    destination = source / "patched_faults.h"
    if destination.exists() or destination.is_symlink():
        raise ValueError("Fault helper output must be fresh")
    budget_header, budget_output = observer_paths(source, sink_header, "diagnostic_budget_observer.h")
    finish_header, finish_output = observer_paths(source, sink_header, "diagnostic_finish_observer.h")
    return runtime, parts, destination, budget_header, budget_output, finish_header, finish_output


def extend(source, sink_header):
    source, sink_header = Path(source), Path(sink_header)
    runtime, parts, destination, budget_header, budget_output, finish_header, finish_output = \
        validated_fault_inputs(source, sink_header)
    originals = {part: part.read_bytes() for part in parts}
    texts = {part: originals[part].decode() for part in parts}
    input_receipt = hashlib.sha256(
        b"".join(originals[part] for part in parts)).hexdigest()
    edited: dict[Path, str] = {}
    applied: dict[Path, list[tuple[str, str]]] = {part: [] for part in parts}
    wanted: dict[Path, list[str]] = {part: [] for part in parts}

    def holder(fragment):
        """Return the one unit holding ``fragment`` exactly once."""
        hits = [part for part in parts if texts[part].count(fragment)]
        if len(hits) != 1 or texts[hits[0]].count(fragment) != 1:
            raise ValueError(ANCHOR_ERROR + fragment)
        return hits[0]

    def edit(fragment, before, after, headers):
        part = holder(fragment)
        text = edited.get(part, texts[part])
        if text.count(before) != 1:
            raise ValueError(ANCHOR_ERROR + before)
        edited[part] = text.replace(before, after, 1)
        applied[part].append((before, after))
        for header in headers:
            if header not in wanted[part]:
                wanted[part].append(header)

    # The finish wrapper renames the actual implementation and adds an
    # observed public entry point in the same translation unit.
    finish_part = holder("int msconnector_runtime_transaction_finish(\n")
    finish_text = edited.get(finish_part, texts[finish_part])
    finish_start = finish_text.index("int msconnector_runtime_transaction_finish(\n")
    finish_end = finish_text.index("\n}\n", finish_start) + 3
    finish_original = finish_text[finish_start:finish_end]
    finish_observed = finish_original.replace("int msconnector_runtime_transaction_finish(",
        "static int i12_diagnostic_finish_implementation(", 1) + '''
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
    edited[finish_part] = finish_text.replace(finish_original, finish_observed, 1)
    applied[finish_part].append((finish_original, finish_observed))
    wanted[finish_part].append("diagnostic_finish_observer.h")

    # Anchor on the public begin function, not on its exact delegation line:
    # the options initializer and sibling begin variants change independently.
    begin_part = holder("int msconnector_runtime_transaction_begin(\n")
    begin_text = edited.get(begin_part, texts[begin_part])
    begin_start = begin_text.index("int msconnector_runtime_transaction_begin(\n")
    begin_end = begin_text.index("\n}\n", begin_start) + 3
    begin_original = begin_text[begin_start:begin_end]
    delegation = "    return transaction_begin_internal("
    if begin_original.count(delegation) != 1:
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
    edited[begin_part] = begin_text.replace(
        begin_original, begin_original.replace(delegation, injected + delegation, 1), 1)
    applied[begin_part].append((begin_original, begin_original.replace(delegation, injected + delegation, 1)))
    wanted[begin_part].append("patched_faults.h")

    for before, after, headers in (
        ("msconnector_open_private_event_file(path, &fd)", "i12_sink_open(path, &fd)",
         ("patched_faults.h",)),
        ("fputs(json, runtime->event_file)", "i12_sink_puts(json, runtime->event_file)",
         ("patched_faults.h", "diagnostic_budget_observer.h")),
        ("fflush(runtime->event_file)", "i12_sink_flush(runtime->event_file)", ("patched_faults.h",)),
        ("fclose(runtime->event_file)", "i12_sink_close(runtime->event_file)", ("patched_faults.h",)),
        ("msconnector_event_write_jsonl_line(event, json, json_size, &truncated)",
         "i12_diagnostic_event_serialize(event, json, json_size, &truncated)",
         ("patched_faults.h", "diagnostic_budget_observer.h")),
    ):
        edit(before, before, after, headers)

    # Every edited unit receives exactly the observer headers its injected
    # calls use, right after its first include line so the types are visible.
    for part, headers in wanted.items():
        if not headers:
            continue
        text = edited[part]
        first_include = re.search(r'^#include "[^"]+"\n', text, re.MULTILINE)
        if first_include is None:
            raise ValueError(ANCHOR_ERROR + "first include line")
        prefix = "".join(f'#include "{header}"\n' for header in headers)
        edited[part] = text[:first_include.end()] + prefix + text[first_include.end():]
        applied[part].append((prefix, ""))

    for part in parts:
        if part not in edited:
            continue
        restored = edited[part]
        for before, after in reversed(applied[part]):
            # An include insertion records (prefix, ""); a fragment edit
            # records (original fragment, replacement).
            if after:
                if restored.count(after) != 1:
                    raise ValueError("Fault overlay does not strip to its exact input")
                restored = restored.replace(after, before, 1)
            else:
                if restored.count(before) != 1:
                    raise ValueError("Fault overlay does not strip to its exact input")
                restored = restored.replace(before, "", 1)
        if restored.encode() != originals[part]:
            raise ValueError("Fault overlay does not strip to its exact input")
    for part, text in edited.items():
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
