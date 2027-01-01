#!/usr/bin/env python3
"""Describe retained definitions without importing or automatically selecting them."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import subprocess

from modsecurity_test_framework.connector_context import test_root


GO_MODULES = ("connectors/envoy/ext_proc", "connectors/traefik/native_middleware",
              "connectors/traefik/response_observer", "connectors/traefik/composite_middleware")


def module_name(physical: str) -> str:
    if physical.startswith("connector_suite/adapters/"):
        return physical.removesuffix(".py").replace("/", ".")
    if physical.startswith("tests/"):
        return "modsecurity_test_framework.selftests." + physical.removeprefix("tests/").removesuffix(".py").replace("/", ".")
    return physical.removeprefix("connector_suite/").removesuffix(".py").replace("/", ".")


def python_definitions(path: Path, name: str, python_targets: set[str]):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    module = name.removesuffix(".py").replace("/", ".")
    definitions, selected = [], []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            definitions.append(f"{module}.{node.name}")
        if not isinstance(node, ast.ClassDef):
            continue
        for method in node.body:
            if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and method.name.startswith("test_"):
                target = f"{module}.{node.name}.{method.name}"
                (selected if target in python_targets else definitions).append(target)
    return definitions, selected


def go_definitions(path: Path, logical: str, go_targets):
    module = next((name for name in GO_MODULES if logical.startswith(name + "/")), None)
    methods = re.findall(r"^func (Test\w+|Fuzz\w+)\(", path.read_text(), re.MULTILINE)
    if module is None:
        return methods, []
    relative = Path(logical.removeprefix(module + "/")).parent.as_posix()
    package = "." if relative == "." else "./" + relative
    return ([name for name in methods if (module, package, name) not in go_targets],
            [name for name in methods if (module, package, name) in go_targets])


def _rust_tokens(text: str) -> list[str]:
    """Tokenize item structure, masking Rust comments and literal contents.

    This is availability discovery, not macro expansion, cfg evaluation or a
    substitute for the Rust compiler. Literal tokens remain separators.
    """
    tokens, index = [], 0
    identifier = re.compile(r"(?:r#)?[^\W\d]\w*", re.UNICODE)
    character = re.compile(r"(?:b)?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n])|[^'\\\n])'")
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        if text.startswith("//", index):
            end = text.find("\n", index + 2)
            index = len(text) if end < 0 else end + 1
            continue
        if text.startswith("/*", index):
            index, depth = index + 2, 1
            while depth and index < len(text):
                if text.startswith("/*", index):
                    depth, index = depth + 1, index + 2
                elif text.startswith("*/", index):
                    depth, index = depth - 1, index + 2
                else:
                    index += 1
            if depth:
                raise ValueError("unterminated Rust block comment")
            continue
        raw = re.match(r'(?:br|cr|r)(#*)"', text[index:])
        if raw:
            end_marker = '"' + raw[1]
            end = text.find(end_marker, index + raw.end())
            if end < 0:
                raise ValueError("unterminated Rust raw string")
            index = end + len(end_marker)
            tokens.append("<literal>")
            continue
        quoted = re.match(r'(?:b|c)?"', text[index:])
        if quoted:
            index += quoted.end()
            while index < len(text) and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            if index >= len(text):
                raise ValueError("unterminated Rust string")
            index += 1
            tokens.append("<literal>")
            continue
        char = character.match(text, index)
        if char:
            index = char.end()
            tokens.append("<literal>")
            continue
        word = identifier.match(text, index)
        if word:
            tokens.append(word[0].removeprefix("r#"))
            index = word.end()
        else:
            tokens.append(text[index])
            index += 1
    return tokens


def _rust_group_end(tokens: list[str], start: int) -> int:
    closing = {"(": ")", "[": "]", "{": "}"}
    stack = [closing[tokens[start]]]
    for index in range(start + 1, len(tokens)):
        token = tokens[index]
        if token in closing:
            stack.append(closing[token])
        elif token in closing.values():
            if token != stack.pop():
                raise ValueError("mismatched Rust item delimiter")
            if not stack:
                return index + 1
    raise ValueError("unterminated Rust item delimiter")


def rust_definitions(path: Path) -> list[str]:
    """Discover direct #[test] function items, qualified by inline modules.

    Opaque function/impl/macro bodies cannot create extra harness definitions.
    Separate files keep their separate archive source records. Rust definitions
    are availability-only and never enter automatic selectors here.
    """
    tokens = _rust_tokens(path.read_text(encoding="utf-8"))
    definitions = []

    def items(start, end, modules):
        index, test = start, False
        while index < end:
            token = tokens[index]
            if token == "#" and index + 1 < end and tokens[index + 1] == "[":
                after = _rust_group_end(tokens, index + 1)
                test |= tokens[index + 2:after - 1] == ["test"]
                index = after
            elif token == "pub":
                index += 1
                if index < end and tokens[index] == "(":
                    index = _rust_group_end(tokens, index)
            elif token in {"async", "const", "unsafe", "extern"}:
                index += 1
                if token == "extern" and index < end and tokens[index] == "<literal>":
                    index += 1
            elif token == "mod" and index + 2 < end and tokens[index + 1].isidentifier():
                name, following = tokens[index + 1:index + 3]
                if following == "{":
                    after = _rust_group_end(tokens, index + 2)
                    items(index + 3, after - 1, modules + [name])
                    index = after
                else:
                    index += 2
                test = False
            elif token == "fn" and index + 2 < end and tokens[index + 1].isidentifier():
                name, index = tokens[index + 1], index + 2
                # The actual body is opaque. Balanced signature groups (e.g.
                # parameters/function pointers) cannot expose nested items.
                while index < end and tokens[index] not in {"{", ";"}:
                    if tokens[index] in {"(", "["}:
                        index = _rust_group_end(tokens, index)
                    else:
                        index += 1
                if index < end and tokens[index] == "{":
                    if test:
                        definitions.append("::".join(modules + [name]))
                    index = _rust_group_end(tokens, index)
                test = False
            else:
                test = False
                index = _rust_group_end(tokens, index) if token in {"{", "(", "["} else index + 1

    items(0, len(tokens), [])
    return definitions


def _retained_definitions(path, physical, logical, python_targets, go_targets):
    definitions, selected = [], []
    if path.suffix == ".py" and (path.name.startswith("test_") or path.name.endswith("_test.py")):
        definitions, selected = python_definitions(path, module_name(physical) + ".py", python_targets)
    elif path.name.endswith("_test.go"):
        definitions, selected = go_definitions(path, logical, go_targets)
    elif path.suffix == ".rs":
        definitions = rust_definitions(path)
    return definitions, selected


def _archive_sources(root, files, old_names, python_targets, go_targets):
    retained, native, catalogues = [], [], []
    for physical in files:
        path = root / physical
        if physical.startswith("tools/MRTS/") or path.is_symlink() or not path.is_file():
            continue
        logical = old_names.get(physical, "framework/" + physical)
        definitions, selected = _retained_definitions(path, physical, logical, python_targets, go_targets)
        if definitions or selected:
            retained.append({"source": logical, "framework_path": physical,
                             "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                             "on_demand_definitions": definitions,
                             "contains_selected_definitions": selected})
        if path.suffix in {".c", ".cc", ".cpp", ".inc"} and physical.startswith(("connector_suite/", "connector_native_tests/")):
            native.append({"source": logical, "framework_path": physical,
                           "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        if physical.startswith("tests/cases/") and path.suffix in {".yaml", ".yml"}:
            # Existing Framework catalogues remain declarative inputs. This list
            # describes availability, never an extra automatic selection.
            catalogues.append(physical)
    return retained, native, catalogues


def _extracted_definitions(root, manifest):
    extracted = []
    for definition in manifest["definitions"]:
        physical = "connector_native_tests/" + str(Path(definition["source"]).with_suffix(".inc"))
        if not (root / physical).is_file():
            raise ValueError("extracted native definition has no preserved Framework source")
        extracted.append({**definition, "framework_path": physical,
                          "availability_only": True, "automatic_case": False})
    return extracted


def archive() -> dict:
    root = test_root()
    inventory_bytes = (root / "connector_suite/config/testing/active-cases.json").read_bytes()
    inventory = json.loads(inventory_bytes)
    executions = inventory["executions"]
    python_targets = {item["selector"]["target"] for item in executions if item["selector"]["kind"] == "python"}
    go_targets = {(item["selector"]["module"], item["selector"]["package"], item["selector"]["test"].split("/")[0])
                  for item in executions if item["selector"]["kind"] == "go"}
    mapping = json.loads((root / "connector_suite/source-map.json").read_text())["paths"]
    old_names = {new: old for old, new in mapping.items()}
    raw = subprocess.check_output(["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"])
    files = sorted({name.decode() for name in raw.split(b"\0") if name})
    retained, native, catalogues = _archive_sources(root, files, old_names, python_targets, go_targets)
    manifest = json.loads((root / "connector_native_tests/extraction-manifest.json").read_text())
    extracted = _extracted_definitions(root, manifest)
    return {"schema_version": 2, "generator": "connector_suite/modsecurity_connector_ci/tools/update-test-archive.py",
            "purpose": "Framework-owned definition archive; connector_suite/config/testing/active-cases.json alone selects Connector defaults.",
            "inventory_sha256": hashlib.sha256(inventory_bytes).hexdigest(),
            "counting": "Definitions, expanded cases, execution selectors and actual runs are distinct. Retries do not create unique cases.",
            "disposition": "Retained specialist definitions require explicit on-demand selection; existing Framework self-test entrypoints keep their own scope. No recorded execution or new PASS.",
            "on_demand_definition_count": sum(len(item["on_demand_definitions"]) for item in retained),
            "sources": retained, "native_sources": native, "framework_case_sources": catalogues,
            "native_extraction_manifest_revision": manifest["source_revision"],
            "native_extracted_definitions": extracted,
            "native_preserved_function_count": manifest["preserved_function_count"],
            "native_preserved_function_lines": manifest["preserved_function_lines"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    destination = test_root() / "connector_suite/reports/testing/test-selection-archive.generated.json"
    expected = json.dumps(archive(), indent=2, sort_keys=True) + "\n"
    if args.check:
        if not destination.is_file() or destination.read_text() != expected:
            raise SystemExit("Specialist archive differs from its inventory/source generator inputs")
        print("Specialist archive matches current inventory and retained source definitions")
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(expected)
        print(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
