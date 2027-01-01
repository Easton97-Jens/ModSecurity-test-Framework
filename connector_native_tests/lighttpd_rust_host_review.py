"""Validate Rust-host ABI-2 build evidence without producer or host execution.

Validated context/binding are caller-owned prerequisites. Admission is BUILD_ONLY;
file hashes and typed receipts do not establish host behavior or profile acceptance.
"""

from __future__ import annotations

import re
import shlex
from collections import Counter
from pathlib import Path

from connector_native_tests.lighttpd_rust_host_review_contract import (
    DIGEST,
    ReviewError,
    bound_artifact,
    decode,
    encode,
    exact_names,
    load_contract,
    package_digest,
    physical,
    require,
    sdk_digest,
    sha,
)

EXTRA_INPUTS = {
    "archive",
    "configuration",
    "clang_args",
    "cc",
    "rustc",
    "libclang",
    "compile_commands",
    "elf_parser",
    "link_host_recipe",
    "link_proxy_recipe",
    "link_accesslog_recipe",
}
TARGETS = {"lighttpd": 56, "mod_proxy.so": 1, "mod_accesslog.so": 1}
RECIPES = {
    "lighttpd": "link_host_recipe",
    "mod_proxy.so": "link_proxy_recipe",
    "mod_accesslog.so": "link_accesslog_recipe",
}
DIRECTIVE = re.compile(rb'(#line [0-9]+ ")([^"\r\n]+)("(?:\r?\n)?)\Z')


CONTRACT = load_contract(
    Path(__file__).with_name("lighttpd_rust_host_review.contract.json")
)


class Selection:
    def __init__(self, context, binding):
        self.context, self.binding = context, binding
        self.parent = physical(context.connector, True)
        self.framework = physical(context.tests, True)
        require(
            context.profile == "lighttpd-rust-patched-native",
            "existing internal patched lane required",
        )
        self.inputs = {}

    def blob(
        self,
        reference,
        *,
        maximum=256 * 1024 * 1024,
        private=False,
        external=False,
        magic=None,
    ):
        return bound_artifact(
            reference,
            self.inputs,
            (self.parent, self.framework),
            maximum=maximum,
            private=private,
            external=external,
            magic=magic,
        )

    def document(self, reference, maximum=1024 * 1024, private=True):
        return decode(self.blob(reference, maximum=maximum, private=private))

    def package_digest(self, root):
        return package_digest(root, self.inputs)

    def sdk_digest(self, root):
        return sdk_digest(root, self.inputs)

    def build_inputs(self, review):
        values = review["build_inputs"]
        trusted = CONTRACT["trusted_context_inputs"]
        require(
            isinstance(values, dict) and set(values) == set(trusted) | EXTRA_INPUTS,
            "complete build input roles required",
        )
        for name, reference in values.items():
            self.blob(reference)
            if name in trusted:
                require(
                    reference["path"] == str(self.parent / trusted[name]),
                    "trusted current source input differs",
                )
        self.build = values
        self.context_sha = sha(encode(values))
        contract = {}
        for line in (
            self.blob(values["version_contract"], maximum=65536).decode().splitlines()
        ):
            if not line or line.startswith("#"):
                continue
            key, separator, value = line.partition("=")
            require(
                separator and key not in contract and value, "invalid version contract"
            )
            contract[key] = value
        require(
            review["version"] == contract["LIGHTTPD_VERSION"]
            and review["archive_sha256"] == contract["LIGHTTPD_SHA256"]
            and review["source_url"] == contract["LIGHTTPD_DOWNLOAD_URL"]
            and review["archive_sha256"] == values["archive"]["sha256"],
            "release identity differs",
        )
        for field, role in [
            ("version_contract_sha256", "version_contract"),
            ("builder_sha256", "builder"),
            ("cargo_lock_sha256", "parent_lock"),
            ("host_cargo_lock_sha256", "host_lock"),
        ]:
            require(
                review[field] == values[role]["sha256"], "source/lock identity differs"
            )
        catalog = self.document(values["providers"], private=False)
        sets = []
        for key, count in [
            ("Rust_providers", 33),
            ("rebinder_seams", 23),
            ("delegated_original_aliases", 20),
        ]:
            names = [row["symbol"] for row in catalog[key]]
            require(
                len(names) == count
                and len(set(names)) == count
                and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n) for n in names),
                "provider catalog differs",
            )
            sets.append(set(names))
        self.exports, self.seams, self.aliases = sets
        require(
            self.seams <= self.exports
            and all(x.startswith("__ltt_c_") for x in self.aliases),
            "provider relationships differ",
        )
        self.helpers = {x.removeprefix("__ltt_c_") for x in self.aliases} - self.seams
        require(len(self.helpers) == 6, "six pure C helpers required")

    def load_receipts(self, review):
        self.receipt_refs = review["receipts"]
        schemas = CONTRACT["receipt_schemas"]
        require(
            isinstance(self.receipt_refs, dict)
            and set(self.receipt_refs) == set(schemas),
            "all nine typed receipts required",
        )
        origins = review.get("stage_producers")
        require(
            isinstance(origins, dict) and set(origins) == set(schemas),
            "all stage origins required",
        )
        self.receipts = {}
        for role, schema in schemas.items():
            doc = self.document(self.receipt_refs[role])
            require(
                doc["schema"] == schema["schema"] and doc["status"] == schema["status"],
                "typed receipt stage/status differs",
            )
            require(
                set(doc) == set(CONTRACT["common_receipt_fields"])
                and doc["profile"] == "lighttpd-patched"
                and doc["host_hook_provider"] == "rust-abi2"
                and doc["adapter"] == self.build["builder"]
                and doc["adapter_context_sha256"] == self.context_sha
                and doc["producer"] == origins[role],
                "receipt source/provider/context differs",
            )
            require(
                doc["inputs"]
                == {name: self.receipt_refs[name] for name in schema["upstream_roles"]},
                "receipt upstream chain differs",
            )
            producer = doc["producer"]
            require(
                isinstance(producer, dict)
                and set(producer) == set(CONTRACT["producer_fields"]),
                "closed historical producer origin required",
            )
            for reference in producer.values():
                self.blob(reference)
            self.receipts[role] = doc
        require(
            review["sdk_build_info"] == self.receipt_refs["sdk"],
            "SDK build-info receipt differs",
        )

    def object_manifest(self, reference):
        doc = self.document(reference)
        require(
            doc["schema"] == CONTRACT["object_manifest_schema"]
            and isinstance(doc["members"], list)
            and len(doc["members"]) == 58,
            "exact 58 object manifest required",
        )
        members = doc["members"]
        paths = []
        for row in members:
            require(
                set(row) == {"target", "artifact"} and row["target"] in TARGETS,
                "object target differs",
            )
            self.blob(row["artifact"], external=True, magic=b"\x7fELF")
            paths.append(row["artifact"]["path"])
        require(
            len(set(paths)) == 58
            and dict(Counter(x["target"] for x in members)) == TARGETS,
            "56 host plus two dynamic DSO objects required",
        )
        return members

    def source_objects(self):
        receipt = self.receipts["source_objects"]
        details, outputs = receipt["details"], receipt["outputs"]
        require(
            type(details["source_count"]) is int
            and details["source_count"] == 340
            and type(details["object_count"]) is int
            and details["object_count"] == 58
            and type(details["fresh_compile_exit"]) is int
            and details["fresh_compile_exit"] == 0,
            "actual source/object compile receipt differs",
        )
        manifest = self.document(outputs["source_manifest"])
        require(
            manifest["schema"] == CONTRACT["source_manifest_schema"]
            and isinstance(manifest["members"], list)
            and len(manifest["members"]) == 340,
            "340 live source/config/recipe inputs required",
        )
        paths = set()
        for record in manifest["members"]:
            self.blob(record)
            paths.add(record["path"])
        recipes = outputs.get("build_recipes")
        expected = {target: self.build[key] for target, key in RECIPES.items()}
        recipe_paths = {row["path"] for row in expected.values()}
        require(
            len(paths) == 340
            and recipes == expected
            and len(recipe_paths) == 3
            and paths.isdisjoint(recipe_paths),
            "340 sources and three separately bound build recipes required",
        )
        self.original_objects = self.object_manifest(outputs["object_manifest"])

    def generated_source(self):
        receipt = self.receipts["generated_source"]
        details, outputs = receipt["details"], receipt["outputs"]
        original = self.blob(outputs["original_source"])
        reproduced = self.blob(outputs["reproduced_source"])
        require(
            details["raw_source_byte_identical"] is False
            and details["identical_header"] is True
            and type(details["output_path_directive_replacements"]) is int
            and details["output_path_directive_replacements"] == 41
            and details["reconstructed_original_sha256"]
            == outputs["original_source"]["sha256"],
            "generated provenance differs",
        )
        require(
            self.blob(outputs["original_header"])
            == self.blob(outputs["reproduced_header"]),
            "generated header differs",
        )
        before, after = (
            original.splitlines(keepends=True),
            reproduced.splitlines(keepends=True),
        )
        require(len(before) == len(after), "generated source line count differs")
        changed = 0
        for old, new in zip(before, after):
            if old == new:
                continue
            a, b = DIRECTIVE.fullmatch(old), DIRECTIVE.fullmatch(new)
            require(
                a is not None
                and b is not None
                and a[1] == b[1]
                and a[3] == b[3]
                and a[2] == outputs["original_source"]["path"].encode()
                and b[2] == outputs["reproduced_source"]["path"].encode(),
                "unclassified generated source difference",
            )
            changed += 1
        require(changed == 41, "exact 41 output path directives required")

    def sdk_and_calls(self, review):
        sdk = self.receipts["sdk"]
        require(
            sdk["outputs"]["configuration"] == self.build["configuration"]
            and sdk["details"]["source_tree_sha256"] == review["sdk_source_sha256"]
            and sdk["details"]["clang_args_sha256"]
            == self.build["clang_args"]["sha256"]
            and type(sdk["details"]["plugin_hook_abi"]) is int
            and sdk["details"]["plugin_hook_abi"] == 2
            and sdk["details"]["layout_verified"] is True
            and sdk["details"]["native_sdk"] == review["native_sdk"],
            "selected ABI-2 SDK/config/library differs",
        )
        source = physical(review["sdk_source"], True)
        require(
            self.sdk_digest(source) == review["sdk_source_sha256"],
            "selected SDK source changed",
        )
        calls = self.receipts["source_calls"]
        self.blob(calls["outputs"]["analysis"])
        details = calls["details"]
        exact_names(
            details["definitions"], self.seams, "source call definitions differ"
        )
        exact_names(details["pure_c_helpers"], self.helpers, "source C helpers differ")
        scope = CONTRACT["selected_binding"]
        require(
            set(details) == set(scope["details_fields"])
            and details["binding_scope"] == scope["scope"]
            and details["unreviewed_selected_references"] == []
            and details["unrelocated_selected_references"] == []
            and isinstance(details["unresolved_outside_scope"], list)
            and bool(details["unresolved_outside_scope"])
            and all(
                isinstance(x, str) and x for x in details["unresolved_outside_scope"]
            )
            and details["address_assignments_verified"] is True
            and details["duplicate_source_sites_verified"] is True,
            "explicit selected binding scope with unresolved outside targets required",
        )
        decision = self.document(calls["outputs"].get("selected_symbol_review"))
        require(
            set(decision) == set(scope["review_fields"])
            and decision["schema"] == scope["review_schema"]
            and decision["status"] == scope["review_status"]
            and decision["binding_scope"] == scope["scope"]
            and decision["analysis"] == calls["outputs"]["analysis"]
            and decision["object_manifest"]
            == self.receipts["source_objects"]["outputs"]["object_manifest"],
            "adopted selected-symbol review must bind analysis and original objects",
        )
        for key, names in [
            ("definitions", self.seams),
            ("pure_c_helpers", self.helpers),
        ]:
            exact_names(decision[key], names, "selected-symbol decision names differ")
        for key in ["general_call_graph_closure", "runtime_callback_targets_resolved"]:
            require(
                details[key] is False and decision[key] is False,
                "global or runtime closure is outside selected binding",
            )
        self.blob(decision["decision_evidence"])
        unreferenced = details["unreferenced_exports"]
        require(
            isinstance(unreferenced, list)
            and len(unreferenced) == len(set(unreferenced))
            and set(unreferenced) <= self.seams,
            "invalid independently unreferenced export set",
        )

    def rust_builds(self, review):
        library, module = (
            self.receipts["rust_staticlib"],
            self.receipts["parent_module"],
        )
        require(
            library["outputs"]["archive"] == review["rust_staticlib"]
            and module["outputs"]["module"] == review["artifacts"]["rust_module"],
            "Rust output artifact differs",
        )
        self.blob(review["rust_staticlib"], external=True, magic=b"!<arch>\n")
        exact_names(
            library["details"]["exports"],
            self.exports,
            "staticlib exact 33 exports differ",
        )
        exact_names(
            library["details"]["features"],
            {"native-abi2", "host-splice"},
            "staticlib admitted features differ",
        )
        require(
            library["details"]["rust_compiler"]
            == module["details"]["rust_compiler"]
            == review["rust_compiler"],
            "Rust compiler identity differs",
        )
        package = self.parent / "modsecurity-connectors/lighttpd/host-abi"
        require(
            library["details"]["package_source_sha256"] == self.package_digest(package),
            "host-ABI package source changed",
        )
        require(
            module["details"]["feature"] == "native-rust-host-abi2"
            and module["details"]["placeholder_loader_export_present"] is False
            and module["details"]["rust_source_sha256"] == review["rust_source_sha256"],
            "Parent module ownership/source differs",
        )
        exact_names(
            module["details"]["loader_exports"],
            {"mod_msconnector_plugin_init"},
            "actual Parent loader entry required",
        )

    def transformed_objects(self):
        rebind = self.receipts["rebind"]
        exact_names(
            rebind["details"]["definitions"],
            self.seams,
            "actual 23 rebind definitions differ",
        )
        require(
            rebind["details"]["unreferenced_exports"]
            == self.receipts["source_calls"]["details"]["unreferenced_exports"],
            "rebind unused exports differ from independent source proof",
        )
        for key in [
            "execution_performed",
            "text_bytes_unchanged",
            "all_normal_refs_redirected",
        ]:
            require(
                rebind["details"][key] is True,
                "actual rebind execution/readback missing",
            )
        self.object_manifest(rebind["outputs"]["object_manifest"])
        pure = self.receipts["pure_c_delegates"]
        exact_names(
            pure["details"]["globalized_aliases"],
            {"__ltt_c_" + x for x in self.helpers},
            "six genuine C aliases differ",
        )
        require(
            pure["details"]["execution_performed"] is True
            and pure["details"]["text_bytes_unchanged"] is True,
            "actual C delegate rename/globalization missing",
        )
        self.final_objects = self.object_manifest(pure["outputs"]["object_manifest"])

    def linked_target(self, target, reference, output, review):
        doc = self.document(reference)
        require(
            doc["schema"] == CONTRACT["link_schema"]
            and doc["status"] == "LINK_EXIT_0"
            and type(doc["exit_code"]) is int
            and doc["exit_code"] == 0
            and doc["target"] == target,
            "actual target link receipt required",
        )
        require(
            type(doc["started_wall_ns"]) is int
            and type(doc["finished_wall_ns"]) is int
            and 0 < doc["started_wall_ns"] < doc["finished_wall_ns"],
            "actual link time interval required",
        )
        expected = [x["artifact"] for x in self.final_objects if x["target"] == target]
        require(
            doc["objects"] == expected
            and doc["output"] == output
            and doc["compiler"] == self.build["cc"]
            and doc["recipe"] == self.build[RECIPES[target]],
            "link compiler/recipe/object/output selection differs",
        )
        command = self.document(doc["command"])
        cwd, argv = physical(command["cwd"], True), command["argv"]
        require(
            isinstance(argv, list)
            and 1 <= len(argv) <= 4096
            and all(isinstance(x, str) and x for x in argv),
            "link argv list required",
        )
        require(
            argv[0] == self.build["cc"]["path"]
            and argv.count("-o") == 1
            and argv[argv.index("-o") + 1] == output["path"],
            "actual link compiler/output argv differs",
        )
        require(
            not any(
                x in {";", "&&", "||", "|", ">", "<"}
                or x.startswith("@")
                or "-Bsymbolic" in x
                for x in argv
            ),
            "unsupported link command/control",
        )
        objects = [
            str(physical(Path(x) if Path(x).is_absolute() else cwd / x))
            for x in argv
            if x.endswith(".o")
        ]
        require(
            objects == [x["path"] for x in expected],
            "actual transformed link object tuple differs",
        )
        original = shlex.split(self.blob(doc["recipe"], maximum=65536).decode())
        wanted = Counter(
            x
            for x in original
            if x.startswith("-")
            and x != "-o"
            and not x.startswith("-Wl,--dependency-file")
        )
        require(
            not wanted - Counter(argv), "original warning/ABI/library link flags lost"
        )
        if target == "lighttpd":
            self.rust_retention(doc, argv, objects, output, review)
            require(
                {"-Wl,-export-dynamic", "-lpcre2-8", "-ldl"} <= set(argv),
                "original host libraries required",
            )
        else:
            require(
                "-shared" in argv and "-Wl,-soname," + target in argv,
                "real dynamic DSO/Soname required",
            )

    def rust_retention(self, doc, argv, objects, output, review):
        retention = doc.get("rust_retention")
        method = "whole-archive" if retention is None else retention["method"]
        archive = review["rust_staticlib"]
        if retention is not None:
            require(
                isinstance(retention, dict) and retention["archive"] == archive,
                "exact retained Rust archive identity required",
            )
        if method == "whole-archive":
            require(
                retention is None or set(retention) == {"method", "archive"},
                "closed whole-archive retention required",
            )
            require(
                argv.count("-Wl,--whole-archive") == 1
                and argv.count("-Wl,--no-whole-archive") == 1,
                "whole Rust archive controls required",
            )
            start, end = (
                argv.index("-Wl,--whole-archive"),
                argv.index("-Wl,--no-whole-archive"),
            )
            require(
                start < end
                and argv.count(archive["path"]) == 1
                and archive["path"] in argv[start + 1 : end],
                "whole Rust archive required",
            )
            return
        require(
            method == "undefined-export-roots"
            and set(retention) == {"method", "archive", "exports", "symbols"},
            "closed explicit Rust retention method required",
        )
        exact_names(
            retention["exports"],
            self.exports,
            "exact33 declared retention exports required",
        )
        roots = []
        for arg in argv:
            if arg.startswith("-Wl,--undefined"):
                require(
                    arg.startswith("-Wl,--undefined="),
                    "canonical undefined-export-root option required",
                )
                roots.append(arg.removeprefix("-Wl,--undefined="))
            else:
                require(
                    not arg.startswith(("-Wl,-u", "--undefined", "-u")),
                    "foreign undefined-root option required separate review",
                )
        exact_names(
            roots, self.exports, "missing foreign or duplicate Rust retention root"
        )
        require(
            "-Wl,--whole-archive" not in argv
            and "-Wl,--no-whole-archive" not in argv
            and argv.count(archive["path"]) == 1
            and argv.index(archive["path"])
            > max(index for index, arg in enumerate(argv) if arg.endswith(".o")),
            "ordinary Rust archive must follow all selected C objects",
        )
        self.defined_symbols(retention["symbols"], output)

    def defined_symbols(self, reference, output):
        proof = self.document(reference)
        require(
            set(proof) == {"schema", "subject", "tool", "argv", "exit_code", "stdout"}
            and proof["schema"] == CONTRACT["link_retention"]["symbol_schema"]
            and proof["subject"] == output
            and type(proof["exit_code"]) is int
            and proof["exit_code"] == 0,
            "typed successful host NM subject readback required",
        )
        self.blob(proof["tool"], external=True)
        argv = proof["argv"]
        require(
            isinstance(argv, list)
            and len(argv) == 5
            and argv[0] == proof["tool"]["path"]
            and argv[-1] == output["path"]
            and Counter(argv[1:-1])
            == Counter(["--format=posix", "--extern-only", "--defined-only"]),
            "actual POSIX external defined-symbol NM argv differs",
        )
        seen = Counter()
        wanted = self.exports | self.aliases
        for line in (
            self.blob(proof["stdout"], maximum=16 * 1024 * 1024, external=True)
            .decode()
            .splitlines()
        ):
            fields = line.split()
            if fields and fields[0] in wanted:
                require(
                    len(fields) >= 3
                    and fields[1] == "T"
                    and re.fullmatch(r"[0-9a-fA-F]+", fields[2]),
                    "selected NM symbol must be global T",
                )
                seen[fields[0]] += 1
        require(
            seen == Counter({name: 1 for name in wanted}),
            "each33Rust and20C alias must be unique global T",
        )

    def final_link(self, review):
        final = self.receipts["final_link"]
        exact_names(
            final["details"]["rust_exports"],
            self.exports,
            "final exact 33 Rust exports differ",
        )
        exact_names(
            final["details"]["genuine_c_aliases"],
            self.aliases,
            "final exact 20 C aliases differ",
        )
        require(
            final["details"]["no_c_seam_bypass"] is True
            and final["details"]["all_modules_same_abi"] is True,
            "final provider/module ABI verification missing",
        )
        links = final["outputs"]["links"]
        require(
            isinstance(links, dict) and set(links) == set(TARGETS),
            "three final link receipts required",
        )
        for target in TARGETS:
            output = (
                review["artifacts"]["lighttpd"]
                if target == "lighttpd"
                else review["external_modules"][target]
            )
            self.linked_target(target, links[target], output, review)

    def runtime_artifacts(self, review):
        require(
            set(review["artifacts"]) == {"lighttpd", "rust_module"}
            and set(review["external_modules"]) == {"mod_proxy.so", "mod_accesslog.so"},
            "closed runtime artifact tuple required",
        )
        modules = physical(review["modules_directory"], True)
        require(
            not any(
                modules.is_relative_to(root) for root in (self.parent, self.framework)
            ),
            "external module directory required",
        )
        for reference in [
            *review["artifacts"].values(),
            *review["external_modules"].values(),
            review["native_sdk"],
        ]:
            self.blob(reference, external=True, magic=b"\x7fELF")
        require(
            Path(review["artifacts"]["rust_module"]["path"])
            == modules / "mod_msconnector.so",
            "Parent module mapping differs",
        )
        for name, reference in review["external_modules"].items():
            require(
                Path(reference["path"]) == modules / name,
                "dynamic module mapping differs",
            )
        require(
            review["sdk_configuration"] == self.build["configuration"],
            "SDK configuration mapping differs",
        )
        return modules

    def run(self, path, expected):
        require(
            CONTRACT["admission_scope"] == "BUILD_ONLY"
            and CONTRACT["runtime_qualified"] is False,
            "build-only consumer contract required",
        )
        review_ref = {"path": str(path), "sha256": expected}
        review = self.document(review_ref, maximum=256 * 1024)
        require(
            type(review["schema_version"]) is int
            and review["schema_version"] == 1
            and review["review_type"] == CONTRACT["review_type"]
            and review["profile"] == "lighttpd-patched"
            and review["host_hook_provider"] == "rust-abi2"
            and review["status"] == "BUILD_COMPLETE",
            "separate Rust-host ABI-2 review required",
        )
        for key, value in CONTRACT["required_flags"].items():
            require(
                review[key] is value, "exact source/ownership/no-runtime flags required"
            )
        require(
            type(review["plugin_hook_abi"]) is int
            and review["plugin_hook_abi"] == 2
            and DIGEST.fullmatch(self.binding["connector_rust_source_sha256"])
            and review["rust_source_sha256"]
            == self.binding["connector_rust_source_sha256"],
            "current Rust source/ABI differs",
        )
        self.build_inputs(review)
        modules = self.runtime_artifacts(review)
        self.load_receipts(review)
        self.source_objects()
        self.generated_source()
        self.sdk_and_calls(review)
        self.rust_builds(review)
        self.transformed_objects()
        self.final_link(review)
        # Return the same native mapping used by the existing drift/maps checks.
        return {
            "review": review,
            "review_artifact": review_ref,
            "inputs": dict(self.inputs),
            "host": Path(review["artifacts"]["lighttpd"]["path"]),
            "modules": modules,
            "artifacts": {
                "lighttpd": review["artifacts"]["lighttpd"],
                "module": review["artifacts"]["rust_module"],
                "libmodsecurity": review["native_sdk"],
            },
            "host_hook_provider": "rust-abi2",
            "admission_scope": "BUILD_ONLY",
            "runtime_qualified": False,
            "selected_symbol_scope": CONTRACT["selected_binding"]["scope"],
            "unresolved_outside_scope": self.receipts["source_calls"]["details"][
                "unresolved_outside_scope"
            ],
            "general_call_graph_closure": False,
            "runtime_callback_targets_resolved": False,
            "host_qualification_from_build_review": False,
            "profile_acceptance_from_build_review": False,
        }


def select_artifacts(review_path, expected_sha256, context, binding) -> dict:
    """Purely read and validate the complete build-only receipt graph.

    The caller must supply validated Framework context and current source binding.
    No Git/tool/native execution or context discovery occurs here. Exact file
    hashes, typed receipt chains and three link receipts are prerequisites, not
    independent proof of source-call completeness or real host acceptance.
    """
    try:
        return Selection(context, binding).run(review_path, expected_sha256)
    except ReviewError:
        raise
    except (OSError, KeyError, TypeError, ValueError, UnicodeError) as error:
        raise ReviewError(
            f"Rust-host build-review schema/input differs: {error}"
        ) from error
