"""Clearly synthetic file fixtures. No compiler, linker, ELF producer or host runs."""

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
CONTRACT = json.loads(
    (
        ROOT.parents[1]
        / "connector_native_tests/lighttpd_rust_host_review.contract.json"
    ).read_text()
)
CATALOG = {
    "Rust_providers": [
        "http_chunk_append_mem",
        "http_chunk_append_buffer",
        "http_chunk_append_file_fd",
        "http_chunk_append_file_ref",
        "http_chunk_append_file_fd_range",
        "http_chunk_append_file_ref_range",
        "http_chunk_transfer_cqlen",
        "http_chunk_decode_append_data",
        "http_chunk_decode_append_buffer",
        "http_chunk_decode_append_mem",
        "http_chunk_decode_append_trailers",
        "http_chunk_close",
        "http_response_append_buffer",
        "http_response_append_mem",
        "http_response_append_splice",
        "msconnector_lighttpd_register_body_failure_owner",
        "msconnector_lighttpd_unregister_body_failure_owner",
        "msconnector_lighttpd_host_body_error",
        "http_response_prepare",
        "h1_reqbody_read",
        "gw_recv_response",
        "http_response_read",
        "plugins_call_init",
        "plugins_free",
        "plugins_response_body_hook_registered",
        "plugins_call_handle_request_body",
        "plugins_call_handle_response_body",
        "plugins_call_handle_response_abort",
        "http_chunk_msconnector_entity_body",
        "http_chunk_msconnector_entity_close",
        "http_chunk_msconnector_abort_response",
        "http_response_body_clear",
        "request_reset",
    ],
    "delegated_original_aliases": [
        "__ltt_c_gw_authorizer_ok",
        "__ltt_c_gw_connection_close",
        "__ltt_c_gw_recv_response_error",
        "__ltt_c_h1_check_expect_100",
        "__ltt_c_h1_chunked",
        "__ltt_c_h1_read_body_unknown",
        "__ltt_c_http_chunk_append_buffer",
        "__ltt_c_http_chunk_append_file_fd",
        "__ltt_c_http_chunk_append_file_fd_range",
        "__ltt_c_http_chunk_append_file_ref",
        "__ltt_c_http_chunk_append_file_ref_range",
        "__ltt_c_http_chunk_append_mem",
        "__ltt_c_http_chunk_close",
        "__ltt_c_http_chunk_decode_append_trailers",
        "__ltt_c_http_chunk_transfer_cqlen",
        "__ltt_c_http_response_append_splice",
        "__ltt_c_http_response_body_clear",
        "__ltt_c_plugins_call_init",
        "__ltt_c_plugins_free",
        "__ltt_c_request_reset",
    ],
    "rebinder_seams": [
        "http_chunk_append_mem",
        "http_chunk_append_buffer",
        "http_chunk_decode_append_mem",
        "http_chunk_decode_append_buffer",
        "http_chunk_transfer_cqlen",
        "http_chunk_append_file_fd",
        "http_chunk_append_file_ref",
        "http_chunk_append_file_fd_range",
        "http_chunk_append_file_ref_range",
        "http_chunk_close",
        "http_chunk_decode_append_data",
        "http_chunk_decode_append_trailers",
        "http_response_append_buffer",
        "http_response_append_mem",
        "http_response_append_splice",
        "http_response_prepare",
        "gw_recv_response",
        "h1_reqbody_read",
        "http_response_read",
        "plugins_call_init",
        "plugins_free",
        "http_response_body_clear",
        "request_reset",
    ],
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def ref(path):
    return {"path": str(path), "sha256": digest(path.read_bytes())}


def tree(root, package=False):
    value = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if package and (
            "host-abi" in relative.parts
            or not (
                path.suffix in {".rs", ".toml", ".lock", ".h"}
                or path.name == "providers.json"
            )
        ):
            continue
        value.update(
            os.fsencode(relative) + b"\0" + digest(path.read_bytes()).encode() + b"\0"
        )
    return value.hexdigest()


class Fixture:
    def __init__(self, root):
        self.root = root
        self.parent = root / "synthetic-parent"
        self.framework = root / "synthetic-framework"
        self.external = root / "synthetic-external"
        self.framework.mkdir()
        self.external.mkdir()
        self.context = SimpleNamespace(
            connector=self.parent,
            tests=self.framework,
            profile="lighttpd-rust-patched-native",
        )
        self.binding = {"connector_rust_source_sha256": "a" * 64}
        self.inputs = {}
        for key, relative in CONTRACT["trusted_context_inputs"].items():
            self.inputs[key] = ref(
                self.write(self.parent / relative, b"SYNTHETIC source input\n")
            )
        providers = {
            key: [{"symbol": name} for name in names] for key, names in CATALOG.items()
        }
        self.write(Path(self.inputs["providers"]["path"]), encoded(providers))
        self.inputs["providers"] = ref(Path(self.inputs["providers"]["path"]))
        for package in [
            self.parent / "modsecurity-connectors/lighttpd",
            self.parent / "modsecurity-connectors/lighttpd/host-abi",
        ]:
            self.write(package / "src/lib.rs", b"// SYNTHETIC package identity only\n")
            self.write(package / "build.rs", b"// SYNTHETIC build identity only\n")
            if not (package / "Cargo.toml").exists():
                self.write(package / "Cargo.toml", b"# SYNTHETIC manifest\n")
        self.sdk = self.external / "sdk-source"
        for name in ["http_chunk.h", "plugin.h", "plugins.h", "request.h"]:
            self.write(
                self.sdk / "src" / name, b"/* SYNTHETIC declaration fixture */\n"
            )
        for key in [
            "archive",
            "configuration",
            "clang_args",
            "cc",
            "rustc",
            "libclang",
            "compile_commands",
            "elf_parser",
        ]:
            self.inputs[key] = ref(
                self.write(
                    self.external / (key + ".fixture"),
                    ("SYNTHETIC " + key + "\n").encode(),
                )
            )
        archive = self.inputs["archive"]["sha256"]
        version = (
            "LIGHTTPD_VERSION=1.4.85\nLIGHTTPD_SHA256="
            + archive
            + "\nLIGHTTPD_DOWNLOAD_URL=https://example.invalid/synthetic/lighttpd.tar.xz\n"
        )
        self.write(Path(self.inputs["version_contract"]["path"]), version.encode())
        self.inputs["version_contract"] = ref(
            Path(self.inputs["version_contract"]["path"])
        )
        self.native_sdk = ref(
            self.write(
                self.external / "synthetic-libmodsecurity.so",
                b"\x7fELF SYNTHETIC, NOT A NATIVE LIBRARY\n",
            )
        )
        self.modules = self.external / "modules"
        self.artifacts = {
            "lighttpd": ref(
                self.write(
                    self.external / "lighttpd", b"\x7fELF SYNTHETIC, NOT A HOST\n"
                )
            ),
            "rust_module": ref(
                self.write(
                    self.modules / "mod_msconnector.so",
                    b"\x7fELF SYNTHETIC, NOT A PLUGIN\n",
                )
            ),
        }
        self.external_modules = {
            name: ref(
                self.write(
                    self.modules / name,
                    ("\x7fELF SYNTHETIC " + name + ", NOT A DSO\n").encode(),
                )
            )
            for name in ["mod_proxy.so", "mod_accesslog.so"]
        }
        self.staticlib = ref(
            self.write(
                self.external / "synthetic-staticlib.a",
                b"!<arch>\nSYNTHETIC, NOT A LINKABLE ARCHIVE\n",
            )
        )
        self.object_manifests = {}
        for stage in ["original", "rebound", "renamed"]:
            seed = self.write(
                self.external / stage / "synthetic-object-seed",
                ("\x7fELF SYNTHETIC OBJECT " + stage + "\n").encode(),
            )
            members = []
            for i in range(58):
                target = (
                    "lighttpd"
                    if i < 56
                    else "mod_proxy.so"
                    if i == 56
                    else "mod_accesslog.so"
                )
                path = seed.parent / (f"synthetic-{i}.o")
                os.link(seed, path)
                members.append({"target": target, "artifact": ref(path)})
            self.object_manifests[stage] = self.json(
                self.external / (stage + "-objects.json"),
                {"schema": CONTRACT["object_manifest_schema"], "members": members},
            )
        original = json.loads(
            Path(self.object_manifests["original"]["path"]).read_text()
        )["members"]
        self.recipes = {}
        for target, key in [
            ("lighttpd", "link_host_recipe"),
            ("mod_proxy.so", "link_proxy_recipe"),
            ("mod_accesslog.so", "link_accesslog_recipe"),
        ]:
            flags = (
                ["-Wl,-export-dynamic", "-lpcre2-8", "-ldl"]
                if target == "lighttpd"
                else ["-shared", "-Wl,-soname," + target]
            )
            args = [
                self.inputs["cc"]["path"],
                *flags,
                *[x["artifact"]["path"] for x in original if x["target"] == target],
                "-o",
                target,
            ]
            self.inputs[key] = ref(
                self.write(
                    self.external / (key + ".txt"), (" ".join(args) + "\n").encode()
                )
            )
            self.recipes[target] = key
        self.gen_original = self.external / "original-generated.c"
        self.gen_reproduced = self.external / "reproduced-generated.c"
        for path in [self.gen_original, self.gen_reproduced]:
            self.write(
                path,
                b"/* SYNTHETIC generator output; no C compiler used */\n"
                + b"".join(
                    (f'#line {i + 1} "{path}"\nint synthetic_{i};\n').encode()
                    for i in range(41)
                ),
            )
        self.gen_header = self.write(
            self.external / "original-generated.h",
            b"/* SYNTHETIC identical header */\n",
        )
        self.gen_header_copy = self.write(
            self.external / "reproduced-generated.h", self.gen_header.read_bytes()
        )
        live = [
            value
            for key, value in self.inputs.items()
            if key not in self.recipes.values()
        ] + [
            ref(self.gen_original),
            ref(self.gen_header),
        ]
        seed = self.write(
            self.external / "source-members/synthetic-source-seed",
            b"SYNTHETIC snapshot member\n",
        )
        while len(live) < 340:
            path = seed.parent / f"member-{len(live)}.fixture"
            os.link(seed, path)
            live.append(ref(path))
        self.source_manifest = self.json(
            self.external / "sources.json",
            {"schema": CONTRACT["source_manifest_schema"], "members": live},
        )
        self.stage_producers = {}
        for role in CONTRACT["receipt_schemas"]:
            self.stage_producers[role] = {
                "source": ref(
                    self.write(
                        self.external / "provenance" / (role + "-producer.fixture"),
                        ("SYNTHETIC historical producer " + role + "\n").encode(),
                    )
                ),
                "context": self.json(
                    self.external / "provenance" / (role + "-context.json"),
                    {"synthetic_only": True, "historical_role": role},
                ),
                "receipt": self.json(
                    self.external / "provenance" / (role + "-raw.json"),
                    {"synthetic_only": True, "actual_build_executed": False},
                ),
            }
        self.receipts = {}
        for role in [
            "source_objects",
            "generated_source",
            "sdk",
            "source_calls",
            "rust_staticlib",
            "parent_module",
            "rebind",
            "pure_c_delegates",
            "final_link",
        ]:
            schema = CONTRACT["receipt_schemas"][role]
            outputs = {}
            details = {}
            if role == "source_objects":
                outputs = {
                    "source_manifest": self.source_manifest,
                    "object_manifest": self.object_manifests["original"],
                    "build_recipes": {
                        target: self.inputs[key] for target, key in self.recipes.items()
                    },
                }
                details = {
                    "source_count": 340,
                    "object_count": 58,
                    "fresh_compile_exit": 0,
                }
            elif role == "generated_source":
                outputs = {
                    "original_source": ref(self.gen_original),
                    "reproduced_source": ref(self.gen_reproduced),
                    "original_header": ref(self.gen_header),
                    "reproduced_header": ref(self.gen_header_copy),
                }
                details = {
                    "output_path_directive_replacements": 41,
                    "raw_source_byte_identical": False,
                    "identical_header": True,
                    "reconstructed_original_sha256": ref(self.gen_original)["sha256"],
                }
            elif role == "sdk":
                outputs = {"configuration": self.inputs["configuration"]}
                details = {
                    "source_tree_sha256": tree(self.sdk),
                    "clang_args_sha256": self.inputs["clang_args"]["sha256"],
                    "plugin_hook_abi": 2,
                    "layout_verified": True,
                    "native_sdk": self.native_sdk,
                }
            elif role == "source_calls":
                outputs = {
                    "analysis": self.json(
                        self.external / "synthetic-analysis.json",
                        {"synthetic_only": True},
                    )
                }
                details = {
                    "definitions": CATALOG["rebinder_seams"],
                    "pure_c_helpers": self.pure_helpers(),
                    "binding_scope": "STATIC_SELECTED_SYMBOL_BINDING_ONLY",
                    "unreviewed_selected_references": [],
                    "unrelocated_selected_references": [],
                    "unresolved_outside_scope": [
                        "SYNTHETIC unresolved indirect callback group"
                    ],
                    "general_call_graph_closure": False,
                    "runtime_callback_targets_resolved": False,
                    "unreferenced_exports": ["http_chunk_append_file_fd"],
                    "address_assignments_verified": True,
                    "duplicate_source_sites_verified": True,
                }
                authority = self.json(
                    self.external / "synthetic-root-scope-authority.json",
                    {"synthetic_only": True, "actual_adoption": False},
                )
                self.scope_review = self.json(
                    self.external / "selected-symbol-review.json",
                    {
                        "schema": "lighttpd-rust-host-abi2-selected-binding-review/v1",
                        "status": "ADOPTED_SELECTED_BINDING_ONLY",
                        "binding_scope": "STATIC_SELECTED_SYMBOL_BINDING_ONLY",
                        "definitions": CATALOG["rebinder_seams"],
                        "pure_c_helpers": self.pure_helpers(),
                        "analysis": outputs["analysis"],
                        "object_manifest": self.object_manifests["original"],
                        "general_call_graph_closure": False,
                        "runtime_callback_targets_resolved": False,
                        "decision_evidence": authority,
                    },
                )
                outputs["selected_symbol_review"] = self.scope_review
            elif role == "rust_staticlib":
                outputs = {"archive": self.staticlib}
                details = {
                    "exports": CATALOG["Rust_providers"],
                    "features": ["native-abi2", "host-splice"],
                    "rust_compiler": "SYNTHETIC rustc, never executed",
                    "package_source_sha256": tree(
                        self.parent / "modsecurity-connectors/lighttpd/host-abi", True
                    ),
                }
            elif role == "parent_module":
                outputs = {"module": self.artifacts["rust_module"]}
                details = {
                    "feature": "native-rust-host-abi2",
                    "loader_exports": ["mod_msconnector_plugin_init"],
                    "placeholder_loader_export_present": False,
                    "rust_compiler": "SYNTHETIC rustc, never executed",
                    "rust_source_sha256": self.binding["connector_rust_source_sha256"],
                }
            elif role == "rebind":
                outputs = {"object_manifest": self.object_manifests["rebound"]}
                details = {
                    "definitions": CATALOG["rebinder_seams"],
                    "unreferenced_exports": ["http_chunk_append_file_fd"],
                    "execution_performed": True,
                    "text_bytes_unchanged": True,
                    "all_normal_refs_redirected": True,
                }
            elif role == "pure_c_delegates":
                outputs = {"object_manifest": self.object_manifests["renamed"]}
                details = {
                    "globalized_aliases": ["__ltt_c_" + x for x in self.pure_helpers()],
                    "execution_performed": True,
                    "text_bytes_unchanged": True,
                }
            elif role == "final_link":
                outputs = {"links": self.make_links()}
                details = {
                    "rust_exports": CATALOG["Rust_providers"],
                    "genuine_c_aliases": CATALOG["delegated_original_aliases"],
                    "no_c_seam_bypass": True,
                    "all_modules_same_abi": True,
                }
            self.receipts[role] = self.json(
                self.external / (role + ".json"),
                {
                    "schema": schema["schema"],
                    "status": schema["status"],
                    "profile": "lighttpd-patched",
                    "host_hook_provider": "rust-abi2",
                    "adapter": self.inputs["builder"],
                    "adapter_context_sha256": digest(encoded(self.inputs)),
                    "producer": self.stage_producers[role],
                    "inputs": {
                        key: self.receipts[key] for key in schema["upstream_roles"]
                    },
                    "outputs": outputs,
                    "details": details,
                },
            )
        self.review = {
            "schema_version": 1,
            "review_type": CONTRACT["review_type"],
            "profile": "lighttpd-patched",
            "status": "BUILD_COMPLETE",
            "host_hook_provider": "rust-abi2",
            "plugin_hook_abi": 2,
            **CONTRACT["required_flags"],
            "version": "1.4.85",
            "archive_sha256": archive,
            "source_url": "https://example.invalid/synthetic/lighttpd.tar.xz",
            "rust_source_sha256": self.binding["connector_rust_source_sha256"],
            "cargo_lock_sha256": self.inputs["parent_lock"]["sha256"],
            "host_cargo_lock_sha256": self.inputs["host_lock"]["sha256"],
            "version_contract_sha256": self.inputs["version_contract"]["sha256"],
            "builder_sha256": self.inputs["builder"]["sha256"],
            "rust_compiler": "SYNTHETIC rustc, never executed",
            "build_inputs": self.inputs,
            "stage_producers": self.stage_producers,
            "native_sdk": self.native_sdk,
            "sdk_configuration": self.inputs["configuration"],
            "sdk_source": str(self.sdk),
            "sdk_source_sha256": tree(self.sdk),
            "rust_staticlib": self.staticlib,
            "artifacts": self.artifacts,
            "external_modules": self.external_modules,
            "modules_directory": str(self.modules),
            "sdk_build_info": self.receipts["sdk"],
            "receipts": self.receipts,
        }
        self.path = self.external / "SYNTHETIC-UNIT-BUILD-REVIEW.json"
        self.save()

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o600)
        return path

    def json(self, path, doc):
        return ref(self.write(path, encoded(doc)))

    def save(self):
        self.write(self.path, encoded(self.review))
        self.sha256 = ref(self.path)["sha256"]

    def pure_helpers(self):
        seams = set(CATALOG["rebinder_seams"])
        return sorted(
            x.removeprefix("__ltt_c_")
            for x in CATALOG["delegated_original_aliases"]
            if x.removeprefix("__ltt_c_") not in seams
        )

    def make_links(self):
        members = json.loads(
            Path(self.object_manifests["renamed"]["path"]).read_text()
        )["members"]
        links = {}
        for target, key in self.recipes.items():
            objects = [x["artifact"] for x in members if x["target"] == target]
            output = (
                self.artifacts["lighttpd"]
                if target == "lighttpd"
                else self.external_modules[target]
            )
            flags = (
                ["-Wl,-export-dynamic", "-lpcre2-8", "-ldl"]
                if target == "lighttpd"
                else ["-shared", "-Wl,-soname," + target]
            )
            args = [self.inputs["cc"]["path"], *flags, *[x["path"] for x in objects]]
            if target == "lighttpd":
                args += [
                    "-Wl,--whole-archive",
                    self.staticlib["path"],
                    "-Wl,--no-whole-archive",
                ]
            args += ["-o", output["path"]]
            command = self.json(
                self.external / (target + "-command.json"),
                {"cwd": str(self.external), "argv": args},
            )
            links[target] = self.json(
                self.external / (target + "-link.json"),
                {
                    "schema": CONTRACT["link_schema"],
                    "status": "LINK_EXIT_0",
                    "exit_code": 0,
                    "target": target,
                    "compiler": self.inputs["cc"],
                    "recipe": self.inputs[key],
                    "command": command,
                    "objects": objects,
                    "output": output,
                    "started_wall_ns": 1,
                    "finished_wall_ns": 2,
                },
            )
        return links

    def patch_role(self, role, update):
        path = Path(self.receipts[role]["path"])
        doc = json.loads(path.read_text())
        update(doc)
        self.receipts[role] = self.json(path, doc)
        order = [
            "source_objects",
            "generated_source",
            "sdk",
            "source_calls",
            "rust_staticlib",
            "parent_module",
            "rebind",
            "pure_c_delegates",
            "final_link",
        ]
        for name in order[order.index(role) + 1 :]:
            path = Path(self.receipts[name]["path"])
            doc = json.loads(path.read_text())
            doc["inputs"] = {
                key: self.receipts[key]
                for key in CONTRACT["receipt_schemas"][name]["upstream_roles"]
            }
            self.receipts[name] = self.json(path, doc)
        self.review["sdk_build_info"] = self.receipts["sdk"]
        self.save()

    def patch_link(self, target, update):
        final = json.loads(Path(self.receipts["final_link"]["path"]).read_text())
        path = Path(final["outputs"]["links"][target]["path"])
        doc = json.loads(path.read_text())
        update(doc)
        record = self.json(path, doc)
        self.patch_role(
            "final_link",
            lambda value: value["outputs"]["links"].__setitem__(target, record),
        )
