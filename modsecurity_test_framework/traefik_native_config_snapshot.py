"""Fixed generated Native Traefik configuration evidence, without environment dumps."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat

LEAF = "native-config-snapshot.json"
MAX_CONFIG_BYTES = 16 * 1024
MAX_SNAPSHOT_BYTES = 128 * 1024
FILES = {"static": "traefik-native-static.yaml", "dynamic": "traefik-native-dynamic.yaml",
         "engine": "traefik-native-engine.conf"}
PLUGIN = "modsecurityNative"
IDENTITY = ("run_id", "source_revision", "framework_revision")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def absolute_path(value):
    require(isinstance(value, str) and len(value) <= 4096 and "\n" not in value
            and "\r" not in value and "\x00" not in value, "invalid Native config path")
    path = Path(value)
    require(path.is_absolute() and ".." not in path.parts and str(path) == value,
            "normalized absolute Native config path required")
    return path


def read_regular(path, limit):
    path = absolute_path(str(path))
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(leaf, "rb") as handle:
            info = os.fstat(handle.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and info.st_size <= limit,
                    "Native config must be an owned bounded regular single-link file")
            data = handle.read(limit + 1)
            require(len(data) <= limit, "Native config exceeds byte limit")
            return data
    except OSError as error:
        raise ValueError("Native config cannot use symbolic links or unsafe file paths") from error
    finally:
        os.close(descriptor)


def render_static(dynamic_path, port, module_name):
    return "\n".join(("entryPoints:", "  web:", f'    address: "127.0.0.1:{port}"',
        "providers:", "  file:", f"    filename: {json.dumps(str(dynamic_path))}", "    watch: false",
        "experimental:", "  localPlugins:", f"    {PLUGIN}:", f"      moduleName: {module_name}",
        "      settings:", "        envs: []", "global:", "  checkNewVersion: false",
        "  sendAnonymousUsage: false", "log:", "  level: INFO", ""))


def render_dynamic(upstream_port, engine_socket, mode, request_hold_dir=None):
    lines = ["http:", "  routers:", "    native:", "      entryPoints: [web]",
        '      rule: "PathPrefix(`/`)"', "      middlewares: [native]", "      service: upstream",
        "  middlewares:", "    native:", "      plugin:", f"        {PLUGIN}:",
        "          maxHeaderCount: 128", "          maxHeaderBytes: 65536",
        "          maxRequestChunkBytes: 32768", "          maxResponseChunkBytes: 32768",
        "          transactionIDHeader: X-Request-Id", "          engineMode: uds",
        f"          phase4Mode: {mode}", f"          engineSocketPath: {json.dumps(str(engine_socket))}"]
    if request_hold_dir is not None:
        # Request-body hold policy: the blocking CRS cell selects the
        # experimental pre-upstream Phase 2 hold, so a Phase 2 deny leaves
        # the upstream with zero body bytes.
        lines.append(f"          requestHoldDirectory: {json.dumps(str(request_hold_dir))}")
    lines.extend(["  services:", "    upstream:", "      loadBalancer:", "        servers:",
        f"          - url: http://127.0.0.1:{upstream_port}", ""])
    return "\n".join(lines)


def render_engine(rules_file, event_path, mode):
    return "\n".join(("enabled=on", f"rules_file={rules_file}", "transaction_id_header=x-request-id",
        "request_body_mode=streaming", "response_body_mode=streaming", f"phase4_mode={mode}",
        "default_block_status=403", "default_error_status=500", "use_error_log=off",
        f"event_path={event_path}", "max_header_count=100", "max_header_name_size=256",
        "max_header_value_size=8192", "max_total_header_bytes=65536", "max_event_json_bytes=16384", ""))


def rendered_configs(context):
    return {"static": render_static(context["paths"]["dynamic"], context["host_port"], context["module_name"]),
            "dynamic": render_dynamic(context["upstream_port"], context["engine_socket"], context["phase4_mode"],
                                      context.get("request_hold_dir")),
            "engine": render_engine(context["rules_file"], context["event_path"], context["phase4_mode"])}


def validate_context(context):
    expected = {*IDENTITY, "runtime_root", "phase4_mode", "module_name", "host_port", "upstream_port",
                "engine_socket", "rules_file", "event_path", "paths", "spawn_config_paths"}
    extra = set(context) - expected
    require(isinstance(context, dict) and (not extra or extra == {"request_hold_dir"}),
            "Native config context fields differ")
    require(isinstance(context["run_id"], str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", context["run_id"]), "Native config run differs")
    for key in IDENTITY[1:]:
        require(isinstance(context[key], str) and re.fullmatch(r"[0-9a-f]{40}", context[key]),
                "Native config revision differs")
    require(context["phase4_mode"] in ("off", "safe", "strict"), "Native config mode differs")
    require(isinstance(context["module_name"], str) and len(context["module_name"]) <= 255
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", context["module_name"]),
            "Native config module differs")
    for key in ("host_port", "upstream_port"):
        require(type(context[key]) is int and 1 <= context[key] <= 65535, "Native config port differs")
    runtime = absolute_path(context["runtime_root"])
    paths = {name: str(runtime / "effective-config" / leaf) for name, leaf in FILES.items()}
    require(context["paths"] == paths, "Native config paths differ from fixed source paths")
    require(context["event_path"] == str(runtime / "logs/events.jsonl"), "Native config event path differs")
    require(context["rules_file"] == str(runtime / "effective-config/phase4-probe-rules.conf"),
            "Native config rules path differs")
    absolute_path(context["engine_socket"])
    require(Path(context["engine_socket"]).name == "engine.sock", "Native engine socket differs")
    require(context["spawn_config_paths"] == {"engine": paths["engine"], "host": paths["static"]},
            "Native config spawn references differ")
    if "request_hold_dir" in context:
        absolute_path(context["request_hold_dir"])
        require(Path(context["request_hold_dir"]).name == "request-hold", "Native hold directory differs")


def make_snapshot(context):
    validate_context(context)
    configs = {}
    for role, expected in rendered_configs(context).items():
        data = read_regular(Path(context["paths"][role]), MAX_CONFIG_BYTES)
        require(data == expected.encode("utf-8"), "Native config differs from generated private template")
        configs[role] = {"sha256": hashlib.sha256(data).hexdigest(), "text": expected}
    return {"schema_version": 1, "kind": "native-generated-config-snapshot", "context": context,
            "configs": configs, "config_loaded_attested": False}


def validate_snapshot(snapshot, expected_identity):
    require(isinstance(snapshot, dict) and set(snapshot) == {
        "schema_version", "kind", "context", "configs", "config_loaded_attested"}, "Native snapshot fields differ")
    require(type(snapshot["schema_version"]) is int and snapshot["schema_version"] == 1
            and snapshot["kind"] == "native-generated-config-snapshot"
            and snapshot["config_loaded_attested"] is False, "Native snapshot contract differs")
    context = snapshot["context"]
    validate_context(context)
    require(all(context[key] == expected_identity[key] for key in IDENTITY), "Native snapshot identity differs")
    require(isinstance(snapshot["configs"], dict) and set(snapshot["configs"]) == set(FILES),
            "Native snapshot config inventory differs")
    for role, expected in rendered_configs(context).items():
        record = snapshot["configs"][role]
        require(isinstance(record, dict) and set(record) == {"sha256", "text"}
                and type(record["text"]) is str and record["text"] == expected
                and len(expected.encode("utf-8")) <= MAX_CONFIG_BYTES
                and record["sha256"] == hashlib.sha256(expected.encode("utf-8")).hexdigest(),
                "Native snapshot bytes or privacy template differ")
    return snapshot


def encode(snapshot):
    data = (json.dumps(snapshot, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    require(len(data) <= MAX_SNAPSHOT_BYTES, "Native snapshot exceeds byte limit")
    return data


def decode_snapshot(data, expected_identity):
    require(len(data) <= MAX_SNAPSHOT_BYTES, "Native snapshot exceeds byte limit")
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate Native snapshot field")
            value[key] = item
        return value
    return validate_snapshot(json.loads(data.decode("utf-8"), object_pairs_hook=unique), expected_identity)
