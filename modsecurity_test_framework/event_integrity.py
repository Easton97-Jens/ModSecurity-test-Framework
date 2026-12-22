"""Common event projection shared by same-host runtime evidence validators.

This retains the existing numeric/native-endian FNV contract. It checks
consistency of private local evidence and is not an authentication mechanism.
"""
from __future__ import annotations

import re
import struct

_FNV_OFFSET = 14695981039346656037
_FNV_PRIME = 1099511628211
_FNV_MASK = (1 << 64) - 1
_EVENT_MAX_STRING_BYTES = 255
_EVENT_PHASE_VALUES = {
    "connection": 0,
    "uri": 1,
    "request_headers": 2,
    "request_body": 3,
    "response_headers": 4,
    "response_body": 5,
    "logging": 6,
    "unknown": -1,
}
_EVENT_STATUS_VALUES = {"ok": 0, "error": 1, "blocked": 2, "unsupported": 3}


def _event_string(record: dict[str, object], key: str, *, optional: bool = False) -> str | None:
    value = record.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise RuntimeError(f"Common event has an invalid {key}")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise RuntimeError(f"Common event has an invalid {key}") from error
    if "\0" in value:
        raise RuntimeError(f"Common event has an invalid {key}")
    if len(encoded) > _EVENT_MAX_STRING_BYTES:
        raise RuntimeError(f"Common event has an oversized {key}")
    return value


def _event_integer(record: dict[str, object], key: str, maximum: int) -> int:
    value = record.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > maximum:
        raise RuntimeError(f"Common event has an invalid {key}")
    return value


def _fnv_continue(value: int, data: bytes) -> int:
    for byte in data:
        value ^= byte
        value = (value * _FNV_PRIME) & _FNV_MASK
    return value


def _hash_event_string(value: int, text: str | None) -> int:
    return _fnv_continue(value, b"\0" if text is None else text.encode("utf-8") + b"\0")


def _safe_connection_id_for_event_hash(record: dict[str, object]) -> str | None:
    value = _event_string(record, "connection_id", optional=True)
    if value is None:
        return None
    quic = record.get("negotiated_protocol") == "h3" or \
        record.get("downstream_protocol") == "h3" or record.get("transport") == "quic_udp"
    if not quic:
        return value
    digest = value.removeprefix("sha256:")
    if not value.startswith("sha256:") or not 16 <= len(digest) <= 64 or \
            re.fullmatch(r"[0-9a-f]+", digest) is None:
        return None
    return value


def _bounded_transport_case_id_for_event_hash(record: dict[str, object]) -> str | None:
    value = _event_string(record, "transport_case_id", optional=True)
    if value is None or re.fullmatch(r"[A-Za-z0-9:._-]{1,128}", value) is None:
        return None
    return value


def event_integrity_hash(record: dict[str, object], previous_hash: int) -> int:
    """Mirror the Common FNV event projection for local, same-host evidence only."""
    value = _fnv_continue(_FNV_OFFSET, struct.pack("@Q", previous_hash))
    for key in (
        "timestamp", "level", "message_id", "message", "event", "connector",
        "integration_mode", "run_id",
    ):
        value = _hash_event_string(value, _event_string(record, key, optional=key == "run_id"))
    value = _hash_event_string(value, _bounded_transport_case_id_for_event_hash(record))
    value = _hash_event_string(value, _event_string(record, "transaction_id"))
    value = _fnv_continue(value, struct.pack("@i", _EVENT_PHASE_VALUES[str(record["phase"])]))
    value = _fnv_continue(value, struct.pack("@i", _EVENT_STATUS_VALUES[str(record["status"])]))
    for key in ("action", "requested_action", "actual_action", "rule_id", "reason"):
        value = _hash_event_string(value, _event_string(record, key))
    for key in ("http_status", "original_http_status", "visible_http_status"):
        value = _fnv_continue(value, struct.pack("@i", _event_integer(record, key, 599)))
    for key in ("transport_result", "http_reason_phrase", "http_default_message"):
        value = _hash_event_string(value, _event_string(record, key))
    for key in (
        "requested_protocol", "downstream_protocol", "upstream_protocol", "negotiated_protocol",
        "transport", "alpn", "stream_id",
    ):
        value = _hash_event_string(value, _event_string(record, key, optional=True))
    value = _hash_event_string(value, _safe_connection_id_for_event_hash(record))
    for key in ("quic_version", "stream_reset_code", "reset_by", "reset_code"):
        value = _hash_event_string(value, _event_string(record, key, optional=True))
    for key in ("connection_reused", "quic_connection_id_present", "fallback_used", "stream_reset"):
        value = _fnv_continue(value, struct.pack("@i", int(bool(record.get(key, False)))))
    for key in ("method", "uri", "client_ip", "content_type", "body_limit_outcome"):
        value = _hash_event_string(value, _event_string(record, key, optional=key == "body_limit_outcome"))
    for key in ("body_bytes_seen", "body_bytes_inspected"):
        value = _fnv_continue(value, struct.pack("@Q", _event_integer(record, key, _FNV_MASK)))
    value = _fnv_continue(value, struct.pack("@i", int(bool(record["late_intervention"]))))
    value = _hash_event_string(
        value, _event_string(record, "late_intervention_mode", optional=True)
    )
    for key in (
        "response_started", "response_committed", "headers_sent",
        "body_started", "body_truncated", "connection_aborted", "client_disconnected",
        "upstream_disconnected", "cancelled", "eos_seen", "redacted", "truncated",
    ):
        value = _fnv_continue(value, struct.pack("@i", int(bool(record[key]))))
    for key in ("timeout_stage", "write_result", "cleanup_reason"):
        value = _hash_event_string(value, _event_string(record, key, optional=True))
    return value
