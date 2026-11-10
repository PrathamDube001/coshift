"""Deterministic serialization and immutability helpers for isolation records.

The helpers in this private module perform no I/O and execute no external code.
They exist so every M1.4.2 integrity contract uses the same canonical JSON,
digest, timestamp, and deep-freezing rules.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, NoReturn

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ErrorType = type[Exception]


def fail(message: str, error_type: ErrorType = ValueError) -> NoReturn:
    """Raise the caller-selected validation exception."""
    raise error_type(message)


def require_nonempty_str(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> str:
    if not isinstance(value, str) or not value:
        fail(f"{name} must be a non-empty string", error_type)
    return value


def require_sha256(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> str:
    text = require_nonempty_str(value, name, error_type=error_type)
    if _SHA256_RE.fullmatch(text) is None:
        fail(f"{name} must be a lowercase 64-character SHA-256 digest", error_type)
    return text


def canonical_json_bytes(
    payload: object,
    *,
    error_type: ErrorType = ValueError,
) -> bytes:
    """Serialize a JSON-compatible payload deterministically."""
    try:
        text = json.dumps(
            thaw_value(payload, error_type=error_type),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        fail(f"value cannot be canonically serialized: {exc}", error_type)
    return text.encode("utf-8")


def sha256_hex(data: bytes, *, error_type: ErrorType = ValueError) -> str:
    if not isinstance(data, bytes):
        fail("digest input must be bytes", error_type)
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(
    payload: object,
    *,
    error_type: ErrorType = ValueError,
) -> str:
    return sha256_hex(canonical_json_bytes(payload, error_type=error_type), error_type=error_type)


def canonical_timestamp(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> str:
    """Return an aware timestamp normalized to UTC ISO-8601 with a ``Z`` suffix."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            fail(f"{name} must be an ISO-8601 timestamp: {exc}", error_type)
    else:
        fail(f"{name} must be a timezone-aware datetime or ISO-8601 string", error_type)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        fail(f"{name} must be timezone-aware", error_type)
    normalized = parsed.astimezone(timezone.utc)
    return normalized.isoformat().replace("+00:00", "Z")


def parse_timestamp(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> datetime:
    text = canonical_timestamp(value, name, error_type=error_type)
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _reject_duplicate_keys(
    pairs: list[tuple[str, Any]],
    error_type: ErrorType,
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON key: {key!r}", error_type)
        result[key] = value
    return result


def loads_json_object(raw: object, *, error_type: ErrorType = ValueError) -> dict[str, Any]:
    """Parse JSON text while rejecting duplicate keys at every nesting level."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            fail(f"JSON input must be UTF-8: {exc}", error_type)
    elif isinstance(raw, str):
        text = raw
    else:
        fail("JSON input must be str or bytes", error_type)

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        return _reject_duplicate_keys(pairs, error_type)

    def reject_constant(value: str) -> NoReturn:
        fail(f"non-finite JSON number is not accepted: {value}", error_type)

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        fail(f"malformed JSON: {exc}", error_type)
    if not isinstance(parsed, dict):
        fail("JSON root must be an object", error_type)
    return parsed


def require_exact_keys(
    data: object,
    required: Sequence[str],
    *,
    optional: Sequence[str] = (),
    error_type: ErrorType = ValueError,
) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        fail("value must be a mapping", error_type)
    required_set = set(required)
    allowed = required_set | set(optional)
    actual = set(data.keys())
    missing = sorted(required_set - actual)
    unknown = sorted(str(key) for key in actual - allowed)
    if missing:
        fail(f"missing required key(s): {', '.join(missing)}", error_type)
    if unknown:
        fail(f"unknown key(s): {', '.join(unknown)}", error_type)
    return data


def freeze_value(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> Any:
    """Recursively freeze JSON-like values.

    Mappings become read-only mapping proxies and sequences become tuples.
    Non-JSON values are rejected so a canonical digest cannot silently omit or
    stringify security-relevant data.
    """
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                fail(f"{name} keys must be non-empty strings", error_type)
            frozen[key] = freeze_value(item, f"{name}.{key}", error_type=error_type)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(
            freeze_value(item, f"{name}[{index}]", error_type=error_type)
            for index, item in enumerate(value)
        )
    if isinstance(value, float):
        if not math.isfinite(value):
            fail(f"{name} must not contain non-finite numbers", error_type)
        return value
    if value is None or isinstance(value, (str, int, bool)):
        return value
    fail(f"{name} contains a non-JSON value of type {type(value).__name__}", error_type)


def thaw_value(value: object, *, error_type: ErrorType = ValueError) -> Any:
    """Return a fresh mutable JSON-compatible copy of a frozen value."""
    if isinstance(value, Mapping):
        return {
            str(key): thaw_value(item, error_type=error_type)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [thaw_value(item, error_type=error_type) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            fail("value must not contain non-finite numbers", error_type)
        return value
    if value is None or isinstance(value, (str, int, bool)):
        return value
    fail(f"value contains a non-JSON value of type {type(value).__name__}", error_type)


def freeze_metadata(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> Mapping[str, Any]:
    frozen = freeze_value(value, name, error_type=error_type)
    if not isinstance(frozen, Mapping):
        fail(f"{name} must be a mapping", error_type)
    return frozen


def require_mapping(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        fail(f"{name} must be a mapping", error_type)
    return value


def require_sequence(
    value: object,
    name: str,
    *,
    error_type: ErrorType = ValueError,
) -> Sequence[Any]:
    if not isinstance(value, (list, tuple)):
        fail(f"{name} must be a sequence", error_type)
    return value
