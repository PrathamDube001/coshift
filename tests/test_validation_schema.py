"""Stdlib-only contract tests for the published validation JSON Schema v1.0."""

from __future__ import annotations

import copy
import json
import math
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest

from coshift.discovery import DiscoveryIssue, DiscoveryIssueKind
from coshift.validation.engine import (
    EXIT_FAILURE,
    EXIT_INTERRUPTED,
    EXIT_SUCCESS,
    EXIT_USAGE_ERROR,
    ValidationResult,
    ValidationTarget,
    ValidationTargetKind,
)
from coshift.validation.models import ToolName, ToolResult, ToolStatus
from coshift.validation.reporting import validation_result_to_json

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "docs"
    / "schemas"
    / "validation-report-v1.schema.json"
)

_SUPPORTED_TYPES = frozenset(
    {"object", "array", "string", "boolean", "integer", "null"}
)
_SUPPORTED_KEYWORDS = frozenset(
    {
        "$defs",
        "$ref",
        "$schema",
        "additionalProperties",
        "const",
        "description",
        "enum",
        "items",
        "minimum",
        "properties",
        "required",
        "title",
        "type",
    }
)


def _load_schema() -> dict[str, Any]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert isinstance(schema, dict)
    return schema


def test_packaged_schema_exactly_matches_canonical_documentation_schema() -> None:
    packaged = (
        files("coshift.validation")
        .joinpath("schemas", "validation-report-v1.schema.json")
        .read_bytes()
    )
    canonical = SCHEMA_PATH.read_bytes()

    assert packaged == canonical


def _json_equal(left: Any, right: Any) -> bool:
    """Compare values using JSON equality semantics, not Python equality."""
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, bool) or isinstance(right, bool):
        return (
            isinstance(left, bool)
            and isinstance(right, bool)
            and left is right
        )
    if isinstance(left, (int, float)) or isinstance(right, (int, float)):
        return (
            isinstance(left, (int, float))
            and isinstance(right, (int, float))
            and left == right
        )
    if isinstance(left, str) or isinstance(right, str):
        return isinstance(left, str) and isinstance(right, str) and left == right
    if isinstance(left, list) or isinstance(right, list):
        return (
            isinstance(left, list)
            and isinstance(right, list)
            and len(left) == len(right)
            and all(_json_equal(a, b) for a, b in zip(left, right))
        )
    if isinstance(left, dict) or isinstance(right, dict):
        return (
            isinstance(left, dict)
            and isinstance(right, dict)
            and left.keys() == right.keys()
            and all(_json_equal(left[key], right[key]) for key in left)
        )
    return left == right


def _validate_schema(schema: Any, path: str = "$schema") -> None:
    """Validate the supported JSON Schema subset used by the published schema."""
    if not isinstance(schema, dict):
        raise AssertionError(f"{path}: schema must be an object")

    unsupported = sorted(set(schema) - _SUPPORTED_KEYWORDS)
    if unsupported:
        names = ", ".join(unsupported)
        raise AssertionError(f"{path}: unsupported schema keyword(s): {names}")

    for keyword in ("$schema", "title", "description"):
        if keyword in schema and not isinstance(schema[keyword], str):
            raise AssertionError(f"{path}.{keyword}: expected string")

    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise AssertionError(
                f"{path}.$ref: expected local JSON Pointer reference"
            )

    if "type" in schema:
        expected = schema["type"]
        if isinstance(expected, str):
            expected_types = [expected]
        elif isinstance(expected, list) and expected:
            if not all(isinstance(item, str) for item in expected):
                raise AssertionError(
                    f"{path}.type: list entries must be strings"
                )
            if len(set(expected)) != len(expected):
                raise AssertionError(f"{path}.type: duplicate type entries")
            expected_types = expected
        else:
            raise AssertionError(
                f"{path}.type: expected string or non-empty list of strings"
            )
        unsupported_types = sorted(
            item for item in expected_types if item not in _SUPPORTED_TYPES
        )
        if unsupported_types:
            raise AssertionError(
                f"{path}.type: unsupported type(s): "
                f"{', '.join(unsupported_types)}"
            )

    if "enum" in schema:
        values = schema["enum"]
        if not isinstance(values, list) or not values:
            raise AssertionError(f"{path}.enum: expected non-empty list")
        try:
            for value in values:
                json.dumps(value, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise AssertionError(
                f"{path}.enum: values must be JSON values"
            ) from exc
        for index, value in enumerate(values):
            if any(_json_equal(value, other) for other in values[:index]):
                raise AssertionError(f"{path}.enum: duplicate values")

    if "minimum" in schema:
        minimum = schema["minimum"]
        if (
            isinstance(minimum, bool)
            or not isinstance(minimum, (int, float))
            or not math.isfinite(minimum)
        ):
            raise AssertionError(f"{path}.minimum: expected finite number")

    if "required" in schema:
        required = schema["required"]
        if not isinstance(required, list) or not all(
            isinstance(item, str) for item in required
        ):
            raise AssertionError(f"{path}.required: expected list of strings")
        if len(set(required)) != len(required):
            raise AssertionError(f"{path}.required: duplicate property names")

    if "additionalProperties" in schema and not isinstance(
        schema["additionalProperties"], bool
    ):
        raise AssertionError(
            f"{path}.additionalProperties: expected boolean"
        )

    if "properties" in schema:
        properties = schema["properties"]
        if not isinstance(properties, dict):
            raise AssertionError(f"{path}.properties: expected object")
        for key, child in properties.items():
            if not isinstance(key, str):
                raise AssertionError(f"{path}.properties: keys must be strings")
            _validate_schema(child, f"{path}.properties.{key}")

    if "items" in schema:
        _validate_schema(schema["items"], f"{path}.items")

    if "$defs" in schema:
        definitions = schema["$defs"]
        if not isinstance(definitions, dict):
            raise AssertionError(f"{path}.$defs: expected object")
        for key, child in definitions.items():
            if not isinstance(key, str):
                raise AssertionError(f"{path}.$defs: keys must be strings")
            _validate_schema(child, f"{path}.$defs.{key}")


def _resolve_ref(root: dict[str, Any], ref: str) -> dict[str, Any]:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise AssertionError(f"Unsupported $ref {ref!r}: expected local pointer")
    node: Any = root
    for part in ref[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or key not in node:
            raise AssertionError(f"Unresolved $ref {ref!r}")
        node = node[key]
    if not isinstance(node, dict):
        raise AssertionError(f"$ref {ref!r} does not resolve to a schema object")
    return node


def _validate_schema_references(root: dict[str, Any]) -> None:
    """Validate all local $ref links across the schema, including unused $defs.

    A cycle consisting only of $ref links is invalid because it never descends
    into the instance. Cycles that pass through structural keywords such as
    properties or items are valid recursive schemas.
    """
    ref_nodes: dict[int, tuple[str, str, dict[str, Any]]] = {}
    ordered_ids: list[int] = []

    def collect(node: Any, path: str) -> None:
        if not isinstance(node, dict):
            return
        if "$ref" in node:
            ref = node["$ref"]
            try:
                target = _resolve_ref(root, ref)
            except AssertionError as exc:
                raise AssertionError(f"{path}.$ref: {exc}") from exc
            ref_nodes[id(node)] = (path, ref, target)
            ordered_ids.append(id(node))
        properties = node.get("properties")
        if isinstance(properties, dict):
            for key, child in properties.items():
                collect(child, f"{path}.properties.{key}")
        if "items" in node:
            collect(node["items"], f"{path}.items")
        definitions = node.get("$defs")
        if isinstance(definitions, dict):
            for key, child in definitions.items():
                collect(child, f"{path}.$defs.{key}")

    collect(root, "$schema")

    state: dict[int, int] = {}
    stack_ids: list[int] = []
    stack_paths: list[str] = []
    stack_refs: list[str] = []

    def visit(node_id: int) -> None:
        state[node_id] = 1
        path, ref, target = ref_nodes[node_id]
        stack_ids.append(node_id)
        stack_paths.append(path)
        stack_refs.append(ref)
        next_id = id(target)
        if next_id in ref_nodes:
            next_state = state.get(next_id, 0)
            if next_state == 1:
                start = stack_ids.index(next_id)
                chain = " -> ".join(
                    f"{node_path}.$ref={node_ref!r}"
                    for node_path, node_ref in zip(
                        stack_paths[start:], stack_refs[start:]
                    )
                )
                raise AssertionError(
                    f"{path}.$ref: circular $ref detected: {chain}"
                )
            if next_state == 0:
                visit(next_id)
        stack_ids.pop()
        stack_paths.pop()
        stack_refs.pop()
        state[node_id] = 2

    for node_id in ordered_ids:
        if node_id not in state:
            visit(node_id)


def _type_matches(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    raise AssertionError(f"Unsupported schema type in contract test: {expected}")


def _evaluate_schema(
    instance: Any,
    schema: dict[str, Any],
    root: dict[str, Any],
    path: str,
    ref_stack: frozenset[str] = frozenset(),
) -> list[str]:
    errors: list[str] = []

    if "$ref" in schema:
        ref = schema["$ref"]
        if ref in ref_stack:
            raise AssertionError(f"Circular $ref detected: {ref}")
        resolved = _resolve_ref(root, ref)
        errors.extend(
            _evaluate_schema(
                instance,
                resolved,
                root,
                path,
                ref_stack | {ref},
            )
        )

    expected = schema.get("type")
    if expected is not None:
        allowed_types = expected if isinstance(expected, list) else [expected]
        if not any(_type_matches(instance, item) for item in allowed_types):
            errors.append(
                f"{path}: expected type {allowed_types}, got "
                f"{type(instance).__name__}"
            )

    if "const" in schema and not _json_equal(instance, schema["const"]):
        errors.append(f"{path}: expected const {schema['const']!r}")

    if "enum" in schema and not any(
        _json_equal(instance, candidate) for candidate in schema["enum"]
    ):
        errors.append(f"{path}: value {instance!r} is not in enum")

    if (
        "minimum" in schema
        and isinstance(instance, (int, float))
        and not isinstance(instance, bool)
        and instance < schema["minimum"]
    ):
        errors.append(
            f"{path}: value {instance!r} is less than minimum "
            f"{schema['minimum']!r}"
        )

    if isinstance(instance, dict):
        required = schema.get("required", [])
        for key in required:
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")

        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in sorted(set(instance) - set(properties)):
                errors.append(f"{path}: unexpected property {key!r}")
        for key, property_schema in properties.items():
            if key in instance:
                errors.extend(
                    _evaluate_schema(
                        instance[key],
                        property_schema,
                        root,
                        f"{path}.{key}",
                    )
                )

    if isinstance(instance, list) and "items" in schema:
        for index, item in enumerate(instance):
            errors.extend(
                _evaluate_schema(
                    item,
                    schema["items"],
                    root,
                    f"{path}[{index}]",
                )
            )

    return errors


def _schema_errors(
    instance: Any,
    schema: dict[str, Any],
    root: dict[str, Any],
    path: str = "$",
) -> list[str]:
    """Validate against the supported JSON Schema subset, not full 2020-12."""
    _validate_schema(root)
    _validate_schema(schema)
    _validate_schema_references(root)
    return _evaluate_schema(instance, schema, root, path)


def _target(*, directory: bool = True) -> ValidationTarget:
    if directory:
        path = Path("C:/work/project")
        return ValidationTarget(
            requested_path=path,
            path=path,
            kind=ValidationTargetKind.DIRECTORY,
            cwd=path,
            files=(path / "app.py",),
            is_project_root=True,
        )
    file_path = Path("C:/work/project/app.py")
    return ValidationTarget(
        requested_path=file_path,
        path=file_path,
        kind=ValidationTargetKind.FILE,
        cwd=file_path.parent,
        files=(file_path,),
        is_project_root=False,
    )


def _report_payload(result: ValidationResult) -> dict[str, Any]:
    rendered = validation_result_to_json(result)
    assert not rendered.endswith("\n")
    parsed = json.loads(rendered)
    assert isinstance(parsed, dict)
    return parsed


def _valid_payload() -> dict[str, Any]:
    result = ValidationResult(
        selected_tools=(ToolName.LINT,),
        tool_results=(
            ToolResult(
                tool=ToolName.LINT,
                executable="C:\\tools\\ruff.exe",
                argv=("C:\\tools\\ruff.exe", "check", "C:\\work\\project"),
                cwd=Path("C:/work/project"),
                status=ToolStatus.PASSED,
                exit_code=0,
                stdout="All checks passed!\n",
                stderr="",
                duration_ms=0,
                message=None,
            ),
        ),
        requested_target=Path("C:/work/project"),
        target=_target(),
        error=None,
        exit_code=0,
    )
    return _report_payload(result)


def test_published_schema_matches_model_enums_and_required_fields() -> None:
    schema = _load_schema()

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert schema["required"] == [
        "schema_version",
        "mode",
        "target",
        "selected_tools",
        "results",
        "success",
        "exit_code",
        "error",
        "interrupted",
        "discovery",
    ]
    assert schema["properties"]["schema_version"]["const"] == "1.0"
    assert schema["properties"]["mode"]["const"] == "validation"
    assert schema["properties"]["exit_code"]["enum"] == [
        EXIT_SUCCESS,
        EXIT_FAILURE,
        EXIT_USAGE_ERROR,
        EXIT_INTERRUPTED,
    ]

    definitions = schema["$defs"]
    duration_schema = definitions["tool_result"]["properties"]["duration_ms"]
    assert duration_schema["type"] == ["integer", "null"]
    assert duration_schema["minimum"] == 0
    assert definitions["tool_name"]["enum"] == [
        tool.value for tool in ToolName
    ]
    assert definitions["tool_status"]["enum"] == [
        status.value for status in ToolStatus
    ]
    assert definitions["discovery_issue_kind"]["enum"] == [
        kind.value for kind in DiscoveryIssueKind
    ]
    target_properties = definitions["target"]["properties"]
    assert target_properties["kind"]["enum"] == [
        kind.value for kind in ValidationTargetKind
    ] + [None]
    assert definitions["target"]["required"] == [
        "requested_path",
        "path",
        "kind",
        "cwd",
        "is_project_root",
    ]
    assert definitions["tool_result"]["required"] == [
        "tool",
        "status",
        "exit_code",
        "duration_ms",
        "executable",
        "argv",
        "stdout",
        "stderr",
        "message",
    ]
    assert definitions["discovery"]["required"] == [
        "errors",
        "skipped",
        "excluded",
    ]
    assert definitions["discovery_issue"]["required"] == [
        "path",
        "kind",
        "reason",
    ]


def test_published_schema_accepts_success_and_every_tool_status() -> None:
    schema = _load_schema()
    successful = ValidationResult(
        selected_tools=(ToolName.LINT, ToolName.TYPECHECK),
        tool_results=(
            ToolResult(
                tool=ToolName.LINT,
                executable="C:\\tools\\ruff.exe",
                argv=("C:\\tools\\ruff.exe", "check", "C:\\work\\project"),
                cwd=Path("C:/work/project"),
                status=ToolStatus.PASSED,
                exit_code=0,
                stdout="All checks passed!\n",
                stderr="",
                duration_ms=12,
                message=None,
            ),
            ToolResult(
                tool=ToolName.TYPECHECK,
                executable="C:\\tools\\mypy.exe",
                argv=("C:\\tools\\mypy.exe", "C:\\work\\project"),
                cwd=Path("C:/work/project"),
                status=ToolStatus.PASSED,
                exit_code=0,
                stdout="Success: no issues found\n",
                stderr="",
                duration_ms=25,
                message=None,
            ),
        ),
        requested_target=Path("C:/work/project"),
        target=_target(),
        error=None,
        exit_code=0,
    )
    assert _schema_errors(_report_payload(successful), schema, schema) == []

    cases: list[tuple[ToolName, ToolStatus, str | None, int | None, str | None]] = [
        (ToolName.LINT, ToolStatus.PASSED, "C:\\tools\\ruff.exe", 0, None),
        (ToolName.TYPECHECK, ToolStatus.FAILED, "C:\\tools\\mypy.exe", 2, None),
        (
            ToolName.TESTER,
            ToolStatus.NO_TESTS,
            "C:\\tools\\pytest.exe",
            5,
            "Pytest collected no tests.",
        ),
        (
            ToolName.LINT,
            ToolStatus.ERROR,
            None,
            None,
            "Validation tool invocation failed",
        ),
        (
            ToolName.LINT,
            ToolStatus.TIMEOUT,
            "C:\\tools\\ruff.exe",
            None,
            "Tool timed out after 300 seconds.",
        ),
        (
            ToolName.LINT,
            ToolStatus.MISSING_TOOL,
            None,
            None,
            "Required tool 'ruff' was not found.",
        ),
    ]
    for tool, status, executable, exit_code, message in cases:
        result = ValidationResult(
            selected_tools=(tool,),
            tool_results=(
                ToolResult(
                    tool=tool,
                    executable=executable,
                    argv=(
                        (executable or tool.value,)
                        if status is ToolStatus.MISSING_TOOL
                        else (executable or tool.value, "C:\\work\\project")
                    ),
                    cwd=Path("C:/work/project"),
                    status=status,
                    exit_code=exit_code,
                    stdout="raw stdout\n" if status is not ToolStatus.MISSING_TOOL else "",
                    stderr="raw stderr\n" if status is not ToolStatus.MISSING_TOOL else "",
                    duration_ms=300000 if status is ToolStatus.TIMEOUT else 7,
                    message=message,
                ),
            ),
            requested_target=Path("C:/work/project"),
            target=_target(),
            error=None,
            exit_code=0 if status is ToolStatus.PASSED else 1,
        )
        payload = _report_payload(result)
        assert _schema_errors(payload, schema, schema) == []


def test_published_schema_accepts_usage_discovery_and_interruption_reports() -> None:
    schema = _load_schema()
    unresolved = ValidationResult(
        selected_tools=(),
        tool_results=(),
        requested_target=Path("C:/work/missing.py"),
        target=None,
        error="Target discovery failed",
        exit_code=2,
        discovery_errors=(
            DiscoveryIssue(
                Path("C:/work/missing.py"),
                DiscoveryIssueKind.INVALID_ROOT,
                "path does not exist",
            ),
        ),
        discovery_skipped=(
            DiscoveryIssue(
                Path("C:/work/link.py"),
                DiscoveryIssueKind.UNSAFE,
                "symlink skipped",
            ),
        ),
        discovery_excluded=(
            DiscoveryIssue(
                Path("C:/work/.venv"),
                DiscoveryIssueKind.EXCLUDED,
                "excluded directory",
            ),
        ),
    )
    unresolved_payload = _report_payload(unresolved)
    assert _schema_errors(unresolved_payload, schema, schema) == []

    partial_result = ToolResult(
        tool=ToolName.LINT,
        executable="C:\\tools\\ruff.exe",
        argv=("C:\\tools\\ruff.exe", "check", "C:\\work\\project"),
        cwd=Path("C:/work/project"),
        status=ToolStatus.PASSED,
        exit_code=0,
        stdout="",
        stderr="",
        duration_ms=4,
        message=None,
    )
    interrupted = ValidationResult(
        selected_tools=(ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER),
        tool_results=(partial_result,),
        requested_target=Path("C:/work/project"),
        target=_target(directory=False),
        error="Validation interrupted by user.",
        exit_code=130,
        interrupted=True,
    )
    interrupted_payload = _report_payload(interrupted)
    assert _schema_errors(interrupted_payload, schema, schema) == []

    mutated = dict(unresolved_payload)
    mutated["unexpected"] = True
    assert _schema_errors(mutated, schema, schema) != []


def test_published_schema_enforces_exit_code_and_duration_constraints() -> None:
    schema = _load_schema()
    payload = _valid_payload()
    assert _schema_errors(payload, schema, schema) == []

    for exit_code in (
        EXIT_SUCCESS,
        EXIT_FAILURE,
        EXIT_USAGE_ERROR,
        EXIT_INTERRUPTED,
    ):
        candidate = copy.deepcopy(payload)
        candidate["exit_code"] = exit_code
        assert _schema_errors(candidate, schema, schema) == []

    for invalid_exit_code in (-1, 3, 99):
        candidate = copy.deepcopy(payload)
        candidate["exit_code"] = invalid_exit_code
        assert _schema_errors(candidate, schema, schema) != []

    for duration_ms in (0, 1, 300000, None):
        candidate = copy.deepcopy(payload)
        candidate["results"][0]["duration_ms"] = duration_ms
        assert _schema_errors(candidate, schema, schema) == []

    candidate = copy.deepcopy(payload)
    candidate["results"][0]["duration_ms"] = -1
    assert _schema_errors(candidate, schema, schema) != []


def test_published_schema_rejects_missing_required_properties() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    for key in schema["required"]:
        candidate = copy.deepcopy(payload)
        del candidate[key]
        assert _schema_errors(candidate, schema, schema) != []

    nested = copy.deepcopy(payload)
    del nested["results"][0]["duration_ms"]
    assert _schema_errors(nested, schema, schema) != []

    nested_target = copy.deepcopy(payload)
    del nested_target["target"]["cwd"]
    assert _schema_errors(nested_target, schema, schema) != []


def test_published_schema_rejects_wrong_property_types() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    for key, value in (
        ("schema_version", 1),
        ("results", {}),
        ("success", "true"),
        ("exit_code", True),
    ):
        candidate = copy.deepcopy(payload)
        candidate[key] = value
        assert _schema_errors(candidate, schema, schema) != []

    nested = copy.deepcopy(payload)
    nested["results"][0]["argv"] = "C:/tools/ruff.exe"
    assert _schema_errors(nested, schema, schema) != []

    nested_duration = copy.deepcopy(payload)
    nested_duration["results"][0]["duration_ms"] = "0"
    assert _schema_errors(nested_duration, schema, schema) != []


def test_published_schema_rejects_invalid_enum_values() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    target_kind = copy.deepcopy(payload)
    target_kind["target"]["kind"] = "symlink"
    assert _schema_errors(target_kind, schema, schema) != []

    tool = copy.deepcopy(payload)
    tool["results"][0]["tool"] = "format"
    assert _schema_errors(tool, schema, schema) != []

    status = copy.deepcopy(payload)
    status["results"][0]["status"] = "skipped"
    assert _schema_errors(status, schema, schema) != []

    selected_tools = copy.deepcopy(payload)
    selected_tools["selected_tools"] = ["format"]
    assert _schema_errors(selected_tools, schema, schema) != []


def test_published_schema_rejects_invalid_const_values() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    schema_version = copy.deepcopy(payload)
    schema_version["schema_version"] = "2.0"
    assert _schema_errors(schema_version, schema, schema) != []

    mode = copy.deepcopy(payload)
    mode["mode"] = "optimization"
    assert _schema_errors(mode, schema, schema) != []


def test_published_schema_rejects_unexpected_nested_properties() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    target = copy.deepcopy(payload)
    target["target"]["unexpected"] = True
    assert _schema_errors(target, schema, schema) != []

    tool_result = copy.deepcopy(payload)
    tool_result["results"][0]["unexpected"] = True
    assert _schema_errors(tool_result, schema, schema) != []

    discovery = copy.deepcopy(payload)
    discovery["discovery"]["unexpected"] = []
    assert _schema_errors(discovery, schema, schema) != []


def test_validator_rejects_unsupported_schema_keywords() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    unsupported = copy.deepcopy(schema)
    unsupported["properties"]["exit_code"]["pattern"] = "^[0-9]+$"
    with pytest.raises(AssertionError, match="unsupported schema keyword"):
        _schema_errors(payload, unsupported, unsupported)


def test_validator_rejects_malformed_schema_constructs() -> None:
    schema = _load_schema()
    payload = _valid_payload()

    invalid_type = copy.deepcopy(schema)
    invalid_type["properties"]["exit_code"]["type"] = "number"
    with pytest.raises(AssertionError, match="unsupported type"):
        _schema_errors(payload, invalid_type, invalid_type)

    invalid_minimum = copy.deepcopy(schema)
    invalid_minimum["$defs"]["tool_result"]["properties"]["duration_ms"][
        "minimum"
    ] = "zero"
    with pytest.raises(AssertionError, match="minimum"):
        _schema_errors(payload, invalid_minimum, invalid_minimum)

    invalid_required = copy.deepcopy(schema)
    invalid_required["required"] = "schema_version"
    with pytest.raises(AssertionError, match="required"):
        _schema_errors(payload, invalid_required, invalid_required)


def test_validator_enforces_ref_sibling_constraints() -> None:
    sibling_schema: dict[str, Any] = {
        "$defs": {"integer_value": {"type": "integer"}},
        "$ref": "#/$defs/integer_value",
        "minimum": 10,
    }
    assert _schema_errors(10, sibling_schema, sibling_schema) == []
    assert _schema_errors(9, sibling_schema, sibling_schema) != []
    assert _schema_errors("10", sibling_schema, sibling_schema) != []


def test_validator_rejects_unresolved_ref_in_unused_definition() -> None:
    schema = copy.deepcopy(_load_schema())
    payload = _valid_payload()
    schema["$defs"]["unused"] = {"$ref": "#/$defs/missing"}

    with pytest.raises(
        AssertionError,
        match=r"\$schema\.\$defs\.unused\.\$ref: Unresolved "
        r"\$ref '#/\$defs/missing'",
    ):
        _schema_errors(payload, schema, schema)


def test_validator_rejects_circular_ref_in_unused_definition() -> None:
    schema = copy.deepcopy(_load_schema())
    payload = _valid_payload()
    schema["$defs"]["loop_a"] = {"$ref": "#/$defs/loop_b"}
    schema["$defs"]["loop_b"] = {"$ref": "#/$defs/loop_a"}

    with pytest.raises(AssertionError, match=r"circular \$ref detected") as exc:
        _schema_errors(payload, schema, schema)
    message = str(exc.value)
    assert "#/$defs/loop_a" in message
    assert "#/$defs/loop_b" in message


def test_validator_rejects_direct_self_reference() -> None:
    schema: dict[str, Any] = {"$defs": {"loop": {"$ref": "#/$defs/loop"}}}

    with pytest.raises(AssertionError, match=r"circular \$ref detected"):
        _schema_errors(None, schema, schema)


def test_validator_accepts_valid_unused_definition_reference() -> None:
    schema = copy.deepcopy(_load_schema())
    schema["$defs"]["unused_string"] = {"type": "string"}
    schema["$defs"]["unused_alias"] = {"$ref": "#/$defs/unused_string"}

    assert _schema_errors(_valid_payload(), schema, schema) == []


def test_validator_accepts_recursive_schema_through_properties() -> None:
    recursive_schema: dict[str, Any] = {
        "$defs": {
            "node": {
                "type": "object",
                "additionalProperties": False,
                "required": ["value"],
                "properties": {
                    "value": {"type": "integer"},
                    "child": {"$ref": "#/$defs/node"},
                    "children": {
                        "type": "array",
                        "items": {"$ref": "#/$defs/node"},
                    },
                },
            }
        },
        "$ref": "#/$defs/node",
    }
    valid = {"value": 1, "child": {"value": 2}, "children": [{"value": 3}]}
    assert _schema_errors(valid, recursive_schema, recursive_schema) == []

    invalid = {"value": 1, "child": {"value": "not-an-integer"}}
    assert _schema_errors(invalid, recursive_schema, recursive_schema) != []


def test_validator_uses_json_equality_for_const() -> None:
    const_one: dict[str, Any] = {"const": 1}
    assert _schema_errors(True, const_one, const_one) != []
    assert _schema_errors(False, const_one, const_one) != []
    assert _schema_errors(1, const_one, const_one) == []
    assert _schema_errors(1.0, const_one, const_one) == []

    const_true: dict[str, Any] = {"const": True}
    assert _schema_errors(1, const_true, const_true) != []
    assert _schema_errors(True, const_true, const_true) == []

    nested_const: dict[str, Any] = {
        "const": {"items": [1, {"flag": True}], "none": None}
    }
    matching = {"items": [1, {"flag": True}], "none": None}
    assert _schema_errors(matching, nested_const, nested_const) == []

    different_flag = {"items": [1, {"flag": 1}], "none": None}
    assert _schema_errors(different_flag, nested_const, nested_const) != []

    reordered = {"items": [{"flag": True}, 1], "none": None}
    assert _schema_errors(reordered, nested_const, nested_const) != []


def test_validator_uses_json_equality_for_enum() -> None:
    enum_zero_one: dict[str, Any] = {"enum": [0, 1]}
    assert _schema_errors(True, enum_zero_one, enum_zero_one) != []
    assert _schema_errors(False, enum_zero_one, enum_zero_one) != []
    assert _schema_errors(1, enum_zero_one, enum_zero_one) == []
    assert _schema_errors(1.0, enum_zero_one, enum_zero_one) == []

    enum_true: dict[str, Any] = {"enum": [True]}
    assert _schema_errors(1, enum_true, enum_true) != []
    assert _schema_errors(True, enum_true, enum_true) == []

    nested_enum: dict[str, Any] = {
        "enum": [
            None,
            "text",
            [1, True],
            {"flag": False, "values": [None, 2]},
        ]
    }
    matching_values: list[Any] = [
        None,
        "text",
        [1, True],
        {"flag": False, "values": [None, 2]},
    ]
    for value in matching_values:
        assert _schema_errors(value, nested_enum, nested_enum) == []

    assert _schema_errors([1, 1], nested_enum, nested_enum) != []
    assert (
        _schema_errors(
            {"flag": 0, "values": [None, 2]}, nested_enum, nested_enum
        )
        != []
    )

    duplicate_enum: dict[str, Any] = {"enum": [1, 1.0]}
    with pytest.raises(AssertionError, match="duplicate values"):
        _schema_errors(1, duplicate_enum, duplicate_enum)
