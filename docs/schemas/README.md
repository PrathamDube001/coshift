# Validation Report Schemas

This directory publishes the machine-readable JSON Schema contracts for
CoShift's validation mode reports.

## Validation Report v1.0

- Schema file: [`validation-report-v1.schema.json`](validation-report-v1.schema.json)
- JSON Schema draft: `2020-12`
- Report `schema_version`: `"1.0"`
- Report `mode`: `"validation"`

The schema describes the document emitted by CoShift validation commands when
`--json` is requested, including `coshift lint`, `coshift typecheck`,
`coshift tester`, and `coshift check PATH --tools ...`.

### Producing a report

```bash
coshift check . --tools lint,typecheck --json > validation-report.json
```

CoShift writes exactly one JSON document followed by one terminating newline to
standard output. The JSON output contains no ANSI styling. Tool `stdout` and
`stderr` are preserved verbatim as JSON strings inside each result object.

### Top-level fields

| Field | Type | Notes |
|---|---|---|
| `schema_version` | string | Constant `"1.0"` |
| `mode` | string | Constant `"validation"` |
| `target` | object | Requested and resolved target context; unresolved fields are `null` |
| `selected_tools` | array of strings | Normalized tool tokens in requested order; may be empty for usage errors |
| `results` | array of objects | Per-tool results in execution order; may be partial or empty for errors and interruptions |
| `success` | boolean | `true` when validation succeeded (`exit_code` is `0`) |
| `exit_code` | integer | Validation process exit code |
| `error` | string or `null` | Top-level error message when present |
| `interrupted` | boolean | `true` when validation was interrupted |
| `discovery` | object | Discovery issues grouped into `errors`, `skipped`, and `excluded` |

### Target fields

All target fields are always present. When the target cannot be resolved,
`path`, `kind`, `cwd`, and `is_project_root` are `null`, and `requested_path`
is the requested path when available or `null` otherwise.

| Field | Type | Notes |
|---|---|---|
| `requested_path` | string or `null` | Path requested by the caller |
| `path` | string or `null` | Resolved canonical target path |
| `kind` | `"directory"`, `"file"`, or `null` | Resolved target kind |
| `cwd` | string or `null` | Resolved working directory used for tool execution |
| `is_project_root` | boolean or `null` | Whether a directory target is the resolved project root |

### Tool result fields

Every object in `results` contains all of the following fields.

| Field | Type | Notes |
|---|---|---|
| `tool` | string | One of `lint`, `typecheck`, `tester` |
| `status` | string | One of `passed`, `failed`, `no_tests`, `error`, `timeout`, `missing_tool` |
| `exit_code` | integer or `null` | External tool exit code when available |
| `duration_ms` | integer or `null` | Observed duration; `null` when the tool is missing or no executable was available |
| `executable` | string or `null` | Resolved absolute executable path when available |
| `argv` | array of strings | Argument vector used or planned for the invocation |
| `stdout` | string | Captured standard output preserved verbatim |
| `stderr` | string | Captured standard error preserved verbatim |
| `message` | string or `null` | CoShift-owned status or error message |

Pytest exit code `5` is reported with status `no_tests`; other non-zero tool
exit codes are reported as `failed`. A validation report has `success: true`
only when `exit_code` is `0` and every selected tool has status `passed`.

### Discovery fields

`discovery` contains `errors`, `skipped`, and `excluded` arrays. Each item is an
object with:

| Field | Type | Notes |
|---|---|---|
| `path` | string | Path associated with the discovery issue |
| `kind` | string | One of `invalid_root`, `excluded`, `unsafe`, `inaccessible`, `unexpected` |
| `reason` | string | CoShift-owned explanation |

### Validation exit codes

| Exit code | Meaning |
|---|---|
| `0` | All selected tools passed and validation succeeded |
| `1` | Validation failed because of target/discovery failure or a tool result other than `passed` (including `failed`, `no_tests`, `error`, `timeout`, or `missing_tool`) |
| `2` | Usage error such as an invalid tool selection, invalid timeout, or unsupported validation option |
| `130` | Validation interrupted by the user |

The report's `exit_code` field and `success` field are consistent with these
meanings.

## Validating a report

The schema is a JSON Schema Draft 2020-12 document. Validate the parsed JSON
document, not the shell formatting around it. Any Draft 2020-12 compatible
validator can be used; `jsonschema` is not a CoShift runtime dependency, so it
must be installed separately by consumers that use it.

The canonical documentation copy lives in this directory. Installed wheel and
source-distribution copies also include an identical packaged copy as the
`coshift.validation` package resource
`schemas/validation-report-v1.schema.json`. Read it with the standard library
`importlib.resources` API so the same code works from an installed package:

```python
import json
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator

schema = json.loads(
    files("coshift.validation")
    .joinpath("schemas", "validation-report-v1.schema.json")
    .read_text(encoding="utf-8")
)
report = json.loads(Path("validation-report.json").read_text(encoding="utf-8"))

Draft202012Validator(schema).validate(report)
```

With that code saved as `validate_report.py`, an example command sequence is:

```bash
coshift check . --tools lint,typecheck --json > validation-report.json
python validate_report.py
```

The schema sets `additionalProperties` to `false` for the report and its nested
objects, so unknown fields are rejected rather than silently accepted.
