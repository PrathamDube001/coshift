# Kimiko

**Conservative Python code analysis and optimization tool.**

> **Core Principle:** *"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."*

Kimiko is a Python code optimizer that only applies transformations when it can **prove** they are semantically equivalent to the original code. It follows a strict five-pillar architecture where every optimization must pass both **safety analysis** AND **equivalence verification** before being applied.

## Five Pillars

| Pillar | Module | Responsibility |
|--------|--------|----------------|
| **Code Analysis** | `analyzer.py` | Parse AST and detect optimization candidates |
| **Safety Analysis** | `safety.py` | Detect side effects, mutations, scope leaks, semantic hazards |
| **Code Transformation** | `transformer.py` | Apply verified, semantics-preserving AST rewrites |
| **Verification** | `verifier.py` | Prove equivalence via static analysis + dynamic sandbox execution |
| **Code Preview** | `preview.py` | Render diffs and explanations before any changes |

## Installation

```bash
pip install -e .
```

## CLI Usage

### `kimiko check` — Analyze without modifying
```bash
# Analyze a single file
kimiko check path/to/file.py

# Analyze all .py files in a directory recursively
kimiko check path/to/dir

# Output JSON for programmatic use
kimiko check path/to/file.py --json

# Hide blocked proposals or diff
kimiko check path/to/file.py --no-blocked --no-diff

# Enable ANSI colors
kimiko check path/to/file.py --color
```

### `kimiko diff` — Show only the changes
```bash
# Show unified diff for safe optimizations
kimiko diff path/to/file.py

# Custom context lines
kimiko diff path/to/file.py --context 5
```

### `kimiko apply` — Write optimizations to disk
```bash
# Apply safe, verified optimizations
kimiko apply path/to/file.py

# Create .bak backups before modifying
kimiko apply path/to/file.py --backup

# Dry run: show what would change without writing
kimiko apply path/to/file.py --dry-run
```

### `kimiko rules` — List all supported rules
```bash
kimiko rules
```

## Python API

```python
from kimiko import analyze_code

source = """
result = []
for x in items:
    result.append(x * 2)
"""

result = analyze_code(source, "example.py")

# Check safe, verified optimizations
for proposal in result.safe_proposals:
    print(f"Line {proposal.lineno}: {proposal.transformed_code}")

# See blocked proposals with hazards
for proposal in result.blocked_proposals:
    for hazard in proposal.hazards:
        print(f"  BLOCKED: {hazard.hazard_type} - {hazard.description}")

# Get unified diff
from kimiko import PreviewGenerator
preview = PreviewGenerator()
print(preview.generate_unified_diff(result))
```

## Web Playground API

The web playground is served by a small FastAPI bridge in `api/app.py` that
exposes the same conservative pipeline over HTTP.

```bash
# Install the backend extras
pip install -e ".[web]"

# Start the service (http://localhost:8000)
uvicorn api.app:app --reload
```

### Web UI (Vite + React)

The playground lives in `web/`. It uses Monaco for the Python editor and calls
`/api/analyze` through the Vite dev proxy, so start the backend first.

```bash
cd web
npm install
npm run dev     # http://localhost:5173
npm run build   # production bundle in web/dist/
```

The UI lets you edit Python, toggle which optimization rules are enabled, and
inspect the transformed code, unified diff, applied optimizations, and blocked
hazards side by side.

### `POST /api/analyze`

Request body:

```json
{
  "code": "result = []\nfor x in items:\n    result.append(x * 2)\n",
  "enabled_rules": ["LOOP_TO_COMP", "DICT_GET", "LIST_TO_SET_IN"]
}
```

`enabled_rules` is optional and defaults to every rule. It accepts `RuleID`
member names (`"LOOP_TO_COMP"`) or values (`"loop_to_comprehension"`); unknown
names are ignored.

Response body:

```json
{
  "transformed_code": "result = [x * 2 for x in items]\n",
  "diff": "--- a/<string>\n+++ b/<string>\n...",
  "applied": [
    {"rule": "LOOP_TO_COMP", "line": 1, "description": "Convert a for-loop with list.append() into a list comprehension"}
  ],
  "blocked": [
    {"rule": "ANY_ALL_LOOP", "line": 25, "hazard": "SCOPE_LEAK", "description": "..."}
  ]
}
```

Code that fails to parse returns HTTP `400` with a `detail` message. Only
optimizations that pass **both** safety analysis and equivalence verification
appear in `applied`.

## Supported Rules

| Rule ID | Description | Before | After |
|---------|-------------|--------|-------|
| `loop_to_comprehension` | Convert for-loop with append to list comprehension | `result = []\nfor x in items:\n    result.append(x*2)` | `result = [x*2 for x in items]` |
| `dict_get_default` | Replace if/else key lookup with dict.get() | `if k in d: v=d[k] else: v=def` | `v = d.get(k, def)` |
| `list_to_set_in` | Convert `x in [a,b,c]` to `x in {a,b,c}` | `if x in [1,2,3]: pass` | `if x in {1,2,3}: pass` |

## Safety Guards

Each rule is protected by specific hazard detectors:

| Rule | Hazards Checked |
|------|-----------------|
| `loop_to_comprehension` | **SCOPE_LEAK** (loop var used after), **SELF_REFERENCE** (target in iterable/elt/cond), **SIDE_EFFECT_HAZARD** (yield/await/walrus/mutation) |
| `dict_get_default` | **EAGER_EVALUATION_HAZARD** (default evaluated eagerly), **EXPRESSION_REEVALUATION_HAZARD** (key/dict re-evaluated) |
| `list_to_set_in` | **UNHASHABLE_ELEMENT** (list contains unhashable: lists, dicts, sets, variables, calls) |

## Verification

Every safe candidate undergoes **two-tier verification**:

1. **Tier 1 — Static**: AST structure proof, symbol analysis, bytecode compilation
2. **Tier 2 — Dynamic**: Sandbox execution with test values (sentinel values, edge cases)

Only when **both tiers pass** is the optimization marked `verified=True` and applied.

## Architecture

```
kimiko/
├── models.py       # Shared dataclasses, enums (NO external deps)
├── analyzer.py     # AST traversal → CandidatePattern[]
├── safety.py       # Hazard detection on CandidatePattern → SafetyHazard[]
├── transformer.py  # Safe AST rewrites → transformed_code
├── verifier.py     # Equivalence checking → verified: bool
├── preview.py      # Diff rendering, explanations
├── cli.py          # Entry point, orchestrates pipeline
└── __init__.py     # Public API exports
```

**Import Rules (No Circular Dependencies):**
- `models.py` ← all modules
- `analyzer.py` ← `models.py`
- `safety.py` ← `models.py`, `analyzer.py`
- `transformer.py` ← `models.py`, `safety.py`
- `verifier.py` ← `models.py`, `transformer.py`
- `preview.py` ← `models.py`, `verifier.py`
- `cli.py` ← all modules

## Development

```bash
# Run all tests
pytest -v

# Run with coverage
pytest --cov=kimiko

# Type checking
mypy kimiko/

# Linting
ruff kimiko/
```

## Philosophy

Kimiko is **conservative by default**:
- If safety analysis is uncertain → **block** the optimization
- If verification cannot prove equivalence → **block** the optimization
- Optimizations are **opt-in**, not opt-out
- Every hazard produces a `SafetyHazard` with line number and description
- Every verification failure produces `verification_notes` explaining why

## License

MIT License