# Kimiko

**Conservative Python code analysis and optimization tool.**

> **Core Principle:** *"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."*

Kimiko analyzes Python source with the standard library's AST, rejects candidates
that fail its safety checks, and applies only the rewrites that also pass a
static structural check. It does **not** execute submitted source. The
verification step is deliberately fail-closed and is **not** a formal proof of
semantic equivalence.

## Five Pillars

| Pillar | Module | Responsibility |
|--------|--------|----------------|
| **Code Analysis** | `analyzer.py` | Parse the AST and detect optimization candidates |
| **Safety Analysis** | `safety.py` | Detect scope, mutation, evaluation-count, and semantic hazards |
| **Code Transformation** | `transformer.py` | Apply static-checked rewrites to the affected source ranges |
| **Verification** | `verifier.py` | Run static structural checks; never execute submitted source |
| **Code Preview** | `preview.py` | Render diffs and explanations before changes are written |

## Requirements

- Python 3.10+ (tested with Python 3.13)
- Node.js 20.19+ (or 22.12+) and npm for `website2/`
- Optional: [`uv`](https://docs.astral.sh/uv/) if you prefer `uv run`

## Installation

### PowerShell (Windows)

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,web]"
python -m pip install -r requirements-dev.txt
```

### Command Prompt (Windows)

```bat
py -3.13 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -e ".[dev,web]"
python -m pip install -r requirements-dev.txt
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,web]"
python -m pip install -r requirements-dev.txt
```

## Run the Web Playground Locally

There is one backend: the existing FastAPI adapter in `api/app.py`. Do not start
a second service or reimplement analysis in the frontend.

### Terminal 1 — FastAPI backend

From the repository root:

```powershell
.\.venv\Scripts\Activate.ps1
python -m uvicorn api.app:app --host 127.0.0.1 --port 8000
```

The backend defaults to allowing the Vite development origins
`http://localhost:5173`, `http://127.0.0.1:5173`, and ports 3000/8080 on the
same hosts. To use another explicit origin:

```powershell
$env:KIMIKO_CORS_ORIGINS = "http://127.0.0.1:5173"
python -m uvicorn api.app:app --host 127.0.0.1 --port 8000
```

Wildcard CORS (`*`) is rejected at startup. This service has no authentication
or rate limiting; keep it on localhost unless you add appropriate protections.

### Terminal 2 — Vite frontend

```powershell
cd website2
npm install
Copy-Item .env.example .env
npm run dev
```

`website2/.env.example` points the Playground at the existing backend:

```dotenv
VITE_KIMIKO_ANALYSIS_URL=http://127.0.0.1:8000/api/analyze
```

Open the URL printed by Vite (normally `http://localhost:5173/examples`). The
frontend sends nothing when a file is chosen. It sends the file contents only
after **Analyze source** is pressed.

## CLI Usage

```bash
# Preview a file without writing it
kimiko check path/to/file.py

# Show only the proposed diff
kimiko diff path/to/file.py

# Write accepted static-checked changes (opt-in)
kimiko apply path/to/file.py --dry-run
kimiko apply path/to/file.py
kimiko apply path/to/file.py --backup

# List rules
kimiko rules
```

With `uv` installed, the same commands can be run with `uv run kimiko ...`.
The Playground does not invoke the CLI.

## Python API

```python
from kimiko import analyze_code

source = """
result = []
for x in items:
    result.append(x * 2)
"""

result = analyze_code(source, "example.py")

for proposal in result.safe_proposals:
    print(f"Line {proposal.lineno}: {proposal.transformed_code}")
    print(proposal.verification_notes)

for proposal in result.blocked_proposals:
    for hazard in proposal.hazards:
        print(f"BLOCKED: {hazard.hazard_type} - {hazard.description}")
```

`verified=True` means the safety gate and static structural checks passed. It
does not mean the tool executed the code or proved runtime equivalence.

## Web API

### `GET /api/health`

Liveness only:

```json
{"status": "ok", "version": "0.1.0"}
```

### `GET /api/ready`

Readiness plus the actual rule allowlist:

```json
{
  "status": "ready",
  "analysis_ready": true,
  "version": "0.1.0",
  "enabled_rules": ["LOOP_TO_COMP", "DICT_GET", "LIST_TO_SET_IN"],
  "disabled_rules": {
    "SET_COMP": "...",
    "DICT_COMP": "...",
    "ANY_ALL_LOOP": "...",
    "IDENTITY_COMPARE": "..."
  }
}
```

### `POST /api/analyze`

Request:

```json
{
  "code": "result = []\nfor x in items:\n    result.append(x * 2)\n",
  "enabled_rules": ["LOOP_TO_COMP", "DICT_GET", "LIST_TO_SET_IN"]
}
```

- `code` is required and must be UTF-8 Python source.
- `enabled_rules` is optional. It defaults to the three exposed rules above.
- Member names (`"LOOP_TO_COMP"`) and enum values
  (`"loop_to_comprehension"`) are accepted.
- Unknown rules and explicitly disabled rules return `422`.

Response (the four-field contract is preserved):

```json
{
  "transformed_code": "result = [x * 2 for x in items]\n",
  "diff": "--- a/example.py\n+++ b/example.py\n...",
  "applied": [
    {
      "rule": "LOOP_TO_COMP",
      "line": 1,
      "description": "Convert a for-loop with list.append() into a list comprehension"
    }
  ],
  "blocked": []
}
```

`applied` lists only proposals whose changes are present in `transformed_code`.
A candidate blocked by safety, static verification, or an overlap conflict is
reported in `blocked` with a hazard name and description.

### Limits and status codes

| Condition | Status |
|-----------|--------|
| Invalid Python syntax | `400` |
| Source over 512 KiB, 10,000 lines, AST depth 200, or 100,000 AST nodes | `413` |
| Request body over 4 MiB | `413` |
| Malformed payload, unknown rule, or disabled rule | `422` |
| Unexpected engine failure | `500` with a generic message |

## Supported Rules

The Web API exposes only these three rules. The CLI can still analyze other
patterns, but API-disabled rules are not available through the Playground.

| API rule | Description | Example |
|----------|-------------|---------|
| `LOOP_TO_COMP` | Convert a list-append loop to a list comprehension | `for x in xs: out.append(x)` → `out = [x for x in xs]` |
| `DICT_GET` | Replace an if/else key lookup with `dict.get()` when the mapping and lookup key are statically proven safe | `d = {'a': 1}`; `k = 'a'`; `if k in d: v=d[k] else: v=0` → `v = d.get(k, 0)` |
| `LIST_TO_SET_IN` | Replace a constant-list membership test with a set literal when the left operand is also a hashable constant | `2 in [1,2,3]` → `2 in {1,2,3}` |

API-disabled rules:

- `SET_COMP`
- `DICT_COMP`
- `ANY_ALL_LOOP`
- `IDENTITY_COMPARE`

They are rejected explicitly rather than silently ignored.

## Safety Guards

| Rule | Representative hazards |
|------|------------------------|
| `LOOP_TO_COMP` | `SCOPE_LEAK`, `TARGET_OBSERVABILITY_UNPROVEN`, `SELF_REFERENCE`, `SIDE_EFFECT_HAZARD` |
| `DICT_GET` | `MAPPING_TYPE_UNPROVEN`, `KEY_BEHAVIOR_UNPROVEN`, `EAGER_EVALUATION_HAZARD`, `EXPRESSION_REEVALUATION_HAZARD` |
| `LIST_TO_SET_IN` | `UNHASHABLE_LEFT_OPERAND`, `UNHASHABLE_ELEMENT` |

Additional conservative behavior:

- Loop-variable and accumulator checks cover the whole lexical scope, including
  enclosing handlers/finally blocks, enclosing loops, closures, generator
  expressions, and dynamic scope inspection. An accumulator is also blocked when
  a surrounding try/with can continue after an exception and observe a different
  value.
- `DICT_GET` requires a direct prior dict-literal binding for the mapping. A bare
  Name, parameter, import, or arbitrary object is not assumed to be a built-in
  dict.
- `DICT_GET` also requires the lookup key and every stored dict-literal key to be
  provably built-in hashable constants. A Name key is accepted only when a recent
  direct assignment in the same statement list bound it to such a constant.
  Custom `__hash__`/`__eq__` methods, unbound keys, and `**mapping` dict literals
  are blocked because the rewrite changes the number of membership/lookup calls,
  and those methods can also raise or return inconsistent results.
- `LIST_TO_SET_IN` requires a hashable constant left operand, not just constant
  list elements. This avoids new `TypeError`s and custom `__hash__`/`__eq__`
  behavior.
- Transformations whose exact source span contains a comment are blocked, so a
  comment is never silently dropped. Comments outside the edited span survive.
- CRLF/LF line endings and the presence or absence of a final newline are
  preserved where the edit allows it.
- Overlapping candidates are not both applied. The wider transformation wins;
  the overlapping candidate is reported as blocked rather than fabricated as
  applied.
- Source that does not parse is rejected before candidate analysis.

## Verification Scope

The verifier compiles and inspects the transformed AST and compares structural
features with the original. It does **not** execute the source, import user
modules, or run test inputs. If it cannot complete the static checks, the
proposal is not applied. Its notes state this explicitly; callers should not
treat `verified=True` as a formal equivalence proof.

## Development

```powershell
# Backend tests
python -m pytest -q

# Frontend tests
cd website2
npm test

# TypeScript checks
npx tsc --noEmit -p tsconfig.json

# Lint
npm run lint

# Production build
npm run build
```

The repository's existing test suites include fixed sample code executed by the
tests themselves; the API and verifier do not execute uploaded source.

## Architecture

```
kimiko/
├── models.py       # Shared dataclasses and enums
├── analyzer.py     # AST traversal → CandidatePattern[]
├── safety.py       # Hazard detection → SafetyHazard[]
├── transformer.py  # Conservative source-range rewrites
├── verifier.py     # Static structural verification (no exec)
├── preview.py      # Diff and report rendering
└── cli.py          # CLI entry point
api/
└── app.py          # FastAPI bridge used by website2/
website2/           # Active Vite + React frontend
```

## Limitations

- The exposed API supports three transformation rules.
- Verification is static only; it is not runtime or formal equivalence proof.
- There is no authentication, authorization, or rate limiting on the API.
- The API is intended for local development and should not be exposed publicly
  without a hardened deployment.
- The Playground sends source to the configured backend when the user presses
  Analyze. Choosing or dropping a file alone does not transmit it.

## License

MIT License
