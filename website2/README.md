# Kimiko Web Playground

This is the active Vite + React frontend for the Kimiko Playground.

The Playground is a review workspace, not an editor. A `.py` file is read
locally, sent to the existing Kimiko FastAPI service only when **Analyze
source** is pressed, and displayed using the backend's actual response. There is
no simulated analysis or frontend reimplementation of the Python rules.

## Development

You need Node.js 20.19+ (or 22.12+) and npm.

```sh
npm install
```

### Backend

From the repository root, in a separate terminal:

```powershell
.\.venv\Scripts\Activate.ps1
python -m uvicorn api.app:app --host 127.0.0.1 --port 8000
```

The backend's default CORS allowlist includes the Vite origins on
`localhost:5173` and `127.0.0.1:5173`. If your frontend runs elsewhere, set an
explicit allowlist before starting the backend:

```powershell
$env:KIMIKO_CORS_ORIGINS = "http://127.0.0.1:5173"
```

Wildcard origins are rejected.

### Frontend (Windows PowerShell)

```powershell
cd website2
npm install
Copy-Item .env.example .env
npm run dev
```

Then open `http://localhost:5173/examples`.

`.env.example`:

```dotenv
VITE_KIMIKO_ANALYSIS_URL=http://127.0.0.1:8000/api/analyze
```

When the variable is unset, the Playground stays disconnected and does not
fabricate results. When it is configured, files are still sent only after the
user presses **Analyze source**.

## Playground behavior

- Accepts `.py` files up to 512 KiB (the backend independently enforces the
  same source limit plus line and AST limits).
- Selecting, dropping, replacing, or removing a file does not send it.
- Analysis is opt-in and aborts a pending request if the source changes.
- Real states are distinguished: analyzing, proposal returned, blocked
  candidates, no-op, invalid syntax, oversized input, invalid request, backend
  unavailable, and backend error.
- Applied findings mean the engine actually changed the returned source; they
  are not evidence of runtime equivalence.
- Blocked findings show the backend's hazard or static-check reason.
- The original file on disk is never modified.

## API contract

`POST /api/analyze` returns exactly:

```json
{
  "transformed_code": "...",
  "diff": "...",
  "applied": [{ "rule": "LOOP_TO_COMP", "line": 1, "description": "..." }],
  "blocked": [{ "rule": "DICT_GET", "line": 3, "hazard": "...", "description": "..." }]
}
```

Only `LOOP_TO_COMP`, `DICT_GET`, and `LIST_TO_SET_IN` are enabled. The frontend
shows the backend's error message for `400`, `413`, `422`, `5xx`, and network
failures without falling back to a fabricated result.

## Commands

```sh
npm run dev
npm test
npm run lint
npx tsc --noEmit -p tsconfig.json
npm run build
```

## Limitations

- The frontend does not implement a Python parser or transformation engine.
- Verification is static structural checking, not runtime or formal equivalence
  proof.
- The backend has no authentication or rate limiting; use it for local
  development or place it behind a hardened gateway.
