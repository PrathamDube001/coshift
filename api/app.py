"""FastAPI backend bridge for the Kimiko Web Playground.

The API is a thin transport over the existing Python engine. It never executes
submitted source, never writes files, and never invokes the CLI.

Run it locally with::

    uvicorn api.app:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import ast
import json
import logging
import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from kimiko import __version__
from kimiko.analyzer import CodeAnalyzer
from kimiko.models import RuleID
from kimiko.preview import PreviewGenerator
from kimiko.transformer import CodeTransformer

logger = logging.getLogger(__name__)

MAX_SOURCE_BYTES = 512 * 1024
MAX_SOURCE_LINES = 10_000
MAX_AST_DEPTH = 200
MAX_AST_NODES = 100_000
MAX_REQUEST_BYTES = 4 * 1024 * 1024

SUPPORTED_RULES: tuple[str, ...] = (
    "LOOP_TO_COMP",
    "DICT_GET",
    "LIST_TO_SET_IN",
)
DEFAULT_ENABLED_RULES: list[str] = list(SUPPORTED_RULES)
DISABLED_RULES: dict[str, str] = {
    "SET_COMP": "Not exposed until full end-to-end safety and source-preservation tests exist.",
    "DICT_COMP": "Previously lost part of the assigned value expression; under review.",
    "ANY_ALL_LOOP": "Previously failed verification and has unresolved async/short-circuit cases.",
    "IDENTITY_COMPARE": "Equality and identity are not interchangeable for user-defined objects.",
}

RULE_DESCRIPTIONS: dict[str, str] = {
    "LOOP_TO_COMP": "Convert a for-loop with list.append() into a list comprehension",
    "DICT_GET": "Replace an if/else key lookup with dict.get()",
    "LIST_TO_SET_IN": "Replace a list membership test with a set literal for O(1) lookup",
    "SET_COMP": "Convert a set() + loop with add() into a set comprehension",
    "DICT_COMP": "Convert a dict() + loop into a dict comprehension",
    "ANY_ALL_LOOP": "Convert a boolean accumulator loop into any()/all()",
    "IDENTITY_COMPARE": "Replace ==/!= comparisons with None/True/False by is/is not",
}

DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
)


class AnalyzeRequest(BaseModel):
    """Payload accepted by ``POST /api/analyze``."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., description="Python source code to analyze.")
    enabled_rules: list[str] = Field(
        default_factory=lambda: list(DEFAULT_ENABLED_RULES),
        max_length=32,
        description="Rule names (RuleID members or values) that may be applied.",
    )


class AppliedOptimization(BaseModel):
    """A transformation that was actually applied to ``transformed_code``."""

    rule: str
    line: int
    description: str


class BlockedOptimization(BaseModel):
    """A candidate that was rejected by safety, verification, or conflict checks."""

    rule: str
    line: int
    hazard: str
    description: str


class AnalyzeResponse(BaseModel):
    """Response returned by ``POST /api/analyze``."""

    transformed_code: str
    diff: str
    applied: list[AppliedOptimization]
    blocked: list[BlockedOptimization]


class RequestBodyLimitMiddleware:
    """Read the HTTP body with a hard cap and replay it to the application."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        body = b""
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body += message.get("body", b"")
            if len(body) > self.max_body_bytes:
                await self._send_too_large(send)
                return
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }
            return {"type": "http.disconnect"}

        await self.app(scope, replay, send)

    @staticmethod
    async def _send_too_large(send: Send) -> None:
        payload = json.dumps(
            {"detail": "Request body is too large."}
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": payload,
                "more_body": False,
            }
        )


def _configured_cors_origins() -> list[str]:
    raw = os.environ.get("KIMIKO_CORS_ORIGINS", "")
    origins = [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]
    if not origins:
        return list(DEFAULT_CORS_ORIGINS)
    if "*" in origins:
        raise RuntimeError(
            "KIMIKO_CORS_ORIGINS may not contain '*'. Configure explicit origins."
        )
    return origins


def _resolve_enabled_rules(names: list[str]) -> set[RuleID]:
    """Map names/values onto RuleID members and reject unknown or disabled rules."""
    resolved: set[RuleID] = set()
    errors: list[str] = []

    for raw in names:
        name = raw.strip()
        if name in RuleID.__members__:
            rule = RuleID[name]
        else:
            try:
                rule = RuleID(name)
            except ValueError:
                errors.append(f"Unknown rule '{raw}'.")
                continue

        if rule.name in DISABLED_RULES:
            errors.append(
                f"Rule {rule.name} is disabled: {DISABLED_RULES[rule.name]}"
            )
            continue
        resolved.add(rule)

    if errors:
        raise ValueError(" ".join(errors))
    return resolved


def _read_source_tree(source: str) -> ast.AST:
    """Parse source and enforce line, node, and nesting limits."""
    if len(source) > MAX_SOURCE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Source exceeds the {MAX_SOURCE_BYTES // 1024} KiB UTF-8 limit.",
        )
    try:
        source_bytes = len(source.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise HTTPException(
            status_code=400, detail="Source is not valid UTF-8 text."
        ) from exc
    if source_bytes > MAX_SOURCE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Source exceeds the {MAX_SOURCE_BYTES // 1024} KiB UTF-8 limit.",
        )

    line_count = len(source.splitlines())
    if line_count > MAX_SOURCE_LINES:
        raise HTTPException(
            status_code=413,
            detail=f"Source exceeds the {MAX_SOURCE_LINES}-line limit.",
        )

    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        location = f" at line {exc.lineno}" if exc.lineno else ""
        raise HTTPException(
            status_code=400,
            detail=f"Invalid Python syntax{location}: {exc.msg}",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid Python source: the source contains a null byte.",
        ) from exc
    except (MemoryError, RecursionError) as exc:
        raise HTTPException(
            status_code=413,
            detail="Source exceeds the parser's complexity limit.",
        ) from exc

    max_depth = 0
    node_count = 0
    stack: list[tuple[ast.AST, int]] = [(tree, 1)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        max_depth = max(max_depth, depth)
        if node_count > MAX_AST_NODES:
            raise HTTPException(
                status_code=413,
                detail=f"Source exceeds the {MAX_AST_NODES}-node AST limit.",
            )
        if depth > MAX_AST_DEPTH:
            raise HTTPException(
                status_code=413,
                detail=f"Source exceeds the {MAX_AST_DEPTH}-level AST depth limit.",
            )
        for child in ast.iter_child_nodes(node):
            stack.append((child, depth + 1))

    return tree


def create_app() -> FastAPI:
    """Create the API application with environment-derived configuration."""
    application = FastAPI(
        title="Kimiko Web Playground API",
        version=__version__,
    )

    # The size guard is added first so CORS remains the outer middleware and can
    # attach headers to a 413 response.
    application.add_middleware(
        RequestBodyLimitMiddleware,
        max_body_bytes=MAX_REQUEST_BYTES,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=_configured_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Accept", "Content-Type"],
    )

    @application.exception_handler(RequestValidationError)
    async def request_validation_error(
        _request: Any, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "detail": (
                    "Invalid request payload. Send JSON with a Python source "
                    "string in 'code' and an optional 'enabled_rules' array."
                )
            },
        )

    @application.exception_handler(Exception)
    async def unexpected_error(_request: Any, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled analysis API error", exc_info=exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal analysis error. No result was applied."},
        )

    @application.get("/api/health")
    def health() -> dict[str, str]:
        """Liveness probe. It does not claim analysis readiness."""
        return {"status": "ok", "version": __version__}

    @application.get("/api/ready")
    def ready() -> dict[str, Any]:
        """Readiness probe with the actual analysis allowlist."""
        transformer = CodeTransformer()
        engine_ready = callable(transformer.transform_candidates)
        return {
            "status": "ready" if engine_ready else "unavailable",
            "analysis_ready": engine_ready,
            "version": __version__,
            "enabled_rules": list(SUPPORTED_RULES),
            "disabled_rules": dict(DISABLED_RULES),
        }

    @application.post("/api/analyze", response_model=AnalyzeResponse)
    def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
        """Analyze source and return the actual applied and blocked candidates."""
        try:
            enabled = _resolve_enabled_rules(request.enabled_rules)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            source_tree = _read_source_tree(request.code)

            candidates = CodeAnalyzer(request.code, tree=source_tree).find_candidates()
            selected = [
                candidate
                for candidate in candidates
                if candidate.rule_id in enabled
            ]
            result = CodeTransformer().transform_candidates(
                request.code, selected
            )

            applied: list[AppliedOptimization] = []
            for proposal in result.safe_proposals:
                applied.append(
                    AppliedOptimization(
                        rule=proposal.rule_id.name,
                        line=proposal.lineno,
                        description=RULE_DESCRIPTIONS.get(
                            proposal.rule_id.name, proposal.description
                        ),
                    )
                )

            blocked: list[BlockedOptimization] = []
            for proposal in result.proposals:
                if proposal.is_safe and proposal.verified:
                    continue
                if proposal.hazards:
                    hazard = proposal.hazards[0]
                    hazard_name = hazard.hazard_type
                    description = hazard.description
                else:
                    hazard_name = "UNVERIFIED"
                    description = (
                        proposal.verification_notes
                        or "Static checks did not approve this candidate."
                    )
                blocked.append(
                    BlockedOptimization(
                        rule=proposal.rule_id.name,
                        line=proposal.lineno,
                        hazard=hazard_name,
                        description=description,
                    )
                )

            applied.sort(key=lambda item: item.line)
            blocked.sort(key=lambda item: (item.line, item.rule))

            transformed = result.transformed_source
            if bool(applied) != (transformed != request.code):
                raise RuntimeError(
                    "Applied-proposal metadata is inconsistent with transformed source"
                )

            return AnalyzeResponse(
                transformed_code=transformed,
                diff=PreviewGenerator().generate_unified_diff(result),
                applied=applied,
                blocked=blocked,
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Analysis failed", exc_info=exc)
            raise HTTPException(
                status_code=500,
                detail="Internal analysis error. No result was applied.",
            ) from exc

    return application


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
