"""FastAPI backend bridge for the Kimiko Web Playground.

This service exposes Kimiko's conservative analysis and transformation pipeline
over HTTP so that the browser-based playground can render diffs, applied
optimizations and blocked hazards without shipping the analyzer to the client.

Run it with::

    uvicorn api.app:app --reload
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from kimiko import __version__, analyzer, safety, transformer
from kimiko.models import RuleID
from kimiko.preview import PreviewGenerator

DEFAULT_ENABLED_RULES: list[str] = [
    "LOOP_TO_COMP",
    "DICT_GET",
    "LIST_TO_SET_IN",
    "SET_COMP",
    "DICT_COMP",
    "ANY_ALL_LOOP",
    "IDENTITY_COMPARE",
]

# Human-readable descriptions surfaced to the playground UI. The internal
# proposal description is intentionally terse, so we map each rule to a clearer
# sentence while keeping the enum name as the machine-readable identifier.
RULE_DESCRIPTIONS: dict[str, str] = {
    "LOOP_TO_COMP": "Convert a for-loop with list.append() into a list comprehension",
    "DICT_GET": "Replace an if/else key lookup with dict.get()",
    "LIST_TO_SET_IN": "Replace a list membership test with a set literal for O(1) lookup",
    "SET_COMP": "Convert a set() + loop with add() into a set comprehension",
    "DICT_COMP": "Convert a dict() + loop into a dict comprehension",
    "ANY_ALL_LOOP": "Convert a boolean accumulator loop into any()/all()",
    "IDENTITY_COMPARE": "Replace ==/!= comparisons with None/True/False by is/is not",
}


class AnalyzeRequest(BaseModel):
    """Payload accepted by ``POST /api/analyze``."""

    code: str = Field(..., description="Python source code to analyze.")
    enabled_rules: list[str] = Field(
        default_factory=lambda: list(DEFAULT_ENABLED_RULES),
        description="Rule names (RuleID members) that may be applied.",
    )


class AppliedOptimization(BaseModel):
    """A safe, verified optimization that was applied to the source."""

    rule: str
    line: int
    description: str


class BlockedOptimization(BaseModel):
    """A candidate that was rejected by safety analysis or verification."""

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


def _resolve_enabled_rules(names: list[str]) -> set[RuleID]:
    """Map user-facing rule names onto :class:`RuleID` members.

    Both enum member names (``"LOOP_TO_COMP"``) and values
    (``"loop_to_comprehension"``) are accepted. Unknown or malformed names are
    ignored rather than failing the whole request.
    """
    resolved: set[RuleID] = set()
    for raw in names:
        name = raw.strip()
        if name in RuleID.__members__:
            resolved.add(RuleID[name])
            continue
        try:
            resolved.add(RuleID(name))
        except ValueError:
            continue
    return resolved


app = FastAPI(title="Kimiko Web Playground API", version=__version__)

# The playground runs on a different origin during development, so allow all.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, str]:
    """Lightweight readiness probe for the playground frontend."""
    return {"status": "ok", "version": __version__}


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze and transform source code, returning applied + blocked results."""
    enabled = _resolve_enabled_rules(request.enabled_rules)

    try:
        candidates = analyzer.CodeAnalyzer(request.code).find_candidates()
    except SyntaxError as exc:
        raise HTTPException(
            status_code=400, detail=f"Invalid Python syntax: {exc}"
        ) from exc

    # 1. Filter the detected candidates down to the enabled rules.
    selected = [candidate for candidate in candidates if candidate.rule_id in enabled]

    # 2. Safety analysis: unsafe candidates are reported, never applied.
    safety_analyzer = safety.SafetyAnalyzer()
    safe_candidates = []
    blocked: list[BlockedOptimization] = []
    for candidate in selected:
        hazards = safety_analyzer.check_candidate(candidate)
        if hazards:
            hazard = hazards[0]
            blocked.append(
                BlockedOptimization(
                    rule=candidate.rule_id.name,
                    line=candidate.lineno,
                    hazard=hazard.hazard_type,
                    description=hazard.description,
                )
            )
        else:
            safe_candidates.append(candidate)

    # 3. Transform + verify the safe candidates to produce the new source.
    result = transformer.CodeTransformer().transform_candidates(
        request.code, safe_candidates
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

    # 4. Safe candidates that failed equivalence verification are blocked too.
    for proposal in result.proposals:
        if proposal.is_safe and not proposal.verified:
            blocked.append(
                BlockedOptimization(
                    rule=proposal.rule_id.name,
                    line=proposal.lineno,
                    hazard="UNVERIFIED",
                    description=proposal.verification_notes
                    or "Equivalence could not be proven",
                )
            )

    applied.sort(key=lambda item: item.line)
    blocked.sort(key=lambda item: (item.line, item.rule))

    return AnalyzeResponse(
        transformed_code=result.transformed_source,
        diff=PreviewGenerator().generate_unified_diff(result),
        applied=applied,
        blocked=blocked,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
