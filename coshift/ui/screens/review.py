"""Candidate review, apply summary, and completion screens."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from coshift.ui.components.status import render_pass_fail
from coshift.ui.theme import Theme


@dataclass(frozen=True)
class ReviewCandidate:
    """Presentation data for one analyzed candidate."""

    file_path: str
    rule_label: str
    lineno: int
    ast_verified: bool
    safety_passed: bool
    applicable: bool = True
    policy_blocked: bool = False
    hazards: tuple[str, ...] = ()


def _status_label(candidate: ReviewCandidate, theme: Theme) -> str:
    """Return the leading review status word."""
    if candidate.policy_blocked:
        return theme.warn("SKIP", bold=True)
    if candidate.applicable:
        return theme.ok("PASS", bold=True)
    return theme.error("FAIL", bold=True)


def render_candidate(candidate: ReviewCandidate, *, theme: Theme) -> list[str]:
    """Render one candidate as a compact, two-line block."""
    head = (
        f"    {_status_label(candidate, theme)}  "
        f"{candidate.rule_label}  line {candidate.lineno}"
    )
    checks = "   ".join(
        [
            render_pass_fail("AST verification", candidate.ast_verified, theme),
            render_pass_fail("Safety checks", candidate.safety_passed, theme),
        ]
    )
    lines = [head, f"          {checks}"]

    if candidate.policy_blocked:
        lines.append(theme.warn("          Policy: disabled or quarantined"))
    for hazard in candidate.hazards:
        lines.append(theme.error(f"          {hazard}"))
    return lines


def render_review_screen(
    candidates: Sequence[ReviewCandidate],
    *,
    theme: Theme,
) -> str:
    """Render the review section grouped by file, one candidate per block."""
    lines = [theme.accent("REVIEW", bold=True), ""]
    if not candidates:
        lines.append(theme.muted("  No candidates."))
        return "\n".join(lines)

    current_file: str | None = None
    for candidate in candidates:
        if candidate.file_path != current_file:
            if current_file is not None:
                lines.append("")
            current_file = candidate.file_path
            lines.append(f"  {current_file}")
            lines.append("")
        lines.extend(render_candidate(candidate, theme=theme))
    return "\n".join(lines)


def render_apply_summary(
    *,
    files: int,
    transformations: int,
    theme: Theme,
) -> str:
    """Render the explicit apply heading and real change counts."""
    lines = [
        theme.warn("APPLY CHANGES", bold=True),
        "",
        f"  Files:            {files}",
        f"  Transformations:  {transformations}",
        "",
        theme.muted("  Review the exact changes below before approving."),
    ]
    return "\n".join(lines)


def render_completion(
    *,
    files_modified: int,
    files_skipped: int,
    theme: Theme,
) -> str:
    """Render the completion block after the writer reports success."""
    lines = [
        theme.ok("CoShift completed successfully.", bold=True),
        "",
        f"  Files modified: {files_modified}",
        f"  Files skipped:  {files_skipped}",
    ]
    return "\n".join(lines)
