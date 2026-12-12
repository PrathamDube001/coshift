"""Analysis summary screen built only from real analysis results."""

from __future__ import annotations

from dataclasses import dataclass

from coshift.ui.theme import Theme


@dataclass(frozen=True)
class AnalysisSummaryData:
    """Aggregate values taken directly from one analysis run."""

    project_name: str
    files_analyzed: int
    candidates: int
    safe_proposals: int
    rejected: int
    selected_files: int = 0
    parsing_failures: int = 0
    other_errors: int = 0
    policy_blocked: int = 0
    discovery_complete: bool = True
    incomplete_acknowledged: bool = False


def _row(label: str, value: int) -> str:
    """Render one count row without decorative borders."""
    return f"  {label} {value}"


def render_analysis_screen(data: AnalysisSummaryData, *, theme: Theme) -> str:
    """Render the compact analysis summary.

    Every number is copied from the caller's analysis result.  No performance,
    savings, or safety claim is added here.
    """
    lines = [
        theme.accent("ANALYSIS", bold=True),
        "",
        f"  {theme.ok('Analysis completed successfully.')}",
        "",
        f"  Project: {data.project_name}",
        _row("Selected files:", data.selected_files),
        _row("Files analyzed:", data.files_analyzed),
        _row("Candidates:", data.candidates),
        _row("Safe proposals:", data.safe_proposals),
        _row("Rejected:", data.rejected),
    ]

    if data.parsing_failures:
        lines.append(_row("Parsing failures:", data.parsing_failures))
    if data.other_errors:
        lines.append(_row("Other errors:", data.other_errors))
    if data.policy_blocked:
        lines.append(_row("Policy blocked:", data.policy_blocked))

    if not data.discovery_complete:
        lines.extend(
            [
                "",
                theme.warn(
                    "  Discovery was incomplete; some project paths could not "
                    "be inspected."
                ),
            ]
        )
        if data.incomplete_acknowledged:
            lines.append(theme.muted("  Incomplete discovery was acknowledged."))

    return "\n".join(lines)


@dataclass(frozen=True)
class ScanFileSummary:
    """Per-file outcome of one analytical scan.

    ``reviewable`` means the file produced at least one applicable, statically
    verified proposal.  A file with no eligible proposal is still a successful
    analysis; ``error`` is set only when analysis could not complete.
    """

    relative_path: str
    reviewable: bool = False
    rule_labels: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class ScanSummaryData:
    """Aggregate and per-file values taken from one analytical scan."""

    project_name: str
    files_discovered: int
    files_analyzed: int
    reviewable_files: int
    clean_files: int
    failed_files: int
    safe_proposals: int
    blocked_proposals: int
    policy_blocked: int = 0
    discovery_complete: bool = True
    skipped: tuple[tuple[str, str], ...] = ()
    errors: tuple[tuple[str, str], ...] = ()
    files: tuple[ScanFileSummary, ...] = ()


def render_scan_screen(data: ScanSummaryData, *, theme: Theme) -> str:
    """Render an analytical scan summary with explicit status meanings.

    Red marks a review opportunity (a safe proposal exists), green marks a
    successful analysis with no eligible proposal, and yellow marks incomplete
    or failed analysis.  Green is not a bug-free or fully-optimized claim.
    """
    lines = [
        theme.accent("SCAN", bold=True),
        "",
        f"  Project: {data.project_name}",
        f"  Files discovered: {data.files_discovered}",
        f"  Files analyzed: {data.files_analyzed}",
        f"  Reviewable files: {data.reviewable_files}",
        f"  No eligible proposals: {data.clean_files}",
        f"  Analysis incomplete or failed: {data.failed_files}",
        f"  Safe proposals: {data.safe_proposals}",
        f"  Blocked/unverified: {data.blocked_proposals}",
    ]
    if data.policy_blocked:
        lines.append(f"  Policy blocked: {data.policy_blocked}")

    if data.discovery_complete:
        lines.append("  Discovery status: complete")
    else:
        lines.append("  Discovery status: INCOMPLETE")
        lines.append(
            theme.warn(
                "  Some project paths could not be inspected. This scan does "
                "not represent the entire project."
            )
        )

    reviewable = [item for item in data.files if item.reviewable]
    clean = [
        item
        for item in data.files
        if item.error is None and not item.reviewable
    ]
    failed = [item for item in data.files if item.error is not None]

    if data.files_discovered == 0:
        lines.extend(["", "  No Python files were discovered."])
    else:
        if reviewable:
            lines.extend(
                [
                    "",
                    theme.error("  Reviewable proposals found (review opportunity):"),
                ]
            )
            for item in reviewable:
                rules = ", ".join(item.rule_labels)
                suffix = f" ({rules})" if rules else ""
                lines.append(theme.error(f"    {item.relative_path}{suffix}"))

        if clean:
            lines.extend(["", theme.ok("  No eligible proposals found:")])
            for item in clean:
                lines.append(theme.ok(f"    {item.relative_path}"))

        if failed:
            lines.extend(["", theme.warn("  Analysis incomplete or failed:")])
            for item in failed:
                lines.append(
                    theme.warn(f"    {item.relative_path}: {item.error}")
                )

    if data.skipped:
        lines.extend(["", theme.warn("  Unsafe paths skipped:")])
        for relative_path, reason in data.skipped:
            lines.append(theme.warn(f"    {relative_path}: {reason}"))

    if data.errors:
        lines.extend(["", theme.error("  Discovery errors:")])
        for relative_path, reason in data.errors:
            lines.append(theme.error(f"    {relative_path}: {reason}"))

    if reviewable:
        lines.extend(
            [
                "",
                theme.muted(
                    "  Red marks a review opportunity, not an analysis error."
                ),
            ]
        )
    if clean:
        lines.append(
            theme.muted(
                "  Green means no eligible proposal was found; it is not a "
                "bug-free or fully optimized claim."
            )
        )
    if failed or not data.discovery_complete or data.skipped or data.errors:
        lines.append(
            theme.muted(
                "  Yellow marks a warning or incomplete analysis."
            )
        )
    lines.extend(["", theme.muted("  No files were modified.")])
    return "\n".join(lines)
