"""Command-line interface for conservative Python analysis and optimization."""

from __future__ import annotations

import argparse
import ast
import json
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from coshift import __version__
from coshift.confirmation import (
    ConfirmationResult,
    ConfirmationStatus,
    evaluate_confirmation,
)
from coshift.discovery import (
    DiscoveryResult,
    discover_python_files,
    discover_python_path,
)
from coshift.discovery import is_unsafe_stat as shared_is_unsafe_stat
from coshift.discovery import is_within as shared_is_within
from coshift.listing import ListedFile, ProjectListing, build_listing, render_listing
from coshift.models import (
    AnalysisResult,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
)
from coshift.policy import RulePolicy
from coshift.preview import PreviewGenerator
from coshift.rules import iter_rule_specs
from coshift.selection import SelectionResult, select_files
from coshift.transformer import CodeTransformer
from coshift.ui import (
    DEFAULT_MAX_FILES,
    AnalysisSummaryData,
    ReviewCandidate,
    ScanFileSummary,
    ScanSummaryData,
    Theme,
    make_theme,
    render_analysis_screen,
    render_apply_summary,
    render_candidate,
    render_completion,
    render_diff,
    render_discovery_screen,
    render_header,
    render_review_screen,
    render_scan_screen,
    render_tree_screen,
)
from coshift.validation.engine import (
    EXIT_USAGE_ERROR,
    ValidationResult,
    run_validation,
)
from coshift.validation.models import ToolName
from coshift.validation.reporting import (
    format_selected_tools_line,
    format_validation_context_lines,
    format_validation_diagnostic_lines,
    format_validation_summary_lines,
    format_validation_target_line,
    validation_result_to_json,
)
from coshift.validation.tools import DEFAULT_TIMEOUT_SECONDS, parse_tools
from coshift.writer import (
    FileContent,
    create_new_text_file,
    ensure_directory,
    read_text_file,
    trusted_relative_path,
    write_atomic_text,
)

# Global flag for JSON mode - when True, interactive output goes to stderr
_JSON_MODE = False


def _set_json_mode(enabled: bool) -> None:
    """Enable or disable JSON mode globally."""
    global _JSON_MODE
    _JSON_MODE = enabled


def _ui_theme(args: argparse.Namespace) -> Theme:
    """Build the terminal theme from CLI flags and the current terminal."""
    return make_theme(force_color=bool(getattr(args, "color", False)))


def _platform_label() -> str:
    """Return a short host platform label for the header."""
    if os.name == "nt":
        return "Windows"
    if sys.platform == "darwin":
        return "macOS"
    if sys.platform.startswith("linux"):
        return "Linux"
    return sys.platform or "Unknown"


def _render_header(theme: Theme) -> str:
    """Render the product header using live registry maturity counts."""
    specs = list(iter_rule_specs())
    stable_count = sum(
        1 for spec in specs if spec.maturity is RuleMaturity.STABLE
    )
    quarantined_count = sum(
        1 for spec in specs if spec.maturity is RuleMaturity.QUARANTINED
    )
    return render_header(
        version=__version__,
        platform_name=_platform_label(),
        stable_count=stable_count,
        quarantined_count=quarantined_count,
        theme=theme,
    )


def collect_python_files(path: Path) -> list[Path]:
    """Collect safe .py files from a path (file or directory).

    This compatibility wrapper returns only files.  Callers that need to
    report exclusions, unsafe objects, or filesystem errors should use
    :func:`coshift.discovery.discover_python_path` directly.
    """
    return list(discover_python_path(path).files)


def _path_is_missing(path: Path) -> bool:
    """Return whether a path is absent without hiding other filesystem errors."""
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return False


def safe_print(*args: object, **kwargs: Any) -> None:
    """Print text handling encoding errors gracefully.

    In JSON mode, output goes to stderr to keep stdout clean for JSON.
    """
    text = " ".join(str(a) for a in args)
    try:
        if _JSON_MODE:
            print(text, file=sys.stderr, **kwargs)
        else:
            print(text, **kwargs)
    except UnicodeEncodeError:
        safe_text = text.encode(
            sys.stdout.encoding or "utf-8", errors="backslashreplace"
        ).decode(sys.stdout.encoding or "utf-8")
        if _JSON_MODE:
            print(safe_text, file=sys.stderr, **kwargs)
        else:
            print(safe_text, **kwargs)


def safe_print_stderr(*args: object, **kwargs: Any) -> None:
    """Print text to stderr handling encoding errors gracefully."""
    text = " ".join(str(a) for a in args)
    try:
        print(text, file=sys.stderr, **kwargs)
    except UnicodeEncodeError:
        safe_text = text.encode(
            sys.stderr.encoding or "utf-8", errors="backslashreplace"
        ).decode(sys.stderr.encoding or "utf-8")
        print(safe_text, file=sys.stderr, **kwargs)


def print_error(message: str) -> None:
    """Print an error message to stderr."""
    safe_print_stderr(message)


def _json_error_report(
    file_path: Path | str,
    reason: str,
    *,
    error_type: str = "processing_error",
) -> str:
    """Build one valid JSON error entry for machine-readable output."""
    return json.dumps(
        {
            "file_path": str(file_path),
            "error": reason,
            "error_type": error_type,
        },
        indent=2,
    )


@dataclass
class PerFileResult:
    """Per-file analysis result preserving selection order."""

    relative_path: str
    result: AnalysisResult | None = None
    error: str | None = None
    error_type: str | None = None


@dataclass
class AnalysisRunResult:
    """Aggregated result of analyzing a confirmed selection."""

    results: list[AnalysisResult]
    errors: list[tuple[Path, str]]
    parsing_failures: int
    other_errors: int
    total_proposals: int
    total_safe: int
    total_blocked: int
    total_policy_blocked: int
    _per_file: list[PerFileResult] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self._per_file is None:
            self._per_file = []

    @property
    def successfully_analyzed(self) -> int:
        return len(self.results)

    @property
    def selected_files(self) -> int:
        return self.successfully_analyzed + len(self.errors)

    @property
    def per_file(self) -> list[PerFileResult]:
        """Return per-file results in selection order (results + errors combined)."""
        return self._per_file


def _report_discovery(result: DiscoveryResult) -> None:
    """Report intentional exclusions, unsafe skips, and discovery errors."""
    for issue in result.excluded:
        print_error(f"Discovery: excluded directory {issue.path}: {issue.reason}")
    for issue in result.skipped:
        print_error(f"Warning: Unsafe path skipped: {issue.path}: {issue.reason}")
    for issue in result.errors:
        print_error(f"Error: Discovery failed for {issue.path}: {issue.reason}")


def _discovery_error_entries(result: DiscoveryResult) -> list[tuple[Path, str]]:
    """Return discovery errors in the summary's path/reason format."""
    return [
        (issue.path, f"Discovery error: {issue.reason}")
        for issue in result.errors
    ]


def _discovery_skip_entries(result: DiscoveryResult) -> list[tuple[Path, str]]:
    """Return skipped unsafe paths in the summary's path/reason format."""
    return [
        (issue.path, f"Unsafe path skipped: {issue.reason}")
        for issue in result.skipped
    ]


def _discovery_json_errors(result: DiscoveryResult) -> list[str]:
    """Return discovery errors as JSON error entries."""
    return [
        _json_error_report(
            issue.path,
            f"Discovery error: {issue.reason}",
            error_type="discovery_error",
        )
        for issue in result.errors
    ]


def _discovery_json_skips(result: DiscoveryResult) -> list[str]:
    """Return unsafe skipped paths as JSON error entries."""
    return [
        _json_error_report(
            issue.path,
            f"Unsafe path skipped: {issue.reason}",
            error_type="unsafe_path_skipped",
        )
        for issue in result.skipped
    ]


def _build_policy(args: argparse.Namespace) -> RulePolicy | None:
    """Build the deny-by-default policy from explicit CLI opt-ins.

    Returns None after reporting an error when an unknown or quarantined rule
    was requested.
    """
    requested = list(getattr(args, "enable_rule", []) or [])
    try:
        policy = RulePolicy.from_values(requested)
    except ValueError as exc:
        print_error(f"Error: {exc}")
        return None

    for value in requested:
        try:
            rule_id = RuleID(value)
        except (TypeError, ValueError):
            print_error(f"Error: Unknown rule identifier: {value}")
            return None
        decision = policy.evaluate_rule(rule_id)
        if not decision.allowed:
            print_error(f"Error: Cannot enable '{value}': {decision.reason}")
            return None
    return policy


def _display_name(file_path: Path, root: Path) -> str:
    """Return a concise display name for a file relative to the scan root."""
    try:
        return str(file_path.relative_to(root))
    except ValueError:
        return file_path.name


def print_file_header(display_name: str) -> None:
    """Print a clean header before processing a file."""
    safe_print(f"\n=== Scanning: {display_name} ===")


def _describe_error(exc: Exception) -> str:
    """Build a safe, human-readable description of a processing failure."""
    if isinstance(exc, SyntaxError):
        return f"Syntax error: {exc}"
    if isinstance(exc, UnicodeDecodeError):
        return f"UTF-8 decode error: {exc}"
    return f"{type(exc).__name__}: {exc}"


def _is_reparse_stat(stat_result: os.stat_result) -> bool:
    """Return whether an lstat result carries a Windows reparse attribute.

    This mirrors the logic in coshift.discovery for revalidation at analysis time.
    """
    attributes = getattr(stat_result, "st_file_attributes", None)
    if attributes is not None:
        return bool(int(attributes) & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    # If a Windows stat result cannot expose its attributes, fail closed.
    return os.name == "nt"


def _is_symlink_stat(stat_result: os.stat_result) -> bool:
    """Return whether an lstat result is a symbolic link."""
    return stat.S_ISLNK(stat_result.st_mode)


# Public re-exports of shared discovery helpers for test patching
def is_unsafe_stat(stat_result: os.stat_result) -> bool:
    """Return whether an object must never be followed or included.

    Delegates to coshift.discovery.is_unsafe_stat for consistency.
    """
    return shared_is_unsafe_stat(stat_result)


def is_within(root: Path, candidate: Path) -> bool:
    """Return whether a canonical candidate is the root or below it.

    Delegates to coshift.discovery.is_within for consistency.
    """
    return shared_is_within(root, candidate)


def _revalidate_and_read(
    listed_file: ListedFile, discovery_root: Path
) -> FileContent:
    """Revalidate a confirmed file at analysis time and read its content.

    Performs fail-closed checks:
    1. File still exists
    2. Not a symlink or reparse point (junction)
    3. Regular file
    4. Canonical containment within discovery root
    5. No ancestor in the chain has become an unsafe reparse point

    Raises:
        FileNotFoundError: If the file disappeared
        OSError: If any safety check fails or file cannot be read
    """
    path = listed_file.path
    root = discovery_root

    # 1. Must still exist and be stat-able
    try:
        stat_result = path.lstat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"File disappeared: {path}") from exc
    except OSError as exc:
        raise OSError(f"Cannot inspect {path}: {exc}") from exc

    # 2. Must not be symlink/reparse point
    if is_unsafe_stat(stat_result):
        raise OSError(f"File replaced with unsafe object (symlink/junction): {path}")

    # 3. Must be regular file
    if not stat.S_ISREG(stat_result.st_mode):
        raise OSError(f"File changed type (not a regular file): {path}")

    # 4. Canonical containment (recompute)
    try:
        canonical_path = path.resolve(strict=True)
        canonical_root = root.resolve(strict=True)
    except OSError as exc:
        raise OSError(f"Cannot resolve paths for containment check: {exc}") from exc
    if not is_within(canonical_root, canonical_path):
        raise OSError(f"File resolves outside project root: {path}")

    # 5. Ancestor chain: no reparse points introduced
    # Walk up from path.parent to canonical_root (exclusive)
    current = path.parent
    while current != canonical_root and current != current.parent:
        try:
            ancestor_stat = current.lstat()
            if is_unsafe_stat(ancestor_stat):
                raise OSError(f"Ancestor became unsafe (symlink/junction): {current}")
        except OSError:
            raise
        current = current.parent

    # 6. Read once after all validations pass
    return read_text_file(path)


def _analyze_listed_files(
    listed_files: tuple[ListedFile, ...],
    policy: RulePolicy,
    discovery_root: Path,
) -> AnalysisRunResult:
    """Analyze an explicit, ordered collection of listed files.

    This is the shared read-only analysis path used by the confirmed
    interactive selection, re-check, analytical scan, and apply preparation.
    Every file is revalidated and read once before analysis.  The function
    never writes files, invokes apply paths, or executes analyzed source.
    """
    transformer = CodeTransformer(policy=policy)

    results: list[AnalysisResult] = []
    errors: list[tuple[Path, str]] = []
    per_file: list[PerFileResult] = []
    parsing_failures = 0
    other_errors = 0

    for listed_file in listed_files:
        try:
            content = _revalidate_and_read(listed_file, discovery_root)
            result = transformer.transform_source(
                content.text, listed_file.relative_path
            )
        except Exception as exc:
            reason = _describe_error(exc)
            errors.append((listed_file.path, reason))
            if isinstance(exc, SyntaxError):
                parsing_failures += 1
                error_type = "parsing"
            elif isinstance(exc, UnicodeDecodeError):
                other_errors += 1
                error_type = "read"
            else:
                other_errors += 1
                error_type = "analysis_error"
            per_file.append(
                PerFileResult(
                    relative_path=listed_file.relative_path,
                    error=reason,
                    error_type=error_type,
                )
            )
            continue

        results.append(result)
        per_file.append(
            PerFileResult(
                relative_path=listed_file.relative_path,
                result=result,
            )
        )

    # Aggregate metrics
    total_proposals = sum(len(r.proposals) for r in results)
    total_safe = sum(len(r.safe_proposals) for r in results)
    total_blocked = sum(len(r.blocked_proposals) for r in results)
    total_policy_blocked = sum(
        1 for r in results for p in r.proposals if p.policy_reason
    )

    run_result = AnalysisRunResult(
        results=results,
        errors=errors,
        parsing_failures=parsing_failures,
        other_errors=other_errors,
        total_proposals=total_proposals,
        total_safe=total_safe,
        total_blocked=total_blocked,
        total_policy_blocked=total_policy_blocked,
    )
    # Attach per_file for ordered access
    run_result._per_file = per_file
    return run_result


def _analyze_confirmed_selection(
    confirmation: ConfirmationResult,
    policy: RulePolicy,
    discovery_root: Path,
) -> AnalysisRunResult:
    """Analyze only the files in the confirmed selection.

    This function:
    - Validates the confirmation can proceed
    - Revalidates each file before reading
    - Runs static analysis via CodeTransformer
    - Aggregates metrics
    - Never writes files or invokes apply paths
    """
    if not confirmation.can_proceed:
        raise RuntimeError(
            f"Cannot analyze: confirmation status is {confirmation.status.value}"
        )
    return _analyze_listed_files(
        confirmation.approved_files(), policy, discovery_root
    )


def _print_analysis_summary(
    run_result: AnalysisRunResult,
    project_name: str,
    discovery_complete: bool,
    incomplete_acknowledged: bool,
    *,
    theme: Theme,
) -> None:
    """Print the aggregate analysis summary from the real run result."""
    data = AnalysisSummaryData(
        project_name=project_name,
        files_analyzed=run_result.successfully_analyzed,
        candidates=run_result.total_proposals,
        safe_proposals=run_result.total_safe,
        rejected=run_result.total_blocked,
        selected_files=run_result.selected_files,
        parsing_failures=run_result.parsing_failures,
        other_errors=run_result.other_errors,
        policy_blocked=run_result.total_policy_blocked,
        discovery_complete=discovery_complete,
        incomplete_acknowledged=incomplete_acknowledged,
    )
    safe_print("")
    safe_print(render_analysis_screen(data, theme=theme))


def _review_candidate_for(
    file_path: str, proposal: OptimizationProposal
) -> ReviewCandidate:
    """Build presentation data for one proposal."""
    return ReviewCandidate(
        file_path=file_path,
        rule_label=str(getattr(proposal.rule_id, "value", proposal.rule_id)),
        lineno=proposal.lineno,
        ast_verified=bool(proposal.verified),
        safety_passed=bool(proposal.is_safe and not proposal.hazards),
        applicable=proposal.is_applicable,
        policy_blocked=(
            proposal.policy_status is not PolicyStatus.ALLOWED
            or bool(proposal.policy_reason)
        ),
        hazards=tuple(
            f"{hazard.hazard_type}: {hazard.description} "
            f"(line {hazard.lineno})"
            for hazard in proposal.hazards
        ),
    )


def _review_candidates(
    run_result: AnalysisRunResult,
    *,
    show_blocked: bool,
) -> list[ReviewCandidate]:
    """Build presentation data for every candidate in the run result."""
    candidates: list[ReviewCandidate] = []
    for result in run_result.results:
        for proposal in result.proposals:
            if not show_blocked and not proposal.is_applicable:
                continue
            candidates.append(_review_candidate_for(result.file_path, proposal))
    return candidates


def _print_per_file_reports(
    run_result: AnalysisRunResult,
    *,
    theme: Theme,
    show_blocked: bool = True,
) -> None:
    """Print the compact candidate review; diffs stay behind the Diff action."""
    safe_print("")
    safe_print(
        render_review_screen(
            _review_candidates(run_result, show_blocked=show_blocked),
            theme=theme,
        )
    )
    for per_file in run_result.per_file:
        if per_file.result is None:
            safe_print(
                theme.error(
                    f"  {per_file.relative_path}: Analysis failed: "
                    f"{per_file.error}"
                )
            )


def _build_json_analysis_report(
    run_result: AnalysisRunResult,
    project_name: str,
    discovery_complete: bool,
    incomplete_acknowledged: bool,
    selected_relative_paths: tuple[str, ...],
) -> str:
    """Build a JSON report for the analysis run.

    The 'files' array contains JSON objects (dicts) with keys:
    - file_path: str
    - has_changes: bool (successful files)
    - summary: dict (successful files)
    - proposals: list (successful files)
    - unified_diff: str (successful files)
    - error: str (failed files)
    - error_type: str (failed files)
    """
    preview = PreviewGenerator()

    file_reports = []
    for pf in run_result.per_file:
        if pf.result is not None:
            json_str = preview.format_json_report(pf.result)
            file_reports.append(json.loads(json_str))
        else:
            file_reports.append(
                {
                    "file_path": pf.relative_path,
                    "error": pf.error,
                    "error_type": pf.error_type or "analysis_error",
                }
            )

    summary = {
        "project": project_name,
        "discovery_complete": discovery_complete,
        "incomplete_acknowledged": incomplete_acknowledged,
        "selected_files": list(selected_relative_paths),
        "selected_count": run_result.selected_files,
        "successfully_analyzed": run_result.successfully_analyzed,
        "parsing_failures": run_result.parsing_failures,
        "other_analysis_errors": run_result.other_errors,
        "total_proposed_transformations": run_result.total_proposals,
        "safe_and_verified": run_result.total_safe,
        "blocked_unverified": run_result.total_blocked,
        "policy_blocked": run_result.total_policy_blocked,
        "read_only": True,
        "files": file_reports,
    }

    return json.dumps(summary, indent=2)


def _build_interactive_json_response(
    *,
    status: str,
    analysis_started: bool,
    analysis_completed: bool,
    project_name: str = "",
    discovery_complete: bool = True,
    incomplete_acknowledged: bool = False,
    selected_files: list[str] | None = None,
    files: list[dict[str, Any]] | None = None,
    error_message: str | None = None,
) -> str:
    """Build a JSON response for interactive mode terminal outcomes."""
    response = {
        "status": status,
        "analysis_started": analysis_started,
        "analysis_completed": analysis_completed,
    }
    if project_name:
        response["project"] = project_name
    if discovery_complete is not None:
        response["discovery_complete"] = discovery_complete
    if incomplete_acknowledged:
        response["incomplete_acknowledged"] = incomplete_acknowledged
    if selected_files is not None:
        response["selected_files"] = selected_files
    if files is not None:
        response["files"] = files
    if error_message is not None:
        response["error"] = error_message
    return json.dumps(response, indent=2)


def _output_json_response(json_str: str, exit_code: int = 0) -> int:
    """Output a JSON response to stdout and return exit code.

    In JSON mode, stdout is reserved for the JSON document only.
    """
    print(json_str)
    return exit_code


def _proposal_block_reason(proposal: OptimizationProposal) -> str:
    """Return the clearest available reason a proposal was not applied."""
    if proposal.policy_reason:
        return proposal.policy_reason
    if proposal.hazards:
        return f"{len(proposal.hazards)} safety hazard(s)"
    return proposal.verification_notes or "not verified"


def print_blocked_proposals(proposals: list[OptimizationProposal]) -> None:
    """Print concise reasons for proposals that were not applied."""
    if not proposals:
        return
    safe_print(
        f"  Skipped {len(proposals)} unsafe/unverified candidate(s) "
        "(including policy-blocked)"
    )
    for proposal in proposals:
        rule_name = getattr(proposal.rule_id, "value", str(proposal.rule_id))
        safe_print(f"    - {rule_name}: {_proposal_block_reason(proposal)}")


def print_run_summary(
    *,
    files_scanned: int,
    optimizations_label: str,
    total_optimizations: int,
    total_blocked: int,
    errors: list[tuple[Path, str]],
    total_policy_blocked: int = 0,
) -> None:
    """Print the aggregated report for a directory run."""
    safe_print("\n" + "=" * 60)
    safe_print("Directory Scan Summary")
    safe_print("=" * 60)
    safe_print(f"Files scanned: {files_scanned}")
    safe_print(f"Total {optimizations_label}: {total_optimizations}")
    safe_print(f"Total blocked / unverified: {total_blocked}")
    if total_policy_blocked:
        safe_print(f"Total policy-blocked: {total_policy_blocked}")
    safe_print("Bug Report:")
    if errors:
        for file_path, reason in errors:
            safe_print(f"  - {file_path}: {reason}")
    else:
        safe_print("  No errors - all files processed successfully.")
    safe_print("=" * 60)


def _check_json_payload(
    is_directory: bool, reports: list[str], error: str | None = None
) -> str:
    """Return one parseable JSON document for check output."""
    if error is not None and not reports:
        if is_directory:
            return "[" + _json_error_report("<scan>", error) + "]"
        return _json_error_report("<scan>", error)
    if is_directory:
        return "[" + ",\n".join(reports) + "]"
    if reports:
        return reports[0]
    return _json_error_report("<scan>", "No report produced")


_MAX_SELECTION_ATTEMPTS = 3
_MAX_CONFIRMATION_ATTEMPTS = 3


def _read_user_input() -> str:
    """Read one line from the terminal.

    Kept as a module-level seam so interactive tests can supply responses
    without replacing ``sys.stdin`` or the built-in ``input`` function.
    """
    return input()


def _read_response(prompt: str) -> str | None:
    """Display a prompt and return one response, failing closed on input errors."""
    safe_print(prompt, end="", flush=True)
    try:
        return _read_user_input()
    except EOFError:
        safe_print("\nInput closed before a response was provided.")
        return None
    except KeyboardInterrupt:
        safe_print("\nCancelled.")
        return None
    except (OSError, RuntimeError, ValueError) as exc:
        print_error(f"Error: Terminal input is unavailable: {_describe_error(exc)}")
        return None


def _current_project_listing() -> ProjectListing | None:
    """Discover the current directory and build its read-only listing.

    The current working directory is the project boundary.  No parent-directory
    search is performed.  Discovery is invoked exactly once per command.
    """
    try:
        root = Path.cwd()
    except OSError as exc:
        print_error(f"Error: Cannot determine the current project: {_describe_error(exc)}")
        return None

    try:
        discovery = discover_python_files(root)
        return build_listing(discovery)
    except Exception as exc:  # noqa: BLE001 - interactive startup must fail closed
        print_error(f"Error: Project discovery failed: {_describe_error(exc)}")
        return None


def _print_incomplete_warning(listing: ProjectListing) -> None:
    """Display a prominent, relative-path-only incomplete discovery warning."""
    safe_print("\nWARNING: Discovery was incomplete.")
    safe_print(
        f"{len(listing.skipped)} unsafe path(s) skipped; "
        f"{len(listing.errors)} discovery error(s)."
    )
    safe_print("Some project paths could not be inspected.")
    safe_print("The discovered file list may not represent the entire project.")


def _print_selected_files(
    listing: ProjectListing,
    selection: SelectionResult,
    theme: Theme,
) -> None:
    """Re-render the project tree with the resolved selection checked."""
    safe_print("")
    safe_print(render_discovery_screen(listing, selection=selection, theme=theme))


def _prompt_selection(listing: ProjectListing) -> SelectionResult | None:
    """Prompt for a valid, non-empty selection with a bounded retry count."""
    safe_print("\nSelect files or folders to include in this project review.")
    safe_print(
        "Examples: 1, 3, src, folder:src/services, file:src/app.py, "
        "all, 1,3,5, src,tests"
    )

    for attempt in range(_MAX_SELECTION_ATTEMPTS):
        response = _read_response("Selection: ")
        if response is None:
            return None

        selection = select_files(listing, response)
        if selection.ok and not selection.is_empty:
            return selection

        if selection.ok and selection.is_empty:
            safe_print("\nSelection is empty. Enter at least one file or folder.")
        else:
            safe_print("\nSelection is invalid. Correct the following and try again:")
            for issue in selection.issues:
                safe_print(f"  - {issue.message}")

        if attempt + 1 < _MAX_SELECTION_ATTEMPTS:
            safe_print("Please try again.")

    print_error("Error: No valid selection was provided; no selection was confirmed.")
    return None


def _prompt_incomplete_acknowledgment() -> bool:
    """Require a separate explicit acknowledgment for incomplete discovery."""
    safe_print("\nAcknowledgment required for incomplete discovery.")
    safe_print(
        "Type 'y' or 'yes' only if you understand that some project paths "
        "could not be inspected and the discovered listing may not represent "
        "the entire project."
    )
    response = _read_response("Acknowledge incomplete discovery? [y/N]: ")
    if response is None:
        return False
    if response.strip().casefold() in {"y", "yes"}:
        safe_print("Incomplete discovery acknowledged.")
        return True

    safe_print(
        "\nIncomplete discovery was not acknowledged; no selection was confirmed."
    )
    return False


def _print_confirmation_review(
    listing: ProjectListing,
    selection: SelectionResult,
    incomplete_discovery_acknowledged: bool,
) -> None:
    """Display the confirmation context before asking for approval."""
    safe_print("")
    safe_print("Confirmation review")
    safe_print(f"Project: {listing.project_name}")
    safe_print(f"Selected files: {len(selection.files)}")
    if listing.complete:
        safe_print("Discovery: Complete")
    else:
        safe_print("Discovery: INCOMPLETE")
        safe_print(
            "Incomplete discovery acknowledged: "
            f"{'yes' if incomplete_discovery_acknowledged else 'no'}"
        )


def _print_confirmed_selection(result: ConfirmationResult) -> None:
    """Display the final confirmed snapshot without exposing absolute paths."""
    safe_print("")
    safe_print("Selection confirmed.")
    safe_print(f"Project: {result.project_name}")
    safe_print(f"Selected files: {result.selected_count}")
    safe_print(
        "Discovery: "
        + ("Complete" if result.discovery_complete else "INCOMPLETE (acknowledged)")
    )
    if not result.discovery_complete:
        safe_print(
            "WARNING: Some project paths could not be inspected. The selected "
            "files may not represent the entire project."
        )
    safe_print("\nSelected paths:")
    for relative_path in result.selected_relative_paths:
        safe_print(f"  {relative_path}")
    safe_print("\nCoShift has recorded your selection.")
    safe_print("This approval applies to this run only.")
    safe_print("Starting static analysis...")


def _request_final_confirmation(
    listing: ProjectListing,
    selection: SelectionResult,
    incomplete_discovery_acknowledged: bool,
) -> tuple[int, ConfirmationResult | None]:
    """Ask for and evaluate explicit confirmation with bounded retries.

    Returns:
        (exit_code, confirmation_result)
        - exit_code: 0 on confirmation or decline, 1 on error/retry exhaustion
        - confirmation_result: The ConfirmationResult if confirmed, None otherwise
    """
    _print_confirmation_review(
        listing,
        selection,
        incomplete_discovery_acknowledged,
    )

    for attempt in range(_MAX_CONFIRMATION_ATTEMPTS):
        response = _read_response("Proceed with this selection? [y/N]: ")
        if response is None:
            return 1, None

        result = evaluate_confirmation(
            listing,
            selection,
            response,
            incomplete_discovery_acknowledged=incomplete_discovery_acknowledged,
        )

        if result.status is ConfirmationStatus.CONFIRMED:
            _print_confirmed_selection(result)
            return 0, result
        if result.status is ConfirmationStatus.DECLINED:
            safe_print("\nSelection not confirmed. No files were analyzed or changed.")
            return 0, None
        if result.status in (
            ConfirmationStatus.AWAITING_CONFIRMATION,
            ConfirmationStatus.INVALID_RESPONSE,
        ):
            safe_print(f"\n{result.explanation}")
            if attempt + 1 < _MAX_CONFIRMATION_ATTEMPTS:
                safe_print(
                    "Please answer 'y' or 'yes' to confirm, or 'n' or 'no' to decline."
                )
            continue

        print_error(f"Error: {result.explanation}")
        return 1, None

    print_error(
        "Error: No valid confirmation response was received; "
        "selection was not confirmed."
    )
    return 1, None


def cmd_interactive(args: argparse.Namespace) -> int:
    """Bare ``coshift`` command: discover, select, confirm, and analyze a file set."""
    json_mode = bool(args.json)
    if json_mode:
        _set_json_mode(True)
    theme = _ui_theme(args)

    # Track state for KeyboardInterrupt handling in JSON mode
    listing: ProjectListing | None = None
    confirmation: ConfirmationResult | None = None

    try:
        listing = _current_project_listing()
        if listing is None:
            if json_mode:
                return _output_json_response(
                    _build_interactive_json_response(
                        status="error",
                        analysis_started=False,
                        analysis_completed=False,
                        error_message="Project discovery failed",
                    ),
                    exit_code=1,
                )
            return 1

        if not json_mode:
            safe_print(_render_header(theme))
            safe_print("")
        safe_print(render_discovery_screen(listing, theme=theme))
        if not listing.complete:
            _print_incomplete_warning(listing)

        if listing.total_files == 0:
            if listing.complete:
                if json_mode:
                    return _output_json_response(
                        _build_interactive_json_response(
                            status="success",
                            analysis_started=False,
                            analysis_completed=False,
                            project_name=listing.project_name,
                            discovery_complete=True,
                            selected_files=[],
                            files=[],
                        ),
                        exit_code=0,
                    )
                safe_print("\nNo Python files were found in the current project.")
                safe_print("Nothing to select; no analysis was started.")
                return 0
            if json_mode:
                return _output_json_response(
                    _build_interactive_json_response(
                        status="error",
                        analysis_started=False,
                        analysis_completed=False,
                        project_name=listing.project_name,
                        discovery_complete=False,
                        error_message="Discovery incomplete and no Python files discovered",
                    ),
                    exit_code=1,
                )
            print_error(
                "Error: Discovery was incomplete and no Python files were discovered; "
                "no selection can be made."
            )
            return 1

        selection = _prompt_selection(listing)
        if selection is None:
            if json_mode:
                return _output_json_response(
                    _build_interactive_json_response(
                        status="error",
                        analysis_started=False,
                        analysis_completed=False,
                        project_name=listing.project_name,
                        discovery_complete=listing.complete,
                        error_message=(
                            "No valid selection was provided; "
                            "no selection was confirmed."
                        ),
                    ),
                    exit_code=1,
                )
            return 1

        _print_selected_files(listing, selection, theme)

        incomplete_discovery_acknowledged = False
        if not listing.complete:
            if not _prompt_incomplete_acknowledgment():
                if json_mode:
                    return _output_json_response(
                        _build_interactive_json_response(
                            status="error",
                            analysis_started=False,
                            analysis_completed=False,
                            project_name=listing.project_name,
                            discovery_complete=False,
                            incomplete_acknowledged=False,
                            error_message="Incomplete discovery was not acknowledged",
                        ),
                        exit_code=1,
                    )
                return 1
            incomplete_discovery_acknowledged = True

        exit_code, confirmation = _request_final_confirmation(
            listing,
            selection,
            incomplete_discovery_acknowledged,
        )

        # If confirmation was declined or failed, return the exit code
        if confirmation is None:
            if json_mode:
                if exit_code == 0:
                    # Declined confirmation
                    return _output_json_response(
                        _build_interactive_json_response(
                            status="declined",
                            analysis_started=False,
                            analysis_completed=False,
                            project_name=listing.project_name,
                            discovery_complete=listing.complete,
                            incomplete_acknowledged=incomplete_discovery_acknowledged,
                            selected_files=list(selection.relative_paths),
                            files=[],
                        ),
                        exit_code=0,
                    )
                # Error during confirmation
                return _output_json_response(
                    _build_interactive_json_response(
                        status="error",
                        analysis_started=False,
                        analysis_completed=False,
                        project_name=listing.project_name,
                        discovery_complete=listing.complete,
                        incomplete_acknowledged=incomplete_discovery_acknowledged,
                        error_message="Confirmation failed",
                    ),
                    exit_code=1,
                )
            return exit_code

        # Build policy from CLI args (supports --enable-rule)
        policy = _build_policy(args)
        if policy is None:
            if json_mode:
                return _output_json_response(
                    _build_interactive_json_response(
                        status="error",
                        analysis_started=False,
                        analysis_completed=False,
                        project_name=confirmation.project_name,
                        discovery_complete=confirmation.discovery_complete,
                        incomplete_acknowledged=confirmation.incomplete_discovery_acknowledged,
                        error_message="Invalid policy configuration",
                    ),
                    exit_code=1,
                )
            return 1

        # Run static analysis on confirmed selection
        try:
            run_result = _analyze_confirmed_selection(
                confirmation, policy, listing.root
            )
        except Exception as exc:
            if json_mode:
                return _output_json_response(
                    _build_interactive_json_response(
                        status="error",
                        analysis_started=True,
                        analysis_completed=False,
                        project_name=confirmation.project_name,
                        discovery_complete=confirmation.discovery_complete,
                        incomplete_acknowledged=confirmation.incomplete_discovery_acknowledged,
                        error_message=f"Analysis failed: {_describe_error(exc)}",
                    ),
                    exit_code=1,
                )
            print_error(f"Error: Analysis failed: {_describe_error(exc)}")
            return 1

        # Output results
        if json_mode:
            json_report = _build_json_analysis_report(
                run_result,
                confirmation.project_name,
                confirmation.discovery_complete,
                confirmation.incomplete_discovery_acknowledged,
                confirmation.selected_relative_paths,
            )
            # Parse and wrap with status fields
            import json as _json
            data = _json.loads(json_report)
            data["status"] = "success"
            data["analysis_started"] = True
            data["analysis_completed"] = True
            json_output = _json.dumps(data, indent=2)
            return _output_json_response(json_output, exit_code=1 if run_result.errors else 0)
        else:
            # Interactive post-analysis menu loop
            while True:
                _print_analysis_summary(
                    run_result,
                    confirmation.project_name,
                    confirmation.discovery_complete,
                    confirmation.incomplete_discovery_acknowledged,
                    theme=theme,
                )
                _print_per_file_reports(
                    run_result,
                    theme=theme,
                    show_blocked=not args.no_blocked,
                )
                safe_print("\nNo files were modified.")

                choice = _prompt_post_analysis_action(theme)
                if choice is None:
                    # EOF or interrupt - treat as quit
                    safe_print("\nExiting.")
                    break

                if choice == 'q':
                    safe_print("Exiting without modifications.")
                    break
                elif choice == 'd':
                    safe_print("")
                    safe_print(theme.accent("DIFF", bold=True))
                    diff_exit_code, diff_errors = _run_diff_on_confirmed_selection(
                        confirmation.approved_files(),
                        policy,
                        listing.root,
                        show_color=args.color,
                    )
                    # Diff errors don't change the main exit code; they're just warnings
                    safe_print("\nPress Enter to continue...")
                    _read_response("")
                elif choice == 'a':
                    safe_print("")

                    # Check if discovery was complete - Apply requires complete discovery
                    if not confirmation.discovery_complete:
                        safe_print(
                            "Apply is not available because discovery was incomplete. "
                            "Some paths could not be inspected. "
                            "Apply requires complete discovery; you must resolve the "
                            "discovery problem or select a narrower path that can be "
                            "safely discovered."
                        )
                        safe_print("\nPress Enter to continue...")
                        _read_response("")
                        continue

                    # Stage 1: Prepare - re-read files, re-analyze, show exact proposals
                    safe_print("Preparing apply review...")
                    apply_prep = _prepare_apply_review(
                        confirmation.approved_files(),
                        policy,
                        listing.root,
                        show_color=args.color,
                    )

                    if not apply_prep.has_changes:
                        safe_print("No safe optimizations to apply.")
                        safe_print("\nPress Enter to continue...")
                        _read_response("")
                        continue

                    # Stage 2: Display exact proposals and get explicit approval
                    safe_print("")
                    safe_print(
                        render_apply_summary(
                            files=len(apply_prep.items),
                            transformations=sum(
                                len(item.proposals) for item in apply_prep.items
                            ),
                            theme=theme,
                        )
                    )
                    _display_apply_review(apply_prep)
                    if not _confirm_apply_review():
                        continue

                    # Stage 3: Execute with source verification
                    apply_exit_code, apply_errors = _execute_apply_review(
                        apply_prep,
                        policy,
                        listing.root,
                        create_backup=False,
                        dry_run=False,
                    )
                    if apply_exit_code != 0:
                        safe_print("Apply completed with errors.")
                    else:
                        safe_print("")
                        safe_print(
                            render_completion(
                                files_modified=len(apply_prep.applied_paths),
                                files_skipped=(
                                    len(apply_prep.unchanged_paths)
                                    + len(apply_prep.errors)
                                    + (
                                        len(apply_prep.items)
                                        - len(apply_prep.applied_paths)
                                    )
                                ),
                                theme=theme,
                            )
                        )
                    safe_print("\nPress Enter to continue...")
                    _read_response("")

                    # After apply, re-check to show updated state
                    safe_print("Re-checking files after apply...")
                    run_result = _run_recheck_on_confirmed_selection(
                        confirmation.approved_files(),
                        policy,
                        listing.root,
                    )
                elif choice == 'r':
                    safe_print("")
                    safe_print(theme.accent("RE-CHECK", bold=True))
                    run_result = _run_recheck_on_confirmed_selection(
                        confirmation.approved_files(),
                        policy,
                        listing.root,
                    )
                else:
                    safe_print(f"Invalid choice: {choice}. Please enter D, A, R, or Q.")
                    continue

        # Non-zero exit if any analysis errors occurred
        return 1 if run_result.errors else 0
    except KeyboardInterrupt:
        if json_mode:
            if confirmation is not None:
                project_name = confirmation.project_name
                discovery_complete = confirmation.discovery_complete
                incomplete_acknowledged = confirmation.incomplete_discovery_acknowledged
            elif listing is not None:
                project_name = listing.project_name
                discovery_complete = listing.complete
                incomplete_acknowledged = False
            else:
                project_name = ""
                discovery_complete = True
                incomplete_acknowledged = False
            return _output_json_response(
                _build_interactive_json_response(
                    status="error",
                    analysis_started=True,
                    analysis_completed=False,
                    project_name=project_name,
                    discovery_complete=discovery_complete,
                    incomplete_acknowledged=incomplete_acknowledged,
                    error_message="Analysis cancelled by user",
                ),
                exit_code=130,
            )
        # In non-JSON mode, print to stderr and return 130
        print_error("\nCancelled.")
        return 130
    finally:
        if json_mode:
            _set_json_mode(False)


def cmd_tree(args: argparse.Namespace) -> int:
    """Display the current project's Python structure without analyzing it."""
    theme = _ui_theme(args)
    listing = _current_project_listing()
    if listing is None:
        return 1

    max_files = int(getattr(args, "max_files", DEFAULT_MAX_FILES))
    if max_files < 0:
        print_error("Error: --max-files must be zero or greater.")
        return 1

    safe_print(render_tree_screen(listing, theme=theme, max_files=max_files))

    if not listing.complete:
        print_error(
            "Error: Discovery was incomplete; the tree may not represent "
            "the entire project."
        )
        return 1
    return 0


def _scan_list(args: argparse.Namespace) -> int:
    """Discovery-only compatibility output for ``coshift scan --list``."""
    theme = _ui_theme(args)
    listing = _current_project_listing()
    if listing is None:
        return 1

    safe_print(_render_header(theme))
    safe_print("")
    safe_print(render_listing(listing), end="")

    if not listing.complete:
        print_error(
            "Error: Discovery was incomplete; the listing may not represent "
            "the entire project."
        )
        return 1

    if listing.total_files == 0:
        safe_print("\nNo Python files were found in the current project.")
    return 0


def _scan_file_summaries(
    run_result: AnalysisRunResult,
) -> tuple[ScanFileSummary, ...]:
    """Classify each file from one analytical scan."""
    summaries: list[ScanFileSummary] = []
    for per_file in run_result.per_file:
        if per_file.result is None:
            summaries.append(
                ScanFileSummary(
                    relative_path=per_file.relative_path,
                    error=per_file.error or "Analysis failed",
                )
            )
            continue
        rule_labels = tuple(
            f"{getattr(proposal.rule_id, 'value', proposal.rule_id)} "
            f"line {proposal.lineno}"
            for proposal in per_file.result.safe_proposals
        )
        summaries.append(
            ScanFileSummary(
                relative_path=per_file.relative_path,
                reviewable=bool(rule_labels),
                rule_labels=rule_labels,
            )
        )
    return tuple(summaries)


def cmd_scan(args: argparse.Namespace) -> int:
    """Analytical scan: analyze the current project and classify each file."""
    if getattr(args, "list_only", False):
        return _scan_list(args)

    theme = _ui_theme(args)
    listing = _current_project_listing()
    if listing is None:
        return 1

    policy = _build_policy(args)
    if policy is None:
        return 1

    run_result = _analyze_listed_files(listing.files, policy, listing.root)
    summaries = _scan_file_summaries(run_result)
    reviewable_files = sum(1 for item in summaries if item.reviewable)
    failed_files = sum(1 for item in summaries if item.error is not None)
    clean_files = len(summaries) - reviewable_files - failed_files

    data = ScanSummaryData(
        project_name=listing.project_name,
        files_discovered=listing.total_files,
        files_analyzed=run_result.successfully_analyzed,
        reviewable_files=reviewable_files,
        clean_files=clean_files,
        failed_files=failed_files,
        safe_proposals=run_result.total_safe,
        blocked_proposals=run_result.total_blocked,
        policy_blocked=run_result.total_policy_blocked,
        discovery_complete=listing.complete,
        skipped=tuple(
            (issue.relative_path, issue.reason) for issue in listing.skipped
        ),
        errors=tuple(
            (issue.relative_path, issue.reason) for issue in listing.errors
        ),
        files=summaries,
    )
    safe_print(render_scan_screen(data, theme=theme))

    if not listing.complete:
        print_error(
            "Error: Discovery was incomplete; the scan may not represent "
            "the entire project."
        )
    return 1 if (not listing.complete or run_result.errors) else 0


def cmd_review(args: argparse.Namespace) -> int:
    """Review one Python file read-only and display its exact proposals."""
    path = Path(args.path)
    if _path_is_missing(path):
        print_error(f"Error: Path not found: {path}")
        return 1
    if path.is_dir():
        print_error(
            "Error: review requires a single Python file; "
            "use `coshift scan` for a directory."
        )
        return 1

    discovery = discover_python_path(path)
    _report_discovery(discovery)
    if discovery.errors or discovery.skipped:
        print_error(
            "Error: Refusing to review because discovery did not complete safely."
        )
        return 1
    if len(discovery.files) != 1:
        print_error("Error: No Python file found at the requested path.")
        return 1

    listing = build_listing(discovery)
    if listing.errors or listing.skipped:
        for issue in (*listing.errors, *listing.skipped):
            print_error(
                f"Error: Cannot safely list {issue.relative_path}: {issue.reason}"
            )
        return 1
    if len(listing.files) != 1:
        print_error("Error: Review requires exactly one safely listed Python file.")
        return 1
    listed_file = listing.files[0]

    policy = _build_policy(args)
    if policy is None:
        return 1

    # Always re-read and re-analyze.  A previous scan or review is not reused.
    run_result = _analyze_listed_files((listed_file,), policy, discovery.root)
    if run_result.errors:
        _, reason = run_result.errors[0]
        print_error(f"Error: Analysis failed: {reason}")
        return 1
    if len(run_result.results) != 1:
        print_error("Error: Analysis did not produce a result for the file.")
        return 1
    result = run_result.results[0]

    theme = _ui_theme(args)
    reviewable = result.safe_proposals
    blocked = result.blocked_proposals
    safe_print(theme.accent("REVIEW", bold=True))
    safe_print("")
    safe_print(f"  File: {listed_file.relative_path}")
    safe_print(
        f"  Candidates: {len(result.proposals)} "
        f"(reviewable: {len(reviewable)}, blocked: {len(blocked)})"
    )

    if not result.proposals:
        safe_print("")
        safe_print(theme.ok("  No eligible proposals found."))
        safe_print(
            theme.muted(
                "  This is not a bug-free or fully optimized claim."
            )
        )
    else:
        for proposal in result.proposals:
            safe_print("")
            candidate = _review_candidate_for(listed_file.relative_path, proposal)
            for line in render_candidate(candidate, theme=theme):
                safe_print(line)

            safe_print("    Original:")
            for original_line in proposal.original_code.splitlines() or [""]:
                safe_print(theme.error(f"      - {original_line}"))
            safe_print("    Proposed:")
            for transformed_line in proposal.transformed_code.splitlines() or [""]:
                safe_print(theme.ok(f"      + {transformed_line}"))

            mode = getattr(
                proposal.verification_mode,
                "value",
                proposal.verification_mode,
            )
            safe_print(f"    Verification mode: {mode}")
            if proposal.verification_notes:
                safe_print(f"    Verification notes: {proposal.verification_notes}")
            if not proposal.is_applicable:
                safe_print(
                    theme.warn(
                        "    Blocked because: "
                        f"{_proposal_block_reason(proposal)}"
                    )
                )
                if proposal.policy_reason:
                    safe_print(
                        theme.warn(f"    Policy: {proposal.policy_reason}")
                    )
                for hazard in proposal.hazards:
                    safe_print(
                        theme.error(
                            f"    Hazard: {hazard.hazard_type}: "
                            f"{hazard.description} (line {hazard.lineno})"
                        )
                    )

    diff = PreviewGenerator().generate_unified_diff(result)
    if diff:
        safe_print("")
        safe_print(theme.accent("UNIFIED DIFF", bold=True))
        safe_print("")
        safe_print(
            render_diff(diff, theme=theme),
            end="" if diff.endswith("\n") else "\n",
        )

    safe_print("")
    safe_print(theme.muted("No files were modified."))
    return 0


_VALIDATION_UNSUPPORTED_OPTIONS: tuple[tuple[str, str], ...] = (
    ("enable_rule", "--enable-rule"),
    ("no_blocked", "--no-blocked"),
    ("no_diff", "--no-diff"),
)

_VALIDATION_COMMANDS = frozenset({"lint", "typecheck", "tester"})

_TIMEOUT_ERROR_DETAIL = "timeout_seconds must be a positive finite number."


def _parse_validation_timeout(raw_timeout: object) -> float:
    """Parse a CLI timeout token without letting argparse bypass JSON errors.

    Numeric strings are converted to ``float`` and passed through the existing
    engine/runner timeout safety checks.  Non-numeric, empty, and whitespace-only
    tokens fail closed here with the same requirement text used by the engine.
    """
    if isinstance(raw_timeout, str):
        text = raw_timeout.strip()
        if text:
            try:
                return float(text)
            except ValueError:
                pass
    raise ValueError(_TIMEOUT_ERROR_DETAIL)


def _normalize_validation_tools(tools: object) -> tuple[ToolName, ...]:
    """Return normalized tools for usage-error reports, or empty if invalid."""
    if not isinstance(tools, str):
        return ()
    try:
        return parse_tools(tools)
    except ValueError:
        return ()


def _requested_validation_target(target: object) -> Path | None:
    """Return the requested target path for usage-error reports."""
    if isinstance(target, Path):
        return target
    if isinstance(target, str) and target.strip():
        try:
            return Path(target)
        except (OSError, ValueError):
            return None
    return None


def _validation_usage_error_result(
    args: argparse.Namespace,
    *,
    tools: str,
    message: str,
) -> ValidationResult:
    """Build a schema-compatible result for a CLI validation usage error."""
    return ValidationResult(
        selected_tools=_normalize_validation_tools(tools),
        tool_results=(),
        requested_target=_requested_validation_target(
            getattr(args, "path", None)
        ),
        target=None,
        error=message,
        exit_code=EXIT_USAGE_ERROR,
    )


def _emit_validation_json(result: ValidationResult) -> int:
    """Write one complete validation JSON document to stdout.

    The document is fully serialized before any stdout write so failures never
    leave partial JSON on stdout.  Top-level engine/usage errors are also
    mirrored to stderr as human-readable diagnostics.
    """
    try:
        document = validation_result_to_json(result)
    except Exception as exc:  # noqa: BLE001 - never emit partial JSON
        print_error(
            "Error: Failed to serialize validation report: "
            f"{type(exc).__name__}: {exc}"
        )
        return 1
    sys.stdout.write(document + "\n")
    sys.stdout.flush()
    if result.error is not None:
        print_error(f"Error: {result.error}")
    return result.exit_code


def _report_validation_result(
    result: ValidationResult, *, theme: Theme | None = None
) -> None:
    """Print the terminal validation report with stream separation.

    Color, when enabled through the existing ``--color`` option, is applied
    only to CoShift-generated labels, headings, diagnostics, and summary
    lines.  Raw tool stdout and stderr are always written unchanged to their
    respective streams.
    """
    safe_print(format_validation_target_line(result, theme=theme))
    for line in format_validation_context_lines(result, theme=theme):
        safe_print(line)
    safe_print(format_selected_tools_line(result, theme=theme))
    for line in format_validation_diagnostic_lines(result, theme=theme):
        safe_print(line)
    for tool_result in result.tool_results:
        if tool_result.stdout:
            safe_print("")
            stdout_heading = f"--- {tool_result.tool.value} stdout ---"
            if theme is not None:
                stdout_heading = theme.accent(stdout_heading, bold=True)
            safe_print(stdout_heading)
            safe_print(
                tool_result.stdout,
                end="" if tool_result.stdout.endswith("\n") else "\n",
            )
        if tool_result.stderr:
            safe_print_stderr("")
            stderr_heading = f"--- {tool_result.tool.value} stderr ---"
            if theme is not None:
                stderr_heading = theme.accent(stderr_heading, bold=True)
            safe_print_stderr(stderr_heading)
            safe_print_stderr(
                tool_result.stderr,
                end="" if tool_result.stderr.endswith("\n") else "\n",
            )
    safe_print("")
    for line in format_validation_summary_lines(result, theme=theme):
        safe_print(line)
    if result.error is not None:
        print_error(f"Error: {result.error}")


def _cmd_validation(args: argparse.Namespace, *, tools: str) -> int:
    """Run validation-only mode through the approved validation engine."""
    json_mode = bool(getattr(args, "json", False))
    for attribute, flag in _VALIDATION_UNSUPPORTED_OPTIONS:
        if bool(getattr(args, attribute, False)):
            message = f"{flag} is not supported in validation mode."
            if json_mode:
                return _emit_validation_json(
                    _validation_usage_error_result(
                        args, tools=tools, message=message
                    )
                )
            print_error(f"Error: {message}")
            return EXIT_USAGE_ERROR

    target = getattr(args, "path", None)
    if not isinstance(target, (str, Path)):
        message = "Validation target must be a Path or non-empty string."
        if json_mode:
            return _emit_validation_json(
                _validation_usage_error_result(
                    args, tools=tools, message=message
                )
            )
        print_error(f"Error: {message}")
        return EXIT_USAGE_ERROR

    raw_timeout = getattr(args, "timeout", None)
    if raw_timeout is None:
        timeout_seconds = DEFAULT_TIMEOUT_SECONDS
    else:
        try:
            timeout_seconds = _parse_validation_timeout(raw_timeout)
        except ValueError as timeout_exc:
            message = f"Invalid timeout: {timeout_exc}"
            # Preserve engine precedence: invalid tool selection is reported
            # before timeout failures.
            try:
                parse_tools(tools)
            except ValueError as tool_exc:
                message = f"Invalid tool selection: {tool_exc}"
            usage_result = _validation_usage_error_result(
                args, tools=tools, message=message
            )
            if json_mode:
                return _emit_validation_json(usage_result)
            _report_validation_result(usage_result, theme=_ui_theme(args))
            return usage_result.exit_code

    result = run_validation(
        target,
        tools=tools,
        timeout_seconds=timeout_seconds,
    )
    if json_mode:
        return _emit_validation_json(result)
    _report_validation_result(result, theme=_ui_theme(args))
    return result.exit_code


def cmd_lint(args: argparse.Namespace) -> int:
    """Run Ruff through the validation engine."""
    return _cmd_validation(args, tools="lint")


def cmd_typecheck(args: argparse.Namespace) -> int:
    """Run MyPy through the validation engine."""
    return _cmd_validation(args, tools="typecheck")


def cmd_tester(args: argparse.Namespace) -> int:
    """Run Pytest through the validation engine when explicitly selected."""
    return _cmd_validation(args, tools="tester")


def cmd_check(args: argparse.Namespace) -> int:
    """Check command: analyze and report without modifying."""
    tools = getattr(args, "tools", None)
    if tools is not None:
        return _cmd_validation(args, tools=tools)

    path = Path(args.path)
    json_mode = bool(args.json)
    if hasattr(args, "timeout"):
        message = (
            "Error: --timeout is only supported in validation mode with "
            "--tools."
        )
        print_error(message)
        if json_mode:
            safe_print(
                _json_error_report(path, message, error_type="usage_error")
            )
        return EXIT_USAGE_ERROR
    if _path_is_missing(path):
        message = f"Error: Path not found: {path}"
        print_error(message)
        if json_mode:
            safe_print(json.dumps({"error": message, "path": str(path)}, indent=2))
        return 1

    is_directory = False
    try:
        is_directory = path.is_dir()
        discovery = discover_python_path(path)
    except Exception as exc:  # noqa: BLE001 - JSON output must remain parseable
        reason = _describe_error(exc)
        print_error(f"Error: Failed to scan {path}: {reason}")
        if json_mode:
            if is_directory:
                safe_print(_check_json_payload(True, [], reason))
            else:
                safe_print(_json_error_report(path, reason))
        return 1
    _report_discovery(discovery)
    files = list(discovery.files)
    discovery_errors = _discovery_error_entries(discovery)
    discovery_json_issues = [
        *_discovery_json_errors(discovery),
        *_discovery_json_skips(discovery),
    ]
    if not files:
        if discovery.errors or discovery.skipped:
            if json_mode:
                safe_print(_check_json_payload(is_directory, discovery_json_issues))
            return 1
        message = "No Python files found."
        print_error(message)
        if json_mode:
            if is_directory:
                safe_print(_check_json_payload(True, [], message))
            else:
                safe_print(_json_error_report(path, message))
        return 1

    policy = _build_policy(args)
    if policy is None:
        if json_mode:
            safe_print(
                _check_json_payload(
                    is_directory, [], "Invalid policy configuration"
                )
            )
        return 1
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = list(discovery_errors)
    errors.extend(_discovery_skip_entries(discovery))
    total_safe = 0
    total_blocked = 0
    total_policy_blocked = 0
    json_reports: list[str] = list(discovery_json_issues)

    for file_path in files:
        if not json_mode:
            print_file_header(_display_name(file_path, discovery.root))
        try:
            content = read_text_file(file_path)
            result = transformer.transform_source(content.text, str(file_path))
        except Exception as exc:  # noqa: BLE001 - never crash the CLI
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {file_path}: {reason}")
            errors.append((file_path, reason))
            if json_mode:
                json_reports.append(_json_error_report(file_path, reason))
            continue

        total_safe += len(result.safe_proposals)
        total_blocked += len(result.blocked_proposals)
        total_policy_blocked += sum(1 for p in result.proposals if p.policy_reason)

        if json_mode:
            try:
                json_reports.append(preview.format_json_report(result))
            except Exception as exc:  # noqa: BLE001 - never emit partial JSON
                reason = _describe_error(exc)
                print_error(
                    f"Warning: Failed to render report for {file_path}: {reason}"
                )
                errors.append((file_path, reason))
                json_reports.append(_json_error_report(file_path, reason))
        else:
            try:
                report = preview.format_analysis_report(
                    result,
                    show_diff=not args.no_diff,
                    show_blocked=not args.no_blocked,
                    color=args.color,
                )
            except Exception as exc:  # noqa: BLE001 - never crash the CLI
                reason = _describe_error(exc)
                print_error(
                    f"Warning: Failed to render report for {file_path}: {reason}"
                )
                errors.append((file_path, reason))
            else:
                safe_print(report)

    if json_mode:
        # Single file: one object (including an error object). Directory: one
        # array containing successes and per-file error entries.
        safe_print(_check_json_payload(is_directory, json_reports))
    elif is_directory:
        print_run_summary(
            files_scanned=len(files),
            optimizations_label="safe optimizations found",
            total_optimizations=total_safe,
            total_blocked=total_blocked,
            errors=errors,
            total_policy_blocked=total_policy_blocked,
        )

    return 1 if errors else 0


def cmd_diff(args: argparse.Namespace) -> int:
    """Diff command: show unified diffs for safe optimizations."""
    path = Path(args.path)
    if _path_is_missing(path):
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    discovery = discover_python_path(path)
    _report_discovery(discovery)
    files = list(discovery.files)
    discovery_errors = _discovery_error_entries(discovery)
    if not files:
        if discovery.errors:
            return 1
        print_error("No Python files found.")
        return 1

    policy = _build_policy(args)
    if policy is None:
        return 1
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = list(discovery_errors)
    errors.extend(_discovery_skip_entries(discovery))
    any_diffs = False
    total_safe = 0
    total_blocked = 0
    total_policy_blocked = 0

    for file_path in files:
        print_file_header(_display_name(file_path, discovery.root))
        try:
            content = read_text_file(file_path)
            result = transformer.transform_source(content.text, str(file_path))
        except Exception as exc:  # noqa: BLE001 - never crash the CLI
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {file_path}: {reason}")
            errors.append((file_path, reason))
            continue

        total_safe += len(result.safe_proposals)
        total_blocked += len(result.blocked_proposals)
        total_policy_blocked += sum(1 for p in result.proposals if p.policy_reason)

        diff = preview.generate_unified_diff(result, context_lines=args.context)
        if diff:
            any_diffs = True
            if args.color:
                lines = diff.splitlines(keepends=True)
                for line in lines:
                    if line.startswith("+"):
                        safe_print(f"\033[32m{line}\033[0m")
                    elif line.startswith("-"):
                        safe_print(f"\033[31m{line}\033[0m")
                    elif line.startswith("@@"):
                        safe_print(f"\033[36m{line}\033[0m")
                    else:
                        safe_print(line, end="")
            else:
                safe_print(diff)

    if not any_diffs:
        safe_print("No safe optimizations found.")
        if total_blocked:
            safe_print(
                f"{total_blocked} candidate(s) were blocked or unverified; "
                "run `coshift check` for reasons."
            )

    if is_directory:
        print_run_summary(
            files_scanned=len(files),
            optimizations_label="safe optimizations found",
            total_optimizations=total_safe,
            total_blocked=total_blocked,
            errors=errors,
            total_policy_blocked=total_policy_blocked,
        )

    return 1 if errors else 0


def _policy_application_errors(
    proposals: list[OptimizationProposal],
    policy: RulePolicy,
    original_source: str,
    transformed_source: str,
) -> list[str]:
    """Revalidate sealed evidence at the final apply boundary."""
    errors: list[str] = []
    for proposal in proposals:
        decision = policy.evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=original_source,
            transformed_source=transformed_source,
        )
        if not decision.allowed:
            errors.append(decision.reason)
    return errors


def _metadata_equivalent(left: object, right: object) -> bool:
    """Compare proposal metadata structurally and deterministically.

    AST nodes are compared by node type, standard fields, and source-location
    attributes rather than object identity.  Containers are traversed
    recursively with type-sensitive comparisons.  Unsupported values fail
    closed.
    """
    if type(left) is not type(right):
        return False

    if isinstance(left, ast.AST) and isinstance(right, ast.AST):
        left_values = vars(left)
        right_values = vars(right)
        expected_names = set(type(left)._fields) | set(type(left)._attributes)
        if set(left_values) != set(right_values):
            return False
        if not set(left_values) <= expected_names:
            return False
        return all(
            _metadata_equivalent(value, right_values[name])
            for name, value in left_values.items()
        )

    if isinstance(left, dict) and isinstance(right, dict):
        if type(left) is not dict:
            return False
        if len(left) != len(right):
            return False
        right_items = list(right.items())
        matched = [False] * len(right_items)
        for left_key, left_value in left.items():
            for index, (right_key, right_value) in enumerate(right_items):
                if matched[index] or not _metadata_equivalent(left_key, right_key):
                    continue
                if not _metadata_equivalent(left_value, right_value):
                    return False
                matched[index] = True
                break
            else:
                return False
        return all(matched)

    if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)):
        if type(left) not in (list, tuple):
            return False
        return len(left) == len(right) and all(
            _metadata_equivalent(left_item, right_item)
            for left_item, right_item in zip(left, right)
        )

    if left is None or left is Ellipsis:
        return True

    if type(left) in (bool, int, float, complex, str, bytes):
        return left == right

    return False


@dataclass
class _ApplyReviewItem:
    """One file's apply review data."""
    listed_file: ListedFile
    relative_path: str
    original_source: str
    transformed_source: str
    diff: str
    proposals: list[OptimizationProposal]
    content: FileContent


@dataclass
class _ApplyReview:
    """Prepared apply review for user approval."""

    items: list[_ApplyReviewItem]
    errors: list[tuple[Path, str]] = field(default_factory=list)
    unchanged_paths: list[str] = field(default_factory=list)
    applied_paths: set[Path] = field(default_factory=set)
    total_blocked: int = 0
    total_policy_blocked: int = 0
    show_color: bool = False

    @property
    def has_changes(self) -> bool:
        return len(self.items) > 0


def _display_apply_review(review: _ApplyReview, *, dry_run: bool = False) -> None:
    """Display the exact reviewed changes and proposal details.

    Diffs use the shared presentation formatter so ``--color`` applies to the
    apply review exactly as it does to ``coshift diff``.
    """
    heading = (
        "\nThe following changes would be applied:"
        if dry_run
        else "\nThe following changes will be applied:"
    )
    safe_print(heading)
    for item in review.items:
        safe_print(f"\n  --- {item.relative_path} ---")
        if review.show_color:
            safe_print(
                render_diff(
                    item.diff,
                    theme=make_theme(force_color=True),
                ),
                end="" if item.diff.endswith("\n") else "\n",
            )
        else:
            safe_print(item.diff)
        safe_print("Proposals:")
        for proposal in item.proposals:
            rule_name = getattr(proposal.rule_id, "value", str(proposal.rule_id))
            safe_print(
                f"    - {rule_name}: {_proposal_block_reason(proposal)}"
            )


def _confirm_apply_review() -> bool:
    """Request explicit approval of the exact reviewed changes."""
    confirm = _read_response("Apply these exact changes? [y/N]: ")
    if confirm is None or confirm.strip().casefold() not in {"y", "yes"}:
        safe_print("Apply cancelled.")
        return False
    return True


def _prepare_apply_review(
    confirmed_files: tuple[ListedFile, ...],
    policy: RulePolicy,
    discovery_root: Path,
    show_color: bool,
) -> _ApplyReview:
    """Prepare apply review by re-reading and re-analyzing confirmed files.

    Returns an ApplyReview with exact proposals and diffs for user approval.
    """
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    review = _ApplyReview(items=[], show_color=show_color)

    for listed_file in confirmed_files:
        try:
            content = _revalidate_and_read(listed_file, discovery_root)
            result = transformer.transform_source(content.text, listed_file.relative_path)
        except Exception as exc:
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {listed_file.relative_path}: {reason}")
            review.errors.append((listed_file.path, reason))
            continue

        review.total_blocked += len(result.blocked_proposals)
        review.total_policy_blocked += sum(
            1 for proposal in result.proposals if proposal.policy_reason
        )

        if not result.safe_proposals or result.transformed_source == result.original_source:
            review.unchanged_paths.append(listed_file.relative_path)
            continue

        diff = preview.generate_unified_diff(result)
        if not diff:
            review.unchanged_paths.append(listed_file.relative_path)
            continue

        review.items.append(_ApplyReviewItem(
            listed_file=listed_file,
            relative_path=listed_file.relative_path,
            original_source=result.original_source,
            transformed_source=result.transformed_source,
            diff=diff,
            proposals=list(result.safe_proposals),
            content=content,
        ))

    return review


def _requested_apply_file(discovery: DiscoveryResult) -> Path | None:
    """Return an explicitly requested file path when it is safe to retain.

    Retaining the lexical requested path lets ``_revalidate_and_read`` detect
    symlink or junction ancestors that would otherwise be hidden after the
    discovery root is resolved to the link target.
    """
    requested = discovery.requested_root
    if requested is None or len(discovery.files) != 1:
        return None
    try:
        requested_stat = requested.lstat()
        if not stat.S_ISREG(requested_stat.st_mode):
            return None
        if requested.resolve(strict=True) != discovery.files[0].resolve(strict=True):
            return None
    except OSError:
        return None
    return requested


def _listed_files_for_apply(
    discovery: DiscoveryResult,
) -> tuple[ListedFile, ...] | None:
    """Convert discovery output to ordered, safely represented listed files.

    ``build_listing`` supplies validated root-relative display paths.  The
    resulting files are reordered to match discovery order, and identifiers are
    assigned sequentially in that order.
    """
    listing = build_listing(discovery)
    if listing.errors or listing.skipped:
        for issue in (*listing.errors, *listing.skipped):
            print_error(
                f"Error: Cannot safely list {issue.relative_path}: {issue.reason}"
            )
        print_error(
            "Error: Refusing to apply because discovered files could not be "
            "represented safely."
        )
        return None

    by_path = {
        os.path.normcase(os.fspath(listed_file.path)): listed_file
        for listed_file in listing.files
    }
    if len(by_path) != len(discovery.files):
        print_error(
            "Error: Refusing to apply because the discovered file set could "
            "not be listed unambiguously."
        )
        return None

    requested_file = _requested_apply_file(discovery)
    listed_files: list[ListedFile] = []
    seen: set[str] = set()

    for identifier, file_path in enumerate(discovery.files, start=1):
        key = os.path.normcase(os.fspath(file_path))
        if key in seen:
            print_error(
                f"Error: Refusing to apply to duplicate discovered file: {file_path}"
            )
            return None
        seen.add(key)

        listed_file = by_path.get(key)
        if listed_file is None:
            print_error(
                "Error: Refusing to apply because a discovered file could not "
                f"be listed safely: {file_path}"
            )
            return None

        path = listed_file.path
        if requested_file is not None and len(discovery.files) == 1:
            path = requested_file

        listed_files.append(
            ListedFile(
                identifier=identifier,
                relative_path=listed_file.relative_path,
                path=path,
            )
        )

    return tuple(listed_files)


_BACKUP_DIRECTORY_NAME = ".kimiko"
_BACKUP_SUBDIRECTORY_NAME = "backups"
_MAX_BACKUP_ATTEMPTS = 1000


def _backup_relative_path(root: Path, source: Path) -> Path:
    """Return the source path relative to the project root, or fail closed.

    Delegates to the writer's trusted-root containment rules so a short-name
    (8.3) source spelling over a canonical project root is resolved the same
    way as a direct write.
    """
    try:
        return trusted_relative_path(root, source)
    except OSError as exc:
        raise OSError(
            f"Cannot place a backup for a source outside the project root: {source}"
        ) from exc


def _backup_candidate(root: Path, relative: Path, attempt: int) -> Path:
    """Return the numbered backup candidate for ``relative``."""
    suffix = ".bak" if attempt == 0 else f".bak.{attempt}"
    return (
        root
        / _BACKUP_DIRECTORY_NAME
        / _BACKUP_SUBDIRECTORY_NAME
        / relative.parent
        / f"{relative.name}{suffix}"
    )


def _write_centralized_backup(
    discovery_root: Path, source: Path, content: FileContent
) -> Path:
    """Create a unique backup under ``.kimiko/backups`` and return its path.

    The source's project-relative path is preserved inside the backup
    directory.  Each candidate name is reserved with an exclusive-create
    operation, so existing backups are never replaced.  The returned path is
    available only after the backup has been written and fsynced.
    """
    relative = _backup_relative_path(discovery_root, source)
    backup_parent = (
        discovery_root
        / _BACKUP_DIRECTORY_NAME
        / _BACKUP_SUBDIRECTORY_NAME
        / relative.parent
    )
    ensure_directory(backup_parent, trusted_root=discovery_root)
    for attempt in range(_MAX_BACKUP_ATTEMPTS):
        candidate = _backup_candidate(discovery_root, relative, attempt)
        try:
            create_new_text_file(
                candidate,
                content.text,
                content,
                trusted_root=discovery_root,
                mode=0o600,
            )
        except FileExistsError:
            continue
        return candidate
    raise OSError(
        f"Could not allocate a unique backup name for {source} "
        f"after {_MAX_BACKUP_ATTEMPTS} attempts"
    )


def _execute_apply_review(
    review: _ApplyReview,
    policy: RulePolicy,
    discovery_root: Path,
    create_backup: bool,
    dry_run: bool,
) -> tuple[int, list[tuple[Path, str]]]:
    """Execute apply after review approval, with source verification.

    Verifies that each file's source still matches the reviewed source before writing.
    """
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    review.applied_paths.clear()

    for item in review.items:
        # Re-validate and re-read the file
        try:
            content = _revalidate_and_read(item.listed_file, discovery_root)
        except Exception as exc:
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {item.relative_path}: {reason}")
            errors.append((item.listed_file.path, reason))
            continue

        # Verify source hasn't changed since review
        if content.text != item.original_source:
            reason = "Source file changed after review; apply rejected for this file"
            print_error(f"Warning: {reason}: {item.relative_path}")
            errors.append((item.listed_file.path, reason))
            continue

        # Re-run analysis to get fresh proposals and evidence
        try:
            result = transformer.transform_source(content.text, item.relative_path)
        except Exception as exc:
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {item.relative_path}: {reason}")
            errors.append((item.listed_file.path, reason))
            continue

        if not result.safe_proposals or result.transformed_source == result.original_source:
            safe_print(f"{item.relative_path}: 0 changes applied (no safe optimizations)")
            print_blocked_proposals(result.blocked_proposals)
            continue

        # Verify transformed source matches exactly what was reviewed
        if result.transformed_source != item.transformed_source:
            reason = "Transformed output changed since review; apply rejected for this file"
            print_error(f"Warning: {reason}: {item.relative_path}")
            errors.append((item.listed_file.path, reason))
            continue

        # Verify proposals match what was reviewed (multiplicity-preserving comparison)
        # Compare lengths first
        if len(item.proposals) != len(result.safe_proposals):
            reason = "Proposal set changed since review; apply rejected for this file"
            print_error(f"Warning: {reason}: {item.relative_path}")
            errors.append((item.listed_file.path, reason))
            continue

        # Compare proposals position-by-position to preserve multiplicity
        proposals_pair = zip(item.proposals, result.safe_proposals)
        for idx, (reviewed_prop, current_prop) in enumerate(proposals_pair):
            if (current_prop.rule_id != reviewed_prop.rule_id
                    or current_prop.description != reviewed_prop.description
                    or current_prop.lineno != reviewed_prop.lineno
                    or current_prop.original_code != reviewed_prop.original_code
                    or current_prop.transformed_code != reviewed_prop.transformed_code
                    or current_prop.is_safe != reviewed_prop.is_safe
                    or current_prop.hazards != reviewed_prop.hazards
                    or current_prop.verified != reviewed_prop.verified
                    or current_prop.verification_notes != reviewed_prop.verification_notes
                    or current_prop.target_variable != reviewed_prop.target_variable
                    or not _metadata_equivalent(
                        current_prop.metadata, reviewed_prop.metadata
                    )
                    or current_prop.policy_status != reviewed_prop.policy_status
                    or current_prop.policy_reason != reviewed_prop.policy_reason
                    or current_prop.verification_mode != reviewed_prop.verification_mode
                    or current_prop.evidence != reviewed_prop.evidence):
                reason = "Proposal details changed since review; apply rejected for this file"
                print_error(f"Warning: {reason}: {item.relative_path}")
                errors.append((item.listed_file.path, reason))
                break
        else:
            # All proposals verified
            pass
        if errors and errors[-1][0] == item.listed_file.path:
            continue

        # Final write boundary: every applicable proposal must carry evidence
        # bound to these exact complete source texts.
        rejected_reasons = _policy_application_errors(
            result.safe_proposals,
            policy,
            result.original_source,
            result.transformed_source,
        )
        if rejected_reasons:
            reason = rejected_reasons[0]
            print_error(
                f"Warning: Policy boundary rejected a proposal for "
                f"{item.relative_path}: {reason}"
            )
            errors.append((item.listed_file.path, reason))
            continue

        if dry_run:
            diff = preview.generate_unified_diff(result)
            safe_print(
                f"{item.relative_path}: Would apply {len(result.safe_proposals)} "
                "optimization(s) [DRY RUN]"
            )
            if diff:
                safe_print(diff)
            print_blocked_proposals(result.blocked_proposals)
            continue

        if create_backup:
            try:
                _write_centralized_backup(
                    discovery_root, item.listed_file.path, content
                )
            except OSError as exc:
                reason = (
                    f"Cannot create backup for {item.relative_path}: {exc}"
                )
                print_error(f"Warning: {reason}")
                errors.append((item.listed_file.path, reason))
                # Stop applying: a source must never be replaced without its
                # backup.  Remaining files are left untouched.
                break

        try:
            write_atomic_text(
                item.listed_file.path,
                result.transformed_source,
                content,
                trusted_root=discovery_root,
                expected_text=content.text,
            )
        except OSError as exc:
            reason = f"Cannot write {item.listed_file.path}: {exc}"
            print_error(f"Warning: {reason}")
            errors.append((item.listed_file.path, reason))
            continue

        review.applied_paths.add(item.listed_file.path)
        safe_print(
            f"{item.relative_path}: Applied "
            f"{len(result.safe_proposals)} optimization(s)"
        )
        print_blocked_proposals(result.blocked_proposals)

    safe_print("\nNo files were modified." if dry_run else "")
    return 1 if errors else 0, errors


def _run_diff_on_confirmed_selection(
    confirmed_files: tuple[ListedFile, ...],
    policy: RulePolicy,
    discovery_root: Path,
    show_color: bool,
    context_lines: int = 3,
) -> tuple[int, list[tuple[Path, str]]]:
    """Run diff on confirmed selection only.

    Returns:
        (exit_code, errors)
    """
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    any_diffs = False
    total_safe = 0
    total_blocked = 0
    total_policy_blocked = 0

    for listed_file in confirmed_files:
        try:
            content = _revalidate_and_read(listed_file, discovery_root)
            result = transformer.transform_source(content.text, listed_file.relative_path)
        except Exception as exc:
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {listed_file.relative_path}: {reason}")
            errors.append((listed_file.path, reason))
            continue

        total_safe += len(result.safe_proposals)
        total_blocked += len(result.blocked_proposals)
        total_policy_blocked += sum(1 for p in result.proposals if p.policy_reason)

        diff = preview.generate_unified_diff(result, context_lines=context_lines)
        if diff:
            any_diffs = True
            if show_color:
                safe_print(render_diff(diff, theme=make_theme(force_color=True)), end="")
            else:
                safe_print(diff)

    if not any_diffs:
        safe_print("No safe optimizations found.")
        if total_blocked:
            safe_print(
                f"{total_blocked} candidate(s) were blocked or unverified; "
                "run `coshift check` for reasons."
            )

    safe_print("\nNo files were modified.")
    return 1 if errors else 0, errors


def _run_recheck_on_confirmed_selection(
    confirmed_files: tuple[ListedFile, ...],
    policy: RulePolicy,
    discovery_root: Path,
) -> AnalysisRunResult:
    """Re-run static analysis on the confirmed selection.

    Rendering is intentionally left to the caller's post-analysis loop so a
    Re-check produces exactly one summary. This function never writes files.

    A real ``ConfirmationResult`` snapshot replaces the former ad-hoc object
    shim.  The snapshot is in-memory only; it does not persist or widen the
    original approval, which already authorized analysis of these exact files.
    """
    snapshot = ConfirmationResult(
        status=ConfirmationStatus.CONFIRMED,
        project_name=discovery_root.name,
        selected_relative_paths=tuple(
            listed_file.relative_path for listed_file in confirmed_files
        ),
        discovery_complete=True,
        incomplete_discovery_acknowledged=False,
        explanation="Re-check of an already confirmed file snapshot.",
        _approved_files=confirmed_files,
    )
    return _analyze_confirmed_selection(snapshot, policy, discovery_root)


def _prompt_post_analysis_action(theme: Theme) -> str | None:
    """Display the compact post-analysis menu and return the user's choice."""
    safe_print("")
    safe_print(theme.accent("NEXT", bold=True))
    safe_print("")
    safe_print(
        "  "
        + theme.accent("[D]", bold=True)
        + " View diff   "
        + theme.accent("[A]", bold=True)
        + " Apply   "
        + theme.accent("[R]", bold=True)
        + " Re-check   "
        + theme.accent("[Q]", bold=True)
        + " Quit"
    )

    response = _read_response("Choice [D/A/R/Q]: ")
    if response is None:
        return None
    return response.strip().casefold()


def _print_apply_summary(
    review: _ApplyReview,
    *,
    total_applied: int,
    errors: list[tuple[Path, str]],
    dry_run: bool,
) -> None:
    """Report applied, unchanged, rejected, and failed apply outcomes."""
    reviewed_files = len(review.items)
    applied_files = len(review.applied_paths)
    unchanged_files = len(review.unchanged_paths)
    safe_print("")
    safe_print("Apply summary:")
    safe_print(f"  Files reviewed: {reviewed_files}")
    if dry_run:
        safe_print(f"  Files that would be modified: {reviewed_files}")
        safe_print(f"  Transformations that would be applied: {total_applied}")
    else:
        safe_print(f"  Files modified: {applied_files}")
        safe_print(f"  Files unchanged: {unchanged_files}")
        safe_print(
            f"  Files not applied (rejected or failed): "
            f"{max(0, reviewed_files - applied_files)}"
        )
        safe_print(f"  Transformations applied: {total_applied}")
    safe_print(f"  Blocked/unverified proposals: {review.total_blocked}")
    if review.total_policy_blocked:
        safe_print(f"  Policy-blocked proposals: {review.total_policy_blocked}")
    safe_print(f"  Failures: {len(errors)}")


def cmd_apply(args: argparse.Namespace) -> int:
    """Apply command: review exact verified changes, then write them atomically.

    With no path, the current working directory is the project root.  The
    default is safe because discovery never walks to a parent directory, the
    source is re-read and re-analyzed immediately before writing, and the exact
    reviewed changes still require an explicit affirmative approval.
    """
    raw_path = getattr(args, "path", None)
    path = Path(raw_path) if raw_path is not None else Path.cwd()
    if _path_is_missing(path):
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    discovery = discover_python_path(path)
    _report_discovery(discovery)
    files = list(discovery.files)
    if discovery.errors or discovery.skipped:
        print_error(
            "Error: Refusing to apply because discovery did not complete safely."
        )
        return 1
    if not files:
        print_error("No Python files found.")
        return 1

    policy = _build_policy(args)
    if policy is None:
        return 1

    listed_files = _listed_files_for_apply(discovery)
    if listed_files is None:
        return 1

    dry_run = bool(getattr(args, "dry_run", False))
    create_backup = bool(getattr(args, "backup", False))
    show_color = bool(getattr(args, "color", False))

    review = _prepare_apply_review(
        listed_files,
        policy,
        discovery.root,
        show_color=show_color,
    )
    errors = list(review.errors)
    total_applied = 0
    cancelled = False

    for relative_path in review.unchanged_paths:
        safe_print(f"{relative_path}: 0 changes applied (no safe optimizations)")

    if review.has_changes:
        _display_apply_review(review, dry_run=dry_run)
        if dry_run:
            total_applied = sum(len(item.proposals) for item in review.items)
            safe_print("\nNo files were modified.")
        elif _confirm_apply_review():
            apply_exit_code, apply_errors = _execute_apply_review(
                review,
                policy,
                discovery.root,
                create_backup=create_backup,
                dry_run=False,
            )
            errors.extend(apply_errors)
            total_applied = sum(
                len(item.proposals)
                for item in review.items
                if item.listed_file.path in review.applied_paths
            )
            if errors or apply_exit_code != 0:
                safe_print("Apply completed with errors.")
            else:
                safe_print("Apply completed successfully.")
        else:
            cancelled = True
            safe_print("No files were modified.")
    elif not review.unchanged_paths and not errors:
        safe_print("0 changes applied (no safe optimizations)")

    if review.has_changes and not cancelled:
        _print_apply_summary(
            review,
            total_applied=total_applied,
            errors=errors,
            dry_run=dry_run,
        )

    if is_directory:
        label = (
            "optimizations that would be applied"
            if dry_run
            else "optimizations applied"
        )
        print_run_summary(
            files_scanned=len(files),
            optimizations_label=label,
            total_optimizations=total_applied,
            total_blocked=review.total_blocked,
            errors=errors,
            total_policy_blocked=review.total_policy_blocked,
        )

    return 1 if errors else 0


def cmd_rules(args: argparse.Namespace) -> int:
    """Rules command: print the canonical registry and safety state."""
    del args
    examples = {
        RuleID.LOOP_TO_COMP: (
            "result = []\nfor x in items:\n    result.append(x * 2)",
            "result = [x * 2 for x in items]",
        ),
        RuleID.DICT_GET: (
            "if key in d:\n    val = d[key]\nelse:\n    val = default",
            "val = d.get(key, default)",
        ),
        RuleID.LIST_TO_SET_IN: (
            "if x in [1, 2, 3]:\n    pass",
            "if x in {1, 2, 3}:\n    pass",
        ),
        RuleID.SET_COMP: (
            "s = set()\nfor x in items:\n    s.add(x)",
            "s = {x for x in items}",
        ),
        RuleID.DICT_COMP: (
            "d = {}\nfor k, v in items:\n    d[k] = v",
            "d = {k: v for k, v in items}",
        ),
        RuleID.ANY_ALL_LOOP: (
            "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
            "found = any(x > 0 for x in items)",
        ),
        RuleID.IDENTITY_COMPARE: (
            "if x == None:\n    pass",
            "if x is None:\n    pass",
        ),
    }

    safe_print("CoShift Rule Registry\n")
    safe_print("=" * 60)

    for spec in iter_rule_specs():
        before, after = examples.get(
            spec.rule_id, ("(example unavailable)", "(example unavailable)")
        )
        safe_print(f"\nRule: {spec.rule_id.value}")
        safe_print(f"Name: {spec.name}")
        safe_print(f"Description: {spec.description}")
        safe_print(f"Maturity: {spec.maturity.value}")
        safe_print(f"Default: {'enabled' if spec.default_enabled else 'disabled'}")
        safe_print(f"Required verification: {spec.required_verification.value}")
        safe_print(f"Rule version: {spec.version}")
        safe_print("\nBefore:")
        for line in before.splitlines():
            safe_print(f"  {line}")
        safe_print("\nAfter:")
        for line in after.splitlines():
            safe_print(f"  {line}")
        safe_print("\nSafety Requirements Checked:")
        for requirement in spec.safety_requirements:
            safe_print(f"  - {requirement}")

    safe_print("\n" + "=" * 60)
    safe_print("Core Principle: Correctness first, optimization second.")
    safe_print("Stable rules are enabled by default.")
    safe_print("Quarantined rules cannot be activated with --enable-rule")
    safe_print("until their proof obligations are met.")
    safe_print("Only statically verified, policy-cleared transformations may be applied.")
    safe_print("Dynamic verification is unavailable.")

    return 0


def _normalize_timeout_argv(argv: list[str]) -> list[str]:
    """Bind dash-prefixed timeout values so argparse cannot bypass validation.

    For example, ``--timeout -inf`` would otherwise be rejected by argparse as
    a missing option argument before CoShift can produce a structured validation
    usage error.  Tokens that are other options (``--...``) or help (``-h``)
    are left untouched so ordinary missing-value behavior is preserved.
    """
    normalized: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if (
            token.startswith("--")
            and len(token) >= 3
            and "--timeout".startswith(token)
            and index + 1 < len(argv)
        ):
            candidate = argv[index + 1]
            if (
                candidate.startswith("-")
                and not candidate.startswith("--")
                and candidate != "-h"
            ):
                normalized.append(f"{token}={candidate}")
                index += 2
                continue
        normalized.append(token)
        index += 1
    return normalized


def _is_validation_invocation(argv: list[str]) -> bool:
    """Return whether parsed CLI arguments target validation mode.

    A tentative parse uses argparse's own option and abbreviation resolution
    with validation-mode choices relaxed, avoiding a duplicate option scanner.
    Legacy invocations are parsed again by ``main`` with the original
    constrained choices so existing argparse errors are preserved.
    """
    args = build_parser(validation_mode=True).parse_args(
        _normalize_timeout_argv(list(argv))
    )
    command = getattr(args, "command", None)
    if command in _VALIDATION_COMMANDS:
        return True
    return command == "check" and getattr(args, "tools", None) is not None


def build_parser(*, validation_mode: bool = False) -> argparse.ArgumentParser:
    """Build the argument parser for the CLI."""
    rule_choices = (
        None if validation_mode else [rule.value for rule in RuleID]
    )
    parser = argparse.ArgumentParser(
        prog="coshift",
        description="Conservative Python code analysis and optimization tool",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    # Global options for bare interactive command
    parser.add_argument(
        "--json", action="store_true", help="Output JSON report (interactive mode)"
    )
    parser.add_argument(
        "--no-blocked", action="store_true", help="Hide blocked/unverified proposals"
    )
    parser.add_argument(
        "--no-diff", action="store_true", help="Hide unified diff"
    )
    parser.add_argument(
        "--color", action="store_true", help="Enable ANSI color output"
    )
    parser.add_argument(
        "--enable-rule",
        action="append",
        default=[],
        choices=rule_choices,
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected."
        ),
    )
    parser.add_argument(
        "--timeout",
        default=argparse.SUPPRESS,
        metavar="SECONDS",
        help=(
            "Per-tool validation timeout in seconds (default: "
            f"{DEFAULT_TIMEOUT_SECONDS:g}); validation commands only"
        ),
    )

    subparsers = parser.add_subparsers(dest="command")

    tree_parser = subparsers.add_parser(
        "tree",
        help=(
            "Display the current project's Python structure "
            "(current directory only; no path argument)"
        ),
        description=(
            "Display the current project's Python structure without analysis. "
            "Operates on the current working directory and takes no positional "
            "path argument."
        ),
    )
    tree_parser.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_FILES,
        help=f"Maximum file rows to display (default: {DEFAULT_MAX_FILES})",
    )
    tree_parser.add_argument(
        "--color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable ANSI color output",
    )
    tree_parser.set_defaults(func=cmd_tree)

    scan_parser = subparsers.add_parser(
        "scan", help="Analyze the current project and classify each Python file"
    )
    scan_parser.add_argument(
        "--list",
        action="store_true",
        dest="list_only",
        help="Compatibility mode: list discovered files without analyzing",
    )
    scan_parser.add_argument(
        "--color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable ANSI color output",
    )
    scan_parser.add_argument(
        "--enable-rule",
        action="append",
        default=argparse.SUPPRESS,
        choices=[rule.value for rule in RuleID],
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected."
        ),
    )
    scan_parser.set_defaults(func=cmd_scan)

    review_parser = subparsers.add_parser(
        "review", help="Review one Python file read-only (no modifications)"
    )
    review_parser.add_argument("path", help="Path to a single .py file")
    review_parser.add_argument(
        "--color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable ANSI color output",
    )
    review_parser.add_argument(
        "--enable-rule",
        action="append",
        default=argparse.SUPPRESS,
        choices=[rule.value for rule in RuleID],
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected."
        ),
    )
    review_parser.set_defaults(func=cmd_review)

    interactive_parser = subparsers.add_parser(
        "interactive", help="Run the interactive selection workflow (default)"
    )
    interactive_parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Output JSON report (interactive mode)",
    )
    interactive_parser.add_argument(
        "--no-blocked",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Hide blocked/unverified proposals",
    )
    interactive_parser.add_argument(
        "--no-diff",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Hide unified diff",
    )
    interactive_parser.add_argument(
        "--color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable ANSI color output",
    )
    interactive_parser.add_argument(
        "--enable-rule",
        action="append",
        default=argparse.SUPPRESS,
        choices=[rule.value for rule in RuleID],
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected."
        ),
    )
    interactive_parser.set_defaults(func=cmd_interactive)

    check_parser = subparsers.add_parser(
        "check",
        help=(
            "Analyze file(s) and report optimizations, or run selected "
            "validation tools with --tools"
        ),
    )
    check_parser.add_argument("path", help="Path to .py file or directory")
    check_parser.add_argument(
        "--tools",
        default=None,
        metavar="TOOLS",
        help=(
            "Run validation-only mode with comma-separated tools "
            "(lint,typecheck,tester)"
        ),
    )
    check_parser.add_argument(
        "--timeout",
        default=argparse.SUPPRESS,
        metavar="SECONDS",
        help=(
            "Per-tool validation timeout in seconds with --tools (default: "
            f"{DEFAULT_TIMEOUT_SECONDS:g})"
        ),
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help=(
            "Output JSON report (optimization report without --tools; "
            "validation report with --tools)"
        ),
    )
    check_parser.add_argument(
        "--no-blocked",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Hide blocked/unverified proposals",
    )
    check_parser.add_argument(
        "--no-diff",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Hide unified diff",
    )
    check_parser.add_argument(
        "--color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable ANSI color output",
    )
    check_parser.add_argument(
        "--enable-rule",
        action="append",
        default=argparse.SUPPRESS,
        choices=rule_choices,
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected."
        ),
    )
    check_parser.set_defaults(func=cmd_check)

    def _add_validation_options(
        target_parser: argparse.ArgumentParser,
    ) -> None:
        """Add reporting and explicitly-rejected optimization options."""
        target_parser.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Output validation JSON report",
        )
        target_parser.add_argument(
            "--no-blocked",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Rejected in validation mode",
        )
        target_parser.add_argument(
            "--no-diff",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Rejected in validation mode",
        )
        target_parser.add_argument(
            "--enable-rule",
            action="append",
            default=argparse.SUPPRESS,
            choices=rule_choices,
            metavar="RULE",
            help="Rejected in validation mode",
        )
        target_parser.add_argument(
            "--color",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Enable ANSI color output",
        )
        target_parser.add_argument(
            "--timeout",
            default=argparse.SUPPRESS,
            metavar="SECONDS",
            help=(
                "Per-tool validation timeout in seconds (default: "
                f"{DEFAULT_TIMEOUT_SECONDS:g})"
            ),
        )

    lint_parser = subparsers.add_parser(
        "lint", help="Run Ruff lint validation on PATH through the validation engine"
    )
    lint_parser.add_argument("path", help="Path to .py file or directory")
    _add_validation_options(lint_parser)
    lint_parser.set_defaults(func=cmd_lint)

    typecheck_parser = subparsers.add_parser(
        "typecheck",
        help="Run MyPy typecheck validation on PATH through the validation engine",
    )
    typecheck_parser.add_argument("path", help="Path to .py file or directory")
    _add_validation_options(typecheck_parser)
    typecheck_parser.set_defaults(func=cmd_typecheck)

    tester_parser = subparsers.add_parser(
        "tester",
        help="Run Pytest validation on PATH through the validation engine",
    )
    tester_parser.add_argument("path", help="Path to .py file or directory")
    _add_validation_options(tester_parser)
    tester_parser.set_defaults(func=cmd_tester)

    diff_parser = subparsers.add_parser(
        "diff", help="Show unified diffs for safe optimizations only"
    )
    diff_parser.add_argument("path", help="Path to .py file or directory")
    diff_parser.add_argument(
        "--context", type=int, default=3, help="Context lines for diff (default: 3)"
    )
    diff_parser.add_argument(
        "--color", action="store_true", help="Enable ANSI color output"
    )
    diff_parser.add_argument(
        "--enable-rule",
        action="append",
        default=[],
        choices=[rule.value for rule in RuleID],
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected."
        ),
    )
    diff_parser.set_defaults(func=cmd_diff)

    apply_parser = subparsers.add_parser(
        "apply", help="Apply safe, verified optimizations to file(s)"
    )
    apply_parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Path to .py file or directory (default: current project root)",
    )
    apply_parser.add_argument(
        "--backup", action="store_true", help="Create .bak backup before modifying"
    )
    apply_parser.add_argument(
        "--dry-run", action="store_true", help="Show what would be changed without writing"
    )
    apply_parser.add_argument(
        "--color", action="store_true", help="Enable ANSI color output"
    )
    apply_parser.add_argument(
        "--enable-rule",
        action="append",
        default=[],
        choices=[rule.value for rule in RuleID],
        metavar="RULE",
        help=(
            "Explicitly enable an experimental rule (repeatable). Quarantined "
            "rules are rejected. Use --dry-run to preview writes."
        ),
    )
    apply_parser.set_defaults(func=cmd_apply)

    rules_parser = subparsers.add_parser(
        "rules", help="List all supported optimization rules and their safety guards"
    )
    rules_parser.set_defaults(func=cmd_rules)

    parser.set_defaults(func=cmd_interactive)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point."""
    raw_argv = _normalize_timeout_argv(
        list(sys.argv[1:] if argv is None else argv)
    )
    parser = build_parser(
        validation_mode=_is_validation_invocation(raw_argv)
    )
    try:
        args = parser.parse_args(raw_argv)
        command = getattr(args, "command", None)
        if hasattr(args, "timeout") and (
            command not in _VALIDATION_COMMANDS and command != "check"
        ):
            print_error(
                "Error: --timeout is only supported for validation commands."
            )
            return EXIT_USAGE_ERROR
        result = args.func(args)
    except KeyboardInterrupt:
        print_error("Cancelled.")
        return 130
    return result if isinstance(result, int) else 1


if __name__ == "__main__":
    sys.exit(main())
