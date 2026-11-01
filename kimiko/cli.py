"""Command-line interface for conservative Python analysis and optimization."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from kimiko import __version__
from kimiko.models import OptimizationProposal, RuleID
from kimiko.policy import RulePolicy
from kimiko.preview import PreviewGenerator
from kimiko.rules import iter_rule_specs
from kimiko.transformer import CodeTransformer
from kimiko.writer import read_text_file, write_atomic_text


def collect_python_files(path: Path) -> list[Path]:
    """Collect all .py files from a path (file or directory)."""
    if path.is_file():
        if path.suffix == ".py":
            return [path]
        return []
    if path.is_dir():
        return sorted(path.rglob("*.py"))
    return []


def safe_print(*args: object, **kwargs: Any) -> None:
    """Print text handling encoding errors gracefully."""
    text = " ".join(str(a) for a in args)
    try:
        print(text, **kwargs)
    except UnicodeEncodeError:
        safe_text = text.encode(
            sys.stdout.encoding or "utf-8", errors="backslashreplace"
        ).decode(sys.stdout.encoding or "utf-8")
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


def _json_error_report(file_path: Path | str, reason: str) -> str:
    """Build one valid JSON error entry for machine-readable output."""
    return json.dumps(
        {
            "file_path": str(file_path),
            "error": reason,
            "error_type": "processing_error",
        },
        indent=2,
    )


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


def cmd_check(args: argparse.Namespace) -> int:
    """Check command: analyze and report without modifying."""
    path = Path(args.path)
    json_mode = bool(args.json)
    if not path.exists():
        message = f"Error: Path not found: {path}"
        print_error(message)
        if json_mode:
            safe_print(json.dumps({"error": message, "path": str(path)}, indent=2))
        return 1

    is_directory = False
    try:
        is_directory = path.is_dir()
        files = collect_python_files(path)
    except Exception as exc:  # noqa: BLE001 - JSON output must remain parseable
        reason = _describe_error(exc)
        print_error(f"Error: Failed to scan {path}: {reason}")
        if json_mode:
            if is_directory:
                safe_print(_check_json_payload(True, [], reason))
            else:
                safe_print(_json_error_report(path, reason))
        return 1
    if not files:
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

    errors: list[tuple[Path, str]] = []
    total_safe = 0
    total_blocked = 0
    total_policy_blocked = 0
    json_reports: list[str] = []

    for file_path in files:
        if not json_mode:
            print_file_header(_display_name(file_path, path))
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
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    policy = _build_policy(args)
    if policy is None:
        return 1
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    any_diffs = False
    total_safe = 0
    total_blocked = 0
    total_policy_blocked = 0

    for file_path in files:
        print_file_header(_display_name(file_path, path))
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
                "run `kimiko check` for reasons."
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


def cmd_apply(args: argparse.Namespace) -> int:
    """Apply command: write verified optimizations to disk atomically."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    policy = _build_policy(args)
    if policy is None:
        return 1
    transformer = CodeTransformer(policy=policy)
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    total_applied = 0
    total_blocked = 0
    total_policy_blocked = 0

    for file_path in files:
        print_file_header(_display_name(file_path, path))
        if file_path.is_symlink():
            reason = "Refusing to apply to a symlinked file"
            print_error(f"Warning: {reason}: {file_path}")
            errors.append((file_path, reason))
            continue

        try:
            content = read_text_file(file_path)
            result = transformer.transform_source(content.text, str(file_path))
        except Exception as exc:  # noqa: BLE001 - never crash the CLI
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {file_path}: {reason}")
            errors.append((file_path, reason))
            continue

        total_blocked += len(result.blocked_proposals)
        total_policy_blocked += sum(1 for p in result.proposals if p.policy_reason)

        if not result.safe_proposals or result.transformed_source == result.original_source:
            safe_print(f"{file_path}: 0 changes applied (no safe optimizations)")
            print_blocked_proposals(result.blocked_proposals)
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
            print_error(f"Warning: Policy boundary rejected a proposal for {file_path}: {reason}")
            errors.append((file_path, reason))
            continue

        if args.dry_run:
            diff = preview.generate_unified_diff(result)
            safe_print(
                f"{file_path}: Would apply {len(result.safe_proposals)} "
                "optimization(s) [DRY RUN]"
            )
            if diff:
                safe_print(diff)
            print_blocked_proposals(result.blocked_proposals)
            total_applied += len(result.safe_proposals)
            continue

        if args.backup:
            backup_path = file_path.with_suffix(file_path.suffix + ".bak")
            try:
                write_atomic_text(backup_path, content.text, content)
            except OSError as exc:
                reason = f"Cannot write backup {backup_path}: {exc}"
                print_error(f"Warning: {reason}")
                errors.append((file_path, reason))
                continue

        try:
            write_atomic_text(file_path, result.transformed_source, content)
        except OSError as exc:
            reason = f"Cannot write {file_path}: {exc}"
            print_error(f"Warning: {reason}")
            errors.append((file_path, reason))
            continue

        safe_print(f"{file_path}: Applied {len(result.safe_proposals)} optimization(s)")
        total_applied += len(result.safe_proposals)
        print_blocked_proposals(result.blocked_proposals)

    if is_directory:
        label = "optimizations that would be applied" if args.dry_run else "optimizations applied"
        print_run_summary(
            files_scanned=len(files),
            optimizations_label=label,
            total_optimizations=total_applied,
            total_blocked=total_blocked,
            errors=errors,
            total_policy_blocked=total_policy_blocked,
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

    safe_print("Kimiko Rule Registry\n")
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
    safe_print("All rules are disabled by default.")
    safe_print("All rules are quarantined in M0.1-M0.5; --enable-rule cannot")
    safe_print("activate a quarantined rule until its proof obligations are met.")
    safe_print("Only statically verified, policy-cleared transformations may be applied.")
    safe_print("Dynamic verification is unavailable in M0.")

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the CLI."""
    parser = argparse.ArgumentParser(
        prog="kimiko",
        description="Conservative Python code analysis and optimization tool",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check", help="Analyze file(s) and report optimizations (no modifications)"
    )
    check_parser.add_argument("path", help="Path to .py file or directory")
    check_parser.add_argument("--json", action="store_true", help="Output JSON report")
    check_parser.add_argument(
        "--no-blocked", action="store_true", help="Hide blocked/unverified proposals"
    )
    check_parser.add_argument(
        "--no-diff", action="store_true", help="Hide unified diff"
    )
    check_parser.add_argument(
        "--color", action="store_true", help="Enable ANSI color output"
    )
    check_parser.add_argument(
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
    check_parser.set_defaults(func=cmd_check)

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
    apply_parser.add_argument("path", help="Path to .py file or directory")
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

    return parser


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    result = args.func(args)
    return result if isinstance(result, int) else 1


if __name__ == "__main__":
    sys.exit(main())
