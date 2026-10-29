"""Command-line interface module.

This module provides the kimiko CLI with commands for checking, diffing,
and applying conservative Python code optimizations.
"""

import argparse
import sys
from pathlib import Path
from typing import Any, Optional

from kimiko import __version__
from kimiko.preview import PreviewGenerator
from kimiko.transformer import CodeTransformer


def collect_python_files(path: Path) -> list[Path]:
    """Collect all .py files from a path (file or directory).

    Directories are scanned recursively with ``rglob('*.py')`` and the results
    are sorted so that output is deterministic across runs and platforms.
    """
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
        # Replace non-encodable characters with backslash escapes
        safe_text = text.encode(sys.stdout.encoding or 'utf-8', errors='backslashreplace').decode(sys.stdout.encoding or 'utf-8')
        print(safe_text, **kwargs)


def safe_print_stderr(*args: object, **kwargs: Any) -> None:
    """Print text to stderr handling encoding errors gracefully."""
    text = " ".join(str(a) for a in args)
    try:
        print(text, file=sys.stderr, **kwargs)
    except UnicodeEncodeError:
        # Replace non-encodable characters with backslash escapes
        safe_text = text.encode(sys.stderr.encoding or 'utf-8', errors='backslashreplace').decode(sys.stderr.encoding or 'utf-8')
        print(safe_text, file=sys.stderr, **kwargs)


def print_error(message: str) -> None:
    """Print error message to stderr."""
    safe_print_stderr(message)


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


def print_run_summary(
    *,
    files_scanned: int,
    optimizations_label: str,
    total_optimizations: int,
    total_blocked: int,
    errors: list[tuple[Path, str]],
) -> None:
    """Print the aggregated report for a directory run, including bug report."""
    safe_print("\n" + "=" * 60)
    safe_print("Directory Scan Summary")
    safe_print("=" * 60)
    safe_print(f"Files scanned: {files_scanned}")
    safe_print(f"Total {optimizations_label}: {total_optimizations}")
    safe_print(f"Total hazards blocked: {total_blocked}")
    safe_print("Bug Report:")
    if errors:
        for file_path, reason in errors:
            safe_print(f"  - {file_path}: {reason}")
    else:
        safe_print("  No errors - all files processed successfully.")
    safe_print("=" * 60)


def cmd_check(args: argparse.Namespace) -> int:
    """Check command: analyze and report without modifying."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    transformer = CodeTransformer()
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    total_safe = 0
    total_blocked = 0

    for file_path in files:
        if not args.json:
            print_file_header(_display_name(file_path, path))
        try:
            source = file_path.read_text(encoding="utf-8")
            result = transformer.transform_source(source, str(file_path))
        except Exception as exc:  # noqa: BLE001 - bug hunting: never crash the CLI
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {file_path}: {reason}")
            errors.append((file_path, reason))
            continue

        total_safe += len(result.safe_proposals)
        total_blocked += len(result.blocked_proposals)

        if args.json:
            safe_print(preview.format_json_report(result))
        else:
            safe_print(preview.format_analysis_report(
                result,
                show_diff=not args.no_diff,
                show_blocked=not args.no_blocked,
                color=args.color,
            ))

    # Keep --json output machine-readable, so the summary is text-mode only.
    if is_directory and not args.json:
        print_run_summary(
            files_scanned=len(files),
            optimizations_label="safety-gated optimizations found",
            total_optimizations=total_safe,
            total_blocked=total_blocked,
            errors=errors,
        )

    return 1 if errors else 0


def cmd_diff(args: argparse.Namespace) -> int:
    """Diff command: show unified diffs for safety-gated, static-checked optimizations."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    transformer = CodeTransformer()
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    any_diffs = False
    total_safe = 0
    total_blocked = 0

    for file_path in files:
        print_file_header(_display_name(file_path, path))
        try:
            source = file_path.read_text(encoding="utf-8")
            result = transformer.transform_source(source, str(file_path))
        except Exception as exc:  # noqa: BLE001 - bug hunting: never crash the CLI
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {file_path}: {reason}")
            errors.append((file_path, reason))
            continue

        total_safe += len(result.safe_proposals)
        total_blocked += len(result.blocked_proposals)

        diff = preview.generate_unified_diff(result, context_lines=args.context)
        if diff:
            any_diffs = True
            if args.color:
                # Highlight diff lines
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
        safe_print("No safety-gated optimizations found.")

    if is_directory:
        print_run_summary(
            files_scanned=len(files),
            optimizations_label="safety-gated optimizations found",
            total_optimizations=total_safe,
            total_blocked=total_blocked,
            errors=errors,
        )

    return 1 if errors else 0


def cmd_apply(args: argparse.Namespace) -> int:
    """Apply command: write safety-gated, static-checked optimizations to disk."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    is_directory = path.is_dir()
    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    transformer = CodeTransformer()
    preview = PreviewGenerator()

    errors: list[tuple[Path, str]] = []
    total_applied = 0
    total_blocked = 0

    for file_path in files:
        print_file_header(_display_name(file_path, path))
        try:
            source = file_path.read_text(encoding="utf-8")
            result = transformer.transform_source(source, str(file_path))
        except Exception as exc:  # noqa: BLE001 - bug hunting: never crash the CLI
            reason = _describe_error(exc)
            print_error(f"Warning: Failed to process {file_path}: {reason}")
            errors.append((file_path, reason))
            continue

        total_blocked += len(result.blocked_proposals)

        if not result.safe_proposals or result.transformed_source == result.original_source:
            safe_print(
                f"{file_path}: 0 changes applied (no safety-gated optimizations)"
            )
            continue

        if args.dry_run:
            diff = preview.generate_unified_diff(result)
            safe_print(f"{file_path}: Would apply {len(result.safe_proposals)} optimization(s) [DRY RUN]")
            if diff:
                safe_print(diff)
            total_applied += len(result.safe_proposals)
            continue

        if args.backup:
            backup_path = file_path.with_suffix(file_path.suffix + ".bak")
            try:
                backup_path.write_text(source, encoding="utf-8")
            except OSError as e:
                reason = f"Cannot write backup {backup_path}: {e}"
                print_error(f"Warning: {reason}")
                errors.append((file_path, reason))
                continue

        try:
            file_path.write_text(result.transformed_source, encoding="utf-8")
        except OSError as e:
            reason = f"Cannot write {file_path}: {e}"
            print_error(f"Warning: {reason}")
            errors.append((file_path, reason))
            continue

        safe_print(f"{file_path}: Applied {len(result.safe_proposals)} optimization(s)")
        total_applied += len(result.safe_proposals)

        # Report blocked proposals
        blocked = result.blocked_proposals
        if blocked:
            safe_print(
                f"  Skipped {len(blocked)} blocked/not statically verified candidate(s)"
            )

    if is_directory:
        label = "optimizations that would be applied" if args.dry_run else "optimizations applied"
        print_run_summary(
            files_scanned=len(files),
            optimizations_label=label,
            total_optimizations=total_applied,
            total_blocked=total_blocked,
            errors=errors,
        )

    return 1 if errors else 0


def cmd_rules(args: argparse.Namespace) -> int:
    """Rules command: print catalog of supported optimization rules."""
    rules_info = [
        {
            "rule_id": "loop_to_comprehension",
            "description": "Convert for-loop with list.append() to list comprehension",
            "before": "result = []\nfor x in items:\n    result.append(x * 2)",
            "after": "result = [x * 2 for x in items]",
            "hazards": [
                "SCOPE_LEAK: Loop variable used after loop (comprehension doesn't leak)",
                "SELF_REFERENCE: Target list referenced in iterable/element/condition",
                "SIDE_EFFECT_HAZARD: yield/await/walrus/iteration mutation in element",
            ],
        },
        {
            "rule_id": "dict_get_default",
            "description": "Replace if key in dict / else with dict.get()",
            "before": "if key in d:\n    val = d[key]\nelse:\n    val = default",
            "after": "val = d.get(key, default)",
            "hazards": [
                "EAGER_EVALUATION_HAZARD: Default evaluated eagerly in .get() vs lazily in else",
                "EXPRESSION_REEVALUATION_HAZARD: Key/dict expressions re-evaluated",
            ],
        },
        {
            "rule_id": "list_to_set_in",
            "description": "Convert 'x in [a, b, c]' to 'x in {a, b, c}' for O(1) lookup",
            "before": "if x in [1, 2, 3]:\n    pass",
            "after": "if x in {1, 2, 3}:\n    pass",
            "hazards": [
                "UNHASHABLE_ELEMENT: List contains unhashable elements (lists, dicts, sets, variables)",
            ],
        },
    ]

    safe_print("Kimiko Supported Optimization Rules\n")
    safe_print("=" * 60)

    for rule in rules_info:
        safe_print(f"\nRule: {rule['rule_id']}")
        safe_print(f"Description: {rule['description']}")
        safe_print("\nBefore:")
        for line in rule["before"].splitlines():
            safe_print(f"  {line}")
        safe_print("\nAfter:")
        for line in rule["after"].splitlines():
            safe_print(f"  {line}")
        safe_print("\nSafety Hazards Checked:")
        for hazard in rule["hazards"]:
            safe_print(f"  - {hazard}")

    safe_print("\n" + "=" * 60)
    safe_print("Core Principle: Correctness first, optimization second.")
    safe_print("Only optimizations passing safety AND static structural checks are applied.")
    safe_print("Static checks are not a formal proof of behavioral equivalence.")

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

    # check command
    check_parser = subparsers.add_parser(
        "check", help="Analyze file(s) and report optimizations (no modifications)"
    )
    check_parser.add_argument("path", help="Path to .py file or directory")
    check_parser.add_argument("--json", action="store_true", help="Output JSON report")
    check_parser.add_argument(
        "--no-blocked",
        action="store_true",
        help="Hide blocked/not statically verified proposals",
    )
    check_parser.add_argument(
        "--no-diff", action="store_true", help="Hide unified diff"
    )
    check_parser.add_argument(
        "--color", action="store_true", help="Enable ANSI color output"
    )
    check_parser.set_defaults(func=cmd_check)

    # diff command
    diff_parser = subparsers.add_parser(
        "diff",
        help="Show unified diffs for safety-gated, statically checked optimizations",
    )
    diff_parser.add_argument("path", help="Path to .py file or directory")
    diff_parser.add_argument(
        "--context", type=int, default=3, help="Context lines for diff (default: 3)"
    )
    diff_parser.add_argument(
        "--color", action="store_true", help="Enable ANSI color output"
    )
    diff_parser.set_defaults(func=cmd_diff)

    # apply command
    apply_parser = subparsers.add_parser(
        "apply",
        help="Apply safety-gated, statically checked optimizations to file(s)",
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
    apply_parser.set_defaults(func=cmd_apply)

    # rules command
    rules_parser = subparsers.add_parser(
        "rules", help="List all supported optimization rules and their safety guards"
    )
    rules_parser.set_defaults(func=cmd_rules)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Main CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())