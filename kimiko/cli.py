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
    """Collect all .py files from a path (file or directory)."""
    if path.is_file():
        if path.suffix == ".py":
            return [path]
        return []
    elif path.is_dir():
        return list(path.rglob("*.py"))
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


def cmd_check(args: argparse.Namespace) -> int:
    """Check command: analyze and report without modifying."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    transformer = CodeTransformer()
    preview = PreviewGenerator()

    has_errors = False
    for file_path in files:
        try:
            source = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            print_error(f"Error: Cannot read {file_path} as UTF-8")
            has_errors = True
            continue

        try:
            result = transformer.transform_source(source, str(file_path))
        except SyntaxError as e:
            print_error(f"Error: Syntax error in {file_path}: {e}")
            has_errors = True
            continue

        if args.json:
            safe_print(preview.format_json_report(result))
        else:
            safe_print(preview.format_analysis_report(
                result,
                show_diff=not args.no_diff,
                show_blocked=not args.no_blocked,
                color=args.color,
            ))

    return 1 if has_errors else 0


def cmd_diff(args: argparse.Namespace) -> int:
    """Diff command: show unified diffs for safe optimizations."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    transformer = CodeTransformer()
    preview = PreviewGenerator()

    any_diffs = False
    has_errors = False

    for file_path in files:
        try:
            source = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            print_error(f"Error: Cannot read {file_path} as UTF-8")
            has_errors = True
            continue

        try:
            result = transformer.transform_source(source, str(file_path))
        except SyntaxError as e:
            print_error(f"Error: Syntax error in {file_path}: {e}")
            has_errors = True
            continue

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
        safe_print("No safe optimizations found.")

    return 1 if has_errors else 0


def cmd_apply(args: argparse.Namespace) -> int:
    """Apply command: write safe optimizations to disk."""
    path = Path(args.path)
    if not path.exists():
        print_error(f"Error: Path not found: {path}")
        return 1

    files = collect_python_files(path)
    if not files:
        print_error("No Python files found.")
        return 1

    transformer = CodeTransformer()
    preview = PreviewGenerator()

    has_errors = False
    for file_path in files:
        try:
            source = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            print_error(f"Error: Cannot read {file_path} as UTF-8")
            has_errors = True
            continue

        try:
            result = transformer.transform_source(source, str(file_path))
        except SyntaxError as e:
            print_error(f"Error: Syntax error in {file_path}: {e}")
            has_errors = True
            continue

        if not result.safe_proposals or result.transformed_source == result.original_source:
            safe_print(f"{file_path}: 0 changes applied (no safe optimizations)")
            continue

        if args.dry_run:
            diff = preview.generate_unified_diff(result)
            safe_print(f"{file_path}: Would apply {len(result.safe_proposals)} optimization(s) [DRY RUN]")
            if diff:
                safe_print(diff)
            continue

        if args.backup:
            backup_path = file_path.with_suffix(file_path.suffix + ".bak")
            try:
                backup_path.write_text(source, encoding="utf-8")
            except OSError as e:
                print_error(f"Error: Cannot write backup {backup_path}: {e}")
                has_errors = True
                continue

        try:
            file_path.write_text(result.transformed_source, encoding="utf-8")
        except OSError as e:
            print_error(f"Error: Cannot write {file_path}: {e}")
            has_errors = True
            continue

        safe_print(f"{file_path}: Applied {len(result.safe_proposals)} optimization(s)")

        # Report blocked proposals
        blocked = [p for p in result.proposals if not (p.is_safe and p.verified)]
        if blocked:
            safe_print(f"  Skipped {len(blocked)} unsafe/unverified candidate(s)")

    return 1 if has_errors else 0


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
    safe_print("Only optimizations passing BOTH safety AND verification are applied.")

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
        "--no-blocked", action="store_true", help="Hide blocked/unverified proposals"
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
        "diff", help="Show unified diffs for safe optimizations only"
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