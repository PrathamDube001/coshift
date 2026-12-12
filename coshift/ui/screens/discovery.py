"""Project discovery screen: heading, tree, counts, and selection hints."""

from __future__ import annotations

from coshift.listing import ProjectListing
from coshift.selection import SelectionResult
from coshift.ui.components.project_tree import DEFAULT_MAX_FILES, render_project_tree
from coshift.ui.components.status import plural
from coshift.ui.theme import Theme


def render_tree_screen(
    listing: ProjectListing,
    *,
    theme: Theme,
    max_files: int = DEFAULT_MAX_FILES,
) -> str:
    """Render the project structure without any selection affordances.

    This is the presentation used by ``coshift tree``.  It deliberately omits
    checkboxes, identifiers, and selection hints: the command is a read-only
    structure view, not an interactive selection surface.
    """
    tree = render_project_tree(
        listing,
        selected_ids=frozenset(),
        theme=theme,
        max_files=max_files,
        show_selection=False,
        show_identifiers=False,
    )

    total = listing.total_files
    lines = [
        theme.accent("PROJECT", bold=True),
        "",
        f"  Project: {listing.project_name}",
        f"  Discovered: {total} Python {plural(total, 'file', 'files')}",
    ]

    if tree.lines:
        lines.append("")
        lines.extend(tree.lines)
    elif total == 0:
        lines.extend(["", "  No Python files were discovered."])

    if tree.hidden_files:
        lines.append(
            theme.muted(
                f"  ... {tree.hidden_files} more "
                f"{plural(tree.hidden_files, 'file', 'files')} not shown"
            )
        )

    lines.append("")
    if listing.complete:
        lines.append("  Discovery status: complete")
    else:
        skipped = len(listing.skipped)
        errors = len(listing.errors)
        lines.append(
            "  Discovery status: INCOMPLETE "
            f"({skipped} unsafe {plural(skipped, 'path', 'paths')} skipped, "
            f"{errors} {plural(errors, 'error', 'errors')})"
        )

    if listing.excluded:
        lines.append(
            f"  Excluded directories: {len(listing.excluded)} "
            "(not listed, not errors)"
        )

    if listing.skipped:
        lines.extend(["", "  Unsafe paths skipped:"])
        for issue in listing.skipped:
            lines.append(theme.warn(f"    {issue.relative_path}: {issue.reason}"))

    if listing.errors:
        lines.extend(["", "  Discovery errors:"])
        for issue in listing.errors:
            lines.append(theme.error(f"    {issue.relative_path}: {issue.reason}"))

    return "\n".join(lines)


def render_discovery_screen(
    listing: ProjectListing,
    *,
    selection: SelectionResult | None = None,
    theme: Theme,
    max_files: int = DEFAULT_MAX_FILES,
) -> str:
    """Render the project tree and its selection state.

    ``selection`` is presentation data only.  This function never parses or
    resolves a selection, and it never inspects the filesystem.
    """
    selected_ids = (
        frozenset(listed_file.identifier for listed_file in selection.files)
        if selection is not None
        else frozenset()
    )
    tree = render_project_tree(
        listing,
        selected_ids=selected_ids,
        theme=theme,
        max_files=max_files,
    )

    total = listing.total_files
    lines = [
        theme.accent("PROJECT", bold=True),
        "",
        f"  Project: {listing.project_name}",
        (
            f"  Discovered: {total} Python {plural(total, 'file', 'files')}"
            f" | {len(selected_ids)} selected"
        ),
    ]

    if tree.lines:
        lines.append("")
        lines.extend(tree.lines)
    elif total == 0:
        lines.extend(["", "  No Python files were discovered."])

    if tree.hidden_files:
        lines.append(
            theme.muted(
                f"  ... {tree.hidden_files} more "
                f"{plural(tree.hidden_files, 'file', 'files')} not shown"
            )
        )

    lines.append("")
    if listing.complete:
        lines.append("  Discovery status: complete")
    else:
        skipped = len(listing.skipped)
        errors = len(listing.errors)
        lines.append(
            "  Discovery status: INCOMPLETE "
            f"({skipped} unsafe {plural(skipped, 'path', 'paths')} skipped, "
            f"{errors} {plural(errors, 'error', 'errors')})"
        )

    if listing.excluded:
        lines.append(
            f"  Excluded directories: {len(listing.excluded)} "
            "(not selectable, not errors)"
        )

    if listing.skipped:
        lines.extend(["", "  Unsafe paths skipped (not selectable):"])
        for issue in listing.skipped:
            lines.append(theme.warn(f"    {issue.relative_path}: {issue.reason}"))

    if listing.errors:
        lines.extend(["", "  Discovery errors (listing may be incomplete):"])
        for issue in listing.errors:
            lines.append(theme.error(f"    {issue.relative_path}: {issue.reason}"))

    lines.extend(
        [
            "",
            theme.muted(
                '  Type file numbers, paths, or "all" to select.'
            ),
        ]
    )
    return "\n".join(lines)
